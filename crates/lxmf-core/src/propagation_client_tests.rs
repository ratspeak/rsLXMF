//! Downloads over a real Link between two transport actors, from a hub that
//! answers `/get` with a durable propagation node or a scripted inventory.
use super::*;
use crate::admission::{
    AdmissionError, AdmissionRecord, DurableAdmissionBackend, DurableAdmissionReceipt,
    DurableDisposition, SuppressionReason,
};
use crate::propagation_node::tests::durable_test_node;
use crate::propagation_node::{GET_RESPONSE_CEILING, PropagationNode, PropagationNodeConfig};
use rns_identity::destination::{AllowPolicy, Destination};
use rns_runtime::destination_runtime::{DestinationRuntimeOptions, RegisteredDestination};
use rns_runtime::link_manager::{DestinationAnnounceOptions, RequestOutcome};
use rns_transport::constants::{InterfaceDirection, InterfaceMode};
use rns_transport::messages::{InboundPacket, InterfaceEntry};
use std::sync::Mutex;

/// One `/get` the hub answered.
#[derive(Debug, Clone)]
struct Seen {
    link_id: [u8; 16],
    wants: Option<usize>,
    haves: Option<usize>,
    limit: Option<f64>,
}

impl Seen {
    fn is_list(&self) -> bool {
        self.wants.is_none() && self.haves.is_none()
    }
}

enum Inventory {
    Node(Arc<Mutex<PropagationNode>>),
    /// Lists these IDs and serves nothing.
    Listed(Vec<Vec<u8>>),
    /// Answers every request with this error.
    Refuse(PeerError),
}

struct Hub {
    client_tx: mpsc::Sender<TransportMessage>,
    hub_tx: mpsc::Sender<TransportMessage>,
    registration: RegisteredDestination,
    seen: Arc<Mutex<Vec<Seen>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Hub {
    async fn start(inventory: Inventory) -> Self {
        let (client_tx, hub_tx, tasks) = pipe().await;
        let registration = RegisteredDestination::register(
            hub_tx.clone(),
            Identity::new(),
            "lxmf.propagation",
            DestinationRuntimeOptions::default(),
        )
        .await
        .unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = seen.clone();
        registration
            .handle
            .register_request_handler(
                MESSAGE_GET_PATH,
                AllowPolicy::AllowAll,
                vec![],
                false,
                move |request| {
                    let count = |value: &Value| value.as_array().map(Vec::len);
                    let fields = request.value.as_array().unwrap();
                    recorded.lock().unwrap().push(Seen {
                        link_id: request.link_id,
                        wants: count(&fields[0]),
                        haves: count(&fields[1]),
                        limit: fields.get(2).and_then(Value::as_f64),
                    });
                    let Some(identity) = request.remote_identity else {
                        return RequestOutcome::ReplyValue(crate::encode_value(&Value::from(
                            PeerError::NoIdentity as u64,
                        )));
                    };
                    match &inventory {
                        Inventory::Node(node) => {
                            let client = Destination::hash_from_name_and_identity(
                                "lxmf.delivery",
                                Some(&identity.hash),
                            );
                            let action = node.lock().unwrap().handle_get_request_bounded(
                                &request.data,
                                &client,
                                GET_RESPONSE_CEILING,
                            );
                            RequestOutcome::ReplyValue(action.into_response())
                        }
                        Inventory::Listed(ids) if fields[0].is_nil() && fields[1].is_nil() => {
                            RequestOutcome::ReplyValue(crate::encode_value(&Value::Array(
                                ids.iter().cloned().map(Value::Binary).collect(),
                            )))
                        }
                        Inventory::Listed(_) => {
                            RequestOutcome::ReplyValue(crate::encode_value(&Value::Array(vec![])))
                        }
                        Inventory::Refuse(error) => RequestOutcome::ReplyValue(
                            crate::encode_value(&Value::from(*error as u64)),
                        ),
                    }
                },
            )
            .await
            .unwrap();
        registration
            .handle
            .announce(DestinationAnnounceOptions::default())
            .await
            .unwrap();
        let hub = Self {
            client_tx,
            hub_tx,
            registration,
            seen,
            tasks,
        };
        let node = hub.hash();
        tokio::time::timeout(Duration::from_secs(10), async {
            while !matches!(
                query(&hub.client_tx, TransportQuery::HasPath { dest: node }).await,
                Some(TransportQueryResponse::BoolResult(true))
            ) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the client learns the hub's path");
        hub
    }

    fn hash(&self) -> [u8; 16] {
        self.registration.handle.destination_hash()
    }

    fn client(&self, identity: &Identity) -> PropagationClient {
        let mut client = PropagationClient::new(self.client_tx.clone(), identity.clone());
        client.set_propagation_node(self.hash());
        client
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    async fn stop(self) {
        self.registration.close().await.unwrap();
        for tx in [&self.client_tx, &self.hub_tx] {
            let _ = tx.send(TransportMessage::Shutdown).await;
        }
        for task in self.tasks {
            task.abort();
        }
    }
}

/// Two transport actors joined by one interface each way.
async fn pipe() -> (
    mpsc::Sender<TransportMessage>,
    mpsc::Sender<TransportMessage>,
    Vec<JoinHandle<()>>,
) {
    // Upstream's default announce value takes seconds to stamp in a debug build.
    let policy = rns_transport::stamps::StampPolicy {
        stamps_enforced: false,
        lr_stamps_enforced: false,
        destination_value: 8.0,
        destination_cost: 6.0,
        pr_value: 8.0,
        pr_cost: 6.0,
        lr_cost: 2.0,
        ..Default::default()
    };
    rns_runtime::destination_stamper::configure(policy.clone(), None);
    async fn side(
        policy: rns_transport::stamps::StampPolicy,
    ) -> (
        mpsc::Sender<TransportMessage>,
        rns_transport::InterfaceTransportSender,
        mpsc::Receiver<Bytes>,
        JoinHandle<()>,
    ) {
        let (actor, tx) = rns_transport::actor::TransportActor::new();
        tx.send(TransportMessage::SetStampPolicy { policy })
            .await
            .unwrap();
        let (out_tx, out_rx) = mpsc::channel(1024);
        let mut entry = InterfaceEntry::new(
            "pipe".into(),
            InterfaceMode::Full,
            InterfaceDirection::bidirectional(),
            1_000_000,
            500,
            out_tx,
        );
        let incoming = rns_transport::InterfaceTransportSender::new(1, tx.clone());
        entry.owner = incoming.owner();
        entry.owner.mark_registered();
        entry.ingress = rns_transport::ingress::IngressController::disabled();
        tx.send(TransportMessage::RegisterInterface { id: 1, entry })
            .await
            .unwrap();
        (tx, incoming, out_rx, tokio::spawn(actor.run()))
    }
    fn forward(
        mut out_rx: mpsc::Receiver<Bytes>,
        incoming: rns_transport::InterfaceTransportSender,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(raw) = out_rx.recv().await {
                let event = incoming.event(TransportMessage::Inbound(InboundPacket {
                    raw,
                    interface_id: 1,
                    rssi: None,
                    snr: None,
                    q: None,
                }));
                if incoming.actor_sender().send(event).await.is_err() {
                    break;
                }
            }
        })
    }
    let (client_tx, client_in, client_out, client_actor) = side(policy.clone()).await;
    let (hub_tx, hub_in, hub_out, hub_actor) = side(policy).await;
    let tasks = vec![
        client_actor,
        hub_actor,
        forward(client_out, hub_in),
        forward(hub_out, client_in),
    ];
    (client_tx, hub_tx, tasks)
}

fn node() -> Arc<Mutex<PropagationNode>> {
    let config = PropagationNodeConfig {
        max_message_size: 2_000_000,
        ..PropagationNodeConfig::default()
    };
    Arc::new(Mutex::new(durable_test_node(config, [0xAA; 16])))
}

/// Store `count` opaque messages for `identity`; returns their unstamped images.
fn store(node: &Arc<Mutex<PropagationNode>>, identity: &Identity, count: usize) -> Vec<Vec<u8>> {
    let destination =
        Destination::hash_from_name_and_identity("lxmf.delivery", Some(&identity.hash));
    (0..count)
        .map(|_| {
            let seed = Identity::new().hash;
            let mut blob = destination.to_vec();
            for part in 0..4u8 {
                blob.extend(rns_crypto::sha::full_hash(&[&seed[..], &[part]].concat()));
            }
            assert!(node.lock().unwrap().accept_blob_fixture(&blob, 0));
            blob
        })
        .collect()
}

fn tid(blob: &[u8]) -> Vec<u8> {
    rns_crypto::sha::full_hash(blob).to_vec()
}

struct Committed(AdmissionRecord);

impl DurableAdmissionBackend for Committed {
    fn commit(self) -> Result<AdmissionRecord, AdmissionError> {
        Ok(self.0)
    }
}

fn accepted(scope: AdmissionScope) -> DownloadAdmissionOutcome {
    DownloadAdmissionOutcome::Accepted(
        DurableAdmissionReceipt::commit(Committed(AdmissionRecord {
            scope,
            message_id: scope.transient_id,
            received_wire_hash: scope.transient_id,
            stored_message_wire_hash: None,
            disposition: DurableDisposition::Committed,
            committed_at: 100,
        }))
        .unwrap(),
    )
}

/// Tick to a terminal state, admitting each download as `decide` says and
/// checkpointing suppression changes. Returns the downloaded images.
async fn run(
    client: &mut PropagationClient,
    mut decide: impl FnMut(&[u8]) -> Option<SuppressionReason>,
) -> Vec<Vec<u8>> {
    let mut downloaded = Vec::new();
    tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            client.tick();
            for message in client.take_downloaded_messages() {
                downloaded.push(message.data().to_vec());
                let outcome = match decide(message.data()) {
                    None => accepted(message.scope()),
                    Some(reason) => DownloadAdmissionOutcome::Rejected(reason),
                };
                message.into_parts().1.resolve(outcome).unwrap();
            }
            if client.suppression_persistence_pending() {
                assert!(client.acknowledge_suppression_persistence(client.suppression_revision()));
            }
            if client.state().is_terminal() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("download ended, stuck in {:?}", client.state()));
    downloaded
}

fn sorted(mut ids: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    ids.sort();
    ids
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_download_lists_gets_once_and_purges_what_it_received() {
    let node = node();
    let identity = Identity::new();
    let blobs = store(&node, &identity, 3);
    let hub = Hub::start(Inventory::Node(node.clone())).await;
    let mut client = hub.client(&identity);
    assert!(client.start_download());
    let downloaded = run(&mut client, |_| None).await;

    assert_eq!(sorted(downloaded), sorted(blobs));
    let status = client.transfer_status();
    assert_eq!(status.state, PropagationClientState::Complete);
    assert_eq!(status.result, Some(3));
    assert_eq!(status.admission.committed, 3);
    assert!(!status.more_available);
    let seen = hub.seen();
    assert_eq!(seen.len(), 3, "{seen:?}");
    assert!(seen[0].is_list());
    assert_eq!((seen[1].wants, seen[1].haves), (Some(3), Some(0)));
    assert_eq!(seen[1].limit, Some(DELIVERY_LIMIT as f64));
    assert_eq!((seen[2].wants, seen[2].haves), (None, Some(3)));
    assert_eq!(node.lock().unwrap().message_count(), 0);
    hub.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_download_reuses_the_link() {
    let node = node();
    let identity = Identity::new();
    store(&node, &identity, 1);
    let hub = Hub::start(Inventory::Node(node.clone())).await;
    let mut client = hub.client(&identity);
    assert!(client.start_download());
    run(&mut client, |_| None).await;
    let link_id = client.link_id().expect("the Link stays open");
    assert!(client.acknowledge_transfer());
    assert_eq!(client.link_id(), Some(link_id));

    let blobs = store(&node, &identity, 2);
    assert!(client.start_download());
    assert_eq!(client.state(), PropagationClientState::ListRequested);
    assert_eq!(sorted(run(&mut client, |_| None).await), sorted(blobs));
    let seen = hub.seen();
    assert_eq!(seen.len(), 6, "{seen:?}");
    assert!(seen.iter().all(|seen| seen.link_id == link_id));
    assert_eq!(node.lock().unwrap().message_count(), 0);

    // A cancelled download tears the Link down; the next one opens another.
    client.acknowledge_transfer();
    client.cancel_download();
    assert_eq!(client.link_id(), None);
    assert!(client.start_download());
    run(&mut client, |_| None).await;
    assert_ne!(client.link_id(), Some(link_id));
    hub.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_slot_shares_the_link_and_forwards_node_packets() {
    let node = node();
    let identity = Identity::new();
    let hub = Hub::start(Inventory::Node(node)).await;
    let mut client = hub.client(&identity);
    let slot = client.link_slot();
    let mut packets = slot.subscribe();
    assert!(client.start_download());
    run(&mut client, |_| None).await;
    let link_id = client.link_id().unwrap();
    assert_eq!(slot.link(), Some((hub.hash(), link_id)));

    hub.registration
        .handle
        .send_link_packet(link_id, b"signal".to_vec())
        .await
        .unwrap();
    let packet = tokio::time::timeout(Duration::from_secs(10), packets.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (packet.link_id, packet.data.as_slice()),
        (link_id, &b"signal"[..])
    );

    // Another client on the slot reuses the Link.
    let mut other = hub.client(&identity);
    other.set_link_slot(slot.clone());
    assert!(other.start_download());
    run(&mut other, |_| None).await;
    assert_eq!(other.link_id(), Some(link_id));
    hub.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_messages_bounds_the_wants_and_reports_the_rest() {
    let node = node();
    let identity = Identity::new();
    store(&node, &identity, 5);
    let hub = Hub::start(Inventory::Node(node.clone())).await;
    let mut client = hub.client(&identity);
    assert!(client.start_download_with_limit(Some(2)));
    assert_eq!(run(&mut client, |_| None).await.len(), 2);
    assert!(client.transfer_status().more_available);
    assert_eq!(node.lock().unwrap().message_count(), 3);

    client.acknowledge_transfer();
    assert!(client.start_download());
    assert_eq!(run(&mut client, |_| None).await.len(), 3);
    assert!(!client.transfer_status().more_available);
    let seen = hub.seen();
    assert_eq!(seen[1].wants, Some(2));
    assert_eq!(seen[4].wants, Some(3));
    assert_eq!(node.lock().unwrap().message_count(), 0);
    hub.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delivery_limit_short_of_the_wants_reports_the_rest() {
    let node = node();
    let identity = Identity::new();
    store(&node, &identity, 4);
    let hub = Hub::start(Inventory::Node(node.clone())).await;
    let mut client = hub.client(&identity);
    // Python's accounting: 24 bytes, then each stored image plus 16.
    client.set_delivery_limit(0.6);
    assert!(client.start_download());
    let served = run(&mut client, |_| None).await.len();
    assert!((1..4).contains(&served), "{served}");
    assert!(client.transfer_status().more_available);
    assert_eq!(node.lock().unwrap().message_count(), 4 - served);
    hub.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn known_messages_are_purged_unless_retained_on_the_node() {
    for retain in [true, false] {
        let node = node();
        let identity = Identity::new();
        let blobs = store(&node, &identity, 3);
        let hub = Hub::start(Inventory::Node(node.clone())).await;
        let mut client = hub.client(&identity);
        client.replace_local_message_ids(blobs[..2].iter().map(|blob| tid(blob)));
        client.set_retain_synced_on_node(retain);
        assert!(client.start_download());
        assert_eq!(run(&mut client, |_| None).await, blobs[2..].to_vec());
        let seen = hub.seen();
        let haves = if retain { 0 } else { 2 };
        assert_eq!((seen[1].wants, seen[1].haves), (Some(1), Some(haves)));
        assert_eq!((seen[2].wants, seen[2].haves), (None, Some(1)));
        assert_eq!(node.lock().unwrap().message_count(), 2 - haves);
        hub.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_refused_for_a_passing_reason_stays_on_the_node() {
    let node = node();
    let identity = Identity::new();
    let blobs = store(&node, &identity, 3);
    let hub = Hub::start(Inventory::Node(node.clone())).await;
    let mut client = hub.client(&identity);
    assert!(client.start_download());
    let (invalid, missing) = (blobs[0].clone(), blobs[1].clone());
    run(&mut client, |data| {
        if data == invalid.as_slice() {
            Some(SuppressionReason::InvalidSignature)
        } else if data == missing.as_slice() {
            Some(SuppressionReason::MissingKey)
        } else {
            None
        }
    })
    .await;
    let status = client.transfer_status();
    assert_eq!(status.state, PropagationClientState::Partial);
    assert_eq!(
        (status.admission.rejected, status.admission.retryable),
        (2, 1)
    );
    // The accepted and the invalid message are purged, the other is kept.
    assert_eq!(hub.seen()[2].haves, Some(2));
    assert!(
        node.lock()
            .unwrap()
            .contains(&tid(&missing).try_into().unwrap())
    );
    assert_eq!(node.lock().unwrap().message_count(), 1);

    // Its suppression record defers it from the next download's wants.
    client.acknowledge_transfer();
    assert!(client.start_download());
    assert!(run(&mut client, |_| None).await.is_empty());
    assert_eq!(hub.seen()[4].wants, Some(0));
    assert_eq!(node.lock().unwrap().message_count(), 1);
    hub.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_purge_waits_for_every_admission() {
    let node = node();
    let identity = Identity::new();
    store(&node, &identity, 2);
    let hub = Hub::start(Inventory::Node(node.clone())).await;
    let mut client = hub.client(&identity);
    assert!(client.start_download());
    let downloads = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            client.tick();
            let downloads = client.take_downloaded_messages();
            if !downloads.is_empty() {
                return downloads;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let mut tokens = downloads.into_iter().map(|message| {
        let scope = message.scope();
        (scope, message.into_parts().1)
    });
    let (scope, token) = tokens.next().unwrap();
    token.resolve(accepted(scope)).unwrap();
    for _ in 0..20 {
        client.tick();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(client.state(), PropagationClientState::AwaitingAdmission);
    assert_eq!(hub.seen().len(), 2, "no purge before every admission");
    let (scope, token) = tokens.next().unwrap();
    token.resolve(accepted(scope)).unwrap();
    run(&mut client, |_| None).await;
    assert_eq!(client.state(), PropagationClientState::Complete);
    assert_eq!(hub.seen()[2].haves, Some(2));
    assert_eq!(node.lock().unwrap().message_count(), 0);
    hub.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_errors_end_the_download_in_their_own_states() {
    for (error, state) in [
        (PeerError::NoAccess, PropagationClientState::NoAccess),
        (
            PeerError::NoIdentity,
            PropagationClientState::NoIdentityReceived,
        ),
    ] {
        let hub = Hub::start(Inventory::Refuse(error)).await;
        let mut client = hub.client(&Identity::new());
        assert!(client.start_download());
        run(&mut client, |_| None).await;
        assert_eq!(client.state(), state);
        assert_eq!(client.link_id(), None, "the Link is torn down");
        assert_eq!(hub.seen().len(), 1);
        hub.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_get_carries_more_than_sixty_thousand_haves() {
    const COUNT: usize = 61_000;
    let identity = Identity::new();
    let ids: Vec<Vec<u8>> = (0..COUNT as u64)
        .map(|i| rns_crypto::sha::full_hash(&i.to_be_bytes()).to_vec())
        .collect();
    let hub = Hub::start(Inventory::Listed(ids.clone())).await;
    let mut client = hub.client(&identity);
    client.replace_local_message_ids(ids.clone());
    assert!(client.start_download());
    assert!(run(&mut client, |_| None).await.is_empty());
    assert_eq!(client.state(), PropagationClientState::Complete);
    assert_eq!(client.available_messages().len(), COUNT);
    let seen = hub.seen();
    assert_eq!(seen.len(), 2, "one list, then one get");
    assert_eq!((seen[1].wants, seen[1].haves), (Some(0), Some(COUNT)));
    hub.stop().await;
}

#[test]
fn list_replies_keep_ids_and_skip_other_items() {
    let id = vec![7; 32];
    let list = crate::encode_value(&Value::Array(vec![
        Value::Binary(id.clone()),
        Value::Binary(vec![1; 16]),
        Value::Nil,
        Value::Array(vec![Value::Nil]),
    ]));
    assert_eq!(
        PropagationClient::parse_available_message_ids(&list),
        Ok(vec![id])
    );
    for invalid in [vec![0xc0], vec![0xdd, 0xff, 0xff, 0xff, 0xff], vec![0x91]] {
        assert!(PropagationClient::parse_available_message_ids(&invalid).is_err());
    }
}
