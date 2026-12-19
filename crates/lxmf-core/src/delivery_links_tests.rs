//! Deliveries over real Links between two transport actors.
use super::*;
use crate::constants::DeliveryMethod;
use crate::message::LxMessageDraft;
use crate::propagation_client::{PropagationClient, PropagationClientState};
use crate::test_links::{await_path, pipe};
use rns_identity::destination::AllowPolicy;
use rns_link::link::ResourceStrategy;
use rns_runtime::destination_runtime::{
    DestinationRuntimeOptions, RegisteredDestination, ResourceAcceptPolicy,
};
use rns_runtime::link_manager::{DestinationAnnounceOptions, RequestOutcome};
use std::sync::Mutex;

struct Net {
    sender_tx: mpsc::Sender<TransportMessage>,
    peer_tx: mpsc::Sender<TransportMessage>,
    tasks: Vec<JoinHandle<()>>,
}

impl Net {
    async fn start() -> Self {
        let (sender_tx, peer_tx, tasks) = pipe().await;
        Self {
            sender_tx,
            peer_tx,
            tasks,
        }
    }

    /// An announced destination on the peer's side.
    async fn peer(
        &self,
        identity: &Identity,
        app_name: &str,
        options: DestinationRuntimeOptions,
    ) -> RegisteredDestination {
        let registration = RegisteredDestination::register(
            self.peer_tx.clone(),
            identity.clone(),
            app_name,
            options,
        )
        .await
        .unwrap();
        registration
            .handle
            .announce(DestinationAnnounceOptions::default())
            .await
            .unwrap();
        await_path(&self.sender_tx, registration.handle.destination_hash()).await;
        registration
    }

    fn links(&self, identity: &Identity) -> DeliveryLinks {
        DeliveryLinks::new(self.sender_tx.clone(), identity.clone())
    }

    async fn stop(self) {
        for tx in [&self.sender_tx, &self.peer_tx] {
            let _ = tx.send(TransportMessage::Shutdown).await;
        }
        for task in self.tasks {
            task.abort();
        }
    }
}

fn recipient_options(proof_strategy: ProofStrategy) -> DestinationRuntimeOptions {
    DestinationRuntimeOptions {
        proof_strategy,
        resource_strategy: ResourceStrategy::AcceptAll,
        inbound_reassembly_limit: None,
        ..DestinationRuntimeOptions::default()
    }
}

fn delivery_hash(identity: &Identity) -> [u8; 16] {
    Destination::hash_from_name_and_identity("lxmf.delivery", Some(&identity.hash))
}

fn message(from: &Identity, to: [u8; 16], content: &str) -> LxMessage {
    LxMessageDraft::new(to, delivery_hash(from), "", content, DeliveryMethod::Direct)
        .unwrap()
        .sign(&from.get_signing_key().unwrap())
        .unwrap()
        .finalize(None)
        .unwrap()
}

/// A message whose packed form is exactly `packed` bytes.
fn message_of_size(from: &Identity, to: [u8; 16], packed: usize) -> LxMessage {
    (0..packed)
        .map(|n| message(from, to, &"x".repeat(n)))
        .find(|message| message.pack().unwrap().len() == packed)
        .expect("a content length packs to the size")
}

/// Tick until `count` results arrive.
async fn results(links: &mut DeliveryLinks, count: usize) -> Vec<DeliveryResult> {
    let mut results = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), async {
        while results.len() < count {
            results.extend(links.tick());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{} of {count} deliveries ended", results.len()));
    results
}

fn kinds(links: &mut DeliveryLinks) -> Vec<LxmfDeliveryEventKind> {
    links
        .take_delivery_events()
        .into_iter()
        .map(|event| event.kind)
        .collect()
}

async fn next<T>(rx: &mut mpsc::Receiver<T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), rx.recv())
        .await
        .expect("in time")
        .expect("open")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_up_to_the_link_mdu_is_a_packet_and_a_larger_one_a_resource() {
    let net = Net::start().await;
    let (sender, peer) = (Identity::new(), Identity::new());
    let mut recipient = net
        .peer(
            &peer,
            "lxmf.delivery",
            recipient_options(ProofStrategy::ProveAll),
        )
        .await;
    let dest = recipient.handle.destination_hash();
    let mut links = net.links(&sender);

    let packet = message_of_size(&sender, dest, LINK_PACKET_MAX_PACKED);
    let report = links.start_direct(packet.clone()).unwrap();
    assert_eq!(report.kind, DeliveryStartKind::NewLink);
    assert_eq!(links.link_state(&dest), DirectReusableLinkState::Pending);
    assert!(links.owns(&packet.message_id()));
    let ended = results(&mut links, 1).await;
    assert!(
        matches!(ended[0], DeliveryResult::Complete { msg_hash, .. } if msg_hash == packet.message_id())
    );
    assert_eq!(
        kinds(&mut links),
        [
            LxmfDeliveryEventKind::LinkEstablishing,
            LxmfDeliveryEventKind::LinkEstablished,
            LxmfDeliveryEventKind::AwaitingProof,
            LxmfDeliveryEventKind::Delivered,
        ]
    );
    let (data, link_id) = recipient.events.link_packets.recv().await.unwrap();
    assert_eq!(data, packet.pack().unwrap());
    assert_eq!(links.link_state(&dest), DirectReusableLinkState::Active);

    // The next message reuses the Link and, one byte larger, goes as a Resource.
    let resource = message_of_size(&sender, dest, LINK_PACKET_MAX_PACKED + 1);
    let report = links.start_direct(resource.clone()).unwrap();
    assert_eq!(report.kind, DeliveryStartKind::ReusedLink);
    assert_eq!(report.link_id, Some(link_id));
    let ended = results(&mut links, 1).await;
    assert!(matches!(ended[0], DeliveryResult::Complete { .. }));
    let events = kinds(&mut links);
    assert_eq!(events[0], LxmfDeliveryEventKind::DirectLinkReused);
    assert_eq!(events[1], LxmfDeliveryEventKind::TransferStarted);
    assert_eq!(events.last(), Some(&LxmfDeliveryEventKind::Delivered));
    let completion = next(&mut recipient.events.resource_completions).await;
    assert_eq!(completion.link_id, link_id);
    assert_eq!(completion.data, resource.pack().unwrap());
    assert_eq!(links.pending_count(), 0);
    net.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_message_crosses_in_segments_compressed_as_announced() {
    let net = Net::start().await;
    let (sender, peer) = (Identity::new(), Identity::new());
    let mut recipient = net
        .peer(
            &peer,
            "lxmf.delivery",
            recipient_options(ProofStrategy::ProveAll),
        )
        .await;
    let dest = recipient.handle.destination_hash();
    let mut links = net.links(&sender);
    // Past one Resource segment (MAX_EFFICIENT_SIZE), and too random to compress.
    let content: String = (0..1_200_000)
        .map(|i: u32| char::from(b'a' + (rns_crypto::sha::full_hash(&i.to_le_bytes())[0] % 26)))
        .collect();
    let mut large = message(&sender, dest, &content);
    large.auto_compress = false;
    links.start_direct(large.clone()).unwrap();
    let ended = results(&mut links, 1).await;
    assert!(
        matches!(ended[0], DeliveryResult::Complete { .. }),
        "{ended:?}"
    );
    let completion = next(&mut recipient.events.resource_completions).await;
    assert_eq!(completion.data, large.pack().unwrap());
    net.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resource_the_receiver_refuses_is_rejected_and_the_link_stays() {
    let net = Net::start().await;
    let (sender, peer) = (Identity::new(), Identity::new());
    let recipient = net
        .peer(
            &peer,
            "lxmf.delivery",
            DestinationRuntimeOptions {
                proof_strategy: ProofStrategy::ProveAll,
                resource_strategy: ResourceStrategy::AcceptApp,
                // delivery_resource_advertised over the limit
                resource_accept: Some(ResourceAcceptPolicy::new(|_, adv| adv.data_size <= 1000)),
                ..DestinationRuntimeOptions::default()
            },
        )
        .await;
    let dest = recipient.handle.destination_hash();
    let mut links = net.links(&sender);
    let large = message(&sender, dest, &"y".repeat(5000));
    links.start_direct(large).unwrap();
    let ended = results(&mut links, 1).await;
    let DeliveryResult::Rejected { message, .. } = &ended[0] else {
        panic!("{ended:?}");
    };
    assert_eq!(message.state, MessageState::Rejected);
    assert_eq!(message.representation, DeliveryRepresentation::Resource);
    assert_eq!(links.link_state(&dest), DirectReusableLinkState::Active);
    net.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unproved_packet_tears_the_link_down_and_goes_back_to_outbound() {
    let net = Net::start().await;
    let (sender, peer) = (Identity::new(), Identity::new());
    let recipient = net
        .peer(
            &peer,
            "lxmf.delivery",
            recipient_options(ProofStrategy::ProveNone),
        )
        .await;
    let dest = recipient.handle.destination_hash();
    let mut links = net.links(&sender);
    links
        .start_direct(message(&sender, dest, "unproved"))
        .unwrap();
    let ended = results(&mut links, 1).await;
    let DeliveryResult::Failed {
        message,
        link_activated,
        failure,
        ..
    } = &ended[0]
    else {
        panic!("{ended:?}");
    };
    assert!(*link_activated);
    assert_eq!(*failure, DeliveryFailure::ProofTimedOut);
    assert_eq!(message.state, MessageState::Outbound);
    assert_eq!(links.link_state(&dest), DirectReusableLinkState::None);
    net.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_links_close_a_link_established_but_not_yet_taken_up() {
    let net = Net::start().await;
    let (sender, peer) = (Identity::new(), Identity::new());
    let mut recipient = net
        .peer(
            &peer,
            "lxmf.delivery",
            recipient_options(ProofStrategy::ProveAll),
        )
        .await;
    let dest = recipient.handle.destination_hash();
    let mut links = net.links(&sender);
    links
        .start_direct(message(&sender, dest, "never sent"))
        .unwrap();
    // Never ticked: the opened Link waits in the queue when the owner drops.
    let link_id = next(&mut recipient.events.links_established).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(links);
    assert_eq!(next(&mut recipient.events.links_closed).await, link_id);
    net.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_never_established_fails_its_messages_unactivated() {
    let net = Net::start().await;
    let (sender, peer) = (Identity::new(), Identity::new());
    let recipient = net
        .peer(
            &peer,
            "lxmf.delivery",
            DestinationRuntimeOptions {
                accepts_links: false,
                ..DestinationRuntimeOptions::default()
            },
        )
        .await;
    let dest = recipient.handle.destination_hash();
    let mut links = net.links(&sender);
    links.start_direct(message(&sender, dest, "one")).unwrap();
    let queued = links.start_direct(message(&sender, dest, "two")).unwrap();
    assert_eq!(queued.kind, DeliveryStartKind::QueuedOnLink);
    assert_eq!(queued.queued_deliveries, 2);
    let ended = results(&mut links, 2).await;
    assert!(ended.iter().all(|result| matches!(
        result,
        DeliveryResult::Failed {
            link_activated: false,
            link_id: None,
            failure: DeliveryFailure::LinkNotEstablished,
            ..
        }
    )));
    assert_eq!(links.link_state(&dest), DirectReusableLinkState::None);
    net.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_delivery_the_link_identifies_and_takes_the_peers_replies() {
    let net = Net::start().await;
    let (sender, peer) = (Identity::new(), Identity::new());
    let mut recipient = net
        .peer(
            &peer,
            "lxmf.delivery",
            recipient_options(ProofStrategy::ProveAll),
        )
        .await;
    let dest = recipient.handle.destination_hash();
    let mut links = net.links(&sender);
    let (packets_tx, mut packets) = mpsc::unbounded_channel();
    links.set_inbound_packet_sender(packets_tx);
    let completed = Arc::new(Mutex::new(Vec::new()));
    let concluded = Arc::new(Mutex::new(Vec::new()));
    let (completed_by, concluded_by) = (completed.clone(), concluded.clone());
    links.set_inbound_resource_completion_handler(move |link_id, _, data| {
        completed_by.lock().unwrap().push((link_id, data));
    });
    links.set_inbound_resource_concluded_handler(move |link_id, resource_id| {
        concluded_by.lock().unwrap().push((link_id, resource_id));
    });
    links.set_inbound_resource_limit_bytes(4000);

    links.start_direct(message(&sender, dest, "hello")).unwrap();
    assert!(matches!(
        results(&mut links, 1).await[0],
        DeliveryResult::Complete { .. }
    ));
    let (link_id, identity_hash) = next(&mut recipient.events.links_identified).await;
    assert_eq!(identity_hash, sender.hash);
    assert!(
        links
            .direct_link_snapshot(&dest)
            .unwrap()
            .backchannel_identified
    );

    // delivery_link_established: the peer's packets and Resources arrive here.
    let link = recipient.handle.link(link_id);
    let receipt = link.send_packet(b"reply".to_vec()).await.unwrap();
    assert!(matches!(
        receipt.concluded().await,
        PacketDeliveryOutcome::Delivered { .. }
    ));
    let (data, from) = packets.recv().await.unwrap();
    assert_eq!((data.as_slice(), from), (&b"reply"[..], link_id));

    let small = link
        .send_resource(vec![7; 3000], ResourceOptions::default())
        .await
        .unwrap();
    small.concluded().await.unwrap();
    let large = link
        .send_resource(vec![8; 5000], ResourceOptions::default())
        .await
        .unwrap();
    assert!(matches!(
        large.concluded().await,
        Err(LinkSessionResourceError::Rejected)
    ));
    tokio::time::timeout(Duration::from_secs(10), async {
        while concluded.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(*completed.lock().unwrap(), [(link_id, vec![7; 3000])]);
    assert_eq!(concluded.lock().unwrap().len(), 1);
    net.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backchannel_carries_a_reply_over_the_peers_link() {
    let net = Net::start().await;
    let (us, peer) = (Identity::new(), Identity::new());
    // Our delivery destination, on the sender's transport.
    let mut ours = RegisteredDestination::register(
        net.sender_tx.clone(),
        us.clone(),
        "lxmf.delivery",
        recipient_options(ProofStrategy::ProveAll),
    )
    .await
    .unwrap();
    ours.handle
        .announce(DestinationAnnounceOptions::default())
        .await
        .unwrap();
    await_path(&net.peer_tx, ours.handle.destination_hash()).await;
    // The peer opens a Link to us and identifies, as a Python sender does.
    let mut session = connect_link_on_transport(
        &net.peer_tx,
        ours.handle.destination_hash(),
        peer.clone(),
        LinkConnectOptions {
            identify: true,
            proof_strategy: ProofStrategy::ProveAll,
            ..LinkConnectOptions::default()
        },
    )
    .await
    .unwrap();
    let (link_id, identity_hash) = next(&mut ours.events.links_identified).await;
    assert_eq!(identity_hash, peer.hash);

    let mut links = net.links(&us);
    let peer_dest = delivery_hash(&peer);
    links.register_backchannel(peer_dest, ours.handle.link(link_id));
    assert_eq!(
        links.link_state(&peer_dest),
        DirectReusableLinkState::Active
    );
    let reply = message(&us, peer_dest, "reply");
    let report = links.start_direct(reply.clone()).unwrap();
    assert_eq!(report.kind, DeliveryStartKind::Backchannel);
    assert_eq!(report.link_id, Some(link_id));
    assert!(matches!(
        results(&mut links, 1).await[0],
        DeliveryResult::Complete { link_id: id, .. } if id == link_id
    ));
    let data = loop {
        match next(&mut session.events).await {
            LinkSessionEvent::Packet { data, .. } => break data,
            _ => continue,
        }
    };
    assert_eq!(data, reply.pack().unwrap());

    // A reply too large for a packet goes as a Resource on the same Link.
    let large = message(&us, peer_dest, &"z".repeat(2000));
    links.start_direct(large.clone()).unwrap();
    let offer = next(&mut session.resource_offers).await;
    let received = offer.accept().await.unwrap();
    assert!(matches!(
        results(&mut links, 1).await[0],
        DeliveryResult::Complete { .. }
    ));
    assert_eq!(
        received.concluded().await.unwrap().data,
        large.pack().unwrap()
    );

    links.backchannel_closed(link_id);
    assert_eq!(links.link_state(&peer_dest), DirectReusableLinkState::None);
    session.handle.close().await;
    net.stop().await;
}

/// A hub accepting deposits; `signal` answers each packet with `ERROR_INVALID_STAMP`.
async fn hub(net: &Net, signal: bool) -> RegisteredDestination {
    let hub = net
        .peer(
            &Identity::new(),
            "lxmf.propagation",
            recipient_options(if signal {
                ProofStrategy::ProveNone
            } else {
                ProofStrategy::ProveAll
            }),
        )
        .await;
    hub.handle
        .register_request_handler(
            crate::constants::MESSAGE_GET_PATH,
            AllowPolicy::AllowAll,
            vec![],
            false,
            |_| RequestOutcome::ReplyValue(crate::encode_value(&rmpv::Value::Array(vec![]))),
        )
        .await
        .unwrap();
    hub
}

fn deposit(size: usize) -> Vec<u8> {
    crate::encode_value(&rmpv::Value::Array(vec![
        rmpv::Value::F64(1.0),
        rmpv::Value::Array(vec![rmpv::Value::Binary(vec![9; size])]),
    ]))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deposits_go_as_packets_or_flagged_resources_over_the_inbox_link() {
    let net = Net::start().await;
    let sender = Identity::new();
    let mut hub = hub(&net, false).await;
    let node = hub.handle.destination_hash();
    let mut links = net.links(&sender);
    let mut client = PropagationClient::new(net.sender_tx.clone(), sender.clone());
    client.set_propagation_node(node);
    links.set_propagation_link_slot(client.link_slot());

    let small = deposit(100);
    assert!(small.len() <= LINK_PACKET_MAX_CONTENT);
    let report = links
        .start_propagated(message(&sender, [1; 16], "a"), node, small.clone())
        .unwrap();
    assert_eq!(report.kind, DeliveryStartKind::NewLink);
    assert_eq!(
        links.propagation_link_state(&node),
        DirectReusableLinkState::Pending
    );
    assert!(matches!(
        results(&mut links, 1).await[0],
        DeliveryResult::Complete { .. }
    ));
    let (data, link_id) = next_unbounded(&mut hub.events.link_packets).await;
    assert_eq!(data, small);
    assert_eq!(
        links.propagation_link_state(&node),
        DirectReusableLinkState::Active
    );

    let large = deposit(LINK_PACKET_MAX_CONTENT);
    let report = links
        .start_propagated(message(&sender, [1; 16], "b"), node, large.clone())
        .unwrap();
    assert_eq!(report.kind, DeliveryStartKind::ReusedLink);
    let ended = results(&mut links, 1).await;
    let DeliveryResult::Complete { link_id: used, .. } = ended[0] else {
        panic!("{ended:?}");
    };
    assert_eq!(used, link_id);
    let completion = next(&mut hub.events.resource_completions).await;
    assert_eq!(completion.data, large);

    // An Offline Inbox download reuses the deposits' Link.
    assert!(client.start_download());
    tokio::time::timeout(Duration::from_secs(30), async {
        while !client.state().is_terminal() {
            client.tick();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(client.state(), PropagationClientState::Complete);
    assert_eq!(client.link_id(), Some(link_id));
    net.stop().await;
}

async fn next_unbounded<T>(rx: &mut mpsc::UnboundedReceiver<T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), rx.recv())
        .await
        .expect("in time")
        .expect("open")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deposit_the_node_signals_an_invalid_stamp_for_is_rejected() {
    let net = Net::start().await;
    let sender = Identity::new();
    let mut hub = hub(&net, true).await;
    let node = hub.handle.destination_hash();
    let mut links = net.links(&sender);
    let rejected = message(&sender, [1; 16], "a");
    links
        .start_propagated(rejected.clone(), node, deposit(100))
        .unwrap();
    let mut ended = Vec::new();
    while hub.events.link_packets.is_empty() {
        ended.extend(links.tick());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let (_, link_id) = next_unbounded(&mut hub.events.link_packets).await;
    // propagation_packet: no proof, the signal, then teardown.
    hub.handle
        .link(link_id)
        .send_packet(crate::encode_value(&rmpv::Value::Array(vec![
            rmpv::Value::from(PeerError::InvalidStamp as u64),
        ])))
        .await
        .unwrap();
    // The proof may time out first, as on a fast Link; the signal still rejects.
    while !ended
        .iter()
        .any(|result| matches!(result, DeliveryResult::Rejected { .. }))
    {
        ended.extend(results(&mut links, 1).await);
    }
    let Some(DeliveryResult::Rejected { message, .. }) = ended.pop() else {
        panic!("{ended:?}");
    };
    assert_eq!(message.message_id(), rejected.message_id());
    assert_eq!(message.state, MessageState::Rejected);
    net.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_delivery_ends_without_a_result() {
    let net = Net::start().await;
    let (sender, peer) = (Identity::new(), Identity::new());
    let recipient = net
        .peer(
            &peer,
            "lxmf.delivery",
            recipient_options(ProofStrategy::ProveNone),
        )
        .await;
    let dest = recipient.handle.destination_hash();
    let mut links = net.links(&sender);
    let waiting = message(&sender, dest, "waiting");
    links.start_direct(waiting.clone()).unwrap();
    assert!(links.cancel(&waiting.message_id()));
    assert!(!links.owns(&waiting.message_id()));
    assert!(!links.cancel(&waiting.message_id()));

    // One in flight, awaiting a proof that never comes.
    let sent = message(&sender, dest, "sent");
    links.start_direct(sent.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        while links
            .message_delivery_snapshot(&sent.message_id())
            .is_none_or(|snapshot| snapshot.delivery_state != DeliveryState::AwaitingProof)
        {
            assert!(links.tick().is_empty());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(links.cancel(&sent.message_id()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(links.tick().is_empty());
    assert_eq!(links.pending_count(), 0);
    net.stop().await;
}
