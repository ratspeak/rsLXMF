use super::*;
use crate::constants::JOB_PEERSYNC_INTERVAL;
use crate::handlers::PropagationNodeAnnounceData;
use crate::propagation_node::{PropagationNodeConfig, ValidatedOpaquePropagationBlob};
use crate::router::RouterConfig;
use crate::test_links::{await_path, pipe};
use rmpv::Value;
use rns_identity::destination::AllowPolicy;
use rns_link::link::ResourceStrategy;
use rns_runtime::destination_runtime::{DestinationRuntimeOptions, RegisteredDestination};
use rns_runtime::link_manager::{DestinationAnnounceOptions, RequestOutcome};
use std::path::Path;
use std::time::Duration;

fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
}

fn store_message(node: &Arc<Mutex<PropagationNode>>, index: usize) -> PropagationTransientId {
    let mut data = vec![0xDD; 16];
    data.extend_from_slice(format!("peer state test message {index}").as_bytes());
    data.resize(160, 0x5A);
    let mut stamped = data.clone();
    stamped.extend_from_slice(&[0; 32]);
    let blob = ValidatedOpaquePropagationBlob::validate(stamped.into(), 0.0).unwrap();
    let (transient_id, value) = (blob.transient_id(), blob.stamp_value());
    assert!(
        node.lock()
            .unwrap()
            .accept_stamped_propagated_blob(&data, &[0; 32], value)
    );
    transient_id
}

fn open_node(dir: &Path) -> Arc<Mutex<PropagationNode>> {
    let config = PropagationNodeConfig {
        min_stamp_cost: 0.0,
        ..PropagationNodeConfig::default()
    };
    Arc::new(Mutex::new(
        PropagationNode::with_storage(config, [0xAA; 16], dir.join("store")).unwrap(),
    ))
}

fn open_peering(
    node: &Arc<Mutex<PropagationNode>>,
    router: &mut LxmRouter,
    transport_tx: mpsc::Sender<TransportMessage>,
) -> PropagationPeering {
    PropagationPeering::open(
        PeerSyncContext {
            transport_tx,
            identity: Identity::new(),
            propagation_node: node.clone(),
        },
        router,
        now(),
    )
    .unwrap()
}

/// A peer ready to sync: heard, stamp costs known, no peering cost.
fn ready_peer(hash: [u8; 16]) -> LxmPeer {
    let mut peer = LxmPeer::new(hash);
    peer.alive = true;
    peer.last_heard = now();
    peer.stamp_cost = Some(0.0);
    peer.stamp_cost_flexibility = Some(0.0);
    peer.peering_cost = 0.0;
    peer
}

struct Fixture {
    node: Arc<Mutex<PropagationNode>>,
    router: LxmRouter,
    peering: PropagationPeering,
    ids: Vec<PropagationTransientId>,
    transport: mpsc::Receiver<TransportMessage>,
}

impl Fixture {
    /// A node storing `entries` messages, every one handled by `peers`, committed.
    async fn committed(dir: &Path, entries: usize, peers: &[[u8; 16]]) -> Self {
        let node = open_node(dir);
        let ids = (0..entries)
            .map(|i| store_message(&node, i))
            .collect::<Vec<_>>();
        let (tx, transport) = mpsc::channel(4096);
        let mut router = LxmRouter::new(RouterConfig::default());
        let peering = open_peering(&node, &mut router, tx);
        let mut fixture = Self {
            node,
            router,
            peering,
            ids,
            transport,
        };
        for hash in peers {
            let mut peer = LxmPeer::new(*hash);
            peer.heard();
            for id in &fixture.ids {
                peer.add_handled_message(id);
            }
            fixture.router.peers.insert(*hash, peer);
        }
        fixture.peering.reconcile(&fixture.router);
        fixture
            .peering
            .journal
            .ids
            .extend(fixture.ids.iter().copied());
        if !fixture.peering.journal.is_empty() {
            fixture.commit().await;
        }
        fixture
    }

    /// Run the pending journal's commit to completion.
    async fn commit(&mut self) {
        self.peering.journal.urgent = true;
        self.finish_commit(now()).await;
    }

    async fn finish_commit(&mut self, at: f64) {
        self.peering.drive_commit(&mut self.router, at);
        let task = self.peering.commit.as_mut().expect("a commit started");
        (&mut task.task).await.unwrap();
        self.peering.drive_commit(&mut self.router, at);
        assert!(self.peering.commit.is_none());
        assert!(self.peering.journal.is_empty(), "the commit succeeded");
    }

    fn wal_bytes(dir: &Path) -> u64 {
        std::fs::metadata(dir.join("store").join("peers.db-wal")).map_or(0, |m| m.len())
    }

    fn assert_store_matches_peers(&self) {
        let stored = self
            .node
            .lock()
            .unwrap()
            .open_peer_store()
            .unwrap()
            .unwrap()
            .peers()
            .unwrap();
        assert_eq!(stored.len(), self.router.peers.len());
        for peer in stored {
            let live = &self.router.peers[&peer.destination_hash];
            assert_eq!(peer.handled_messages, live.handled_messages);
            assert_eq!(peer.unhandled_messages, live.unhandled_messages);
        }
    }

    /// Answer `HasPath` for `peer` and report whether a path request was sent.
    fn answer_paths(&mut self, peer: [u8; 16], has_path: bool) -> bool {
        let mut requested = false;
        while let Ok(message) = self.transport.try_recv() {
            match message {
                TransportMessage::Rpc {
                    query: TransportQuery::HasPath { dest },
                    response_tx,
                } if dest == peer => {
                    let _ = response_tx.send(TransportQueryResponse::BoolResult(has_path));
                }
                TransportMessage::RequestPath { destination_hash } if destination_hash == peer => {
                    requested = true;
                }
                TransportMessage::SendLinkRequest { .. } => panic!("link opened without a path"),
                _ => {}
            }
        }
        requested
    }
}

/// A new message on a backbone changes every peer, but only its own row is
/// written: not each peer's full set.
#[tokio::test]
async fn a_new_message_commits_one_row_not_every_peer_set() {
    let temp = tempfile::tempdir().unwrap();
    let peers = (1..=8).map(|i| [i; 16]).collect::<Vec<_>>();
    let mut f = Fixture::committed(temp.path(), 500, &peers).await;
    let full_sets = peers.len() * f.ids.len() * 32;
    let wal_before = Fixture::wal_bytes(temp.path());

    let new_id = store_message(&f.node, f.ids.len());
    f.peering.on_message_stored(new_id, None);
    f.peering.flush_distribution(&mut f.router);
    assert_eq!(f.peering.journal.ids, HashSet::from([new_id]));

    let last = f.peering.last_commit;
    f.peering
        .drive_commit(&mut f.router, last + PEER_STATE_COMMIT_INTERVAL - 1.0);
    assert!(f.peering.commit.is_none(), "changes wait for the interval");
    f.finish_commit(last + PEER_STATE_COMMIT_INTERVAL).await;

    let written = Fixture::wal_bytes(temp.path()) - wal_before;
    assert!(
        written < (full_sets / 10) as u64,
        "one new message wrote {written} bytes; the peer sets hold {full_sets}"
    );
    f.assert_store_matches_peers();
}

#[tokio::test]
async fn an_idle_node_writes_no_peer_state() {
    let temp = tempfile::tempdir().unwrap();
    let mut f = Fixture::committed(temp.path(), 20, &[[1; 16], [2; 16]]).await;
    let wal_before = Fixture::wal_bytes(temp.path());
    let last = f.peering.last_commit;
    f.peering.sync_pass(&mut f.router, last + 30.0);
    f.peering.journal.peers.clear();
    f.peering
        .drive_commit(&mut f.router, last + 3.0 * PEER_STATE_COMMIT_INTERVAL);
    assert!(f.peering.commit.is_none());
    assert_eq!(Fixture::wal_bytes(temp.path()), wal_before);
}

/// Every way peering changes a peer's sets reaches `peers.db`, and a
/// restart loads them back.
#[tokio::test]
async fn committed_peer_state_matches_the_live_peers_and_reloads() {
    let temp = tempfile::tempdir().unwrap();
    let (a, b, c) = ([1; 16], [2; 16], [3; 16]);
    let mut f = Fixture::committed(temp.path(), 10, &[a, b, c]).await;

    // A message from `a` is handled by it and queued for the others.
    let from_a = store_message(&f.node, 100);
    let from_client = store_message(&f.node, 101);
    f.peering
        .on_peer_messages_validated(&mut f.router, a, &[(from_a, 160)]);
    f.peering.on_message_stored(from_a, Some(a));
    f.peering.on_message_stored(from_client, None);
    f.peering.flush_distribution(&mut f.router);
    assert_eq!(f.router.peers[&a].incoming, 1);
    // A sync to `b` hands over one message and drops another.
    let peer = f.router.peers.get_mut(&b).unwrap();
    peer.add_handled_message(&from_client);
    peer.remove_unhandled_message(&from_a);
    f.peering.journal.peers.insert(b);
    f.peering.journal.ids.extend([from_client, from_a]);
    // A handled ID whose message is not in the store is swept.
    let gone = [0xEE; 32];
    f.router
        .peers
        .get_mut(&c)
        .unwrap()
        .add_handled_message(&gone);
    f.peering.journal.ids.insert(gone);
    f.commit().await;
    assert!(!f.router.peers[&c].has_handled(&gone));

    // A peer the router dropped, by rotation say, is deleted at once.
    f.router.remove_peer(&c);
    f.peering
        .poll(&mut f.router, &MediumSnapshot::default(), now());
    assert!(f.peering.commit.is_some(), "a removal commits at once");
    let task = f.peering.commit.as_mut().unwrap();
    (&mut task.task).await.unwrap();
    f.peering.drive_commit(&mut f.router, f.peering.last_commit);

    assert!(f.router.peers[&a].has_handled(&from_a));
    assert!(f.router.peers[&a].unhandled_messages.contains(&from_client));
    assert!(f.router.peers[&b].has_handled(&from_client));
    assert!(f.router.peers[&b].has_handled(&f.ids[0]));
    f.assert_store_matches_peers();

    let live = f
        .router
        .peers
        .iter()
        .map(|(hash, peer)| {
            let sets = (
                peer.handled_messages.clone(),
                peer.unhandled_messages.clone(),
            );
            (*hash, sets)
        })
        .collect::<HashMap<_, _>>();
    drop(f);
    let node = open_node(temp.path());
    let mut router = LxmRouter::new(RouterConfig::default());
    let (tx, _rx) = mpsc::channel(64);
    let peering = open_peering(&node, &mut router, tx);
    assert_eq!(router.peers.len(), 2);
    for (hash, (handled, unhandled)) in &live {
        assert_eq!(&router.peers[hash].handled_messages, handled);
        assert!(router.peers[hash].unhandled_messages.is_superset(unhandled));
    }
    assert_eq!(peering.identity_deadlines.len(), 2);
}

#[tokio::test]
async fn exit_commits_what_is_pending() {
    let temp = tempfile::tempdir().unwrap();
    let mut f = Fixture::committed(temp.path(), 5, &[[1; 16], [2; 16]]).await;
    let new_id = store_message(&f.node, 50);
    f.peering.on_message_stored(new_id, None);
    f.peering.save_at_exit(&mut f.router, now()).await;
    assert!(f.peering.journal.is_empty());
    assert!(
        f.router.peers[&[1; 16]]
            .unhandled_messages
            .contains(&new_id)
    );
    f.assert_store_matches_peers();
}

/// A failed commit, urgent or not, waits for the next interval.
#[tokio::test]
async fn a_failed_commit_waits_for_the_next_interval() {
    let temp = tempfile::tempdir().unwrap();
    let mut f = Fixture::committed(temp.path(), 3, &[[1; 16]]).await;
    let store = f.peering.store.take().unwrap();
    let (tx, result) = oneshot::channel();
    tx.send((store, Err(PeerStoreError::Operation("disk full".into()))))
        .ok()
        .unwrap();
    f.peering.commit = Some(CommitTask {
        result,
        task: tokio::spawn(async {}),
        journal: PeerJournal {
            peers: HashSet::from([[1; 16]]),
            urgent: true,
            ..PeerJournal::default()
        },
    });
    let at = f.peering.last_commit + 1.0;
    f.peering.drive_commit(&mut f.router, at);
    assert!(f.peering.commit.is_none(), "no immediate retry");
    assert!(f.peering.journal.peers.contains(&[1; 16]) && !f.peering.journal.urgent);
    assert!(f.peering.store.is_some());

    // With no store to reopen, an urgent change also waits.
    f.peering.store = None;
    f.peering.node = Arc::new(Mutex::new(PropagationNode::new(
        PropagationNodeConfig::default(),
        [0xAA; 16],
    )));
    f.peering.journal.urgent = true;
    f.peering.drive_commit(&mut f.router, at + 1.0);
    assert!(f.peering.commit.is_none() && !f.peering.journal.urgent);
    assert_eq!(f.peering.last_commit, at + 1.0);
}

/// A quiet node still drops messages that left the store, and a commit
/// applies queued distribution first.
#[tokio::test]
async fn the_interval_sweeps_departed_messages_and_flushes_distribution() {
    let temp = tempfile::tempdir().unwrap();
    let mut f = Fixture::committed(temp.path(), 3, &[[1; 16]]).await;
    let departed = [0xEE; 32];
    let peer = f.router.peers.get_mut(&[1; 16]).unwrap();
    peer.add_handled_message(&departed);
    let queued = f.ids[0];
    peer.handled_messages.remove(&queued);
    f.peering.tracked_ids.insert(departed);
    assert!(f.peering.journal.is_empty());
    f.peering.on_message_stored(queued, None);

    f.finish_commit(f.peering.last_commit + PEER_STATE_COMMIT_INTERVAL)
        .await;
    assert!(f.peering.distribution.is_empty());
    let peer = &f.router.peers[&[1; 16]];
    assert!(!peer.has_handled(&departed) && peer.unhandled_messages.contains(&queued));
    f.assert_store_matches_peers();
}

#[test]
fn a_peering_key_binds_the_peer_identity_before_ours() {
    let (remote, local) = ([0x21; 16], [0x43; 16]);
    let (key, value) = peering_key([0x65; 16], 1.0, remote, local).expect("cost-one key");
    assert!(value >= 1.0);
    let peering_id = [remote, local].concat();
    assert!(crate::stamper::validate_peering_key(&peering_id, &key, 1.0));
}

/// A key below the peer's quantized peering cost is dropped, and the sync
/// waits for a new one; a key the peer would accept is kept.
#[tokio::test]
async fn a_peering_key_short_of_the_cost_is_dropped_before_a_sync() {
    let temp = tempfile::tempdir().unwrap();
    let mut f = Fixture::committed(temp.path(), 0, &[]).await;
    let peer_hash = [0x78; 16];
    let mut peer = ready_peer(peer_hash);
    peer.stamp_cost = Some(22.5);
    peer.stamp_cost_flexibility = Some(3.0);
    peer.peering_cost = 23.2;
    peer.peering_key = Some(([0x5A; 32], 23.19921875));
    assert!(peer.peering_key_ready(), "23.2 validates at 5939/256");
    peer.peering_key = Some(([0x5A; 32], 23.1953125));
    f.router.peers.insert(peer_hash, peer);

    f.peering.request_sync(&mut f.router, peer_hash, now());
    assert_eq!(f.router.peers[&peer_hash].peering_key, None);
    assert!(f.peering.journal.peers.contains(&peer_hash));
    assert!(!f.peering.path_checks.contains_key(&peer_hash));
}

/// Python `LXMPeer.sync()`: with no path a sync requests one and waits
/// `PATH_REQUEST_GRACE`; a path still missing defers the sync without a Link.
#[tokio::test]
async fn a_sync_without_a_path_requests_one_and_backs_off_without_a_link() {
    let temp = tempfile::tempdir().unwrap();
    let mut f = Fixture::committed(temp.path(), 0, &[]).await;
    let peer_hash = [0x77; 16];
    let mut peer = ready_peer(peer_hash);
    peer.add_unhandled_message(&[0x31; 32]);
    f.router.peers.insert(peer_hash, peer);
    let medium = MediumSnapshot::default();

    let at = now();
    f.peering.request_sync(&mut f.router, peer_hash, at);
    assert!(!f.answer_paths(peer_hash, false));
    f.peering.drive_path_checks(&mut f.router, &medium, at);
    assert!(f.answer_paths(peer_hash, false), "a path request is sent");
    f.peering
        .drive_path_checks(&mut f.router, &medium, at + 1.0);
    assert!(
        f.peering.path_checks.contains_key(&peer_hash),
        "within the grace"
    );
    let after_grace = at + PATH_REQUEST_GRACE;
    f.peering
        .drive_path_checks(&mut f.router, &medium, after_grace);
    f.answer_paths(peer_hash, false);
    f.peering
        .drive_path_checks(&mut f.router, &medium, after_grace);
    assert!(f.peering.syncs.is_empty() && f.peering.path_checks.is_empty());
    let peer = &f.router.peers[&peer_hash];
    assert!(!peer.alive);
    assert_eq!(peer.sync_backoff, SYNC_BACKOFF_STEP as f64);
    assert!(!f.answer_paths(peer_hash, false));
}

/// `propagation_resource_concluded()` peers with an unpeered sender whose
/// recalled announce shows an enabled node, by the path's hops
/// (`Transport.hops_to`), never the recalled announce's.
#[tokio::test]
async fn an_incoming_sync_autopeers_by_the_path_hops() {
    let app_data = crate::handlers::get_propagation_node_app_data(
        &PropagationNodeAnnounceData::new(true, 256, 10240, 16.0, 3.0, 18.0),
    );
    // (hops of the path, hops of the recalled announce and whether known, peered)
    let cases = [
        (rns_transport::constants::PATHFINDER_M, 0, false, false),
        (rns_transport::constants::PATHFINDER_M, 1, true, false),
        (2, 0, false, true),
        (2, 9, true, true),
    ];
    for (path_hops, announce_hops, hops_known, peered) in cases {
        let temp = tempfile::tempdir().unwrap();
        let mut f = Fixture::committed(temp.path(), 0, &[]).await;
        let node = Identity::new();
        let node_hash: [u8; 16] = [path_hops, announce_hops, u8::from(hops_known), 7]
            .repeat(4)
            .try_into()
            .unwrap();

        f.peering.on_peer_resource_concluded(&f.router, node_hash);
        f.peering.drain_autopeer_recalls(&mut f.router);
        assert!(f.router.peers.is_empty(), "nothing is answered yet");
        let mut asked = Vec::new();
        while let Ok(message) = f.transport.try_recv() {
            let TransportMessage::Rpc { query, response_tx } = message else {
                continue;
            };
            match query {
                TransportQuery::RecallDestination { dest } if dest == node_hash => {
                    let mut entry = rns_transport::messages::RecalledDestinationRpcEntry::default();
                    entry.dest_hash = node_hash;
                    entry.public_key = node.get_public_key();
                    entry.app_data = Some(app_data.clone());
                    entry.hops = announce_hops;
                    entry.hops_known = hops_known;
                    let _ =
                        response_tx.send(TransportQueryResponse::RecalledDestination(Some(entry)));
                    asked.push("recall");
                }
                TransportQuery::HopsTo { dest } if dest == node_hash => {
                    let _ =
                        response_tx.send(TransportQueryResponse::IntResult(i64::from(path_hops)));
                    asked.push("hops");
                }
                _ => {}
            }
        }
        assert_eq!(asked, ["recall", "hops"]);
        f.peering.drain_autopeer_recalls(&mut f.router);
        assert!(f.peering.autopeer_recalls.is_empty());
        assert_eq!(
            f.router.peers.contains_key(&node_hash),
            peered,
            "{path_hops} hops"
        );
        if peered {
            assert!(f.router.peers[&node_hash].autopeered);
            assert!(f.peering.identities.contains_key(&node_hash));
            assert!(f.peering.journal.urgent, "a new peer commits at once");
        }
    }
}

/// `received_announce`: autopeer peers an enabled node, a path response
/// does not, and a node announcing propagation off is unpeered.
#[tokio::test]
async fn announces_peer_and_unpeer() {
    let temp = tempfile::tempdir().unwrap();
    let mut f = Fixture::committed(temp.path(), 0, &[]).await;
    let node = Identity::new();
    let hash = [0x42; 16];
    let public_key = node.get_public_key();
    let announce = |enabled: bool, timebase: i64| {
        let mut data = PropagationNodeAnnounceData::new(enabled, 256, 10240, 16.0, 3.0, 18.0);
        data.timebase = timebase;
        crate::handlers::get_propagation_node_app_data(&data)
    };
    let on = announce(true, 100);
    let mut heard = PropagationAnnounce {
        destination_hash: hash,
        public_key: Some(&public_key),
        app_data: &on,
        hops: 1,
        is_path_response: true,
    };
    f.peering.on_propagation_announce(&mut f.router, heard);
    assert!(f.router.peers.is_empty(), "path responses do not autopeer");
    heard.is_path_response = false;
    f.peering.on_propagation_announce(&mut f.router, heard);
    assert!(f.router.peers.contains_key(&hash));
    assert!(f.peering.identities.contains_key(&hash));
    f.commit().await;

    let off = announce(false, 200);
    heard.app_data = &off;
    f.peering.on_propagation_announce(&mut f.router, heard);
    assert!(!f.router.peers.contains_key(&hash));
    assert!(f.peering.journal.removed.contains(&hash) && f.peering.journal.urgent);
}

/// `enable_propagation()`: a loaded peer whose identity is not recalled
/// within its path wait is dropped; a static one starts over, empty.
#[tokio::test]
async fn loaded_peers_without_an_identity_are_dropped_and_static_ones_restart() {
    let temp = tempfile::tempdir().unwrap();
    let (plain, fixed) = ([5; 16], [6; 16]);
    drop(Fixture::committed(temp.path(), 2, &[plain, fixed]).await);

    let node = open_node(temp.path());
    let mut router = LxmRouter::new(RouterConfig::default());
    router.static_peers.push(fixed);
    let (tx, mut rx) = mpsc::channel(64);
    let mut peering = open_peering(&node, &mut router, tx);
    assert!(router.peers[&fixed].is_static && !router.peers[&fixed].handled_messages.is_empty());
    let medium = MediumSnapshot::default();
    let at = now();
    peering.poll(&mut router, &medium, at);
    let mut asked = HashSet::new();
    while let Ok(message) = rx.try_recv() {
        match message {
            TransportMessage::RequestPath { destination_hash } => {
                asked.insert(destination_hash);
            }
            TransportMessage::Rpc {
                query: TransportQuery::RecallDestination { .. },
                response_tx,
            } => {
                let _ = response_tx.send(TransportQueryResponse::RecalledDestination(None));
            }
            _ => {}
        }
    }
    assert_eq!(asked, HashSet::from([plain, fixed]));
    peering.poll(&mut router, &medium, at + PEER_LOAD_STATIC_PATH_WAIT);
    assert!(!router.peers.contains_key(&plain));
    assert!(router.peers[&fixed].is_static && router.peers[&fixed].handled_messages.is_empty());
    let committing = &peering.commit.as_ref().expect("committed at once").journal;
    assert!(committing.removed.contains(&plain) && committing.peers.contains(&fixed));
}

/// A stored message reaches a peer through the job passes alone: the
/// distribution flush, the sync pass, the path check and a sync over a real
/// Link, after which the peer has handled it.
#[tokio::test]
async fn a_stored_message_syncs_to_a_peer_through_the_job_passes() {
    let (client_tx, hub_tx, tasks) = pipe().await;
    let mut hub = RegisteredDestination::register(
        hub_tx.clone(),
        Identity::new(),
        "lxmf.propagation",
        DestinationRuntimeOptions {
            resource_strategy: ResourceStrategy::AcceptAll,
            ..DestinationRuntimeOptions::default()
        },
    )
    .await
    .unwrap();
    hub.handle
        .register_request_handler(
            crate::constants::OFFER_REQUEST_PATH,
            AllowPolicy::AllowAll,
            vec![],
            false,
            |_| RequestOutcome::ReplyValue(crate::encode_value(&Value::Boolean(true))),
        )
        .await
        .unwrap();
    hub.handle
        .announce(DestinationAnnounceOptions::default())
        .await
        .unwrap();
    let peer_hash = hub.handle.destination_hash();
    await_path(&client_tx, peer_hash).await;

    let temp = tempfile::tempdir().unwrap();
    let node = open_node(temp.path());
    let mut router = LxmRouter::new(RouterConfig::default());
    router.peers.insert(peer_hash, ready_peer(peer_hash));
    let mut peering = open_peering(&node, &mut router, client_tx.clone());
    let id = store_message(&node, 1);
    peering.on_message_stored(id, None);

    let medium = MediumSnapshot::default();
    let mut at = now();
    for _ in 0..JOB_PEERSYNC_INTERVAL {
        at += PROCESSING_INTERVAL as f64;
        peering.tick(&mut router, &medium, at);
    }
    assert!(router.peers[&peer_hash].unhandled_messages.contains(&id));
    assert!(
        peering.is_syncing(&peer_hash),
        "the sync pass chose the peer"
    );
    let completion = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            peering.poll(&mut router, &medium, at);
            if let Ok(completion) = hub.events.resource_completions.try_recv() {
                return completion;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the peer received the batch");
    let batch = crate::read_value(&mut completion.data.as_slice()).unwrap();
    assert_eq!(batch.as_array().unwrap()[1].as_array().unwrap().len(), 1);
    tokio::time::timeout(Duration::from_secs(30), async {
        while peering.active_syncs() > 0 {
            peering.poll(&mut router, &medium, at);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the sync concluded");
    let peer = &router.peers[&peer_hash];
    assert!(peer.has_handled(&id) && peer.unhandled_message_count() == 0);
    assert_eq!((peer.offered, peer.outgoing), (1, 1));
    assert_eq!(peer.state, PeerState::Idle);

    peering.save_at_exit(&mut router, at).await;
    let stored = node.lock().unwrap().load_peer_state().unwrap();
    assert!(stored[0].has_handled(&id));
    hub.close().await.unwrap();
    for task in tasks {
        task.abort();
    }
}
