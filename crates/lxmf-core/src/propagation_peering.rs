//! Propagation-node peering, the peer half of Python `LXMRouter.jobs()`.
//!
//! [`PropagationPeering`] runs what a propagation node does for its peers:
//! the distribution queue (`flush_peer_distribution_queue`), the sync pass
//! (`sync_peers`), `LXMPeer.sync()`'s backoff, stamp-cost, peering-key and
//! path checks, one [`PeerSync`] per peer, peering from announces and incoming
//! syncs (`peer()`, autopeer), `unpeer`, and loading peers at start
//! (`enable_propagation`). The embedder owns the [`LxmRouter`], whose peer
//! table this reads and changes, and calls in as Python's callbacks fire.
//!
//! Python writes peer state only at exit. Here changes go to `peers.db` in
//! the store root every [`PEER_STATE_COMMIT_INTERVAL`], new and removed peers
//! and peering keys at once, on a blocking worker.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use rns_identity::identity::Identity;
use rns_transport::messages::{TransportMessage, TransportQuery, TransportQueryResponse};
use tokio::sync::{mpsc, oneshot};

use crate::constants::{
    JOB_PEERINGEST_INTERVAL, JOB_PEERSYNC_INTERVAL, PATH_REQUEST_GRACE, PN_STAMP_THROTTLE,
    PROCESSING_INTERVAL, PeerState, SYNC_BACKOFF_STEP, SyncStrategy,
};
use crate::handlers::parse_pn_announce_data;
use crate::peer::{LxmPeer, OutboundOfferPolicy};
use crate::peer_store::{PeerStore, PeerStoreBatch, PeerStoreError};
use crate::propagation::hex_encode;
use crate::propagation_node::PropagationNode;
use crate::propagation_sync::{
    PeerSync, PeerSyncContext, PeerSyncEvent, PeerSyncHandle, PeerSyncTerminalState,
};
use crate::router::{AutopeerCandidate, LxmRouter, MediumSnapshot};
use crate::types::PropagationTransientId;

/// `RNS.Transport.await_path` timeouts Python `enable_propagation()` gives a
/// loaded peer: 2.5 s, plus 5 s first for a static peer never heard.
pub const PEER_LOAD_PATH_WAIT: f64 = 2.5;
pub const PEER_LOAD_STATIC_PATH_WAIT: f64 = 7.5;
/// Peer-state changes are committed to `peers.db` at this cadence, coalescing
/// a row's changes; on load, store entries newer than the last commit are
/// queued for each peer again.
pub const PEER_STATE_COMMIT_INTERVAL: f64 = 300.0;

/// A propagation-node announce as `PropagationAnnounceHandler.received_announce` reads it.
#[derive(Debug, Clone, Copy)]
pub struct PropagationAnnounce<'a> {
    pub destination_hash: [u8; 16],
    pub public_key: Option<&'a [u8; 64]>,
    pub app_data: &'a [u8],
    pub hops: u8,
    pub is_path_response: bool,
}

/// Peer-state changes not yet committed to `peers.db`.
#[derive(Debug, Default)]
struct PeerJournal {
    /// Peers whose record changed.
    peers: HashSet<[u8; 16]>,
    /// Transient IDs whose handled or queued peers changed.
    ids: HashSet<PropagationTransientId>,
    /// Peers removed, applied before the rest.
    removed: HashSet<[u8; 16]>,
    /// Commit without waiting for the interval.
    urgent: bool,
}

impl PeerJournal {
    fn is_empty(&self) -> bool {
        self.peers.is_empty() && self.ids.is_empty() && self.removed.is_empty()
    }

    /// Fold an uncommitted journal back in. Row contents come from the live
    /// peers at the next commit, so only what changed needs keeping.
    fn restore(&mut self, earlier: PeerJournal) {
        self.peers.extend(earlier.peers);
        self.ids.extend(earlier.ids);
        self.removed.extend(earlier.removed);
        self.urgent |= earlier.urgent;
    }
}

type CommitResult = (PeerStore, Result<(), PeerStoreError>);

struct CommitTask {
    result: oneshot::Receiver<CommitResult>,
    task: tokio::task::JoinHandle<()>,
    journal: PeerJournal,
}

#[derive(Debug)]
struct PathCheck {
    response: Option<oneshot::Receiver<TransportQueryResponse>>,
    grace_until: Option<f64>,
}

/// What `propagation_resource_concluded` reads before autopeering with an
/// unpeered sender: `Identity.recall_app_data` and `Transport.hops_to`.
#[derive(Debug)]
struct AutopeerRecall {
    recalled: oneshot::Receiver<TransportQueryResponse>,
    hops: oneshot::Receiver<TransportQueryResponse>,
}

#[derive(Debug)]
struct KeyResult {
    peer_hash: [u8; 16],
    peering_cost: f64,
    peering_key: Option<([u8; 32], f64)>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct OfferConstraints {
    transfer_limit: Option<f64>,
    sync_limit: Option<f64>,
    stamp_cost: Option<f64>,
    stamp_flexibility: Option<f64>,
    peering_cost: f64,
}

impl From<&LxmPeer> for OfferConstraints {
    fn from(peer: &LxmPeer) -> Self {
        Self {
            transfer_limit: peer.propagation_transfer_limit,
            sync_limit: peer.propagation_sync_limit,
            stamp_cost: peer.stamp_cost,
            stamp_flexibility: peer.stamp_cost_flexibility,
            peering_cost: peer.peering_cost,
        }
    }
}

/// A propagation node's peering over a shared [`PropagationNode`].
pub struct PropagationPeering {
    transport_tx: mpsc::Sender<TransportMessage>,
    identity: Identity,
    node: Arc<Mutex<PropagationNode>>,
    /// Outbound syncs in progress, one per peer, as Python runs one `LXMPeer` link per peer.
    syncs: HashMap<[u8; 16], PeerSyncHandle>,
    /// Peers whose sync waits on a path check (`LXMPeer.sync()`'s path gate).
    path_checks: HashMap<[u8; 16], PathCheck>,
    /// Peers' identity hashes, as `RNS.Identity.recall` answers for Python.
    identities: HashMap<[u8; 16], [u8; 16]>,
    identity_recalls: HashMap<[u8; 16], oneshot::Receiver<TransportQueryResponse>>,
    /// Loaded peers whose identity must resolve within a path wait, and the
    /// deadline once the wait has started.
    identity_deadlines: HashMap<[u8; 16], (f64, Option<f64>)>,
    autopeer_recalls: HashMap<[u8; 16], AutopeerRecall>,
    key_jobs: HashSet<[u8; 16]>,
    key_results_tx: mpsc::UnboundedSender<KeyResult>,
    key_results: mpsc::UnboundedReceiver<KeyResult>,
    journal: PeerJournal,
    /// Transient IDs that may have a `peers.db` row, swept when they leave the store.
    tracked_ids: HashSet<PropagationTransientId>,
    /// Away on the commit worker while a commit runs.
    store: Option<PeerStore>,
    commit: Option<CommitTask>,
    last_commit: f64,
    /// Python `peer_distribution_queue`: stored IDs and the peer they came from.
    distribution: Vec<(PropagationTransientId, Option<[u8; 16]>)>,
    jobs_count: u64,
    last_jobs: f64,
    /// The router's peers as last seen, to follow peers added or removed outside.
    known_peers: HashSet<[u8; 16]>,
}

impl PropagationPeering {
    /// Load the stored peers into `router` and take over their state, as
    /// Python `enable_propagation()` rebuilds them, without the `max_peers`
    /// cap. Peers in `router.static_peers` are static. A loaded peer whose
    /// identity does not resolve within a short path wait is dropped.
    /// `context.identity` signs the sync Links and names the peering keys.
    pub fn open(
        context: PeerSyncContext,
        router: &mut LxmRouter,
        now: f64,
    ) -> Result<Self, PeerStoreError> {
        let (store, loaded) = {
            let node = context
                .propagation_node
                .lock()
                .map_err(|_| PeerStoreError::Operation("propagation node lock poisoned".into()))?;
            (node.open_peer_store().transpose()?, node.load_peer_state()?)
        };
        let (key_results_tx, key_results) = mpsc::unbounded_channel();
        let mut peering = Self {
            transport_tx: context.transport_tx,
            identity: context.identity,
            node: context.propagation_node,
            syncs: HashMap::new(),
            path_checks: HashMap::new(),
            identities: HashMap::new(),
            identity_recalls: HashMap::new(),
            identity_deadlines: HashMap::new(),
            autopeer_recalls: HashMap::new(),
            key_jobs: HashSet::new(),
            key_results_tx,
            key_results,
            journal: PeerJournal::default(),
            tracked_ids: HashSet::new(),
            store,
            commit: None,
            last_commit: now,
            distribution: Vec::new(),
            jobs_count: 0,
            last_jobs: 0.0,
            known_peers: HashSet::new(),
        };
        for mut peer in loaded {
            peer.is_static = router.static_peers.contains(&peer.destination_hash);
            peering.tracked_ids.extend(
                peer.handled_messages
                    .iter()
                    .chain(&peer.unhandled_messages)
                    .copied(),
            );
            let wait = if peer.is_static && peer.last_heard == 0.0 {
                PEER_LOAD_STATIC_PATH_WAIT
            } else {
                PEER_LOAD_PATH_WAIT
            };
            peering
                .identity_deadlines
                .insert(peer.destination_hash, (wait, None));
            peering.known_peers.insert(peer.destination_hash);
            router.peers.insert(peer.destination_hash, peer);
        }
        if peering.identity.get_signing_key().is_none() {
            tracing::error!(
                "local identity has no signing key; outbound peer sync cannot identify"
            );
        }
        Ok(peering)
    }

    /// Python `enable_propagation()` activates each static peer, asking for
    /// the path of one never heard. A peer no longer listed stops being static.
    pub fn set_static_peers(&mut self, router: &mut LxmRouter, peers: &[[u8; 16]]) {
        for (hash, peer) in router.peers.iter_mut() {
            if peer.is_static && !peers.contains(hash) {
                peer.is_static = false;
                self.journal.peers.insert(*hash);
            }
        }
        router.static_peers.retain(|hash| peers.contains(hash));
        for hash in peers {
            if !router.static_peers.contains(hash) {
                router.static_peers.push(*hash);
            }
            let peer = router
                .peers
                .entry(*hash)
                .or_insert_with(|| LxmPeer::new(*hash));
            if !peer.is_static {
                peer.is_static = true;
                self.journal.peers.insert(*hash);
            }
            if peer.last_heard == 0.0 {
                self.request_path(*hash, "static peer");
            }
        }
        self.reconcile(router);
    }

    /// An identity Reticulum reported; kept for the router's peers only.
    pub fn learn_identity(
        &mut self,
        router: &LxmRouter,
        destination_hash: &[u8; 16],
        public_key: &[u8; 64],
    ) {
        self.reconcile(router);
        self.remember_identity(destination_hash, public_key);
    }

    fn remember_identity(&mut self, destination_hash: &[u8; 16], public_key: &[u8; 64]) {
        if self.known_peers.contains(destination_hash) {
            self.identities.insert(
                *destination_hash,
                rns_crypto::sha::truncated_hash(public_key),
            );
        }
    }

    /// The peering half of `PropagationAnnounceHandler.received_announce`:
    /// a static peer takes a newer policy, autopeer peers an enabled node in
    /// range, and a node that turned propagation off is unpeered.
    pub fn on_propagation_announce(
        &mut self,
        router: &mut LxmRouter,
        announce: PropagationAnnounce,
    ) {
        self.reconcile(router);
        let Some(pn) = parse_pn_announce_data(announce.app_data) else {
            return;
        };
        let hash = announce.destination_hash;
        let is_static = router.static_peers.contains(&hash);
        let previous = router.peers.get(&hash).map(OfferConstraints::from);
        let static_observation = is_static
            && (!announce.is_path_response
                || router
                    .peers
                    .get(&hash)
                    .is_some_and(|peer| !peer.stamp_costs_known()));
        let autopeer_observation =
            !is_static && router.config.autopeer && !announce.is_path_response;
        let mut changed = false;
        let mut removed = false;
        if static_observation || (autopeer_observation && pn.node_state) {
            let had_peer = router.peers.contains_key(&hash);
            changed = router.autopeer(AutopeerCandidate {
                destination_hash: hash,
                timebase: pn.timebase as f64,
                transfer_limit: Some(pn.transfer_limit.as_f64().trunc()),
                sync_limit: Some(pn.sync_limit.as_f64().trunc()),
                stamp_cost: Some(pn.stamp_cost),
                stamp_flexibility: Some(pn.stamp_flex),
                peering_cost: Some(pn.peering_cost),
                hops: Some(announce.hops),
                metadata: Some(pn.peer_metadata()),
            });
            removed = had_peer && !router.peers.contains_key(&hash);
        } else if autopeer_observation
            && !pn.node_state
            && router
                .peers
                .get(&hash)
                .is_some_and(|peer| !peer.is_static && pn.timebase as f64 >= peer.peering_timebase)
        {
            router.remove_peer(&hash);
            removed = true;
        }
        if removed {
            self.forget(&hash);
        } else if changed {
            let constraints_changed = previous.is_some_and(|previous| {
                router.peers.get(&hash).map(OfferConstraints::from) != Some(previous)
            });
            if constraints_changed
                && self.cancel_sync(&hash)
                && let Some(peer) = router.peers.get_mut(&hash)
            {
                peer.link_closed();
            }
            if router.peers.contains_key(&hash) {
                self.journal.peers.insert(hash);
            }
        }
        self.reconcile(router);
        if let Some(public_key) = announce.public_key {
            self.remember_identity(&hash, public_key);
        }
    }

    /// Python `enqueue_peer_distribution`: a message newly stored, from the
    /// peer it came from if any, to be queued for every other peer.
    pub fn on_message_stored(
        &mut self,
        transient_id: PropagationTransientId,
        from_peer: Option<[u8; 16]>,
    ) {
        self.distribution.push((transient_id, from_peer));
    }

    /// Python `propagation_resource_concluded()` autopeers an identified,
    /// unpeered sender from its recalled propagation node announce. `remote`
    /// is the sender's propagation destination.
    pub fn on_peer_resource_concluded(&mut self, router: &LxmRouter, remote: [u8; 16]) {
        if !router.config.autopeer
            || router.peers.contains_key(&remote)
            || self.autopeer_recalls.contains_key(&remote)
        {
            return;
        }
        let (recalled_tx, recalled) = oneshot::channel();
        let (hops_tx, hops) = oneshot::channel();
        let asked = self
            .transport_tx
            .try_send(TransportMessage::Rpc {
                query: TransportQuery::RecallDestination { dest: remote },
                response_tx: recalled_tx,
            })
            .is_ok()
            && self
                .transport_tx
                .try_send(TransportMessage::Rpc {
                    query: TransportQuery::HopsTo { dest: remote },
                    response_tx: hops_tx,
                })
                .is_ok();
        if asked {
            self.autopeer_recalls
                .insert(remote, AutopeerRecall { recalled, hops });
        }
    }

    /// The validated messages of an identified sender's transfer, duplicates
    /// included, with their sizes: a peer has handled them, and its incoming
    /// counters grow; an unpeered sender's go to the router's.
    pub fn on_peer_messages_validated(
        &mut self,
        router: &mut LxmRouter,
        remote: [u8; 16],
        validated: &[(PropagationTransientId, u64)],
    ) {
        if validated.is_empty() {
            return;
        }
        let count = validated.len() as u64;
        let bytes = validated.iter().map(|(_, bytes)| *bytes).sum::<u64>();
        if let Some(peer) = router.peers.get_mut(&remote) {
            peer.incoming = peer.incoming.saturating_add(count);
            peer.rx_bytes = peer.rx_bytes.saturating_add(bytes);
            peer.heard();
            for (transient_id, _) in validated {
                peer.add_handled_message(transient_id);
                self.journal.ids.insert(*transient_id);
            }
            self.journal.peers.insert(remote);
        } else {
            router.unpeered_propagation_incoming =
                router.unpeered_propagation_incoming.saturating_add(count);
            router.unpeered_propagation_rx_bytes =
                router.unpeered_propagation_rx_bytes.saturating_add(bytes);
        }
    }

    /// Python `peer_sync_request`: sync a peer now, within its backoff.
    pub fn request_sync(&mut self, router: &mut LxmRouter, peer_hash: [u8; 16], now: f64) {
        self.reconcile(router);
        self.attempt_sync(router, peer_hash, now);
    }

    /// Python `peer_unpeer_request`: break a peering, without changing the
    /// configured static peers.
    pub fn unpeer(&mut self, router: &mut LxmRouter, peer_hash: &[u8; 16]) {
        router.remove_peer(peer_hash);
        self.forget(peer_hash);
        self.reconcile(router);
    }

    /// Advance syncs, path checks, identity and autopeer recalls, peering-key
    /// results and the `peers.db` commit. Call it often; it does no job pass.
    pub fn poll(&mut self, router: &mut LxmRouter, medium: &MediumSnapshot, now: f64) {
        self.reconcile(router);
        self.drain_identity_recalls();
        self.drain_key_results(router, now);
        self.drain_autopeer_recalls(router);
        self.drive_identity_resolution(router, now);
        self.drive_path_checks(router, medium, now);
        self.drive_syncs(router, now);
        self.reconcile(router);
        self.drive_commit(router, now);
    }

    /// The peer jobs of Python `LXMRouter.jobs()`, counted in 4 s passes:
    /// flush the distribution queue every `JOB_PEERINGEST_INTERVAL` and run
    /// `sync_peers` every `JOB_PEERSYNC_INTERVAL`. Then [`Self::poll`].
    pub fn tick(&mut self, router: &mut LxmRouter, medium: &MediumSnapshot, now: f64) {
        self.reconcile(router);
        if now - self.last_jobs >= PROCESSING_INTERVAL as f64 * 0.9 {
            self.last_jobs = now;
            self.jobs_count += 1;
            if self.jobs_count.is_multiple_of(JOB_PEERINGEST_INTERVAL) {
                self.flush_distribution(router);
            }
            if self.jobs_count.is_multiple_of(JOB_PEERSYNC_INTERVAL) {
                self.sync_pass(router, now);
            }
        }
        self.poll(router, medium, now);
    }

    /// Python `exit_handler()` saves peer state at exit; here, what is not
    /// yet committed. Running syncs are stopped.
    pub async fn save_at_exit(&mut self, router: &mut LxmRouter, now: f64) {
        self.reconcile(router);
        for (_, sync) in self.syncs.drain() {
            sync.cancel();
        }
        self.drain_key_results(router, now);
        if let Some(CommitTask {
            result,
            task,
            journal,
        }) = self.commit.take()
        {
            let _ = task.await;
            match result.await {
                Ok((store, committed)) => {
                    self.store = Some(store);
                    if committed.is_err() {
                        self.journal.restore(journal);
                    }
                }
                Err(_) => {
                    self.journal.restore(journal);
                    self.store = self.reopen_store();
                }
            }
        }
        self.flush_distribution(router);
        if self.journal.is_empty() {
            return;
        }
        let Some(mut store) = self.store.take().or_else(|| self.reopen_store()) else {
            return;
        };
        let batch = self.take_batch(router, now).0;
        if let Err(error) = store.commit(batch) {
            tracing::warn!(%error, "peer state did not commit at shutdown");
        }
        self.store = Some(store);
    }

    /// Peers with a sync Link open or opening.
    pub fn active_syncs(&self) -> usize {
        self.syncs.len()
    }

    pub fn is_syncing(&self, peer_hash: &[u8; 16]) -> bool {
        self.syncs.contains_key(peer_hash) || self.path_checks.contains_key(peer_hash)
    }

    /// Follow peers the embedder or the router added or removed: a new peer
    /// is committed at once, so a crash cannot recreate it empty while it
    /// misses the messages stored meanwhile; a removed one is forgotten.
    fn reconcile(&mut self, router: &LxmRouter) {
        let departed = self
            .known_peers
            .iter()
            .filter(|hash| !router.peers.contains_key(*hash))
            .copied()
            .collect::<Vec<_>>();
        for hash in departed {
            self.forget(&hash);
        }
        for hash in router.peers.keys() {
            if self.known_peers.insert(*hash) {
                self.journal.peers.insert(*hash);
                self.journal.urgent = true;
            }
        }
        if self.identities.len() > self.known_peers.len() {
            let known = &self.known_peers;
            self.identities.retain(|hash, _| known.contains(hash));
        }
    }

    /// Cancel sync work for a peer the router no longer holds and delete its
    /// stored state, committed at once.
    fn forget(&mut self, peer_hash: &[u8; 16]) {
        self.cancel_sync(peer_hash);
        self.known_peers.remove(peer_hash);
        self.identity_deadlines.remove(peer_hash);
        self.journal.peers.remove(peer_hash);
        self.journal.removed.insert(*peer_hash);
        self.journal.urgent = true;
        if let Ok(mut node) = self.node.lock() {
            node.remove_session(peer_hash);
        }
    }

    fn cancel_sync(&mut self, peer_hash: &[u8; 16]) -> bool {
        self.path_checks.remove(peer_hash);
        match self.syncs.remove(peer_hash) {
            Some(sync) => {
                sync.cancel();
                true
            }
            None => false,
        }
    }

    fn request_path(&self, destination_hash: [u8; 16], reason: &str) {
        if let Err(error) = self
            .transport_tx
            .try_send(TransportMessage::RequestPath { destination_hash })
        {
            tracing::warn!(dest = %hex_encode(&destination_hash), %error, reason, "failed to queue path request");
        }
    }

    fn has_path_query(&self, dest: [u8; 16]) -> Option<oneshot::Receiver<TransportQueryResponse>> {
        let (response_tx, response) = oneshot::channel();
        self.transport_tx
            .try_send(TransportMessage::Rpc {
                query: TransportQuery::HasPath { dest },
                response_tx,
            })
            .is_ok()
            .then_some(response)
    }

    /// Ask Transport for a peer's identity, as Python calls `RNS.Identity.recall`.
    fn recall_identity(&mut self, destination_hash: [u8; 16]) {
        if self.identities.contains_key(&destination_hash)
            || self.identity_recalls.contains_key(&destination_hash)
        {
            return;
        }
        let (response_tx, response) = oneshot::channel();
        if self
            .transport_tx
            .try_send(TransportMessage::Rpc {
                query: TransportQuery::RecallDestination {
                    dest: destination_hash,
                },
                response_tx,
            })
            .is_ok()
        {
            self.identity_recalls.insert(destination_hash, response);
        }
    }

    fn drain_identity_recalls(&mut self) {
        let mut answered = Vec::new();
        for (hash, response) in &mut self.identity_recalls {
            match response.try_recv() {
                Ok(TransportQueryResponse::RecalledDestination(recalled)) => {
                    answered.push((*hash, recalled.map(|recalled| recalled.public_key)));
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
                _ => answered.push((*hash, None)),
            }
        }
        for (hash, public_key) in answered {
            self.identity_recalls.remove(&hash);
            if let Some(public_key) = public_key {
                self.remember_identity(&hash, &public_key);
            }
        }
    }

    fn flush_distribution(&mut self, router: &mut LxmRouter) {
        if self.distribution.is_empty() || router.peers.is_empty() {
            return;
        }
        let entries = std::mem::take(&mut self.distribution);
        router.flush_peer_distribution(&entries);
        // A message row also writes the records of the peers it names.
        self.journal
            .ids
            .extend(entries.iter().map(|(transient_id, _)| *transient_id));
    }

    /// Python `LXMRouter.sync_peers()`.
    fn sync_pass(&mut self, router: &mut LxmRouter, now: f64) {
        let Ok(generation) = self.node.lock().map(|node| {
            // Python derives each peer's unhandled set from the live store.
            for peer in router.peers.values_mut() {
                peer.unhandled_messages.retain(|id| node.contains(id));
            }
            node.offer_generation()
        }) else {
            return;
        };
        let pass = router.sync_peers(now, generation);
        if let Some(peer_hash) = pass.selected {
            self.attempt_sync(router, peer_hash, now);
        }
        for peer_hash in pass.culled {
            tracing::warn!(
                peer = %hex_encode(&peer_hash),
                "removing peer due to excessive unreachability"
            );
            self.forget(&peer_hash);
        }
    }

    /// Python `LXMPeer.sync()` up to its path check: postpone during backoff,
    /// until stamp costs are known and until a peering key exists.
    fn attempt_sync(&mut self, router: &mut LxmRouter, peer_hash: [u8; 16], now: f64) {
        if self.syncs.contains_key(&peer_hash) || self.path_checks.contains_key(&peer_hash) {
            return;
        }
        let Some(peer) = router.peers.get_mut(&peer_hash) else {
            return;
        };
        // Asked now, the identity is known by the time the path check answers.
        if !self.identities.contains_key(&peer_hash) {
            self.recall_identity(peer_hash);
        }
        if peer.state != PeerState::Idle {
            return;
        }
        self.journal.peers.insert(peer_hash);
        if !peer.sync_attempt(now) {
            tracing::debug!(
                peer = %hex_encode(&peer_hash),
                "postponing peer sync due to previous failures"
            );
            return;
        }
        if !peer.stamp_costs_known() {
            tracing::debug!(
                peer = %hex_encode(&peer_hash),
                "postponing peer sync since its required stamp costs are not yet known"
            );
            return;
        }
        if let Some((_, value)) = peer.peering_key
            && value < peer.peering_cost
        {
            // A key short of the peer's cost is dropped and regenerated.
            tracing::warn!(
                peer = %hex_encode(&peer_hash),
                value,
                required = peer.peering_cost,
                "peering key value is below what the peer requires, scheduling regeneration"
            );
            peer.peering_key = None;
        }
        if peer.peering_cost != 0.0 && !peer.peering_key_ready() {
            tracing::debug!(
                peer = %hex_encode(&peer_hash),
                "postponing peer sync since a peering key has not been generated yet"
            );
            let peering_cost = peer.peering_cost;
            self.spawn_key_job(peer_hash, peering_cost);
            return;
        }
        if let Some(response) = self.has_path_query(peer_hash) {
            self.path_checks.insert(
                peer_hash,
                PathCheck {
                    response: Some(response),
                    grace_until: None,
                },
            );
        }
    }

    /// Peering keys are CPU-bound proof of work, made on a blocking worker.
    fn spawn_key_job(&mut self, peer_hash: [u8; 16], peering_cost: f64) {
        if self.key_jobs.contains(&peer_hash) {
            return;
        }
        let Some(peer_identity_hash) = self.identities.get(&peer_hash).copied() else {
            self.recall_identity(peer_hash);
            return;
        };
        let local_identity_hash = self.identity.hash;
        let results = self.key_results_tx.clone();
        self.key_jobs.insert(peer_hash);
        tokio::spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                peering_key(
                    peer_hash,
                    peering_cost,
                    peer_identity_hash,
                    local_identity_hash,
                )
            })
            .await
            .unwrap_or(None);
            let _ = results.send(KeyResult {
                peer_hash,
                peering_cost,
                peering_key: result,
            });
        });
    }

    fn drain_key_results(&mut self, router: &mut LxmRouter, now: f64) {
        while let Ok(result) = self.key_results.try_recv() {
            self.key_jobs.remove(&result.peer_hash);
            let mut applied = false;
            let mut current_cost = false;
            if let Some(peer) = router.peers.get_mut(&result.peer_hash) {
                current_cost = peer.peering_cost == result.peering_cost;
                // A key binds only the two identities; one still meeting the
                // current cost is kept whatever announce came since.
                if let Some((key, value)) = result.peering_key
                    && value >= peer.peering_cost
                {
                    peer.peering_key = Some((key, value));
                    applied = true;
                }
            }
            if applied {
                // The key is costly to regenerate; commit it at once.
                self.journal.peers.insert(result.peer_hash);
                self.journal.urgent = true;
            } else if current_cost {
                // A bounded search can fail for an excessive cost; back off
                // instead of starting a new job every pass.
                if let Some(peer) = router.peers.get_mut(&result.peer_hash) {
                    peer.next_sync_attempt = now + SYNC_BACKOFF_STEP as f64;
                }
                tracing::warn!(
                    peer = %hex_encode(&result.peer_hash),
                    peering_cost = result.peering_cost,
                    "could not generate a peering key; sync remains postponed"
                );
            }
        }
    }

    fn drain_autopeer_recalls(&mut self, router: &mut LxmRouter) {
        let mut answered = Vec::new();
        for (peer_hash, recall) in &mut self.autopeer_recalls {
            // Reticulum answers in the order asked: the hop count comes last.
            let hops = match recall.hops.try_recv() {
                Err(oneshot::error::TryRecvError::Empty) => continue,
                Ok(TransportQueryResponse::IntResult(hops)) => u8::try_from(hops).ok(),
                _ => None,
            };
            let recalled = match recall.recalled.try_recv() {
                Ok(TransportQueryResponse::RecalledDestination(recalled)) => recalled,
                _ => None,
            };
            answered.push((*peer_hash, recalled, hops));
        }
        for (peer_hash, recalled, hops) in answered {
            self.autopeer_recalls.remove(&peer_hash);
            let Some(recalled) = recalled else {
                continue;
            };
            // `Transport.hops_to`: the path's hops, never the remembered
            // announce's, which may be older than the path or unknown.
            let hops = hops.unwrap_or(rns_transport::constants::PATHFINDER_M);
            let Some(pn) = recalled
                .app_data
                .as_deref()
                .and_then(parse_pn_announce_data)
            else {
                continue;
            };
            if !pn.node_state
                || !router.config.autopeer
                || router.peers.contains_key(&peer_hash)
                || usize::from(hops) > router.config.ext.autopeer_maxdepth
            {
                continue;
            }
            tracing::debug!(
                peer = %hex_encode(&peer_hash),
                "auto-peering with propagation node discovered via incoming sync"
            );
            router.autopeer(AutopeerCandidate {
                destination_hash: peer_hash,
                timebase: pn.timebase as f64,
                transfer_limit: Some(pn.transfer_limit.as_f64()),
                sync_limit: Some(pn.sync_limit.as_f64()),
                stamp_cost: Some(pn.stamp_cost),
                stamp_flexibility: Some(pn.stamp_flex),
                peering_cost: Some(pn.peering_cost),
                hops: Some(hops),
                metadata: Some(pn.peer_metadata()),
            });
            self.reconcile(router);
            self.remember_identity(&peer_hash, &recalled.public_key);
        }
    }

    /// Drop loaded peers whose identity did not resolve in time
    /// (Python `enable_propagation()`); static peers start over.
    fn drive_identity_resolution(&mut self, router: &mut LxmRouter, now: f64) {
        if self.identity_deadlines.is_empty() {
            return;
        }
        let pending = self.identity_deadlines.clone();
        for (peer_hash, (wait, deadline)) in pending {
            if self.identities.contains_key(&peer_hash) || !router.peers.contains_key(&peer_hash) {
                self.identity_deadlines.remove(&peer_hash);
            } else if deadline.is_none() {
                self.identity_deadlines
                    .insert(peer_hash, (wait, Some(now + wait)));
                self.request_path(peer_hash, "loaded peer");
                self.recall_identity(peer_hash);
            } else if deadline.is_some_and(|deadline| now >= deadline) {
                self.identity_deadlines.remove(&peer_hash);
                tracing::debug!(
                    peer = %hex_encode(&peer_hash),
                    "peer could not be loaded, because its identity could not be recalled"
                );
                router.peers.remove(&peer_hash);
                self.forget(&peer_hash);
                if router.static_peers.contains(&peer_hash) {
                    let mut peer = LxmPeer::new(peer_hash);
                    peer.is_static = true;
                    router.peers.insert(peer_hash, peer);
                    self.reconcile(router);
                    self.request_path(peer_hash, "static peer");
                }
            } else {
                self.recall_identity(peer_hash);
            }
        }
    }

    /// Without a path, request one and wait `PATH_REQUEST_GRACE` before
    /// checking again; a path still missing defers the sync (`LXMPeer.sync()`).
    fn drive_path_checks(&mut self, router: &mut LxmRouter, medium: &MediumSnapshot, now: f64) {
        let mut ready = Vec::new();
        let mut failed = Vec::new();
        let mut requested = Vec::new();
        for (peer_hash, check) in &mut self.path_checks {
            if let Some(response) = check.response.as_mut() {
                let has_path = match response.try_recv() {
                    Err(oneshot::error::TryRecvError::Empty) => continue,
                    Ok(TransportQueryResponse::BoolResult(has_path)) => has_path,
                    _ => false,
                };
                check.response = None;
                if has_path {
                    ready.push(*peer_hash);
                } else if check.grace_until.is_some() {
                    failed.push(*peer_hash);
                } else {
                    tracing::debug!(peer = %hex_encode(peer_hash), "no path to peer exists, requesting");
                    requested.push(*peer_hash);
                    check.grace_until = Some(now + PATH_REQUEST_GRACE);
                }
            } else if check.grace_until.is_some_and(|until| now >= until) {
                let (response_tx, response) = oneshot::channel();
                if self
                    .transport_tx
                    .try_send(TransportMessage::Rpc {
                        query: TransportQuery::HasPath { dest: *peer_hash },
                        response_tx,
                    })
                    .is_ok()
                {
                    check.response = Some(response);
                } else {
                    failed.push(*peer_hash);
                }
            }
        }
        for peer_hash in requested {
            // LXMPeer.sync asks through the debounced LXMRouter.request_path.
            if router.request_path(peer_hash, medium, now) {
                self.request_path(peer_hash, "peer sync");
            }
        }
        for peer_hash in failed {
            self.path_checks.remove(&peer_hash);
            if let Some(peer) = router.peers.get_mut(&peer_hash) {
                peer.path_request_failed(now);
                self.journal.peers.insert(peer_hash);
                tracing::debug!(
                    peer = %hex_encode(&peer_hash),
                    "path request was not answered, retrying peer sync later"
                );
            }
        }
        for peer_hash in ready {
            if !self.identities.contains_key(&peer_hash)
                && self.identity_recalls.contains_key(&peer_hash)
            {
                // The identity asked with the attempt has not answered yet.
                self.path_checks.insert(
                    peer_hash,
                    PathCheck {
                        response: None,
                        grace_until: Some(now),
                    },
                );
                continue;
            }
            self.path_checks.remove(&peer_hash);
            self.start_sync(router, peer_hash);
        }
    }

    /// The Link half of Python `LXMPeer.sync()`, once a path exists.
    fn start_sync(&mut self, router: &mut LxmRouter, peer_hash: [u8; 16]) {
        if !self.identities.contains_key(&peer_hash) {
            self.recall_identity(peer_hash);
            tracing::error!(
                peer = %hex_encode(&peer_hash),
                "could not request sync to peer since its identity could not be recalled"
            );
            return;
        }
        let Some(peer) = router.peers.get_mut(&peer_hash) else {
            return;
        };
        if peer.unhandled_message_count() == 0 {
            tracing::debug!(
                peer = %hex_encode(&peer_hash),
                "sync requested, but no unhandled messages exist for peer"
            );
            return;
        }
        let sync = PeerSync::spawn(
            PeerSyncContext {
                transport_tx: self.transport_tx.clone(),
                identity: self.identity.clone(),
                propagation_node: self.node.clone(),
            },
            OutboundOfferPolicy::from(&*peer),
        );
        peer.begin_sync();
        self.syncs.insert(peer_hash, sync);
    }

    /// Apply each sync's events in order: deltas reach the journal before
    /// the terminal result.
    fn drive_syncs(&mut self, router: &mut LxmRouter, now: f64) {
        let mut finished = Vec::new();
        let mut resync = Vec::new();
        let mut unpeered = Vec::new();
        for (peer_hash, sync) in &mut self.syncs {
            let Some(peer) = router.peers.get_mut(peer_hash) else {
                finished.push(*peer_hash);
                continue;
            };
            while let Some(event) = sync.try_next_event() {
                let result = match event {
                    PeerSyncEvent::Handled(handled) => {
                        for transient_id in &handled {
                            peer.add_handled_message(transient_id);
                        }
                        self.journal.peers.insert(*peer_hash);
                        self.journal.ids.extend(handled);
                        continue;
                    }
                    PeerSyncEvent::Dropped(dropped) => {
                        for transient_id in &dropped {
                            peer.remove_unhandled_message(transient_id);
                        }
                        self.journal.peers.insert(*peer_hash);
                        self.journal.ids.extend(dropped);
                        continue;
                    }
                    PeerSyncEvent::Established {
                        link_id,
                        establishment_rate,
                    } => {
                        // Python link_established() and the LINK_READY branch of sync().
                        peer.link_established(link_id, establishment_rate);
                        self.journal.peers.insert(*peer_hash);
                        continue;
                    }
                    PeerSyncEvent::Terminal(result) => result,
                };
                finished.push(*peer_hash);
                peer.link_closed();
                match result.state {
                    PeerSyncTerminalState::Complete => {
                        peer.offered = peer.offered.saturating_add(result.offered);
                        peer.outgoing = peer.outgoing.saturating_add(result.outgoing);
                        peer.tx_bytes = peer.tx_bytes.saturating_add(result.tx_bytes);
                        if let Some(rate) = result.sync_transfer_rate {
                            peer.sync_transfer_rate = rate;
                        }
                        if result.outgoing > 0 {
                            peer.heard();
                            if peer.sync_strategy == SyncStrategy::Persistent
                                && peer.unhandled_message_count() > 0
                            {
                                resync.push(result.peer_hash);
                            }
                        }
                        peer.sync_complete();
                        if result.generation_exhausted
                            && let Some(generation) = result.offer_generation
                        {
                            peer.mark_offer_generation_processed(generation);
                        }
                    }
                    PeerSyncTerminalState::NoPath => {
                        // No Link was made; begin_sync already applied the backoff step.
                        peer.state = PeerState::Idle;
                        peer.alive = false;
                    }
                    PeerSyncTerminalState::Throttled => {
                        // offer_response postpones by the class constant, not the configured throttle.
                        peer.state = PeerState::Idle;
                        peer.currently_transferring_messages = None;
                        peer.next_sync_attempt = now + PN_STAMP_THROTTLE as f64;
                    }
                    PeerSyncTerminalState::NoAccess => unpeered.push(result.peer_hash),
                    PeerSyncTerminalState::Failed => peer.sync_failed(),
                }
                self.journal.peers.insert(result.peer_hash);
                break;
            }
        }
        for peer_hash in finished {
            self.syncs.remove(&peer_hash);
        }
        for peer_hash in unpeered {
            // LXMRouter.unpeer drops the live peering only.
            tracing::info!(peer = %hex_encode(&peer_hash), "remote denied access, broke peering");
            router.remove_peer(&peer_hash);
            self.forget(&peer_hash);
        }
        // resource_concluded(): a persistent peer with messages left syncs again.
        for peer_hash in resync {
            self.attempt_sync(router, peer_hash, now);
        }
    }

    /// Commit journaled changes every `PEER_STATE_COMMIT_INTERVAL`, or at
    /// once when urgent, on a blocking worker. A failure waits for the next
    /// interval.
    fn drive_commit(&mut self, router: &mut LxmRouter, now: f64) {
        if let Some(task) = self.commit.as_mut() {
            let outcome = match task.result.try_recv() {
                Err(oneshot::error::TryRecvError::Empty) => return,
                Ok(outcome) => Some(outcome),
                Err(oneshot::error::TryRecvError::Closed) => None,
            };
            let Some(task) = self.commit.take() else {
                return;
            };
            let failed = match outcome {
                Some((store, result)) => {
                    self.store = Some(store);
                    result.err().map(|error| error.to_string())
                }
                None => {
                    self.store = self.reopen_store();
                    Some("commit worker failed".to_string())
                }
            };
            if let Some(error) = failed {
                tracing::warn!(%error, "peer state commit failed; retrying next interval");
                let mut journal = task.journal;
                journal.urgent = false;
                self.journal.restore(journal);
            }
        }
        let due = now - self.last_commit >= PEER_STATE_COMMIT_INTERVAL;
        if !due && !self.journal.urgent {
            return;
        }
        if due {
            // A quiet node still drops messages that left the store.
            self.flush_distribution(router);
            self.sweep_departed_ids(router);
        }
        self.last_commit = now;
        if self.journal.is_empty() {
            self.journal.urgent = false;
            return;
        }
        let Some(mut store) = self.store.take().or_else(|| self.reopen_store()) else {
            self.journal.urgent = false;
            return;
        };
        let (batch, journal) = self.take_batch(router, now);
        let (tx, result) = oneshot::channel();
        let task = tokio::task::spawn_blocking(move || {
            let committed = store.commit(batch);
            let _ = tx.send((store, committed));
        });
        self.commit = Some(CommitTask {
            result,
            task,
            journal,
        });
    }

    fn reopen_store(&self) -> Option<PeerStore> {
        match self.node.lock().ok()?.open_peer_store()? {
            Ok(store) => Some(store),
            Err(error) => {
                tracing::warn!(%error, "peer state store unavailable");
                None
            }
        }
    }

    /// Drop transient IDs that left the store from every peer and journal
    /// their rows for deletion.
    fn sweep_departed_ids(&mut self, router: &mut LxmRouter) {
        self.tracked_ids.extend(self.journal.ids.iter().copied());
        let gone = match self.node.lock() {
            Ok(node) => self
                .tracked_ids
                .iter()
                .filter(|transient_id| !node.contains(transient_id))
                .copied()
                .collect::<Vec<_>>(),
            Err(_) => Vec::new(),
        };
        for transient_id in gone {
            self.tracked_ids.remove(&transient_id);
            for peer in router.peers.values_mut() {
                peer.handled_messages.remove(&transient_id);
                peer.unhandled_messages.remove(&transient_id);
            }
            self.journal.ids.insert(transient_id);
        }
    }

    /// A batch writing the journaled changes as the peers stand now, after
    /// queued distribution and departed messages are applied, so the store
    /// matches memory at `now`.
    fn take_batch(&mut self, router: &mut LxmRouter, now: f64) -> (PeerStoreBatch, PeerJournal) {
        self.flush_distribution(router);
        self.sweep_departed_ids(router);
        let journal = std::mem::take(&mut self.journal);
        let mut batch = PeerStoreBatch::new();
        for peer_hash in &journal.removed {
            batch.remove_peer(*peer_hash);
        }
        for peer_hash in &journal.peers {
            if let Some(peer) = router.peers.get(peer_hash) {
                batch.put_peer(peer);
            }
        }
        for transient_id in &journal.ids {
            batch.put_message(*transient_id, router.peers.values());
        }
        batch.complete_at(now);
        (batch, journal)
    }
}

/// `LXMPeer.generate_peering_key` over the peer's identity, then ours.
fn peering_key(
    peer_hash: [u8; 16],
    peering_cost: f64,
    peer_identity_hash: [u8; 16],
    local_identity_hash: [u8; 16],
) -> Option<([u8; 32], f64)> {
    let mut peer = LxmPeer::new(peer_hash);
    peer.peering_cost = peering_cost;
    let _ = peer.generate_peering_key(
        &peer_identity_hash,
        &local_identity_hash,
        &crate::stamper::StampControl::default(),
    );
    peer.peering_key
}

#[cfg(test)]
#[path = "propagation_peering_tests.rs"]
mod tests;
