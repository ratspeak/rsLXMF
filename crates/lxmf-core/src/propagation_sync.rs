//! Outbound propagation-peer sync over a Reticulum Link, as Python
//! `LXMPeer.sync()`, `link_established`, `offer_response` and
//! `resource_concluded`.
//!
//! [`PeerSync::spawn`] runs one attempt for one peer on its own task: open a
//! Link and identify, offer `[peering_key, transient_ids]` on `/offer`, send
//! the wanted messages as one Resource `[time, [blobs]]`, then close the Link.
//! The caller owns the authoritative `LxmPeer`; it applies the
//! [`PeerSyncEvent`] deltas, which always precede the one terminal result.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rmpv::Value;
use rns_identity::identity::Identity;
use rns_runtime::destination_resolver::DestinationResolveError;
use rns_runtime::link_session::{LinkSession, LinkSessionHandle, RequestOptions};
use rns_runtime::resource_source::ResourceOptions;
use rns_runtime::reticulum::{LinkConnectError, LinkConnectOptions, connect_link_on_transport};
use rns_transport::await_path::AwaitPathError;
use rns_transport::messages::TransportMessage;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TryRecvError;
use tokio::task::JoinHandle;

use crate::constants::{OFFER_REQUEST_PATH, PeerError};
use crate::peer::OutboundOfferPolicy;
use crate::propagation::hex_encode;
use crate::propagation_node::{
    InstallPreparedSyncOffer, PropagationNode, prepare_sync_offer_snapshot, read_planned_messages,
};
use crate::types::PropagationTransientId;

const SYNC_LINK_LABEL: &str = "lxmf.propagation.sync";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerSyncTerminalState {
    Complete,
    /// The peer's identity or path could not be resolved; no link was attempted.
    NoPath,
    /// The node answered the offer with `ERROR_THROTTLED`.
    Throttled,
    /// The node answered the offer with `ERROR_NO_ACCESS`.
    NoAccess,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PeerSyncTerminalResult {
    pub peer_hash: [u8; 16],
    pub state: PeerSyncTerminalState,
    /// Store generation used by successful offer preparation. Failures leave
    /// this unset so unchanged-store work remains retryable after backoff.
    pub offer_generation: Option<u64>,
    /// A completed attempt sets this only when no cumulative-limit or
    /// vanished-file work remains for the generation.
    pub generation_exhausted: bool,
    /// Number of IDs offered in a completed attempt; zero on failure.
    pub offered: u64,
    pub outgoing: u64,
    pub tx_bytes: u64,
    pub link_establishment_rate: Option<f64>,
    pub sync_transfer_rate: Option<f64>,
}

impl PeerSyncTerminalResult {
    fn failed(peer_hash: [u8; 16]) -> Self {
        Self {
            peer_hash,
            state: PeerSyncTerminalState::Failed,
            offer_generation: None,
            generation_exhausted: false,
            offered: 0,
            outgoing: 0,
            tx_bytes: 0,
            link_establishment_rate: None,
            sync_transfer_rate: None,
        }
    }
}

/// One step of a sync attempt, delivered in order.
#[derive(Debug, Clone, PartialEq)]
pub enum PeerSyncEvent {
    /// The peer holds these messages: mark them handled.
    Handled(Vec<PropagationTransientId>),
    /// Below the peer's stamp requirement: drop them from its unhandled set
    /// without marking them handled.
    Dropped(Vec<PropagationTransientId>),
    /// The Link is up and identified (`LXMPeer.link_established`).
    Established {
        link_id: [u8; 16],
        establishment_rate: Option<f64>,
    },
    /// The attempt's only terminal result, always its last event.
    Terminal(PeerSyncTerminalResult),
}

/// What a sync attempt runs with.
pub struct PeerSyncContext {
    pub transport_tx: mpsc::Sender<TransportMessage>,
    /// Identifies the Link, as `link.identify(router.identity)`.
    pub identity: Identity,
    /// The store the offer is prepared from and the messages are read from.
    pub propagation_node: Arc<Mutex<PropagationNode>>,
}

pub struct PeerSync;

impl PeerSync {
    /// Start one sync attempt to `policy.peer_hash` on the current Tokio
    /// runtime. The caller has already checked the path, the stamp costs and
    /// the peering key, as `LXMPeer.sync()` does before linking.
    pub fn spawn(context: PeerSyncContext, policy: OutboundOfferPolicy) -> PeerSyncHandle {
        let (tx, events) = mpsc::unbounded_channel();
        let peer_hash = policy.peer_hash;
        let propagation_node = context.propagation_node.clone();
        let task = tokio::spawn(run(context, policy, Events(tx)));
        PeerSyncHandle {
            peer_hash,
            events,
            propagation_node,
            task,
            finished: false,
        }
    }
}

/// A running sync attempt. Dropping it stops the attempt and closes its Link.
pub struct PeerSyncHandle {
    peer_hash: [u8; 16],
    events: mpsc::UnboundedReceiver<PeerSyncEvent>,
    propagation_node: Arc<Mutex<PropagationNode>>,
    task: JoinHandle<()>,
    finished: bool,
}

impl PeerSyncHandle {
    pub fn peer_hash(&self) -> [u8; 16] {
        self.peer_hash
    }

    /// The next event, without waiting. An attempt that ended without a
    /// terminal result yields a `Failed` one; nothing follows a terminal result.
    pub fn try_next_event(&mut self) -> Option<PeerSyncEvent> {
        if self.finished {
            return None;
        }
        match self.events.try_recv() {
            Ok(event) => Some(self.observe(event)),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(self.lost()),
        }
    }

    /// Wait for the next event; `None` after the terminal result.
    pub async fn next_event(&mut self) -> Option<PeerSyncEvent> {
        if self.finished {
            return None;
        }
        match self.events.recv().await {
            Some(event) => Some(self.observe(event)),
            None => Some(self.lost()),
        }
    }

    /// Stop the attempt and forget its offer session. Undelivered events are
    /// discarded first, so no handled delta survives an unpeer.
    pub fn cancel(mut self) {
        self.events.close();
        self.task.abort();
        if let Ok(mut node) = self.propagation_node.lock() {
            node.remove_session(&self.peer_hash);
        }
    }

    fn observe(&mut self, event: PeerSyncEvent) -> PeerSyncEvent {
        self.finished = matches!(event, PeerSyncEvent::Terminal(_));
        event
    }

    fn lost(&mut self) -> PeerSyncEvent {
        self.finished = true;
        PeerSyncEvent::Terminal(PeerSyncTerminalResult::failed(self.peer_hash))
    }
}

impl Drop for PeerSyncHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Events(mpsc::UnboundedSender<PeerSyncEvent>);

impl Events {
    fn handled(&self, ids: Vec<PropagationTransientId>) {
        if !ids.is_empty() {
            let _ = self.0.send(PeerSyncEvent::Handled(ids));
        }
    }

    fn dropped(&self, ids: Vec<PropagationTransientId>) {
        if !ids.is_empty() {
            let _ = self.0.send(PeerSyncEvent::Dropped(ids));
        }
    }

    fn established(&self, link_id: [u8; 16], establishment_rate: Option<f64>) {
        let _ = self.0.send(PeerSyncEvent::Established {
            link_id,
            establishment_rate,
        });
    }

    fn terminal(self, result: PeerSyncTerminalResult) {
        let _ = self.0.send(PeerSyncEvent::Terminal(result));
    }
}

/// Python `offer_response`, as a decision over this attempt's offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OfferDecision {
    /// `ERROR_NO_IDENTITY`: identify again and offer again.
    Identify,
    NoAccess,
    Throttled,
    /// Send `wanted`; the peer already has `handled`. `False` hands every
    /// offered ID to `handled`, `True` every one to `wanted`, and a list
    /// sends the offered IDs it names.
    Transfer {
        wanted: Vec<PropagationTransientId>,
        handled: Vec<PropagationTransientId>,
    },
    /// Anything else, which Python fails on.
    Invalid,
}

pub(crate) fn classify_offer_response(
    response: &Value,
    offered: &[PropagationTransientId],
) -> OfferDecision {
    match response {
        Value::Boolean(true) => OfferDecision::Transfer {
            wanted: offered.to_vec(),
            handled: Vec::new(),
        },
        Value::Boolean(false) => OfferDecision::Transfer {
            wanted: Vec::new(),
            handled: offered.to_vec(),
        },
        Value::Integer(code) => match code.as_u64() {
            Some(code) if code == PeerError::NoIdentity as u64 => OfferDecision::Identify,
            Some(code) if code == PeerError::NoAccess as u64 => OfferDecision::NoAccess,
            Some(code) if code == PeerError::Throttled as u64 => OfferDecision::Throttled,
            _ => OfferDecision::Invalid,
        },
        Value::Array(requested) => {
            let offered_set = offered.iter().collect::<HashSet<_>>();
            let mut wanted_set = HashSet::new();
            let wanted = requested
                .iter()
                .filter_map(|id| <[u8; 32]>::try_from(id.as_slice()?).ok())
                .filter(|id| offered_set.contains(id) && wanted_set.insert(*id))
                .collect::<Vec<_>>();
            let handled = offered
                .iter()
                .filter(|id| !wanted_set.contains(*id))
                .copied()
                .collect();
            OfferDecision::Transfer { wanted, handled }
        }
        _ => OfferDecision::Invalid,
    }
}

/// Largest `/offer` response for `offered` IDs: the packed request ID and a
/// list naming every one.
fn offer_response_limit(offered: usize) -> usize {
    24 + 34 * offered + 64
}

struct Attempt {
    peer_hash: [u8; 16],
    generation: Option<u64>,
    generation_exhausted: bool,
    offered: u64,
    outgoing: u64,
    tx_bytes: u64,
    link_establishment_rate: Option<f64>,
    sync_transfer_rate: Option<f64>,
}

impl Attempt {
    fn new(peer_hash: [u8; 16]) -> Self {
        Self {
            peer_hash,
            generation: None,
            generation_exhausted: false,
            offered: 0,
            outgoing: 0,
            tx_bytes: 0,
            link_establishment_rate: None,
            sync_transfer_rate: None,
        }
    }

    fn finish(self, state: PeerSyncTerminalState) -> PeerSyncTerminalResult {
        let complete = state == PeerSyncTerminalState::Complete;
        PeerSyncTerminalResult {
            peer_hash: self.peer_hash,
            state,
            offer_generation: self.generation.filter(|_| complete),
            generation_exhausted: complete && self.generation_exhausted,
            offered: if complete { self.offered } else { 0 },
            outgoing: if complete { self.outgoing } else { 0 },
            tx_bytes: if complete { self.tx_bytes } else { 0 },
            link_establishment_rate: self.link_establishment_rate,
            sync_transfer_rate: self.sync_transfer_rate.filter(|_| complete),
        }
    }
}

async fn run(context: PeerSyncContext, policy: OutboundOfferPolicy, events: Events) {
    let mut attempt = Attempt::new(policy.peer_hash);
    let state = sync(&context, &policy, &events, &mut attempt).await;
    events.terminal(attempt.finish(state));
}

async fn sync(
    context: &PeerSyncContext,
    policy: &OutboundOfferPolicy,
    events: &Events,
    attempt: &mut Attempt,
) -> PeerSyncTerminalState {
    let peer_hash = policy.peer_hash;
    let options = LinkConnectOptions {
        client_label: SYNC_LINK_LABEL.to_string(),
        identify: true,
        ..LinkConnectOptions::default()
    };
    let session = match connect_link_on_transport(
        &context.transport_tx,
        peer_hash,
        context.identity.clone(),
        options,
    )
    .await
    {
        Ok(session) => session,
        Err(error) => {
            tracing::debug!(peer = %hex_encode(&peer_hash), %error, "peer sync link was not established");
            return match error {
                LinkConnectError::Path(AwaitPathError::Timeout)
                | LinkConnectError::Resolve(DestinationResolveError::Timeout)
                | LinkConnectError::IdentityUnavailable(_) => PeerSyncTerminalState::NoPath,
                _ => PeerSyncTerminalState::Failed,
            };
        }
    };
    let link = SyncLink::open(session);
    attempt.link_establishment_rate = link.handle.establishment_rate();
    events.established(link.handle.link_id(), attempt.link_establishment_rate);
    let state = exchange(context, policy, events, attempt, &link.handle).await;
    link.close().await;
    state
}

/// The `LINK_READY` branch of `sync()` through `resource_concluded`.
async fn exchange(
    context: &PeerSyncContext,
    policy: &OutboundOfferPolicy,
    events: &Events,
    attempt: &mut Attempt,
    link: &LinkSessionHandle,
) -> PeerSyncTerminalState {
    let peer_hash = policy.peer_hash;
    let node = &context.propagation_node;
    let mut identified_again = false;
    loop {
        let Some(offer) = prepare_offer(node, policy).await else {
            return PeerSyncTerminalState::Failed;
        };
        attempt.generation = Some(offer.generation);
        attempt.generation_exhausted = offer.generation_exhausted;
        events.handled(offer.terminal_handled_ids);
        events.dropped(offer.dropped_unhandled_ids);
        if offer.transient_ids.is_empty() {
            complete_sync(node, &peer_hash);
            return PeerSyncTerminalState::Complete;
        }
        attempt.offered = offer.transient_ids.len() as u64;

        let request = Value::Array(vec![
            Value::Binary(offer.peering_key),
            Value::Array(
                offer
                    .transient_ids
                    .iter()
                    .map(|id| Value::Binary(id.to_vec()))
                    .collect(),
            ),
        ]);
        let options = RequestOptions {
            max_response_size: Some(offer_response_limit(offer.transient_ids.len())),
            ..RequestOptions::default()
        };
        let response = match link
            .request_with_options(OFFER_REQUEST_PATH, request, options)
            .await
        {
            Ok(response) => response,
            Err(error) => {
                tracing::debug!(peer = %hex_encode(&peer_hash), %error, "peer sync offer failed");
                return PeerSyncTerminalState::Failed;
            }
        };
        match classify_offer_response(&response.value, &offer.transient_ids) {
            // Python identifies and offers again without a bound; once here.
            OfferDecision::Identify if !identified_again => {
                identified_again = true;
                if link.identify(&context.identity).await.is_err() {
                    return PeerSyncTerminalState::Failed;
                }
            }
            OfferDecision::Identify | OfferDecision::Invalid => {
                return PeerSyncTerminalState::Failed;
            }
            OfferDecision::NoAccess => return PeerSyncTerminalState::NoAccess,
            OfferDecision::Throttled => return PeerSyncTerminalState::Throttled,
            OfferDecision::Transfer { wanted, handled } => {
                events.handled(handled);
                if wanted.is_empty() {
                    complete_sync(node, &peer_hash);
                    return PeerSyncTerminalState::Complete;
                }
                return transfer(node, &peer_hash, events, attempt, link, wanted).await;
            }
        }
    }
}

async fn transfer(
    node: &Arc<Mutex<PropagationNode>>,
    peer_hash: &[u8; 16],
    events: &Events,
    attempt: &mut Attempt,
    link: &LinkSessionHandle,
    wanted: Vec<PropagationTransientId>,
) -> PeerSyncTerminalState {
    let Some(batch) = read_batch(node, &wanted).await else {
        return PeerSyncTerminalState::Failed;
    };
    if batch.transient_ids.len() != wanted.len() {
        // Files that vanished since the offer are not handled by the peer;
        // the generation stays schedulable.
        attempt.generation_exhausted = false;
    }
    if batch.transient_ids.is_empty() {
        // Nothing left to send is a failed attempt, so peer backoff applies.
        return PeerSyncTerminalState::Failed;
    }
    let options = ResourceOptions {
        auto_compress: true,
        ..ResourceOptions::default()
    };
    let resource = match link.send_resource_bytes(batch.payload, options).await {
        Ok(resource) => resource,
        Err(error) => {
            tracing::debug!(peer = %hex_encode(peer_hash), %error, "peer sync transfer did not start");
            return PeerSyncTerminalState::Failed;
        }
    };
    let started = Instant::now();
    let receipt = match resource.concluded().await {
        Ok(receipt) => receipt,
        Err(error) => {
            tracing::debug!(peer = %hex_encode(peer_hash), %error, "peer sync transfer failed");
            return PeerSyncTerminalState::Failed;
        }
    };
    attempt.outgoing = batch.transient_ids.len() as u64;
    attempt.tx_bytes = receipt.data_size as u64;
    attempt.sync_transfer_rate =
        Some(receipt.transfer_size as f64 * 8.0 / started.elapsed().as_secs_f64().max(1e-6));
    events.handled(batch.transient_ids);
    complete_sync(node, peer_hash);
    PeerSyncTerminalState::Complete
}

struct Offer {
    peering_key: Vec<u8>,
    transient_ids: Vec<PropagationTransientId>,
    generation: u64,
    generation_exhausted: bool,
    terminal_handled_ids: Vec<PropagationTransientId>,
    dropped_unhandled_ids: Vec<PropagationTransientId>,
}

/// Snapshot under the node lock, select on a blocking worker, then install;
/// a store change in between prepares again.
async fn prepare_offer(
    node: &Arc<Mutex<PropagationNode>>,
    policy: &OutboundOfferPolicy,
) -> Option<Offer> {
    loop {
        let snapshot = node.lock().ok()?.snapshot_sync_offer_preparation(policy);
        let prepared = tokio::task::spawn_blocking(move || prepare_sync_offer_snapshot(snapshot))
            .await
            .ok()?;
        let installed = node.lock().ok()?.install_prepared_sync_offer(prepared);
        if let InstallPreparedSyncOffer::Installed {
            offer,
            generation,
            terminal_handled_ids,
            dropped_unhandled_ids,
            generation_exhausted,
        } = installed
        {
            return Some(Offer {
                transient_ids: offer
                    .transient_ids
                    .iter()
                    .filter_map(|id| <[u8; 32]>::try_from(id.as_slice()).ok())
                    .collect(),
                peering_key: offer.peering_key,
                generation,
                generation_exhausted,
                terminal_handled_ids,
                dropped_unhandled_ids,
            });
        }
        tokio::task::yield_now().await;
    }
}

struct TransferBatch {
    transient_ids: Vec<PropagationTransientId>,
    payload: Vec<u8>,
}

/// `msgpack([time.time(), lxm_list])` from the stored images still on disk.
async fn read_batch(
    node: &Arc<Mutex<PropagationNode>>,
    wanted: &[PropagationTransientId],
) -> Option<TransferBatch> {
    let plan = node.lock().ok()?.plan_message_reads(wanted);
    tokio::task::spawn_blocking(move || {
        let messages = read_planned_messages(&plan);
        let transient_ids = messages.iter().map(|(id, _)| *id).collect();
        let blobs = messages
            .into_iter()
            .map(|(_, data)| Value::Binary(data))
            .collect();
        let payload = crate::encode_value(&Value::Array(vec![
            Value::from(crate::now_f64()),
            Value::Array(blobs),
        ]));
        TransferBatch {
            transient_ids,
            payload,
        }
    })
    .await
    .ok()
}

fn complete_sync(node: &Arc<Mutex<PropagationNode>>, peer_hash: &[u8; 16]) {
    if let Ok(mut node) = node.lock() {
        node.complete_sync(peer_hash);
    }
}

/// The attempt's Link. Its event queues are drained so the session actor
/// never stalls; Resources the peer advertises are ignored, as on Python's
/// `ACCEPT_NONE` initiator Link. Dropped unclosed, it closes the Link.
struct SyncLink {
    handle: LinkSessionHandle,
    open: bool,
}

impl SyncLink {
    fn open(session: LinkSession) -> Self {
        let LinkSession {
            handle,
            mut events,
            mut resource_offers,
        } = session;
        tokio::spawn(async move { while events.recv().await.is_some() {} });
        tokio::spawn(async move { while resource_offers.recv().await.is_some() {} });
        Self { handle, open: true }
    }

    async fn close(mut self) {
        self.open = false;
        self.handle.close().await;
    }
}

impl Drop for SyncLink {
    fn drop(&mut self) {
        if self.open
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let handle = self.handle.clone();
            runtime.spawn(async move { handle.close().await });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::propagation_node::PropagationNodeConfig;
    use crate::propagation_node::tests::durable_test_node;
    use rns_identity::destination::AllowPolicy;
    use rns_link::link::ResourceStrategy;
    use rns_runtime::destination_runtime::{DestinationRuntimeOptions, RegisteredDestination};
    use rns_runtime::link_manager::RequestOutcome;
    use std::collections::VecDeque;
    use std::time::Duration;

    fn id(byte: u8) -> PropagationTransientId {
        [byte; 32]
    }

    fn bin(id: PropagationTransientId) -> Value {
        Value::Binary(id.to_vec())
    }

    #[test]
    fn offer_responses_classify_as_offer_response_reads_them() {
        let offered = [id(1), id(2), id(3)];
        assert_eq!(
            classify_offer_response(&Value::Boolean(true), &offered),
            OfferDecision::Transfer {
                wanted: offered.to_vec(),
                handled: vec![],
            }
        );
        assert_eq!(
            classify_offer_response(&Value::Boolean(false), &offered),
            OfferDecision::Transfer {
                wanted: vec![],
                handled: offered.to_vec(),
            }
        );
        // A list sends what it names in its order; the rest is handled.
        // Unoffered, malformed and repeated entries are not sent.
        let list = Value::Array(vec![
            bin(id(3)),
            bin(id(9)),
            Value::Binary(vec![1; 16]),
            Value::from(7),
            bin(id(1)),
            bin(id(3)),
        ]);
        assert_eq!(
            classify_offer_response(&list, &offered),
            OfferDecision::Transfer {
                wanted: vec![id(3), id(1)],
                handled: vec![id(2)],
            }
        );
        assert_eq!(
            classify_offer_response(&Value::Array(vec![]), &offered),
            OfferDecision::Transfer {
                wanted: vec![],
                handled: offered.to_vec(),
            }
        );
        for (code, decision) in [
            (0xF0, OfferDecision::Identify),
            (0xF1, OfferDecision::NoAccess),
            (0xF6, OfferDecision::Throttled),
            (0xF3, OfferDecision::Invalid),
            (0xF4, OfferDecision::Invalid),
            (0xF5, OfferDecision::Invalid),
            (0x1F0, OfferDecision::Invalid),
        ] {
            assert_eq!(
                classify_offer_response(&Value::from(code), &offered),
                decision,
                "{code:#x}"
            );
        }
        for other in [Value::Nil, Value::from("ok"), Value::Map(vec![])] {
            assert_eq!(
                classify_offer_response(&other, &offered),
                OfferDecision::Invalid
            );
        }
    }

    #[test]
    fn the_response_limit_admits_a_list_naming_every_offered_id() {
        for count in [1, 13, 30_000] {
            let ids = (0..count).map(|_| bin(id(7))).collect::<Vec<_>>();
            let response = Value::Array(vec![Value::Binary(vec![0; 16]), Value::Array(ids)]);
            assert!(crate::encode_value(&response).len() <= offer_response_limit(count));
        }
    }

    #[derive(Clone)]
    enum Reply {
        Value(Value),
        Hang,
    }

    /// Each `/offer` request: its IDs and whether the Link was identified.
    type Offers = Vec<(Vec<PropagationTransientId>, bool)>;

    struct Hub {
        transport_tx: mpsc::Sender<TransportMessage>,
        actor: JoinHandle<()>,
        registration: RegisteredDestination,
        offers: Arc<Mutex<Offers>>,
    }

    impl Hub {
        async fn start(replies: Vec<Reply>) -> Self {
            let (actor, transport_tx) = rns_transport::actor::TransportActor::new();
            let actor = tokio::spawn(actor.run());
            let registration = RegisteredDestination::register(
                transport_tx.clone(),
                Identity::new(),
                "lxmf.propagation",
                DestinationRuntimeOptions {
                    resource_strategy: ResourceStrategy::AcceptAll,
                    ..DestinationRuntimeOptions::default()
                },
            )
            .await
            .unwrap();
            let offers = Arc::new(Mutex::new(Vec::new()));
            let recorded = offers.clone();
            let replies = Mutex::new(VecDeque::from(replies));
            registration
                .handle
                .register_request_handler(
                    OFFER_REQUEST_PATH,
                    AllowPolicy::AllowAll,
                    vec![],
                    false,
                    move |request| {
                        let ids = request.value.as_array().unwrap()[1]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|id| id.as_slice().unwrap().try_into().unwrap())
                            .collect();
                        recorded
                            .lock()
                            .unwrap()
                            .push((ids, request.remote_identity.is_some()));
                        let mut replies = replies.lock().unwrap();
                        let reply = if replies.len() > 1 {
                            replies.pop_front().unwrap()
                        } else {
                            replies.front().cloned().unwrap()
                        };
                        match reply {
                            Reply::Value(value) => {
                                RequestOutcome::ReplyValue(crate::encode_value(&value))
                            }
                            Reply::Hang => RequestOutcome::Drop,
                        }
                    },
                )
                .await
                .unwrap();
            Self {
                transport_tx,
                actor,
                registration,
                offers,
            }
        }

        fn hash(&self) -> [u8; 16] {
            self.registration.handle.destination_hash()
        }

        fn spawn(&self, node: &Arc<Mutex<PropagationNode>>) -> PeerSyncHandle {
            PeerSync::spawn(
                PeerSyncContext {
                    transport_tx: self.transport_tx.clone(),
                    identity: Identity::new(),
                    propagation_node: node.clone(),
                },
                OutboundOfferPolicy::unrestricted(self.hash()),
            )
        }

        fn offers(&self) -> Offers {
            self.offers.lock().unwrap().clone()
        }

        /// The `[time, [blobs]]` batch the peer received.
        async fn batch(&mut self) -> Vec<Vec<u8>> {
            let completion = tokio::time::timeout(
                Duration::from_secs(30),
                self.registration.events.resource_completions.recv(),
            )
            .await
            .unwrap()
            .unwrap();
            let value = crate::read_value(&mut completion.data.as_slice()).unwrap();
            let fields = value.as_array().unwrap();
            assert!(fields[0].as_f64().is_some());
            fields[1]
                .as_array()
                .unwrap()
                .iter()
                .map(|blob| blob.as_slice().unwrap().to_vec())
                .collect()
        }

        async fn stop(self) {
            self.registration.close().await.unwrap();
            self.transport_tx
                .send(TransportMessage::Shutdown)
                .await
                .unwrap();
            self.actor.await.unwrap();
        }
    }

    fn node() -> Arc<Mutex<PropagationNode>> {
        let config = PropagationNodeConfig {
            max_message_size: 2_000_000,
            ..PropagationNodeConfig::default()
        };
        Arc::new(Mutex::new(durable_test_node(config, [0xAA; 16])))
    }

    /// Stored messages of `size` bytes that do not compress.
    fn store(
        node: &Arc<Mutex<PropagationNode>>,
        count: usize,
        size: usize,
        seed: u8,
    ) -> Vec<[u8; 32]> {
        let mut state = u32::from(seed) * 7919 + 1;
        (0..count)
            .map(|_| {
                let data = (0..size)
                    .map(|_| {
                        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                        (state >> 16) as u8
                    })
                    .collect::<Vec<_>>();
                assert!(node.lock().unwrap().accept_blob_fixture(&data, 0));
                rns_crypto::sha::full_hash(&data)
            })
            .collect()
    }

    async fn collect(sync: &mut PeerSyncHandle) -> Vec<PeerSyncEvent> {
        let mut events = Vec::new();
        tokio::time::timeout(Duration::from_secs(60), async {
            while let Some(event) = sync.next_event().await {
                events.push(event);
            }
        })
        .await
        .expect("the sync reached a terminal result");
        events
    }

    fn terminal(events: &[PeerSyncEvent]) -> PeerSyncTerminalResult {
        match events.last() {
            Some(PeerSyncEvent::Terminal(result)) => *result,
            other => panic!("last event is not terminal: {other:?}"),
        }
    }

    fn sorted(mut ids: Vec<PropagationTransientId>) -> Vec<PropagationTransientId> {
        ids.sort();
        ids
    }

    fn blob_ids(blobs: &[Vec<u8>]) -> Vec<PropagationTransientId> {
        sorted(
            blobs
                .iter()
                .map(|blob| rns_crypto::sha::full_hash(&blob[..blob.len() - 32]))
                .collect(),
        )
    }

    #[tokio::test]
    async fn a_partial_want_sends_the_named_messages_and_hands_back_the_rest() {
        let node = node();
        let ids = store(&node, 3, 200, 1);
        let wanted = ids[1];
        let mut hub = Hub::start(vec![Reply::Value(Value::Array(vec![bin(wanted)]))]).await;
        let mut sync = hub.spawn(&node);
        let events = collect(&mut sync).await;

        assert!(matches!(events[0], PeerSyncEvent::Established { .. }));
        let PeerSyncEvent::Handled(complement) = &events[1] else {
            panic!("{events:?}");
        };
        assert_eq!(sorted(complement.clone()), sorted(vec![ids[0], ids[2]]));
        assert_eq!(events[2], PeerSyncEvent::Handled(vec![wanted]));
        let result = terminal(&events);
        assert_eq!(events.len(), 4);
        assert_eq!(result.state, PeerSyncTerminalState::Complete);
        assert_eq!((result.offered, result.outgoing), (3, 1));
        assert!(result.tx_bytes > 200);
        assert!(result.sync_transfer_rate.is_some());
        assert_eq!(
            result.offer_generation,
            Some(node.lock().unwrap().offer_generation())
        );
        assert!(result.generation_exhausted);

        let offers = hub.offers();
        assert_eq!(offers.len(), 1);
        assert_eq!(sorted(offers[0].0.clone()), sorted(ids.clone()));
        assert!(offers[0].1, "the Link was identified before the offer");
        assert_eq!(blob_ids(&hub.batch().await), vec![wanted]);
        assert!(node.lock().unwrap().get_session(&hub.hash()).is_none());
        hub.stop().await;
    }

    #[tokio::test]
    async fn an_offer_over_the_mdu_and_a_batch_over_one_segment_reach_the_peer() {
        let node = node();
        // Forty IDs exceed the Link MDU; three 400 kB messages exceed one segment.
        let mut ids = store(&node, 40, 160, 2);
        ids.extend(store(&node, 3, 400_000, 3));
        let mut hub = Hub::start(vec![Reply::Value(Value::Boolean(true))]).await;
        let mut sync = hub.spawn(&node);
        let events = collect(&mut sync).await;

        let result = terminal(&events);
        assert_eq!(result.state, PeerSyncTerminalState::Complete, "{events:?}");
        assert_eq!((result.offered, result.outgoing), (43, 43));
        assert!(result.tx_bytes > 1_200_000);
        assert_eq!(sorted(hub.offers()[0].0.clone()), sorted(ids.clone()));
        assert_eq!(blob_ids(&hub.batch().await), sorted(ids));
        hub.stop().await;
    }

    #[tokio::test]
    async fn a_peer_holding_everything_completes_without_a_transfer() {
        let node = node();
        let ids = store(&node, 2, 160, 4);
        let hub = Hub::start(vec![Reply::Value(Value::Boolean(false))]).await;
        let mut sync = hub.spawn(&node);
        let events = collect(&mut sync).await;

        let PeerSyncEvent::Handled(handled) = &events[1] else {
            panic!("{events:?}");
        };
        assert_eq!(sorted(handled.clone()), sorted(ids));
        let result = terminal(&events);
        assert_eq!(events.len(), 3);
        assert_eq!(result.state, PeerSyncTerminalState::Complete);
        assert_eq!(
            (result.offered, result.outgoing, result.tx_bytes),
            (2, 0, 0)
        );
        assert_eq!(result.sync_transfer_rate, None);
        hub.stop().await;
    }

    #[tokio::test]
    async fn offer_filters_reach_the_caller_before_the_result_without_an_offer() {
        let node = node();
        let low = vec![0x12; 160];
        let oversized = vec![0x22; 700];
        assert!(node.lock().unwrap().accept_blob_fixture(&low, 0));
        assert!(node.lock().unwrap().accept_blob_fixture(&oversized, 2));
        let hub = Hub::start(vec![Reply::Value(Value::Boolean(true))]).await;
        let mut policy = OutboundOfferPolicy::unrestricted(hub.hash());
        policy.minimum_stamp_cost = 1.0;
        policy.propagation_transfer_limit = Some(0.5);
        let mut sync = PeerSync::spawn(
            PeerSyncContext {
                transport_tx: hub.transport_tx.clone(),
                identity: Identity::new(),
                propagation_node: node.clone(),
            },
            policy,
        );
        let events = collect(&mut sync).await;

        assert!(matches!(events[0], PeerSyncEvent::Established { .. }));
        assert_eq!(
            events[1],
            PeerSyncEvent::Handled(vec![rns_crypto::sha::full_hash(&oversized)])
        );
        assert_eq!(
            events[2],
            PeerSyncEvent::Dropped(vec![rns_crypto::sha::full_hash(&low)])
        );
        let result = terminal(&events);
        assert_eq!(result.state, PeerSyncTerminalState::Complete);
        assert_eq!(result.offered, 0);
        assert!(result.generation_exhausted);
        assert!(hub.offers().is_empty(), "nothing is offered");
        hub.stop().await;
    }

    #[tokio::test]
    async fn refusals_end_the_attempt_with_their_own_states() {
        for (reply, state) in [
            (0xF6, PeerSyncTerminalState::Throttled),
            (0xF1, PeerSyncTerminalState::NoAccess),
            (0xF3, PeerSyncTerminalState::Failed),
        ] {
            let node = node();
            store(&node, 1, 160, 5);
            let hub = Hub::start(vec![Reply::Value(Value::from(reply))]).await;
            let mut sync = hub.spawn(&node);
            let events = collect(&mut sync).await;
            let result = terminal(&events);
            assert_eq!(result.state, state, "{reply:#x}");
            assert_eq!((result.offered, result.offer_generation), (0, None));
            assert_eq!(events.len(), 2, "{events:?}");
            hub.stop().await;
        }
    }

    #[tokio::test]
    async fn no_identity_identifies_and_offers_again_once() {
        let node = node();
        store(&node, 1, 160, 6);
        let mut hub = Hub::start(vec![
            Reply::Value(Value::from(0xF0)),
            Reply::Value(Value::Boolean(true)),
        ])
        .await;
        let mut sync = hub.spawn(&node);
        let result = terminal(&collect(&mut sync).await);
        assert_eq!(result.state, PeerSyncTerminalState::Complete);
        assert_eq!((result.offered, result.outgoing), (1, 1));
        assert_eq!(hub.offers().len(), 2);
        assert_eq!(hub.batch().await.len(), 1);
        hub.stop().await;

        let hub = Hub::start(vec![Reply::Value(Value::from(0xF0))]).await;
        let mut sync = hub.spawn(&node);
        let result = terminal(&collect(&mut sync).await);
        assert_eq!(result.state, PeerSyncTerminalState::Failed);
        assert_eq!(hub.offers().len(), 2);
        hub.stop().await;
    }

    #[tokio::test]
    async fn vanished_files_keep_the_generation_and_none_left_fails() {
        let node = node();
        let ids = store(&node, 2, 160, 7);
        let paths = node.lock().unwrap().plan_message_reads(&ids);
        std::fs::remove_file(&paths[0].path).unwrap();
        let mut hub = Hub::start(vec![Reply::Value(Value::Boolean(true))]).await;
        let mut sync = hub.spawn(&node);
        let events = collect(&mut sync).await;
        let result = terminal(&events);
        assert_eq!(result.state, PeerSyncTerminalState::Complete);
        assert_eq!(result.outgoing, 1);
        assert!(!result.generation_exhausted);
        assert_eq!(
            events[1],
            PeerSyncEvent::Handled(vec![paths[1].transient_id])
        );
        assert_eq!(hub.batch().await.len(), 1);

        std::fs::remove_file(&paths[1].path).unwrap();
        let mut sync = hub.spawn(&node);
        let events = collect(&mut sync).await;
        let result = terminal(&events);
        assert_eq!(result.state, PeerSyncTerminalState::Failed);
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, PeerSyncEvent::Handled(_)))
        );
        hub.stop().await;
    }

    #[tokio::test]
    async fn cancel_closes_the_link_and_delivers_nothing_more() {
        let node = node();
        store(&node, 1, 160, 8);
        let mut hub = Hub::start(vec![Reply::Hang]).await;
        let mut sync = hub.spawn(&node);
        tokio::time::timeout(Duration::from_secs(10), async {
            while hub.offers().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(node.lock().unwrap().get_session(&hub.hash()).is_some());
        assert!(matches!(
            sync.next_event().await,
            Some(PeerSyncEvent::Established { .. })
        ));
        sync.cancel();
        assert!(node.lock().unwrap().get_session(&hub.hash()).is_none());
        tokio::time::timeout(
            Duration::from_secs(10),
            hub.registration.events.links_closed.recv(),
        )
        .await
        .expect("the peer saw the Link close")
        .unwrap();
        hub.stop().await;
    }

    #[tokio::test]
    async fn an_unreachable_transport_fails_the_attempt() {
        let (transport_tx, transport_rx) = mpsc::channel(4);
        drop(transport_rx);
        let node = node();
        let mut sync = PeerSync::spawn(
            PeerSyncContext {
                transport_tx,
                identity: Identity::new(),
                propagation_node: node,
            },
            OutboundOfferPolicy::unrestricted([0xBB; 16]),
        );
        let events = collect(&mut sync).await;
        assert_eq!(events.len(), 1);
        assert_eq!(terminal(&events).state, PeerSyncTerminalState::Failed);
        assert_eq!(sync.try_next_event(), None);
    }
}
