//! LXMF routing policy, delivery queues and propagation bookkeeping.
//!
//! The embedding application owns and drives [`LxmRouter`]. It must connect
//! transport delivery, durable admission and peer-sync workers; the router does
//! not spawn an actor loop or host a propagation node by itself. Python's
//! `LXMRouter` is the corresponding protocol reference.

use crate::now_f64;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

use bytes::Bytes;
use tokio::sync::{mpsc, oneshot};

use crate::constants::*;
use crate::handlers::PnLimit;
use crate::inbound_resource::{
    InboundResourceCancelRequest, InboundResourceEvent, InboundResourceHandle, InboundResourceKey,
    InboundResourceTracker,
};
use crate::message::{
    LxMessage, LxMessageDraft, MessageError, MessageMetadata, RecipientStamp, ResumableLxMessage,
    SignedLxMessage, VerifiedLxMessage,
};
use crate::peer::LxmPeer;
use crate::propagation::PropagationStore;
use crate::propagation_client::PropagationTransferStatus;
use crate::stamper;
use crate::state_store::{StateStoreError, StateStoreHandle};
use crate::ticket::Ticket;
use crate::types::PropagationTransientId;

mod outbound;
pub use outbound::{
    MediumSnapshot, RouteInfo, attempt_due, attempt_limit, opportunistic_receipt_timeout,
    schedule_attempt,
};

/// Outstanding inbound admission reservation. Return it to the same router
/// instance that issued it; its counter is not unique across router instances.
#[derive(Debug)]
pub struct InboundReservation {
    message_id: [u8; 32],
    nonce: u64,
}

/// Router configuration.
///
/// Additional settings live in [`RouterConfigExt`] behind the `ext` field.
/// Embedders must pass relevant policy to their transport and propagation owners.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RouterConfig {
    pub propagation_enabled: bool,
    pub autopeer: bool,
    pub max_peers: usize,
    /// Per-transfer propagation limit in decimal kB, announced as held.
    pub propagation_limit_kb: PnLimit,
    pub delivery_limit_kb: f64,
    /// Per-sync propagation limit in decimal kB, announced as held.
    pub sync_limit_kb: PnLimit,
    pub propagation_stamp_cost: f64,
    pub propagation_stamp_flex: f64,
    pub stamp_cost: Option<f64>,
    pub ext: RouterConfigExt,
}

/// Extended router configuration.
///
/// Additional routing, admission and propagation settings with a [`Default`] implementation.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RouterConfigExt {
    pub autopeer_maxdepth: usize,
    pub propagation_cost_min: f64,
    pub peering_cost: f64,
    pub max_peering_cost: f64,
    pub processing_outbound: bool,
    /// Maximum messages advanced per outbound-processing call (`None` = no count limit).
    pub processing_limit: Option<usize>,
    pub retain_synced_on_node: bool,
    pub auth_required: bool,
    /// Generate outbound message PoW stamps through the router deferred-stamp queue.
    pub defer_stamp_generation: bool,
    /// Size-culling target for the router's in-memory propagation index, in bytes.
    /// `None` disables size-based culling; this is not an insertion or disk quota.
    pub message_storage_limit: Option<usize>,
    /// Name advertised in propagation announce metadata.
    pub name: Option<String>,
    pub from_static_only: bool,
    /// Seconds a peer stays throttled after sending invalid propagation stamps.
    pub pn_stamp_throttle: f64,
}

impl Default for RouterConfigExt {
    fn default() -> Self {
        Self {
            autopeer_maxdepth: AUTOPEER_MAXDEPTH,
            propagation_cost_min: PROPAGATION_COST_MIN,
            peering_cost: PEERING_COST,
            max_peering_cost: MAX_PEERING_COST,
            processing_outbound: true,
            processing_limit: None,
            retain_synced_on_node: false,
            auth_required: false,
            defer_stamp_generation: true,
            message_storage_limit: None,
            name: None,
            from_static_only: false,
            pn_stamp_throttle: PN_STAMP_THROTTLE as f64,
        }
    }
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            propagation_enabled: false,
            autopeer: AUTOPEER,
            max_peers: MAX_PEERS,
            propagation_limit_kb: PnLimit::Int(PROPAGATION_LIMIT as u64),
            delivery_limit_kb: DELIVERY_LIMIT as f64,
            sync_limit_kb: PnLimit::Int(SYNC_LIMIT as u64),
            propagation_stamp_cost: PROPAGATION_COST,
            propagation_stamp_flex: PROPAGATION_COST_FLEX,
            stamp_cost: None,
            ext: RouterConfigExt::default(),
        }
    }
}

pub struct DeferredStampJob {
    pub message_hash: [u8; 32],
    handle: stamper::DeferredStampHandle,
    rx: oneshot::Receiver<stamper::DeferredStampResult>,
}

#[derive(Debug)]
pub enum SendError {
    MissingOutboundPropagationNode(Box<LxMessage>),
    TicketPreparation {
        message: Box<LxMessage>,
        source: TicketPreparationError,
    },
    /// Opportunistic content above the PLAIN single-packet limit; Python
    /// raises here instead of falling back to a link.
    ContentTooLarge {
        message: Box<LxMessage>,
        size: usize,
        limit: usize,
    },
}

/// Outcome of [`LxmRouter::ingest_lxm_uri`] for a URI that decoded and decrypted.
#[derive(Debug)]
pub enum PaperIngest {
    /// Python's `signal_local_delivery`. The delivery callback ran unless the
    /// source is ignored or the message id was already delivered.
    Delivered(Box<LxMessage>),
    /// Python's `signal_duplicate`: the paper bytes were already processed.
    Duplicate,
}

impl SendError {
    pub fn message(&self) -> &LxMessage {
        match self {
            Self::MissingOutboundPropagationNode(message) => message,
            Self::TicketPreparation { message, .. } => message,
            Self::ContentTooLarge { message, .. } => message,
        }
    }
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingOutboundPropagationNode(_) => f.write_str(
                "attempt to send propagated message with no outbound propagation node configured",
            ),
            Self::TicketPreparation { source, .. } => source.fmt(f),
            Self::ContentTooLarge { size, limit, .. } => write!(
                f,
                "opportunistic content of length {size} exceeds the single-packet limit of {limit}"
            ),
        }
    }
}

impl std::error::Error for SendError {}

#[derive(Debug, thiserror::Error)]
pub enum TicketPreparationError {
    #[error("reply ticket must be added before the LXMF message is signed")]
    AlreadySigned,
    #[error("failed to encode LXMF reply ticket: {0}")]
    Encode(String),
}

/// Reusable Direct/backchannel or propagation Link state visible to the router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectReusableLinkState {
    None,
    Pending,
    Active,
    Closed { activated: bool },
}

/// Link work the router asks the embedder to perform for one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkDeliveryPlan {
    /// Send over the established Link to the target.
    UseLink,
    /// Establish a new Link to the target carrying this message.
    StartLink { hops: u8 },
}

/// Embedder snapshot consumed by [`LxmRouter::process_outbound_with_inputs`].
#[derive(Debug, Clone, PartialEq)]
pub struct OutboundInputs {
    pub medium: MediumSnapshot,
    /// Destinations, including the propagation node, whose identity is known.
    pub identities: HashSet<[u8; 16]>,
    /// Reusable Direct or backchannel Link state per destination; absent means none.
    pub direct_links: HashMap<[u8; 16], DirectReusableLinkState>,
    /// State of the reusable Link to the outbound propagation node.
    pub propagation_link: DirectReusableLinkState,
    /// Propagated messages whose propagation stamp is still being generated.
    /// Like Python's deferred stamp queue, they are not processed yet.
    pub propagation_unready: HashSet<[u8; 32]>,
    /// Messages a Link delivery already carries, from a `StartLink` plan.
    pub link_owned: HashSet<[u8; 32]>,
}

impl Default for OutboundInputs {
    fn default() -> Self {
        Self {
            medium: MediumSnapshot::default(),
            identities: HashSet::new(),
            direct_links: HashMap::new(),
            propagation_link: DirectReusableLinkState::None,
            propagation_unready: HashSet::new(),
            link_owned: HashSet::new(),
        }
    }
}

enum OutboundStep {
    Removed,
    Kept { advanced: bool },
}

/// Router-owned policy and queues. The embedding application serializes access and drives it.
pub struct LxmRouter {
    pub config: RouterConfig,
    pub pending_outbound: Vec<LxMessage>,
    /// Messages awaiting deferred stamp generation, keyed by message hash.
    pub pending_deferred_stamps: HashMap<[u8; 32], SignedLxMessage>,
    /// Order in which `defer_stamp` queued the deferred messages, so stamps
    /// are generated first in, first out.
    deferred_stamp_order: VecDeque<[u8; 32]>,
    /// Fallback runtime for deferred stamp workers, captured at construction.
    /// The current runtime is preferred. If neither is available, stamp search
    /// runs synchronously in the calling thread.
    pub runtime_handle: Option<tokio::runtime::Handle>,
    pub active_deferred_stamp: Option<DeferredStampJob>,
    /// Allow-list consulted by [`Self::is_allowed`]. Empty admits identities not blocked;
    /// authentication policy must be enforced separately by the embedding adapter.
    pub allowed: Vec<[u8; 16]>,
    pub blocked: Vec<[u8; 16]>,
    pub allowed_control: Vec<[u8; 16]>,
    pub ignored: Vec<[u8; 16]>,
    /// Outbound destinations of type PLAIN: unencrypted single packets.
    plain_destinations: HashSet<[u8; 16]>,
    /// Destinations whose latest announce lists features without `SF_COMPRESSION`.
    compression_unsupported: HashSet<[u8; 16]>,
    pub peers: HashMap<[u8; 16], LxmPeer>,
    /// Peers that will never be rotated out.
    pub static_peers: Vec<[u8; 16]>,
    pub propagation_store: PropagationStore,
    /// Destination hash → recorded priority level. The propagation index uses
    /// membership to apply its fixed priority weight; it does not use the level.
    pub prioritized: HashMap<[u8; 16], u8>,
    pub delivery_callback: Option<DeliveryCallback>,
    pub transport_tx: Option<mpsc::Sender<rns_transport::messages::TransportMessage>>,
    /// Throttled peers → expiry timestamp (seconds since UNIX epoch).
    pub throttled_peers: HashMap<[u8; 16], f64>,
    pub propagation_start_time: Option<f64>,
    pub processing_count: u64,
    /// Wall-clock gate for `run_jobs_tick`, decoupling jobloop cadence from
    /// the embedder's loop rate.
    last_jobs_tick: f64,
    pub outbound_propagation_node: Option<[u8; 16]>,
    /// Last coherent propagation-client transfer snapshot.
    pub propagation_transfer_status: PropagationTransferStatus,
    pub client_propagation_messages_received: u64,
    pub client_propagation_messages_served: u64,
    pub unpeered_propagation_incoming: u64,
    pub unpeered_propagation_rx_bytes: u64,
    /// Active ordinary delivery Resources. The embedding Reticulum runtime
    /// remains the transfer owner and feeds this registry lifecycle events.
    inbound_resource_tracker: InboundResourceTracker,
    inbound_reservations: HashMap<[u8; 32], u64>,
    next_inbound_reservation: u64,
    /// Destinations of delivered messages not yet taken by the embedder.
    destination_retains: VecDeque<[u8; 16]>,
    /// Last router path request per destination, for debouncing.
    path_request_times: HashMap<[u8; 16], f64>,
    /// A slow-path message concluded; outbound processing should run again.
    outbound_kick: bool,
    propagation_announce_due: bool,
    /// Stamp costs, tickets, and delivered and processed transient IDs, as
    /// `LXMFStore` keeps them: in memory until [`Self::load_state`] opens `state.db`.
    state_store: StateStoreHandle,
}

/// Rows removed per store cull call; `LXMFStore.CULL_CHUNK`.
const STORE_CULL_ROWS: usize = 4096;
/// Cull calls per cleaning pass; `LXMRouter.STORE_CULL_CHUNKS`.
const STORE_CULL_CHUNKS: usize = 16;
/// Pages freed per vacuum call; `LXMFStore.VACUUM_PAGES`.
const STORE_VACUUM_PAGES: usize = 512;

/// Delivered destinations a router holds for the embedder to retain.
const MAX_PENDING_RETAINS: usize = 256;

/// Callback invoked when a message is delivered locally.
pub type DeliveryCallback = Box<dyn Fn(&LxMessage) + Send>;

/// Announce-derived data used to create an autopeered propagation peer.
pub struct AutopeerCandidate {
    pub destination_hash: [u8; 16],
    pub timebase: f64,
    pub transfer_limit: Option<f64>,
    pub sync_limit: Option<f64>,
    pub stamp_cost: Option<f64>,
    pub stamp_flexibility: Option<f64>,
    pub peering_cost: Option<f64>,
    /// Parsed propagation-node announce metadata. The peer layer applies
    /// deterministic entry/value/aggregate bounds before retaining it.
    pub metadata: Option<std::collections::HashMap<u8, Vec<u8>>>,
    pub hops: Option<u8>,
}

/// Owned snapshot of the router state written by [`LxmRouter::save_state`]:
/// the node statistics. Stamp costs, tickets, and transient IDs are written to
/// `state.db` as they change and are not part of it.
///
/// The caller can release any router lock before calling [`Self::save_state`],
/// keeping filesystem I/O out of the router's critical section.
#[derive(Debug, Clone)]
pub struct RouterStateSnapshot {
    node_stats: crate::persist::PersistedNodeStats,
}

impl RouterStateSnapshot {
    /// Write the node statistics file atomically, as [`LxmRouter::save_state`] does.
    pub fn save_state(&self, state_dir: &std::path::Path) -> std::io::Result<()> {
        crate::persist::save_node_stats(state_dir, &self.node_stats)
    }
}

impl LxmRouter {
    pub fn new(config: RouterConfig) -> Self {
        Self {
            config,
            pending_outbound: Vec::new(),
            pending_deferred_stamps: HashMap::new(),
            deferred_stamp_order: VecDeque::new(),
            runtime_handle: tokio::runtime::Handle::try_current().ok(),
            active_deferred_stamp: None,
            allowed: Vec::new(),
            blocked: Vec::new(),
            allowed_control: Vec::new(),
            ignored: Vec::new(),
            plain_destinations: HashSet::new(),
            compression_unsupported: HashSet::new(),
            peers: HashMap::new(),
            static_peers: Vec::new(),
            propagation_store: PropagationStore::new(),
            prioritized: HashMap::new(),
            delivery_callback: None,
            transport_tx: None,
            throttled_peers: HashMap::new(),
            propagation_start_time: None,
            processing_count: 0,
            last_jobs_tick: 0.0,
            outbound_propagation_node: None,
            propagation_transfer_status: PropagationTransferStatus::default(),
            client_propagation_messages_received: 0,
            client_propagation_messages_served: 0,
            unpeered_propagation_incoming: 0,
            unpeered_propagation_rx_bytes: 0,
            inbound_resource_tracker: InboundResourceTracker::default(),
            inbound_reservations: HashMap::new(),
            next_inbound_reservation: 0,
            destination_retains: VecDeque::new(),
            path_request_times: HashMap::new(),
            outbound_kick: false,
            propagation_announce_due: false,
            state_store: StateStoreHandle::in_memory(),
        }
    }

    pub fn set_transport(&mut self, tx: mpsc::Sender<rns_transport::messages::TransportMessage>) {
        self.transport_tx = Some(tx);
    }

    /// Replace the public propagation transfer snapshot from its actor owner.
    pub fn update_propagation_transfer_status(&mut self, status: PropagationTransferStatus) {
        self.propagation_transfer_status = status;
    }

    pub fn has_transport(&self) -> bool {
        self.transport_tx.is_some()
    }

    /// Install the bounded adapter used to request cancellation from the
    /// embedding Reticulum Resource owner.
    pub fn set_inbound_resource_cancel_sender(
        &mut self,
        tx: mpsc::Sender<InboundResourceCancelRequest>,
    ) {
        self.inbound_resource_tracker.set_cancel_sender(tx);
    }

    /// Project one transport-neutral Resource lifecycle event into the
    /// router-owned public registry.
    pub fn handle_inbound_resource_event(&mut self, event: InboundResourceEvent) {
        self.inbound_resource_tracker.handle_event(event);
    }

    /// Number of active ordinary inbound delivery Resources.
    ///
    /// Python reference: `LXMRouter.inbound_count`.
    pub fn inbound_count(&self) -> usize {
        self.inbound_resource_tracker.inbound_count()
    }

    /// Owned handles for all active ordinary inbound delivery Resources.
    ///
    /// Python reference: `LXMRouter.inbound_resources`.
    pub fn inbound_resources(&self) -> Vec<InboundResourceHandle> {
        self.inbound_resource_tracker.inbound_resources()
    }

    /// Return one unique active logical Resource.
    pub fn inbound_resource(&self, resource_id: &[u8; 32]) -> Option<InboundResourceHandle> {
        self.inbound_resource_tracker.inbound_resource(resource_id)
    }

    /// Return one exact active `(Link, Resource)` owner.
    pub fn inbound_resource_exact(&self, key: InboundResourceKey) -> Option<InboundResourceHandle> {
        self.inbound_resource_tracker.inbound_resource_exact(key)
    }

    /// Queue cancellation for one unique active logical Resource.
    ///
    /// Python reference: `LXMRouter.cancel_inbound`.
    pub fn cancel_inbound(&self, resource_id: &[u8; 32]) -> bool {
        self.inbound_resource_tracker.cancel_inbound(resource_id)
    }

    /// Queue cancellation for one exact active Resource owner.
    pub fn cancel_inbound_exact(&self, key: InboundResourceKey) -> bool {
        self.inbound_resource_tracker.cancel_inbound_exact(key)
    }

    /// Queue cancellation for a stable snapshot of all active Resources.
    /// Returns the number of requests accepted by the adapter queue, not the
    /// number of completed cancellations.
    pub fn cancel_all_inbound(&self) -> usize {
        self.inbound_resource_tracker.cancel_all_inbound()
    }

    /// Request cancellation of all active Resources, waiting for adapter queue
    /// room; the count covers every active Resource (Python `cancel_all_inbound`).
    pub fn cancel_all_inbound_wait(
        &self,
    ) -> impl std::future::Future<Output = usize> + Send + 'static {
        self.inbound_resource_tracker.cancel_all_inbound_wait()
    }

    /// Queue a message for outbound delivery.
    ///
    /// Opportunistic messages that exceed the single-packet ceiling are
    /// transparently downgraded to Direct delivery.
    #[tracing::instrument(
        level = "debug",
        name = "router.send",
        skip_all,
        fields(
            destination_hash = %hex::encode(&message.destination_hash()[..8]),
            method = ?message.method,
            content_len = message.content_bytes().len(),
        ),
    )]
    #[deprecated(note = "use try_send() and handle the immediate routing result")]
    pub fn send(&mut self, message: LxMessage) {
        let _ = self.try_send(message);
    }

    /// Queue a message for outbound delivery and report immediate routing errors.
    ///
    /// Propagated delivery requires an outbound propagation node; otherwise the
    /// returned error owns the message after its failure callback has fired.
    /// This low-level method does not verify signatures or reject duplicate IDs.
    /// Use [`Self::submit_signed`] for signed-message preparation and duplicate checks.
    pub fn try_send(&mut self, mut message: LxMessage) -> Result<(), SendError> {
        if message.method == DeliveryMethod::Propagated && self.outbound_propagation_node.is_none()
        {
            message.progress = 0.0;
            if message.state != MessageState::Rejected {
                message.mark_failed();
            } else {
                message.notify_failed();
            }
            return Err(SendError::MissingOutboundPropagationNode(Box::new(message)));
        }

        if message.method == DeliveryMethod::Opportunistic
            && let Ok(packed) = message.pack_payload()
        {
            let content_size = packed
                .len()
                .saturating_sub(TIMESTAMP_SIZE + STRUCT_OVERHEAD);
            if self.is_plain_destination(&message.destination_hash()) {
                if content_size > PLAIN_PACKET_MAX_CONTENT {
                    return Err(SendError::ContentTooLarge {
                        message: Box::new(message),
                        size: content_size,
                        limit: PLAIN_PACKET_MAX_CONTENT,
                    });
                }
            } else if content_size > ENCRYPTED_PACKET_MAX_CONTENT {
                message.method = DeliveryMethod::Direct;
            }
        }

        let destination_type = if self.is_plain_destination(&message.destination_hash()) {
            rns_wire::flags::DestinationType::Plain
        } else {
            rns_wire::flags::DestinationType::Single
        };
        message.determine_transport_encryption(destination_type);
        message.state = MessageState::Outbound;
        self.pending_outbound.push(message);
        Ok(())
    }

    /// Apply router-owned ticket state before a caller signs `message`
    /// (`LXMRouter.handle_outbound`).
    ///
    /// Learned outbound tickets do not change signed fields and can be
    /// attached at any time. A requested reply ticket is a signed LXMF field,
    /// so it must be inserted before signing. The ticket is in the state store
    /// when this returns: no message can carry a ticket the router would not
    /// recognise after a restart.
    pub fn prepare_outbound(
        &mut self,
        message: &mut LxMessageDraft,
    ) -> Result<(), TicketPreparationError> {
        let destination = message.destination_hash();
        if message.outbound_ticket.is_none() {
            message.outbound_ticket = self.get_outbound_ticket(&destination);
        }
        if message.stamp_cost.is_none() {
            message.stamp_cost = self.get_stamp_cost(&destination);
        }
        if message.include_ticket
            && message.get_field(FIELD_TICKET).is_none()
            && let Some(ticket) = self.generate_ticket(destination, None)
        {
            let encoded = ticket
                .encode_field()
                .map_err(|e| TicketPreparationError::Encode(e.to_string()))?;
            message
                .set_msgpack_field(FIELD_TICKET, encoded)
                .map_err(|e| TicketPreparationError::Encode(e.to_string()))?;
        }
        Ok(())
    }

    /// Signatures freeze the body before recipient work; only finalized messages
    /// enter outbound queues. Deferred completion can never mutate another body.
    ///
    /// A message whose id is already queued, awaiting either its stamp or
    /// delivery, is refused with [`MessageError::AlreadyQueued`].
    pub fn submit_signed(&mut self, message: SignedLxMessage) -> Result<(), MessageError> {
        let id = message.message_id();
        if self.pending_deferred_stamps.contains_key(&id)
            || self.pending_outbound.iter().any(|m| m.message_id() == id)
        {
            return Err(MessageError::AlreadyQueued);
        }
        if message.method == DeliveryMethod::Propagated && self.outbound_propagation_node.is_none()
        {
            return Err(MessageError::PackFailed(
                "outbound propagation node is not configured".into(),
            ));
        }
        if self.config.ext.defer_stamp_generation
            && message.outbound_ticket().is_none()
            && message.stamp_cost().is_some()
        {
            self.defer_stamp(message);
            return Ok(());
        }
        let stamp = message.generate_recipient_stamp()?;
        self.try_send(message.finalize(stamp)?)
            .map_err(|e| MessageError::PackFailed(e.to_string()))
    }

    /// Restore a stored message for another delivery under the same id.
    ///
    /// The caller supplies the active identity's public key; the message must
    /// verify against it. Uses the current outbound ticket and the larger of
    /// the stored stamp-cost floor and the destination's current cost. Pass the
    /// returned signed message to [`Self::submit_signed`] for recipient work and queuing.
    pub fn restore_signed(
        &self,
        stored: &ResumableLxMessage,
        source_public_key: &[u8; 64],
        method: DeliveryMethod,
    ) -> Result<SignedLxMessage, MessageError> {
        let mut message = stored.unverified_message()?;
        message.verify(source_public_key)?;
        message.metadata = MessageMetadata {
            state: MessageState::Outbound,
            method,
            ..MessageMetadata::default()
        };
        let destination = message.destination_hash();
        let outbound_ticket = self.get_outbound_ticket(&destination);
        let current_cost = self.get_stamp_cost(&destination);
        let stamp_cost = match (stored.stamp_cost_floor(), current_cost) {
            (Some(floor), Some(current)) => Some(floor.max(current)),
            (floor, current) => floor.or(current),
        };
        Ok(SignedLxMessage::restored(
            message,
            outbound_ticket,
            stamp_cost,
        ))
    }

    /// Queue a message for stamp generation, after those already deferred.
    /// Replacing a queued message keeps its place.
    pub fn defer_stamp(&mut self, mut message: SignedLxMessage) {
        message.state = MessageState::Outbound;
        let id = message.message_id();
        if self.pending_deferred_stamps.insert(id, message).is_none() {
            self.deferred_stamp_order.retain(|queued| *queued != id);
            self.deferred_stamp_order.push_back(id);
        }
    }

    /// The oldest deferred message, as Python's insertion-ordered dict yields
    /// it (LXMRouter.py).
    fn next_deferred_stamp(&mut self) -> Option<[u8; 32]> {
        while let Some(id) = self.deferred_stamp_order.front() {
            if self.pending_deferred_stamps.contains_key(id) {
                return Some(*id);
            }
            self.deferred_stamp_order.pop_front();
        }
        // Entries placed directly in the public map have no recorded order.
        self.pending_deferred_stamps.keys().next().copied()
    }

    pub fn process_deferred_stamps(&mut self) {
        self.poll_active_deferred_stamp();
        if self.active_deferred_stamp.is_some() {
            return;
        }
        let Some(message_hash) = self.next_deferred_stamp() else {
            return;
        };
        let message = &self.pending_deferred_stamps[&message_hash];
        let cost = message.stamp_cost();
        let runtime = tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.runtime_handle.clone());
        match (cost, runtime) {
            (Some(cost), Some(runtime)) if message.outbound_ticket().is_none() => {
                let (handle, rx) = stamper::spawn_deferred_stamp_on(
                    &runtime,
                    message_hash,
                    cost,
                    STAMP_WORKBLOCK_EXPAND_ROUNDS,
                );
                self.active_deferred_stamp = Some(DeferredStampJob {
                    message_hash,
                    handle,
                    rx,
                });
            }
            _ => {
                if let Some(message) = self.pending_deferred_stamps.remove(&message_hash) {
                    match message.generate_recipient_stamp() {
                        Ok(stamp) => self.send_stamped(message, stamp),
                        Err(error) => {
                            tracing::error!(%error, "deferred stamp generation did not succeed");
                            Self::fail_unsent(message.into_unstamped());
                        }
                    }
                }
            }
        }
    }

    fn poll_active_deferred_stamp(&mut self) {
        let Some(mut job) = self.active_deferred_stamp.take() else {
            return;
        };
        let result = match job.rx.try_recv() {
            Err(oneshot::error::TryRecvError::Empty) => {
                self.active_deferred_stamp = Some(job);
                return;
            }
            result => result,
        };
        let Some(message) = self.pending_deferred_stamps.remove(&job.message_hash) else {
            return;
        };
        match result {
            Ok(stamper::DeferredStampResult::Success { stamp, .. }) => {
                self.send_stamped(message, Some(RecipientStamp::ProofOfWork(stamp)));
            }
            Ok(stamper::DeferredStampResult::Cancelled) => {
                let mut message = message.into_unstamped();
                message.state = MessageState::Cancelled;
                message.notify_failed();
            }
            Ok(stamper::DeferredStampResult::Failed(error)) => {
                tracing::error!(%error, "deferred stamp generation did not succeed");
                Self::fail_unsent(message.into_unstamped());
            }
            Err(_) => {
                tracing::error!("deferred stamp worker ended without a result");
                Self::fail_unsent(message.into_unstamped());
            }
        }
    }

    fn send_stamped(&mut self, message: SignedLxMessage, stamp: Option<RecipientStamp>) {
        match message.try_finalize(stamp) {
            Ok(message) => {
                let _ = self.try_send(message);
            }
            Err(failed) => {
                let (error, message) = *failed;
                tracing::error!(%error, "recipient stamp finalization failed");
                Self::fail_unsent(message);
            }
        }
    }

    /// Python `fail_message` for a message outside the outbound queue.
    fn fail_unsent(mut message: LxMessage) {
        message.progress = 0.0;
        if message.state != MessageState::Rejected {
            message.mark_failed();
        } else {
            message.notify_failed();
        }
    }

    pub fn allow(&mut self, identity_hash: [u8; 16]) {
        if !self.allowed.contains(&identity_hash) {
            self.allowed.push(identity_hash);
        }
    }

    pub fn disallow(&mut self, identity_hash: &[u8; 16]) {
        self.allowed.retain(|h| h != identity_hash);
    }

    pub fn allow_control(&mut self, identity_hash: [u8; 16]) {
        if !self.allowed_control.contains(&identity_hash) {
            self.allowed_control.push(identity_hash);
        }
    }

    pub fn disallow_control(&mut self, identity_hash: &[u8; 16]) {
        self.allowed_control.retain(|h| h != identity_hash);
    }

    /// Drop delivered messages whose source is `dest_hash` (Python
    /// `ignore_destination`). Propagation storage is unaffected, as in Python.
    pub fn ignore_destination(&mut self, dest_hash: [u8; 16]) {
        if !self.ignored.contains(&dest_hash) {
            self.ignored.push(dest_hash);
        }
    }

    pub fn unignore_destination(&mut self, dest_hash: &[u8; 16]) {
        self.ignored.retain(|h| h != dest_hash);
    }

    /// Whether messages from this source are ignored on delivery.
    pub fn is_ignored(&self, source_hash: &[u8; 16]) -> bool {
        self.ignored.contains(source_hash)
    }

    /// Mark an outbound destination as PLAIN, as a Python `LXMessage` built
    /// for an `RNS.Destination.PLAIN`: opportunistic messages to it go out as
    /// unencrypted PLAIN packets of at most [`PLAIN_PACKET_MAX_CONTENT`].
    pub fn register_plain_destination(&mut self, dest_hash: [u8; 16]) {
        self.plain_destinations.insert(dest_hash);
    }

    pub fn deregister_plain_destination(&mut self, dest_hash: &[u8; 16]) {
        self.plain_destinations.remove(dest_hash);
    }

    pub fn is_plain_destination(&self, dest_hash: &[u8; 16]) -> bool {
        self.plain_destinations.contains(dest_hash)
    }

    /// Record a destination's latest announce app data for Python
    /// `LXMessage.determine_compression_support`, which every send applies.
    pub fn update_compression_support(&mut self, dest_hash: [u8; 16], app_data: Option<&[u8]>) {
        if app_data.is_some_and(|data| {
            !data.is_empty() && !crate::handlers::compression_support_from_app_data(data)
        }) {
            self.compression_unsupported.insert(dest_hash);
        } else {
            self.compression_unsupported.remove(&dest_hash);
        }
    }

    /// Whether sends to `dest_hash` may compress, from its latest announce.
    pub fn compression_supported(&self, dest_hash: &[u8; 16]) -> bool {
        !self.compression_unsupported.contains(dest_hash)
    }

    /// Python `LXMessage.send` re-reads compression support for its recipient on every send.
    fn message_compression_supported(&self, i: usize) -> bool {
        self.compression_supported(&self.pending_outbound[i].destination_hash())
    }

    pub fn prioritise(&mut self, identity_hash: [u8; 16], level: u8) {
        self.prioritized.insert(identity_hash, level);
        self.propagation_store.prioritise_destination(identity_hash);
    }

    pub fn unprioritise(&mut self, identity_hash: &[u8; 16]) {
        self.prioritized.remove(identity_hash);
        self.propagation_store
            .unprioritise_destination(identity_hash);
    }

    pub fn block(&mut self, identity_hash: [u8; 16]) {
        if !self.blocked.contains(&identity_hash) {
            self.blocked.push(identity_hash);
        }
    }

    pub fn unblock(&mut self, identity_hash: &[u8; 16]) {
        self.blocked.retain(|h| h != identity_hash);
    }

    /// An empty allow-list admits every identity not blocked. This helper does
    /// not consult [`Self::requires_authentication`] or verify an identity proof.
    pub fn is_allowed(&self, identity_hash: &[u8; 16]) -> bool {
        if !self.blocked.contains(identity_hash) {
            self.allowed.is_empty() || self.allowed.contains(identity_hash)
        } else {
            false
        }
    }

    pub fn is_control_allowed(&self, identity_hash: &[u8; 16]) -> bool {
        self.allowed_control.contains(identity_hash)
    }

    /// Configured authentication requirement for the embedding delivery adapter.
    /// This getter does not enforce access; [`Self::is_allowed`] is a separate check.
    pub fn requires_authentication(&self) -> bool {
        self.config.ext.auth_required
    }

    /// Set the authentication requirement consumed by the embedding adapter.
    /// This does not change [`Self::is_allowed`] or validate incoming messages itself.
    pub fn set_authentication(&mut self, required: bool) {
        self.config.ext.auth_required = required;
    }

    /// Retention preference passed to [`crate::propagation_client::PropagationClient`].
    /// The current client retains previously known haves when enabled; newly
    /// downloaded messages accepted through admission are still purged.
    pub fn retain_node_lxms(&self) -> bool {
        self.config.ext.retain_synced_on_node
    }

    /// Set the retention preference for the embedding propagation client.
    /// The adapter must copy it to the client. See [`Self::retain_node_lxms`]
    /// for the current known-haves-only scope.
    pub fn set_retain_node_lxms(&mut self, retain: bool) {
        self.config.ext.retain_synced_on_node = retain;
    }

    /// Size-culling target for the router's propagation index, in bytes.
    /// `None` disables size-based culling.
    pub fn message_storage_limit(&self) -> Option<usize> {
        self.config.ext.message_storage_limit
    }

    /// Set the propagation index's size-culling target in bytes. `None` disables
    /// size-based culling; the setter does not cull immediately or impose a disk quota.
    /// Culling runs through [`Self::cull_propagation`] or enabled periodic jobs.
    pub fn set_message_storage_limit(&mut self, limit: Option<usize>) {
        self.config.ext.message_storage_limit = limit;
    }

    /// Byte count recorded by the router's in-memory propagation index.
    /// This does not inspect files or a separately hosted [`crate::propagation_node::PropagationNode`].
    pub fn message_storage_size(&self) -> usize {
        self.propagation_store.total_size()
    }

    /// The reply ticket to include in a message to `destination_hash`
    /// (`LXMRouter.generate_ticket`): none within [`TICKET_INTERVAL`] of the
    /// last one delivered there, else the issued ticket with more than
    /// [`TICKET_RENEW`] of validity left, else a new one valid for
    /// `expiry_secs` (default [`TICKET_EXPIRY`]).
    ///
    /// A new ticket is returned only once the state store has committed it and
    /// flushed it to disk. Upstream returns it even when the write failed; here
    /// the message then goes without a ticket, as it does while `state.db`
    /// could not be opened, because the recipient's replies would stop
    /// validating after a restart.
    pub fn generate_ticket(
        &mut self,
        destination_hash: [u8; 16],
        expiry_secs: Option<u64>,
    ) -> Option<Ticket> {
        let now = now_f64();
        let expires = now + expiry_secs.unwrap_or(TICKET_EXPIRY) as f64;
        let token: [u8; TICKET_LENGTH] = rand::random();
        let durable = !self.state_store.is_fallback();
        let outcome = self.state_store.call(move |s| {
            // A failed read counts as no row, as `LXMFStore` returns `None`.
            if let Ok(Some(last)) = s.get_last_ticket_delivery(&destination_hash)
                && now - last < TICKET_INTERVAL as f64
            {
                return Ok(None);
            }
            if let Ok(Some(reusable)) =
                s.get_reusable_inbound_ticket(&destination_hash, TICKET_RENEW as f64)
            {
                return Ok(Some(reusable));
            }
            if !durable {
                return Ok(None);
            }
            let mut stored = Ok(());
            s.synced(&mut |s| stored = s.store_inbound_ticket(&destination_hash, &token, expires))?;
            stored.map(|()| Some((expires, token)))
        });
        match outcome {
            Ok(ticket) => {
                ticket.map(|(expires, token)| Ticket::new(token, destination_hash, expires))
            }
            Err(error) => {
                tracing::error!(%error, "could not save inbound ticket in the LXMF state store; sending without a ticket");
                None
            }
        }
    }

    /// Record a ticket received from `destination_hash` for stamping messages to it.
    ///
    /// Python reference: `LXMRouter.remember_ticket`.
    pub fn remember_ticket(&mut self, destination_hash: [u8; 16], token: [u8; 16], expires: f64) {
        self.state_store.write("remember ticket", move |s| {
            s.remember_ticket(&destination_hash, expires, &token)
        });
    }

    /// Return the currently stored valid outbound ticket for `destination_hash`.
    ///
    /// Python reference: `LXMRouter.get_outbound_ticket`.
    pub fn get_outbound_ticket(&self, destination_hash: &[u8; 16]) -> Option<[u8; 16]> {
        let destination = *destination_hash;
        self.store_read("recall outbound ticket", move |s| {
            s.get_outbound_ticket(&destination)
        })
    }

    /// Returns the expiry (Unix epoch seconds) of the valid ticket for `destination_hash`.
    ///
    /// Python reference: `LXMRouter.get_outbound_ticket_expiry`.
    pub fn get_outbound_ticket_expiry(&self, destination_hash: &[u8; 16]) -> Option<f64> {
        let destination = *destination_hash;
        self.store_read("recall outbound ticket expiry", move |s| {
            s.get_outbound_ticket_expiry(&destination)
        })
    }

    /// The unexpired tickets issued to `destination_hash`, against which its
    /// stamps are checked; `None` when there are none.
    ///
    /// Python reference: `LXMRouter.get_inbound_tickets`.
    pub fn get_inbound_tickets(&self, destination_hash: &[u8; 16]) -> Option<Vec<[u8; 16]>> {
        let destination = *destination_hash;
        self.store_read("recall inbound tickets", move |s| {
            s.get_inbound_tickets(&destination)
        })
    }

    /// A store read on behalf of the caller. A failure is logged and reads as
    /// no row, as `LXMFStore`'s getters return `None`.
    fn store_read<T: Send + 'static>(
        &self,
        what: &'static str,
        job: impl FnOnce(&mut dyn crate::state_store::Backend) -> Result<Option<T>, StateStoreError>
        + Send
        + 'static,
    ) -> Option<T> {
        self.state_store
            .call(job)
            .inspect_err(
                |error| tracing::error!(%error, "could not {what} from the LXMF state store"),
            )
            .ok()
            .flatten()
    }

    /// Cancel a message in the router's outbound or deferred-stamp queue
    /// (Python `cancel_outbound`): it becomes [`MessageState::Cancelled`] whatever
    /// its prior state, leaves the queue and its failure callback runs. Returns
    /// `true` when found. A matching active stamp worker receives a cooperative
    /// cancellation request. The embedding runtime must separately cancel any
    /// Link/Resource work it already owns.
    pub fn cancel_outbound(&mut self, message_hash: &[u8; 32]) -> bool {
        if let Some(pos) = self
            .pending_outbound
            .iter()
            .position(|m| &m.message_id() == message_hash)
        {
            let mut msg = self.pending_outbound.remove(pos);
            msg.state = MessageState::Cancelled;
            msg.notify_failed();
            return true;
        }

        if let Some(msg) = self.pending_deferred_stamps.remove(message_hash) {
            let mut message = msg.into_unstamped();
            message.state = MessageState::Cancelled;
            message.notify_failed();
            let active_matches = self
                .active_deferred_stamp
                .as_ref()
                .is_some_and(|job| job.message_hash == *message_hash);
            if active_matches && let Some(job) = self.active_deferred_stamp.take() {
                job.handle.cancel();
            }
            return true;
        }

        false
    }

    /// Mark a pending outbound message delivered and remove it from the
    /// outbound queue. A message that went over a slow path asks for another
    /// outbound pass ([`Self::take_outbound_kick`]).
    pub fn mark_outbound_delivered(&mut self, message_hash: &[u8; 32]) -> bool {
        let Some(pos) = self
            .pending_outbound
            .iter()
            .position(|m| &m.message_id() == message_hash)
        else {
            return false;
        };

        let msg = self.pending_outbound.remove(pos);
        self.outbound_kick |= msg.sent_on_slow_path;
        self.complete_outbound_message(msg);
        true
    }

    /// Mark a pending propagated message accepted by the propagation node
    /// (Python `__mark_propagated`) and remove it from the outbound queue.
    pub fn mark_outbound_propagated(&mut self, message_hash: &[u8; 32]) -> bool {
        let Some(pos) = self
            .pending_outbound
            .iter()
            .position(|m| &m.message_id() == message_hash)
        else {
            return false;
        };
        let mut msg = self.pending_outbound.remove(pos);
        self.outbound_kick |= msg.sent_on_slow_path;
        let destination = msg.destination_hash();
        if !self.destination_retains.contains(&destination) {
            if self.destination_retains.len() == MAX_PENDING_RETAINS {
                self.destination_retains.pop_front();
            }
            self.destination_retains.push_back(destination);
        }
        if msg.state != MessageState::Sent {
            msg.state = MessageState::Sent;
            msg.progress = 1.0;
            msg.notify_delivered();
        }
        true
    }

    /// Complete an outbound message whose in-flight ownership moved from the
    /// router queue into an embedding runtime.
    ///
    /// Opportunistic packet delivery is asynchronous: the network accepts the
    /// packet first and authenticates a delivery proof later. Embedders retain
    /// the message between those events and return it here only after proof so
    /// ticket-delivery accounting and callbacks reflect the observable result.
    pub fn complete_outbound_message(&mut self, mut msg: LxMessage) {
        if msg.fields().contains(FIELD_TICKET) {
            let (destination, now) = (msg.destination_hash(), now_f64());
            self.state_store
                .write("record last ticket delivery", move |s| {
                    s.mark_last_ticket_delivery(&destination, now)
                });
        }
        let destination = msg.destination_hash();
        if !self.destination_retains.contains(&destination) {
            if self.destination_retains.len() == MAX_PENDING_RETAINS {
                self.destination_retains.pop_front();
            }
            self.destination_retains.push_back(destination);
        }
        msg.mark_delivered();
    }

    /// Destinations that received a delivered message since the last call.
    ///
    /// Python's router retains each one's announce data in Reticulum so its
    /// identity outlives its path (LXMRouter.py). Send each as
    /// `TransportQuery::RetainDestination` through the control plane, which
    /// forwards to a shared instance. Up to 256 distinct destinations are kept
    /// in insertion order; a repeat delivery does not refresh an existing entry's position.
    pub fn take_destination_retains(&mut self) -> Vec<[u8; 16]> {
        self.destination_retains.drain(..).collect()
    }

    /// Fail a pending outbound message (Python `fail_message`) and remove it
    /// from the outbound queue.
    pub fn mark_outbound_failed(&mut self, message_hash: &[u8; 32]) -> bool {
        let Some(pos) = self
            .pending_outbound
            .iter()
            .position(|m| &m.message_id() == message_hash)
        else {
            return false;
        };
        self.fail_pending(pos);
        true
    }

    /// Mark a pending outbound message rejected and remove it from the
    /// outbound queue.
    pub fn mark_outbound_rejected(&mut self, message_hash: &[u8; 32]) -> bool {
        let Some(pos) = self
            .pending_outbound
            .iter()
            .position(|m| &m.message_id() == message_hash)
        else {
            return false;
        };

        let mut msg = self.pending_outbound.remove(pos);
        msg.mark_rejected();
        msg.notify_failed();
        true
    }

    /// Get the recorded progress for a queued or deferred message. The value is
    /// returned unchanged; caller-written metadata is not clamped here.
    ///
    /// Python reference: `LXMRouter.get_outbound_progress`.
    pub fn get_outbound_progress(&self, message_hash: &[u8; 32]) -> Option<f64> {
        self.pending_outbound
            .iter()
            .find(|m| &m.message_id() == message_hash)
            .map(|m| m.progress)
            .or_else(|| {
                self.pending_deferred_stamps
                    .get(message_hash)
                    .map(|m| m.progress)
            })
    }

    /// The stored stamp cost for a destination; the same read as
    /// [`Self::get_stamp_cost`]. Unlike Python's same-named message-ID
    /// lookup, this API takes a destination hash.
    pub fn get_outbound_lxm_stamp_cost(&self, destination_hash: &[u8; 16]) -> Option<f64> {
        self.get_stamp_cost(destination_hash)
    }

    /// Return the recipient stamp cost recorded on a deferred message.
    /// Despite this method's name, it reads only `pending_deferred_stamps` and
    /// does not return the separate propagation-node admission stamp target.
    pub fn get_outbound_lxm_propagation_stamp_cost(&self, message_hash: &[u8; 32]) -> Option<f64> {
        self.pending_deferred_stamps
            .get(message_hash)
            .and_then(|m| m.stamp_cost())
    }

    /// Whether a message or transient ID is recorded as delivered
    /// (`LXMRouter.has_message`). Durable discard/deletion decisions can also
    /// record one; presence does not prove a message file exists.
    pub fn has_message(&self, transient_id: &PropagationTransientId) -> bool {
        let id = *transient_id;
        self.state_store
            .call(move |s| s.has_delivered(&id))
            .inspect_err(|error| tracing::error!(%error, "could not query delivered transient ID in the LXMF state store"))
            .unwrap_or(false)
    }

    /// Record a message ID as delivered and invoke the registered callback.
    /// A message from an ignored source returns `false` and is not recorded
    /// (Python `lxmf_delivery`). With `allow_duplicate = false`, an ID already
    /// delivered returns `false`; with `true`, repeated calls may invoke the
    /// callback again.
    /// This compatibility helper does not verify the message, persist local
    /// effects or record a distinct ciphertext transient ID. Use the reservation
    /// and durable-receipt commit path for application admission.
    pub fn deliver_inbound(&mut self, message: &LxMessage, allow_duplicate: bool) -> bool {
        // LXMRouter.py: ignored sources are dropped before dedup.
        if self.is_ignored(&message.source_hash()) {
            return false;
        }
        if !self.claim_delivered(message.message_id(), allow_duplicate) {
            return false;
        }
        if let Some(ref callback) = self.delivery_callback {
            callback(message);
        }
        true
    }

    /// Claim a delivered ID before the delivery is acted on, as `lxmf_delivery`
    /// does: `conditionally_claim_delivered`, or `mark_locally_delivered` when
    /// duplicates are allowed. The write is awaited and flushed, so the claim
    /// is on disk before any callback runs. Returns `false` only for an ID the
    /// store already holds; a failed write is logged and the message counts as
    /// new, as `LXMFStore._claim` treats it.
    fn claim_delivered(&mut self, id: PropagationTransientId, allow_duplicate: bool) -> bool {
        let now = now_f64();
        self.state_store
            .call_synced(move |s| {
                if allow_duplicate {
                    s.mark_locally_delivered(&id, now).map(|()| true)
                } else {
                    s.conditionally_claim_delivered(&id, now)
                }
            })
            .unwrap_or_else(|error| {
                tracing::error!(%error, "could not claim delivered transient ID in the LXMF state store, treating as claimed");
                true
            })
    }

    /// Claim a processed ID as `lxmf_propagation` does:
    /// `conditionally_claim_processed`, or `unconditionally_mark_processed` when
    /// duplicates are allowed. Awaited and flushed, and a failed write counts
    /// as new, like [`Self::claim_delivered`]. The ID also enters the in-memory
    /// index the propagation node shares.
    fn claim_processed(&mut self, id: PropagationTransientId, allow_duplicate: bool) -> bool {
        let now = now_f64();
        self.propagation_store.claim_processed(id, now);
        self.state_store
            .call_synced(move |s| {
                if allow_duplicate {
                    s.unconditionally_mark_processed(&id, now).map(|()| true)
                } else {
                    s.conditionally_claim_processed(&id, now)
                }
            })
            .unwrap_or_else(|error| {
                tracing::error!(%error, "could not claim processed transient ID in the LXMF state store, treating as claimed");
                true
            })
    }

    /// Write processed IDs that propagation intake stored
    /// (`unconditionally_mark_processed` in `lxmf_propagation`). The intake has
    /// already made its duplicate decision, so nothing waits for the write, and
    /// it is committed at upstream's level.
    pub fn record_processed_claims(&mut self, ids: &[(PropagationTransientId, f64)]) {
        let ids = ids.to_vec();
        self.state_store
            .write("mark processed transient IDs", move |s| {
                ids.iter()
                    .try_for_each(|(id, at)| s.unconditionally_mark_processed(id, *at))
            });
    }

    /// Reserve a message ID before local disk/DB work. An existing reservation
    /// for that ID returns `None`; this does not check the delivered cache or
    /// authenticate the message. No ticket learning, dedupe publication or callback
    /// occurs here. Return the reservation to this instance to abort or commit it.
    pub fn reserve_inbound(&mut self, message: &LxMessage) -> Option<InboundReservation> {
        let message_id = message.message_id();
        if self.inbound_reservations.contains_key(&message_id) {
            return None;
        }
        self.next_inbound_reservation = self.next_inbound_reservation.wrapping_add(1);
        let nonce = self.next_inbound_reservation;
        self.inbound_reservations.insert(message_id, nonce);
        Some(InboundReservation { message_id, nonce })
    }

    pub fn abort_inbound(&mut self, reservation: InboundReservation) {
        if self.inbound_reservations.get(&reservation.message_id) == Some(&reservation.nonce) {
            self.inbound_reservations.remove(&reservation.message_id);
        }
    }

    /// Complete a matching reservation after the adapter has obtained a durable
    /// receipt. Records both message and transient IDs; learns a ticket only from
    /// a matching verified message with a committed/duplicate disposition.
    /// Returns whether the new-commit delivery path ran; `false` also covers
    /// duplicates, discards, ignored sources and mismatched reservations. An
    /// ignored source records only the transient ID, not the message ID. The
    /// caller establishes identity/node scope and durable effects before
    /// invoking this method.
    pub fn commit_inbound(
        &mut self,
        reservation: InboundReservation,
        message: &LxMessage,
        receipt: &crate::admission::DurableAdmissionReceipt,
        verified: Option<&VerifiedLxMessage<'_>>,
    ) -> bool {
        if reservation.message_id != message.message_id()
            || receipt.record().message_id != message.message_id()
            || self.inbound_reservations.get(&reservation.message_id) != Some(&reservation.nonce)
        {
            return false;
        }
        self.inbound_reservations.remove(&reservation.message_id);
        if matches!(
            receipt.record().disposition,
            crate::admission::DurableDisposition::Committed
                | crate::admission::DurableDisposition::Duplicate
        ) && let Some(verified) = verified
            && verified.message().wire_bytes() == message.wire_bytes()
        {
            self.learn_ticket_from_inbound(verified);
        }
        let (transient_id, message_id) =
            (receipt.record().scope.transient_id, message.message_id());
        // Python lxmf_delivery drops ignored sources before claiming the message id.
        let ignored = self.is_ignored(&message.source_hash());
        let now = now_f64();
        self.propagation_store.claim_processed(transient_id, now);
        // The claims of `lxmf_propagation` and `lxmf_delivery`, in one flushed transaction.
        let new_message = self
            .state_store
            .call_synced(move |s| {
                s.mark_locally_delivered(&transient_id, now)?;
                s.unconditionally_mark_processed(&transient_id, now)?;
                if ignored {
                    return Ok(false);
                }
                s.conditionally_claim_delivered(&message_id, now)
            })
            .unwrap_or_else(|error| {
                tracing::error!(%error, "could not claim an admitted message in the LXMF state store, treating as claimed");
                !ignored
            });
        if new_message
            && receipt.record().disposition == crate::admission::DurableDisposition::Committed
        {
            if let Some(ref callback) = self.delivery_callback {
                callback(message);
            }
            true
        } else {
            false
        }
    }

    pub fn learn_ticket_from_inbound(&mut self, verified: &VerifiedLxMessage<'_>) -> bool {
        let message = verified.message();
        let Some(encoded) = message.fields().get(FIELD_TICKET) else {
            return false;
        };
        let Some(ticket) =
            Ticket::decode_field(message.source_hash(), encoded.encoded(), now_f64())
        else {
            return false;
        };
        self.remember_ticket(ticket.destination_hash, ticket.token, ticket.expires);
        true
    }

    /// Ingest a paper URI as Python `LXMRouter.ingest_lxm_uri`: the transient id
    /// (full hash of the paper bytes) is claimed in the processed cache, then the
    /// decrypted message goes to [`Self::deliver_inbound`] with method
    /// Propagated and the transient id is recorded as delivered. A repeated
    /// URI returns [`PaperIngest::Duplicate`] unless `allow_duplicate` is set.
    /// No signature verification or stamp enforcement happens here, and the
    /// returned message is unverified.
    pub fn ingest_lxm_uri<F>(
        &mut self,
        uri: &str,
        allow_duplicate: bool,
        decrypt_fn: F,
    ) -> Result<PaperIngest, MessageError>
    where
        F: FnOnce(&[u8]) -> Result<Vec<u8>, MessageError>,
    {
        let (destination_hash, encrypted) = LxMessage::decode_paper_uri(uri)?;
        let mut lxmf_data = Vec::with_capacity(DESTINATION_LENGTH + encrypted.len());
        lxmf_data.extend_from_slice(&destination_hash);
        lxmf_data.extend_from_slice(&encrypted);
        let transient_id = rns_crypto::sha::full_hash(&lxmf_data);
        if !allow_duplicate
            && (self.propagation_store.contains(&transient_id)
                || !self.claim_processed(transient_id, false))
        {
            return Ok(PaperIngest::Duplicate);
        }
        if allow_duplicate {
            self.claim_processed(transient_id, true);
        }

        let mut packed = destination_hash.to_vec();
        packed.extend_from_slice(&decrypt_fn(&encrypted)?);
        let delivered = LxMessage::unpack(&packed).map(|mut message| {
            message.method = DeliveryMethod::Propagated;
            message.representation = DeliveryRepresentation::Paper;
            message.transport_encrypted = true;
            message.transport_encryption = Some(rns_identity::identity::CURVE.to_string());
            self.deliver_inbound(&message, allow_duplicate);
            message
        });
        // `lxmf_propagation` marks the transient ID after the delivery attempt,
        // also when the decrypted bytes did not unpack.
        self.claim_delivered(transient_id, true);
        Ok(PaperIngest::Delivered(Box::new(delivered?)))
    }

    /// Replace the router-wide callback used by inbound delivery/commit helpers.
    /// It runs synchronously in the calling thread; duplicate/discard behavior
    /// depends on the helper used.
    ///
    /// Python reference: `LXMRouter.register_delivery_callback`.
    pub fn register_delivery_callback<F>(&mut self, callback: F)
    where
        F: Fn(&LxMessage) + Send + 'static,
    {
        self.delivery_callback = Some(Box::new(callback));
    }

    /// Open the router's storage in `state_dir`: the LXMF 1.3.0 store
    /// `state_dir/state.db` and the node statistics file.
    ///
    /// The msgpack caches the store replaced (`local_deliveries`,
    /// `locally_processed`, `outbound_stamp_costs`, `available_tickets`) are
    /// imported in that order, each in one transaction, and renamed to
    /// `<name>.imported` after its commit (`LXMRouter.__import_legacy_storage`).
    /// Expired rows are then cleaned as upstream cleans them at start-up.
    ///
    /// A store that cannot be opened, is corrupt, or carries a newer version
    /// never fails this call: the state is kept in memory for the session, the
    /// old caches stay where they are, and one error line names the file and
    /// the remedy. Only an unreadable node statistics file is an error.
    pub fn load_state(&mut self, state_dir: &std::path::Path) -> std::io::Result<()> {
        use crate::state_store::legacy::{self, Source};

        self.state_store = Self::open_state_store(state_dir);
        let durable = self.state_store.is_file_backed();

        for source in Source::ALL {
            let name = source.file_name();
            let file = state_dir.join(name);
            if !file.is_file() {
                continue;
            }
            let outcome = self.state_store.call(move |s| {
                Ok(if durable {
                    legacy::import(s, source, &file)
                } else {
                    // The session's memory gets the rows; the file stays for a later import.
                    legacy::read_rows(source, &file).and_then(|rows| {
                        s.apply_imported(&rows).map_err(legacy::ImportError::Store)
                    })
                })
            });
            match outcome {
                Ok(Ok(rows)) => {
                    tracing::debug!(
                        rows,
                        file = name,
                        "imported legacy cache into the LXMF state store"
                    )
                }
                Ok(Err(error)) => {
                    tracing::error!(
                        file = name,
                        "legacy cache not imported into the LXMF state store: {error}"
                    )
                }
                Err(error) => {
                    tracing::error!(%error, file = name, "legacy cache not imported into the LXMF state store")
                }
            }
        }
        self.import_delivery_claims(state_dir, durable);

        // `LXMRouter.__import_legacy_storage` ends with these four.
        self.clean_transient_id_caches();
        self.cull_stamp_costs();
        self.clean_available_tickets();
        self.state_store.write("run incremental vacuum", |s| {
            s.incremental_vacuum(STORE_VACUUM_PAGES).map(|_| ())
        });

        // The propagation node dedupes its intake against the processed IDs.
        match self.state_store.call(|s| s.processed_ids()) {
            Ok(processed) => self
                .propagation_store
                .replace_locally_processed(processed.into_iter().collect()),
            Err(error) => {
                tracing::error!(%error, "could not read processed transient IDs from the LXMF state store")
            }
        }

        let stats = crate::persist::load_node_stats(state_dir)?;
        self.client_propagation_messages_received = stats.client_propagation_messages_received;
        self.client_propagation_messages_served = stats.client_propagation_messages_served;
        self.unpeered_propagation_incoming = stats.unpeered_propagation_incoming;
        self.unpeered_propagation_rx_bytes = stats.unpeered_propagation_rx_bytes;
        Ok(())
    }

    /// `state_dir/state.db`, or the in-memory store when it cannot be used
    /// (`LXMRouter.__init__` falls back to the old files instead).
    fn open_state_store(state_dir: &std::path::Path) -> StateStoreHandle {
        #[cfg(feature = "sqlite-store")]
        {
            let path = state_dir.join(crate::state_store::FILE_NAME);
            let opened = std::fs::create_dir_all(state_dir)
                .map_err(|e| StateStoreError::Open(e.to_string()))
                .and_then(|()| StateStoreHandle::open_file(&path));
            match opened {
                Ok(store) => store,
                Err(error) => {
                    tracing::error!(
                        "LXMF state store {} cannot be used ({error}). Stamp costs, tickets, and \
                         message deduplication are kept in memory until this process exits. To \
                         start a new store, stop this program and remove state.db, state.db-wal, \
                         and state.db-shm there; if the file was written by a newer version, \
                         update instead",
                        path.display()
                    );
                    StateStoreHandle::fallback()
                }
            }
        }
        #[cfg(not(feature = "sqlite-store"))]
        {
            let _ = state_dir;
            StateStoreHandle::in_memory()
        }
    }

    /// Fold the `delivery_claims` journal of earlier releases into the store.
    /// It has no upstream counterpart: every claim is now written to the store
    /// before its delivery, so the file is removed once its records commit.
    fn import_delivery_claims(&mut self, state_dir: &std::path::Path, durable: bool) {
        use crate::state_store::ImportRow;

        let (delivered, processed) = match crate::persist::load_delivery_claims(state_dir) {
            Ok(claims) => claims,
            Err(error) => {
                tracing::error!(%error, "could not read delivery claims");
                return;
            }
        };
        if delivered.is_empty() && processed.is_empty() {
            return;
        }
        let rows: Vec<ImportRow> = delivered
            .into_iter()
            .map(|(id, at)| ImportRow::Delivered(id, at))
            .chain(
                processed
                    .into_iter()
                    .map(|(id, at)| ImportRow::Processed(id, at)),
            )
            .collect();
        match self.state_store.call(move |s| s.apply_imported(&rows)) {
            Ok(_) if durable => {
                if let Err(error) = crate::persist::clear_delivery_claims(state_dir) {
                    tracing::warn!(%error, "could not remove imported delivery claims");
                }
            }
            Ok(_) => {}
            Err(error) => tracing::error!(%error, "delivery claims not imported"),
        }
    }

    /// Run `cull` up to [`STORE_CULL_CHUNKS`] times, stopping at the first
    /// empty pass; `LXMRouter.__cull_store`.
    fn cull_store(
        store: &mut dyn crate::state_store::Backend,
        mut cull: impl FnMut(&mut dyn crate::state_store::Backend) -> Result<usize, StateStoreError>,
    ) -> Result<(), StateStoreError> {
        for _ in 0..STORE_CULL_CHUNKS {
            if cull(store)? == 0 {
                break;
            }
        }
        Ok(())
    }

    /// `LXMRouter.clean_transient_id_caches`.
    fn clean_transient_id_caches(&mut self) {
        let now = now_f64();
        self.propagation_store.clean_transient_caches(now);
        let cutoff = now - MESSAGE_EXPIRY as f64 * 6.0;
        self.state_store.write("cull transient IDs", move |s| {
            Self::cull_store(s, |s| s.cull_delivered(cutoff, STORE_CULL_ROWS))?;
            Self::cull_store(s, |s| s.cull_processed(cutoff, STORE_CULL_ROWS))
        });
    }

    /// `LXMRouter.clean_available_tickets`.
    fn clean_available_tickets(&mut self) {
        let now = now_f64();
        self.state_store.write("cull tickets", move |s| {
            Self::cull_store(s, |s| s.cull_tickets_outbound(now, STORE_CULL_ROWS))?;
            Self::cull_store(s, |s| {
                s.cull_tickets_inbound(now - TICKET_GRACE as f64, STORE_CULL_ROWS)
            })
        });
    }

    /// Clone the state written by [`Self::save_state`] into one owned value.
    /// Embedders can take this snapshot while holding the router lock,
    /// release the lock, and perform persistence through
    /// [`RouterStateSnapshot::save_state`].
    pub fn state_snapshot(&self) -> RouterStateSnapshot {
        RouterStateSnapshot {
            node_stats: crate::persist::PersistedNodeStats {
                client_propagation_messages_received: self.client_propagation_messages_received,
                client_propagation_messages_served: self.client_propagation_messages_served,
                unpeered_propagation_incoming: self.unpeered_propagation_incoming,
                unpeered_propagation_rx_bytes: self.unpeered_propagation_rx_bytes,
            },
        }
    }

    /// Write the node statistics to `state_dir`. Everything else
    /// [`Self::load_state`] restores is already in `state.db`.
    pub fn save_state(&self, state_dir: &std::path::Path) -> std::io::Result<()> {
        self.state_snapshot().save_state(state_dir)
    }

    /// One peer-sync job pass of Python `LXMRouter.sync_peers()`: remove
    /// non-static peers unreachable for [`MAX_UNREACHABLE`] and choose at most
    /// one peer to sync. Peers that conclusively processed the current store
    /// generation are skipped. The caller performs the sync attempt and
    /// deletes persisted state for the culled peers.
    pub fn sync_peers(&mut self, now: f64, offer_generation: u64) -> PeerSyncPass {
        let culled: Vec<[u8; 16]> = self
            .peers
            .iter()
            .filter(|(hash, peer)| {
                peer.unreachable_too_long(now) && !self.static_peers.contains(hash)
            })
            .map(|(hash, _)| *hash)
            .collect();
        for hash in &culled {
            self.peers.remove(hash);
        }
        let candidates: Vec<&LxmPeer> = self
            .peers
            .values()
            // A long-unreachable static peer is kept but not synced.
            .filter(|peer| {
                !peer.unreachable_too_long(now) && peer.needs_offer_generation(offer_generation)
            })
            .collect();
        let selected = crate::peer::select_sync_peer(&candidates, now)
            .map(|index| candidates[index].destination_hash);
        PeerSyncPass { culled, selected }
    }

    /// Python `flush_peer_distribution_queue()`: queue each newly stored
    /// message for every current peer except the one it came from.
    pub fn flush_peer_distribution(
        &mut self,
        entries: &[(PropagationTransientId, Option<[u8; 16]>)],
    ) {
        for (peer_hash, peer) in self.peers.iter_mut() {
            for (transient_id, from_peer) in entries {
                if *from_peer != Some(*peer_hash) {
                    peer.add_unhandled_message(transient_id);
                }
            }
        }
    }

    /// Python `LXMRouter.peer()`: a new peer is refused once `max_peers` is reached.
    pub fn add_peer(&mut self, peer: LxmPeer) -> bool {
        if self.peers.len() >= self.config.max_peers {
            return false;
        }
        self.peers.insert(peer.destination_hash, peer);
        true
    }

    /// Add or refresh a peer from announce data. New peers count toward
    /// `max_peers`; static peers bypass autopeer and hop-depth gates.
    /// Other peers require autopeer enabled and, when hops are known, an allowed
    /// depth. Excess peering cost is refused and can remove an existing peer on
    /// a non-stale policy announce. The caller supplies authenticated, finite data.
    pub fn autopeer(&mut self, candidate: AutopeerCandidate) -> bool {
        let AutopeerCandidate {
            destination_hash,
            timebase,
            transfer_limit,
            sync_limit,
            stamp_cost,
            stamp_flexibility,
            peering_cost,
            metadata,
            hops,
        } = candidate;
        let configured_static = self.static_peers.contains(&destination_hash);

        // Python LXMRouter.peer() (LXMRouter.py): a peering cost
        // above our accepted maximum refuses the peering — and breaks an
        // existing one only when that policy announce is not stale.
        if peering_cost.unwrap_or(0.0) > self.config.ext.max_peering_cost {
            if self
                .peers
                .get(&destination_hash)
                .is_some_and(|peer| timebase >= peer.peering_timebase)
            {
                self.remove_peer(&destination_hash);
            }
            return false;
        }

        // Configured static peers always consume newer policy announces.
        // Automatically discovered peers remain governed by the live
        // autopeer/range policy, matching the upstream announce handler.
        if let Some(peer) = self.peers.get(&destination_hash) {
            let static_peer = configured_static || peer.is_static;
            if !static_peer && !self.config.autopeer {
                return false;
            }
            if !static_peer && hops.is_some_and(|h| h as usize > self.config.ext.autopeer_maxdepth)
            {
                if timebase >= peer.peering_timebase {
                    self.remove_peer(&destination_hash);
                }
                return false;
            }
        }
        if let Some(peer) = self.peers.get_mut(&destination_hash) {
            let refreshed = peer.refresh_from_announce_with_metadata(
                timebase,
                transfer_limit,
                sync_limit,
                stamp_cost,
                stamp_flexibility,
                peering_cost,
                metadata,
            );
            if configured_static {
                peer.is_static = true;
                peer.autopeered = false;
            }
            return refreshed;
        }

        // A static peer is created only at startup; once unpeered, its announces are ignored.
        if configured_static {
            return false;
        }
        if !self.config.autopeer {
            return false;
        }
        if hops.is_some_and(|h| h as usize > self.config.ext.autopeer_maxdepth) {
            return false;
        }

        let peer = LxmPeer::from_announce_with_metadata(
            destination_hash,
            timebase,
            transfer_limit,
            sync_limit,
            stamp_cost,
            stamp_flexibility,
            peering_cost,
            metadata,
        );
        self.add_peer(peer)
    }

    pub fn remove_peer(&mut self, destination_hash: &[u8; 16]) {
        self.peers.remove(destination_hash);
    }

    /// Remove a peer from both the active and static peer sets.
    pub fn unpeer(&mut self, destination_hash: &[u8; 16]) {
        self.peers.remove(destination_hash);
        self.static_peers.retain(|h| h != destination_hash);
    }

    /// The stamp cost a destination's latest announce carried, or `None` if
    /// none is stored or it announced without one
    /// (`LXMRouter.get_outbound_stamp_cost`). Entries leave the store when
    /// [`Self::cull_stamp_costs`] next runs after [`STAMP_COST_EXPIRY`].
    pub fn get_stamp_cost(&self, destination_hash: &[u8; 16]) -> Option<f64> {
        let destination = *destination_hash;
        self.store_read("recall outbound stamp cost", move |s| {
            s.get_outbound_stamp_cost(&destination)
        })
    }

    pub fn set_stamp_cost(&mut self, destination_hash: [u8; 16], cost: f64) {
        self.update_stamp_cost(destination_hash, Some(cost));
    }

    /// Python `update_stamp_cost`: record the cost a destination's latest
    /// announce carried. `None` keeps an entry that makes later messages
    /// unstamped until the next announce.
    pub fn update_stamp_cost(&mut self, destination_hash: [u8; 16], cost: Option<f64>) {
        self.state_store
            .write("update outbound stamp cost", move |s| {
                s.update_stamp_cost(&destination_hash, cost)
            });
    }

    pub fn set_propagation_enabled(&mut self, enabled: bool) {
        self.config.propagation_enabled = enabled;
    }

    /// `LXMRouter.disable_propagation`: stop propagating and re-announce the
    /// node with `node_state` false. The embedder sends the announce after
    /// [`Self::take_propagation_announce`], `NODE_ANNOUNCE_DELAY` later.
    pub fn disable_propagation(&mut self) {
        self.config.propagation_enabled = false;
        self.propagation_announce_due = true;
    }

    /// Whether a propagation node announce was requested since the last call.
    pub fn take_propagation_announce(&mut self) -> bool {
        std::mem::take(&mut self.propagation_announce_due)
    }

    /// Set the singular outbound propagation node used for `PROPAGATED`
    /// message delivery.
    pub fn set_outbound_propagation_node(&mut self, destination_hash: Option<[u8; 16]>) {
        self.outbound_propagation_node = destination_hash;
    }

    /// Python's delivery announce handler: re-arm Direct and Opportunistic
    /// messages to the destination that are awaiting a path. Returns how many.
    pub fn trigger_outbound_for_delivery_announce(&mut self, destination_hash: [u8; 16]) -> usize {
        let now = now_f64();
        let mut triggered = 0;
        for message in &mut self.pending_outbound {
            if message.destination_hash() == destination_hash
                && matches!(
                    message.method,
                    DeliveryMethod::Direct | DeliveryMethod::Opportunistic
                )
                && message.awaiting_path
            {
                message.next_delivery_attempt = now;
                triggered += 1;
            }
        }
        triggered
    }

    /// Python's propagation node announce handler: re-arm Propagated messages
    /// awaiting a path when the configured outbound node announces valid data.
    /// The caller verifies the announce's identity and authenticity.
    pub fn trigger_outbound_for_propagation_node_announce(
        &mut self,
        destination_hash: [u8; 16],
        app_data: &[u8],
    ) -> usize {
        if self.outbound_propagation_node != Some(destination_hash) {
            return 0;
        }
        if !crate::handlers::pn_announce_data_is_valid(app_data) {
            return 0;
        }

        let now = now_f64();
        let mut triggered = 0;
        for message in &mut self.pending_outbound {
            if message.method == DeliveryMethod::Propagated && message.awaiting_path {
                message.next_delivery_attempt = now;
                triggered += 1;
            }
        }
        triggered
    }

    pub fn set_autopeer(&mut self, enabled: bool) {
        self.config.autopeer = enabled;
    }

    pub fn set_max_peers(&mut self, max: usize) {
        self.config.max_peers = max;
    }

    /// Set the advertised per-transfer propagation limit in decimal kB.
    /// This does not set total storage capacity or update a separate node owner.
    pub fn set_propagation_limit(&mut self, limit_kb: impl Into<PnLimit>) {
        self.config.propagation_limit_kb = limit_kb.into();
    }

    pub fn set_stamp_requirements(&mut self, cost: f64, flex: f64) {
        self.config.propagation_stamp_cost = cost;
        self.config.propagation_stamp_flex = flex;
    }

    /// Build propagation-node announce app_data (msgpack).
    ///
    /// Python reference: LXMRouter.get_propagation_node_app_data.
    pub fn get_propagation_node_app_data(&self) -> Vec<u8> {
        use std::time::{SystemTime, UNIX_EPOCH};

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        let mut data = crate::handlers::PropagationNodeAnnounceData::new(
            self.config.propagation_enabled && !self.config.ext.from_static_only,
            self.config.propagation_limit_kb,
            self.config.sync_limit_kb,
            self.config.propagation_stamp_cost,
            self.config.propagation_stamp_flex,
            self.config.ext.peering_cost,
        );
        data.timebase = now;
        if let Some(ref name) = self.config.ext.name {
            data.set_name(name);
        }

        crate::handlers::get_propagation_node_app_data(&data)
    }

    /// Validate a PoW stamp on an incoming message.
    pub fn validate_stamp(
        &self,
        message_hash: &[u8; 32],
        stamp: &[u8; 32],
        required_cost: f64,
    ) -> bool {
        stamper::validate_stamp(
            message_hash,
            stamp,
            required_cost,
            STAMP_WORKBLOCK_EXPAND_ROUNDS_LEGACY,
        )
    }

    /// Validate a stamp, accepting a matching ticket hash as a bypass.
    ///
    /// A ticket matches only when the complete stamp equals the 16-byte
    /// truncated hash of `ticket.token || message_id`. A nonmatching stamp must
    /// be exactly 32 bytes for PoW validation; a matching prefix alone is no ticket bypass.
    pub fn validate_stamp_with_tickets(
        &self,
        message_id: &[u8; 32],
        stamp: &[u8],
        required_cost: f64,
        destination_hash: &[u8; 16],
    ) -> bool {
        for token in self
            .get_inbound_tickets(destination_hash)
            .unwrap_or_default()
        {
            let mut material = Vec::with_capacity(16 + 32);
            material.extend_from_slice(&token);
            material.extend_from_slice(message_id);
            let expected = rns_crypto::sha::truncated_hash(&material);
            if stamp == expected.as_ref() {
                return true;
            }
        }

        let Ok(pow_stamp) = <&[u8; 32]>::try_from(stamp) else {
            return false;
        };
        self.validate_stamp(message_id, pow_stamp, required_cost)
    }

    /// Called when a propagation transfer resource completes.
    pub fn handle_resource_concluded(&mut self, peer_hash: &[u8; 16], success: bool) {
        if let Some(peer) = self.peers.get_mut(peer_hash) {
            if success {
                if let Some(transferring) = peer.currently_transferring_messages.take() {
                    peer.outgoing += transferring.len() as u64;
                    peer.offered += transferring.len() as u64;
                }
                peer.heard();
                peer.sync_complete();
            } else {
                peer.sync_failed();
            }
        }
    }

    /// Summarise router-held propagation configuration, index and peer counters.
    /// Returns `None` when propagation is disabled. This does not query a separate
    /// live node or filesystem; the embedding runtime supplies those totals.
    ///
    /// Python reference: LXMRouter.compile_stats.
    pub fn control_status(&self) -> Option<NodeStats> {
        if !self.config.propagation_enabled {
            return None;
        }

        let peer_stats: HashMap<[u8; 16], PeerStats> = self
            .peers
            .iter()
            .map(|(hash, peer)| {
                (
                    *hash,
                    PeerStats {
                        peer_type: if self.static_peers.contains(hash) {
                            "static".to_string()
                        } else {
                            "discovered".to_string()
                        },
                        state: peer.state as u8,
                        alive: peer.alive,
                        last_heard: peer.last_heard,
                        sync_transfer_rate: peer.sync_transfer_rate,
                        transfer_limit: peer.propagation_transfer_limit,
                        stamp_cost: peer.stamp_cost,
                        offered: peer.offered,
                        outgoing: peer.outgoing,
                        incoming: peer.incoming,
                        unhandled: peer.unhandled_message_count() as u32,
                    },
                )
            })
            .collect();

        Some(NodeStats {
            uptime: self
                .propagation_start_time
                .map(|t| now_f64() - t)
                .unwrap_or(0.0),
            delivery_limit: self.config.delivery_limit_kb,
            propagation_limit: self.config.propagation_limit_kb,
            sync_limit: self.config.sync_limit_kb,
            stamp_cost: self.config.propagation_stamp_cost,
            stamp_flex: self.config.propagation_stamp_flex,
            peering_cost: self.config.ext.peering_cost,
            message_count: self.propagation_store.len(),
            message_size: self.propagation_store.total_size(),
            storage_limit: self.config.ext.message_storage_limit,
            total_peers: self.peers.len(),
            max_peers: self.config.max_peers,
            peer_stats,
        })
    }

    pub fn clean_throttled_peers(&mut self) {
        let now = now_f64();
        self.throttled_peers.retain(|_, expiry| now < *expiry);
    }

    pub fn is_peer_throttled(&self, peer_hash: &[u8; 16]) -> bool {
        if let Some(expiry) = self.throttled_peers.get(peer_hash) {
            now_f64() < *expiry
        } else {
            false
        }
    }

    /// Throttle a peer for the configured `pn_stamp_throttle` seconds.
    pub fn throttle_peer(&mut self, peer_hash: [u8; 16]) {
        self.throttled_peers
            .insert(peer_hash, now_f64() + self.config.ext.pn_stamp_throttle);
    }

    /// Drop idle, non-static peers with the lowest acceptance rates.
    ///
    /// Python reference: LXMRouter.rotate_peers.
    pub fn rotate_peers(&mut self) {
        let rotation_headroom = (self.config.max_peers * ROTATION_HEADROOM_PCT / 100).max(1);
        let required_drops = self.peers.len() as isize
            - (self.config.max_peers as isize - rotation_headroom as isize);
        if required_drops <= 0 || self.peers.len() as isize - required_drops <= 1 {
            return;
        }

        // Postpone rotation while a full headroom of peers has never been sync-tested.
        let untested_count = self
            .peers
            .values()
            .filter(|p| p.last_sync_attempt == 0.0)
            .count();
        if untested_count >= rotation_headroom {
            return;
        }

        let fully_synced = self
            .peers
            .values()
            .any(|peer| peer.unhandled_message_count() == 0);
        let mut waiting = Vec::new();
        let mut unresponsive = Vec::new();
        for (hash, peer) in &self.peers {
            if (fully_synced && peer.unhandled_message_count() != 0)
                || self.static_peers.contains(hash)
                || peer.state != PeerState::Idle
            {
                continue;
            }
            if !peer.alive {
                unresponsive.push((*hash, peer.acceptance_rate()));
            } else if peer.offered > 0 {
                waiting.push((*hash, peer.acceptance_rate()));
            }
        }
        // prioritise_rotating_unreachable_peers is off by default upstream.
        let mut drop_pool = unresponsive;
        drop_pool.extend(waiting);
        drop_pool.sort_by(|a, b| a.1.total_cmp(&b.1));

        let drop_count = (required_drops as usize).min(drop_pool.len());
        for (hash, ar) in drop_pool.into_iter().take(drop_count) {
            if ar < ROTATION_AR_MAX {
                self.unpeer(&hash);
            }
        }
    }

    /// [`Self::process_outbound_with_inputs`] with no path, identity or Link
    /// knowledge, for embedders that track none of them.
    pub fn process_outbound(&mut self) -> Vec<OutboundAction> {
        self.process_outbound_with_inputs(&OutboundInputs::default(), now_f64())
    }

    /// Plan outbound work as Python `LXMRouter.process_outbound` does.
    ///
    /// Messages stay in `pending_outbound` until the embedder reports a
    /// terminal outcome ([`Self::mark_outbound_delivered`],
    /// [`Self::mark_outbound_propagated`], [`Self::mark_outbound_rejected`],
    /// [`Self::outbound_link_closed`]) or the router fails them. Emitted send
    /// actions carry a copy of the queued message.
    #[tracing::instrument(
        level = "debug",
        name = "router.process_outbound_with_inputs",
        skip_all,
        fields(pending_count = self.pending_outbound.len()),
    )]
    pub fn process_outbound_with_inputs(
        &mut self,
        inputs: &OutboundInputs,
        now: f64,
    ) -> Vec<OutboundAction> {
        if !self.config.ext.processing_outbound {
            return Vec::new();
        }
        let mut actions = Vec::new();
        let mut links_started = HashSet::new();
        let mut advanced = 0usize;
        let mut i = 0;
        while i < self.pending_outbound.len() {
            if self
                .config
                .ext
                .processing_limit
                .is_some_and(|limit| advanced >= limit)
            {
                break;
            }
            match self.plan_outbound(i, inputs, now, &mut links_started, &mut actions) {
                OutboundStep::Removed => advanced += 1,
                OutboundStep::Kept { advanced: moved } => {
                    advanced += usize::from(moved);
                    i += 1;
                }
            }
        }
        actions
    }

    fn plan_outbound(
        &mut self,
        i: usize,
        inputs: &OutboundInputs,
        now: f64,
        links_started: &mut HashSet<[u8; 16]>,
        actions: &mut Vec<OutboundAction>,
    ) -> OutboundStep {
        let message = &self.pending_outbound[i];
        match (message.state, message.method) {
            (MessageState::Delivered, _) | (MessageState::Sent, DeliveryMethod::Propagated) => {
                self.pending_outbound.remove(i);
                return OutboundStep::Removed;
            }
            (MessageState::Cancelled | MessageState::Rejected, _) => {
                let message = self.pending_outbound.remove(i);
                message.notify_failed();
                return OutboundStep::Removed;
            }
            _ => {}
        }
        if self.pending_outbound[i].progress < 0.01 {
            self.pending_outbound[i].progress = 0.01;
        }
        match self.pending_outbound[i].method {
            DeliveryMethod::Opportunistic => self.plan_opportunistic(i, inputs, now, actions),
            DeliveryMethod::Direct => self.plan_direct(i, inputs, now, links_started, actions),
            DeliveryMethod::Propagated => {
                self.plan_propagated(i, inputs, now, links_started, actions)
            }
            DeliveryMethod::Paper => OutboundStep::Kept { advanced: false },
        }
    }

    fn plan_opportunistic(
        &mut self,
        i: usize,
        inputs: &OutboundInputs,
        now: f64,
        actions: &mut Vec<OutboundAction>,
    ) -> OutboundStep {
        let medium = &inputs.medium;
        let destination = self.pending_outbound[i].destination_hash();
        let has_path = medium.has_path(&destination);
        let message = &self.pending_outbound[i];
        // LXMRouter.handle_outbound requests an unknown path before the first attempt.
        if message.delivery_attempts == 0
            && message.next_delivery_attempt == 0.0
            && !message.awaiting_path
            && !has_path
        {
            self.request_path_action(destination, medium, now, actions);
            schedule_attempt(
                &mut self.pending_outbound[i],
                medium.medium_path_timeout,
                true,
                now,
            );
            return OutboundStep::Kept { advanced: true };
        }
        let held = self.slow_path_held(i, Some(destination), medium);
        let message = &self.pending_outbound[i];
        let due = attempt_due(message, has_path, now);
        if held || !due {
            return OutboundStep::Kept { advanced: false };
        }
        if message.delivery_attempts > attempt_limit(message) {
            actions.push(OutboundAction::Failed(self.fail_pending(i)));
            return OutboundStep::Removed;
        }

        self.pending_outbound[i].awaiting_path = false;
        let attempts = self.pending_outbound[i].delivery_attempts;
        if attempts >= MAX_PATHLESS_TRIES && !has_path {
            let message = &mut self.pending_outbound[i];
            message.delivery_attempts += 1;
            message.sent_on_path = false;
            self.request_path_action(destination, medium, now, actions);
            let message = &mut self.pending_outbound[i];
            schedule_attempt(message, medium.medium_path_timeout, true, now);
            message.progress = 0.01;
        } else if attempts == MAX_PATHLESS_TRIES + 1
            && has_path
            && self.pending_outbound[i].sent_on_path
        {
            let message = &mut self.pending_outbound[i];
            message.delivery_attempts += 1;
            message.sent_on_path = false;
            message.awaiting_path = true;
            if !self.path_request_pending(&destination, medium, now) {
                self.path_request_times.insert(destination, now);
                actions.push(OutboundAction::RequestPath {
                    destination,
                    drop_existing: true,
                });
            }
            let message = &mut self.pending_outbound[i];
            message.next_delivery_attempt = now + medium.path_request_wait();
            message.progress = 0.01;
        } else {
            let slow = slow_path(medium, &destination);
            let compress = self.compression_supported(&destination);
            let message = &mut self.pending_outbound[i];
            message.delivery_attempts += 1;
            message.sent_on_path = has_path;
            message.sent_on_slow_path = slow;
            message.auto_compress = compress;
            schedule_attempt(
                message,
                medium.destination_round_trip(&destination),
                false,
                now,
            );
            message.state = MessageState::Sent;
            message.progress = 0.50;
            actions.push(OutboundAction::SendOpportunistic {
                message: message.clone(),
            });
        }
        OutboundStep::Kept { advanced: true }
    }

    fn plan_direct(
        &mut self,
        i: usize,
        inputs: &OutboundInputs,
        now: f64,
        links_started: &mut HashSet<[u8; 16]>,
        actions: &mut Vec<OutboundAction>,
    ) -> OutboundStep {
        let medium = &inputs.medium;
        let destination = self.pending_outbound[i].destination_hash();
        let link = if links_started.contains(&destination) {
            DirectReusableLinkState::Pending
        } else {
            inputs
                .direct_links
                .get(&destination)
                .copied()
                .unwrap_or(DirectReusableLinkState::None)
        };
        let route = medium
            .route(&destination)
            .filter(|_| inputs.identities.contains(&destination));
        let owned = inputs
            .link_owned
            .contains(&self.pending_outbound[i].message_id());
        self.plan_link_delivery(
            i,
            destination,
            link,
            route,
            owned,
            medium,
            now,
            actions,
            || {
                links_started.insert(destination);
            },
        )
    }

    fn plan_propagated(
        &mut self,
        i: usize,
        inputs: &OutboundInputs,
        now: f64,
        links_started: &mut HashSet<[u8; 16]>,
        actions: &mut Vec<OutboundAction>,
    ) -> OutboundStep {
        let Some(node) = self.outbound_propagation_node else {
            actions.push(OutboundAction::Failed(self.fail_pending(i)));
            return OutboundStep::Removed;
        };
        if inputs
            .propagation_unready
            .contains(&self.pending_outbound[i].message_id())
        {
            return OutboundStep::Kept { advanced: false };
        }
        let link = if links_started.contains(&node) {
            DirectReusableLinkState::Pending
        } else {
            inputs.propagation_link
        };
        let medium = &inputs.medium;
        let route = medium
            .route(&node)
            .filter(|_| inputs.identities.contains(&node));
        let owned = inputs
            .link_owned
            .contains(&self.pending_outbound[i].message_id());
        self.plan_link_delivery(i, node, link, route, owned, medium, now, actions, || {
            links_started.insert(node);
        })
    }

    /// The shared Direct and Propagated branches of Python `process_outbound`.
    #[allow(clippy::too_many_arguments)]
    fn plan_link_delivery(
        &mut self,
        i: usize,
        target: [u8; 16],
        link: DirectReusableLinkState,
        route: Option<RouteInfo>,
        owned: bool,
        medium: &MediumSnapshot,
        now: f64,
        actions: &mut Vec<OutboundAction>,
        link_started: impl FnOnce(),
    ) -> OutboundStep {
        let held = self.slow_path_held(i, Some(target), medium);
        let has_path = medium.has_path(&target);
        let message = &self.pending_outbound[i];
        if held {
            return OutboundStep::Kept { advanced: false };
        }
        if message.delivery_attempts > attempt_limit(message) {
            if attempt_due(message, has_path, now) {
                actions.push(OutboundAction::Failed(self.fail_pending(i)));
                return OutboundStep::Removed;
            }
            return OutboundStep::Kept { advanced: false };
        }
        if owned {
            // The Link was started for this message and sends it once active.
            if link == DirectReusableLinkState::Active && message.state == MessageState::Outbound {
                let message = &mut self.pending_outbound[i];
                message.progress = message.progress.max(0.05);
                message.state = MessageState::Sending;
                return OutboundStep::Kept { advanced: true };
            }
            return OutboundStep::Kept { advanced: false };
        }
        match link {
            DirectReusableLinkState::Active => {
                if message.state != MessageState::Outbound {
                    return OutboundStep::Kept { advanced: false };
                }
                let slow = slow_path(medium, &target);
                let compress = self.message_compression_supported(i);
                let message = &mut self.pending_outbound[i];
                if message.progress < 0.05 {
                    message.progress = 0.05;
                }
                message.sent_on_slow_path = slow;
                message.auto_compress = compress;
                message.state = MessageState::Sending;
                actions.push(OutboundAction::DeliverOverLink {
                    message: message.clone(),
                    target,
                    plan: LinkDeliveryPlan::UseLink,
                });
                OutboundStep::Kept { advanced: true }
            }
            DirectReusableLinkState::Pending => OutboundStep::Kept { advanced: false },
            DirectReusableLinkState::Closed { activated } => {
                self.closed_link(i, target, activated, medium, now, actions);
                OutboundStep::Kept { advanced: true }
            }
            DirectReusableLinkState::None => {
                if !attempt_due(message, has_path, now) {
                    return OutboundStep::Kept { advanced: false };
                }
                let message = &mut self.pending_outbound[i];
                message.delivery_attempts += 1;
                message.awaiting_path = false;
                schedule_attempt(message, medium.destination_round_trip(&target), false, now);
                if message.delivery_attempts >= attempt_limit(message) {
                    actions.push(OutboundAction::Failed(self.fail_pending(i)));
                    return OutboundStep::Removed;
                }
                if let Some(route) = route {
                    let slow = slow_path(medium, &target);
                    let compress = self.message_compression_supported(i);
                    let message = &mut self.pending_outbound[i];
                    message.progress = 0.03;
                    message.sent_on_slow_path = slow;
                    message.auto_compress = compress;
                    actions.push(OutboundAction::DeliverOverLink {
                        message: message.clone(),
                        target,
                        plan: LinkDeliveryPlan::StartLink {
                            hops: route.hops.max(1),
                        },
                    });
                    link_started();
                } else {
                    self.request_path_action(target, medium, now, actions);
                    let message = &mut self.pending_outbound[i];
                    schedule_attempt(message, medium.medium_path_timeout, true, now);
                    message.progress = 0.01;
                }
                OutboundStep::Kept { advanced: true }
            }
        }
    }

    /// Handle the closed Link a Direct or Propagated message was using, as
    /// Python's `CLOSED` link branches do: Direct re-requests the path (once
    /// only if the Link never activated) and never drops it; both reschedule
    /// only while `attempts + 1 < attempt_limit`.
    pub fn outbound_link_closed(
        &mut self,
        message_hash: &[u8; 32],
        link_activated: bool,
        medium: &MediumSnapshot,
        now: f64,
    ) -> Vec<OutboundAction> {
        let mut actions = Vec::new();
        let Some(i) = self
            .pending_outbound
            .iter()
            .position(|m| &m.message_id() == message_hash)
        else {
            return actions;
        };
        let target = match self.outbound_target(&self.pending_outbound[i]) {
            Some(target) if self.pending_outbound[i].method != DeliveryMethod::Opportunistic => {
                target
            }
            _ => return actions,
        };
        self.closed_link(i, target, link_activated, medium, now, &mut actions);
        actions
    }

    fn closed_link(
        &mut self,
        i: usize,
        target: [u8; 16],
        link_activated: bool,
        medium: &MediumSnapshot,
        now: f64,
        actions: &mut Vec<OutboundAction>,
    ) {
        if self.pending_outbound[i].method == DeliveryMethod::Direct {
            if link_activated {
                self.request_path_action(target, medium, now, actions);
            } else if !self.pending_outbound[i].path_request_retried {
                self.request_path_action(target, medium, now, actions);
                self.pending_outbound[i].path_request_retried = true;
            }
        }
        let message = &mut self.pending_outbound[i];
        if message.state != MessageState::Cancelled {
            message.state = MessageState::Outbound;
        }
        if message.delivery_attempts + 1 < attempt_limit(message) {
            schedule_attempt(message, medium.destination_round_trip(&target), false, now);
        }
    }

    /// Wait for a path before the next attempt, as after a path request.
    pub fn await_outbound_path(
        &mut self,
        message_hash: &[u8; 32],
        medium: &MediumSnapshot,
        now: f64,
    ) -> Vec<OutboundAction> {
        let mut actions = Vec::new();
        let Some(i) = self
            .pending_outbound
            .iter()
            .position(|m| &m.message_id() == message_hash)
        else {
            return actions;
        };
        let destination = self.pending_outbound[i].destination_hash();
        self.request_path_action(destination, medium, now, &mut actions);
        let message = &mut self.pending_outbound[i];
        message.state = MessageState::Outbound;
        schedule_attempt(message, medium.medium_path_timeout, true, now);
        actions
    }

    /// Python `LXMRouter.request_path`: returns `false`, without requesting,
    /// inside the debounce window of an earlier request for the destination.
    pub fn request_path(
        &mut self,
        destination: [u8; 16],
        medium: &MediumSnapshot,
        now: f64,
    ) -> bool {
        let window = medium.path_request_debounce();
        if self
            .path_request_times
            .get(&destination)
            .is_some_and(|requested| now - requested < window)
        {
            return false;
        }
        self.path_request_times
            .retain(|_, requested| now - *requested < window);
        self.path_request_times.insert(destination, now);
        true
    }

    /// Python `LXMRouter.path_request_pending`.
    pub fn path_request_pending(
        &self,
        destination: &[u8; 16],
        medium: &MediumSnapshot,
        now: f64,
    ) -> bool {
        self.path_request_times
            .get(destination)
            .is_some_and(|requested| now - requested < medium.path_request_wait())
    }

    fn request_path_action(
        &mut self,
        destination: [u8; 16],
        medium: &MediumSnapshot,
        now: f64,
        actions: &mut Vec<OutboundAction>,
    ) {
        if self.request_path(destination, medium, now) {
            actions.push(OutboundAction::RequestPath {
                destination,
                drop_existing: false,
            });
        }
    }

    fn outbound_target(&self, message: &LxMessage) -> Option<[u8; 16]> {
        if message.method == DeliveryMethod::Propagated {
            self.outbound_propagation_node
        } else {
            Some(message.destination_hash())
        }
    }

    /// Python `LXMRouter.slow_path_held`.
    fn slow_path_held(&self, i: usize, target: Option<[u8; 16]>, medium: &MediumSnapshot) -> bool {
        if self.pending_outbound[i].state != MessageState::Outbound {
            return false;
        }
        if !target.is_some_and(|target| slow_path(medium, &target)) {
            return false;
        }
        let mut ahead = true;
        for (j, other) in self.pending_outbound.iter().enumerate() {
            if j == i {
                ahead = false;
            } else if matches!(
                other.state,
                MessageState::Delivered
                    | MessageState::Failed
                    | MessageState::Cancelled
                    | MessageState::Rejected
            ) || (other.method == DeliveryMethod::Propagated
                && other.state == MessageState::Sent)
            {
                continue;
            } else if (ahead && self.outbound_target(other) == target) || slow_path_in_flight(other)
            {
                return true;
            }
        }
        false
    }

    /// Python `LXMRouter.fail_message` for a queued message.
    fn fail_pending(&mut self, i: usize) -> LxMessage {
        let mut message = self.pending_outbound.remove(i);
        message.progress = 0.0;
        if message.state != MessageState::Rejected {
            message.state = MessageState::Failed;
        }
        message.notify_failed();
        message
    }

    /// Whether a slow-path message concluded since the last call. Python
    /// re-runs outbound processing at once when that happens.
    pub fn take_outbound_kick(&mut self) -> bool {
        std::mem::take(&mut self.outbound_kick)
    }

    /// Remove stamp costs last updated more than [`STAMP_COST_EXPIRY`] ago
    /// (`LXMRouter.clean_outbound_stamp_costs`).
    pub fn cull_stamp_costs(&mut self) {
        let cutoff = now_f64() - STAMP_COST_EXPIRY as f64;
        self.state_store
            .write("cull outbound stamp costs", move |s| {
                Self::cull_store(s, |s| s.cull_stamp_costs(cutoff, STORE_CULL_ROWS))
            });
    }

    pub fn cull_propagation(&mut self) {
        self.propagation_store.cull_expired(MESSAGE_EXPIRY);
        if let Some(limit) = self.config.ext.message_storage_limit {
            self.propagation_store.cull_by_weight(limit);
        }
    }

    /// Compatibility executor without a destination encryptor: every
    /// opportunistic send fails its message, as a raising `send()` does in Python.
    pub fn execute_actions(&mut self, actions: Vec<OutboundAction>) {
        self.execute_actions_with_encryptor(actions, |dest_hash, _plaintext| {
            Err(MessageError::PackFailed(format!(
                "no destination encryptor configured for opportunistic delivery to {}",
                hex::encode(dest_hash)
            )))
        });
    }

    /// Send opportunistic packets with caller-supplied destination encryption.
    ///
    /// Python encrypts Opportunistic LXMF packet payloads with the recipient
    /// destination identity before handing bytes to Reticulum. An encryption
    /// failure fails the message. Path requests are sent without dropping the
    /// current path; Link and failure actions are left to the embedder. Without
    /// a configured transport nothing is sent.
    pub fn execute_actions_with_encryptor<F>(
        &mut self,
        actions: Vec<OutboundAction>,
        mut encrypt_fn: F,
    ) where
        F: FnMut([u8; 16], &[u8]) -> Result<Vec<u8>, MessageError>,
    {
        let transport_tx = match &self.transport_tx {
            Some(tx) => tx.clone(),
            None => return,
        };

        for action in actions {
            let message = match action {
                OutboundAction::SendOpportunistic { message } => message,
                OutboundAction::RequestPath { destination, .. } => {
                    let _ = transport_tx.try_send(
                        rns_transport::messages::TransportMessage::RequestPath {
                            destination_hash: destination,
                        },
                    );
                    continue;
                }
                _ => continue,
            };
            let dest_hash = message.destination_hash();
            let message_id = message.message_id();
            let plain = self.plain_destinations.contains(&dest_hash);
            let payload = if plain {
                Ok(message.wire_bytes()[DESTINATION_LENGTH..].to_vec())
            } else {
                message.pack_opportunistic_encrypted(|plaintext| encrypt_fn(dest_hash, plaintext))
            };
            match payload {
                Ok(packet_payload) => {
                    // Python LXMessage.__as_packet strips the destination
                    // hash before encryption because the RNS packet
                    // header already carries it.
                    let flags = rns_wire::flags::PacketFlags {
                        header_type: rns_wire::flags::HeaderType::Header1,
                        context_flag: false,
                        transport_type: rns_wire::flags::TransportType::Broadcast,
                        destination_type: if plain {
                            rns_wire::flags::DestinationType::Plain
                        } else {
                            rns_wire::flags::DestinationType::Single
                        },
                        packet_type: rns_wire::flags::PacketType::Data,
                    };
                    let header = rns_wire::header::PacketHeader {
                        flags,
                        hops: 0,
                        transport_id: None,
                        destination_hash: dest_hash,
                        context: rns_wire::context::PacketContext::None,
                    };
                    let mut raw = header.pack();
                    raw.extend_from_slice(&packet_payload);
                    if transport_tx
                        .try_send(rns_transport::messages::TransportMessage::Outbound(
                            rns_transport::messages::OutboundRequest {
                                raw: Bytes::from(raw),
                                destination_hash: dest_hash,
                            },
                        ))
                        .is_err()
                    {
                        tracing::warn!(
                            dest = %hex::encode(dest_hash),
                            "transport backpressure deferred opportunistic LXMF delivery"
                        );
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        dest = %hex::encode(dest_hash),
                        error = %err,
                        "opportunistic LXMF send failed"
                    );
                    self.mark_outbound_failed(&message_id);
                }
            }
        }
    }

    /// Advance deferred stamps and periodic jobs using the compatibility executor.
    /// Opportunistic sends fail for lack of destination encryption and Link work
    /// is not performed. This is not a complete delivery driver; use explicit
    /// action processing in an embedding runtime.
    pub fn tick(&mut self) {
        self.processing_count += 1;

        self.process_deferred_stamps();
        let actions = self.process_outbound();
        if !actions.is_empty() {
            self.execute_actions(actions);
        }

        self.run_periodic_jobs();
    }

    /// Advance stamps, Opportunistic actions and periodic jobs with destination
    /// encryption. Link work is not performed and no path, identity or Link
    /// knowledge is used. For those or for proof tracking, drive actions explicitly.
    pub fn tick_with_encryptor<F>(&mut self, encrypt_fn: F)
    where
        F: FnMut([u8; 16], &[u8]) -> Result<Vec<u8>, MessageError>,
    {
        self.processing_count += 1;

        self.process_deferred_stamps();
        let actions = self.process_outbound();
        if !actions.is_empty() {
            self.execute_actions_with_encryptor(actions, encrypt_fn);
        }

        self.run_periodic_jobs();
    }

    /// Drive periodic jobs when the embedder processes outbound actions itself.
    /// Advances the job counter at most once per `0.9 * PROCESSING_INTERVAL`
    /// wall-clock seconds; missed intervals are not replayed. Jobs clean transient
    /// caches/throttles and, when propagation is enabled, cull the router index
    /// and rotate peers. This does not drive outbound work or a separate node store.
    pub fn run_jobs_tick(&mut self) {
        let now = now_f64();
        if now - self.last_jobs_tick < PROCESSING_INTERVAL as f64 * 0.9 {
            return;
        }
        self.last_jobs_tick = now;
        self.processing_count += 1;
        self.run_periodic_jobs();
    }

    fn run_periodic_jobs(&mut self) {
        // Job cadences match the Python LXMRouter jobloop.
        if self.processing_count.is_multiple_of(JOB_TRANSIENT_INTERVAL) {
            self.clean_transient_id_caches();
        }
        if self.processing_count.is_multiple_of(JOB_STORE_INTERVAL)
            && self.config.propagation_enabled
        {
            self.cull_propagation();
        }
        if self.processing_count.is_multiple_of(JOB_PEERSYNC_INTERVAL) {
            self.clean_throttled_peers();
        }
        if self.processing_count.is_multiple_of(JOB_ROTATE_INTERVAL)
            && self.config.propagation_enabled
        {
            self.rotate_peers();
        }
        if self.processing_count.is_multiple_of(JOB_STAMPCOST_INTERVAL) {
            self.cull_stamp_costs();
            self.clean_available_tickets();
            self.state_store.write("run incremental vacuum", |s| {
                s.incremental_vacuum(STORE_VACUUM_PAGES).map(|_| ())
            });
        }
    }

    /// Get summary statistics.
    pub fn stats(&self) -> RouterStats {
        RouterStats {
            pending_outbound: self.pending_outbound.len(),
            pending_deferred_stamps: self.pending_deferred_stamps.len(),
            peers: self.peers.len(),
            propagation_entries: self.propagation_store.len(),
            propagation_size: self.propagation_store.total_size(),
        }
    }
}

/// Python `LXMRouter.slow_path`.
fn slow_path(medium: &MediumSnapshot, target: &[u8; 16]) -> bool {
    medium.destination_round_trip(target) > DELIVERY_RETRY_WAIT as f64
}

/// Python `LXMRouter.slow_path_in_flight`.
fn slow_path_in_flight(message: &LxMessage) -> bool {
    if !message.sent_on_slow_path {
        return false;
    }
    if message.method == DeliveryMethod::Opportunistic {
        message.state == MessageState::Sent
    } else {
        message.state == MessageState::Sending
    }
}

/// Work the router asks the embedder to perform.
#[derive(Debug)]
pub enum OutboundAction {
    /// The message failed and left the queue; its failure callback has run.
    Failed(LxMessage),
    /// Request a path, after dropping the current one when `drop_existing`
    /// (Python waits 0.5 s between the drop and the request).
    RequestPath {
        destination: [u8; 16],
        drop_existing: bool,
    },
    /// Send one opportunistic packet. The message stays queued in `Sent`
    /// state; report its delivery proof with [`LxmRouter::mark_outbound_delivered`].
    /// Register the packet receipt with at least `message.receipt_timeout`.
    SendOpportunistic { message: LxMessage },
    /// Deliver over a Link to `target`, the destination for Direct messages
    /// or the outbound propagation node for Propagated ones.
    DeliverOverLink {
        message: LxMessage,
        target: [u8; 16],
        plan: LinkDeliveryPlan,
    },
}

/// Router statistics.
#[derive(Debug)]
pub struct RouterStats {
    pub pending_outbound: usize,
    pub pending_deferred_stamps: usize,
    pub peers: usize,
    pub propagation_entries: usize,
    pub propagation_size: usize,
}

/// Outcome of one [`LxmRouter::sync_peers`] pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerSyncPass {
    /// Peers removed for excessive unreachability.
    pub culled: Vec<[u8; 16]>,
    /// The peer to attempt a sync with, if any.
    pub selected: Option<[u8; 16]>,
}

/// Per-peer stats for control status.
#[derive(Debug, Clone)]
pub struct PeerStats {
    pub peer_type: String,
    pub state: u8,
    pub alive: bool,
    pub last_heard: f64,
    pub sync_transfer_rate: f64,
    pub transfer_limit: Option<f64>,
    pub stamp_cost: Option<f64>,
    pub offered: u64,
    pub outgoing: u64,
    pub incoming: u64,
    pub unhandled: u32,
}

/// Propagation node stats.
#[derive(Debug)]
pub struct NodeStats {
    pub uptime: f64,
    pub delivery_limit: f64,
    pub propagation_limit: PnLimit,
    pub sync_limit: PnLimit,
    pub stamp_cost: f64,
    pub stamp_flex: f64,
    pub peering_cost: f64,
    pub message_count: usize,
    pub message_size: usize,
    pub storage_limit: Option<usize>,
    pub total_peers: usize,
    pub max_peers: usize,
    pub peer_stats: HashMap<[u8; 16], PeerStats>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_router_creation() {
        let router = LxmRouter::new(RouterConfig::default());
        assert!(router.pending_outbound.is_empty());
        assert!(router.peers.is_empty());
        assert!(router.propagation_store.is_empty());
    }

    #[test]
    fn run_jobs_tick_gates_on_processing_interval() {
        let mut router = LxmRouter::new(RouterConfig::default());
        router.run_jobs_tick();
        assert_eq!(router.processing_count, 1);
        // Second call inside the PROCESSING_INTERVAL window must not advance
        // the jobloop — embedders may call this at arbitrary loop rates.
        router.run_jobs_tick();
        assert_eq!(router.processing_count, 1);
        // Backdating the gate simulates the interval elapsing.
        router.last_jobs_tick = now_f64() - PROCESSING_INTERVAL as f64;
        router.run_jobs_tick();
        assert_eq!(router.processing_count, 2);
    }

    #[test]
    fn run_jobs_tick_cleans_transient_caches_at_job_interval() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let ancient = 1.0; // far older than MESSAGE_EXPIRY * 6
        router
            .state_store
            .call(move |s| s.mark_locally_delivered(&[0xAB; 32], ancient))
            .unwrap();
        assert!(router.has_message(&[0xAB; 32]));

        // Land exactly on the transient-cache job multiple.
        router.processing_count = JOB_TRANSIENT_INTERVAL - 1;
        router.last_jobs_tick = now_f64() - PROCESSING_INTERVAL as f64;
        router.run_jobs_tick();

        assert!(
            !router.has_message(&[0xAB; 32]),
            "expired dedup id must be aged out by the jobloop"
        );
    }

    #[test]
    fn test_router_config_defaults() {
        let config = RouterConfig::default();
        assert!(config.autopeer);
        assert_eq!(config.ext.autopeer_maxdepth, 4);
        assert_eq!(config.ext.propagation_cost_min, 13.0);
        assert_eq!(config.ext.max_peering_cost, 31.5);
        assert!(config.ext.processing_outbound);
        assert!(config.ext.defer_stamp_generation);
        assert!(config.ext.processing_limit.is_none());
    }

    #[test]
    fn test_allow_disallow() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let hash = [0xAA; 16];

        // Empty allow-list means all allowed.
        assert!(router.is_allowed(&hash));

        router.allow(hash);
        assert!(router.is_allowed(&hash));
        assert!(!router.is_allowed(&[0xBB; 16]));

        router.disallow(&hash);
        assert!(router.is_allowed(&hash));
    }

    #[test]
    fn test_block_unblock() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let hash = [0xAA; 16];

        assert!(router.is_allowed(&hash));

        router.block(hash);
        assert!(!router.is_allowed(&hash));

        router.unblock(&hash);
        assert!(router.is_allowed(&hash));
    }

    #[test]
    fn test_prioritise_unprioritise() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let hash = [0xAA; 16];

        router.prioritise(hash, 5);
        assert_eq!(router.prioritized.get(&hash), Some(&5));

        router.unprioritise(&hash);
        assert!(!router.prioritized.contains_key(&hash));
    }

    #[test]
    fn test_add_peer() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let peer = LxmPeer::new([0xAA; 16]);
        assert!(router.add_peer(peer));
        assert_eq!(router.peers.len(), 1);
    }

    #[test]
    fn test_max_peers() {
        let config = RouterConfig {
            max_peers: 2,
            ..Default::default()
        };
        let mut router = LxmRouter::new(config);

        assert!(router.add_peer(LxmPeer::new([0x01; 16])));
        assert!(router.add_peer(LxmPeer::new([0x02; 16])));
        assert!(!router.add_peer(LxmPeer::new([0x03; 16])));
    }

    #[test]
    fn test_stamp_cost_cache() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let dest = [0xAA; 16];

        assert!(router.get_stamp_cost(&dest).is_none());

        router.set_stamp_cost(dest, 12.0);
        assert_eq!(router.get_stamp_cost(&dest), Some(12.0));
    }

    #[test]
    fn announce_without_cost_keeps_an_entry_and_stops_stamping() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let dest = [0xAA; 16];
        router.set_stamp_cost(dest, 8.5);
        router.update_stamp_cost(dest, None);
        assert_eq!(router.get_stamp_cost(&dest), None);
        let mut draft =
            crate::message::LxMessageDraft::new(dest, [0xBB; 16], "", "x", DeliveryMethod::Direct)
                .unwrap();
        router.prepare_outbound(&mut draft).unwrap();
        assert_eq!(draft.stamp_cost, None);
    }

    #[test]
    fn stamp_costs_stored_by_older_versions_are_imported_once() {
        #[derive(serde::Serialize)]
        struct OldEntry {
            cost: u8,
            recorded_at: f64,
        }
        let tmp = tempfile::TempDir::new().unwrap();
        let old = HashMap::from([(
            [0xAA; 16],
            OldEntry {
                cost: 12,
                recorded_at: now_f64(),
            },
        )]);
        let file = tmp.path().join("outbound_stamp_costs");
        std::fs::write(&file, rmp_serde::to_vec(&old).unwrap()).unwrap();
        let mut router = LxmRouter::new(RouterConfig::default());
        router.load_state(tmp.path()).unwrap();
        assert_eq!(router.get_stamp_cost(&[0xAA; 16]), Some(12.0));
        assert!(!file.exists());
        assert!(tmp.path().join("outbound_stamp_costs.imported").exists());
    }

    #[test]
    fn deferred_stamp_at_an_impossible_cost_fails_the_message() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let _guard = rt.enter();
        let key = rns_crypto::ed25519::Ed25519PrivateKey::generate();
        let mut router = LxmRouter::new(RouterConfig::default());
        let mut draft = crate::message::LxMessageDraft::new(
            [0xAA; 16],
            [0xBB; 16],
            "",
            "x",
            DeliveryMethod::Direct,
        )
        .unwrap();
        draft.stamp_cost = Some(150.0);
        let failed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = failed.clone();
        draft.callbacks.on_failed = Some(std::sync::Arc::new(move |m: &LxMessage| {
            seen.lock().unwrap().push(m.state);
        }));
        router.submit_signed(draft.sign(&key).unwrap()).unwrap();
        for _ in 0..300 {
            router.process_deferred_stamps();
            if router.pending_deferred_stamps.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(router.pending_deferred_stamps.is_empty());
        assert!(router.pending_outbound.is_empty());
        assert_eq!(*failed.lock().unwrap(), [MessageState::Failed]);
    }

    #[test]
    fn test_send_uses_outbound_ticket_stamp_immediately() {
        let key = rns_crypto::ed25519::Ed25519PrivateKey::generate();
        let mut router = LxmRouter::new(RouterConfig::default());
        let dest = [0xAA; 16];
        router.remember_ticket(dest, [0x42; 16], now_f64() + 60.0);
        router.set_stamp_cost(dest, 16.0);

        let mut msg = crate::message::LxMessageDraft::new(
            dest,
            [0xBB; 16],
            "ticket",
            "stamp",
            DeliveryMethod::Direct,
        )
        .unwrap();
        router.prepare_outbound(&mut msg).unwrap();
        let msg = msg.sign(&key).unwrap();
        router.submit_signed(msg).unwrap();

        assert!(router.pending_deferred_stamps.is_empty());
        assert_eq!(router.pending_outbound.len(), 1);
        let queued = &router.pending_outbound[0];
        assert_eq!(
            queued.recipient_stamp().map(|s| s.as_bytes().len()),
            Some(TICKET_LENGTH)
        );
        assert!(matches!(
            queued.recipient_stamp(),
            Some(RecipientStamp::Ticket(_))
        ));
    }

    #[test]
    fn prepare_outbound_issues_native_reply_ticket_before_signing() {
        let key = rns_crypto::ed25519::Ed25519PrivateKey::generate();
        let mut router = LxmRouter::new(RouterConfig::default());
        let dest = [0xAA; 16];
        let mut msg =
            LxMessageDraft::new(dest, [0xBB; 16], "ticket", "reply", DeliveryMethod::Direct)
                .unwrap();
        msg.include_ticket = true;
        router.prepare_outbound(&mut msg).unwrap();
        let crate::message::FieldValue::MessagePack(field) = msg.get_field(FIELD_TICKET).unwrap()
        else {
            panic!("native ticket field required")
        };
        let value = rmpv::decode::read_value(&mut field.encoded()).unwrap();
        let issued = value.as_array().unwrap()[1].as_slice().unwrap().to_vec();
        assert_eq!(
            router.get_inbound_tickets(&dest),
            Some(vec![issued.try_into().unwrap()])
        );
        router.submit_signed(msg.sign(&key).unwrap()).unwrap();
        let hash = router.pending_outbound[0].message_id();
        assert!(router.mark_outbound_delivered(&hash));
        let mut next =
            LxMessageDraft::new(dest, [0xBB; 16], "ticket", "later", DeliveryMethod::Direct)
                .unwrap();
        next.include_ticket = true;
        router.prepare_outbound(&mut next).unwrap();
        assert!(!next.fields().contains_key(&FIELD_TICKET.into()));
    }

    #[test]
    fn externally_retained_message_updates_ticket_only_when_completed() {
        let key = rns_crypto::ed25519::Ed25519PrivateKey::generate();
        let mut router = LxmRouter::new(RouterConfig::default());
        let dest = [0xAC; 16];
        let mut in_flight = LxMessageDraft::new(
            dest,
            [0xBD; 16],
            "ticket",
            "proof",
            DeliveryMethod::Opportunistic,
        )
        .unwrap();
        in_flight.include_ticket = true;
        router.prepare_outbound(&mut in_flight).unwrap();
        let in_flight = in_flight.sign(&key).unwrap().finalize(None).unwrap();
        let mut before_proof =
            LxMessageDraft::new(dest, [0xBD; 16], "ticket", "before", DeliveryMethod::Direct)
                .unwrap();
        before_proof.include_ticket = true;
        router.prepare_outbound(&mut before_proof).unwrap();
        assert!(before_proof.get_field(FIELD_TICKET).is_some());
        router.complete_outbound_message(in_flight);
        let mut after_proof =
            LxMessageDraft::new(dest, [0xBD; 16], "ticket", "after", DeliveryMethod::Direct)
                .unwrap();
        after_proof.include_ticket = true;
        router.prepare_outbound(&mut after_proof).unwrap();
        assert!(after_proof.get_field(FIELD_TICKET).is_none());
    }

    #[test]
    fn deliver_inbound_learns_ticket_only_after_signature_validation() {
        let identity = rns_identity::identity::Identity::new();
        let key = identity.get_signing_key().unwrap();
        let source = rns_identity::destination::Destination::hash_from_name_and_identity(
            "lxmf.delivery",
            Some(&identity.hash),
        );
        let mut sender = LxmRouter::new(RouterConfig::default());
        let mut draft = LxMessageDraft::new(
            [0xAA; 16],
            source,
            "ticket",
            "learn",
            DeliveryMethod::Direct,
        )
        .unwrap();
        draft.include_ticket = true;
        sender.prepare_outbound(&mut draft).unwrap();
        let message = draft.sign(&key).unwrap().finalize(None).unwrap();
        let mut receiver = LxmRouter::new(RouterConfig::default());
        assert!(receiver.deliver_inbound(&message, false));
        assert!(receiver.get_outbound_ticket(&source).is_none());
        let verified = message.verify(&identity.get_public_key()).unwrap();
        assert!(receiver.learn_ticket_from_inbound(&verified));
        assert!(receiver.get_outbound_ticket(&source).is_some());
    }

    #[tokio::test]
    async fn test_deferred_stamp_queue_completes_before_outbound_processing() {
        let key = rns_crypto::ed25519::Ed25519PrivateKey::generate();
        let mut router = LxmRouter::new(RouterConfig::default());
        let dest = [0xAA; 16];
        router.set_stamp_cost(dest, 1.0);

        let mut msg = crate::message::LxMessageDraft::new(
            dest,
            [0xBB; 16],
            "defer",
            "stamp",
            DeliveryMethod::Direct,
        )
        .unwrap();
        router.prepare_outbound(&mut msg).unwrap();
        let msg = msg.sign(&key).unwrap();
        let message_id = msg.message_id();
        router.submit_signed(msg).unwrap();

        assert!(router.pending_outbound.is_empty());
        assert!(router.pending_deferred_stamps.contains_key(&message_id));

        // A debug-build stamp on a busy CI runner can take well over a second.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while std::time::Instant::now() < deadline {
            router.process_deferred_stamps();
            if router.pending_outbound.len() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        assert!(router.pending_deferred_stamps.is_empty());
        assert_eq!(router.pending_outbound.len(), 1);
        let queued = &router.pending_outbound[0];
        assert_eq!(
            queued.recipient_stamp().map(|s| s.as_bytes().len()),
            Some(32)
        );
        let Some(RecipientStamp::ProofOfWork(stamp)) = queued.recipient_stamp() else {
            panic!("PoW stamp required")
        };
        assert!(stamper::validate_stamp(
            &queued.message_id(),
            stamp,
            1.0,
            STAMP_WORKBLOCK_EXPAND_ROUNDS_LEGACY
        ));
    }

    /// Production shape: the manager tick runs on `spawn_blocking`, where
    /// `Handle::try_current()` fails. The router's stored handle must still
    /// spawn the PoW worker instead of grinding inline under the caller.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deferred_stamps_spawn_from_blocking_thread_via_stored_handle() {
        let key = rns_crypto::ed25519::Ed25519PrivateKey::generate();
        // Constructed inside the runtime: handle captured.
        let mut router = LxmRouter::new(RouterConfig::default());
        assert!(
            router.runtime_handle.is_some(),
            "handle captured at construction"
        );
        let dest = [0xAA; 16];
        router.set_stamp_cost(dest, 1.0);

        let mut msg = crate::message::LxMessageDraft::new(
            dest,
            [0xBB; 16],
            "defer",
            "blocking",
            DeliveryMethod::Direct,
        )
        .unwrap();
        router.prepare_outbound(&mut msg).unwrap();
        let msg = msg.sign(&key).unwrap();
        let message_id = msg.message_id();
        router.submit_signed(msg).unwrap();
        assert!(router.pending_deferred_stamps.contains_key(&message_id));

        // Drive entirely from a blocking thread (no implicit runtime).
        let mut router = tokio::task::spawn_blocking(move || {
            router.process_deferred_stamps();
            assert!(
                router.active_deferred_stamp.is_some(),
                "must spawn a worker, not grind inline"
            );
            router
        })
        .await
        .unwrap();

        for _ in 0..200 {
            router.process_deferred_stamps();
            if router.pending_outbound.len() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(router.pending_outbound.len(), 1);
        assert_eq!(
            router.pending_outbound[0]
                .recipient_stamp()
                .map(|s| s.as_bytes().len()),
            Some(32)
        );
    }

    /// Delivery-time deferral: a message that reaches the outbound executor
    /// without a stamp goes back through the deferred queue instead of
    /// blocking the caller.
    #[tokio::test]
    async fn defer_stamp_queues_message_with_id() {
        let key = rns_crypto::ed25519::Ed25519PrivateKey::generate();
        let mut router = LxmRouter::new(RouterConfig::default());
        let mut msg = crate::message::LxMessageDraft::new(
            [0xAA; 16],
            [0xBB; 16],
            "d",
            "s",
            DeliveryMethod::Direct,
        )
        .unwrap();
        msg.stamp_cost = Some(1.0);
        router.prepare_outbound(&mut msg).unwrap();
        let msg = msg.sign(&key).unwrap();
        let id = msg.message_id();

        router.defer_stamp(msg);
        assert!(router.pending_deferred_stamps.contains_key(&id));
    }

    #[tokio::test]
    async fn test_cancel_outbound_cancels_deferred_stamp_job() {
        let key = rns_crypto::ed25519::Ed25519PrivateKey::generate();
        let mut router = LxmRouter::new(RouterConfig::default());
        let dest = [0xAA; 16];
        router.set_stamp_cost(dest, 8.0);

        let mut msg = crate::message::LxMessageDraft::new(
            dest,
            [0xBB; 16],
            "cancel",
            "stamp",
            DeliveryMethod::Direct,
        )
        .unwrap();
        router.prepare_outbound(&mut msg).unwrap();
        let msg = msg.sign(&key).unwrap();
        let message_id = msg.message_id();
        router.submit_signed(msg).unwrap();
        router.process_deferred_stamps();

        assert!(router.active_deferred_stamp.is_some());
        assert!(router.cancel_outbound(&message_id));
        assert!(router.pending_deferred_stamps.is_empty());
        assert!(router.active_deferred_stamp.is_none());
    }

    #[test]
    fn test_authentication_accessors() {
        let mut router = LxmRouter::new(RouterConfig::default());
        assert!(!router.requires_authentication());
        router.set_authentication(true);
        assert!(router.requires_authentication());
    }

    #[test]
    fn test_retain_node_lxms_accessors() {
        let mut router = LxmRouter::new(RouterConfig::default());
        assert!(!router.retain_node_lxms());
        router.set_retain_node_lxms(true);
        assert!(router.retain_node_lxms());
    }

    #[test]
    fn test_message_storage_limit_accessors() {
        let mut router = LxmRouter::new(RouterConfig::default());
        assert!(router.message_storage_limit().is_none());
        assert_eq!(router.message_storage_size(), 0);

        router.set_message_storage_limit(Some(1024 * 1024));
        assert_eq!(router.message_storage_limit(), Some(1024 * 1024));
    }

    #[test]
    fn test_ticket_api() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let dest = [0xAA; 16];

        assert!(router.get_outbound_ticket(&dest).is_none());
        assert!(router.get_outbound_ticket_expiry(&dest).is_none());
        assert!(router.get_inbound_tickets(&dest).is_none());

        let ticket = router.generate_ticket(dest, None).unwrap();
        assert!(router.get_outbound_ticket(&dest).is_none());
        assert_eq!(router.get_inbound_tickets(&dest), Some(vec![ticket.token]));
        // A ticket with enough validity left is reused, as upstream reuses it.
        assert_eq!(router.generate_ticket(dest, None), Some(ticket.clone()));

        // A remembered peer ticket is outbound and does not alter the
        // locally-issued inbound set.
        router.remember_ticket(dest, [0x55; 16], now_f64() + 1000.0);
        assert_eq!(router.get_inbound_tickets(&dest), Some(vec![ticket.token]));
        assert_eq!(router.get_outbound_ticket(&dest), Some([0x55; 16]));
        assert!(router.get_outbound_ticket_expiry(&dest).unwrap() > now_f64());
    }

    #[test]
    fn test_validate_stamp_checks_all_tickets() {
        let router = LxmRouter::new(RouterConfig::default());
        let dest = [0xAA; 16];
        let expires = now_f64() + 1000.0;
        for token in [[0x01; 16], [0x02; 16]] {
            router
                .state_store
                .call(move |s| s.store_inbound_ticket(&dest, &token, expires))
                .unwrap();
        }

        // Stamp derived from the SECOND ticket must still validate.
        let message_id = [0x33u8; 32];
        let mut material = Vec::with_capacity(16 + 32);
        material.extend_from_slice(&[0x02; 16]);
        material.extend_from_slice(&message_id);
        let stamp = rns_crypto::sha::truncated_hash(&material);

        assert!(router.validate_stamp_with_tickets(&message_id, stamp.as_ref(), 16.0, &dest));
    }

    #[test]
    fn test_cancel_outbound() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let mut msg =
            crate::message::test_message([0xAA; 16], [0xBB; 16], "t", "c", DeliveryMethod::Direct);
        msg.state = MessageState::Outbound;
        let hash = msg.message_id();
        router.pending_outbound.push(msg);

        assert!(router.cancel_outbound(&hash));
        assert!(router.pending_outbound.is_empty());
        assert!(!router.cancel_outbound(&hash));
    }

    #[test]
    fn test_get_outbound_progress() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let mut msg =
            crate::message::test_message([0xAA; 16], [0xBB; 16], "t", "c", DeliveryMethod::Direct);
        msg.progress = 0.42;
        let hash = msg.message_id();
        router.pending_outbound.push(msg);

        assert_eq!(router.get_outbound_progress(&hash), Some(0.42));
        assert_eq!(router.get_outbound_progress(&[0u8; 32]), None);
    }

    #[test]
    fn test_register_delivery_callback() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let mut router = LxmRouter::new(RouterConfig::default());
        let fired = Arc::new(AtomicBool::new(false));
        let fired_clone = fired.clone();
        router.register_delivery_callback(move |_| {
            fired_clone.store(true, Ordering::Relaxed);
        });

        let msg =
            crate::message::test_message([0xAA; 16], [0xBB; 16], "t", "c", DeliveryMethod::Direct);
        assert!(router.deliver_inbound(&msg, false));
        assert!(fired.load(Ordering::Relaxed));
    }

    #[test]
    fn inbound_delivery_is_deduped_across_packet_and_resource_representations() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut router = LxmRouter::new(RouterConfig::default());
        let deliveries = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&deliveries);
        router.register_delivery_callback(move |_| {
            observed.fetch_add(1, Ordering::Relaxed);
        });

        let packet = crate::message::test_message(
            [0xAA; 16],
            [0xBB; 16],
            "same",
            "message",
            DeliveryMethod::Opportunistic,
        );
        let mut resource = packet.clone();
        resource.method = DeliveryMethod::Direct;

        assert!(router.deliver_inbound(&packet, false));
        assert!(!router.deliver_inbound(&resource, false));
        assert_eq!(deliveries.load(Ordering::Relaxed), 1);
        assert!(router.has_message(&packet.message_id()));
    }

    #[test]
    fn propagated_delivery_records_ciphertext_and_signed_message_ids() {
        use crate::admission::{
            AdmissionRecord, AdmissionScope, DurableAdmissionReceipt, DurableDisposition,
        };
        let mut router = LxmRouter::new(RouterConfig::default());
        let message = crate::message::test_message(
            [0xAA; 16],
            [0xBB; 16],
            "propagated",
            "message",
            DeliveryMethod::Propagated,
        );
        let temp = tempfile::tempdir().unwrap();
        let store = crate::admission_store::FileAdmissionStore::open(
            temp.path(),
            &temp.path().join("messages"),
        )
        .unwrap();
        let tid = [0x44; 32];
        let record = AdmissionRecord {
            scope: AdmissionScope {
                identity: [1; 16],
                node: [2; 16],
                transient_id: tid,
            },
            message_id: message.message_id(),
            received_wire_hash: rns_crypto::sha::full_hash(message.wire_bytes()),
            stored_message_wire_hash: None,
            disposition: DurableDisposition::Committed,
            committed_at: 100,
        };
        let reservation = router.reserve_inbound(&message).unwrap();
        let receipt =
            DurableAdmissionReceipt::commit(store.prepare(record, message.wire_owned(), false))
                .unwrap();
        assert!(router.commit_inbound(reservation, &message, &receipt, None));
        assert!(router.has_message(&message.message_id()));
        assert!(router.has_message(&tid));
        assert!(router.propagation_store.is_locally_processed(&tid));
        let mut direct = message.clone();
        direct.method = DeliveryMethod::Direct;
        assert!(!router.deliver_inbound(&direct, false));
    }

    #[test]
    fn propagated_message_from_ignored_source_records_only_its_transient_id() {
        use crate::admission::{
            AdmissionRecord, AdmissionScope, DurableAdmissionReceipt, DurableDisposition,
        };
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut router = LxmRouter::new(RouterConfig::default());
        let deliveries = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&deliveries);
        router.register_delivery_callback(move |_| {
            observed.fetch_add(1, Ordering::Relaxed);
        });
        let message = crate::message::test_message(
            [0xAA; 16],
            [0xBB; 16],
            "ignored",
            "message",
            DeliveryMethod::Propagated,
        );
        router.ignore_destination([0xBB; 16]);
        let temp = tempfile::tempdir().unwrap();
        let store = crate::admission_store::FileAdmissionStore::open(
            temp.path(),
            &temp.path().join("messages"),
        )
        .unwrap();
        let tid = [0x45; 32];
        let record = AdmissionRecord {
            scope: AdmissionScope {
                identity: [1; 16],
                node: [2; 16],
                transient_id: tid,
            },
            message_id: message.message_id(),
            received_wire_hash: rns_crypto::sha::full_hash(message.wire_bytes()),
            stored_message_wire_hash: None,
            disposition: DurableDisposition::Committed,
            committed_at: 100,
        };
        let reservation = router.reserve_inbound(&message).unwrap();
        let receipt =
            DurableAdmissionReceipt::commit(store.prepare(record, message.wire_owned(), false))
                .unwrap();

        assert!(!router.commit_inbound(reservation, &message, &receipt, None));
        assert_eq!(deliveries.load(Ordering::Relaxed), 0);
        assert!(router.has_message(&tid));
        assert!(router.propagation_store.is_locally_processed(&tid));
        assert!(!router.has_message(&message.message_id()));

        router.unignore_destination(&[0xBB; 16]);
        let mut direct = message.clone();
        direct.method = DeliveryMethod::Direct;
        assert!(router.deliver_inbound(&direct, false));
        assert_eq!(deliveries.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn test_ingest_lxm_uri() {
        use rns_crypto::ed25519::Ed25519PrivateKey;

        let mut router = LxmRouter::new(RouterConfig::default());
        let key = Ed25519PrivateKey::generate();
        let msg = crate::message::LxMessageDraft::new(
            [0xAA; 16],
            [0xBB; 16],
            "paper",
            "hello",
            DeliveryMethod::Paper,
        )
        .unwrap();
        let msg = msg.sign(&key).unwrap().finalize(None).unwrap();
        let uri = msg
            .to_paper_uri(|plaintext| Ok(plaintext.to_vec()))
            .unwrap();

        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let fired = Arc::new(AtomicBool::new(false));
        let fired_clone = fired.clone();
        router.register_delivery_callback(move |_| {
            fired_clone.store(true, Ordering::Relaxed);
        });

        let Ok(PaperIngest::Delivered(decoded)) =
            router.ingest_lxm_uri(&uri, false, |ciphertext| Ok(ciphertext.to_vec()))
        else {
            panic!("paper URI not delivered");
        };
        assert_eq!(decoded.title_text(), "paper");
        assert!(fired.load(Ordering::Relaxed));
    }

    #[cfg(feature = "sqlite-store")]
    fn inbound(content: &str) -> LxMessage {
        crate::message::test_message([0xAA; 16], [0xBB; 16], "t", content, DeliveryMethod::Direct)
    }

    #[test]
    #[cfg(feature = "sqlite-store")]
    fn state_is_resumed_from_the_storage_directory() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dest_a = [0xAA; 16];
        let transient_a = [0x11; 32];
        let message = inbound("resumed");

        let mut r1 = LxmRouter::new(RouterConfig::default());
        r1.load_state(tmp.path()).unwrap();
        r1.set_stamp_cost(dest_a, 8.0);
        r1.remember_ticket(dest_a, [0x01; 16], 4_102_444_800.0);
        let issued = r1.generate_ticket(dest_a, None).unwrap();
        assert!(r1.deliver_inbound(&message, false));
        assert!(r1.claim_processed(transient_a, false));
        r1.client_propagation_messages_received = 10;
        r1.client_propagation_messages_served = 11;
        r1.unpeered_propagation_incoming = 12;
        r1.unpeered_propagation_rx_bytes = 13;
        r1.save_state(tmp.path()).unwrap();
        drop(r1);

        let mut r2 = LxmRouter::new(RouterConfig::default());
        r2.load_state(tmp.path()).unwrap();
        assert_eq!(r2.get_stamp_cost(&dest_a), Some(8.0));
        assert_eq!(r2.get_outbound_ticket(&dest_a), Some([0x01; 16]));
        assert_eq!(r2.get_inbound_tickets(&dest_a), Some(vec![issued.token]));
        assert!(r2.has_message(&message.message_id()));
        assert!(!r2.deliver_inbound(&message, false));
        assert!(r2.propagation_store.is_locally_processed(&transient_a));
        assert!(!r2.claim_processed(transient_a, false));
        assert_eq!(r2.client_propagation_messages_received, 10);
        assert_eq!(r2.client_propagation_messages_served, 11);
        assert_eq!(r2.unpeered_propagation_incoming, 12);
        assert_eq!(r2.unpeered_propagation_rx_bytes, 13);
        // Nothing is written back in the old format.
        for name in [
            "local_deliveries",
            "locally_processed",
            "outbound_stamp_costs",
            "available_tickets",
            "delivery_claims",
        ] {
            assert!(!tmp.path().join(name).exists(), "{name} was written");
        }
    }

    #[test]
    fn state_snapshot_is_an_owned_copy_that_outlives_the_router() {
        let tmp = tempfile::TempDir::new().unwrap();
        let snapshot = {
            let mut router = LxmRouter::new(RouterConfig::default());
            router.client_propagation_messages_received = 10;
            router.client_propagation_messages_served = 11;
            router.unpeered_propagation_incoming = 12;
            router.unpeered_propagation_rx_bytes = 13;
            let snapshot = router.state_snapshot();
            router.client_propagation_messages_received = 20;
            snapshot
        };
        snapshot.save_state(tmp.path()).unwrap();

        let mut restored = LxmRouter::new(RouterConfig::default());
        restored.load_state(tmp.path()).unwrap();
        assert_eq!(restored.client_propagation_messages_received, 10);
        assert_eq!(restored.client_propagation_messages_served, 11);
        assert_eq!(restored.unpeered_propagation_incoming, 12);
        assert_eq!(restored.unpeered_propagation_rx_bytes, 13);
    }

    #[test]
    #[cfg(feature = "sqlite-store")]
    fn expired_rows_are_cleaned_when_the_store_is_opened() {
        use crate::state_store::{FILE_NAME, SqliteStateStore, StateStore};
        let tmp = tempfile::TempDir::new().unwrap();
        let now = now_f64();
        let expired = now - MESSAGE_EXPIRY as f64 * 6.0 - 60.0;
        let (old, kept) = ([0x01; 32], [0x02; 32]);
        let dest = [0xAA; 16];
        {
            let mut file = SqliteStateStore::open(&tmp.path().join(FILE_NAME)).unwrap();
            file.mark_locally_delivered(&old, expired).unwrap();
            file.mark_locally_delivered(&kept, now).unwrap();
            file.unconditionally_mark_processed(&old, expired).unwrap();
            file.remember_ticket(&dest, now - 1.0, &[0x05; 16]).unwrap();
            // Inbound tickets stay for `TICKET_GRACE` after they expire.
            file.store_inbound_ticket(&dest, &[0x06; 16], now - 1.0)
                .unwrap();
            file.store_inbound_ticket(&dest, &[0x07; 16], now - TICKET_GRACE as f64 - 60.0)
                .unwrap();
        }
        let mut router = LxmRouter::new(RouterConfig::default());
        router.load_state(tmp.path()).unwrap();
        assert!(!router.has_message(&old));
        assert!(router.has_message(&kept));
        assert!(!router.propagation_store.is_locally_processed(&old));
        drop(router);

        let count = |table: &str| -> i64 {
            rusqlite::Connection::open(tmp.path().join(FILE_NAME))
                .unwrap()
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(count("processed_transient_ids"), 0);
        assert_eq!(count("tickets_outbound"), 0);
        assert_eq!(count("tickets_inbound"), 1);
    }

    #[test]
    #[cfg(feature = "sqlite-store")]
    fn an_unusable_store_file_leaves_the_router_running_in_memory() {
        use crate::state_store::FILE_NAME;
        let newer = |path: &std::path::Path| {
            rusqlite::Connection::open(path)
                .unwrap()
                .execute_batch("CREATE TABLE later (x); PRAGMA user_version = 2")
                .unwrap()
        };
        let corrupt = |path: &std::path::Path| std::fs::write(path, [0x5A; 4096]).unwrap();
        let directory = |path: &std::path::Path| std::fs::create_dir(path).unwrap();
        for spoil in [&newer as &dyn Fn(&std::path::Path), &corrupt, &directory] {
            let tmp = tempfile::TempDir::new().unwrap();
            let db = tmp.path().join(FILE_NAME);
            spoil(&db);
            let before = std::fs::read(&db).ok();
            let costs = HashMap::from([([0xAA_u8; 16], (Some(12.0_f64), now_f64()))]);
            let legacy = tmp.path().join("outbound_stamp_costs");
            std::fs::write(&legacy, rmp_serde::to_vec(&costs).unwrap()).unwrap();

            let mut router = LxmRouter::new(RouterConfig::default());
            router.load_state(tmp.path()).unwrap();
            // The old cache is read for the session and left for a later import.
            assert_eq!(router.get_stamp_cost(&[0xAA; 16]), Some(12.0));
            assert!(legacy.exists());
            let message = inbound("fall-back");
            assert!(router.deliver_inbound(&message, false));
            assert!(!router.deliver_inbound(&message, false));
            router.set_stamp_cost([0xBB; 16], 4.0);
            assert_eq!(router.get_stamp_cost(&[0xBB; 16]), Some(4.0));
            // A ticket that would not survive a restart is not handed out.
            assert_eq!(router.generate_ticket([0xCC; 16], None), None);
            router.save_state(tmp.path()).unwrap();
            drop(router);
            assert_eq!(std::fs::read(&db).ok(), before);
        }
    }

    #[test]
    #[cfg(feature = "sqlite-store")]
    fn a_failing_store_never_turns_a_new_message_into_a_duplicate() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut router = LxmRouter::new(RouterConfig::default());
        router.load_state(tmp.path()).unwrap();
        rusqlite::Connection::open(tmp.path().join(crate::state_store::FILE_NAME))
            .unwrap()
            .execute_batch(
                "DROP TABLE delivered_transient_ids; DROP TABLE processed_transient_ids; \
                 DROP TABLE tickets_inbound",
            )
            .unwrap();
        assert!(router.deliver_inbound(&inbound("store failed"), false));
        assert!(router.claim_processed([0x21; 32], false));
        assert_eq!(router.generate_ticket([0xCC; 16], None), None);
    }

    #[test]
    #[cfg(feature = "sqlite-store")]
    fn delivery_claims_of_earlier_releases_are_imported_and_removed() {
        let tmp = tempfile::TempDir::new().unwrap();
        let (delivered, processed) = ([0x31; 32], [0x32; 32]);
        let record = |kind: u8, id: [u8; 32]| {
            let mut bytes = vec![kind];
            bytes.extend_from_slice(&id);
            bytes.extend_from_slice(&now_f64().to_le_bytes());
            bytes
        };
        let claims = tmp.path().join("delivery_claims");
        std::fs::write(&claims, record(0, delivered)).unwrap();
        std::fs::write(
            tmp.path().join("delivery_claims.saving"),
            record(1, processed),
        )
        .unwrap();

        let mut router = LxmRouter::new(RouterConfig::default());
        router.load_state(tmp.path()).unwrap();
        assert!(router.has_message(&delivered));
        assert!(router.propagation_store.is_locally_processed(&processed));
        assert!(!claims.exists());
        assert!(!tmp.path().join("delivery_claims.saving").exists());
    }

    #[test]
    fn test_load_state_missing_dir_is_ok() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut r = LxmRouter::new(RouterConfig::default());
        r.load_state(&tmp.path().join("lxmf")).unwrap();
        assert_eq!(r.get_stamp_cost(&[0xAA; 16]), None);
    }

    #[test]
    fn sync_peers_skips_busy_and_empty_peers_and_culls_long_unreachable() {
        let now = now_f64();
        let mut router = LxmRouter::new(RouterConfig::default());

        let mut due = LxmPeer::new([0x01; 16]);
        due.alive = true;
        due.last_heard = now;
        due.add_unhandled_message(&[0x31; 32]);
        router.add_peer(due);

        let mut idle_no_msgs = LxmPeer::new([0x02; 16]);
        idle_no_msgs.alive = true;
        idle_no_msgs.last_heard = now;
        router.add_peer(idle_no_msgs);

        let mut in_flight = LxmPeer::new([0x03; 16]);
        in_flight.alive = true;
        in_flight.last_heard = now;
        in_flight.add_unhandled_message(&[0x31; 32]);
        in_flight.begin_sync();
        router.add_peer(in_flight);

        let mut gone = LxmPeer::new([0x04; 16]);
        gone.last_heard = now - MAX_UNREACHABLE as f64 - 1.0;
        router.add_peer(gone);

        let pass = router.sync_peers(now, 1);
        assert_eq!(pass.selected, Some([0x01; 16]));
        assert_eq!(pass.culled, vec![[0x04; 16]]);
        assert!(!router.peers.contains_key(&[0x04; 16]));

        router
            .peers
            .get_mut(&[0x01; 16])
            .unwrap()
            .mark_offer_generation_processed(1);
        assert_eq!(router.sync_peers(now, 1).selected, None);
        assert_eq!(router.sync_peers(now, 2).selected, Some([0x01; 16]));
    }

    #[test]
    fn test_validate_stamp() {
        let router = LxmRouter::new(RouterConfig::default());
        let msg_id = rns_crypto::sha::sha256(b"test message");
        let (stamp, value) = stamper::generate_stamp(
            &msg_id,
            4.5,
            STAMP_WORKBLOCK_EXPAND_ROUNDS_LEGACY,
            &stamper::StampControl::default(),
        )
        .unwrap()
        .unwrap();
        assert!(router.validate_stamp(&msg_id, &stamp, 4.5));
        let above = value + 1.0 / 256.0;
        let workblock = stamper::stamp_workblock(&msg_id, STAMP_WORKBLOCK_EXPAND_ROUNDS_LEGACY);
        assert!(!stamper::stamp_valid(&stamp, above, &workblock));
        // Above its expanded value, only the non-expanded form can still pass.
        assert_eq!(
            router.validate_stamp(&msg_id, &stamp, above),
            stamper::stamp_valid(&stamp, above, &msg_id)
        );
    }

    #[test]
    fn test_send_message() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let msg = crate::message::test_message(
            [0xAA; 16],
            [0xBB; 16],
            "Test",
            "Content",
            DeliveryMethod::Direct,
        );
        router.try_send(msg).unwrap();
        assert_eq!(router.pending_outbound.len(), 1);
        assert_eq!(router.pending_outbound[0].state, MessageState::Outbound);
    }

    /// LXMF keeps a message opportunistic only while its content fits
    /// one encrypted packet, 287 bytes (LXMessage.py).
    #[test]
    fn opportunistic_content_over_one_packet_falls_back_to_direct() {
        let mut router = LxmRouter::new(RouterConfig::default());
        for (content_size, method) in [
            (287, DeliveryMethod::Opportunistic),
            (288, DeliveryMethod::Direct),
        ] {
            let message = crate::message::test_message(
                [0xAA; 16],
                [0xBB; 16],
                "",
                &"x".repeat(content_size),
                DeliveryMethod::Opportunistic,
            );
            let packed = message.pack_payload().unwrap();
            assert_eq!(
                packed.len() - TIMESTAMP_SIZE - STRUCT_OVERHEAD,
                content_size
            );
            router.try_send(message).unwrap();
            assert_eq!(
                router.pending_outbound.last().unwrap().method,
                method,
                "content of {content_size} bytes"
            );
        }
    }

    #[test]
    fn test_try_send_propagated_without_node_fails_immediately() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let msg = crate::message::test_message(
            [0xAA; 16],
            [0xBB; 16],
            "Propagated",
            "Content",
            DeliveryMethod::Propagated,
        );

        let err = router.try_send(msg).unwrap_err();
        assert!(matches!(err, SendError::MissingOutboundPropagationNode(_)));
        assert_eq!(err.message().state, MessageState::Failed);
        assert!(router.pending_outbound.is_empty());
    }

    /// Python fails a message only when delivery_attempts > MAX_DELIVERY_ATTEMPTS
    /// (outer guard is `<= MAX`, LXMRouter.py/2671). Pin that boundary.
    #[test]
    fn test_process_outbound_fails_only_above_max_attempts() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let mut msg = crate::message::test_message(
            [0xAA; 16],
            [0xBB; 16],
            "Test",
            "Content",
            DeliveryMethod::Direct,
        );
        msg.delivery_attempts = MAX_DELIVERY_ATTEMPTS + 1;
        router.try_send(msg).unwrap();

        let actions = router.process_outbound();
        assert_eq!(actions.len(), 1);
        assert!(matches!(actions[0], OutboundAction::Failed(_)));
        assert!(router.pending_outbound.is_empty());
    }

    #[test]
    fn test_stats() {
        let router = LxmRouter::new(RouterConfig::default());
        let stats = router.stats();
        assert_eq!(stats.pending_outbound, 0);
        assert_eq!(stats.peers, 0);
        assert_eq!(stats.propagation_entries, 0);
    }

    #[test]
    fn test_allow_control() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let hash = [0xCC; 16];

        router.allow_control(hash);
        assert!(router.is_control_allowed(&hash));
        assert!(!router.is_control_allowed(&[0xDD; 16]));

        router.disallow_control(&hash);
        assert!(!router.is_control_allowed(&hash));
    }

    #[test]
    fn test_set_transport() {
        let mut router = LxmRouter::new(RouterConfig::default());
        assert!(!router.has_transport());
        assert!(router.transport_tx.is_none());

        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        router.set_transport(tx);
        assert!(router.has_transport());
        assert!(router.transport_tx.is_some());
    }

    #[test]
    fn test_process_outbound_propagated_no_node() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let msg = crate::message::test_message(
            [0xAA; 16],
            [0xBB; 16],
            "Propagated",
            "Content",
            DeliveryMethod::Propagated,
        );
        assert!(matches!(
            router.try_send(msg),
            Err(SendError::MissingOutboundPropagationNode(_))
        ));

        assert!(
            router.pending_outbound.is_empty(),
            "propagated messages without an outbound node fail at queue time"
        );
    }

    #[test]
    fn test_propagation_node_announce_trigger_requires_configured_valid_node() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let node = [0xCC; 16];
        router.set_outbound_propagation_node(Some(node));
        router
            .try_send(crate::message::test_message(
                [0xAA; 16],
                [0xBB; 16],
                "Propagated",
                "Content",
                DeliveryMethod::Propagated,
            ))
            .unwrap();

        assert_eq!(
            router.trigger_outbound_for_propagation_node_announce([0xDD; 16], b"not-msgpack"),
            0
        );
        assert_eq!(
            router.trigger_outbound_for_propagation_node_announce(node, b"not-msgpack"),
            0
        );
    }

    /// A message that has attempted delivery within the last
    /// `DELIVERY_RETRY_WAIT` seconds must be skipped by `process_outbound`
    /// rather than immediately retried. Prevents tight-loop reattempt
    /// storms when a transport has a transient failure.
    #[test]
    fn test_process_outbound_retry_backoff_defers_within_window() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let mut msg = crate::message::test_message(
            [0xAA; 16],
            [0xBB; 16],
            "Backoff",
            "Content",
            DeliveryMethod::Direct,
        );
        msg.delivery_attempts = 1;
        msg.next_delivery_attempt = now_f64() + 5.0;
        router.try_send(msg).unwrap();

        let actions = router.process_outbound();
        assert!(
            actions.is_empty(),
            "inside retry-wait window: no action emitted, got {:?}",
            actions
        );
        assert_eq!(
            router.pending_outbound.len(),
            1,
            "message stays queued for the next tick"
        );
    }

    /// Waiting for route or metadata preconditions is not itself a failed
    /// delivery attempt, but it still needs the same retry backoff to avoid
    /// tight request-path loops.
    #[test]
    fn test_process_outbound_retry_backoff_applies_to_propagated() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let mut msg = crate::message::test_message(
            [0xAA; 16],
            [0xBB; 16],
            "Backoff",
            "Content",
            DeliveryMethod::Propagated,
        );
        msg.next_delivery_attempt = now_f64() + 5.0;
        router.set_outbound_propagation_node(Some([0xCC; 16]));
        router.try_send(msg).unwrap();

        let actions = router.process_outbound();
        assert!(
            actions.is_empty(),
            "metadata waits should stay queued inside retry-wait window"
        );
        assert_eq!(router.pending_outbound.len(), 1);
        assert_eq!(router.pending_outbound[0].delivery_attempts, 0);
    }

    #[test]
    fn test_tick_sends_to_transport() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        router.set_transport(tx);

        let signing_key = rns_crypto::ed25519::Ed25519PrivateKey::generate();
        let msg = crate::message::LxMessageDraft::new(
            [0xAA; 16],
            [0xBB; 16],
            "Tick Test",
            "Content",
            DeliveryMethod::Opportunistic,
        )
        .unwrap();
        let msg = msg.sign(&signing_key).unwrap().finalize(None).unwrap();
        router.try_send(msg).unwrap();

        router.tick_with_encryptor(|_dest, plaintext| Ok(plaintext.to_vec()));
        assert!(matches!(
            rx.try_recv(),
            Ok(rns_transport::messages::TransportMessage::RequestPath { .. })
        ));

        router.pending_outbound[0].next_delivery_attempt = 0.0;
        router.tick_with_encryptor(|_dest, plaintext| Ok(plaintext.to_vec()));
        assert!(matches!(
            rx.try_recv(),
            Ok(rns_transport::messages::TransportMessage::Outbound(_))
        ));
        assert_eq!(router.pending_outbound[0].state, MessageState::Sent);
    }

    #[test]
    fn propagation_node_announce_trigger_follows_python_validity() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let node = [0xCC; 16];
        router.set_outbound_propagation_node(Some(node));
        router
            .try_send(crate::message::test_message(
                [0xAA; 16],
                [0xBB; 16],
                "Propagated",
                "Content",
                DeliveryMethod::Propagated,
            ))
            .unwrap();
        router.pending_outbound[0].awaiting_path = true;
        // NaN slot-5 cost: pn_announce_data_is_valid accepts it, the typed parse does not.
        let data = crate::handlers::with_pn_test_metadata(
            &hex::decode(
                "97c2ce6553f100c3cd0100cd280093cb7ff800000000000003128101c407706e206e616d65",
            )
            .unwrap(),
        );
        assert!(crate::handlers::parse_pn_announce_data(&data).is_none());
        assert_eq!(
            router.trigger_outbound_for_propagation_node_announce(node, &data),
            1
        );
    }

    #[test]
    fn compression_support_follows_latest_announce() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let dest = [0xAB; 16];
        assert!(router.compression_supported(&dest));
        router.update_compression_support(dest, Some(&[0x93, 0xc4, 0x01, b'n', 0xc0, 0x90]));
        assert!(!router.compression_supported(&dest));
        router.update_compression_support(dest, Some(&[0x93, 0xc4, 0x01, b'n', 0x08, 0x91, 0x00]));
        assert!(router.compression_supported(&dest));
        router.update_compression_support(dest, Some(&[0x93, 0xc4, 0x01, b'n', 0xc0, 0x90]));
        router
            .try_send(crate::message::test_message(
                dest,
                [0xBB; 16],
                "Direct",
                "Content",
                DeliveryMethod::Direct,
            ))
            .unwrap();
        let mut inputs = OutboundInputs::default();
        inputs.identities.insert(dest);
        inputs.medium.routes.insert(
            dest,
            RouteInfo {
                hops: 1,
                first_hop_timeout: 6.0,
            },
        );
        let actions = router.process_outbound_with_inputs(&inputs, now_f64());
        assert!(matches!(
            actions.as_slice(),
            [OutboundAction::DeliverOverLink { message, .. }] if !message.auto_compress
        ));
        router.update_compression_support(dest, None);
        assert!(router.compression_supported(&dest));
    }

    #[test]
    fn test_ignore_destination() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let dest = [0xAA; 16];

        router.ignore_destination(dest);
        assert!(router.is_ignored(&dest));
        assert!(!router.propagation_store.is_destination_ignored(&dest));

        router.unignore_destination(&dest);
        assert!(!router.is_ignored(&dest));
    }

    #[test]
    fn test_autopeer() {
        let mut router = LxmRouter::new(RouterConfig::default());
        assert!(router.autopeer(AutopeerCandidate {
            destination_hash: [0xAA; 16],
            timebase: 1000.0,
            transfer_limit: Some(256.0),
            sync_limit: Some(10240.0),
            stamp_cost: Some(16.0),
            stamp_flexibility: Some(3.0),
            peering_cost: Some(18.0),
            metadata: None,
            hops: Some(2),
        }));
        assert_eq!(router.peers.len(), 1);

        assert!(!router.autopeer(AutopeerCandidate {
            destination_hash: [0xAA; 16],
            timebase: 1000.0,
            transfer_limit: None,
            sync_limit: None,
            stamp_cost: None,
            stamp_flexibility: None,
            peering_cost: None,
            metadata: None,
            hops: None,
        }));
        assert!(!router.autopeer(AutopeerCandidate {
            destination_hash: [0xBB; 16],
            timebase: 1000.0,
            transfer_limit: None,
            sync_limit: None,
            stamp_cost: None,
            stamp_flexibility: None,
            peering_cost: None,
            metadata: None,
            hops: Some(10),
        }));
    }

    #[test]
    fn existing_static_peer_accepts_only_newer_policy_when_autopeer_is_disabled() {
        let peer_hash = [0xAA; 16];
        let mut router = LxmRouter::new(RouterConfig {
            autopeer: false,
            ..Default::default()
        });
        let mut peer = LxmPeer::new(peer_hash);
        peer.is_static = true;
        peer.peering_timebase = 100.0;
        peer.stamp_cost = Some(8.0);
        router.add_peer(peer);

        let candidate = |timebase, stamp_cost| AutopeerCandidate {
            destination_hash: peer_hash,
            timebase,
            transfer_limit: Some(2.0),
            sync_limit: Some(8.0),
            stamp_cost: Some(stamp_cost),
            stamp_flexibility: Some(3.0),
            peering_cost: Some(18.0),
            metadata: None,
            hops: Some(99),
        };

        assert!(router.autopeer(candidate(101.0, 16.0)));
        let refreshed = router.peers.get(&peer_hash).unwrap();
        assert_eq!(refreshed.stamp_cost, Some(16.0));
        assert_eq!(refreshed.propagation_sync_limit, Some(8.0));
        assert!(refreshed.is_static);

        assert!(!router.autopeer(candidate(100.0, 4.0)));
        assert_eq!(router.peers.get(&peer_hash).unwrap().stamp_cost, Some(16.0));

        assert!(!router.autopeer(AutopeerCandidate {
            destination_hash: [0xBB; 16],
            timebase: 101.0,
            transfer_limit: Some(2.0),
            sync_limit: Some(8.0),
            stamp_cost: Some(16.0),
            stamp_flexibility: Some(3.0),
            peering_cost: Some(18.0),
            metadata: None,
            hops: Some(1),
        }));
        assert!(!router.peers.contains_key(&[0xBB; 16]));
    }

    #[test]
    fn unpeered_static_peer_is_not_recreated_by_its_announce() {
        let peer_hash = [0xA5; 16];
        let mut router = LxmRouter::new(RouterConfig::default());
        router.static_peers.push(peer_hash);
        router.remove_peer(&peer_hash);

        assert!(!router.autopeer(AutopeerCandidate {
            destination_hash: peer_hash,
            timebase: 101.0,
            transfer_limit: Some(2.0),
            sync_limit: Some(8.0),
            stamp_cost: Some(16.0),
            stamp_flexibility: Some(3.0),
            peering_cost: Some(18.0),
            metadata: None,
            hops: Some(1),
        }));
        assert!(!router.peers.contains_key(&peer_hash));
    }

    #[test]
    fn stale_over_cost_announce_does_not_remove_newer_peer() {
        let peer_hash = [0xAA; 16];
        let mut router = LxmRouter::new(RouterConfig::default());
        let mut peer = LxmPeer::new(peer_hash);
        peer.peering_timebase = 200.0;
        router.add_peer(peer);
        let max = router.config.ext.max_peering_cost;

        assert!(!router.autopeer(AutopeerCandidate {
            destination_hash: peer_hash,
            timebase: 199.0,
            transfer_limit: None,
            sync_limit: None,
            stamp_cost: None,
            stamp_flexibility: None,
            peering_cost: Some(max + 1.0),
            metadata: None,
            hops: None,
        }));
        assert!(router.peers.contains_key(&peer_hash));
    }

    #[test]
    fn nonstatic_peer_still_obeys_autopeer_and_range_on_refresh() {
        let peer_hash = [0xAA; 16];
        let candidate = |timebase, hops| AutopeerCandidate {
            destination_hash: peer_hash,
            timebase,
            transfer_limit: Some(2.0),
            sync_limit: Some(8.0),
            stamp_cost: Some(16.0),
            stamp_flexibility: Some(3.0),
            peering_cost: Some(18.0),
            metadata: None,
            hops: Some(hops),
        };

        let mut disabled = LxmRouter::new(RouterConfig {
            autopeer: false,
            ..Default::default()
        });
        let mut peer = LxmPeer::new(peer_hash);
        peer.peering_timebase = 100.0;
        disabled.add_peer(peer);
        assert!(!disabled.autopeer(candidate(101.0, 1)));
        assert_eq!(
            disabled.peers.get(&peer_hash).unwrap().peering_timebase,
            100.0
        );

        let mut ranged = LxmRouter::new(RouterConfig {
            ext: RouterConfigExt {
                autopeer_maxdepth: 1,
                ..Default::default()
            },
            ..Default::default()
        });
        let mut peer = LxmPeer::new(peer_hash);
        peer.peering_timebase = 100.0;
        ranged.add_peer(peer);
        assert!(!ranged.autopeer(candidate(101.0, 2)));
        assert!(!ranged.peers.contains_key(&peer_hash));
    }

    /// T0-4: peering cost above `max_peering_cost` refuses peering, and an
    /// existing peering breaks when the peer raises its cost beyond the cap
    /// (Python LXMRouter.py).
    #[test]
    fn test_autopeer_enforces_max_peering_cost() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let max = router.config.ext.max_peering_cost;

        let candidate = |cost: Option<f64>| AutopeerCandidate {
            destination_hash: [0xAA; 16],
            timebase: 1000.0,
            transfer_limit: Some(256.0),
            sync_limit: None,
            stamp_cost: Some(16.0),
            stamp_flexibility: Some(3.0),
            peering_cost: cost,
            metadata: None,
            hops: Some(2),
        };

        // Over-cost announce: refused outright.
        assert!(!router.autopeer(candidate(Some(max + 0.25))));
        assert!(router.peers.is_empty());

        // At-cost announce: accepted.
        assert!(router.autopeer(candidate(Some(max))));
        assert_eq!(router.peers.len(), 1);

        // Existing peer raising its cost beyond the cap: peering breaks.
        assert!(!router.autopeer(candidate(Some(max + 0.25))));
        assert!(router.peers.is_empty(), "over-cost announce must unpeer");
    }

    #[test]
    fn test_autopeer_respects_configured_maxdepth() {
        let mut router = LxmRouter::new(RouterConfig {
            ext: RouterConfigExt {
                autopeer_maxdepth: 1,
                ..Default::default()
            },
            ..Default::default()
        });

        assert!(!router.autopeer(AutopeerCandidate {
            destination_hash: [0xAA; 16],
            timebase: 1000.0,
            transfer_limit: None,
            sync_limit: None,
            stamp_cost: None,
            stamp_flexibility: None,
            peering_cost: None,
            metadata: None,
            hops: Some(2),
        }));
        assert!(router.autopeer(AutopeerCandidate {
            destination_hash: [0xBB; 16],
            timebase: 1000.0,
            transfer_limit: None,
            sync_limit: None,
            stamp_cost: None,
            stamp_flexibility: None,
            peering_cost: None,
            metadata: None,
            hops: Some(1),
        }));
    }

    #[test]
    fn test_resource_concluded() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let peer_hash = [0xAA; 16];
        let mut peer = LxmPeer::new(peer_hash);
        peer.currently_transferring_messages = Some(vec![[0x01; 32], [0x02; 32]]);
        peer.state = PeerState::ResourceTransferring;
        router.add_peer(peer);

        router.handle_resource_concluded(&peer_hash, true);

        let peer = router.peers.get(&peer_hash).unwrap();
        assert_eq!(peer.state, PeerState::Idle);
        assert_eq!(peer.outgoing, 2);
        assert!(peer.currently_transferring_messages.is_none());
    }

    #[test]
    fn disable_propagation_requests_an_announce_with_node_state_false() {
        let mut router = LxmRouter::new(RouterConfig {
            propagation_enabled: true,
            ..Default::default()
        });
        assert!(!router.take_propagation_announce());
        router.disable_propagation();
        assert!(router.take_propagation_announce());
        assert!(!router.take_propagation_announce());
        let data = crate::handlers::parse_pn_announce_data(&router.get_propagation_node_app_data())
            .unwrap();
        assert!(!data.node_state);
    }

    #[test]
    fn test_control_status() {
        let config = RouterConfig {
            propagation_enabled: true,
            ..Default::default()
        };
        let mut router = LxmRouter::new(config);
        router.propagation_start_time = Some(now_f64());

        let stats = router.control_status();
        assert!(stats.is_some());
        let stats = stats.unwrap();
        assert_eq!(stats.total_peers, 0);
        assert_eq!(stats.message_count, 0);
    }

    #[test]
    fn test_processing_limit() {
        let mut config = RouterConfig::default();
        config.ext.processing_limit = Some(1);
        let mut router = LxmRouter::new(config);

        router
            .try_send(crate::message::test_message(
                [0x01; 16],
                [0; 16],
                "a",
                "b",
                DeliveryMethod::Direct,
            ))
            .unwrap();
        router
            .try_send(crate::message::test_message(
                [0x02; 16],
                [0; 16],
                "c",
                "d",
                DeliveryMethod::Direct,
            ))
            .unwrap();

        let actions = router.process_outbound();
        assert_eq!(actions.len(), 1);
        assert_eq!(router.pending_outbound.len(), 2);
        assert_eq!(router.pending_outbound[1].delivery_attempts, 0);
    }

    #[test]
    fn test_throttle_peer() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let hash = [0xAA; 16];

        assert!(!router.is_peer_throttled(&hash));
        router.throttle_peer(hash);
        assert!(router.is_peer_throttled(&hash));
    }

    #[test]
    fn test_opportunistic_fallback_to_direct() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let large_content = "x".repeat(500);
        let msg = crate::message::test_message(
            [0xAA; 16],
            [0xBB; 16],
            "Large",
            &large_content,
            DeliveryMethod::Opportunistic,
        );
        router.try_send(msg).unwrap();

        assert_eq!(router.pending_outbound[0].method, DeliveryMethod::Direct);
    }

    #[test]
    fn test_direct_message_left_for_link_delivery_after_execute() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        router.set_transport(tx);

        let signing_key = rns_crypto::ed25519::Ed25519PrivateKey::generate();
        let msg = crate::message::LxMessageDraft::new(
            [0xAA; 16],
            [0xBB; 16],
            "Direct Sent",
            "Content",
            DeliveryMethod::Direct,
        )
        .unwrap();
        let msg = msg.sign(&signing_key).unwrap().finalize(None).unwrap();
        router.try_send(msg).unwrap();

        router.tick();

        // Without a known path the router only asks for one (LXMRouter.py).
        assert!(matches!(
            rx.try_recv(),
            Ok(rns_transport::messages::TransportMessage::RequestPath { .. })
        ));
        assert!(
            rx.try_recv().is_err(),
            "Direct delivery requires LinkDeliveryManager, not router.execute_actions"
        );
        assert_eq!(
            router.pending_outbound.len(),
            1,
            "core tick must leave Direct messages queued for LinkDeliveryManager"
        );
        assert_eq!(
            router.pending_outbound[0].state,
            MessageState::Outbound,
            "core tick without a Direct adapter must not claim link sending started"
        );
    }

    fn resumable_sender() -> (rns_identity::identity::Identity, [u8; 16]) {
        let identity = rns_identity::identity::Identity::new();
        let source = rns_identity::destination::Destination::hash_from_name_and_identity(
            "lxmf.delivery",
            Some(&identity.hash),
        );
        (identity, source)
    }

    fn resumable_draft(source: [u8; 16], content: &str) -> LxMessageDraft {
        LxMessageDraft::new(
            [0xA7; 16],
            source,
            "resume",
            content,
            DeliveryMethod::Direct,
        )
        .unwrap()
    }

    fn stored_form(
        router: &mut LxmRouter,
        identity: &rns_identity::identity::Identity,
        draft: &mut LxMessageDraft,
    ) -> crate::message::ResumableLxMessage {
        router.prepare_outbound(draft).unwrap();
        let signed = draft
            .clone()
            .sign(&identity.get_signing_key().unwrap())
            .unwrap();
        let stored = signed.to_resumable();
        crate::message::ResumableLxMessage::from_bytes(stored.as_bytes().to_vec()).unwrap()
    }

    #[test]
    fn restored_message_keeps_its_id_and_signed_wire() {
        let (identity, source) = resumable_sender();
        let mut router = LxmRouter::new(RouterConfig::default());
        let mut draft = resumable_draft(source, "same bytes");
        router.prepare_outbound(&mut draft).unwrap();
        let signed = draft.sign(&identity.get_signing_key().unwrap()).unwrap();
        let stored = signed.to_resumable();
        let original = signed.finalize(None).unwrap();

        // Only the public key is needed to restore and finish the message.
        let public_key = identity.get_public_key();
        let restarted = LxmRouter::new(RouterConfig::default());
        let restored = restarted
            .restore_signed(&stored, &public_key, DeliveryMethod::Opportunistic)
            .unwrap();
        assert_eq!(restored.message_id(), original.message_id());
        assert_eq!(restored.method, DeliveryMethod::Opportunistic);
        assert_eq!(restored.state, MessageState::Outbound);
        assert!(!restored.incoming);
        let finished = restored.finalize(None).unwrap();
        assert_eq!(finished.wire_bytes(), original.wire_bytes());
        assert!(finished.verify(&public_key).is_ok());
    }

    #[test]
    fn restore_refuses_another_identity_and_a_bad_signature() {
        let (identity, source) = resumable_sender();
        let mut router = LxmRouter::new(RouterConfig::default());
        let stored = stored_form(&mut router, &identity, &mut resumable_draft(source, "x"));

        let other = rns_identity::identity::Identity::new();
        assert!(matches!(
            router.restore_signed(&stored, &other.get_public_key(), DeliveryMethod::Direct),
            Err(MessageError::SourceMismatch)
        ));

        let mut forged = stored.as_bytes().to_vec();
        forged[40] ^= 0x01;
        let at = forged.len() - 16;
        let digest = rns_crypto::sha::sha256(&forged[..at]);
        forged[at..].copy_from_slice(&digest[..16]);
        let forged = crate::message::ResumableLxMessage::from_bytes(forged).unwrap();
        assert!(matches!(
            router.restore_signed(&forged, &identity.get_public_key(), DeliveryMethod::Direct),
            Err(MessageError::InvalidSignature)
        ));
    }

    #[test]
    fn restore_refreshes_the_ticket_and_keeps_the_signing_cost_as_a_floor() {
        let (identity, source) = resumable_sender();
        let destination = [0xA7; 16];
        let mut sender = LxmRouter::new(RouterConfig::default());
        sender.remember_ticket(destination, [0x42; 16], now_f64() + 60.0);
        sender.set_stamp_cost(destination, 8.0);
        let mut draft = resumable_draft(source, "ticketed");
        sender.prepare_outbound(&mut draft).unwrap();
        assert!(draft.outbound_ticket.is_some());
        let stored = draft
            .sign(&identity.get_signing_key().unwrap())
            .unwrap()
            .to_resumable();
        let public_key = identity.get_public_key();

        // After a restart the ticket has expired and the cost entry is gone:
        // the message proves work at the cost it was signed under.
        let mut restarted = LxmRouter::new(RouterConfig::default());
        restarted.remember_ticket(destination, [0x42; 16], now_f64() - 1.0);
        let restored = restarted
            .restore_signed(&stored, &public_key, DeliveryMethod::Direct)
            .unwrap();
        assert_eq!(restored.outbound_ticket(), None);
        assert_eq!(restored.stamp_cost(), Some(8.0));
        let id = restored.message_id();
        restarted.submit_signed(restored).unwrap();
        assert!(restarted.pending_deferred_stamps.contains_key(&id));

        restarted.set_stamp_cost(destination, 12.0);
        let raised = restarted
            .restore_signed(&stored, &public_key, DeliveryMethod::Direct)
            .unwrap();
        assert_eq!(raised.stamp_cost(), Some(12.0));
        restarted.set_stamp_cost(destination, 4.0);
        let lowered = restarted
            .restore_signed(&stored, &public_key, DeliveryMethod::Direct)
            .unwrap();
        assert_eq!(lowered.stamp_cost(), Some(8.0));

        restarted.remember_ticket(destination, [0x43; 16], now_f64() + 60.0);
        let ticketed = restarted
            .restore_signed(&stored, &public_key, DeliveryMethod::Direct)
            .unwrap();
        assert_eq!(ticketed.outbound_ticket(), Some([0x43; 16]));
    }

    #[test]
    fn submit_signed_refuses_a_message_already_queued() {
        let (identity, source) = resumable_sender();
        let key = identity.get_signing_key().unwrap();
        let mut router = LxmRouter::new(RouterConfig::default());
        let draft = resumable_draft(source, "once");
        router
            .submit_signed(draft.clone().sign(&key).unwrap())
            .unwrap();
        assert!(matches!(
            router.submit_signed(draft.sign(&key).unwrap()),
            Err(MessageError::AlreadyQueued)
        ));
        assert_eq!(router.pending_outbound.len(), 1);

        let mut stamped = resumable_draft(source, "stamped once");
        stamped.stamp_cost = Some(8.0);
        router
            .submit_signed(stamped.clone().sign(&key).unwrap())
            .unwrap();
        assert!(matches!(
            router.submit_signed(stamped.sign(&key).unwrap()),
            Err(MessageError::AlreadyQueued)
        ));
        assert_eq!(router.pending_deferred_stamps.len(), 1);
        assert_eq!(router.pending_outbound.len(), 1);
    }

    #[test]
    fn restoring_one_message_twice_queues_it_once() {
        let (identity, source) = resumable_sender();
        let mut router = LxmRouter::new(RouterConfig::default());
        let stored = stored_form(
            &mut router,
            &identity,
            &mut resumable_draft(source, "twice"),
        );
        let public_key = identity.get_public_key();
        for _ in 0..2 {
            let restored = router
                .restore_signed(&stored, &public_key, DeliveryMethod::Direct)
                .unwrap();
            let _ = router.submit_signed(restored);
        }
        assert_eq!(router.pending_outbound.len(), 1);
    }

    /// Python's deferred-stamp dict keeps insertion order (LXMRouter.py).
    #[test]
    fn deferred_stamps_are_generated_in_submission_order() {
        let (identity, source) = resumable_sender();
        let key = identity.get_signing_key().unwrap();
        let mut router = LxmRouter::new(RouterConfig::default());
        let mut submitted = Vec::new();
        for n in 0..12 {
            let mut draft = resumable_draft(source, &format!("deferred {n}"));
            draft.stamp_cost = Some(1.0);
            let signed = draft.sign(&key).unwrap();
            submitted.push(signed.message_id());
            router.submit_signed(signed).unwrap();
        }
        assert!(router.cancel_outbound(&submitted.remove(3)));
        while !router.pending_deferred_stamps.is_empty() {
            router.process_deferred_stamps();
        }
        let stamped: Vec<_> = router
            .pending_outbound
            .iter()
            .map(|message| message.message_id())
            .collect();
        assert_eq!(stamped, submitted);
    }

    fn delivered_to(destination: [u8; 16], content: &str) -> LxMessage {
        crate::message::test_message(
            destination,
            [0xB0; 16],
            "retain",
            content,
            DeliveryMethod::Direct,
        )
    }

    /// Python retains a destination's announce data once a message to it is
    /// delivered (LXMRouter.py).
    #[test]
    fn delivered_messages_ask_to_retain_their_destination() {
        let mut router = LxmRouter::new(RouterConfig::default());
        let direct = delivered_to([0xD1; 16], "direct");
        let direct_id = direct.message_id();
        router.try_send(direct).unwrap();
        let failed = delivered_to([0xD3; 16], "failed");
        let failed_id = failed.message_id();
        router.try_send(failed).unwrap();

        assert!(router.mark_outbound_delivered(&direct_id));
        router.complete_outbound_message(delivered_to([0xD2; 16], "opportunistic"));
        router.complete_outbound_message(delivered_to([0xD1; 16], "again"));
        assert!(router.mark_outbound_failed(&failed_id));

        assert_eq!(
            router.take_destination_retains(),
            vec![[0xD1; 16], [0xD2; 16]]
        );
        assert!(router.take_destination_retains().is_empty());
    }

    #[test]
    fn untaken_retains_keep_only_the_newest_destinations() {
        let mut router = LxmRouter::new(RouterConfig::default());
        for n in 0..300u16 {
            let mut destination = [0; 16];
            destination[..2].copy_from_slice(&n.to_be_bytes());
            router.complete_outbound_message(delivered_to(destination, "bounded"));
        }
        let retains = router.take_destination_retains();
        assert_eq!(retains.len(), 256);
        assert_eq!(retains[0][..2], 44u16.to_be_bytes());
        assert_eq!(retains[255][..2], 299u16.to_be_bytes());
    }
}
