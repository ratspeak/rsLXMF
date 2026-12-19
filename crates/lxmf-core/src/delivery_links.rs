//! LXMF delivery over rsReticulum's runtime Links, as Python
//! `LXMRouter.process_outbound` (DIRECT and PROPAGATED) and `LXMessage.send`.
//!
//! - One Link per destination (`direct_links`), opened for the first message
//!   and kept for the next; a peer's identified inbound Link
//!   (`backchannel_links`) carries replies when there is no direct one.
//! - A message no larger than `LINK_PACKET_MAX_CONTENT` goes as one Link
//!   packet and is delivered when its receipt is proved; a timed-out receipt
//!   tears the Link down and the message goes back to OUTBOUND. A larger one
//!   goes as a Resource, compressed as the recipient's announce allows:
//!   a rejected Resource is REJECTED, any other failure tears the Link down.
//! - Propagated deposits share the outbound propagation node's Link with
//!   Offline Inbox downloads ([`PropagationLinkSlot`]) and go as a packet or
//!   a Resource with the application flag; the node's `ERROR_INVALID_STAMP`
//!   signal rejects the deposit.
//! - After the first delivery a direct Link identifies as the sender and then
//!   takes the peer's packets and Resources up to the delivery limit
//!   (`delivery_link_established`), through the application's inbound pipeline.
//! - A direct Link with no data for `LINK_MAX_INACTIVITY` closes (`clean_links`).
//!
//! The router keeps attempts, retries and backoff; this pool reports each
//! carried message's end as a [`DeliveryResult`]. Call [`DeliveryLinks::tick`]
//! from a Tokio runtime, when [`DeliveryLinks::poll_ready`] is ready or
//! periodically.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rns_identity::destination::{Destination, ProofStrategy};
use rns_identity::identity::Identity;
use rns_runtime::link_handle::{LinkHandle, LinkHandleError};
use rns_runtime::link_session::{
    LinkSession, LinkSessionEvent, LinkSessionHandle, LinkSessionResourceError,
    LinkSessionResourceOffer, PacketDeliveryOutcome,
};
use rns_runtime::resource_source::ResourceOptions;
use rns_runtime::reticulum::{
    LinkConnectError, LinkConnectOptions, ReticulumHandle, connect_link_on_transport,
};
use rns_transport::messages::TransportMessage;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::constants::{
    BYTES_PER_KILOBYTE, DELIVERY_LIMIT, DeliveryRepresentation, LINK_MAX_INACTIVITY, LXMF_OVERHEAD,
    MessageState, PROCESSING_INTERVAL, PeerError,
};
use crate::message::LxMessage;
use crate::propagation::hex_encode;
use crate::propagation_link::{PropagationLinkPacket, PropagationLinkSlot};
use crate::router::DirectReusableLinkState;

const DIRECT_LINK_LABEL: &str = "lxmf.delivery.link";
const PROPAGATION_LINK_LABEL: &str = "lxmf.propagation.deposit";
const DELIVERY_APP_NAME: &str = "lxmf.delivery";
const INVALID_STAMP_REASON: &str = "invalid propagation stamp";
const TIMED_OUT_DEPOSITS: usize = 16;

/// Python `LXMessage.LINK_PACKET_MAX_CONTENT` plus the overhead it excludes:
/// a packed DIRECT message up to `Link.MDU` goes as one Link packet.
pub const LINK_PACKET_MAX_PACKED: usize = rns_wire::constants::LINK_MDU;
/// Python `LXMessage.LINK_PACKET_MAX_CONTENT`: a propagation-packed deposit up
/// to this size goes as one Link packet.
pub const LINK_PACKET_MAX_CONTENT: usize = rns_wire::constants::LINK_MDU - LXMF_OVERHEAD;

/// State of a Link carrying deliveries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryLinkState {
    Pending,
    Active,
    Closed,
}

/// Where one message is in its delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryState {
    /// Waiting for its Link to become active.
    Establishing,
    /// Handed to the Link.
    Sending,
    /// Sent as a packet; waiting for its proof.
    AwaitingProof,
    /// Sending as a Resource.
    Transferring,
    Complete,
    Rejected,
    Failed,
}

/// The end of one carried message.
#[derive(Debug)]
pub enum DeliveryResult {
    /// Delivered: proved by the recipient, or stored by the propagation node.
    Complete {
        link_id: [u8; 16],
        msg_hash: [u8; 32],
    },
    /// The recipient refused it (`LXMessage.REJECTED`).
    Rejected {
        link_id: Option<[u8; 16]>,
        msg_hash: [u8; 32],
        dest_hash: [u8; 16],
        message: LxMessage,
        reason: String,
    },
    /// Not delivered; the message goes back to OUTBOUND and the router's
    /// `outbound_link_closed` handles the Link, as Python's CLOSED branch.
    Failed {
        link_id: Option<[u8; 16]>,
        msg_hash: [u8; 32],
        dest_hash: [u8; 16],
        message: LxMessage,
        failure: DeliveryFailure,
        /// The failure's detail, for logs.
        reason: String,
        /// Whether the Link carrying the message had become active.
        link_activated: bool,
    },
}

impl DeliveryResult {
    pub fn msg_hash(&self) -> [u8; 32] {
        match self {
            Self::Complete { msg_hash, .. }
            | Self::Rejected { msg_hash, .. }
            | Self::Failed { msg_hash, .. } => *msg_hash,
        }
    }
}

/// What ended a delivery that goes back to OUTBOUND.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryFailure {
    /// The Link closed before it became active.
    LinkNotEstablished,
    /// The Link closed or could not send.
    LinkClosed,
    /// A packet's receipt timed out (`__link_packet_timed_out`).
    ProofTimedOut,
    /// A Resource failed below LXMF.
    ResourceFailed,
    /// The propagation node rejected a deposit Resource, which Python retries.
    ResourceRejected,
    /// The Link already queues as many Resources as it takes.
    QueueFull,
    /// The message could not be packed.
    PackFailed,
}

/// How a delivery was attached to a Link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryStartKind {
    /// A new Link is being established for it.
    NewLink,
    /// It waits for a Link already being established.
    QueuedOnLink,
    /// An active Link took it at once.
    ReusedLink,
    /// The peer's identified inbound Link took it.
    Backchannel,
    /// The pool already carries it.
    InFlight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryStartReport {
    pub link_id: Option<[u8; 16]>,
    pub dest_hash: [u8; 16],
    pub kind: DeliveryStartKind,
    pub link_state: DeliveryLinkState,
    pub queued_deliveries: usize,
    pub in_flight_deliveries: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryStartError {
    /// Not called from a Tokio runtime.
    NoRuntime,
    /// The message could not be packed.
    PackFailed,
}

impl fmt::Display for DeliveryStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRuntime => f.write_str("no Tokio runtime"),
            Self::PackFailed => f.write_str("failed to pack LXMF payload"),
        }
    }
}

impl std::error::Error for DeliveryStartError {}

#[derive(Debug)]
pub struct DeliveryStartFailure {
    pub error: DeliveryStartError,
    pub message: Box<LxMessage>,
}

impl fmt::Display for DeliveryStartFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for DeliveryStartFailure {}

/// Which delivery path emitted an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LxmfDeliveryEventMethod {
    Direct,
    PropagationDeposit,
}

/// Delivery stages, for embedders and UI adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LxmfDeliveryEventKind {
    LinkEstablishing,
    LinkEstablished,
    DirectLinkPending,
    DirectLinkReused,
    BackchannelLinkReused,
    TransferStarted,
    TransferProgress,
    AwaitingProof,
    Delivered,
    Rejected,
    Failed,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LxmfDeliveryEvent {
    pub kind: LxmfDeliveryEventKind,
    pub method: LxmfDeliveryEventMethod,
    pub link_id: Option<[u8; 16]>,
    pub dest_hash: [u8; 16],
    pub msg_hash: [u8; 32],
    pub attempts: u32,
    pub progress: Option<f64>,
    pub representation: DeliveryRepresentation,
    pub link_state: DeliveryLinkState,
    pub delivery_state: DeliveryState,
    /// Messages waiting for the same Link to become active.
    pub queued_deliveries: usize,
    /// Messages the same Link carries.
    pub in_flight_deliveries: usize,
    pub reason: Option<String>,
}

/// A destination's direct Link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectLinkSnapshot {
    pub link_id: Option<[u8; 16]>,
    pub dest_hash: [u8; 16],
    pub link_state: DeliveryLinkState,
    pub queued_deliveries: usize,
    pub in_flight_deliveries: usize,
    /// The Link identified after a delivery and takes the peer's messages.
    pub backchannel_identified: bool,
}

impl DirectLinkSnapshot {
    pub fn link_active(&self) -> bool {
        self.link_state == DeliveryLinkState::Active
    }
}

/// A peer's inbound Link registered for replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackchannelLinkSnapshot {
    pub link_id: [u8; 16],
    pub dest_hash: [u8; 16],
    pub in_flight_deliveries: usize,
}

/// One message the pool carries.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MessageDeliverySnapshot {
    pub link_id: Option<[u8; 16]>,
    pub dest_hash: [u8; 16],
    pub method: LxmfDeliveryEventMethod,
    pub link_state: DeliveryLinkState,
    pub delivery_state: DeliveryState,
    pub representation: DeliveryRepresentation,
    pub progress: f64,
    /// Waiting for its Link to become active.
    pub queued: bool,
    pub started_at: Instant,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeliveryLinksStats {
    pub direct_links: usize,
    pub establishing_links: usize,
    pub backchannel_links: usize,
    pub deliveries: usize,
    pub queued_deliveries: usize,
}

/// A Resource the peer offers on one of the pool's direct Links.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundResourceOffer {
    pub link_id: [u8; 16],
    /// The logical Resource hash.
    pub resource_id: [u8; 32],
    pub data_size: usize,
    pub transfer_size: usize,
    pub total_segments: usize,
}

type PacketSender = mpsc::UnboundedSender<(Vec<u8>, [u8; 16])>;
type AcceptHandler = Arc<dyn Fn(&InboundResourceOffer) -> bool + Send + Sync>;
type ConcludedHandler = Arc<dyn Fn([u8; 16], [u8; 32]) + Send + Sync>;
type CompletionHandler = Arc<dyn Fn([u8; 16], [u8; 32], Vec<u8>) + Send + Sync>;

/// The application's inbound pipeline, as the responder side feeds it.
struct Inbound {
    packets: RwLock<Option<PacketSender>>,
    limit_bytes: AtomicUsize,
    accept: RwLock<Option<AcceptHandler>>,
    concluded: RwLock<Option<ConcludedHandler>>,
    completion: RwLock<Option<CompletionHandler>>,
}

impl Inbound {
    fn packet(&self, data: Vec<u8>, link_id: [u8; 16]) {
        if let Some(tx) = read(&self.packets).as_ref() {
            let _ = tx.send((data, link_id));
        }
    }

    /// `delivery_resource_advertised`: accept under the delivery limit.
    fn admits(&self, offer: &InboundResourceOffer) -> bool {
        if offer.data_size > self.limit_bytes.load(Ordering::Acquire) {
            tracing::debug!(
                link_id = %hex_encode(&offer.link_id),
                size = offer.data_size,
                "rejecting LXMF delivery Resource over the delivery limit"
            );
            return false;
        }
        read(&self.accept)
            .as_ref()
            .is_none_or(|accept| accept(offer))
    }

    /// `delivery_resource_concluded`.
    fn concluded(&self, link_id: [u8; 16], resource_id: [u8; 32], data: Option<Vec<u8>>) {
        if let Some(data) = data {
            match read(&self.completion).as_ref() {
                Some(completion) => completion(link_id, resource_id, data),
                None => self.packet(data, link_id),
            }
        }
        if let Some(concluded) = read(&self.concluded).as_ref() {
            concluded(link_id, resource_id);
        }
    }
}

fn read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}

fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}

enum DirectState {
    Establishing(JoinHandle<()>),
    Active {
        handle: LinkSessionHandle,
        /// `delivery_link_established` ran: peer packets and Resources are taken.
        accepting: Arc<AtomicBool>,
        identified: bool,
    },
}

struct DirectLink {
    state: DirectState,
}

impl DirectLink {
    fn link_id(&self) -> Option<[u8; 16]> {
        match &self.state {
            DirectState::Establishing(_) => None,
            DirectState::Active { handle, .. } => Some(handle.link_id()),
        }
    }

    fn link_state(&self) -> DeliveryLinkState {
        match self.state {
            DirectState::Establishing(_) => DeliveryLinkState::Pending,
            DirectState::Active { .. } => DeliveryLinkState::Active,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Direct,
    Backchannel,
    Propagation,
}

struct Delivery {
    id: u64,
    message: LxMessage,
    dest_hash: [u8; 16],
    /// The destination for Direct messages, the node for propagated ones.
    target: [u8; 16],
    route: Route,
    /// Propagation-packed payload of a deposit.
    packed: Option<Vec<u8>>,
    link_id: Option<[u8; 16]>,
    state: DeliveryState,
    started_at: Instant,
    cancel: Option<oneshot::Sender<()>>,
}

impl Delivery {
    fn method(&self) -> LxmfDeliveryEventMethod {
        match self.route {
            Route::Propagation => LxmfDeliveryEventMethod::PropagationDeposit,
            Route::Direct | Route::Backchannel => LxmfDeliveryEventMethod::Direct,
        }
    }

    fn waiting(&self) -> bool {
        self.state == DeliveryState::Establishing
    }
}

enum Outcome {
    Delivered,
    Rejected(String),
    /// Back to OUTBOUND; `teardown` closes the Link, as Python does.
    Failed {
        reason: String,
        failure: DeliveryFailure,
        teardown: bool,
    },
    Cancelled,
}

enum Internal {
    DirectOpened {
        dest: [u8; 16],
        result: Result<LinkSession, String>,
    },
    PropagationOpened {
        node: [u8; 16],
        result: Result<LinkHandle, String>,
    },
    LinkClosed {
        dest: [u8; 16],
        link_id: [u8; 16],
    },
    Sent {
        msg: [u8; 32],
        id: u64,
        representation: DeliveryRepresentation,
    },
    Progress {
        msg: [u8; 32],
        id: u64,
        progress: f64,
    },
    Done {
        msg: [u8; 32],
        id: u64,
        outcome: Outcome,
    },
}

/// The outbound delivery Links of one LXMF router.
pub struct DeliveryLinks {
    transport_tx: mpsc::Sender<TransportMessage>,
    identity: Identity,
    runtime: Option<ReticulumHandle>,
    /// Our `lxmf.delivery` destination, which identifies on direct Links.
    delivery_hash: [u8; 16],
    direct: HashMap<[u8; 16], DirectLink>,
    backchannel: HashMap<[u8; 16], LinkHandle>,
    propagation: PropagationLinkSlot,
    propagation_signals: mpsc::UnboundedReceiver<PropagationLinkPacket>,
    ready_signal: Option<PropagationLinkPacket>,
    propagation_opening: Option<([u8; 16], JoinHandle<()>)>,
    deliveries: HashMap<[u8; 32], Delivery>,
    /// Packet deposits that timed out, which a late signal still rejects.
    timed_out_deposits: VecDeque<([u8; 16], LxMessage)>,
    next_id: u64,
    internal_tx: mpsc::UnboundedSender<Internal>,
    internal_rx: mpsc::UnboundedReceiver<Internal>,
    ready: Option<Internal>,
    events: VecDeque<LxmfDeliveryEvent>,
    inbound: Arc<Inbound>,
}

impl DeliveryLinks {
    /// A pool whose Links are opened, and identified after delivery, as
    /// `identity`, which owns the `lxmf.delivery` destination.
    pub fn new(transport_tx: mpsc::Sender<TransportMessage>, identity: Identity) -> Self {
        let (internal_tx, internal_rx) = mpsc::unbounded_channel();
        let propagation = PropagationLinkSlot::new();
        let propagation_signals = propagation.subscribe();
        Self {
            transport_tx,
            delivery_hash: Destination::hash_from_name_and_identity(
                DELIVERY_APP_NAME,
                Some(&identity.hash),
            ),
            identity,
            runtime: None,
            direct: HashMap::new(),
            backchannel: HashMap::new(),
            propagation,
            propagation_signals,
            ready_signal: None,
            propagation_opening: None,
            deliveries: HashMap::new(),
            timed_out_deposits: VecDeque::new(),
            next_id: 0,
            internal_tx,
            internal_rx,
            ready: None,
            events: VecDeque::new(),
            inbound: Arc::new(Inbound {
                packets: RwLock::new(None),
                limit_bytes: AtomicUsize::new(DELIVERY_LIMIT * BYTES_PER_KILOBYTE),
                accept: RwLock::new(None),
                concluded: RwLock::new(None),
                completion: RwLock::new(None),
            }),
        }
    }

    /// Open Links through `runtime`, whose path table and first-hop timeout
    /// set their establishment timeout, as a shared-instance client needs.
    pub fn set_runtime(&mut self, runtime: ReticulumHandle) {
        self.runtime = Some(runtime);
    }

    /// Deposit over `slot`'s Link, shared with Offline Inbox downloads
    /// (`PropagationClient::link_slot`).
    pub fn set_propagation_link_slot(&mut self, slot: PropagationLinkSlot) {
        self.propagation_signals = slot.subscribe();
        self.ready_signal = None;
        self.propagation = slot;
    }

    pub fn propagation_link_slot(&self) -> PropagationLinkSlot {
        self.propagation.clone()
    }

    /// Where the peer's packets on a direct Link go, with the Link id.
    pub fn set_inbound_packet_sender(&mut self, tx: PacketSender) {
        *write(&self.inbound.packets) = Some(tx);
    }

    /// The delivery limit for the peer's Resources on a direct Link
    /// (`delivery_per_transfer_limit`).
    pub fn set_inbound_resource_limit_bytes(&mut self, limit: usize) {
        self.inbound.limit_bytes.store(limit, Ordering::Release);
    }

    /// A further check on each offered Resource under the delivery limit.
    pub fn set_inbound_resource_accept_handler<F>(&mut self, handler: F)
    where
        F: Fn(&InboundResourceOffer) -> bool + Send + Sync + 'static,
    {
        *write(&self.inbound.accept) = Some(Arc::new(handler));
    }

    /// Runs when an accepted Resource ends, after its data is handed off.
    pub fn set_inbound_resource_concluded_handler<F>(&mut self, handler: F)
    where
        F: Fn([u8; 16], [u8; 32]) + Send + Sync + 'static,
    {
        *write(&self.inbound.concluded) = Some(Arc::new(handler));
    }

    /// Takes a received Resource's data; without it, the data goes to the
    /// packet sender.
    pub fn set_inbound_resource_completion_handler<F>(&mut self, handler: F)
    where
        F: Fn([u8; 16], [u8; 32], Vec<u8>) + Send + Sync + 'static,
    {
        *write(&self.inbound.completion) = Some(Arc::new(handler));
    }

    /// `delivery_remote_identified`: the peer behind `dest_hash` identified on
    /// `link`, one of our responder Links, which now carries replies.
    pub fn register_backchannel(&mut self, dest_hash: [u8; 16], link: LinkHandle) {
        tracing::debug!(
            link_id = %hex_encode(&link.link_id()),
            dest = %hex_encode(&dest_hash),
            "backchannel became available on delivery link"
        );
        self.backchannel.insert(dest_hash, link);
    }

    /// Forget a closed responder Link. Its deliveries end on their own.
    pub fn backchannel_closed(&mut self, link_id: [u8; 16]) {
        self.backchannel.retain(|_, link| link.link_id() != link_id);
    }

    pub fn remove_backchannel(&mut self, dest_hash: &[u8; 16]) -> Option<LinkHandle> {
        self.backchannel.remove(dest_hash)
    }

    /// The router's view of the reusable Link to `dest_hash`: the direct
    /// Link, else a backchannel, as `process_outbound` picks them.
    pub fn link_state(&self, dest_hash: &[u8; 16]) -> DirectReusableLinkState {
        match self.direct.get(dest_hash).map(DirectLink::link_state) {
            Some(DeliveryLinkState::Active) => DirectReusableLinkState::Active,
            Some(_) => DirectReusableLinkState::Pending,
            None if self.backchannel.contains_key(dest_hash) => DirectReusableLinkState::Active,
            None => DirectReusableLinkState::None,
        }
    }

    /// The router's view of the Link to the propagation node.
    pub fn propagation_link_state(&self, node: &[u8; 16]) -> DirectReusableLinkState {
        if self.propagation.link_to(*node).is_some() {
            DirectReusableLinkState::Active
        } else if self
            .propagation_opening
            .as_ref()
            .is_some_and(|(opening, _)| opening == node)
        {
            DirectReusableLinkState::Pending
        } else {
            DirectReusableLinkState::None
        }
    }

    /// Python `delivery_link_available`.
    pub fn delivery_link_available(&self, dest_hash: &[u8; 16]) -> bool {
        self.direct.contains_key(dest_hash) || self.backchannel.contains_key(dest_hash)
    }

    /// Whether the pool carries this message; the router must not start it again.
    pub fn owns(&self, msg_hash: &[u8; 32]) -> bool {
        self.deliveries.contains_key(msg_hash)
    }

    /// Deliver a DIRECT message over the destination's Link, opening one when
    /// there is none and no backchannel either.
    pub fn start_direct(
        &mut self,
        message: LxMessage,
    ) -> Result<DeliveryStartReport, DeliveryStartFailure> {
        let dest = message.destination_hash();
        self.start(message, dest, Route::Direct, None)
    }

    /// Deposit a PROPAGATED message on `node`, with `propagation_packed`, the
    /// `[timebase, [lxmf_data + stamp]]` the node stores.
    pub fn start_propagated(
        &mut self,
        message: LxMessage,
        node: [u8; 16],
        propagation_packed: Vec<u8>,
    ) -> Result<DeliveryStartReport, DeliveryStartFailure> {
        self.start(message, node, Route::Propagation, Some(propagation_packed))
    }

    fn start(
        &mut self,
        mut message: LxMessage,
        target: [u8; 16],
        route: Route,
        packed: Option<Vec<u8>>,
    ) -> Result<DeliveryStartReport, DeliveryStartFailure> {
        let msg_hash = message.message_id();
        if self.deliveries.contains_key(&msg_hash) {
            return Ok(self.report(target, route, DeliveryStartKind::InFlight));
        }
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(DeliveryStartFailure {
                error: DeliveryStartError::NoRuntime,
                message: Box::new(message),
            });
        }
        if packed.is_none() && message.pack().is_err() {
            return Err(DeliveryStartFailure {
                error: DeliveryStartError::PackFailed,
                message: Box::new(message),
            });
        }
        message.state = MessageState::Sending;
        self.next_id += 1;
        let delivery = Delivery {
            id: self.next_id,
            dest_hash: message.destination_hash(),
            message,
            target,
            route,
            packed,
            link_id: None,
            state: DeliveryState::Establishing,
            started_at: Instant::now(),
            cancel: None,
        };
        self.deliveries.insert(msg_hash, delivery);

        let (kind, link) = match route {
            Route::Propagation => match self.propagation.link_to(target) {
                Some(link) => (
                    DeliveryStartKind::ReusedLink,
                    Some((
                        LinkHandle::initiator(link.handle.clone()),
                        Route::Propagation,
                    )),
                ),
                None if self
                    .propagation_opening
                    .as_ref()
                    .is_some_and(|(node, _)| *node == target) =>
                {
                    (DeliveryStartKind::QueuedOnLink, None)
                }
                None => {
                    self.open_propagation(target);
                    (DeliveryStartKind::NewLink, None)
                }
            },
            Route::Direct | Route::Backchannel => match self.direct.get(&target) {
                Some(DirectLink {
                    state: DirectState::Active { handle, .. },
                }) => (
                    DeliveryStartKind::ReusedLink,
                    Some((LinkHandle::initiator(handle.clone()), Route::Direct)),
                ),
                Some(_) => (DeliveryStartKind::QueuedOnLink, None),
                None => match self.backchannel.get(&target) {
                    Some(link) => (
                        DeliveryStartKind::Backchannel,
                        Some((link.clone(), Route::Backchannel)),
                    ),
                    None => {
                        self.open_direct(target);
                        (DeliveryStartKind::NewLink, None)
                    }
                },
            },
        };
        let event = match kind {
            DeliveryStartKind::NewLink => LxmfDeliveryEventKind::LinkEstablishing,
            DeliveryStartKind::QueuedOnLink => LxmfDeliveryEventKind::DirectLinkPending,
            DeliveryStartKind::Backchannel => LxmfDeliveryEventKind::BackchannelLinkReused,
            _ => LxmfDeliveryEventKind::DirectLinkReused,
        };
        if let Some(delivery) = self.deliveries.get_mut(&msg_hash) {
            if let Some((link, route)) = &link {
                delivery.route = *route;
                delivery.link_id = Some(link.link_id());
            }
            delivery.message.progress = delivery.message.progress.max(match kind {
                DeliveryStartKind::NewLink => 0.03,
                _ => 0.05,
            });
        }
        self.push_event(msg_hash, event, None);
        if let Some((link, _)) = link {
            self.send(msg_hash, link);
        }
        Ok(self.report(target, route, kind))
    }

    fn report(
        &self,
        target: [u8; 16],
        route: Route,
        kind: DeliveryStartKind,
    ) -> DeliveryStartReport {
        let (link_id, link_state) = match route {
            Route::Propagation => match self.propagation.link_to(target) {
                Some(link) => (Some(link.link_id()), DeliveryLinkState::Active),
                None => (None, DeliveryLinkState::Pending),
            },
            _ => match (self.direct.get(&target), self.backchannel.get(&target)) {
                (Some(link), _) => (link.link_id(), link.link_state()),
                (None, Some(link)) => (Some(link.link_id()), DeliveryLinkState::Active),
                (None, None) => (None, DeliveryLinkState::Closed),
            },
        };
        let (queued, in_flight) = self.counts(target, route == Route::Propagation);
        DeliveryStartReport {
            link_id,
            dest_hash: target,
            kind,
            link_state,
            queued_deliveries: queued,
            in_flight_deliveries: in_flight,
        }
    }

    /// Messages waiting for and carried by the Link to `target`.
    fn counts(&self, target: [u8; 16], propagation: bool) -> (usize, usize) {
        let mut counts = (0, 0);
        for delivery in self.deliveries.values().filter(|delivery| {
            delivery.target == target && (delivery.route == Route::Propagation) == propagation
        }) {
            if delivery.waiting() {
                counts.0 += 1;
            } else {
                counts.1 += 1;
            }
        }
        counts
    }

    /// `RNS.Link(destination)` with `process_outbound` as its established
    /// callback. Peer packets are proved as `delivery_packet` proves them.
    fn open_direct(&mut self, dest: [u8; 16]) {
        let connect = self.connector();
        let internal = self.internal_tx.clone();
        let task = tokio::spawn(async move {
            let options = LinkConnectOptions {
                client_label: DIRECT_LINK_LABEL.to_string(),
                proof_strategy: ProofStrategy::ProveAll,
                ..LinkConnectOptions::default()
            };
            let result = connect
                .connect(dest, options)
                .await
                .map_err(|error| error.to_string());
            let _ = internal.send(Internal::DirectOpened { dest, result });
        });
        tracing::debug!(dest = %hex_encode(&dest), "establishing LXMF delivery link");
        self.direct.insert(
            dest,
            DirectLink {
                state: DirectState::Establishing(task),
            },
        );
    }

    /// The outbound propagation Link, `set_packet_callback(propagation_transfer_signalling_packet)`.
    fn open_propagation(&mut self, node: [u8; 16]) {
        let connect = self.connector();
        let internal = self.internal_tx.clone();
        let slot = self.propagation.clone();
        let task = tokio::spawn(async move {
            let options = LinkConnectOptions {
                client_label: PROPAGATION_LINK_LABEL.to_string(),
                ..LinkConnectOptions::default()
            };
            let result = slot
                .open(node, connect.connect(node, options))
                .await
                .map(|link| LinkHandle::initiator(link.handle.clone()))
                .map_err(|error| error.to_string());
            let _ = internal.send(Internal::PropagationOpened { node, result });
        });
        tracing::debug!(node = %hex_encode(&node), "establishing propagation node link");
        self.propagation_opening = Some((node, task));
    }

    fn connector(&self) -> Connector {
        Connector {
            transport_tx: self.transport_tx.clone(),
            runtime: self.runtime.clone(),
            identity: self.identity.clone(),
        }
    }

    /// `LXMessage.send` over an active Link.
    fn send(&mut self, msg_hash: [u8; 32], link: LinkHandle) {
        let Some(delivery) = self.deliveries.get_mut(&msg_hash) else {
            return;
        };
        let payload = match delivery.packed.take() {
            Some(packed) => packed,
            None => match delivery.message.pack() {
                Ok(packed) => packed,
                Err(error) => {
                    let id = delivery.id;
                    let _ = self.internal_tx.send(Internal::Done {
                        msg: msg_hash,
                        id,
                        outcome: Outcome::Failed {
                            reason: format!("failed to pack LXMF payload: {error}"),
                            failure: DeliveryFailure::PackFailed,
                            teardown: false,
                        },
                    });
                    return;
                }
            },
        };
        let propagated = delivery.route == Route::Propagation;
        let limit = if propagated {
            LINK_PACKET_MAX_CONTENT
        } else {
            LINK_PACKET_MAX_PACKED
        };
        let representation = if payload.len() <= limit {
            DeliveryRepresentation::Packet
        } else {
            DeliveryRepresentation::Resource
        };
        let options = ResourceOptions {
            // Python deposits with the Resource default; direct messages as app data allows.
            auto_compress: propagated || delivery.message.auto_compress,
            app_flag: propagated,
            ..ResourceOptions::default()
        };
        let link_id = link.link_id();
        delivery.link_id = Some(link_id);
        delivery.state = DeliveryState::Sending;
        delivery.message.representation = representation;
        if !propagated {
            delivery.message.ratchet_id = Some(link_id.to_vec());
        }
        let (cancel_tx, cancel) = oneshot::channel();
        delivery.cancel = Some(cancel_tx);
        let id = delivery.id;
        let internal = self.internal_tx.clone();
        tokio::spawn(async move {
            let outcome = send_message(
                link,
                payload,
                representation,
                options,
                propagated,
                (msg_hash, id),
                &internal,
                cancel,
            )
            .await;
            let _ = internal.send(Internal::Done {
                msg: msg_hash,
                id,
                outcome,
            });
        });
    }

    /// Python `cancel_outbound`: stop carrying the message and cancel its
    /// Resource. No result follows.
    pub fn cancel(&mut self, msg_hash: &[u8; 32]) -> bool {
        let Some(mut delivery) = self.deliveries.remove(msg_hash) else {
            return false;
        };
        if let Some(cancel) = delivery.cancel.take() {
            let _ = cancel.send(());
        }
        true
    }

    /// The recipient's announce no longer allows compression: messages not yet
    /// handed to their Link go uncompressed (`determine_compression_support`).
    pub fn disable_pending_direct_compression(&mut self, dest_hash: [u8; 16]) {
        for delivery in self.deliveries.values_mut().filter(|delivery| {
            delivery.route != Route::Propagation
                && delivery.dest_hash == dest_hash
                && delivery.waiting()
        }) {
            delivery.message.auto_compress = false;
        }
    }

    /// Ready when a Link, a send or deposit signalling has news for
    /// [`Self::tick`]. Keep periodic ticks too.
    pub fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.ready.is_none()
            && let Poll::Ready(Some(internal)) = self.internal_rx.poll_recv(cx)
        {
            self.ready = Some(internal);
        }
        if self.ready_signal.is_none()
            && let Poll::Ready(Some(signal)) = self.propagation_signals.poll_recv(cx)
        {
            self.ready_signal = Some(signal);
        }
        if self.ready.is_some() || self.ready_signal.is_some() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    /// Collect Link and send outcomes; returns the messages that ended.
    pub fn tick(&mut self) -> Vec<DeliveryResult> {
        let mut results = Vec::new();
        while let Some(internal) = self
            .ready
            .take()
            .or_else(|| self.internal_rx.try_recv().ok())
        {
            self.handle(internal, &mut results);
        }
        while let Some(signal) = self
            .ready_signal
            .take()
            .or_else(|| self.propagation_signals.try_recv().ok())
        {
            self.handle_signal(signal, &mut results);
        }
        results
    }

    fn handle(&mut self, internal: Internal, results: &mut Vec<DeliveryResult>) {
        match internal {
            Internal::DirectOpened { dest, result } => self.direct_opened(dest, result, results),
            Internal::PropagationOpened { node, result } => {
                if self
                    .propagation_opening
                    .as_ref()
                    .is_some_and(|(opening, _)| *opening == node)
                {
                    self.propagation_opening = None;
                }
                let waiting = self.waiting_on(node, true);
                match result {
                    Ok(link) => {
                        for msg in waiting {
                            self.link_established(msg, link.link_id());
                            self.send(msg, link.clone());
                        }
                    }
                    Err(reason) => {
                        tracing::debug!(node = %hex_encode(&node), %reason, "propagation node link failed");
                        for msg in waiting {
                            self.finish(
                                msg,
                                None,
                                Outcome::Failed {
                                    reason: reason.clone(),
                                    failure: DeliveryFailure::LinkNotEstablished,
                                    teardown: false,
                                },
                                false,
                                results,
                            );
                        }
                    }
                }
            }
            Internal::LinkClosed { dest, link_id } => {
                if self
                    .direct
                    .get(&dest)
                    .is_some_and(|link| link.link_id() == Some(link_id))
                {
                    tracing::debug!(dest = %hex_encode(&dest), link_id = %hex_encode(&link_id), "LXMF delivery link closed");
                    self.direct.remove(&dest);
                }
            }
            Internal::Sent {
                msg,
                id,
                representation,
            } => {
                let Some(delivery) = self.delivery_mut(&msg, id) else {
                    return;
                };
                let (state, progress, kind) = match representation {
                    DeliveryRepresentation::Resource => (
                        DeliveryState::Transferring,
                        0.10,
                        LxmfDeliveryEventKind::TransferStarted,
                    ),
                    _ => (
                        DeliveryState::AwaitingProof,
                        0.50,
                        LxmfDeliveryEventKind::AwaitingProof,
                    ),
                };
                delivery.state = state;
                delivery.message.progress = progress;
                self.push_event(msg, kind, None);
            }
            Internal::Progress { msg, id, progress } => {
                let Some(delivery) = self.delivery_mut(&msg, id) else {
                    return;
                };
                // LXMessage.__update_transfer_progress
                let progress = 0.10 + progress * 0.90;
                if progress - delivery.message.progress >= 0.05 || progress >= 1.0 {
                    delivery.message.progress = progress;
                    self.push_event(msg, LxmfDeliveryEventKind::TransferProgress, None);
                }
            }
            Internal::Done { msg, id, outcome } => {
                if self.delivery_mut(&msg, id).is_some() {
                    let link_id = self.deliveries.get(&msg).and_then(|d| d.link_id);
                    self.finish(msg, link_id, outcome, true, results);
                }
            }
        }
    }

    fn delivery_mut(&mut self, msg: &[u8; 32], id: u64) -> Option<&mut Delivery> {
        self.deliveries
            .get_mut(msg)
            .filter(|delivery| delivery.id == id)
    }

    fn waiting_on(&self, target: [u8; 16], propagation: bool) -> Vec<[u8; 32]> {
        let mut waiting: Vec<_> = self
            .deliveries
            .iter()
            .filter(|(_, delivery)| {
                delivery.target == target
                    && delivery.waiting()
                    && (delivery.route == Route::Propagation) == propagation
            })
            .map(|(msg, delivery)| (delivery.started_at, *msg))
            .collect();
        waiting.sort();
        waiting.into_iter().map(|(_, msg)| msg).collect()
    }

    fn link_established(&mut self, msg: [u8; 32], link_id: [u8; 16]) {
        if let Some(delivery) = self.deliveries.get_mut(&msg) {
            delivery.link_id = Some(link_id);
            delivery.message.progress = delivery.message.progress.max(0.05);
        }
        self.push_event(msg, LxmfDeliveryEventKind::LinkEstablished, None);
    }

    fn direct_opened(
        &mut self,
        dest: [u8; 16],
        result: Result<LinkSession, String>,
        results: &mut Vec<DeliveryResult>,
    ) {
        if !self
            .direct
            .get(&dest)
            .is_some_and(|link| matches!(link.state, DirectState::Establishing(_)))
        {
            // The Link is no longer wanted.
            if let Ok(session) = result {
                close_session(session);
            }
            return;
        }
        let waiting = self.waiting_on(dest, false);
        let session = match result {
            Ok(session) => session,
            Err(reason) => {
                // `Link.CLOSED` before activation.
                tracing::debug!(dest = %hex_encode(&dest), %reason, "LXMF delivery link was never activated");
                self.direct.remove(&dest);
                for msg in waiting {
                    self.finish(
                        msg,
                        None,
                        Outcome::Failed {
                            reason: reason.clone(),
                            failure: DeliveryFailure::LinkNotEstablished,
                            teardown: false,
                        },
                        false,
                        results,
                    );
                }
                return;
            }
        };
        let LinkSession {
            handle,
            events,
            resource_offers,
        } = session;
        let link_id = handle.link_id();
        let accepting = Arc::new(AtomicBool::new(false));
        tokio::spawn(drive_direct_link(
            dest,
            handle.clone(),
            events,
            resource_offers,
            accepting.clone(),
            self.inbound.clone(),
            self.internal_tx.clone(),
        ));
        tracing::debug!(dest = %hex_encode(&dest), link_id = %hex_encode(&link_id), "LXMF delivery link established");
        self.direct.insert(
            dest,
            DirectLink {
                state: DirectState::Active {
                    handle: handle.clone(),
                    accepting,
                    identified: false,
                },
            },
        );
        let link = LinkHandle::initiator(handle);
        for msg in waiting {
            self.link_established(msg, link_id);
            self.send(msg, link.clone());
        }
    }

    /// `propagation_transfer_signalling_packet`: `ERROR_INVALID_STAMP` rejects
    /// the deposit the node was answering, the oldest packet still unproved,
    /// or one whose proof already timed out and which waits to be sent again.
    fn handle_signal(&mut self, signal: PropagationLinkPacket, results: &mut Vec<DeliveryResult>) {
        let Ok(rmpv::Value::Array(fields)) = rmpv::decode::read_value(&mut signal.data.as_slice())
        else {
            return;
        };
        if fields.first().and_then(rmpv::Value::as_u64) != Some(PeerError::InvalidStamp as u64) {
            return;
        }
        tracing::warn!(link_id = %hex_encode(&signal.link_id), "message rejected by propagation node");
        let rejected = self
            .deliveries
            .iter()
            .filter(|(_, delivery)| {
                delivery.route == Route::Propagation
                    && delivery.link_id == Some(signal.link_id)
                    && delivery.message.representation == DeliveryRepresentation::Packet
                    && matches!(
                        delivery.state,
                        DeliveryState::Sending | DeliveryState::AwaitingProof
                    )
            })
            .min_by_key(|(_, delivery)| delivery.started_at)
            .map(|(msg, _)| *msg);
        if let Some(msg) = rejected {
            if let Some(cancel) = self.deliveries.get_mut(&msg).and_then(|d| d.cancel.take()) {
                let _ = cancel.send(());
            }
            self.finish(
                msg,
                Some(signal.link_id),
                Outcome::Rejected(INVALID_STAMP_REASON.into()),
                true,
                results,
            );
        } else if let Some(index) = self
            .timed_out_deposits
            .iter()
            .position(|(link_id, _)| *link_id == signal.link_id)
            && let Some((link_id, mut message)) = self.timed_out_deposits.remove(index)
        {
            self.cancel(&message.message_id());
            message.state = MessageState::Rejected;
            results.push(DeliveryResult::Rejected {
                link_id: Some(link_id),
                msg_hash: message.message_id(),
                dest_hash: message.destination_hash(),
                message,
                reason: INVALID_STAMP_REASON.into(),
            });
        }
    }

    fn finish(
        &mut self,
        msg: [u8; 32],
        link_id: Option<[u8; 16]>,
        outcome: Outcome,
        link_activated: bool,
        results: &mut Vec<DeliveryResult>,
    ) {
        let Some(delivery) = self.deliveries.get(&msg) else {
            return;
        };
        let (route, target) = (delivery.route, delivery.target);
        match &outcome {
            Outcome::Failed { teardown: true, .. } => {
                if let Some(link_id) = link_id {
                    self.teardown(route, target, link_id);
                }
            }
            Outcome::Delivered if route == Route::Direct => {
                let source = delivery.message.source_hash();
                self.identify_after_delivery(target, source);
            }
            _ => {}
        }
        let (kind, state, reason) = match &outcome {
            Outcome::Delivered => (
                LxmfDeliveryEventKind::Delivered,
                DeliveryState::Complete,
                None,
            ),
            Outcome::Rejected(reason) => (
                LxmfDeliveryEventKind::Rejected,
                DeliveryState::Rejected,
                Some(reason.clone()),
            ),
            Outcome::Failed { reason, .. } => (
                LxmfDeliveryEventKind::Failed,
                DeliveryState::Failed,
                Some(reason.clone()),
            ),
            Outcome::Cancelled => {
                self.deliveries.remove(&msg);
                return;
            }
        };
        if let Some(delivery) = self.deliveries.get_mut(&msg) {
            delivery.state = state;
            if state == DeliveryState::Complete {
                delivery.message.progress = 1.0;
            }
        }
        self.push_event(msg, kind, reason);
        let Some(mut delivery) = self.deliveries.remove(&msg) else {
            return;
        };
        let dest_hash = delivery.dest_hash;
        results.push(match outcome {
            Outcome::Delivered => {
                delivery.message.state = if route == Route::Propagation {
                    MessageState::Sent
                } else {
                    MessageState::Delivered
                };
                DeliveryResult::Complete {
                    link_id: link_id.unwrap_or_default(),
                    msg_hash: msg,
                }
            }
            Outcome::Rejected(reason) => {
                delivery.message.state = MessageState::Rejected;
                DeliveryResult::Rejected {
                    link_id,
                    msg_hash: msg,
                    dest_hash,
                    message: delivery.message,
                    reason,
                }
            }
            Outcome::Failed {
                reason, failure, ..
            } => {
                delivery.message.state = MessageState::Outbound;
                if route == Route::Propagation
                    && delivery.message.representation == DeliveryRepresentation::Packet
                    && let Some(link_id) = link_id
                {
                    if self.timed_out_deposits.len() >= TIMED_OUT_DEPOSITS {
                        self.timed_out_deposits.pop_front();
                    }
                    self.timed_out_deposits
                        .push_back((link_id, delivery.message.clone()));
                }
                DeliveryResult::Failed {
                    link_id,
                    msg_hash: msg,
                    dest_hash,
                    message: delivery.message,
                    failure,
                    reason,
                    link_activated,
                }
            }
            Outcome::Cancelled => return,
        });
    }

    /// `link.teardown()` after a failed send, and the Link is forgotten.
    fn teardown(&mut self, route: Route, target: [u8; 16], link_id: [u8; 16]) {
        match route {
            Route::Propagation => self.propagation.close(link_id),
            Route::Direct => {
                if self
                    .direct
                    .get(&target)
                    .is_some_and(|link| link.link_id() == Some(link_id))
                    && let Some(DirectLink {
                        state: DirectState::Active { handle, .. },
                    }) = self.direct.remove(&target)
                {
                    tokio::spawn(async move { handle.close().await });
                }
            }
            Route::Backchannel => {
                if let Some(link) = self
                    .backchannel
                    .get(&target)
                    .filter(|link| link.link_id() == link_id)
                    .cloned()
                {
                    self.backchannel.remove(&target);
                    tokio::spawn(async move { link.close().await });
                }
            }
        }
    }

    /// `process_outbound` on DELIVERED: identify on the initiator's direct
    /// Link as the sender, then `delivery_link_established`.
    fn identify_after_delivery(&mut self, dest: [u8; 16], source: [u8; 16]) {
        if source != self.delivery_hash {
            return;
        }
        let Some(DirectLink {
            state:
                DirectState::Active {
                    handle,
                    accepting,
                    identified,
                },
        }) = self.direct.get_mut(&dest)
        else {
            return;
        };
        if *identified {
            return;
        }
        *identified = true;
        let (handle, accepting, identity) =
            (handle.clone(), accepting.clone(), self.identity.clone());
        tokio::spawn(async move {
            match handle.identify(&identity).await {
                Ok(()) => tracing::debug!(
                    link_id = %hex_encode(&handle.link_id()),
                    "performed backchannel identification on delivery link"
                ),
                Err(error) => tracing::debug!(%error, "backchannel identification failed"),
            }
            accepting.store(true, Ordering::Release);
        });
    }

    fn push_event(&mut self, msg: [u8; 32], kind: LxmfDeliveryEventKind, reason: Option<String>) {
        let Some(delivery) = self.deliveries.get(&msg) else {
            return;
        };
        let propagation = delivery.route == Route::Propagation;
        let (queued, in_flight) = self.counts(delivery.target, propagation);
        let link_state = self.delivery_link_state(delivery);
        self.events.push_back(LxmfDeliveryEvent {
            kind,
            method: delivery.method(),
            link_id: delivery.link_id,
            dest_hash: delivery.dest_hash,
            msg_hash: msg,
            attempts: delivery.message.delivery_attempts,
            progress: Some(delivery.message.progress),
            representation: delivery.message.representation,
            link_state,
            delivery_state: delivery.state,
            queued_deliveries: queued,
            in_flight_deliveries: in_flight,
            reason,
        });
    }

    fn delivery_link_state(&self, delivery: &Delivery) -> DeliveryLinkState {
        match delivery.route {
            Route::Propagation => {
                match (self.propagation.link_to(delivery.target), delivery.link_id) {
                    (Some(link), Some(link_id)) if link.link_id() == link_id => {
                        DeliveryLinkState::Active
                    }
                    (_, None) => DeliveryLinkState::Pending,
                    _ => DeliveryLinkState::Closed,
                }
            }
            Route::Direct => match self.direct.get(&delivery.target) {
                Some(link) if delivery.link_id.is_none() || link.link_id() == delivery.link_id => {
                    link.link_state()
                }
                _ => DeliveryLinkState::Closed,
            },
            Route::Backchannel => match self.backchannel.get(&delivery.target) {
                Some(link) if Some(link.link_id()) == delivery.link_id => DeliveryLinkState::Active,
                _ => DeliveryLinkState::Closed,
            },
        }
    }

    pub fn take_delivery_events(&mut self) -> Vec<LxmfDeliveryEvent> {
        self.events.drain(..).collect()
    }

    pub fn message_delivery_snapshot(
        &self,
        msg_hash: &[u8; 32],
    ) -> Option<MessageDeliverySnapshot> {
        let delivery = self.deliveries.get(msg_hash)?;
        Some(MessageDeliverySnapshot {
            link_id: delivery.link_id,
            dest_hash: delivery.dest_hash,
            method: delivery.method(),
            link_state: self.delivery_link_state(delivery),
            delivery_state: delivery.state,
            representation: delivery.message.representation,
            progress: delivery.message.progress,
            queued: delivery.waiting(),
            started_at: delivery.started_at,
        })
    }

    pub fn direct_link_snapshot(&self, dest_hash: &[u8; 16]) -> Option<DirectLinkSnapshot> {
        let link = self.direct.get(dest_hash)?;
        let (queued, in_flight) = self.counts(*dest_hash, false);
        Some(DirectLinkSnapshot {
            link_id: link.link_id(),
            dest_hash: *dest_hash,
            link_state: link.link_state(),
            queued_deliveries: queued,
            in_flight_deliveries: in_flight,
            backchannel_identified: matches!(
                link.state,
                DirectState::Active {
                    identified: true,
                    ..
                }
            ),
        })
    }

    pub fn backchannel_link_snapshot(
        &self,
        dest_hash: &[u8; 16],
    ) -> Option<BackchannelLinkSnapshot> {
        let link = self.backchannel.get(dest_hash)?;
        let link_id = link.link_id();
        Some(BackchannelLinkSnapshot {
            link_id,
            dest_hash: *dest_hash,
            in_flight_deliveries: self
                .deliveries
                .values()
                .filter(|delivery| {
                    delivery.route == Route::Backchannel && delivery.link_id == Some(link_id)
                })
                .count(),
        })
    }

    /// Messages the pool carries.
    pub fn pending_count(&self) -> usize {
        self.deliveries.len()
    }

    pub fn stats(&self) -> DeliveryLinksStats {
        DeliveryLinksStats {
            direct_links: self.direct.len(),
            establishing_links: self
                .direct
                .values()
                .filter(|link| matches!(link.state, DirectState::Establishing(_)))
                .count()
                + usize::from(self.propagation_opening.is_some()),
            backchannel_links: self.backchannel.len(),
            deliveries: self.deliveries.len(),
            queued_deliveries: self.deliveries.values().filter(|d| d.waiting()).count(),
        }
    }
}

impl Drop for DeliveryLinks {
    fn drop(&mut self) {
        if let Some((_, task)) = self.propagation_opening.take() {
            task.abort();
        }
        for delivery in self.deliveries.values_mut() {
            if let Some(cancel) = delivery.cancel.take() {
                let _ = cancel.send(());
            }
        }
        for (_, link) in self.direct.drain() {
            match link.state {
                DirectState::Establishing(task) => task.abort(),
                DirectState::Active { handle, .. } => {
                    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                        runtime.spawn(async move { handle.close().await });
                    }
                }
            }
        }
        // A Link established but not yet taken up has its own actor; close it.
        while let Ok(internal) = self.internal_rx.try_recv() {
            if let Internal::DirectOpened {
                result: Ok(session),
                ..
            } = internal
                && tokio::runtime::Handle::try_current().is_ok()
            {
                close_session(session);
            }
        }
    }
}

/// Opens Links as `RNS.Link` does, through the runtime when one is set.
struct Connector {
    transport_tx: mpsc::Sender<TransportMessage>,
    runtime: Option<ReticulumHandle>,
    identity: Identity,
}

impl Connector {
    async fn connect(
        self,
        dest: [u8; 16],
        options: LinkConnectOptions,
    ) -> Result<LinkSession, LinkConnectError> {
        match self.runtime {
            Some(runtime) => runtime.connect_link(dest, self.identity, options).await,
            None => {
                connect_link_on_transport(&self.transport_tx, dest, self.identity, options).await
            }
        }
    }
}

fn close_session(session: LinkSession) {
    let LinkSession {
        handle,
        mut events,
        mut resource_offers,
    } = session;
    tokio::spawn(async move {
        handle.close().await;
        loop {
            tokio::select! {
                event = events.recv() => match event {
                    Some(LinkSessionEvent::Closed { .. }) | None => break,
                    Some(_) => {}
                },
                Some(offer) = resource_offers.recv() => { let _ = offer.reject().await; }
            }
        }
    });
}

/// Drain a direct Link's events, take the peer's messages once
/// `delivery_link_established` ran, and close it after `LINK_MAX_INACTIVITY`
/// without data (`clean_links`).
async fn drive_direct_link(
    dest: [u8; 16],
    handle: LinkSessionHandle,
    mut events: mpsc::Receiver<LinkSessionEvent>,
    mut resource_offers: mpsc::Receiver<LinkSessionResourceOffer>,
    accepting: Arc<AtomicBool>,
    inbound: Arc<Inbound>,
    internal: mpsc::UnboundedSender<Internal>,
) {
    let link_id = handle.link_id();
    let mut cleaning = tokio::time::interval(Duration::from_secs(PROCESSING_INTERVAL));
    cleaning.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let max_inactivity = Duration::from_secs(LINK_MAX_INACTIVITY);
    let mut closing = false;
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Some(LinkSessionEvent::Packet { data, .. }) => {
                    if accepting.load(Ordering::Acquire) {
                        inbound.packet(data, link_id);
                    }
                }
                Some(LinkSessionEvent::Closed { .. }) | None => break,
                Some(_) => {}
            },
            Some(offer) = resource_offers.recv() => {
                let summary = InboundResourceOffer {
                    link_id,
                    resource_id: offer.resource_id(),
                    data_size: offer.data_size(),
                    transfer_size: offer.transfer_size(),
                    total_segments: offer.total_segments(),
                };
                if !accepting.load(Ordering::Acquire) || !inbound.admits(&summary) {
                    let _ = offer.reject().await;
                    continue;
                }
                match offer.accept().await {
                    Ok(resource) => {
                        let inbound = inbound.clone();
                        tokio::spawn(async move {
                            let data = resource.concluded().await.ok().map(|received| received.data);
                            inbound.concluded(link_id, summary.resource_id, data);
                        });
                    }
                    Err(_) => inbound.concluded(link_id, summary.resource_id, None),
                }
            }
            _ = cleaning.tick(), if !closing => {
                if handle.no_data_for().await.is_ok_and(|idle| idle > max_inactivity) {
                    tracing::debug!(link_id = %hex_encode(&link_id), "closing inactive LXMF delivery link");
                    closing = true;
                    handle.close().await;
                }
            }
        }
    }
    let _ = internal.send(Internal::LinkClosed { dest, link_id });
}

#[allow(clippy::too_many_arguments)]
async fn send_message(
    link: LinkHandle,
    payload: Vec<u8>,
    representation: DeliveryRepresentation,
    options: ResourceOptions,
    propagated: bool,
    (msg, id): ([u8; 32], u64),
    internal: &mpsc::UnboundedSender<Internal>,
    mut cancel: oneshot::Receiver<()>,
) -> Outcome {
    if representation == DeliveryRepresentation::Packet {
        let receipt = match link.send_packet(payload).await {
            Ok(receipt) => receipt,
            // No receipt: `teardown()` and back to OUTBOUND.
            Err(error) => return send_failed(error),
        };
        let _ = internal.send(Internal::Sent {
            msg,
            id,
            representation,
        });
        tokio::select! {
            outcome = receipt.concluded() => match outcome {
                PacketDeliveryOutcome::Delivered { .. } => Outcome::Delivered,
                // `__link_packet_timed_out`
                PacketDeliveryOutcome::TimedOut | PacketDeliveryOutcome::Culled => Outcome::Failed {
                    reason: "link packet receipt timed out".into(),
                    failure: DeliveryFailure::ProofTimedOut,
                    teardown: true,
                },
            },
            Ok(()) = &mut cancel => Outcome::Cancelled,
        }
    } else {
        let resource = match link.send_resource(payload, options).await {
            Ok(resource) => resource,
            Err(LinkHandleError::Resource(LinkSessionResourceError::QueueFull)) => {
                return Outcome::Failed {
                    reason: "resource queue is full".into(),
                    failure: DeliveryFailure::QueueFull,
                    teardown: false,
                };
            }
            Err(error) => return send_failed(error),
        };
        let _ = internal.send(Internal::Sent {
            msg,
            id,
            representation,
        });
        let mut progress = resource.progress();
        loop {
            tokio::select! {
                biased;
                Ok(()) = &mut cancel => {
                    let _ = resource.cancel().await;
                    return Outcome::Cancelled;
                }
                changed = progress.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let value = *progress.borrow_and_update();
                    let _ = internal.send(Internal::Progress { msg, id, progress: value });
                    if value >= 1.0 {
                        break;
                    }
                }
            }
        }
        tokio::select! {
            concluded = resource.concluded() => match concluded {
                Ok(_) => Outcome::Delivered,
                // `__resource_concluded`; a deposit's rejection fails as any other.
                Err(LinkSessionResourceError::Rejected) if !propagated => {
                    Outcome::Rejected("resource rejected".into())
                }
                Err(error) => Outcome::Failed {
                    reason: error.to_string(),
                    failure: match &error {
                        LinkSessionResourceError::Rejected => DeliveryFailure::ResourceRejected,
                        LinkSessionResourceError::SessionClosed
                        | LinkSessionResourceError::LinkNotActive => DeliveryFailure::LinkClosed,
                        LinkSessionResourceError::Failed(reason)
                            if reason.starts_with("link closed") =>
                        {
                            DeliveryFailure::LinkClosed
                        }
                        _ => DeliveryFailure::ResourceFailed,
                    },
                    teardown: true,
                },
            },
            Ok(()) = &mut cancel => Outcome::Cancelled,
        }
    }
}

fn send_failed(error: LinkHandleError) -> Outcome {
    Outcome::Failed {
        reason: error.to_string(),
        failure: DeliveryFailure::LinkClosed,
        teardown: true,
    }
}

#[cfg(test)]
#[path = "delivery_links_tests.rs"]
mod tests;
