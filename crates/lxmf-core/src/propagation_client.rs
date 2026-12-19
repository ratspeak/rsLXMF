//! Offline Inbox downloads from a propagation node, as Python
//! `LXMRouter.request_messages_from_propagation_node()`, `message_list_response`
//! and `message_get_response`, over rsReticulum's runtime Link.
//!
//! 1. Open a Link to the node and identify, or reuse the open one and identify
//!    again (`outbound_propagation_link`).
//! 2. Request `/get` with `[None, None]` to list available transient IDs.
//! 3. Split the list into caller-installed durable haves and eligible wants, up
//!    to `max_messages`, and send one `[wants, haves, limit]`. Retention keeps
//!    the haves off the request.
//! 4. Validate the returned ciphertext IDs, membership, count and byte budget.
//!    Pass downloaded payloads and admission tokens to the application's durable adapter.
//! 5. Await local admission decisions. Only accepted durable receipts authorize
//!    purging newly downloaded IDs; items rejected for a passing reason stay on
//!    the node for a later download.
//! 6. Purge with `[None, received]`. The Link stays open for the next download.
//!
//! Suppression records delay new wants but never authorize remote deletion.
//! Persist suppression changes and acknowledge their current revision before
//! further wants can proceed. The caller drives the client with
//! [`PropagationClient::tick`] from a Tokio runtime.

#[cfg(feature = "runtime")]
use std::collections::{HashMap, HashSet};
#[cfg(feature = "runtime")]
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
#[cfg(feature = "runtime")]
use std::time::{Duration, Instant};

#[cfg(feature = "runtime")]
use bytes::Bytes;
#[cfg(feature = "runtime")]
use rmpv::Value;
#[cfg(feature = "runtime")]
use rns_identity::identity::Identity;
#[cfg(feature = "runtime")]
use rns_protocol::resource::MAX_RESOURCE_SIZE;
#[cfg(feature = "runtime")]
use rns_runtime::destination_resolver::DestinationResolveError;
#[cfg(feature = "runtime")]
use rns_runtime::link_session::{
    LinkSession, LinkSessionError, LinkSessionEvent, LinkSessionHandle,
    LinkSessionResourceDirection, LinkSessionResponse, RequestOptions,
};
#[cfg(feature = "runtime")]
use rns_runtime::reticulum::{LinkConnectError, LinkConnectOptions, connect_link_on_transport};
#[cfg(feature = "runtime")]
use rns_transport::await_path::{AwaitPathError, await_path};
#[cfg(feature = "runtime")]
use rns_transport::messages::{TransportMessage, TransportQuery, TransportQueryResponse};
#[cfg(feature = "runtime")]
use tokio::sync::{mpsc, oneshot, watch};
#[cfg(feature = "runtime")]
use tokio::task::JoinHandle;

#[cfg(feature = "runtime")]
use crate::admission::{
    AdmissionEpochs, AdmissionResolution, AdmissionScope, DownloadAdmissionOutcome,
    DownloadAdmissionToken, DownloadedPropagationMessage, MAX_DOWNLOAD_ITEMS, SuppressionLedger,
    SuppressionRecord, retain_response,
};
#[cfg(feature = "runtime")]
use crate::constants::*;
#[cfg(feature = "runtime")]
use crate::propagation::hex_encode;
#[cfg(feature = "runtime")]
use crate::types::PropagationTransientId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropagationClientState {
    Idle,
    /// Checking for, or waiting on, a path to the node before linking.
    PathRequested,
    LinkEstablishing,
    LinkEstablished,
    /// `/get` with `[None, None]` sent.
    ListRequested,
    /// `/get` with `[wants, haves, limit]` sent.
    GetRequested,
    /// The `/get` response is arriving as a Resource.
    Receiving,
    /// `/get` with `[None, received_ids]` sent.
    PurgeRequested,
    /// Waiting for local admission decisions or a durable suppression checkpoint.
    AwaitingAdmission,
    /// At least one downloaded item lacked durable local acceptance in this cycle.
    Partial,
    Complete,
    /// No path to the node arrived within the path timeout.
    NoPath,
    /// The Link closed before it was established.
    LinkFailed,
    /// The Link closed or a request failed while the download was underway.
    TransferFailed,
    /// The node answered `ERROR_NO_IDENTITY`.
    NoIdentityReceived,
    /// The node answered `ERROR_NO_ACCESS`.
    NoAccess,
    Failed,
}

impl PropagationClientState {
    /// Terminal failure states; the Link is released and a new download may start.
    pub const fn is_failure(self) -> bool {
        matches!(
            self,
            Self::NoPath
                | Self::LinkFailed
                | Self::TransferFailed
                | Self::NoIdentityReceived
                | Self::NoAccess
                | Self::Failed
        )
    }

    /// `Complete`, `Partial` or a failure state.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Complete | Self::Partial) || self.is_failure()
    }
}

/// Local admission/backoff status; none of these records authorize purge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PropagationAdmissionStatus {
    pub suppressed_count: usize,
    pub deferred_count: usize,
    pub next_retry: Option<u64>,
    pub node_records: usize,
    pub node_capacity: usize,
    pub ledger_full: bool,
    pub admission_paused: bool,
}

/// Per-cycle outcomes distinguish received ciphertext from durable local effects.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PropagationAdmissionCounts {
    pub downloaded: usize,
    pub committed: usize,
    pub duplicate: usize,
    pub policy_discarded: usize,
    pub user_deleted: usize,
    pub rejected: usize,
    /// Subset of rejected items eligible for transient backoff retry.
    pub retryable: usize,
}

/// One coherent public snapshot of a propagation-node download.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PropagationTransferStatus {
    pub state: PropagationClientState,
    pub progress: f64,
    pub data_size: Option<usize>,
    /// Messages in the last `/get` response, as Python's `propagation_transfer_last_result`.
    pub result: Option<usize>,
    pub admission: PropagationAdmissionCounts,
    /// The node listed wanted messages this download did not fetch: past
    /// `max_messages`, or past the delivery limit after some were served. A
    /// caller may download again sooner; the next list names them again.
    pub more_available: bool,
}

impl Default for PropagationTransferStatus {
    fn default() -> Self {
        Self {
            state: PropagationClientState::Idle,
            progress: 0.0,
            data_size: None,
            result: None,
            admission: PropagationAdmissionCounts::default(),
            more_available: false,
        }
    }
}

/// Python `Reticulum.MINIMUM_BITRATE`.
#[cfg(feature = "runtime")]
const MINIMUM_BITRATE: u64 = 5;
/// Python `LXMRouter.PR_PATH_TIMEOUT`, in seconds.
pub const PR_PATH_TIMEOUT: u64 = 10;
#[cfg(feature = "runtime")]
const DOWNLOAD_LINK_LABEL: &str = "lxmf.propagation.client";

/// The node's Link, kept open between downloads as `outbound_propagation_link`.
/// Its events are drained so the session actor never stalls; Resources the
/// node advertises outside a response are ignored, as on Python's initiator
/// Links. Dropped while open, it closes the Link.
#[cfg(feature = "runtime")]
struct NodeLink {
    node: [u8; 16],
    handle: LinkSessionHandle,
    closed: Arc<AtomicBool>,
    /// Advertised size of the latest inbound Resource, for the transfer status.
    inbound_size: Arc<AtomicUsize>,
}

#[cfg(feature = "runtime")]
impl NodeLink {
    fn open(node: [u8; 16], session: LinkSession) -> Self {
        let LinkSession {
            handle,
            mut events,
            mut resource_offers,
        } = session;
        let closed = Arc::new(AtomicBool::new(false));
        let inbound_size = Arc::new(AtomicUsize::new(0));
        let (observed_closed, observed_size) = (closed.clone(), inbound_size.clone());
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                match event {
                    LinkSessionEvent::ResourceStarted {
                        direction: LinkSessionResourceDirection::Inbound,
                        data_size,
                        ..
                    } => observed_size.store(data_size, Ordering::Release),
                    LinkSessionEvent::Closed { .. } => break,
                    _ => {}
                }
            }
            observed_closed.store(true, Ordering::Release);
        });
        tokio::spawn(async move { while resource_offers.recv().await.is_some() {} });
        Self {
            node,
            handle,
            closed,
            inbound_size,
        }
    }

    fn is_open(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }
}

#[cfg(feature = "runtime")]
impl Drop for NodeLink {
    fn drop(&mut self) {
        if self.is_open()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let handle = self.handle.clone();
            runtime.spawn(async move { handle.close().await });
        }
    }
}

#[cfg(feature = "runtime")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestKind {
    List,
    Get,
    /// Accepted then definitively rejected IDs, in that order.
    Purge,
}

#[cfg(feature = "runtime")]
enum OperationResult {
    Opened(Result<LinkSession, PropagationClientState>),
    Response(Result<LinkSessionResponse, LinkSessionError>),
}

/// The one network step in flight, on its own task.
#[cfg(feature = "runtime")]
struct Operation {
    node: [u8; 16],
    /// `None` while opening the Link.
    kind: Option<RequestKind>,
    task: JoinHandle<()>,
    result: oneshot::Receiver<OperationResult>,
    stage: watch::Receiver<PropagationClientState>,
    progress: watch::Receiver<f64>,
}

#[cfg(feature = "runtime")]
impl Drop for Operation {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(feature = "runtime")]
pub struct PropagationClient {
    transport_tx: mpsc::Sender<TransportMessage>,
    identity: Identity,
    outbound_propagation_node: Option<[u8; 16]>,
    link: Option<NodeLink>,
    operation: Option<Operation>,
    status: PropagationTransferStatus,
    /// Phase 1 response: transient IDs the server has.
    available_messages: Vec<Vec<u8>>,
    /// Messages we already have locally.
    local_messages: HashSet<Vec<u8>>,
    local_message_expiry: HashMap<Vec<u8>, u64>,
    /// Wants carried by the `/get` in flight.
    requested_wants: Vec<Vec<u8>>,
    /// Eligible wants the list held beyond `max_messages`.
    unrequested_wants: bool,
    /// Downloaded LXMF message data awaiting the durable adapter.
    received_messages: Vec<DownloadedPropagationMessage>,
    admission_tx: mpsc::UnboundedSender<AdmissionResolution>,
    admission_rx: mpsc::UnboundedReceiver<AdmissionResolution>,
    admission_generation: u64,
    current_admission_generation: Arc<AtomicU64>,
    pending_admissions: HashSet<AdmissionScope>,
    admission_started: Option<Instant>,
    admission_progress: Option<Instant>,
    admission_failures: usize,
    suppression: SuppressionLedger,
    admission_epochs: AdmissionEpochs,
    suppression_updates: Vec<SuppressionRecord>,
    suppression_persist_failed: bool,
    suppression_dirty: bool,
    suppression_revision: u64,
    /// IDs of messages accepted locally (drives the purge).
    received_ids: Vec<Vec<u8>>,
    /// Downloaded IDs refused for a lasting reason; purged like Python, never haves.
    rejected_ids: Vec<Vec<u8>>,
    unread_bytes: usize,
    unread_limit: usize,
    /// KB per transfer; `None` means unlimited.
    delivery_limit: Option<f64>,
    /// Python's `propagation_transfer_max_messages`; `usize::MAX` for all.
    max_messages: usize,
    retain_synced_on_node: bool,
}

#[cfg(feature = "runtime")]
impl PropagationClient {
    /// A client that identifies as `identity` on the node's Link, as
    /// `link.identify(identity)` before each list request.
    pub fn new(transport_tx: mpsc::Sender<TransportMessage>, identity: Identity) -> Self {
        let (admission_tx, admission_rx) = mpsc::unbounded_channel();
        Self {
            transport_tx,
            identity,
            outbound_propagation_node: None,
            link: None,
            operation: None,
            status: PropagationTransferStatus::default(),
            available_messages: Vec::new(),
            local_messages: HashSet::new(),
            local_message_expiry: HashMap::new(),
            requested_wants: Vec::new(),
            unrequested_wants: false,
            received_messages: Vec::new(),
            admission_tx,
            admission_rx,
            admission_generation: 0,
            current_admission_generation: Arc::new(AtomicU64::new(0)),
            pending_admissions: HashSet::new(),
            admission_started: None,
            admission_progress: None,
            admission_failures: 0,
            suppression: SuppressionLedger::default(),
            admission_epochs: AdmissionEpochs::default(),
            suppression_updates: Vec::new(),
            suppression_persist_failed: false,
            suppression_dirty: false,
            suppression_revision: 0,
            received_ids: Vec::new(),
            rejected_ids: Vec::new(),
            unread_bytes: 0,
            unread_limit: MAX_RESOURCE_SIZE,
            delivery_limit: Some(DELIVERY_LIMIT as f64),
            max_messages: MAX_DOWNLOAD_ITEMS,
            retain_synced_on_node: false,
        }
    }

    /// Select the node to download from. Changing it tears down a Link to the
    /// previous node, as `LXMRouter.set_outbound_propagation_node` does.
    pub fn set_propagation_node(&mut self, dest_hash: [u8; 16]) {
        if self.outbound_propagation_node == Some(dest_hash) {
            return;
        }
        self.outbound_propagation_node = Some(dest_hash);
        if self
            .link
            .as_ref()
            .is_some_and(|link| link.node != dest_hash)
            || self.operation.is_some()
        {
            self.link_lost();
            self.cleanup();
        }
    }

    /// Set the requested server response budget in decimal kB (1000 bytes).
    /// The value is sent unchanged in `/get`; supply a finite positive number.
    /// Local Resource and admission byte limits still apply independently.
    pub fn set_delivery_limit(&mut self, limit_kb: f64) {
        self.delivery_limit = Some(limit_kb);
    }

    /// The largest message `/get` response a node keeping to upstream's
    /// accounting can send (LXMRouter.py `message_get_request`), with room
    /// for the response framing.
    fn get_response_limit(&self) -> usize {
        const RESPONSE_FRAMING: usize = 64;
        self.delivery_limit
            .filter(|limit| limit.is_finite() && *limit > 0.0)
            .map_or(MAX_RESOURCE_SIZE, |limit| {
                ((limit * 1000.0) as usize)
                    .saturating_add(RESPONSE_FRAMING)
                    .min(MAX_RESOURCE_SIZE)
            })
    }

    /// Trust this ID as a durable local have, with no expiry. It may authorize
    /// remote purge on the next download cycle unless retention is enabled.
    /// The caller must establish the durable local effect; this method does not verify it.
    pub fn add_local_message(&mut self, transient_id: PropagationTransientId) {
        self.local_message_expiry.remove(transient_id.as_slice());
        self.local_messages.insert(transient_id.to_vec());
    }

    /// Trust a caller-supplied transient ID as a durable local have with no expiry.
    /// This has the same purge authority as [`Self::add_local_message`]; it does
    /// not check the ID length or verify a durable local effect.
    pub fn add_local_message_id(&mut self, transient_id: Vec<u8>) {
        self.local_message_expiry.remove(&transient_id);
        self.local_messages.insert(transient_id);
    }

    /// Replace all local haves and clear their expiry times. Every supplied ID
    /// is trusted as durable purge authority; lengths and local effects are not checked.
    pub fn replace_local_message_ids<I>(&mut self, transient_ids: I)
    where
        I: IntoIterator<Item = Vec<u8>>,
    {
        self.local_messages = transient_ids.into_iter().collect();
        self.local_message_expiry.clear();
    }

    /// Replace local purge authority from the durable adapter, preserving expiry
    /// times and pruning expired haves. This trusts the supplied records; it does
    /// not revalidate stored files or commit new local effects.
    pub fn replace_durable_haves(
        &mut self,
        haves: impl IntoIterator<Item = crate::admission::DurableHave>,
    ) {
        self.local_messages.clear();
        self.local_message_expiry.clear();
        for have in haves {
            self.remember_durable_have(have);
        }
        self.prune_expired_haves(crate::now_f64() as u64);
    }
    fn remember_durable_have(&mut self, have: crate::admission::DurableHave) {
        self.local_messages.insert(have.transient_id.to_vec());
        match have.expires_at {
            Some(expiry) => {
                self.local_message_expiry
                    .insert(have.transient_id.to_vec(), expiry);
            }
            None => {
                self.local_message_expiry
                    .remove(have.transient_id.as_slice());
            }
        }
    }
    fn prune_expired_haves(&mut self, now: u64) {
        self.local_message_expiry.retain(|id, expiry| {
            if now >= *expiry {
                self.local_messages.remove(id);
                false
            } else {
                true
            }
        });
        // Recheck immediately before the purge, including long cycles.
        if self.operation.is_none() {
            self.received_ids
                .retain(|id| self.local_messages.contains(id));
        }
    }

    /// Keep previously known local haves on the node during subsequent selection.
    /// Newly downloaded messages accepted through admission are still purged;
    /// this flag does not provide retention for those messages.
    pub fn set_retain_synced_on_node(&mut self, retain: bool) {
        self.retain_synced_on_node = retain;
    }

    pub fn available_messages(&self) -> &[Vec<u8>] {
        &self.available_messages
    }

    /// Move payloads and their single-use admission tokens into the durable
    /// adapter. Raw-byte credit follows every Bytes clone across cancellation.
    pub fn take_downloaded_messages(&mut self) -> Vec<DownloadedPropagationMessage> {
        self.unread_bytes = 0;
        std::mem::take(&mut self.received_messages)
    }

    /// Install only persisted suppression state. It never supplies purge authority.
    pub fn set_suppression_ledger(&mut self, ledger: SuppressionLedger, epochs: AdmissionEpochs) {
        self.suppression = ledger;
        self.suppression_revision = self.suppression_revision.wrapping_add(1);
        self.admission_epochs = epochs;
        self.suppression_persist_failed = false;
        self.suppression_dirty = false;
        self.suppression_updates.clear();
    }
    pub fn update_admission_epochs(&mut self, epochs: AdmissionEpochs) {
        if self.admission_epochs != epochs {
            self.suppression_revision = self.suppression_revision.wrapping_add(1);
        }
        self.admission_epochs = epochs;
        self.prune_suppression();
    }
    fn prune_suppression(&mut self) {
        let before = self.suppression.records().count();
        self.suppression
            .prune(crate::now_f64() as u64, self.admission_epochs);
        if self.suppression.records().count() != before {
            self.suppression_dirty = true;
            self.suppression_revision = self.suppression_revision.wrapping_add(1);
        }
    }
    pub fn admission_status(&self) -> PropagationAdmissionStatus {
        let identity = self.identity.hash;
        let node = self.outbound_propagation_node.unwrap_or([0; 16]);
        let now = crate::now_f64() as u64;
        let mut status = PropagationAdmissionStatus {
            node_capacity: SuppressionLedger::PER_NODE,
            ledger_full: self.suppression.saturated(identity, node),
            ..Default::default()
        };
        for record in self
            .suppression
            .records()
            .filter(|record| record.scope.identity == identity && record.scope.node == node)
        {
            status.node_records += 1;
            if record.active(now, self.admission_epochs) {
                if record.reason.is_transient() {
                    status.deferred_count += 1;
                } else {
                    status.suppressed_count += 1;
                }
                status.next_retry = Some(
                    status
                        .next_retry
                        .map_or(record.next_retry, |n| n.min(record.next_retry)),
                );
            }
        }
        status.admission_paused =
            self.suppression_persist_failed || self.suppression_dirty || status.ledger_full;
        status
    }
    pub fn suppression_ledger(&self) -> &SuppressionLedger {
        &self.suppression
    }
    /// Covers inserts, removals, expiry, epoch changes and restored snapshots.
    pub fn suppression_revision(&self) -> u64 {
        self.suppression_revision
    }
    /// Acknowledge a completed durable checkpoint only if its revision is still
    /// current. Returns `false` after intervening changes; otherwise clears the
    /// dirty/failure flags without replacing the ledger. The caller performs the write.
    pub fn acknowledge_suppression_persistence(&mut self, revision: u64) -> bool {
        if revision != self.suppression_revision {
            return false;
        }
        self.suppression_dirty = false;
        self.suppression_persist_failed = false;
        self.suppression_updates.clear();
        true
    }
    pub fn suppression_persistence_pending(&self) -> bool {
        self.suppression_dirty
    }
    pub fn take_suppression_updates(&mut self) -> Vec<SuppressionRecord> {
        std::mem::take(&mut self.suppression_updates)
    }
    /// Report a failed durable suppression update and pause new wants. Resume
    /// after durably checkpointing and acknowledging the current revision, or
    /// installing persisted state after recovery.
    pub fn suppression_persistence_failed(&mut self) {
        self.suppression_persist_failed = true;
    }

    pub const fn state(&self) -> PropagationClientState {
        self.status.state
    }

    pub const fn transfer_status(&self) -> PropagationTransferStatus {
        self.status
    }

    /// The open Link to the node, which later downloads reuse.
    pub fn link_id(&self) -> Option<[u8; 16]> {
        self.link
            .as_ref()
            .filter(|link| link.is_open())
            .map(|link| link.handle.link_id())
    }

    /// Clear a terminal presentation snapshot after the caller has consumed
    /// its result. Active transfers are never reset by acknowledgement.
    pub fn acknowledge_transfer(&mut self) -> bool {
        if !self.status.state.is_terminal() {
            return false;
        }
        // LXMRouter.acknowledge_sync_completion keeps an established Link for reuse.
        if self.status.state.is_failure() {
            self.cleanup();
        } else {
            self.revoke_admissions();
        }
        self.status = PropagationTransferStatus::default();
        true
    }

    /// Start a download of up to [`MAX_DOWNLOAD_ITEMS`] messages.
    pub fn start_download(&mut self) -> bool {
        self.start_download_with_limit(None)
    }

    /// Start a propagation download of at most `max_messages` new messages, as
    /// `propagation_transfer_max_messages`: `None` selects [`MAX_DOWNLOAD_ITEMS`]
    /// and zero every eligible message, as Python's `PR_ALL_MESSAGES`. Returns
    /// `false` while active, without a node or a Tokio runtime, with queued
    /// downloads, or while suppression persistence blocks a restart. Move live
    /// downloads into the durable adapter before restarting. Failure or
    /// cancellation drops the client-owned queue and revokes its tokens;
    /// already moved payload/worker owners retain their memory leases.
    pub fn start_download_with_limit(&mut self, max_messages: Option<usize>) -> bool {
        self.prune_suppression();
        if !self.received_messages.is_empty()
            || self.suppression_persist_failed
            || self.suppression_dirty
            || tokio::runtime::Handle::try_current().is_err()
        {
            return false;
        }
        let Some(node) = self.outbound_propagation_node else {
            return false;
        };
        if self.status.state != PropagationClientState::Idle && !self.status.state.is_terminal() {
            return false;
        }
        if self.status.state.is_failure() {
            self.cleanup();
        }
        self.revoke_admissions();
        self.reset_cycle();
        self.max_messages = match max_messages {
            None => MAX_DOWNLOAD_ITEMS,
            Some(0) => usize::MAX,
            Some(limit) => limit,
        };
        self.status = PropagationTransferStatus::default();
        if self
            .link
            .as_ref()
            .is_some_and(|link| link.is_open() && link.node == node)
        {
            // An active Link to the node is reused: identify, then list again.
            self.status.state = PropagationClientState::LinkEstablished;
            self.send_list_request(true);
        } else {
            self.link = None;
            self.status.state = PropagationClientState::PathRequested;
            self.spawn_open(node);
        }
        true
    }

    fn spawn_open(&mut self, node: [u8; 16]) {
        let (result_tx, result) = oneshot::channel();
        let (stage_tx, stage) = watch::channel(PropagationClientState::PathRequested);
        let transport_tx = self.transport_tx.clone();
        let identity = self.identity.clone();
        let task = tokio::spawn(async move {
            let opened = open_link(transport_tx, identity, node, stage_tx).await;
            let _ = result_tx.send(OperationResult::Opened(opened));
        });
        self.operation = Some(Operation {
            node,
            kind: None,
            task,
            result,
            stage,
            progress: watch::channel(0.0).1,
        });
    }

    fn spawn_request(&mut self, kind: RequestKind, data: Value, identify: bool) {
        let Some(link) = self.link.as_ref() else {
            self.fail();
            return;
        };
        let (result_tx, result) = oneshot::channel();
        let (progress_tx, progress) = watch::channel(0.0);
        let options = RequestOptions {
            max_response_size: (kind == RequestKind::Get).then(|| self.get_response_limit()),
            progress: Some(progress_tx),
            ..RequestOptions::default()
        };
        let handle = link.handle.clone();
        let node = link.node;
        let identity = identify.then(|| self.identity.clone());
        link.inbound_size.store(0, Ordering::Release);
        let task = tokio::spawn(async move {
            let response = async {
                if let Some(identity) = identity {
                    handle.identify(&identity).await?;
                }
                handle
                    .request_with_options(MESSAGE_GET_PATH, data, options)
                    .await
            }
            .await;
            let _ = result_tx.send(OperationResult::Response(response));
        });
        self.operation = Some(Operation {
            node,
            kind: Some(kind),
            task,
            result,
            stage: watch::channel(self.status.state).1,
            progress,
        });
        self.status.state = match kind {
            RequestKind::List => PropagationClientState::ListRequested,
            RequestKind::Get => PropagationClientState::GetRequested,
            RequestKind::Purge => PropagationClientState::PurgeRequested,
        };
    }

    fn reset_cycle(&mut self) {
        self.available_messages.clear();
        self.received_messages.clear();
        self.requested_wants.clear();
        self.unrequested_wants = false;
        self.admission_failures = 0;
        self.received_ids.clear();
        self.rejected_ids.clear();
        self.unread_bytes = 0;
    }

    /// Revoke current admissions, drop client-owned downloads, close the
    /// Link and return to idle, as `cancel_propagation_node_requests`.
    /// External payload/worker owners retain their memory leases.
    pub fn cancel_download(&mut self) {
        self.cleanup();
        self.status = PropagationTransferStatus::default();
    }

    /// Advance the download: collect network results, local admission
    /// decisions and Link closure. Call it periodically from a Tokio runtime.
    pub fn tick(&mut self) {
        self.prune_suppression();
        self.poll_operation();
        self.poll_admissions();
        if self.status.state.is_failure() {
            self.cleanup();
        }
        if self.link.as_ref().is_some_and(|link| !link.is_open()) && self.operation.is_none() {
            // LXMRouter.clean_links: a closed Link is forgotten; a download
            // still waiting on it can no longer purge.
            self.link_lost();
            self.link = None;
        }
    }

    fn poll_operation(&mut self) {
        let Some(operation) = self.operation.as_mut() else {
            return;
        };
        let result = match operation.result.try_recv() {
            Ok(result) => result,
            Err(oneshot::error::TryRecvError::Empty) => {
                if operation.kind.is_none() {
                    self.status.state = *operation.stage.borrow();
                } else if operation.kind == Some(RequestKind::Get) {
                    let progress = *operation.progress.borrow();
                    if progress > 0.0 {
                        // LXMRouter.message_get_progress
                        self.status.state = PropagationClientState::Receiving;
                        self.status.progress = progress;
                        self.status.data_size = self
                            .link
                            .as_ref()
                            .map(|link| link.inbound_size.load(Ordering::Acquire))
                            .filter(|size| *size > 0);
                    }
                }
                return;
            }
            Err(oneshot::error::TryRecvError::Closed) => {
                self.operation = None;
                self.link_lost();
                return;
            }
        };
        let (node, kind) = (operation.node, operation.kind);
        self.operation = None;
        match result {
            OperationResult::Opened(Ok(session)) => {
                self.link = Some(NodeLink::open(node, session));
                self.status.state = PropagationClientState::LinkEstablished;
                // The Link identified as it opened.
                self.send_list_request(false);
            }
            OperationResult::Opened(Err(state)) => {
                tracing::debug!(?state, "propagation node link was not established");
                self.revoke_admissions();
                self.status.state = state;
            }
            OperationResult::Response(Err(error)) => {
                // message_get_failed tears the Link down.
                tracing::debug!(%error, "propagation node request failed");
                self.link_lost();
            }
            OperationResult::Response(Ok(response)) => match kind {
                Some(RequestKind::List) => self.handle_list_response(&response.data),
                Some(RequestKind::Get) => self.handle_get_response(Bytes::from(response.data)),
                Some(RequestKind::Purge) => self.handle_purge_response(&response.data),
                None => self.fail(),
            },
        }
    }

    /// Phase 1: `/get` with `[None, None]`.
    fn send_list_request(&mut self, identify: bool) {
        self.spawn_request(
            RequestKind::List,
            Value::Array(vec![Value::Nil, Value::Nil]),
            identify,
        );
    }

    fn handle_list_response(&mut self, response_data: &[u8]) {
        if self.handle_peer_error(response_data) {
            return;
        }
        let Ok(ids) = Self::parse_available_message_ids(response_data) else {
            self.fail();
            return;
        };
        self.available_messages = ids;
        if self.available_messages.is_empty() {
            self.status.state = PropagationClientState::Complete;
            self.status.progress = 1.0;
            self.status.result = Some(0);
        } else {
            self.send_get_request();
        }
    }

    /// Validate the complete borrowed list before reserving only the valid ID
    /// output. Unknown items are skipped without materializing their containers;
    /// the advertised array count cannot amplify allocation for nil-heavy lists.
    fn parse_available_message_ids(response_data: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
        fn next_id<'a>(input: &mut &'a [u8]) -> Result<Option<&'a [u8]>, ()> {
            let value = *input;
            crate::message::skip_msgpack_value(input, 0).map_err(|_| ())?;
            if !matches!(value.first(), Some(0xa0..=0xbf | 0xc4..=0xc6 | 0xd9..=0xdb)) {
                return Ok(None);
            }
            // Binary and string bytes alike, including invalid UTF-8 in a
            // legacy string-encoded ID.
            let id =
                crate::message::read_msgpack_string_or_binary(&mut &value[..]).map_err(|_| ())?;
            Ok((id.len() == 32).then_some(id))
        }

        if response_data.len() > MAX_RESOURCE_SIZE {
            return Err(());
        }
        let mut input = response_data;
        let count = rmp::decode::read_array_len(&mut input).map_err(|_| ())? as usize;
        // Every item needs at least one marker. Check before iteration or any
        // reservation, including hostile array32 declarations in tiny payloads.
        if count > input.len() {
            return Err(());
        }
        let items = input;
        let mut valid_count = 0;
        for _ in 0..count {
            valid_count += usize::from(next_id(&mut input)?.is_some());
        }
        if !input.is_empty() {
            return Err(());
        }
        let mut ids = Vec::new();
        ids.try_reserve_exact(valid_count).map_err(|_| ())?;
        input = items;
        for _ in 0..count {
            if let Some(id) = next_id(&mut input)? {
                ids.push(id.to_vec());
            }
        }
        Ok(ids)
    }

    /// `LXMRouter.message_list_response`: haves are listed IDs held locally,
    /// unless retained; wants are the rest, up to `max_messages`, less those
    /// local suppression defers. One `[wants, haves, limit]` follows.
    fn send_get_request(&mut self) {
        self.prune_expired_haves(crate::now_f64() as u64);
        let identity = self.identity.hash;
        let node = self.outbound_propagation_node.unwrap_or([0; 16]);
        let now = crate::now_f64() as u64;
        let mut haves = Vec::new();
        let mut wants = Vec::new();
        let mut seen = HashSet::new();
        for id in &self.available_messages {
            if !seen.insert(id.as_slice()) {
                continue;
            }
            if self.local_messages.contains(id) {
                if !self.retain_synced_on_node {
                    haves.push(id.clone());
                }
                continue;
            }
            let Ok(transient_id) = <[u8; 32]>::try_from(id.as_slice()) else {
                continue;
            };
            let scope = AdmissionScope {
                identity,
                node,
                transient_id,
            };
            if self.suppression_persist_failed
                || self.suppression.saturated(identity, node)
                || self
                    .suppression
                    .get(&scope)
                    .is_some_and(|r| r.active(now, self.admission_epochs))
            {
                continue;
            }
            if wants.len() < self.max_messages {
                wants.push(id.clone());
            } else {
                self.unrequested_wants = true;
            }
        }
        let list = |ids: &[Vec<u8>]| Value::Array(ids.iter().cloned().map(Value::Binary).collect());
        let mut fields = vec![list(&wants), list(&haves)];
        if let Some(limit) = self.delivery_limit {
            fields.push(Value::F64(limit));
        }
        self.requested_wants = wants;
        self.status.progress = 0.0;
        self.status.data_size = None;
        self.status.result = Some(0);
        tracing::debug!(
            node = %hex_encode(&node),
            wants = self.requested_wants.len(),
            haves = haves.len(),
            "requesting messages from propagation node"
        );
        self.spawn_request(RequestKind::Get, Value::Array(fields), false);
    }

    /// Validate type/count, exact requested TID membership, duplicates and full
    /// byte budget before publishing any item. Payload ranges borrow one owner.
    fn handle_get_response(&mut self, response_data: Bytes) {
        if self.handle_peer_error(&response_data) {
            return;
        }
        let requested = self.requested_wants.len();
        let parsed = (|| {
            let mut cursor = std::io::Cursor::new(response_data.as_ref());
            let n = rmp::decode::read_array_len(&mut cursor).map_err(|_| ())? as usize;
            if n > requested {
                return Err(());
            }
            let wanted: HashSet<_> = self.requested_wants.iter().map(Vec::as_slice).collect();
            let mut seen = HashSet::new();
            let mut ranges = Vec::with_capacity(n);
            for _ in 0..n {
                let len = rmp::decode::read_bin_len(&mut cursor).map_err(|_| ())? as usize;
                let start = cursor.position() as usize;
                let end = start
                    .checked_add(len)
                    .filter(|end| *end <= response_data.len())
                    .ok_or(())?;
                let tid = rns_crypto::sha::full_hash(&response_data[start..end]);
                if !wanted.contains(tid.as_slice()) || !seen.insert(tid) {
                    return Err(());
                }
                ranges.push((start..end, tid));
                cursor.set_position(end as u64);
            }
            if cursor.position() as usize != response_data.len() {
                return Err(());
            }
            Ok(ranges)
        })();
        let Ok(ranges) = parsed else {
            self.fail();
            return;
        };
        let Ok(data) = retain_response(response_data, self.unread_limit) else {
            self.fail();
            return;
        };
        self.requested_wants.clear();
        self.status.progress = 1.0;
        self.status.result = Some(ranges.len());
        self.status.more_available =
            self.unrequested_wants || (!ranges.is_empty() && ranges.len() < requested);
        self.admission_generation = self.admission_generation.wrapping_add(1);
        self.current_admission_generation
            .store(self.admission_generation, Ordering::Release);
        let identity = self.identity.hash;
        let node = self.outbound_propagation_node.unwrap_or([0; 16]);
        self.unread_bytes = data.len();
        self.status.admission.downloaded = self
            .status
            .admission
            .downloaded
            .saturating_add(ranges.len());
        for (range, transient_id) in ranges {
            let scope = AdmissionScope {
                identity,
                node,
                transient_id,
            };
            self.pending_admissions.insert(scope);
            let token = DownloadAdmissionToken::new(
                scope,
                self.admission_generation,
                self.current_admission_generation.clone(),
                self.admission_tx.clone(),
            );
            self.received_messages
                .push(DownloadedPropagationMessage::new(data.slice(range), token));
        }
        self.status.state = PropagationClientState::AwaitingAdmission;
        if self.pending_admissions.is_empty() {
            self.finish_cycle();
        } else {
            self.admission_started = Some(Instant::now());
            self.admission_progress = self.admission_started;
        }
    }

    fn poll_admissions(&mut self) {
        while let Ok(result) = self.admission_rx.try_recv() {
            if result.generation != self.admission_generation
                || !self.pending_admissions.remove(&result.scope)
            {
                continue;
            }
            self.admission_progress = Some(Instant::now());
            match result.outcome {
                DownloadAdmissionOutcome::Accepted(receipt) => {
                    match receipt.record().disposition {
                        crate::admission::DurableDisposition::Committed => {
                            self.status.admission.committed += 1
                        }
                        crate::admission::DurableDisposition::Duplicate => {
                            self.status.admission.duplicate += 1
                        }
                        crate::admission::DurableDisposition::PolicyDiscard => {
                            self.status.admission.policy_discarded += 1
                        }
                        crate::admission::DurableDisposition::UserDeleted => {
                            self.status.admission.user_deleted += 1
                        }
                    }
                    self.remember_durable_have(crate::admission::DurableHave::from_record(
                        receipt.record(),
                    ));
                    self.received_ids.push(result.scope.transient_id.to_vec());
                    if self.suppression.get(&receipt.record().scope).is_some() {
                        self.suppression.remove(&receipt.record().scope);
                        self.suppression_dirty = true;
                        self.suppression_revision = self.suppression_revision.wrapping_add(1);
                    }
                }
                DownloadAdmissionOutcome::Rejected(reason) => {
                    // Python purges every downloaded message, whatever lxmf_propagation
                    // did (LXMRouter.py). A message that failed for a passing
                    // local reason stays on the node so the next sync can fetch it again.
                    if !reason.is_transient() {
                        self.rejected_ids.push(result.scope.transient_id.to_vec());
                    }
                    self.admission_failures += 1;
                    self.status.admission.rejected += 1;
                    self.status.admission.retryable += usize::from(reason.is_transient());
                    let now = crate::now_f64() as u64;
                    match self.suppression.record_failure(
                        result.scope,
                        reason,
                        self.admission_epochs,
                        now,
                    ) {
                        Ok(record) => {
                            self.suppression_updates.push(record.clone());
                            self.suppression_dirty = true;
                            self.suppression_revision = self.suppression_revision.wrapping_add(1);
                        }
                        Err(_) => self.suppression_persist_failed = true,
                    }
                }
            }
        }
        if self.status.state != PropagationClientState::AwaitingAdmission {
            return;
        }
        if !self.pending_admissions.is_empty()
            && (self
                .admission_started
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(600))
                || self
                    .admission_progress
                    .is_some_and(|t| t.elapsed() >= Duration::from_secs(120)))
        {
            // Revokes authority only. External payload/worker leases remain live.
            self.admission_generation = self.admission_generation.wrapping_add(1);
            self.current_admission_generation
                .store(self.admission_generation, Ordering::Release);
            self.admission_failures += self.pending_admissions.len();
            self.status.admission.rejected += self.pending_admissions.len();
            self.status.admission.retryable += self.pending_admissions.len();
            self.pending_admissions.clear();
            self.received_messages.clear();
        }
        self.finish_cycle();
    }

    /// `LXMRouter.message_get_response`: purge what was received, then end
    /// the download once the suppression changes are durable.
    fn finish_cycle(&mut self) {
        if self.operation.is_some() || !self.pending_admissions.is_empty() {
            return;
        }
        self.admission_started = None;
        self.admission_progress = None;
        self.prune_expired_haves(crate::now_f64() as u64);
        if !self.received_ids.is_empty() || !self.rejected_ids.is_empty() {
            let ids = self
                .received_ids
                .iter()
                .chain(&self.rejected_ids)
                .cloned()
                .map(Value::Binary)
                .collect();
            self.spawn_request(
                RequestKind::Purge,
                Value::Array(vec![Value::Nil, Value::Array(ids)]),
                false,
            );
        } else if self.suppression_dirty || self.suppression_persist_failed {
            self.status.state = PropagationClientState::AwaitingAdmission;
        } else {
            self.status.state = if self.admission_failures == 0 {
                PropagationClientState::Complete
            } else {
                PropagationClientState::Partial
            };
            self.status.progress = 1.0;
            self.status.result.get_or_insert(0);
        }
    }

    /// A successful purge is the empty array returned by Rust and Python
    /// nodes. In particular a peer error code or nil must not end the download.
    fn handle_purge_response(&mut self, response_data: &[u8]) {
        let mut input = response_data;
        if rmp::decode::read_array_len(&mut input).ok() != Some(0) || !input.is_empty() {
            self.fail();
            return;
        }
        self.received_ids.clear();
        self.rejected_ids.clear();
        self.status.state = PropagationClientState::AwaitingAdmission;
        self.finish_cycle();
    }

    /// `ERROR_NO_IDENTITY` and `ERROR_NO_ACCESS` answers to list and get
    /// requests end the sync in their own states and tear the Link down.
    fn handle_peer_error(&mut self, response_data: &[u8]) -> bool {
        let mut input = response_data;
        let state = match rmp::decode::read_int::<u64, _>(&mut input) {
            Ok(code) if input.is_empty() && code == PeerError::NoIdentity as u64 => {
                PropagationClientState::NoIdentityReceived
            }
            Ok(code) if input.is_empty() && code == PeerError::NoAccess as u64 => {
                PropagationClientState::NoAccess
            }
            _ => return false,
        };
        self.cleanup();
        self.status.state = state;
        true
    }

    fn revoke_admissions(&mut self) {
        self.admission_generation = self.admission_generation.wrapping_add(1);
        self.current_admission_generation
            .store(self.admission_generation, Ordering::Release);
        self.pending_admissions.clear();
        self.received_messages.clear();
        self.unread_bytes = 0;
        self.admission_started = None;
        self.admission_progress = None;
    }

    fn fail(&mut self) {
        // Revoke at the failure observation, before an adapter or later tick
        // could accept a completed blocking worker under the old generation.
        self.revoke_admissions();
        self.status.state = PropagationClientState::Failed;
    }

    /// `LXMRouter.clean_links`: a closed Link before establishment is
    /// `PR_LINK_FAILED`, during a transfer `PR_TRANSFER_FAILED`.
    fn link_lost(&mut self) {
        let state = match self.status.state {
            PropagationClientState::PathRequested | PropagationClientState::LinkEstablishing => {
                PropagationClientState::LinkFailed
            }
            PropagationClientState::LinkEstablished
            | PropagationClientState::ListRequested
            | PropagationClientState::GetRequested
            | PropagationClientState::Receiving
            | PropagationClientState::PurgeRequested
            | PropagationClientState::AwaitingAdmission => PropagationClientState::TransferFailed,
            // A kept Link closed between downloads is released without a failure.
            state => state,
        };
        if state != self.status.state {
            self.revoke_admissions();
            self.status.state = state;
        }
    }

    /// Stop the network step in flight and tear the Link down.
    fn cleanup(&mut self) {
        self.operation = None;
        self.revoke_admissions();
        self.requested_wants.clear();
        if let Some(link) = self.link.take()
            && link.is_open()
        {
            let handle = link.handle.clone();
            link.closed.store(true, Ordering::Release);
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(async move { handle.close().await });
            }
        }
    }

    pub fn received_count(&self) -> usize {
        self.received_messages.len()
    }
}

#[cfg(feature = "runtime")]
impl Drop for PropagationClient {
    fn drop(&mut self) {
        self.current_admission_generation
            .fetch_add(1, Ordering::AcqRel);
    }
}

/// `request_messages_from_propagation_node` up to an established Link: link at
/// once on a known path, else request one and wait up to
/// `max(PR_PATH_TIMEOUT, path_request_wait())` (`__request_messages_path_job`).
#[cfg(feature = "runtime")]
async fn open_link(
    transport_tx: mpsc::Sender<TransportMessage>,
    identity: Identity,
    node: [u8; 16],
    stage: watch::Sender<PropagationClientState>,
) -> Result<LinkSession, PropagationClientState> {
    let has_path = matches!(
        query(&transport_tx, TransportQuery::HasPath { dest: node }).await,
        Some(TransportQueryResponse::BoolResult(true))
    );
    if !has_path {
        tracing::debug!(
            node = %hex_encode(&node),
            "no path known for message download from propagation node, requesting path"
        );
        let timeout = path_wait(&transport_tx).await;
        match await_path(&transport_tx, node, timeout).await {
            Ok(()) => {}
            Err(AwaitPathError::Timeout) => return Err(PropagationClientState::NoPath),
            Err(_) => return Err(PropagationClientState::LinkFailed),
        }
    }
    let _ = stage.send(PropagationClientState::LinkEstablishing);
    let options = LinkConnectOptions {
        client_label: DOWNLOAD_LINK_LABEL.to_string(),
        identify: true,
        ..LinkConnectOptions::default()
    };
    connect_link_on_transport(&transport_tx, node, identity, options)
        .await
        .map_err(|error| {
            tracing::debug!(node = %hex_encode(&node), %error, "propagation node link failed");
            match error {
                LinkConnectError::Path(AwaitPathError::Timeout)
                | LinkConnectError::Resolve(DestinationResolveError::Timeout)
                | LinkConnectError::IdentityUnavailable(_) => PropagationClientState::NoPath,
                _ => PropagationClientState::LinkFailed,
            }
        })
}

/// `max(PR_PATH_TIMEOUT, LXMRouter.path_request_wait())`, whose medium part is
/// `Transport.medium_path_timeout` over the slowest online interface.
#[cfg(feature = "runtime")]
async fn path_wait(transport_tx: &mpsc::Sender<TransportMessage>) -> Duration {
    let mut wait = Duration::from_secs(PR_PATH_TIMEOUT.max(PATH_REQUEST_WAIT));
    if let Some(TransportQueryResponse::InterfaceStats(interfaces)) =
        query(transport_tx, TransportQuery::GetInterfaceStats).await
        && let Some(lowest) = interfaces
            .iter()
            .filter(|interface| interface.online && interface.bitrate > 0)
            .map(|interface| interface.bitrate)
            .min()
    {
        let medium = 2.0
            * ((rns_wire::constants::MTU * 8) as f64 / lowest.max(MINIMUM_BITRATE) as f64)
            + rns_wire::constants::DEFAULT_PER_HOP_TIMEOUT;
        wait = wait.max(Duration::from_secs_f64(medium));
    }
    wait
}

#[cfg(feature = "runtime")]
async fn query(
    transport_tx: &mpsc::Sender<TransportMessage>,
    query: TransportQuery,
) -> Option<TransportQueryResponse> {
    let (response_tx, response) = oneshot::channel();
    transport_tx
        .send(TransportMessage::Rpc { query, response_tx })
        .await
        .ok()?;
    tokio::time::timeout(Duration::from_secs(5), response)
        .await
        .ok()?
        .ok()
}

#[cfg(all(test, feature = "runtime"))]
#[path = "propagation_client_tests.rs"]
mod tests;
