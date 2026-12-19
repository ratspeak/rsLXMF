//! Propagation-node storage admission, peer offer selection and client GET plans.
//!
//! Durable network deposits require a disk-backed v2 store. The node reserves
//! admission under its owner lock, publishes opaque bytes and provenance on a
//! blocking worker, then commits in-memory accounting. Expiry and quota culling
//! retire indexed entries; unindexed legacy or orphan files are not promoted or
//! removed by ordinary maintenance.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use crate::constants::*;
use crate::peer::{LxmPeer, OutboundOfferPolicy};
use crate::peer_store::PeerStoreBatch;
#[cfg(feature = "sqlite-store")]
use crate::peer_store::{PeerStore, PeerStoreError};
use crate::propagation::{PropagationEntry, PropagationStore, hex_encode};
use crate::propagation_admission::PnOfferCandidate;
use crate::propagation_offer::{PnOfferEvaluation, PnOfferEvaluationError};
use crate::sync::{OfferResponse, SyncGet, SyncOffer, SyncSession};
use crate::types::PropagationTransientId;

#[derive(Debug, Clone)]
pub struct PropagationNodeConfig {
    /// Stored-byte admission threshold. One new message may cross it: admission
    /// checks current stored plus reserved bytes. Run maintenance to cull excess.
    /// This is not a hard maximum for the resulting stored byte count.
    pub max_storage: usize,
    pub max_message_age: u64,
    /// Messages below this effective stamp value are rejected. Python derives
    /// this from `propagation_stamp_cost - propagation_stamp_cost_flexibility`.
    pub min_stamp_cost: f64,
    pub peering_cost: f64,
    /// Maximum newly admitted image size in bytes, including the 32-byte PN stamp.
    pub max_message_size: usize,
    /// Maximum encoded inbound `/offer` request size in bytes. The default
    /// uses [`SYNC_LIMIT`] in decimal kilobytes; the caller must keep this
    /// setting aligned with its advertised sync budget.
    pub max_offer_size: usize,
}

impl Default for PropagationNodeConfig {
    fn default() -> Self {
        Self {
            max_storage: PROPAGATION_LIMIT * 1024 * 1024,
            max_message_age: MESSAGE_EXPIRY,
            // Disabled by default; set to PROPAGATION_COST for production.
            min_stamp_cost: 0.0,
            peering_cost: PEERING_COST,
            max_message_size: DELIVERY_LIMIT * BYTES_PER_KILOBYTE,
            max_offer_size: SYNC_LIMIT * BYTES_PER_KILOBYTE,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct OfferRequestContext<'a> {
    pub peer_hash: [u8; 16],
    pub identity_known: bool,
    pub is_throttled: bool,
    pub access_allowed: bool,
    pub local_identity_hash: Option<&'a [u8; 16]>,
    pub remote_identity_hash: Option<&'a [u8; 16]>,
}

/// Borrow the validated ID lists; never expand untrusted GET input to a Value tree.
struct BorrowedGetRequest<'a> {
    wants: Option<&'a [u8]>,
    haves: Option<&'a [u8]>,
    limit_bytes: Option<f64>,
}
fn parse_get_request(mut input: &[u8]) -> Option<BorrowedGetRequest<'_>> {
    let count = rmp::decode::read_array_len(&mut input).ok()?;
    if !(2..=3).contains(&count) {
        return None;
    }
    fn ids<'a>(input: &mut &'a [u8]) -> Option<Option<&'a [u8]>> {
        if input.first() == Some(&0xc0) {
            *input = &input[1..];
            return Some(None);
        }
        let count = rmp::decode::read_array_len(input).ok()? as usize;
        if count > input.len() / 34 {
            return None;
        }
        let start = *input;
        for _ in 0..count {
            if rmp::decode::read_bin_len(input).ok()? != 32 || input.len() < 32 {
                return None;
            }
            *input = &input[32..];
        }
        Some(Some(&start[..start.len() - input.len()]))
    }
    let wants = ids(&mut input)?;
    let haves = ids(&mut input)?;
    let limit_bytes = if count == 3 {
        // Only one scalar number is decoded; containers and strings are refused
        // before the general decoder can allocate.
        if !matches!(
            input.first(),
            Some(0x00..=0x7f | 0xca..=0xcf | 0xd0..=0xd3 | 0xe0..=0xff)
        ) {
            return None;
        }
        let value = crate::read_value(&mut input).ok()?;
        let kb = value
            .as_f64()
            .or_else(|| value.as_u64().map(|v| v as f64))
            .or_else(|| value.as_i64().map(|v| v as f64))?;
        let bytes = kb * BYTES_PER_KILOBYTE as f64;
        if !kb.is_finite() || kb < 0.0 || !bytes.is_finite() {
            return None;
        }
        Some(bytes)
    } else {
        None
    };
    input.is_empty().then_some(BorrowedGetRequest {
        wants,
        haves,
        limit_bytes,
    })
}
fn get_ids(input: Option<&[u8]>) -> impl Iterator<Item = PropagationTransientId> + '_ {
    let mut input = input.unwrap_or_default();
    std::iter::from_fn(move || {
        if input.is_empty() {
            return None;
        }
        rmp::decode::read_bin_len(&mut input).expect("validated ID");
        let id = input[..32].try_into().expect("validated ID length");
        input = &input[32..];
        Some(id)
    })
}

/// Smallest `/get` response ceiling for a hub, which holds a list of about
/// 123,000 IDs. Python's `message_get_request` has no ceiling; four requests
/// at this one fit rsReticulum's deferred-request budget together.
pub const GET_RESPONSE_CEILING: usize = 4 * 1024 * 1024;

/// The `/get` response ceiling for a hub accepting messages of up to
/// `propagation_limit_bytes`: [`GET_RESPONSE_CEILING`], raised so the largest
/// stored message still fits, within the runtime's 64 MiB deferred maximum.
pub fn get_response_ceiling(propagation_limit_bytes: usize) -> usize {
    GET_RESPONSE_CEILING
        .max(propagation_limit_bytes.saturating_add(64))
        .min(64 * 1024 * 1024)
}

/// Immediate GET response or deferred file-work plan. Listing and malformed
/// requests can return bytes directly. Requests with wants or haves produce
/// a plan for durable retirements and reads, including purge-only requests.
/// Resolve that plan after releasing the node lock.
#[derive(Debug)]
pub enum GetRequestAction {
    Respond(Vec<u8>),
    ServeFiles(GetServePlan),
}

impl GetRequestAction {
    /// Resolve to response bytes, performing planned retirements and reads inline.
    /// Blocking; do not call while holding a shared node lock.
    pub fn into_response(self) -> Vec<u8> {
        self.into_response_with_served_count().0
    }

    /// Perform deferred retirements/reads and return the response with its
    /// served-message count. Only successfully read messages that fit the
    /// client/local limits count. This method blocks when file work is planned.
    pub fn into_response_with_served_count(self) -> (Vec<u8>, u64) {
        self.into_response_with_served_count_bounded(rns_protocol::resource::MAX_RESOURCE_SIZE)
    }

    /// Perform deferred retirements/reads using a previously reserved local
    /// response allowance. The caller runs this on a blocking worker; this
    /// method does not spawn one. Complete messages are skipped if they cannot fit.
    pub fn into_response_with_served_count_bounded(self, maximum: usize) -> (Vec<u8>, u64) {
        match self {
            GetRequestAction::Respond(bytes) if bytes.len() <= maximum => (bytes, 0),
            GetRequestAction::Respond(_) => (vec![0xc0], 0),
            GetRequestAction::ServeFiles(plan) => plan.serve_with_count_bounded(maximum),
        }
    }
}

/// GET plan containing ownership-filtered wants and haves.
/// [`Self::serve`] performs durable haves retirement before reading wants,
/// outside the node lock. A purge-only request has no reads.
#[derive(Debug)]
pub struct GetServePlan {
    reads: Vec<PlannedRead>,
    retirements: PropagationRetirementPlan,
    /// Client transfer limit in bytes (wire value is kB ×1000, Python parity).
    limit_bytes: Option<f64>,
}

#[derive(Debug)]
struct PlannedRead {
    path: PathBuf,
    stamped: bool,
    stored_size: usize,
}

impl GetServePlan {
    /// Retire planned haves, then read wants and encode the response. A retirement
    /// error returns MessagePack nil. Client-limit accounting follows Python
    /// `LXMRouter.message_get_request`: a 24-byte base plus each full stored size
    /// and 16 bytes per message. Over-limit or unreadable entries are skipped;
    /// stored propagation stamps are stripped for client download. Local encoded
    /// response capacity is checked separately. This method blocks.
    pub fn serve(&self) -> Vec<u8> {
        self.serve_with_count().0
    }

    fn serve_with_count(&self) -> (Vec<u8>, u64) {
        self.serve_with_count_bounded(rns_protocol::resource::MAX_RESOURCE_SIZE)
    }

    fn serve_with_count_bounded(&self, maximum: usize) -> (Vec<u8>, u64) {
        let maximum = maximum.min(rns_protocol::resource::MAX_RESOURCE_SIZE);
        if maximum < 5 {
            return (vec![0xc0], 0);
        }

        if self.retirements.persist().is_err() {
            return (vec![0xc0], 0);
        }
        const PER_MESSAGE_OVERHEAD: f64 = 16.0;
        let mut cumulative_size: f64 = 24.0;
        // Reserve one fixed-size output image. A single bounded verified file
        // exists alongside it; no stripped copy or recursive Value tree does.
        let mut response = Vec::new();
        let allocation = self
            .reads
            .iter()
            .fold(5usize, |size, read| {
                size.saturating_add(read.stored_size).saturating_add(5)
            })
            .min(maximum);
        if response.try_reserve_exact(allocation).is_err() {
            return (vec![0xc0], 0);
        }
        let mut served = 0u32;

        for read in &self.reads {
            let Some(payload_size) =
                read.stored_size
                    .checked_sub(if read.stamped { 32 } else { 0 })
            else {
                continue;
            };
            let prefix = if payload_size <= u8::MAX as usize {
                2
            } else if payload_size <= u16::MAX as usize {
                3
            } else {
                5
            };
            let array_prefix = if served + 1 < 16 {
                1
            } else if served < u16::MAX as u32 {
                3
            } else {
                5
            };
            if payload_size
                .checked_add(prefix)
                .and_then(|size| response.len().checked_add(size))
                .and_then(|size| size.checked_add(array_prefix))
                .is_none_or(|size| size > maximum)
            {
                continue;
            }
            let next_size = cumulative_size + read.stored_size as f64 + PER_MESSAGE_OVERHEAD;
            if self.limit_bytes.is_some_and(|limit| next_size > limit) {
                continue;
            }
            let Ok(data) = crate::propagation_store_v2::read_validated_file_bounded(
                &read.path,
                read.stored_size,
            ) else {
                continue;
            };
            if data.len() != read.stored_size {
                continue;
            }
            cumulative_size = next_size;
            if prefix == 2 {
                response.extend_from_slice(&[0xc4, payload_size as u8]);
            } else if prefix == 3 {
                response.push(0xc5);
                response.extend_from_slice(&(payload_size as u16).to_be_bytes());
            } else {
                response.push(0xc6);
                response.extend_from_slice(&(payload_size as u32).to_be_bytes());
            }
            response.extend_from_slice(&data[..payload_size]);
            served += 1;
        }

        // Prepend the canonical array header in the already reserved buffer.
        let header: Vec<u8> = if served < 16 {
            vec![0x90 | served as u8]
        } else if served <= u16::MAX as u32 {
            let mut h = vec![0xdc];
            h.extend_from_slice(&(served as u16).to_be_bytes());
            h
        } else {
            let mut h = vec![0xdd];
            h.extend_from_slice(&served.to_be_bytes());
            h
        };
        let payload_len = response.len();
        let final_len = payload_len + header.len();
        response.resize(final_len, 0);
        response.copy_within(0..payload_len, header.len());
        response[..header.len()].copy_from_slice(&header);
        response.truncate(final_len);
        (response, u64::from(served))
    }
}

/// Committed retirements become invisible immediately, including to snapshots
/// captured while a blocking deletion worker was running. A node later reaps
/// counters under its short owner lock.
#[derive(Debug, Default)]
struct RetiredEntries {
    ids: std::sync::Mutex<HashSet<PathBuf>>,
    generation: std::sync::atomic::AtomicU64,
}
impl RetiredEntries {
    fn contains(&self, id: &PathBuf) -> bool {
        self.ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(id)
    }
    fn commit(&self, id: PathBuf) {
        if self
            .ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id)
        {
            // Rust 1.99 renamed this operation; keep the identical Rust 1.89 API.
            #[allow(deprecated)]
            let _ = self.generation.fetch_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |v| Some(v.saturating_add(1)),
            );
        }
    }
}
/// Blocking durable cull/purge work. Capture under the node lock; run on a
/// bounded blocking worker after releasing it. Failed publication retains the
/// active entry and cannot authorize a successful remote purge response.
#[derive(Debug)]
pub struct PropagationRetirementPlan {
    entries: Vec<PathBuf>,
    retired: std::sync::Arc<RetiredEntries>,
}
impl PropagationRetirementPlan {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn persist(&self) -> std::io::Result<()> {
        for path in &self.entries {
            if self.retired.contains(path) {
                continue;
            }
            crate::propagation_store_v2::retire_object(path)?;
            self.retired.commit(path.clone());
        }
        Ok(())
    }
}

/// One pending store-file read produced by
/// [`PropagationNode::plan_message_reads`].
#[derive(Debug)]
pub struct PlannedMessageRead {
    pub transient_id: PropagationTransientId,
    pub path: PathBuf,
}

/// Blocking reads for a plan from [`PropagationNode::plan_message_reads`];
/// call without holding the node lock. Missing/unreadable files are skipped.
/// Returned images retain their stored propagation stamps.
pub fn read_planned_messages(
    plan: &[PlannedMessageRead],
) -> Vec<(PropagationTransientId, Vec<u8>)> {
    plan.iter()
        .filter_map(|read| {
            crate::propagation_store_v2::read_validated_file(&read.path)
                .ok()
                .map(|data| (read.transient_id, data))
        })
        .collect()
}

/// An opaque stamped deposit with validated stamp work. Construction does not
/// claim the relay can decrypt or mathematically identify ciphertext.
#[derive(Debug)]
pub struct ValidatedOpaquePropagationBlob {
    bytes: bytes::Bytes,
    transient_id: PropagationTransientId,
    stamp_value: f64,
}
impl ValidatedOpaquePropagationBlob {
    pub fn validate(bytes: bytes::Bytes, minimum_stamp_cost: f64) -> Option<Self> {
        // LXStamper.validate_pn_stamp refuses what cannot hold a message and a stamp.
        if bytes.len() <= LXMF_OVERHEAD + STAMP_SIZE
            || bytes.len() > rns_protocol::resource::MAX_RESOURCE_SIZE
        {
            return None;
        }
        let body = &bytes[..bytes.len() - 32];
        let stamp: &[u8; 32] = bytes[bytes.len() - 32..].try_into().ok()?;
        let transient_id = rns_crypto::sha::full_hash(body);
        let stamp_value = crate::stamper::validated_stamp_value(
            &transient_id,
            stamp,
            minimum_stamp_cost,
            STAMP_WORKBLOCK_EXPAND_ROUNDS_PN_LEGACY,
        )?;
        Some(Self {
            bytes,
            transient_id,
            stamp_value,
        })
    }
    pub fn transient_id(&self) -> PropagationTransientId {
        self.transient_id
    }
    /// Stored image length: message data plus the 32-byte stamp.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    pub fn stamp_value(&self) -> f64 {
        self.stamp_value
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropagationAdmissionOutcome {
    Pending,
    Committed,
    Failed,
}
#[derive(Debug)]
struct AdmissionReservation {
    content_hash: [u8; 32],
    size: usize,
    result: tokio::sync::watch::Sender<PropagationAdmissionOutcome>,
}
impl Drop for AdmissionReservation {
    fn drop(&mut self) {
        if *self.result.borrow() == PropagationAdmissionOutcome::Pending {
            self.result
                .send_replace(PropagationAdmissionOutcome::Failed);
        }
    }
}
/// Await only outside validation/storage worker slots. This observer cannot
/// persist, commit, revoke, or manufacture another admission's authority.
#[derive(Debug)]
pub struct PropagationAdmissionWaiter {
    result: tokio::sync::watch::Receiver<PropagationAdmissionOutcome>,
}
impl PropagationAdmissionWaiter {
    pub async fn wait(mut self) -> PropagationAdmissionOutcome {
        loop {
            let current = *self.result.borrow_and_update();
            if current != PropagationAdmissionOutcome::Pending {
                return current;
            }
            if self.result.changed().await.is_err() {
                return PropagationAdmissionOutcome::Failed;
            }
        }
    }
}
/// Revalidate retained ciphertext and its committed provenance off the actor
/// before a duplicate can earn a proof.
#[derive(Debug)]
pub struct PropagationDuplicateCheck {
    path: PathBuf,
}
impl PropagationDuplicateCheck {
    pub fn verify(self) -> std::io::Result<()> {
        crate::propagation_store_v2::verify_committed_object(&self.path)
    }
}
#[derive(Debug)]
pub enum PropagationAdmission {
    Reserved(Box<PropagationStoreWritePlan>),
    CommittedDuplicate(PropagationDuplicateCheck),
    Pending(PropagationAdmissionWaiter),
    /// The transient ID was processed before and is no longer stored, or is
    /// processed now with a zero stamp value, which Python never stores; nothing
    /// is written.
    AlreadyProcessed,
    Rejected,
}

/// One propagation-store admission reserved under the node lock. Persist it
/// on a blocking worker, then commit the returned value under a short lock.
#[derive(Debug)]
pub struct PropagationStoreWritePlan {
    entry: PropagationEntry,
    data: Vec<u8>,
    manifest: crate::propagation_store_v2::EntryManifest,
    reservation: std::sync::Arc<AdmissionReservation>,
    path: Option<PathBuf>,
}

impl PropagationStoreWritePlan {
    pub fn transient_id(&self) -> PropagationTransientId {
        self.entry.transient_id
    }

    pub fn size(&self) -> usize {
        self.entry.size
    }

    /// Perform the potentially blocking durable write. Disk-backed nodes use
    /// strict platform publication; volatile nodes cannot acknowledge storage.
    pub fn persist(self) -> std::io::Result<PersistedPropagationStoreWrite> {
        let path = self.path.as_ref().ok_or_else(|| {
            std::io::Error::other("volatile propagation nodes cannot issue durable admission")
        })?;
        if crate::propagation_store_v2::deletion_path(path).exists() {
            return Err(std::io::Error::other(
                "prior propagation store deletion needs reconciliation before readmission",
            ));
        }
        let (manifest, path) =
            crate::propagation_store_v2::publish_object(path, &self.manifest, &self.data)?;
        Ok(PersistedPropagationStoreWrite {
            entry: manifest.entry(),
            path: Some(path),
            reservation: self.reservation,
        })
    }
}

/// Durable half of a propagation-store admission, ready for an in-memory
/// commit under the node lock.
#[derive(Debug)]
pub struct PersistedPropagationStoreWrite {
    entry: PropagationEntry,
    path: Option<PathBuf>,
    reservation: std::sync::Arc<AdmissionReservation>,
}

#[derive(Debug, Clone)]
pub(crate) struct SyncOfferCandidateSnapshot {
    transient_id: PropagationTransientId,
    weight: f64,
    size: usize,
    stamp_value: f64,
}

/// Cheap, owned view captured while the shared node lock is held. Full-store
/// sorting happens from this snapshot on a blocking worker. Only a policy not
/// taken from a live peer reads `peers.db` under the lock.
#[derive(Debug, Clone)]
pub(crate) struct SyncOfferPreparationSnapshot {
    pub policy: OutboundOfferPolicy,
    pub generation: u64,
    candidates: Vec<SyncOfferCandidateSnapshot>,
}

#[derive(Debug)]
pub(crate) struct PreparedSyncOffer {
    pub policy: OutboundOfferPolicy,
    pub generation: u64,
    pub selected_ids: Vec<PropagationTransientId>,
    pub terminal_handled_ids: Vec<PropagationTransientId>,
    /// Below the peer's stamp requirement: dropped from its unhandled set only.
    pub dropped_unhandled_ids: Vec<PropagationTransientId>,
    pub generation_exhausted: bool,
}

#[derive(Debug)]
#[cfg_attr(not(feature = "runtime"), allow(dead_code))]
pub(crate) enum InstallPreparedSyncOffer {
    Installed {
        offer: SyncOffer,
        generation: u64,
        terminal_handled_ids: Vec<PropagationTransientId>,
        dropped_unhandled_ids: Vec<PropagationTransientId>,
        generation_exhausted: bool,
    },
    Stale,
}

/// Blocking half of outbound-offer preparation. This function owns its input
/// and never touches a live `PropagationNode` or shared lock.
pub(crate) fn prepare_sync_offer_snapshot(
    snapshot: SyncOfferPreparationSnapshot,
) -> PreparedSyncOffer {
    const PER_MESSAGE_OVERHEAD: usize = 16;
    const INITIAL_STRUCTURE_OVERHEAD: usize = 24;

    let transfer_limit = snapshot
        .policy
        .propagation_transfer_limit
        .map(kilobytes_to_bytes_fail_closed);
    let sync_limit = snapshot
        .policy
        .propagation_sync_limit
        .map(kilobytes_to_bytes_fail_closed);
    let handled_messages = &snapshot.policy.handled_messages;

    let mut candidates = snapshot.candidates;
    if let Some(unhandled) = snapshot.policy.unhandled_messages.as_ref() {
        candidates.retain(|candidate| unhandled.contains(&candidate.transient_id));
    }
    candidates.sort_by(|left, right| {
        left.weight
            .total_cmp(&right.weight)
            .then_with(|| left.transient_id.cmp(&right.transient_id))
    });

    let mut cumulative_size = INITIAL_STRUCTURE_OVERHEAD;
    let mut selected_ids = Vec::new();
    let mut terminal_handled_ids = Vec::new();
    let mut dropped_unhandled_ids = Vec::new();
    let mut cumulative_deferred = false;
    for candidate in candidates {
        if handled_messages.contains(&candidate.transient_id) {
            continue;
        }
        if candidate.stamp_value < snapshot.policy.minimum_stamp_cost {
            dropped_unhandled_ids.push(candidate.transient_id);
            continue;
        }

        let transfer_size = candidate.size.saturating_add(PER_MESSAGE_OVERHEAD);
        if transfer_limit.is_some_and(|limit| transfer_size > limit) {
            terminal_handled_ids.push(candidate.transient_id);
            continue;
        }

        let next_size = cumulative_size.saturating_add(transfer_size);
        if sync_limit.is_some_and(|limit| next_size >= limit) {
            // The cumulative limit is session-local. Keep this candidate
            // pending so a later sync can offer it.
            cumulative_deferred = true;
            continue;
        }

        cumulative_size = next_size;
        selected_ids.push(candidate.transient_id);
    }

    // If not even one candidate fits the peer's cumulative limit, retrying
    // this unchanged generation would only establish another Link and reach
    // the same empty result. Treat that generation as scheduled-and-exhausted
    // for the current constraints. A store revision or material announce
    // policy change re-enables scheduling.
    let generation_exhausted = !cumulative_deferred || selected_ids.is_empty();
    PreparedSyncOffer {
        policy: snapshot.policy,
        generation: snapshot.generation,
        selected_ids,
        terminal_handled_ids,
        dropped_unhandled_ids,
        generation_exhausted,
    }
}

fn kilobytes_to_bytes_fail_closed(kilobytes: f64) -> usize {
    if !kilobytes.is_finite() || kilobytes <= 0.0 {
        return 0;
    }
    (kilobytes * BYTES_PER_KILOBYTE as f64).floor() as usize
}

/// Store entries this much older than the last complete peer commit are
/// still queued on load, covering store writes and peer distribution that
/// were in flight when it was taken.
#[cfg(feature = "sqlite-store")]
const PEER_STATE_RECONCILE_MARGIN: f64 = 600.0;

pub struct PropagationNode {
    config: PropagationNodeConfig,
    store: PropagationStore,
    sync_sessions: HashMap<[u8; 16], SyncSession>,
    pub dest_hash: [u8; 16],
    storage_path: Option<PathBuf>,
    object_paths: HashMap<PropagationTransientId, PathBuf>,
    _store_lock: Option<std::fs::File>,
    /// Monotonic in-process revision of the propagation store. Outbound peer
    /// scheduling and offer-preparation revalidation use this to avoid both
    /// stale offers and repeated scans of an unchanged fully-handled store.
    offer_generation: u64,
    /// IDs and bytes reserved by off-lock store writes. Reservations prevent
    /// duplicate acceptance and storage-cap oversubscription while I/O is in
    /// flight.
    pending_write_ids: HashSet<PropagationTransientId>,
    pending_admissions: HashMap<PropagationTransientId, std::sync::Weak<AdmissionReservation>>,
    pending_write_bytes: usize,
    retired: std::sync::Arc<RetiredEntries>,
}

impl PropagationNode {
    /// In-memory bookkeeping node. It cannot acknowledge durable network deposits;
    /// use [`Self::with_storage`] for hosted propagation storage.
    pub fn new(config: PropagationNodeConfig, dest_hash: [u8; 16]) -> Self {
        Self {
            config,
            store: PropagationStore::new(),
            sync_sessions: HashMap::new(),
            dest_hash,
            storage_path: None,
            object_paths: HashMap::new(),
            _store_lock: None,
            offer_generation: 0,
            pending_write_ids: HashSet::new(),
            pending_admissions: HashMap::new(),
            pending_write_bytes: 0,
            retired: std::sync::Arc::new(RetiredEntries::default()),
        }
    }

    pub fn is_durable(&self) -> bool {
        self.storage_path.is_some()
    }

    pub fn min_stamp_cost(&self) -> f64 {
        self.config.min_stamp_cost
    }

    pub fn set_min_stamp_cost(&mut self, cost: f64) {
        self.config.min_stamp_cost = cost;
    }

    pub fn set_peering_cost(&mut self, cost: u8) {
        self.config.peering_cost = cost;
    }

    pub fn set_max_storage(&mut self, max: usize) {
        self.config.max_storage = max;
    }

    pub fn set_max_message_size(&mut self, max: usize) {
        self.config.max_message_size = max;
    }

    pub fn offer_generation(&self) -> u64 {
        self.offer_generation.saturating_add(
            self.retired
                .generation
                .load(std::sync::atomic::Ordering::Acquire),
        )
    }

    /// Apply the daemon's destination deny policy to the authoritative hosted
    /// store. The reusable router has its own optional store, so production
    /// wiring must configure this node explicitly as well.
    pub fn ignore_destination(&mut self, dest_hash: [u8; 16]) {
        self.store.ignore_destination(dest_hash);
    }

    pub fn unignore_destination(&mut self, dest_hash: &[u8; 16]) {
        self.store.unignore_destination(dest_hash);
    }

    pub fn is_destination_ignored(&self, dest_hash: &[u8; 16]) -> bool {
        self.store.is_destination_ignored(dest_hash)
    }

    /// Apply the daemon's culling-priority policy to the authoritative hosted
    /// store.
    pub fn prioritise_destination(&mut self, dest_hash: [u8; 16]) {
        self.store.prioritise_destination(dest_hash);
    }

    pub fn unprioritise_destination(&mut self, dest_hash: &[u8; 16]) {
        self.store.unprioritise_destination(dest_hash);
    }

    fn advance_offer_generation(&mut self) {
        self.offer_generation = self.offer_generation.saturating_add(1);
    }

    /// Open a disk-backed v2 store, retain its hosting lock, and load indexed entries.
    /// `storage_path` identifies the legacy/base path; its parent must exist.
    /// Historical stores or incomplete migrations require explicit offline
    /// migration rather than automatic promotion of existing files.
    pub fn with_storage(
        config: PropagationNodeConfig,
        dest_hash: [u8; 16],
        storage_path: PathBuf,
    ) -> std::io::Result<Self> {
        let (storage_path, lock) = crate::propagation_store_v2::open_locked_store(&storage_path)?;
        let mut node = Self {
            config,
            store: PropagationStore::new(),
            sync_sessions: HashMap::new(),
            dest_hash,
            storage_path: Some(storage_path),
            object_paths: HashMap::new(),
            _store_lock: Some(lock),
            offer_generation: 0,
            pending_write_ids: HashSet::new(),
            pending_admissions: HashMap::new(),
            pending_write_bytes: 0,
            retired: std::sync::Arc::new(RetiredEntries::default()),
        };
        node.load_from_disk()?;
        Ok(node)
    }

    fn reserve_store_write(
        &mut self,
        entry: PropagationEntry,
        data: Vec<u8>,
    ) -> Option<PropagationStoreWritePlan> {
        self.reap_retired();
        let transient_id = entry.transient_id;
        if self.store.is_destination_ignored(&entry.destination_hash)
            || self.store.contains(&transient_id)
            || self.pending_write_ids.contains(&transient_id)
        {
            return None;
        }
        // The storage limit is enforced only by maintenance culling, as in Python.
        let (result, _) = tokio::sync::watch::channel(PropagationAdmissionOutcome::Pending);
        let reservation = std::sync::Arc::new(AdmissionReservation {
            content_hash: rns_crypto::sha::full_hash(&data),
            size: data.len(),
            result,
        });
        self.pending_admissions
            .insert(transient_id, std::sync::Arc::downgrade(&reservation));
        self.pending_write_ids.insert(transient_id);
        self.pending_write_bytes = self.pending_write_bytes.saturating_add(data.len());
        let manifest = crate::propagation_store_v2::EntryManifest::from_entry(&entry, &data);
        let path = self
            .storage_path
            .as_ref()
            .map(|dir| dir.join("objects").join(manifest.filename()));
        Some(PropagationStoreWritePlan {
            entry,
            data,
            manifest,
            reservation,
            path,
        })
    }

    /// Release failed-write accounting after its owning plan has been dropped.
    /// Supply the plan's original transient ID and size. A still-live reservation
    /// owner prevents release.
    pub fn abort_store_write(&mut self, transient_id: &PropagationTransientId, size: usize) {
        if self
            .pending_admissions
            .get(transient_id)
            .is_some_and(|weak| weak.upgrade().is_some())
        {
            return;
        }
        self.pending_admissions.remove(transient_id);
        if self.pending_write_ids.remove(transient_id) {
            self.pending_write_bytes = self.pending_write_bytes.saturating_sub(size);
            // A failed write leaves the message retryable.
            self.store.unclaim_processed(transient_id);
        }
    }

    /// Commit a successfully persisted admission. The normal path performs no
    /// filesystem I/O while holding the node lock.
    pub fn commit_store_write(&mut self, persisted: PersistedPropagationStoreWrite) -> bool {
        let transient_id = persisted.entry.transient_id;
        let size = persisted.entry.size;
        if self
            .pending_admissions
            .get(&transient_id)
            .and_then(|weak| weak.upgrade())
            .is_none_or(|owner| !std::sync::Arc::ptr_eq(&owner, &persisted.reservation))
        {
            return false;
        }
        self.pending_admissions.remove(&transient_id);
        if !self.pending_write_ids.remove(&transient_id) {
            return false;
        }
        self.pending_write_bytes = self.pending_write_bytes.saturating_sub(size);
        // The exact live reservation already admitted this destination before
        // publication. A later ignore change must not abandon the committed
        // object outside the in-memory quota and maintenance accounting.
        let inserted =
            !self.store.contains(&transient_id) && self.store.insert_admitted(persisted.entry);
        if inserted {
            if let Some(path) = persisted.path {
                self.object_paths.insert(transient_id, path);
            }
            self.advance_offer_generation();
        }
        persisted.reservation.result.send_replace(if inserted {
            PropagationAdmissionOutcome::Committed
        } else {
            PropagationAdmissionOutcome::Failed
        });
        inserted
    }

    fn persist_reserved(&mut self, plan: PropagationStoreWritePlan) -> bool {
        let transient_id = plan.transient_id();
        let size = plan.size();
        match plan.persist() {
            Ok(persisted) => self.commit_store_write(persisted),
            Err(error) => {
                self.abort_store_write(&transient_id, size);
                tracing::warn!(
                    transient_id = %hex::encode(transient_id),
                    %error,
                    "failed to persist propagation message"
                );
                false
            }
        }
    }

    /// Validate and reserve a new opaque propagation image plus its 32-byte stamp.
    /// `stamp_value` must be one the stamp measures in either workblock form,
    /// since a check at another cost can report the other form; the plan
    /// records the value measured at the node's cost. This method does not
    /// persist the returned plan.
    ///
    /// Stored images retain `lxmf_data || stamp` for peer sync. Client `/get`
    /// strips that stamp. Duplicates return `None`; use [`Self::plan_opaque_admission`]
    /// when the caller needs pending/committed duplicate outcomes.
    pub fn plan_accept_stamped_propagated_blob(
        &mut self,
        lxmf_data: &[u8],
        stamp_data: &[u8; 32],
        stamp_value: f64,
    ) -> Option<PropagationStoreWritePlan> {
        let mut bytes = Vec::with_capacity(lxmf_data.len().checked_add(32)?);
        if lxmf_data.len().checked_add(32)? > self.config.max_message_size {
            return None;
        }
        bytes.extend_from_slice(lxmf_data);
        bytes.extend_from_slice(stamp_data);
        let blob =
            ValidatedOpaquePropagationBlob::validate(bytes.into(), self.config.min_stamp_cost)?;
        if blob.stamp_value() != stamp_value {
            let tid = blob.transient_id();
            let expanded =
                crate::stamper::stamp_workblock(&tid, STAMP_WORKBLOCK_EXPAND_ROUNDS_PN_LEGACY);
            if stamp_value != crate::stamper::stamp_value(&tid, stamp_data)
                && stamp_value != crate::stamper::stamp_value(&expanded, stamp_data)
            {
                return None;
            }
        }
        match self.plan_opaque_admission(blob) {
            PropagationAdmission::Reserved(plan) => Some(*plan),
            _ => None,
        }
    }
    /// Plan a durable network admission or observe an existing one. Pending
    /// same-TID duplicates must have identical complete bytes and share the
    /// original completion. A committed TID retains its first stored image and
    /// returns a separate durability/provenance check; it is not overwritten.
    /// Volatile nodes reject this operation.
    pub fn plan_opaque_admission(
        &mut self,
        blob: ValidatedOpaquePropagationBlob,
    ) -> PropagationAdmission {
        self.reap_retired();
        // Clear cancelled reservation accounting only after its actual owner
        // has exited; a weak observer never prolongs ownership or byte leases.
        let stale = self
            .pending_admissions
            .iter()
            .filter_map(|(id, weak)| weak.upgrade().is_none().then_some(*id))
            .collect::<Vec<_>>();
        for id in stale {
            self.pending_admissions.remove(&id);
            self.pending_write_ids.remove(&id);
            if !self.store.contains(&id) {
                self.store.unclaim_processed(&id);
            }
        }
        self.pending_write_bytes = self
            .pending_admissions
            .values()
            .filter_map(|w| w.upgrade())
            .fold(0usize, |n, r| n.saturating_add(r.size));
        if !self.is_durable()
            || !crate::stamper::value_meets(blob.stamp_value, self.config.min_stamp_cost)
            || blob.bytes.len() > self.config.max_message_size
        {
            return PropagationAdmission::Rejected;
        }
        if self.contains(&blob.transient_id) {
            return self
                .object_paths
                .get(&blob.transient_id)
                .cloned()
                .map(|path| {
                    PropagationAdmission::CommittedDuplicate(PropagationDuplicateCheck { path })
                })
                .unwrap_or(PropagationAdmission::Rejected);
        }
        if let Some(owner) = self
            .pending_admissions
            .get(&blob.transient_id)
            .and_then(|w| w.upgrade())
        {
            if owner.content_hash != rns_crypto::sha::full_hash(&blob.bytes) {
                return PropagationAdmission::Rejected;
            }
            return PropagationAdmission::Pending(PropagationAdmissionWaiter {
                result: owner.result.subscribe(),
            });
        }
        let mut destination = [0; 16];
        destination.copy_from_slice(&blob.bytes[..16]);
        if self.store.is_destination_ignored(&destination) {
            return PropagationAdmission::Rejected;
        }
        // LXMRouter.lxmf_propagation claims the transient ID before storing it.
        if !self
            .store
            .claim_processed(blob.transient_id, crate::now_f64())
        {
            return PropagationAdmission::AlreadyProcessed;
        }
        // LXMRouter.lxmf_propagation stores no message whose stamp value is zero.
        if blob.stamp_value == 0.0 {
            return PropagationAdmission::AlreadyProcessed;
        }
        let entry = PropagationEntry::new_stamped(
            blob.transient_id,
            blob.transient_id,
            destination,
            blob.bytes.len(),
            blob.stamp_value,
        );
        match self.reserve_store_write(entry, blob.bytes.to_vec()) {
            Some(plan) => PropagationAdmission::Reserved(Box::new(plan)),
            None => PropagationAdmission::Rejected,
        }
    }

    pub fn accept_stamped_propagated_blob(
        &mut self,
        lxmf_data: &[u8],
        stamp_data: &[u8; 32],
        stamp_value: f64,
    ) -> bool {
        let Some(plan) =
            self.plan_accept_stamped_propagated_blob(lxmf_data, stamp_data, stamp_value)
        else {
            return false;
        };
        self.persist_reserved(plan)
    }

    fn load_from_disk(&mut self) -> std::io::Result<()> {
        let Some(root) = self.storage_path.as_ref() else {
            return Ok(());
        };
        crate::propagation_store_v2::reconcile_deletions(root)?;
        let objects = root.join("objects");
        for file in std::fs::read_dir(&objects)? {
            let path = file?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("active") {
                continue;
            }
            let object = crate::propagation_store_v2::indexed_object(&path)?;
            if crate::propagation_store_v2::deletion_path(&object).exists() {
                continue;
            }
            let (meta, _) = crate::propagation_store_v2::read_manifest(&object)?;
            crate::propagation_store_v2::check_committed_on_load(&object, &meta)?;
            if self.store.contains(&meta.transient_id) {
                return Err(std::io::Error::other("duplicate propagation store TID"));
            }
            self.object_paths.insert(meta.transient_id, object);
            self.store.insert(meta.entry());
        }
        if !self.store.is_empty() {
            self.advance_offer_generation();
        }
        Ok(())
    }
    fn eligible(&self, id: &PropagationTransientId) -> bool {
        self.object_paths
            .get(id)
            .is_none_or(|path| !self.retired.contains(path))
    }
    fn reap_retired(&mut self) {
        let removed =
            std::mem::take(&mut *self.retired.ids.lock().unwrap_or_else(|e| e.into_inner()));
        let ids = self
            .object_paths
            .iter()
            .filter_map(|(id, path)| removed.contains(path).then_some(*id))
            .collect::<Vec<_>>();
        for id in ids {
            self.store.remove(&id);
            self.object_paths.remove(&id);
        }
    }
    fn retirement_plan(
        &self,
        ids: impl IntoIterator<Item = PropagationTransientId>,
    ) -> PropagationRetirementPlan {
        let entries = ids
            .into_iter()
            .filter(|id| self.eligible(id))
            .filter_map(|id| self.object_paths.get(&id).cloned())
            .collect();
        PropagationRetirementPlan {
            entries,
            retired: std::sync::Arc::clone(&self.retired),
        }
    }
    /// Select maintenance without filesystem IO. The caller runs persist off
    /// the actor and drops this plan after actual completion.
    pub fn plan_maintenance(&mut self) -> PropagationRetirementPlan {
        self.reap_retired();
        let now = crate::now_f64();
        self.store.clean_transient_caches(now);
        let cutoff = now - self.config.max_message_age as f64;
        let mut ids = Vec::new();
        let mut remaining = self.store.total_size();
        let mut weighted = Vec::new();
        for entry in self.store.entries() {
            if entry.stored_at < cutoff {
                ids.push(entry.transient_id);
                remaining = remaining.saturating_sub(entry.size);
            } else {
                weighted.push((
                    entry.transient_id,
                    self.store.compute_weight(entry, now),
                    entry.size,
                ));
            }
        }
        weighted.sort_by(|a, b| b.1.total_cmp(&a.1));
        for (id, _, size) in weighted {
            if remaining <= self.config.max_storage {
                break;
            }
            ids.push(id);
            remaining = remaining.saturating_sub(size);
        }
        self.retirement_plan(ids)
    }
    /// Blocking compatibility wrapper. Async hosts use plan_maintenance and
    /// execute its durable operations on their bounded storage worker.
    pub fn tick(&mut self) {
        let plan = self.plan_maintenance();
        if let Err(error) = plan.persist() {
            tracing::warn!(%error,"propagation store maintenance remains pending");
        }
        self.reap_retired();
    }

    /// When `peer_min_stamp_cost` is `Some`, include only messages whose stamp
    /// value meets the peer's threshold, so we don't send messages the peer
    /// would reject for insufficient PoW.
    pub fn create_offer(
        &self,
        _peer_hash: [u8; 16],
        peer_min_stamp_cost: Option<f64>,
    ) -> Vec<PropagationTransientId> {
        match peer_min_stamp_cost {
            Some(min_cost) if min_cost > 0.0 => self
                .store
                .entries()
                .filter(|e| self.eligible(&e.transient_id) && e.stamp_value >= min_cost)
                .map(|e| e.transient_id)
                .collect(),
            _ => self
                .store
                .entries()
                .filter(|e| self.eligible(&e.transient_id))
                .map(|e| e.transient_id)
                .collect(),
        }
    }

    /// Return indexed IDs absent from the caller's handled set. This compatibility
    /// helper does not apply stamp/transfer policy or pending-retirement filtering;
    /// use [`Self::prepare_sync_offer_with_policy`] for a peer-policy offer.
    pub fn create_offer_filtered(
        &self,
        handled: &HashSet<PropagationTransientId>,
    ) -> Vec<PropagationTransientId> {
        self.store
            .transient_ids()
            .into_iter()
            .filter(|id| !handled.contains(id))
            .collect()
    }

    pub fn message_count(&self) -> usize {
        self.store
            .entries()
            .filter(|e| self.eligible(&e.transient_id))
            .count()
    }

    /// Count a peer's queued messages that are still live in the store, as
    /// Python derives `unhandled_message_count` from `propagation_entries`.
    pub fn unhandled_message_count(
        &self,
        unhandled_messages: &HashSet<PropagationTransientId>,
    ) -> usize {
        unhandled_messages
            .iter()
            .filter(|id| self.contains(id))
            .count()
    }

    pub fn total_size(&self) -> usize {
        self.store
            .entries()
            .filter(|e| self.eligible(&e.transient_id))
            .fold(0usize, |n, e| n.saturating_add(e.size))
    }

    pub fn contains(&self, transient_id: &PropagationTransientId) -> bool {
        self.eligible(transient_id) && self.store.contains(transient_id)
    }

    /// Transient IDs claimed at intake, with their first-seen times.
    pub fn processed_ids(&self) -> &HashMap<PropagationTransientId, f64> {
        self.store.locally_processed_ids()
    }

    /// Add processed IDs recorded elsewhere, keeping existing first-seen times.
    pub fn merge_processed_ids<'a>(
        &mut self,
        ids: impl IntoIterator<Item = (&'a PropagationTransientId, &'a f64)>,
    ) {
        for (id, seen) in ids {
            self.store.claim_processed(*id, *seen);
        }
    }

    pub fn get_session(&self, peer_hash: &[u8; 16]) -> Option<&SyncSession> {
        self.sync_sessions.get(peer_hash)
    }

    pub fn get_session_mut(&mut self, peer_hash: &[u8; 16]) -> Option<&mut SyncSession> {
        self.sync_sessions.get_mut(peer_hash)
    }

    pub fn start_session(&mut self, peer_hash: [u8; 16]) -> &mut SyncSession {
        self.sync_sessions
            .entry(peer_hash)
            .or_insert_with(|| SyncSession::new(peer_hash))
    }

    pub fn remove_session(&mut self, peer_hash: &[u8; 16]) {
        self.sync_sessions.remove(peer_hash);
    }

    /// Replace one peer's stored state, message sets included. A daemon
    /// owning every peer should commit [`PeerStoreBatch`]es instead, which
    /// write only what changed.
    pub fn save_peer(&self, peer: &LxmPeer) -> std::io::Result<()> {
        let mut batch = PeerStoreBatch::new();
        batch.replace_peer(peer);
        self.commit_peer_batch(batch)
    }

    /// Remove persisted state for an explicitly unpeered destination.
    pub fn delete_peer(&mut self, peer_hash: &[u8; 16]) -> std::io::Result<()> {
        self.remove_session(peer_hash);
        let mut batch = PeerStoreBatch::new();
        batch.remove_peer(*peer_hash);
        self.commit_peer_batch(batch)
    }

    /// Open this node's `peers.db`; `None` for a volatile node, or without
    /// the `sqlite-store` feature.
    #[cfg(feature = "sqlite-store")]
    pub fn open_peer_store(&self) -> Option<Result<PeerStore, PeerStoreError>> {
        self.storage_path.as_deref().map(PeerStore::open)
    }

    #[cfg(feature = "sqlite-store")]
    fn commit_peer_batch(&self, batch: PeerStoreBatch) -> std::io::Result<()> {
        let Some(dir) = self.storage_path.as_ref() else {
            return Ok(());
        };
        // Removing from a store that does not exist yet changes nothing.
        if !batch.writes() && !dir.join(crate::peer_store::FILE_NAME).exists() {
            return Ok(());
        }
        match self.open_peer_store() {
            Some(store) => store
                .and_then(|mut store| store.commit(batch))
                .map_err(std::io::Error::other),
            None => Ok(()),
        }
    }

    #[cfg(not(feature = "sqlite-store"))]
    fn commit_peer_batch(&self, _batch: PeerStoreBatch) -> std::io::Result<()> {
        Ok(())
    }

    /// Local inverse-set helper: return indexed IDs absent from `offered_ids`.
    /// This is not the network `/offer` handler and performs no peer admission
    /// or pending-retirement filtering.
    pub fn offer_request(
        &mut self,
        _peer_hash: [u8; 16],
        offered_ids: &[PropagationTransientId],
    ) -> Vec<PropagationTransientId> {
        let peer_has: HashSet<PropagationTransientId> = offered_ids.iter().copied().collect();

        self.store
            .transient_ids()
            .into_iter()
            .filter(|id| !peer_has.contains(id))
            .collect()
    }

    /// Wire format matches Python: Boolean for WantAll/HaveAll, integer for
    /// error codes, array of binary IDs for WantSome.
    pub fn encode_offer_response(response: &OfferResponse) -> Vec<u8> {
        use rmpv::Value;

        let value = match response {
            OfferResponse::WantAll => Value::Boolean(true),
            OfferResponse::HaveAll => Value::Boolean(false),
            OfferResponse::WantSome(ids) => {
                Value::Array(ids.iter().map(|id| Value::Binary(id.clone())).collect())
            }
            OfferResponse::ErrorNoIdentity => Value::from(PeerError::NoIdentity as u64),
            OfferResponse::ErrorNoAccess => Value::from(PeerError::NoAccess as u64),
            OfferResponse::ErrorInvalidKey => Value::from(PeerError::InvalidKey as u64),
            OfferResponse::ErrorThrottled => Value::from(PeerError::Throttled as u64),
            OfferResponse::ErrorInvalidData => Value::from(PeerError::InvalidData as u64),
            OfferResponse::ErrorInvalidStamp => Value::from(PeerError::InvalidStamp as u64),
            OfferResponse::Unknown => Value::Nil,
        };

        crate::encode_value(&value)
    }

    /// Handle a Link REQUEST at the `/offer` path. Related Python handler:
    /// `LXMRouter.offer_request`.
    ///
    /// `request_data` is msgpack `[peering_key, [transient_id_1, ...]]`.
    /// Transitional compatibility wrapper for callers that still compute the
    /// outer identity/access/throttle gates. New daemon code must preflight a
    /// long-lived `PnInboundAdmission` and call `evaluate_offer_request`
    /// directly before committing the exact candidate.
    pub fn handle_offer_request(
        &mut self,
        request_data: &[u8],
        ctx: OfferRequestContext<'_>,
    ) -> Vec<u8> {
        let offer = match crate::propagation_offer::decode(request_data, self.config.max_offer_size)
        {
            Ok(offer) => offer,
            Err(error) => return Self::encode_offer_response(&error.wire_response()),
        };

        let response = if !ctx.identity_known {
            OfferResponse::ErrorNoIdentity
        } else if ctx.is_throttled {
            OfferResponse::ErrorThrottled
        } else if !ctx.access_allowed {
            OfferResponse::ErrorNoAccess
        } else if let (Some(local_hash), Some(remote_hash)) =
            (ctx.local_identity_hash, ctx.remote_identity_hash)
        {
            match crate::propagation_offer::evaluate_decoded(
                offer,
                local_hash,
                remote_hash,
                self.config.peering_cost,
                |transient_id| self.contains(transient_id),
            ) {
                Ok(evaluation) => evaluation.into_wire_response(),
                Err(error) => error.wire_response(),
            }
        } else {
            OfferResponse::ErrorInvalidKey
        };

        Self::encode_offer_response(&response)
    }

    /// Evaluate a preflighted `/offer` without mutating admission state.
    pub fn evaluate_offer_request(
        &self,
        request_data: &[u8],
        local_identity_hash: &[u8; 16],
        candidate: &PnOfferCandidate,
    ) -> Result<PnOfferEvaluation, PnOfferEvaluationError> {
        let remote_identity_hash = candidate.peer_identity_hash();
        crate::propagation_offer::evaluate(
            request_data,
            local_identity_hash,
            &remote_identity_hash,
            self.config.peering_cost,
            self.config.max_offer_size,
            |transient_id| self.contains(transient_id),
        )
    }

    /// Plan a Link REQUEST at `/get` for an already authenticated client. The
    /// caller binds `client_dest_hash` to that identity and enforces access policy.
    /// Related Python handler: `LXMRouter.message_get_request`.
    ///
    /// Wire format is msgpack `[wants, haves]` or `[wants, haves, delivery_limit]`:
    /// - Phase 1 (list): `[None, None]` -> available transient IDs for the client,
    ///   smallest message first (Python sorts by file size ascending).
    /// - Phase 2 (get): `[[wants...], [haves...]]` -> a [`GetServePlan`] retires
    ///   haves before reading wants when resolved on the blocking worker.
    /// - Phase 3 (purge): `[None, [received_ids...]]` -> the same deferred plan
    ///   with retirements and no reads. Planning itself performs no file I/O.
    pub fn handle_get_request(
        &mut self,
        request_data: &[u8],
        client_dest_hash: &[u8; 16],
    ) -> GetRequestAction {
        self.handle_get_request_bounded(
            request_data,
            client_dest_hash,
            rns_protocol::resource::MAX_RESOURCE_SIZE,
        )
    }

    /// Plan a GET whose response fits `maximum_response_bytes`, the hub's
    /// ceiling (see [`get_response_ceiling`]). The list holds every eligible ID
    /// that fits it, smallest message first; a get is bounded by the client's
    /// limit as in Python, with the ceiling as a safety cap. No native I/O
    /// occurs here; resolve the plan on the worker retaining that reservation.
    pub fn handle_get_request_bounded(
        &mut self,
        request_data: &[u8],
        client_dest_hash: &[u8; 16],
        maximum_response_bytes: usize,
    ) -> GetRequestAction {
        let Some(request) = parse_get_request(request_data) else {
            return GetRequestAction::Respond(vec![0xc0]);
        };
        let maximum_response_bytes =
            maximum_response_bytes.min(rns_protocol::resource::MAX_RESOURCE_SIZE);
        if maximum_response_bytes < 5 {
            return GetRequestAction::Respond(vec![0xc0]);
        }
        if request.wants.is_none() && request.haves.is_none() {
            // The smallest IDs that fit the response; the heap never outgrows it.
            let count = maximum_response_bytes.saturating_sub(5) / 34;
            let mut available = std::collections::BinaryHeap::new();
            for entry in self.store.entries() {
                if entry.destination_hash != *client_dest_hash
                    || !self.eligible(&entry.transient_id)
                {
                    continue;
                }
                if available.len() < count {
                    available.push((entry.size, entry.transient_id));
                } else if available
                    .peek()
                    .is_some_and(|largest| (entry.size, entry.transient_id) < *largest)
                {
                    available.pop();
                    available.push((entry.size, entry.transient_id));
                }
            }
            let available = available.into_sorted_vec();
            let mut response = Vec::with_capacity(5 + 34 * available.len());
            rmp::encode::write_array_len(&mut response, available.len() as u32).expect("Vec write");
            for (_, id) in available {
                response.extend_from_slice(&[0xc4, 32]);
                response.extend_from_slice(&id);
            }
            return GetRequestAction::Respond(response);
        }
        // Planning holds at most one entry per message the client has stored.
        let mut retired_ids = HashSet::new();
        for tid in get_ids(request.haves) {
            if self
                .store
                .get(&tid)
                .is_some_and(|e| e.destination_hash == *client_dest_hash)
            {
                retired_ids.insert(tid);
            }
        }
        let mut reads = Vec::new();
        let mut seen = HashSet::new();
        for tid in get_ids(request.wants) {
            if let Some(entry) = self.store.get(&tid)
                && entry.destination_hash == *client_dest_hash
                && self.eligible(&tid)
                && !retired_ids.contains(&tid)
                && !seen.contains(&tid)
                && let Some(path) = self.object_paths.get(&tid)
            {
                seen.insert(tid);
                reads.push(PlannedRead {
                    path: path.clone(),
                    stamped: entry.stamped,
                    stored_size: entry.size,
                });
            }
        }
        let retirements = self.retirement_plan(retired_ids);
        GetRequestAction::ServeFiles(GetServePlan {
            reads,
            retirements,
            limit_bytes: request.limit_bytes,
        })
    }

    /// Resolve requested transient IDs into store-file read plans (no I/O).
    /// Perform the reads via [`read_planned_messages`] after releasing the
    /// node lock. Returns an empty vec when there is no disk storage. The caller
    /// must enforce any destination or offered-ID restrictions before using this
    /// helper; it selects existing eligible IDs without those authorization checks.
    pub fn plan_message_reads(
        &self,
        requested_ids: &[PropagationTransientId],
    ) -> Vec<PlannedMessageRead> {
        let _dir = match &self.storage_path {
            Some(d) => d,
            None => return Vec::new(),
        };

        requested_ids
            .iter()
            .filter_map(|tid| {
                self.store
                    .get(tid)
                    .filter(|_| self.eligible(tid))
                    .map(|_entry| PlannedMessageRead {
                        transient_id: *tid,
                        path: self.object_paths[tid].clone(),
                    })
            })
            .collect()
    }

    /// Fetch full stored opaque images, including propagation stamps, for the
    /// supplied IDs. Blocking convenience over [`Self::plan_message_reads`],
    /// with the same caller authorization responsibility. Prefer the staged pair
    /// when the node sits behind a shared lock.
    pub fn message_get_request(
        &self,
        requested_ids: &[PropagationTransientId],
    ) -> Vec<(PropagationTransientId, Vec<u8>)> {
        read_planned_messages(&self.plan_message_reads(requested_ids))
    }

    /// Blocking compatibility wrapper: load the peer policy from disk, falling
    /// back to [`OutboundOfferPolicy::unrestricted`] if unavailable, then prepare
    /// an offer. Prefer an authoritative live policy snapshot. The returned
    /// [`SyncOffer`] is local data; the network task encodes the binary `/offer` wire form.
    pub fn prepare_sync_offer(&mut self, peer_hash: [u8; 16]) -> SyncOffer {
        let policy = self
            .load_peer(&peer_hash)
            .as_ref()
            .map(OutboundOfferPolicy::from)
            .unwrap_or_else(|| OutboundOfferPolicy::unrestricted(peer_hash));
        self.prepare_sync_offer_with_policy(&policy)
    }

    /// Capture an owned offer-preparation snapshot while holding the node lock.
    /// The returned value contains no references into the live store.
    pub(crate) fn snapshot_sync_offer_preparation(
        &self,
        policy: &OutboundOfferPolicy,
    ) -> SyncOfferPreparationSnapshot {
        let now = crate::now_f64();
        let candidates = self
            .store
            .entries()
            .filter(|entry| self.eligible(&entry.transient_id))
            .map(|entry| SyncOfferCandidateSnapshot {
                transient_id: entry.transient_id,
                weight: self.store.compute_weight(entry, now),
                size: entry.size,
                stamp_value: entry.stamp_value,
            })
            .collect();
        let mut policy = policy.clone();
        // A policy taken from a live peer already holds its handled set.
        if policy.unhandled_messages.is_none()
            && let Some(stored) = self.load_peer(&policy.peer_hash)
        {
            policy.handled_messages.extend(stored.handled_messages);
        }

        SyncOfferPreparationSnapshot {
            policy,
            generation: self.offer_generation(),
            candidates,
        }
    }

    /// Revalidate and install a prepared offer. A store mutation invalidates
    /// the entire result so weight ordering and limits are recomputed from a
    /// fresh snapshot instead of partially accepting stale work.
    pub(crate) fn install_prepared_sync_offer(
        &mut self,
        prepared: PreparedSyncOffer,
    ) -> InstallPreparedSyncOffer {
        if prepared.generation != self.offer_generation()
            || prepared
                .selected_ids
                .iter()
                .any(|transient_id| !self.contains(transient_id))
        {
            return InstallPreparedSyncOffer::Stale;
        }

        let session = self
            .sync_sessions
            .entry(prepared.policy.peer_hash)
            .or_insert_with(|| SyncSession::new(prepared.policy.peer_hash));
        let offer =
            session.prepare_offer(prepared.selected_ids, prepared.policy.peering_key.clone());
        InstallPreparedSyncOffer::Installed {
            offer,
            generation: prepared.generation,
            terminal_handled_ids: prepared.terminal_handled_ids,
            dropped_unhandled_ids: prepared.dropped_unhandled_ids,
            generation_exhausted: prepared.generation_exhausted,
        }
    }

    /// Prepare one offer from an authoritative peer-policy snapshot.
    ///
    /// Select eligible unhandled messages by ascending weight, filtering stamp
    /// and per-message limits before the cumulative sync cap, as in Python
    /// `LXMPeer.sync`. The session retains the chosen IDs; the network task uses
    /// them to validate responses. [`Self::process_sync_get`] does not perform
    /// that membership check.
    ///
    /// This compatibility wrapper performs blocking peer-file reads and may
    /// persist terminal handled-ID updates. The network task stages this work
    /// outside the node lock.
    pub fn prepare_sync_offer_with_policy(&mut self, policy: &OutboundOfferPolicy) -> SyncOffer {
        loop {
            let snapshot = self.snapshot_sync_offer_preparation(policy);
            let prepared = prepare_sync_offer_snapshot(snapshot);
            match self.install_prepared_sync_offer(prepared) {
                InstallPreparedSyncOffer::Installed {
                    offer,
                    terminal_handled_ids,
                    dropped_unhandled_ids,
                    ..
                } => {
                    // Compatibility wrapper: production uses the staged task
                    // path and exposes this delta to the daemon for off-loop
                    // persistence.
                    if (!terminal_handled_ids.is_empty() || !dropped_unhandled_ids.is_empty())
                        && let Err(error) = self.persist_peer_offer_dispositions(
                            policy,
                            &terminal_handled_ids,
                            &dropped_unhandled_ids,
                        )
                    {
                        tracing::warn!(%error, "failed to persist terminal offer dispositions");
                    }
                    return offer;
                }
                InstallPreparedSyncOffer::Stale => continue,
            }
        }
    }

    /// Local compatibility helper: select offered 32-byte IDs absent from the
    /// index and replace this peer's session. It does not validate a peering key
    /// or apply the network offer-admission policy.
    pub fn process_sync_offer(&mut self, peer_hash: [u8; 16], offer: &SyncOffer) -> SyncGet {
        // process_offer needs &self.store; compute the get before mutating sync_sessions.
        let mut tmp_session = SyncSession::new(peer_hash);
        let result = tmp_session.process_offer(offer, &self.store);
        self.sync_sessions.insert(peer_hash, tmp_session);
        result
    }

    /// Blocking compatibility helper returning full stored images for the valid
    /// 32-byte IDs in `get`. This does not restrict requests to a previous offer;
    /// the caller must validate that membership. The network task in
    /// `propagation_sync` filters responses and constructs the batch wire format.
    pub fn process_sync_get(&mut self, peer_hash: [u8; 16], get: &SyncGet) -> Vec<Vec<u8>> {
        if let Some(session) = self.sync_sessions.get_mut(&peer_hash) {
            session.process_get(get);
        } else {
            let mut session = SyncSession::new(peer_hash);
            session.process_get(get);
            self.sync_sessions.insert(peer_hash, session);
        }

        let wanted: Vec<PropagationTransientId> = get
            .wanted_ids
            .iter()
            .filter_map(|id_bytes| {
                if id_bytes.len() != 32 {
                    return None;
                }
                let mut tid = [0u8; 32];
                tid.copy_from_slice(id_bytes);
                Some(tid)
            })
            .collect();

        read_planned_messages(&self.plan_message_reads(&wanted))
            .into_iter()
            .map(|(_tid, data)| data)
            .collect()
    }

    /// Best-effort blocking bookkeeping for a successful peer transfer. If the
    /// peer loads, add the ID and attempt to save; save errors are ignored.
    /// An existing session's transfer counter increments independently. Use
    /// [`Self::persist_peer_handled`] when the caller needs persistence errors.
    pub fn mark_peer_handled(
        &mut self,
        peer_hash: &[u8; 16],
        transient_id: &PropagationTransientId,
    ) {
        if let Some(mut peer) = self.load_peer(peer_hash) {
            peer.add_handled_message(transient_id);
            let _ = self.save_peer(&peer);
        }

        if let Some(session) = self.sync_sessions.get_mut(peer_hash) {
            session.record_transfer();
        }
    }

    /// Merge peer-handled observations using the authoritative offer policy and
    /// persist the result, returning write errors. This blocks on peer-file I/O.
    /// A volatile node returns success without writing a peer file.
    pub fn persist_peer_handled(
        &self,
        policy: &OutboundOfferPolicy,
        transient_ids: &[PropagationTransientId],
    ) -> std::io::Result<()> {
        self.persist_peer_offer_dispositions(policy, transient_ids, &[])
    }

    /// Like [`Self::persist_peer_handled`], also dropping `dropped_ids` from
    /// the peer's unhandled set without marking them handled.
    pub fn persist_peer_offer_dispositions(
        &self,
        policy: &OutboundOfferPolicy,
        handled_ids: &[PropagationTransientId],
        dropped_ids: &[PropagationTransientId],
    ) -> std::io::Result<()> {
        let mut peer = self
            .load_peer(&policy.peer_hash)
            .unwrap_or_else(|| policy.to_peer());
        policy.apply_to_peer(&mut peer);
        for transient_id in handled_ids {
            peer.add_handled_message(transient_id);
        }
        for transient_id in dropped_ids {
            peer.remove_unhandled_message(transient_id);
        }
        self.save_peer(&peer)
    }

    pub fn complete_sync(&mut self, peer_hash: &[u8; 16]) {
        if let Some(session) = self.sync_sessions.get_mut(peer_hash) {
            session.mark_complete();
        }
        self.remove_session(peer_hash);
    }

    /// One stored peer, read as stored, without the reconciliation and
    /// migration of [`Self::load_peer_state`].
    fn load_peer(&self, peer_hash: &[u8; 16]) -> Option<LxmPeer> {
        #[cfg(feature = "sqlite-store")]
        {
            let dir = self.storage_path.as_ref()?;
            if !dir.join(crate::peer_store::FILE_NAME).exists() {
                return None;
            }
            let loaded = self.open_peer_store()?.ok()?.load().ok()?;
            let mut peer = loaded
                .peers
                .into_iter()
                .find(|peer| peer.destination_hash == *peer_hash)?;
            self.prune_handled_against_store(&mut peer);
            Some(peer)
        }
        #[cfg(not(feature = "sqlite-store"))]
        {
            let _ = peer_hash;
            None
        }
    }

    #[cfg(feature = "sqlite-store")]
    fn decode_peer(&self, data: &[u8]) -> Option<LxmPeer> {
        let (mut peer, legacy) = LxmPeer::decode_stored(data)?;
        self.prune_handled_against_store(&mut peer);
        if legacy {
            // Older records offered every unhandled entry; keep that queue.
            peer.unhandled_messages = self
                .store
                .entries()
                .map(|entry| entry.transient_id)
                .filter(|id| self.eligible(id) && !peer.handled_messages.contains(id))
                .collect();
        }
        Some(peer)
    }

    /// [`Self::load_peer_state`], logging a failure and returning no peers.
    pub fn load_peers(&self) -> Vec<LxmPeer> {
        self.load_peer_state().unwrap_or_else(|error| {
            tracing::warn!(%error, "propagation peers could not be loaded");
            Vec::new()
        })
    }

    /// Load every stored peer. `.peer` files from earlier releases are moved
    /// into `peers.db` first. Message sets are pruned to the store, and store
    /// entries newer than the last complete commit are queued for each peer
    /// again; the store is brought level with the result.
    #[cfg(feature = "sqlite-store")]
    pub fn load_peer_state(&self) -> Result<Vec<LxmPeer>, PeerStoreError> {
        let Some(store) = self.open_peer_store() else {
            return Ok(Vec::new());
        };
        let mut store = store?;
        self.migrate_peer_files(&mut store)?;
        let loaded = store.load()?;
        let mut peers = loaded.peers;
        let mut batch = PeerStoreBatch::new();
        let mut requeued = HashSet::new();
        for peer in &mut peers {
            self.prune_handled_against_store(peer);
            if let Some(saved_at) = loaded.saved_at {
                // Commits are periodic: queue what the store gained since.
                let since = saved_at - PEER_STATE_RECONCILE_MARGIN;
                for entry in self.store.entries() {
                    if entry.stored_at >= since
                        && self.eligible(&entry.transient_id)
                        && !peer.handled_messages.contains(&entry.transient_id)
                        && !peer.unhandled_messages.contains(&entry.transient_id)
                    {
                        peer.add_unhandled_message(&entry.transient_id);
                        requeued.insert(entry.transient_id);
                    }
                }
            }
        }
        for transient_id in loaded.transient_ids {
            if !self.contains(&transient_id) {
                batch.remove_message(transient_id);
            }
        }
        for transient_id in requeued {
            batch.put_message(transient_id, peers.iter());
        }
        batch.complete_at(crate::now_f64());
        store.commit(batch)?;
        Ok(peers)
    }

    #[cfg(not(feature = "sqlite-store"))]
    pub fn load_peer_state(&self) -> Result<Vec<LxmPeer>, crate::peer_store::PeerStoreError> {
        Ok(Vec::new())
    }

    /// Import each decodable `.peer` file, replacing any stored peer of the
    /// same hash (a file is only written by a release older than the store),
    /// then delete the imported files.
    #[cfg(feature = "sqlite-store")]
    fn migrate_peer_files(&self, store: &mut PeerStore) -> Result<(), PeerStoreError> {
        let Some(dir) = self.storage_path.as_ref() else {
            return Ok(());
        };
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Ok(());
        };
        // Only `<hash>.peer` holding that peer: earlier releases wrote no other
        // name, and an operator's copy must not later overwrite newer state.
        let mut peers = Vec::new();
        let mut imported = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "peer")
                && let Ok(data) = std::fs::read(&path)
                && let Some(peer) = self.decode_peer(&data)
                && path.file_stem().and_then(|stem| stem.to_str())
                    == Some(hex_encode(&peer.destination_hash).as_str())
            {
                peers.push(peer);
                imported.push(path);
            }
        }
        if imported.is_empty() {
            return Ok(());
        }
        let mut batch = PeerStoreBatch::new();
        batch.import_peers(&peers);
        store.commit(batch)?;
        for path in &imported {
            if let Err(error) = std::fs::remove_file(path) {
                tracing::warn!(path = %path.display(), %error, "imported peer file not removed");
            }
        }
        tracing::info!(
            peers = imported.len(),
            "moved propagation peers into peers.db"
        );
        Ok(())
    }

    /// Drop handled-message IDs whose store entries no longer exist (Python
    /// `LXMPeer.from_dict` keeps only IDs in `router.propagation_entries`).
    /// Without this the per-peer sets grow with total propagated volume.
    #[cfg(feature = "sqlite-store")]
    fn prune_handled_against_store(&self, peer: &mut LxmPeer) {
        peer.handled_messages.retain(|id| self.contains(id));
        peer.unhandled_messages.retain(|id| self.contains(id));
    }
}

impl std::fmt::Debug for PropagationNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PropagationNode")
            .field("dest_hash", &hex_encode(&self.dest_hash))
            .field("message_count", &self.store.len())
            .field("total_size", &self.store.total_size())
            .field("sessions", &self.sync_sessions.len())
            .field("storage_path", &self.storage_path)
            .finish()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::constants::DeliveryMethod;

    // Real opaque relay fixtures: ID derives from ciphertext, and stamp value is
    // measured from the exact retained blob. Timestamp below is a test arrival
    // clock, never a mutation of the signed message.
    #[derive(Clone)]
    pub(crate) struct OpaqueFixture {
        pub(crate) data: Vec<u8>,
        pub(crate) stamp: [u8; 32],
        pub(crate) value: f64,
        pub(crate) transient_id: Option<[u8; 32]>,
        pub(crate) hash: Option<[u8; 32]>,
        pub(crate) timestamp: f64,
    }
    impl OpaqueFixture {
        pub(crate) fn message_id(&self) -> [u8; 32] {
            self.transient_id.unwrap()
        }
    }
    pub(crate) fn fixture_stamp(data: &[u8], cost: u8) -> ([u8; 32], f64) {
        let id = rns_crypto::sha::full_hash(data);
        let block = crate::stamper::stamp_workblock(
            &id,
            crate::constants::STAMP_WORKBLOCK_EXPAND_ROUNDS_PN_LEGACY,
        );
        // Exact value makes filtering fixtures deterministic (cost zero's public
        // generator shortcut is not a measured stamp strength). A value of zero
        // in either workblock form is never stored.
        for counter in 0..u64::MAX {
            let mut stamp = [0; 32];
            stamp[..8].copy_from_slice(&counter.to_be_bytes());
            let value = crate::stamper::stamp_value(&block, &stamp);
            if value.floor() == f64::from(cost)
                && value > 0.0
                && crate::stamper::stamp_value(&id, &stamp) > 0.0
            {
                return (stamp, value);
            }
        }
        unreachable!()
    }
    pub(crate) fn opaque_message(
        dest: [u8; 16],
        src: [u8; 16],
        title: &str,
        content: &str,
        method: DeliveryMethod,
    ) -> OpaqueFixture {
        let message = crate::message::test_message(dest, src, title, content, method);
        let identity = rns_identity::identity::Identity::new();
        let mut data = dest.to_vec();
        data.extend(identity.encrypt(&message.wire_bytes()[16..], None).unwrap());
        let transient_id = rns_crypto::sha::full_hash(&data);
        let (stamp, value) = fixture_stamp(&data, 0);
        OpaqueFixture {
            data,
            stamp,
            value,
            transient_id: Some(transient_id),
            hash: Some(transient_id),
            timestamp: crate::now_f64(),
        }
    }
    pub(crate) fn make_signed_message(
        dest: [u8; 16],
        src: [u8; 16],
        title: &str,
        content: &str,
    ) -> OpaqueFixture {
        opaque_message(dest, src, title, content, DeliveryMethod::Propagated)
    }
    thread_local! { static FIXTURE_DIRECTORIES: std::cell::RefCell<Vec<tempfile::TempDir>>=const {std::cell::RefCell::new(Vec::new())}; }
    pub(crate) fn durable_test_node(
        config: PropagationNodeConfig,
        dest: [u8; 16],
    ) -> PropagationNode {
        let dir = tempfile::tempdir().unwrap();
        let node = PropagationNode::with_storage(config, dest, dir.path().join("store")).unwrap();
        FIXTURE_DIRECTORIES.with(|dirs| dirs.borrow_mut().push(dir));
        node
    }
    impl PropagationNode {
        pub(crate) fn plan_fixture(
            &mut self,
            fixture: &OpaqueFixture,
        ) -> Option<PropagationStoreWritePlan> {
            let mut plan = self.plan_accept_stamped_propagated_blob(
                &fixture.data,
                &fixture.stamp,
                fixture.value,
            )?;
            plan.entry.stored_at = fixture.timestamp;
            plan.manifest.stored_at = fixture.timestamp;
            plan.path = self
                .storage_path
                .as_ref()
                .map(|root| root.join("objects").join(plan.manifest.filename()));
            Some(plan)
        }
        pub(crate) fn accept_fixture(&mut self, fixture: &OpaqueFixture) -> bool {
            let Some(plan) = self.plan_fixture(fixture) else {
                return false;
            };
            self.persist_reserved(plan)
        }
        pub(crate) fn accept_blob_fixture(&mut self, data: &[u8], cost: u8) -> bool {
            let (stamp, value) = fixture_stamp(data, cost);
            self.accept_stamped_propagated_blob(data, &stamp, value)
        }
    }

    fn tid(byte: u8) -> PropagationTransientId {
        [byte; 32]
    }

    fn insert_offer_entry(
        node: &mut PropagationNode,
        transient_id: PropagationTransientId,
        size: usize,
        stamp_value: f64,
    ) {
        let entry =
            PropagationEntry::new(transient_id, transient_id, [0xDD; 16], size, stamp_value);
        assert!(node.store.insert(entry));
    }

    fn id(byte: u8) -> Vec<u8> {
        vec![byte; 32]
    }

    fn peering_key(local_identity: &[u8; 16], remote_identity: &[u8; 16], cost: f64) -> [u8; 32] {
        let mut peering_id = Vec::with_capacity(32);
        peering_id.extend_from_slice(local_identity);
        peering_id.extend_from_slice(remote_identity);
        crate::stamper::generate_stamp(
            &peering_id,
            cost,
            crate::constants::STAMP_WORKBLOCK_EXPAND_ROUNDS_PEERING_LEGACY,
            &crate::stamper::StampControl::default(),
        )
        .unwrap()
        .unwrap()
        .0
    }

    fn offer_ctx<'a>(
        peer_hash: [u8; 16],
        identity_known: bool,
        is_throttled: bool,
        access_allowed: bool,
        local_identity_hash: Option<&'a [u8; 16]>,
        remote_identity_hash: Option<&'a [u8; 16]>,
    ) -> OfferRequestContext<'a> {
        OfferRequestContext {
            peer_hash,
            identity_known,
            is_throttled,
            access_allowed,
            local_identity_hash,
            remote_identity_hash,
        }
    }

    #[test]
    fn test_new_propagation_node() {
        let config = PropagationNodeConfig::default();
        assert_eq!(config.max_message_size, 1_000_000);
        let node = PropagationNode::new(config, [0xAA; 16]);
        assert_eq!(node.message_count(), 0);
        assert_eq!(node.total_size(), 0);
        assert_eq!(node.dest_hash, [0xAA; 16]);
    }

    #[test]
    fn test_accept_message() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "content");
        assert!(msg.hash.is_some());
        assert!(node.accept_fixture(&msg));
        assert_eq!(node.message_count(), 1);
    }

    #[test]
    fn store_write_reservation_blocks_duplicates_until_durable_commit() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "reserved");
        let plan = node.plan_fixture(&msg).expect("first reservation");
        assert_eq!(node.message_count(), 0, "reservation is not served state");
        assert!(node.plan_fixture(&msg).is_none());

        let persisted = plan.persist().unwrap();
        assert!(node.commit_store_write(persisted));
        assert_eq!(node.message_count(), 1);
    }

    #[test]
    fn failed_store_write_is_not_inserted_and_releases_reservation() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let message =
            make_signed_message([0xBB; 16], [0xCC; 16], "write failure", "preserve retry");
        let plan = node.plan_fixture(&message).unwrap();
        let id = plan.transient_id();
        let size = plan.size();
        let objects = node.storage_path.as_ref().unwrap().join("objects");
        let saved = objects.with_extension("temporarily-unavailable");
        std::fs::rename(&objects, &saved).unwrap();
        std::fs::write(&objects, b"temporary non-directory").unwrap();
        assert!(plan.persist().is_err());
        node.abort_store_write(&id, size);
        assert_eq!(node.message_count(), 0);
        std::fs::remove_file(&objects).unwrap();
        std::fs::rename(&saved, &objects).unwrap();
        assert!(node.accept_fixture(&message));
        assert_eq!(node.message_count(), 1);
    }

    #[test]
    fn hosted_node_applies_ignored_destination_policy() {
        let destination = [0x44; 16];
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("store");
        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            legacy.clone(),
        )
        .unwrap();
        node.ignore_destination(destination);
        assert!(node.is_destination_ignored(&destination));

        let mut blob = destination.to_vec();
        blob.extend_from_slice(&[0x5E; LXMF_OVERHEAD]);
        assert!(!node.accept_blob_fixture(&blob, 0));
        assert_eq!(node.message_count(), 0);
        assert!(node.pending_write_ids.is_empty());
        assert_eq!(node.pending_write_bytes, 0);
        assert_eq!(
            std::fs::read_dir(node.storage_path.as_ref().unwrap().join("objects"))
                .unwrap()
                .count(),
            0,
            "ignored admissions must publish neither objects nor active indexes"
        );

        drop(node);
        let mut node =
            PropagationNode::with_storage(PropagationNodeConfig::default(), [0xAA; 16], legacy)
                .unwrap();
        assert_eq!(node.message_count(), 0, "rejected deposits cannot reappear");
        node.ignore_destination(destination);

        node.unignore_destination(&destination);
        assert!(node.accept_blob_fixture(&blob, 0));
    }

    #[test]
    fn pending_store_write_retains_its_admitted_destination_policy() {
        let destination = [0x44; 16];
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("store");
        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            legacy.clone(),
        )
        .unwrap();
        let message = make_signed_message(destination, [0xCC; 16], "", "admitted");
        let id = message.transient_id.unwrap();
        let plan = node.plan_fixture(&message).unwrap();

        node.ignore_destination(destination);
        let persisted = plan.persist().unwrap();
        assert!(node.commit_store_write(persisted));
        assert_eq!(node.message_count(), 1);
        assert_eq!(node.total_size(), message.data.len() + 32);
        assert_eq!(node.message_get_request(&[id]).len(), 1);

        let mut duplicate = message.data.clone();
        duplicate.extend_from_slice(&message.stamp);
        let blob = ValidatedOpaquePropagationBlob::validate(duplicate.into(), 0.0).unwrap();
        let PropagationAdmission::CommittedDuplicate(check) = node.plan_opaque_admission(blob)
        else {
            panic!("previous admission retains duplicate acknowledgement authority");
        };
        check.verify().unwrap();
        let later = make_signed_message(destination, [0xCC; 16], "", "ignored");
        assert!(node.plan_fixture(&later).is_none());

        drop(node);
        let mut node =
            PropagationNode::with_storage(PropagationNodeConfig::default(), [0xAA; 16], legacy)
                .unwrap();
        node.ignore_destination(destination);
        assert_eq!(node.message_count(), 1);
        assert_eq!(node.total_size(), message.data.len() + 32);
        assert_eq!(node.message_get_request(&[id]).len(), 1);
    }

    #[test]
    fn unhandled_count_covers_only_queued_ids_still_in_the_store() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "content");
        let transient_id = msg.transient_id.or(msg.hash).unwrap();
        assert!(node.accept_fixture(&msg));

        let mut unhandled = HashSet::new();
        assert_eq!(node.unhandled_message_count(&unhandled), 0);
        unhandled.insert(transient_id);
        unhandled.insert(tid(0x77));
        assert_eq!(node.unhandled_message_count(&unhandled), 1);
    }

    #[test]
    fn test_reject_duplicate() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "duplicate");
        assert!(node.accept_fixture(&msg));
        assert!(!node.accept_fixture(&msg));
        assert_eq!(node.message_count(), 1);
    }

    #[test]
    fn test_reject_no_hash() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        assert!(!node.accept_stamped_propagated_blob(&[0; 16], &[0; 32], 0.0));
        assert_eq!(node.message_count(), 0);
    }

    #[test]
    fn test_store_over_limit_still_admits() {
        let config = PropagationNodeConfig {
            max_storage: 1,
            ..Default::default()
        };
        let mut node = durable_test_node(config, [0xAA; 16]);

        let msg1 = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "msg1");
        assert!(node.accept_fixture(&msg1));

        let msg2 = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "msg2");
        assert!(node.accept_fixture(&msg2));
        assert_eq!(node.message_count(), 2);
    }

    #[test]
    fn test_create_offer() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let msg1 = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "msg1");
        let msg2 = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "msg2");
        node.accept_fixture(&msg1);
        node.accept_fixture(&msg2);

        let offer = node.create_offer([0xFF; 16], None);
        assert_eq!(offer.len(), 2);
    }

    #[test]
    fn test_create_offer_filtered() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);

        let msg1 = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "msg1");
        let msg2 = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "msg2");

        let tid1 = msg1.transient_id.unwrap();
        node.accept_fixture(&msg1);
        node.accept_fixture(&msg2);

        let all = node.create_offer([0xFF; 16], None);
        assert_eq!(all.len(), 2);

        let mut handled = HashSet::new();
        handled.insert(tid1);

        let filtered = node.create_offer_filtered(&handled);
        assert_eq!(filtered.len(), 1);
    }

    #[test]
    fn authoritative_offer_policy_combines_all_filters_and_real_key() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        insert_offer_entry(&mut node, tid(0x01), 100, 20.0); // handled
        insert_offer_entry(&mut node, tid(0x02), 100, 12.0); // low stamp
        insert_offer_entry(&mut node, tid(0x03), 100, 13.0); // accepted
        insert_offer_entry(&mut node, tid(0x04), 985, 20.0); // 1001 B with overhead
        insert_offer_entry(&mut node, tid(0x05), 984, 13.0); // exact 1000 B

        let mut policy = OutboundOfferPolicy::unrestricted([0xBB; 16]);
        policy.handled_messages.insert(tid(0x01));
        policy.minimum_stamp_cost = 13.0;
        policy.propagation_transfer_limit = Some(1.0);
        policy.propagation_sync_limit = Some(10.0);
        policy.peering_key = vec![0x77; 32];

        let offer = node.prepare_sync_offer_with_policy(&policy);

        assert_eq!(offer.peering_key, vec![0x77; 32]);
        assert_eq!(
            offer.transient_ids,
            vec![tid(0x03).to_vec(), tid(0x05).to_vec()]
        );
        assert_eq!(
            node.get_session(&policy.peer_hash).unwrap().offered_ids,
            vec![tid(0x03), tid(0x05)]
        );
    }

    #[test]
    fn offer_cumulative_limit_is_decimal_and_excludes_exact_boundary() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        insert_offer_entry(&mut node, tid(0x01), 50, 0.0);
        insert_offer_entry(&mut node, tid(0x02), 50, 0.0);
        let mut policy = OutboundOfferPolicy::unrestricted([0xBB; 16]);
        // 24 initial + (50 + 16) + (50 + 16) = 156 bytes. The second
        // candidate is excluded because upstream uses next_size >= limit.
        policy.propagation_sync_limit = Some(0.156);

        let offer = node.prepare_sync_offer_with_policy(&policy);

        assert_eq!(offer.transient_ids, vec![tid(0x01).to_vec()]);
    }

    #[test]
    fn prepared_offer_distinguishes_terminal_filters_from_cumulative_deferral() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        insert_offer_entry(&mut node, tid(0x01), 10, 9.0); // low stamp: dropped, not handled
        insert_offer_entry(&mut node, tid(0x02), 100, 20.0); // selected
        insert_offer_entry(&mut node, tid(0x03), 100, 20.0); // cumulative deferred
        insert_offer_entry(&mut node, tid(0x04), 1000, 20.0); // terminal oversize
        let mut policy = OutboundOfferPolicy::unrestricted([0xBB; 16]);
        policy.minimum_stamp_cost = 10.0;
        policy.propagation_transfer_limit = Some(0.5);
        policy.propagation_sync_limit = Some(0.2);

        let prepared = prepare_sync_offer_snapshot(node.snapshot_sync_offer_preparation(&policy));

        assert_eq!(prepared.selected_ids, vec![tid(0x02)]);
        assert_eq!(prepared.terminal_handled_ids, vec![tid(0x04)]);
        assert_eq!(prepared.dropped_unhandled_ids, vec![tid(0x01)]);
        assert!(
            !prepared.generation_exhausted,
            "cumulative-only skips must stay pending for another batch"
        );
    }

    #[test]
    fn all_cumulatively_deferred_candidates_exhaust_unchanged_generation() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        insert_offer_entry(&mut node, tid(0x01), 50, 20.0);
        insert_offer_entry(&mut node, tid(0x02), 50, 20.0);
        let mut policy = OutboundOfferPolicy::unrestricted([0xBB; 16]);
        // Initial overhead (24) + either transfer (50 + 16) exceeds this
        // generation's peer policy, so a reconnect cannot make progress.
        policy.propagation_sync_limit = Some(0.05);

        let prepared = prepare_sync_offer_snapshot(node.snapshot_sync_offer_preparation(&policy));

        assert!(prepared.selected_ids.is_empty());
        assert!(prepared.terminal_handled_ids.is_empty());
        assert!(
            prepared.generation_exhausted,
            "zero-progress cumulative deferral must not hot-loop the same generation"
        );
    }

    #[test]
    fn prepared_offer_revalidates_store_generation_before_install() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let mut first = vec![0x11; LXMF_OVERHEAD + 1];
        first[0] = 0x01;
        assert!(node.accept_blob_fixture(&first, 0));
        let policy = OutboundOfferPolicy::unrestricted([0xBB; 16]);
        let snapshot = node.snapshot_sync_offer_preparation(&policy);

        let mut second = vec![0x22; LXMF_OVERHEAD + 1];
        second[0] = 0x02;
        assert!(node.accept_blob_fixture(&second, 0));
        let prepared = prepare_sync_offer_snapshot(snapshot);

        assert!(matches!(
            node.install_prepared_sync_offer(prepared),
            InstallPreparedSyncOffer::Stale
        ));
    }

    #[test]
    fn passed_and_persisted_handled_sets_are_unioned() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);
        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();
        insert_offer_entry(&mut node, tid(0x01), 50, 0.0);
        insert_offer_entry(&mut node, tid(0x02), 50, 0.0);
        insert_offer_entry(&mut node, tid(0x03), 50, 0.0);

        let mut persisted = LxmPeer::new([0xBB; 16]);
        persisted.add_handled_message(&tid(0x01));
        node.save_peer(&persisted).unwrap();
        let mut policy = OutboundOfferPolicy::unrestricted([0xBB; 16]);
        policy.handled_messages.insert(tid(0x02));

        let offer = node.prepare_sync_offer_with_policy(&policy);
        assert_eq!(offer.transient_ids, vec![tid(0x03).to_vec()]);

        node.delete_peer(&[0xBB; 16]).unwrap();
        assert!(node.load_peers().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_propagation_disk_persistence() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);

        {
            let mut node = PropagationNode::with_storage(
                PropagationNodeConfig::default(),
                [0xAA; 16],
                dir.clone(),
            )
            .unwrap();

            let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "persistent content");
            assert!(node.accept_fixture(&msg));
            assert_eq!(node.message_count(), 1);
        }

        // Fresh node reloads from disk.
        {
            let node = PropagationNode::with_storage(
                PropagationNodeConfig::default(),
                [0xAA; 16],
                dir.clone(),
            )
            .unwrap();
            assert_eq!(node.message_count(), 1);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_disk_load_ignores_pre_fix_16_byte_transient_id_filenames() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("store");
        std::fs::create_dir(&legacy).unwrap();
        let path = legacy.join("aabbccddaabbccddaabbccddaabbccdd_1234567890_0");
        let evidence = vec![0xCC; 80];
        std::fs::write(&path, &evidence).unwrap();
        let error =
            PropagationNode::with_storage(PropagationNodeConfig::default(), [0xAA; 16], legacy)
                .unwrap_err();
        assert!(error.to_string().contains("MigrationRequired"));
        assert_eq!(std::fs::read(path).unwrap(), evidence);
    }

    /// T0-1: `/get` ownership gating — a client may only list, download, and
    /// purge messages addressed to itself (Python LXMRouter.py/1479).
    #[test]
    fn test_get_request_ownership_gating() {
        use rmpv::Value;

        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);
        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let client_a = [0xCC; 16];
        let client_b = [0xDD; 16];
        let msg_a = make_signed_message(client_a, [0xBB; 16], "Test", "for A");
        let msg_b = make_signed_message(client_b, [0xBB; 16], "Test", "for B");
        assert!(node.accept_fixture(&msg_a));
        assert!(node.accept_fixture(&msg_b));

        let tid_a = node.store.entries_for_destination(&client_a)[0].transient_id;
        let tid_b = node.store.entries_for_destination(&client_b)[0].transient_id;

        let encode_req = |wants: Option<&[[u8; 32]]>, haves: Option<&[[u8; 32]]>| -> Vec<u8> {
            let to_val = |ids: Option<&[[u8; 32]]>| match ids {
                Some(list) => {
                    Value::Array(list.iter().map(|t| Value::Binary(t.to_vec())).collect())
                }
                None => Value::Nil,
            };
            crate::encode_value(&Value::Array(vec![to_val(wants), to_val(haves)]))
        };
        let decode_msgs = |resp: &[u8]| -> usize {
            match rmpv::decode::read_value(&mut &resp[..]).unwrap() {
                Value::Array(items) => items.len(),
                _ => panic!("expected array response"),
            }
        };

        // A requesting B's message gets nothing.
        let resp = node
            .handle_get_request(&encode_req(Some(&[tid_b]), Some(&[])), &client_a)
            .into_response();
        assert_eq!(decode_msgs(&resp), 0);
        assert!(node.store.get(&tid_b).is_some());

        // A's haves cannot purge B's entry (Phase 3).
        node.handle_get_request(&encode_req(None, Some(&[tid_b])), &client_a)
            .into_response();
        assert!(
            node.store.get(&tid_b).is_some(),
            "foreign purge must be ignored"
        );
        assert!(
            node.object_paths[&tid_b].exists(),
            "B's file must survive A's purge attempt"
        );

        // A can still fetch its own message...
        let resp = node
            .handle_get_request(&encode_req(Some(&[tid_a]), Some(&[])), &client_a)
            .into_response();
        assert_eq!(decode_msgs(&resp), 1);

        // ...and purge it.
        node.handle_get_request(&encode_req(None, Some(&[tid_a])), &client_a)
            .into_response();
        assert!(!node.contains(&tid_a), "own purge must work");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// T1-15: one unreadable file in the messagestore must not abort the
    /// whole store load — it is quarantined (renamed `.corrupt`) and the
    /// remaining entries load.
    #[cfg(unix)]
    #[test]
    fn test_disk_load_preserves_unreadable_evidence_and_blocks_hosting() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("store");
        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            path.clone(),
        )
        .unwrap();
        let good = make_signed_message([0xCC; 16], [0xBB; 16], "healthy", "retained");
        let bad = make_signed_message([0xDD; 16], [0xBB; 16], "unreadable", "evidence");
        assert!(node.accept_fixture(&good));
        assert!(node.accept_fixture(&bad));
        let good_path = node.object_paths[&good.message_id()].clone();
        let bad_path = node.object_paths[&bad.message_id()].clone();
        let good_bytes = std::fs::read(&good_path).unwrap();
        let bad_bytes = std::fs::read(&bad_path).unwrap();
        drop(node);
        std::fs::set_permissions(&bad_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let result = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            path.clone(),
        );
        std::fs::set_permissions(&bad_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            result.is_err(),
            "authoritative committed corruption must block hosting"
        );
        assert_eq!(std::fs::read(good_path).unwrap(), good_bytes);
        assert_eq!(std::fs::read(bad_path).unwrap(), bad_bytes);
        assert_eq!(
            PropagationNode::with_storage(PropagationNodeConfig::default(), [0xAA; 16], path)
                .unwrap()
                .message_count(),
            2
        );
    }

    #[test]
    fn test_tick_culls_expired() {
        let config = PropagationNodeConfig {
            max_message_age: 1,
            ..Default::default()
        };
        let mut node = durable_test_node(config, [0xAA; 16]);

        let mut msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "will expire");
        msg.timestamp = 1000.0;
        node.accept_fixture(&msg);
        assert_eq!(node.message_count(), 1);

        node.tick();
        assert_eq!(node.message_count(), 0);
    }

    /// A culled message is still in the processed set, so it is not stored again.
    #[test]
    fn test_culled_message_is_not_readmitted() {
        let config = PropagationNodeConfig {
            max_message_age: 1,
            ..Default::default()
        };
        let mut node = durable_test_node(config, [0xAA; 16]);

        let mut msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "cull then redeliver");
        msg.timestamp = 1000.0;
        assert!(node.accept_fixture(&msg), "first accept");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        node.tick();
        assert_eq!(node.message_count(), 0, "culled by tick");

        assert!(!node.accept_fixture(&msg), "culled message filtered");
        assert_eq!(node.message_count(), 0);
    }

    /// The storage limit is enforced by culling the heaviest entries, not at admission.
    #[test]
    fn test_cull_trims_store_to_limit() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        for body in ["first", "second", "third"] {
            let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", body);
            assert!(node.accept_fixture(&msg));
        }
        let largest = node.store.entries().map(|e| e.size).max().unwrap();
        node.config.max_storage = node.total_size() - 1;
        node.tick();
        assert_eq!(node.message_count(), 2);
        assert!(node.total_size() <= node.config.max_storage);
        assert!(node.total_size() + largest > node.config.max_storage);
    }

    #[test]
    fn test_tick_enforces_weight_cap() {
        let mut node = durable_test_node(
            PropagationNodeConfig {
                max_storage: 1,
                ..PropagationNodeConfig::default()
            },
            [0xAA; 16],
        );
        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "weight-cull");
        assert!(
            node.accept_fixture(&msg),
            "ingest cap checks size before insert, first message is admitted"
        );
        assert_eq!(node.message_count(), 1);
        node.tick();
        assert_eq!(
            node.message_count(),
            0,
            "tick must cull the store down to the weight cap"
        );
    }

    #[test]
    fn test_peer_persistence() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);

        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        // Load-time prune (Python LXMPeer.from_dict parity): a handled ID
        // backed by a live store entry survives; one whose message is gone
        // from the store is dropped.
        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "peer-persist");
        assert!(node.accept_fixture(&msg));
        let live_id = node.create_offer_filtered(&HashSet::new())[0];

        let mut peer = LxmPeer::new([0xBB; 16]);
        peer.add_handled_message(&live_id);
        peer.add_handled_message(&tid(0xCC));
        node.save_peer(&peer).unwrap();

        drop(node);
        let node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let loaded_peers = node.load_peers();
        assert_eq!(loaded_peers.len(), 1);
        assert!(loaded_peers[0].has_handled(&live_id));
        assert!(
            !loaded_peers[0].has_handled(&tid(0xCC)),
            "handled ID without a store entry must be pruned at load"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_peer_persistence_multiple() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);

        let node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let mut peer1 = LxmPeer::new([0xBB; 16]);
        peer1.add_handled_message(&tid(0x11));
        node.save_peer(&peer1).unwrap();

        let mut peer2 = LxmPeer::new([0xDD; 16]);
        peer2.add_handled_message(&tid(0x22));
        peer2.add_handled_message(&tid(0x33));
        node.save_peer(&peer2).unwrap();

        let loaded = node.load_peers();
        assert_eq!(loaded.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_no_persistence_without_storage_path() {
        let node = PropagationNode::new(PropagationNodeConfig::default(), [0xAA; 16]);

        let peer = LxmPeer::new([0xBB; 16]);
        node.save_peer(&peer).unwrap();

        let loaded = node.load_peers();
        assert!(loaded.is_empty());
    }

    #[test]
    fn test_disk_cleanup_on_cull() {
        let mut node = durable_test_node(
            PropagationNodeConfig {
                max_message_age: 1,
                ..Default::default()
            },
            [0xAA; 16],
        );
        let mut message = make_signed_message([0xBB; 16], [0xCC; 16], "cull", "cleanup");
        message.timestamp = 1000.;
        assert!(node.accept_fixture(&message));
        let id = message.message_id();
        let object = node.object_paths[&id].clone();
        assert!(object.exists());
        assert!(crate::propagation_store_v2::manifest_path(&object).exists());
        node.tick();
        assert_eq!(node.message_count(), 0);
        assert!(!object.exists());
        assert!(!crate::propagation_store_v2::manifest_path(&object).exists());
    }

    #[test]
    fn test_sync_session_management() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let peer_hash = [0xBB; 16];

        assert!(node.get_session(&peer_hash).is_none());

        let session = node.start_session(peer_hash);
        assert_eq!(session.peer_hash, peer_hash);

        assert!(node.get_session(&peer_hash).is_some());

        node.remove_session(&peer_hash);
        assert!(node.get_session(&peer_hash).is_none());
    }

    #[test]
    fn test_offer_request_returns_missing() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);

        let msg1 = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "msg1");
        let msg2 = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "msg2");
        let msg3 = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "msg3");

        let tid1 = msg1.transient_id.unwrap();
        let tid2 = msg2.transient_id.unwrap();
        let tid3 = msg3.transient_id.unwrap();

        node.accept_fixture(&msg1);
        node.accept_fixture(&msg2);
        node.accept_fixture(&msg3);

        let peer_has = [tid1, tid2];
        let missing = node.offer_request([0xDD; 16], &peer_has);

        assert_eq!(missing.len(), 1);
        assert!(missing.contains(&tid3));
    }

    #[test]
    fn test_offer_request_peer_has_nothing() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);

        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "content");
        node.accept_fixture(&msg);

        let missing = node.offer_request([0xDD; 16], &[]);
        assert_eq!(missing.len(), 1);
    }

    #[test]
    fn test_offer_request_peer_has_everything() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);

        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "content");
        let tid = msg.transient_id.unwrap();
        node.accept_fixture(&msg);

        let missing = node.offer_request([0xDD; 16], &[tid]);
        assert!(missing.is_empty());
    }

    #[test]
    fn test_message_get_request_with_storage() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);

        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "get request content");
        let tid = msg.transient_id.unwrap();
        node.accept_fixture(&msg);

        let results = node.message_get_request(&[tid]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, tid);
        assert!(!results[0].1.is_empty());

        let mut expected = msg.data.clone();
        expected.extend_from_slice(&msg.stamp);
        assert_eq!(results[0].1, expected);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_message_get_request_unknown_id() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);

        let node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let results = node.message_get_request(&[tid(0xFF)]);
        assert!(results.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_message_get_request_no_storage() {
        let node = PropagationNode::new(PropagationNodeConfig::default(), [0xAA; 16]);

        let results = node.message_get_request(&[tid(0xFF)]);
        assert!(results.is_empty());
    }

    #[test]
    fn test_prepare_sync_offer() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);

        let msg1 = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "sync1");
        let msg2 = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "sync2");
        node.accept_fixture(&msg1);
        node.accept_fixture(&msg2);

        let peer_hash = [0xDD; 16];
        let offer = node.prepare_sync_offer(peer_hash);

        assert_eq!(offer.transient_ids.len(), 2);
        assert!(node.get_session(&peer_hash).is_some());
    }

    #[test]
    fn test_process_sync_offer_and_get() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);

        let msg1 = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "has_this");
        let tid1 = msg1.transient_id.unwrap();
        node.accept_fixture(&msg1);

        let peer_hash = [0xDD; 16];
        let tid2 = tid(0xEE);
        let offer = crate::sync::SyncOffer {
            peering_key: Vec::new(),
            transient_ids: vec![tid1.to_vec(), tid2.to_vec()],
        };

        let get = node.process_sync_offer(peer_hash, &offer);
        assert_eq!(get.wanted_ids.len(), 1);
        assert_eq!(get.wanted_ids[0], tid2.to_vec());
    }

    #[test]
    fn test_sync_lifecycle_complete() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let peer_hash = [0xDD; 16];

        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "lifecycle");
        node.accept_fixture(&msg);

        let _offer = node.prepare_sync_offer(peer_hash);
        assert!(node.get_session(&peer_hash).is_some());

        node.complete_sync(&peer_hash);
        assert!(node.get_session(&peer_hash).is_none());
    }

    #[test]
    fn test_process_sync_get_with_storage() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);

        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "sync get content");
        let tid = msg.transient_id.unwrap();
        node.accept_fixture(&msg);

        let get = crate::sync::SyncGet {
            wanted_ids: vec![tid.to_vec()],
        };
        let peer_hash = [0xDD; 16];
        let messages = node.process_sync_get(peer_hash, &get);

        assert_eq!(messages.len(), 1);
        assert!(!messages[0].is_empty());

        let mut expected = msg.data.clone();
        expected.extend_from_slice(&msg.stamp);
        assert_eq!(messages[0], expected);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_encode_offer_response_roundtrip() {
        let encoded = PropagationNode::encode_offer_response(&OfferResponse::WantAll);
        let parsed = OfferResponse::from_msgpack(&encoded);
        assert_eq!(parsed, OfferResponse::WantAll);

        let encoded = PropagationNode::encode_offer_response(&OfferResponse::HaveAll);
        let parsed = OfferResponse::from_msgpack(&encoded);
        assert_eq!(parsed, OfferResponse::HaveAll);

        let encoded = PropagationNode::encode_offer_response(&OfferResponse::ErrorNoIdentity);
        let parsed = OfferResponse::from_msgpack(&encoded);
        assert_eq!(parsed, OfferResponse::ErrorNoIdentity);

        let encoded = PropagationNode::encode_offer_response(&OfferResponse::ErrorThrottled);
        let parsed = OfferResponse::from_msgpack(&encoded);
        assert_eq!(parsed, OfferResponse::ErrorThrottled);

        let ids = vec![id(0xAA), id(0xBB)];
        let encoded = PropagationNode::encode_offer_response(&OfferResponse::WantSome(ids.clone()));
        let parsed = OfferResponse::from_msgpack(&encoded);
        match parsed {
            OfferResponse::WantSome(parsed_ids) => {
                assert_eq!(parsed_ids, ids);
            }
            _ => panic!("expected WantSome"),
        }
    }

    #[test]
    fn test_handle_offer_request_valid() {
        let cost = 8.0;
        let local_identity = [0xAA; 16];
        let remote_identity = [0xBB; 16];
        let config = PropagationNodeConfig {
            peering_cost: cost,
            ..Default::default()
        };
        let mut node = durable_test_node(config, [0xCC; 16]);
        let key = peering_key(&local_identity, &remote_identity, cost);

        use rmpv::Value;
        let offer = Value::Array(vec![
            Value::Binary(key.to_vec()),
            Value::Array(vec![Value::Binary(id(0x11)), Value::Binary(id(0x22))]),
        ]);
        let mut buf = Vec::new();
        rmpv::encode::write_value(&mut buf, &offer).unwrap();

        let response_bytes = node.handle_offer_request(
            &buf,
            offer_ctx(
                [0xDD; 16],
                true,
                false,
                true,
                Some(&local_identity),
                Some(&remote_identity),
            ),
        );
        let response = OfferResponse::from_msgpack(&response_bytes);
        assert_eq!(response, OfferResponse::WantAll);
    }

    #[test]
    fn test_offer_evaluation_uses_preflight_candidate_identity() {
        let cost = 8.0;
        let local_identity = [0xAA; 16];
        let remote_identity = [0xBB; 16];
        let config = PropagationNodeConfig {
            peering_cost: cost,
            ..Default::default()
        };
        let node = durable_test_node(config, [0xCC; 16]);
        let mut admission = crate::propagation_admission::PnInboundAdmission::default();
        let candidate = admission
            .preflight_offer([0xDD; 16], Some(remote_identity), std::time::Duration::ZERO)
            .unwrap();
        let key = peering_key(&local_identity, &remote_identity, cost);
        let request = crate::encode_value(&rmpv::Value::Array(vec![
            rmpv::Value::Binary(key.to_vec()),
            rmpv::Value::Array(vec![rmpv::Value::Binary(id(0x11))]),
        ]));

        assert_eq!(
            node.evaluate_offer_request(&request, &local_identity, &candidate),
            Ok(PnOfferEvaluation::WantAll)
        );
    }

    #[test]
    fn test_handle_offer_request_rejects_empty_peering_key_when_cost_required() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let local_identity = [0xAA; 16];
        let remote_identity = [0xBB; 16];

        use rmpv::Value;
        let offer = Value::Array(vec![
            Value::Binary(vec![]),
            Value::Array(vec![Value::Binary(id(0x11))]),
        ]);
        let mut buf = Vec::new();
        rmpv::encode::write_value(&mut buf, &offer).unwrap();

        let response_bytes = node.handle_offer_request(
            &buf,
            offer_ctx(
                [0xDD; 16],
                true,
                false,
                true,
                Some(&local_identity),
                Some(&remote_identity),
            ),
        );
        let response = OfferResponse::from_msgpack(&response_bytes);
        assert_eq!(response, OfferResponse::ErrorInvalidKey);
    }

    #[test]
    fn test_handle_offer_request_rejects_wrong_peering_identity_order() {
        let cost = 8.0;
        let local_identity = [0xAA; 16];
        let remote_identity = [0xBB; 16];
        let config = PropagationNodeConfig {
            peering_cost: cost,
            ..Default::default()
        };
        let mut node = durable_test_node(config, [0xCC; 16]);
        // A cost-8 stamp for the reverse order can also satisfy the forward
        // order by chance. Select a deterministic witness for the distinction
        // this regression asserts, and verify both preconditions explicitly.
        let rounds = crate::constants::STAMP_WORKBLOCK_EXPAND_ROUNDS_PEERING_LEGACY;
        let reverse = crate::stamper::stamp_workblock(
            &[remote_identity.as_slice(), local_identity.as_slice()].concat(),
            rounds,
        );
        let forward = crate::stamper::stamp_workblock(
            &[local_identity.as_slice(), remote_identity.as_slice()].concat(),
            rounds,
        );
        let key = (0u64..1_000_000)
            .find_map(|counter| {
                let mut candidate = [0u8; 32];
                candidate[..8].copy_from_slice(&counter.to_le_bytes());
                (crate::stamper::stamp_valid(&candidate, cost, &reverse)
                    && !crate::stamper::stamp_valid(&candidate, cost, &forward))
                .then_some(candidate)
            })
            .expect("reverse-only deterministic peering stamp");
        assert!(crate::stamper::stamp_valid(&key, cost, &reverse));
        assert!(!crate::stamper::stamp_valid(&key, cost, &forward));

        use rmpv::Value;
        let offer = Value::Array(vec![
            Value::Binary(key.to_vec()),
            Value::Array(vec![Value::Binary(id(0x11))]),
        ]);
        let mut buf = Vec::new();
        rmpv::encode::write_value(&mut buf, &offer).unwrap();

        let response_bytes = node.handle_offer_request(
            &buf,
            offer_ctx(
                [0xDD; 16],
                true,
                false,
                true,
                Some(&local_identity),
                Some(&remote_identity),
            ),
        );
        let response = OfferResponse::from_msgpack(&response_bytes);
        assert_eq!(response, OfferResponse::ErrorInvalidKey);
    }

    #[test]
    fn test_handle_offer_request_no_identity() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);

        use rmpv::Value;
        let offer = Value::Array(vec![Value::Binary(vec![]), Value::Array(vec![])]);
        let mut buf = Vec::new();
        rmpv::encode::write_value(&mut buf, &offer).unwrap();

        let response_bytes =
            node.handle_offer_request(&buf, offer_ctx([0xBB; 16], false, false, true, None, None));
        let response = OfferResponse::from_msgpack(&response_bytes);
        assert_eq!(response, OfferResponse::ErrorNoIdentity);
    }

    #[test]
    fn test_handle_offer_request_invalid_data() {
        let mut node = durable_test_node(
            PropagationNodeConfig {
                peering_cost: 0.0,
                ..Default::default()
            },
            [0xAA; 16],
        );
        let local_identity = [0xAA; 16];
        let remote_identity = [0xBB; 16];

        let response_bytes = node.handle_offer_request(
            &[0xFF, 0xFF],
            offer_ctx(
                [0xBB; 16],
                true,
                false,
                true,
                Some(&local_identity),
                Some(&remote_identity),
            ),
        );
        let response = OfferResponse::from_msgpack(&response_bytes);
        assert_eq!(response, OfferResponse::ErrorInvalidData);

        let valid_request = crate::encode_value(&rmpv::Value::Array(vec![
            rmpv::Value::Binary(vec![]),
            rmpv::Value::Array(vec![rmpv::Value::Binary(id(0x11))]),
        ]));
        let response_bytes = node.handle_offer_request(
            &valid_request,
            offer_ctx(
                [0xBB; 16],
                true,
                false,
                true,
                Some(&local_identity),
                Some(&remote_identity),
            ),
        );
        let response = OfferResponse::from_msgpack(&response_bytes);
        assert_eq!(response, OfferResponse::WantAll);

        // LXMRouter.offer_request has no per-peer offer rate gate.
        let again = node.handle_offer_request(
            &valid_request,
            offer_ctx(
                [0xBB; 16],
                true,
                false,
                true,
                Some(&local_identity),
                Some(&remote_identity),
            ),
        );
        assert_eq!(OfferResponse::from_msgpack(&again), OfferResponse::WantAll);
    }

    /// `count` stored entries for `client`, with store-length object paths
    /// and no files: planning never touches them.
    fn insert_client_entries(
        node: &mut PropagationNode,
        client: [u8; 16],
        count: usize,
    ) -> Vec<PropagationTransientId> {
        (0..count as u64)
            .map(|i| {
                let tid = rns_crypto::sha::full_hash(&i.to_be_bytes());
                let entry = PropagationEntry::new_stamped(tid, tid, client, 200, 1.0);
                assert!(node.store.insert(entry));
                node.object_paths.insert(
                    tid,
                    PathBuf::from(format!(
                        "/var/lib/lxmd/storage/lxmf/messagestore.v2/objects/{}.active",
                        hex::encode(tid)
                    )),
                );
                tid
            })
            .collect()
    }

    #[test]
    fn a_get_plans_every_stored_have_and_want_however_large_the_request() {
        use rmpv::Value;
        let client = [0xBB; 16];
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let ids = insert_client_entries(&mut node, client, 61_000);
        let list = |ids: &[PropagationTransientId]| {
            Value::Array(ids.iter().map(|id| Value::Binary(id.to_vec())).collect())
        };
        let request = crate::encode_value(&Value::Array(vec![
            list(&ids[60_000..]),
            list(&ids[..60_000]),
            Value::F64(1000.0),
        ]));
        let GetRequestAction::ServeFiles(plan) =
            node.handle_get_request_bounded(&request, &client, GET_RESPONSE_CEILING)
        else {
            panic!("a get becomes a serve plan");
        };
        assert_eq!(plan.retirements.entries.len(), 60_000);
        assert_eq!(plan.reads.len(), 1_000);
        assert_eq!(plan.limit_bytes, Some(1_000_000.0));
    }

    #[test]
    fn the_list_names_every_stored_id_that_fits_the_ceiling() {
        let client = [0xBB; 16];
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let ids = insert_client_entries(&mut node, client, 61_000);
        let (response, _) = node
            .handle_get_request_bounded(&[0x92, 0xc0, 0xc0], &client, GET_RESPONSE_CEILING)
            .into_response_with_served_count_bounded(GET_RESPONSE_CEILING);
        let listed = rmpv::decode::read_value(&mut response.as_slice()).unwrap();
        let mut listed = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|id| <[u8; 32]>::try_from(id.as_slice().unwrap()).unwrap())
            .collect::<Vec<_>>();
        listed.sort();
        let mut ids = ids;
        ids.sort();
        assert_eq!(listed, ids);
        // The ceiling holds about 123,000 IDs.
        assert_eq!((GET_RESPONSE_CEILING - 5) / 34, 123_361);
    }

    #[test]
    fn the_get_ceiling_holds_the_largest_stored_message() {
        assert_eq!(get_response_ceiling(256_000), GET_RESPONSE_CEILING);
        assert_eq!(get_response_ceiling(10_240_000), 10_240_064);
        assert_eq!(get_response_ceiling(usize::MAX), 64 * 1024 * 1024);
    }

    /// LXMRouter.lxmf_propagation claims a message whose stamp value is zero
    /// as processed and stores nothing, whichever path delivered it.
    #[test]
    fn a_zero_value_stamp_is_processed_but_never_stored() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let mut data = vec![0xBB; 16];
        data.extend_from_slice(&[0x11; 112]);
        let tid = rns_crypto::sha::full_hash(&data);
        let stamp = (0u64..)
            .map(|counter| {
                let mut stamp = [0; 32];
                stamp[..8].copy_from_slice(&counter.to_be_bytes());
                stamp
            })
            .find(|stamp| crate::stamper::stamp_value(&tid, stamp) == 0.0)
            .unwrap();
        let blob = [&data[..], &stamp].concat();
        let validated = ValidatedOpaquePropagationBlob::validate(blob.clone().into(), 0.0).unwrap();
        assert_eq!(validated.stamp_value(), 0.0);
        assert!(matches!(
            node.plan_opaque_admission(validated),
            PropagationAdmission::AlreadyProcessed
        ));
        assert!(!node.contains(&tid));
        assert_eq!(node.message_count(), 0);
        // A later copy is a processed duplicate, as Python filters it.
        let again = ValidatedOpaquePropagationBlob::validate(blob.into(), 0.0).unwrap();
        assert!(matches!(
            node.plan_opaque_admission(again),
            PropagationAdmission::AlreadyProcessed
        ));
        assert!(!node.accept_stamped_propagated_blob(&data, &stamp, 0.0));
        // A stamp worth more than zero is stored.
        let mut other = data.clone();
        other[20] ^= 1;
        let (stamp, value) = fixture_stamp(&other, 0);
        assert!(value > 0.0);
        assert!(node.accept_stamped_propagated_blob(&other, &stamp, value));
        assert!(node.contains(&rns_crypto::sha::full_hash(&other)));
    }

    #[test]
    fn test_handle_get_request_list_phase() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);

        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "get list content");
        node.accept_fixture(&msg);

        use rmpv::Value;
        let request = Value::Array(vec![Value::Nil, Value::Nil]);
        let mut buf = Vec::new();
        rmpv::encode::write_value(&mut buf, &request).unwrap();

        let response_bytes = node.handle_get_request(&buf, &[0xBB; 16]).into_response();
        let response: rmpv::Value = rmpv::decode::read_value(&mut &response_bytes[..]).unwrap();
        let arr = response.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0].as_slice().unwrap().len(), 32);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_handle_get_request_list_empty() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);

        use rmpv::Value;
        let request = Value::Array(vec![Value::Nil, Value::Nil]);
        let mut buf = Vec::new();
        rmpv::encode::write_value(&mut buf, &request).unwrap();

        let response_bytes = node.handle_get_request(&buf, &[0xBB; 16]).into_response();
        let response: rmpv::Value = rmpv::decode::read_value(&mut &response_bytes[..]).unwrap();
        let arr = response.as_array().unwrap();
        assert!(arr.is_empty());
    }

    #[test]
    fn test_accept_propagated_blob_and_get_with_full_hash_id() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);

        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let mut lxmf_data = vec![0xBB; 16];
        lxmf_data.extend_from_slice(&[0xCC; 160]);
        assert!(node.accept_blob_fixture(&lxmf_data, 0));

        let full_id = rns_crypto::sha::full_hash(&lxmf_data);
        use rmpv::Value;
        let list_request = Value::Array(vec![Value::Nil, Value::Nil]);
        let mut list_buf = Vec::new();
        rmpv::encode::write_value(&mut list_buf, &list_request).unwrap();
        let list_response = node
            .handle_get_request(&list_buf, &[0xBB; 16])
            .into_response();
        let list_value: Value = rmpv::decode::read_value(&mut &list_response[..]).unwrap();
        assert_eq!(list_value.as_array().unwrap().len(), 1);

        let get_request = Value::Array(vec![
            Value::Array(vec![Value::Binary(full_id.to_vec())]),
            Value::Array(vec![]),
        ]);
        let mut get_buf = Vec::new();
        rmpv::encode::write_value(&mut get_buf, &get_request).unwrap();
        let get_response = node
            .handle_get_request(&get_buf, &[0xBB; 16])
            .into_response();
        let get_value: Value = rmpv::decode::read_value(&mut &get_response[..]).unwrap();
        let messages = get_value.as_array().unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].as_slice().unwrap(), lxmf_data.as_slice());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_stamped_propagated_blob_strips_only_for_client_download() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);

        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let mut lxmf_data = vec![0xBB; 16];
        lxmf_data.extend_from_slice(&[0xCC; 160]);
        let stamp = [0x5A; 32];
        let full_id = rns_crypto::sha::full_hash(&lxmf_data);

        assert!(node.accept_stamped_propagated_blob(
            &lxmf_data,
            &stamp,
            crate::stamper::stamp_value(
                &crate::stamper::stamp_workblock(
                    &rns_crypto::sha::full_hash(&lxmf_data),
                    STAMP_WORKBLOCK_EXPAND_ROUNDS_PN_LEGACY
                ),
                &stamp
            )
        ));

        let peer_results = node.message_get_request(&[full_id]);
        assert_eq!(peer_results.len(), 1);
        let mut expected_stamped = lxmf_data.clone();
        expected_stamped.extend_from_slice(&stamp);
        assert_eq!(peer_results[0].1, expected_stamped);

        use rmpv::Value;
        let get_request = Value::Array(vec![
            Value::Array(vec![Value::Binary(full_id.to_vec())]),
            Value::Array(vec![]),
        ]);
        let mut get_buf = Vec::new();
        rmpv::encode::write_value(&mut get_buf, &get_request).unwrap();
        let get_response = node
            .handle_get_request(&get_buf, &[0xBB; 16])
            .into_response();
        let get_value: Value = rmpv::decode::read_value(&mut &get_response[..]).unwrap();
        let messages = get_value.as_array().unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].as_slice().unwrap(), lxmf_data.as_slice());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_reloaded_stamped_blob_strips_for_client_download() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);

        let mut lxmf_data = vec![0xBB; 16];
        lxmf_data.extend_from_slice(&[0xCC; 160]);
        let stamp = [0x5A; 32];
        let full_id = rns_crypto::sha::full_hash(&lxmf_data);

        {
            let mut node = PropagationNode::with_storage(
                PropagationNodeConfig::default(),
                [0xAA; 16],
                dir.clone(),
            )
            .unwrap();
            assert!(node.accept_stamped_propagated_blob(
                &lxmf_data,
                &stamp,
                crate::stamper::stamp_value(
                    &crate::stamper::stamp_workblock(
                        &rns_crypto::sha::full_hash(&lxmf_data),
                        STAMP_WORKBLOCK_EXPAND_ROUNDS_PN_LEGACY
                    ),
                    &stamp
                )
            ));
        }

        let mut reloaded = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        use rmpv::Value;
        let get_request = Value::Array(vec![
            Value::Array(vec![Value::Binary(full_id.to_vec())]),
            Value::Array(vec![]),
        ]);
        let mut get_buf = Vec::new();
        rmpv::encode::write_value(&mut get_buf, &get_request).unwrap();
        let get_response = reloaded
            .handle_get_request(&get_buf, &[0xBB; 16])
            .into_response();
        let get_value: Value = rmpv::decode::read_value(&mut &get_response[..]).unwrap();
        let messages = get_value.as_array().unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].as_slice().unwrap(), lxmf_data.as_slice());

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Upstream LXMF 1.3.1 `validate_pn_stamp` over `range(150)`: a
    // non-expanded stamp (8.0703125 at cost 8) and an expanded one (8.1953125
    // at cost 8, 2.19921875 at cost 0, from the non-expanded check).
    const PN_NE_STAMP: &str = "228341ee29d47d4d9defe50c2704b1feb4bc2ef066a740637916cc690aaa4fd1";
    const PN_EXPANDED_STAMP: &str =
        "7e340b0726c99d8f60ae845912ecccc8aa7363db7a971a09132acd83c88ad771";

    fn pn_vector(stamp: &str) -> (Vec<u8>, [u8; 32]) {
        let stamp = hex::decode(stamp).unwrap().try_into().unwrap();
        ((0..150).collect(), stamp)
    }

    #[test]
    fn deposits_too_short_for_a_message_and_stamp_are_refused() {
        let (data, stamp) = pn_vector(PN_NE_STAMP);
        let floor = LXMF_OVERHEAD + STAMP_SIZE;
        let at_floor = [&data[..floor - STAMP_SIZE], &stamp].concat();
        assert!(ValidatedOpaquePropagationBlob::validate(at_floor.into(), 0.0).is_none());
        let over = [&data[..floor - STAMP_SIZE + 1], &stamp].concat();
        assert!(ValidatedOpaquePropagationBlob::validate(over.into(), 0.0).is_some());
    }

    #[test]
    fn non_expanded_deposits_validate_with_their_own_value() {
        let (data, stamp) = pn_vector(PN_NE_STAMP);
        let blob = ValidatedOpaquePropagationBlob::validate(
            [data.as_slice(), &stamp].concat().into(),
            8.0,
        )
        .unwrap();
        assert_eq!(blob.stamp_value(), 8.0703125);
        let config = PropagationNodeConfig {
            min_stamp_cost: 8.0,
            ..Default::default()
        };
        let mut node = durable_test_node(config, [0xAA; 16]);
        assert!(node.accept_stamped_propagated_blob(&data, &stamp, 8.0703125));
    }

    #[test]
    fn a_value_measured_at_another_cost_is_accepted_at_the_node_value() {
        let (data, stamp) = pn_vector(PN_EXPANDED_STAMP);
        let config = PropagationNodeConfig {
            min_stamp_cost: 8.0,
            ..Default::default()
        };
        let mut node = durable_test_node(config, [0xAA; 16]);
        assert!(!node.accept_stamped_propagated_blob(&data, &stamp, 9.0));
        assert!(node.accept_stamped_propagated_blob(&data, &stamp, 2.19921875));
        let tid = rns_crypto::sha::full_hash(&data);
        assert_eq!(node.store.get_stamp_value(&tid), Some(8.1953125));
    }

    #[test]
    fn test_accept_propagated_blob_enforces_min_stamp_cost() {
        let config = PropagationNodeConfig {
            min_stamp_cost: 8.0,
            ..Default::default()
        };
        let mut node = durable_test_node(config, [0xAA; 16]);

        let mut lxmf_data = vec![0xBB; 16];
        lxmf_data.extend_from_slice(&[0xCC; 160]);

        assert!(!node.accept_blob_fixture(&lxmf_data, 7));
        assert_eq!(node.message_count(), 0);

        assert!(node.accept_blob_fixture(&lxmf_data, 8));
        assert_eq!(node.message_count(), 1);
    }

    #[test]
    fn test_opaque_propagated_blob_reload_preserves_destination() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);

        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let mut lxmf_data = vec![0xBB; 16];
        lxmf_data.extend_from_slice(&[0xCC; 160]);
        assert!(node.accept_blob_fixture(&lxmf_data, 0));
        drop(node);

        let mut reloaded = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        use rmpv::Value;
        let list_request = Value::Array(vec![Value::Nil, Value::Nil]);
        let mut list_buf = Vec::new();
        rmpv::encode::write_value(&mut list_buf, &list_request).unwrap();
        let response = reloaded
            .handle_get_request(&list_buf, &[0xBB; 16])
            .into_response();
        let value: Value = rmpv::decode::read_value(&mut &response[..]).unwrap();
        assert_eq!(value.as_array().unwrap().len(), 1);

        let full_id = rns_crypto::sha::full_hash(&lxmf_data);
        let get_request = Value::Array(vec![
            Value::Array(vec![Value::Binary(full_id.to_vec())]),
            Value::Array(vec![]),
        ]);
        let mut get_buf = Vec::new();
        rmpv::encode::write_value(&mut get_buf, &get_request).unwrap();
        let response = reloaded
            .handle_get_request(&get_buf, &[0xBB; 16])
            .into_response();
        let value: Value = rmpv::decode::read_value(&mut &response[..]).unwrap();
        assert_eq!(
            value.as_array().unwrap()[0].as_slice().unwrap(),
            lxmf_data.as_slice(),
            "legacy opaque blobs have no stamp to strip after restart"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opaque_blob_reload_preserves_bytes_and_accounting_at_minimum_lengths() {
        use rmpv::Value;
        for len in [LXMF_OVERHEAD + 1, 128, 144, 255] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("store");
            let mut node = PropagationNode::with_storage(
                PropagationNodeConfig::default(),
                [0xAA; 16],
                path.clone(),
            )
            .unwrap();
            assert!(!node.accept_blob_fixture(&[0xBB; LXMF_OVERHEAD], 0));
            let mut blob = vec![0xBB; 16];
            blob.resize(len, 0xCC);
            let (stamp, value) = fixture_stamp(&blob, 0);
            let id = rns_crypto::sha::full_hash(&blob);
            let mut stored = blob.clone();
            stored.extend_from_slice(&stamp);
            assert!(node.accept_stamped_propagated_blob(&blob, &stamp, value));
            let object = node.object_paths[&id].clone();
            assert_eq!(std::fs::read(&object).unwrap(), stored);
            drop(node);
            let mut node =
                PropagationNode::with_storage(PropagationNodeConfig::default(), [0xAA; 16], path)
                    .unwrap();
            assert_eq!(node.message_count(), 1);
            assert_eq!(node.total_size(), stored.len());
            assert!(node.store.get(&id).unwrap().stamped);
            assert!(!node.accept_stamped_propagated_blob(&blob, &stamp, value));
            assert!(node.pending_write_ids.is_empty());
            assert_eq!(node.pending_write_bytes, 0);
            let request = crate::encode_value(&Value::Array(vec![
                Value::Array(vec![Value::Binary(id.to_vec())]),
                Value::Array(vec![]),
            ]));
            let response = node
                .handle_get_request(&request, &[0xBB; 16])
                .into_response();
            let decoded = rmpv::decode::read_value(&mut response.as_slice()).unwrap();
            assert_eq!(decoded.as_array().unwrap()[0].as_slice().unwrap(), blob);
            assert_eq!(node.message_get_request(&[id]), vec![(id, stored.clone())]);
            assert_eq!(std::fs::read(object).unwrap(), stored);
        }
    }

    #[test]
    fn test_reloaded_legacy_message_keeps_original_get_bytes() {
        // Ordinary startup never promotes a recognizable legacy plaintext LXMF
        // file into relay provenance, even when its filename uses a real ID.
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("store");
        std::fs::create_dir(&legacy).unwrap();
        let message = crate::message::test_message(
            [0xBB; 16],
            [0xCC; 16],
            "legacy",
            "full message",
            DeliveryMethod::Propagated,
        );
        let file = legacy.join(format!("{}_100_0", hex::encode(message.message_id())));
        std::fs::write(&file, message.wire_bytes()).unwrap();
        assert!(
            PropagationNode::with_storage(PropagationNodeConfig::default(), [0xAA; 16], legacy)
                .is_err()
        );
        assert_eq!(std::fs::read(file).unwrap(), message.wire_bytes());
    }

    #[test]
    fn test_handle_get_request_purge_phase() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);

        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "purge content");
        let tid = msg.transient_id.unwrap();
        node.accept_fixture(&msg);
        assert_eq!(node.message_count(), 1);

        use rmpv::Value;
        let request = Value::Array(vec![
            Value::Nil,
            Value::Array(vec![Value::Binary(tid.to_vec())]),
        ]);
        let mut buf = Vec::new();
        rmpv::encode::write_value(&mut buf, &request).unwrap();

        let _response_bytes = node.handle_get_request(&buf, &[0xBB; 16]).into_response();
        assert_eq!(node.message_count(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_handle_get_request_get_phase() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);

        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "get data content");
        let tid = msg.transient_id.unwrap();
        node.accept_fixture(&msg);

        use rmpv::Value;
        let request = Value::Array(vec![
            Value::Array(vec![Value::Binary(tid.to_vec())]),
            Value::Array(vec![]),
        ]);
        let mut buf = Vec::new();
        rmpv::encode::write_value(&mut buf, &request).unwrap();

        let response_bytes = node.handle_get_request(&buf, &[0xBB; 16]).into_response();
        let response: rmpv::Value = rmpv::decode::read_value(&mut &response_bytes[..]).unwrap();
        let arr = response.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert!(!arr[0].as_slice().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// T2-8b: phase 2 must come back as a read plan (file I/O deferred until
    /// after the node lock is released); phases 1/3 answer immediately.
    #[test]
    fn test_get_request_phase2_returns_serve_plan() {
        use rmpv::Value;

        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);
        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let mut blob = vec![0xBB; 16];
        blob.extend_from_slice(&[0x11; 112]);
        assert!(node.accept_blob_fixture(&blob, 0));
        let tid = rns_crypto::sha::full_hash(&blob);

        let list_req = crate::encode_value(&Value::Array(vec![Value::Nil, Value::Nil]));
        assert!(matches!(
            node.handle_get_request(&list_req, &[0xBB; 16]),
            GetRequestAction::Respond(_)
        ));

        let purge_req = crate::encode_value(&Value::Array(vec![
            Value::Nil,
            Value::Array(vec![Value::Binary(vec![0xEE; 32])]),
        ]));
        assert!(matches!(
            node.handle_get_request(&purge_req, &[0xBB; 16]),
            GetRequestAction::ServeFiles(_)
        ));

        let get_req = crate::encode_value(&Value::Array(vec![
            Value::Array(vec![Value::Binary(tid.to_vec())]),
            Value::Array(vec![]),
        ]));
        let action = node.handle_get_request(&get_req, &[0xBB; 16]);
        let GetRequestAction::ServeFiles(plan) = action else {
            panic!("phase 2 must return a serve plan");
        };
        // Reads resolve after the node borrow ends (embedder drops the lock).
        drop(node);
        let (response_bytes, served) = plan.serve_with_count();
        let response: Value = rmpv::decode::read_value(&mut &response_bytes[..]).unwrap();
        let messages = response.as_array().unwrap();
        assert_eq!(served, 1);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].as_slice().unwrap(), blob.as_slice());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// T2-8b parity: haves are purged before wants resolve (Python
    /// LXMRouter.py) — an ID in both is purged, not served.
    #[test]
    fn test_get_phase_purges_haves_before_serving_wants() {
        use rmpv::Value;

        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);
        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let mut blob = vec![0xBB; 16];
        blob.extend_from_slice(&[0x22; 112]);
        assert!(node.accept_blob_fixture(&blob, 0));
        let tid = rns_crypto::sha::full_hash(&blob);

        let req = crate::encode_value(&Value::Array(vec![
            Value::Array(vec![Value::Binary(tid.to_vec())]),
            Value::Array(vec![Value::Binary(tid.to_vec())]),
        ]));
        let response_bytes = node.handle_get_request(&req, &[0xBB; 16]).into_response();
        let response: Value = rmpv::decode::read_value(&mut &response_bytes[..]).unwrap();
        assert!(
            response.as_array().unwrap().is_empty(),
            "ID in both wants and haves must be purged, not served"
        );
        assert_eq!(node.message_count(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// T2-8b parity: transfer limit is kB ×1000 with 24-byte base and 16-byte
    /// per-message overhead, and over-limit entries are skipped rather than
    /// aborting the serve loop (Python LXMRouter.py).
    #[test]
    fn test_get_phase_transfer_limit_python_accounting() {
        use rmpv::Value;

        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);
        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let make_blob = |fill: u8, total_len: usize| {
            let mut blob = vec![0xBB; 16];
            blob.extend(std::iter::repeat_n(fill, total_len - 16));
            blob
        };
        // Cumulative starts at 24, +16 per message: a (150 B) -> 190;
        // b (300 B) -> 506 > 500 so skipped (would pass a 1024-unit limit of
        // 512, pinning the ×1000 wire unit); c (120 B) -> 326, still served.
        let blob_a = make_blob(0x01, 150);
        let blob_b = make_blob(0x02, 300);
        let blob_c = make_blob(0x03, 120);
        for blob in [&blob_a, &blob_b, &blob_c] {
            assert!(node.accept_blob_fixture(blob, 0));
        }

        let wants: Vec<Value> = [&blob_a, &blob_b, &blob_c]
            .iter()
            .map(|blob| Value::Binary(rns_crypto::sha::full_hash(blob).to_vec()))
            .collect();
        let req = crate::encode_value(&Value::Array(vec![
            Value::Array(wants),
            Value::Array(vec![]),
            Value::F64(0.5),
        ]));

        let response_bytes = node.handle_get_request(&req, &[0xBB; 16]).into_response();
        let response: Value = rmpv::decode::read_value(&mut &response_bytes[..]).unwrap();
        let messages = response.as_array().unwrap();
        assert_eq!(messages.len(), 2, "b is skipped, a and c are served");
        assert_eq!(messages[0].as_slice().unwrap(), blob_a.as_slice());
        assert_eq!(messages[1].as_slice().unwrap(), blob_c.as_slice());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// T2-8b parity: phase-1 listing is sorted smallest message first
    /// (Python LXMRouter.py).
    #[test]
    fn test_get_list_phase_sorted_smallest_first() {
        use rmpv::Value;

        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path().join("store");
        let _ = std::fs::remove_dir_all(&dir);
        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [0xAA; 16],
            dir.clone(),
        )
        .unwrap();

        let make_blob = |fill: u8, total_len: usize| {
            let mut blob = vec![0xBB; 16];
            blob.extend(std::iter::repeat_n(fill, total_len - 16));
            blob
        };
        let blob_large = make_blob(0x04, 300);
        let blob_small = make_blob(0x05, 150);
        let blob_mid = make_blob(0x06, 200);
        for blob in [&blob_large, &blob_small, &blob_mid] {
            assert!(node.accept_blob_fixture(blob, 0));
        }

        let list_req = crate::encode_value(&Value::Array(vec![Value::Nil, Value::Nil]));
        let response_bytes = node
            .handle_get_request(&list_req, &[0xBB; 16])
            .into_response();
        let response: Value = rmpv::decode::read_value(&mut &response_bytes[..]).unwrap();
        let ids: Vec<Vec<u8>> = response
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_slice().unwrap().to_vec())
            .collect();
        let expected: Vec<Vec<u8>> = [&blob_small, &blob_mid, &blob_large]
            .iter()
            .map(|blob| rns_crypto::sha::full_hash(blob).to_vec())
            .collect();
        assert_eq!(ids, expected);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_stamp_cost_validation_rejects_unstamped() {
        let config = PropagationNodeConfig {
            min_stamp_cost: 8.0,
            ..Default::default()
        };
        let mut node = durable_test_node(config, [0xAA; 16]);
        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "unstamped");

        assert!(!node.accept_fixture(&msg));
        assert_eq!(node.message_count(), 0);
    }

    #[test]
    fn test_stamp_cost_zero_accepts_all() {
        let config = PropagationNodeConfig {
            min_stamp_cost: 0.0,
            ..Default::default()
        };
        let mut node = durable_test_node(config, [0xAA; 16]);
        let msg = make_signed_message([0xBB; 16], [0xCC; 16], "Test", "no_cost");

        assert!(node.accept_fixture(&msg));
        assert_eq!(node.message_count(), 1);
    }

    #[test]
    fn test_create_offer_with_stamp_filter() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);

        let entry1 = crate::propagation::PropagationEntry {
            transient_id: tid(0x01),
            message_hash: [0x11; 32],
            destination_hash: [0xCC; 16],
            stored_at: 1000.0,
            stamp_value: 20.0,
            size: 100,
            collected: false,
            stamped: false,
        };
        let entry2 = crate::propagation::PropagationEntry {
            transient_id: tid(0x02),
            message_hash: [0x22; 32],
            destination_hash: [0xCC; 16],
            stored_at: 1000.0,
            stamp_value: 5.0,
            size: 100,
            collected: false,
            stamped: false,
        };
        node.store.insert(entry1);
        node.store.insert(entry2);

        let all = node.create_offer([0xFF; 16], None);
        assert_eq!(all.len(), 2);

        let filtered = node.create_offer([0xFF; 16], Some(10.0));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0], tid(0x01));

        let all2 = node.create_offer([0xFF; 16], Some(0.0));
        assert_eq!(all2.len(), 2);
    }
    #[test]
    fn bounded_get_schema_rejects_amplification_and_nonfinite_limits_before_purge() {
        use rmpv::Value;
        let temporary = tempfile::tempdir().unwrap();
        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [1; 16],
            temporary.path().join("store"),
        )
        .unwrap();
        let blob = vec![0xBB; 160];
        assert!(node.accept_blob_fixture(&blob, 0));
        let tid = rns_crypto::sha::full_hash(&blob);
        for limit in [
            Value::F64(f64::NAN),
            Value::F64(f64::INFINITY),
            Value::F64(-1.),
            Value::F64(f64::MAX),
            Value::from("bad"),
            Value::Nil,
        ] {
            let request = crate::encode_value(&Value::Array(vec![
                Value::Nil,
                Value::Array(vec![Value::Binary(tid.to_vec())]),
                limit,
            ]));
            assert_eq!(
                node.handle_get_request_bounded(&request, &[0xBB; 16], 1024)
                    .into_response_with_served_count_bounded(1024),
                (vec![0xc0], 0)
            );
            assert_eq!(node.message_count(), 1);
        }
        for malformed in [
            vec![0x92, 0xdd, 0xff, 0xff, 0xff, 0xff],
            vec![0x92, 0x91, 0x90, 0xc0],
            vec![0x92, 0xc0, 0xc0, 0xc0],
        ] {
            assert!(parse_get_request(&malformed).is_none());
            assert_eq!(node.message_count(), 1);
        }
        // More than the historical packet-sized ID count remains valid.
        let request = crate::encode_value(&Value::Array(vec![
            Value::Array(vec![Value::Binary(tid.to_vec()); 2048]),
            Value::Array(vec![]),
        ]));
        assert_eq!(
            get_ids(parse_get_request(&request).unwrap().wants).count(),
            2048
        );
    }

    #[test]
    fn bounded_get_deduplicates_and_fits_exact_encoded_boundary() {
        use rmpv::Value;
        let temporary = tempfile::tempdir().unwrap();
        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [1; 16],
            temporary.path().join("store"),
        )
        .unwrap();
        let blob = vec![0xBB; 200];
        assert!(node.accept_blob_fixture(&blob, 0));
        let tid = rns_crypto::sha::full_hash(&blob);
        let request = crate::encode_value(&Value::Array(vec![
            Value::Array(vec![Value::Binary(tid.to_vec()); 4]),
            Value::Array(vec![]),
        ]));
        let (bytes, count) = node
            .handle_get_request_bounded(&request, &[0xBB; 16], 203)
            .into_response_with_served_count_bounded(203);
        assert_eq!(count, 1);
        assert_eq!(bytes.len(), 203);
        assert!(bytes.capacity() <= 203);
        assert_eq!(
            rmpv::decode::read_value(&mut bytes.as_slice()).unwrap(),
            Value::Array(vec![Value::Binary(blob)])
        );
        let (bytes, count) = node
            .handle_get_request_bounded(&request, &[0xBB; 16], 202)
            .into_response_with_served_count_bounded(202);
        assert_eq!(count, 0);
        assert_eq!(bytes, vec![0x90]);
        assert!(bytes.capacity() <= 202);
    }

    #[test]
    fn bounded_get_skips_corrupt_or_grown_file_without_reading_past_plan() {
        use rmpv::Value;
        let temporary = tempfile::tempdir().unwrap();
        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [1; 16],
            temporary.path().join("store"),
        )
        .unwrap();
        let blob = vec![0xBB; 200];
        assert!(node.accept_blob_fixture(&blob, 0));
        let tid = rns_crypto::sha::full_hash(&blob);
        let request = crate::encode_value(&Value::Array(vec![
            Value::Array(vec![Value::Binary(tid.to_vec())]),
            Value::Array(vec![]),
        ]));
        let action = node.handle_get_request_bounded(&request, &[0xBB; 16], 203);
        std::fs::write(&node.object_paths[&tid], vec![0; 4096]).unwrap();
        assert_eq!(
            action.into_response_with_served_count_bounded(203),
            (vec![0x90], 0)
        );
    }

    #[test]
    fn bounded_get_listing_stays_within_reserved_output_capacity() {
        use rmpv::Value;
        let temporary = tempfile::tempdir().unwrap();
        let mut node = PropagationNode::with_storage(
            PropagationNodeConfig::default(),
            [1; 16],
            temporary.path().join("store"),
        )
        .unwrap();
        for n in 0..4 {
            let mut blob = vec![0xBB; 120 + n];
            blob[20] = n as u8;
            assert!(node.accept_blob_fixture(&blob, 0));
        }
        let (response, _) = node
            .handle_get_request_bounded(&[0x92, 0xc0, 0xc0], &[0xBB; 16], 73)
            .into_response_with_served_count_bounded(73);
        assert!(response.capacity() <= 73);
        assert!(
            matches!(rmpv::decode::read_value(&mut response.as_slice()).unwrap(),Value::Array(ids) if ids.len()==2)
        );
    }

    #[cfg(feature = "sqlite-store")]
    fn insert_entry_stored_at(
        node: &mut PropagationNode,
        transient_id: PropagationTransientId,
        at: f64,
    ) {
        let mut entry = PropagationEntry::new(transient_id, transient_id, [0xDD; 16], 100, 0.0);
        entry.stored_at = at;
        assert!(node.store.insert(entry));
    }

    #[cfg(feature = "sqlite-store")]
    fn store_root(node: &PropagationNode) -> PathBuf {
        node.storage_path.clone().unwrap()
    }

    #[cfg(feature = "sqlite-store")]
    #[test]
    fn peer_files_move_into_the_peer_store() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let now = crate::now_f64();
        insert_entry_stored_at(&mut node, tid(0x10), now);
        insert_entry_stored_at(&mut node, tid(0x11), now);
        let root = store_root(&node);
        let mut current = LxmPeer::new([0xB1; 16]);
        current.add_handled_message(&tid(0x10));
        current.add_unhandled_message(&tid(0x11));
        current.add_handled_message(&tid(0x99));
        std::fs::write(
            root.join(format!("{}.peer", hex_encode(&[0xB1; 16]))),
            current.to_bytes_with_handled(),
        )
        .unwrap();
        // Pre-unhandled-set records queue every unhandled store entry.
        let legacy = rmp_serde::to_vec(&(
            vec![0xB2u8; 16],
            0.0f64,
            0u32,
            0.0f64,
            None::<f64>,
            None::<f64>,
            false,
            true,
            vec![tid(0x10).to_vec()],
        ))
        .unwrap();
        std::fs::write(
            root.join(format!("{}.peer", hex_encode(&[0xB2; 16]))),
            legacy,
        )
        .unwrap();
        std::fs::write(
            root.join(format!("{}.peer", hex_encode(&[0xB3; 16]))),
            b"not a peer",
        )
        .unwrap();

        let peers = node.load_peer_state().unwrap();
        assert_eq!(peers.len(), 2);
        let b1 = peers
            .iter()
            .find(|p| p.destination_hash == [0xB1; 16])
            .unwrap();
        assert!(b1.has_handled(&tid(0x10)) && b1.unhandled_messages.contains(&tid(0x11)));
        assert!(
            !b1.has_handled(&tid(0x99)),
            "IDs gone from the store are pruned"
        );
        let b2 = peers
            .iter()
            .find(|p| p.destination_hash == [0xB2; 16])
            .unwrap();
        assert!(b2.has_handled(&tid(0x10)) && b2.unhandled_messages.contains(&tid(0x11)));
        assert!(
            !root
                .join(format!("{}.peer", hex_encode(&[0xB1; 16])))
                .exists()
        );
        assert!(
            !root
                .join(format!("{}.peer", hex_encode(&[0xB2; 16])))
                .exists()
        );
        assert!(
            root.join(format!("{}.peer", hex_encode(&[0xB3; 16])))
                .exists(),
            "an undecodable file is left"
        );

        let again = node.load_peer_state().unwrap();
        assert_eq!(again.len(), 2, "imported peers load from the store");
    }

    #[cfg(feature = "sqlite-store")]
    #[test]
    fn entries_stored_since_the_last_commit_are_queued_again() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let now = crate::now_f64();
        let committed_at = now - 3600.0;
        insert_entry_stored_at(
            &mut node,
            tid(0x20),
            committed_at - 2.0 * PEER_STATE_RECONCILE_MARGIN,
        );
        insert_entry_stored_at(
            &mut node,
            tid(0x21),
            committed_at - PEER_STATE_RECONCILE_MARGIN / 2.0,
        );
        insert_entry_stored_at(&mut node, tid(0x22), now);
        insert_entry_stored_at(&mut node, tid(0x23), now);
        let mut peer = LxmPeer::new([0xB1; 16]);
        peer.add_handled_message(&tid(0x23));
        let mut store = node.open_peer_store().unwrap().unwrap();
        let mut batch = PeerStoreBatch::new();
        batch.put_peer(&peer);
        batch.put_message(tid(0x23), [&peer]);
        batch.complete_at(committed_at);
        store.commit(batch).unwrap();

        let peers = node.load_peer_state().unwrap();
        let mut queued = peers[0]
            .unhandled_messages
            .iter()
            .map(|id| id[0])
            .collect::<Vec<_>>();
        queued.sort();
        assert_eq!(
            queued,
            vec![0x21, 0x22],
            "entries before the margin and handled ones stay as stored"
        );

        let reloaded = store.load().unwrap();
        assert!(reloaded.saved_at.is_some_and(|at| at >= now));
        assert_eq!(
            reloaded.peers[0].unhandled_messages.len(),
            2,
            "the requeue is committed"
        );
    }

    #[cfg(feature = "sqlite-store")]
    #[test]
    fn rows_for_messages_gone_from_the_store_are_dropped_on_load() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        insert_entry_stored_at(&mut node, tid(0x30), crate::now_f64());
        let mut peer = LxmPeer::new([0xB1; 16]);
        peer.add_handled_message(&tid(0x30));
        peer.add_handled_message(&tid(0x31));
        node.save_peer(&peer).unwrap();

        let peers = node.load_peer_state().unwrap();
        assert!(peers[0].has_handled(&tid(0x30)) && !peers[0].has_handled(&tid(0x31)));
        let rows = node
            .open_peer_store()
            .unwrap()
            .unwrap()
            .load()
            .unwrap()
            .transient_ids;
        assert_eq!(rows, vec![tid(0x30)]);
    }

    #[cfg(feature = "sqlite-store")]
    #[test]
    fn a_newer_peer_store_stops_loading() {
        let node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        drop(node.open_peer_store().unwrap().unwrap());
        let conn = rusqlite::Connection::open(store_root(&node).join(crate::peer_store::FILE_NAME))
            .unwrap();
        conn.execute_batch("PRAGMA user_version = 9").unwrap();
        drop(conn);
        assert!(matches!(
            node.load_peer_state(),
            Err(PeerStoreError::NewerVersion { .. })
        ));
        assert!(node.load_peers().is_empty());
    }

    /// Ratspeak and Ratspeak Core host a node without peer sync: intake,
    /// serving and maintenance never create peer state.
    #[test]
    fn hosting_without_peer_sync_writes_no_peer_state() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let message = make_signed_message([0xBB; 16], [0xCC; 16], "Hosted", "no peers");
        assert!(node.accept_fixture(&message));
        let transient_id = message.transient_id.unwrap();
        assert_eq!(node.message_get_request(&[transient_id]).len(), 1);
        let _ = node.plan_maintenance().persist();
        let root = node.storage_path.clone().unwrap();
        let peer_state = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".peer") || name.starts_with("peers.db"))
            .collect::<Vec<_>>();
        assert!(peer_state.is_empty(), "hosting wrote {peer_state:?}");
    }

    #[cfg(feature = "sqlite-store")]
    #[test]
    fn migration_merges_rows_and_imports_only_canonical_files() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        let now = crate::now_f64();
        for byte in [0x40, 0x41, 0x42] {
            insert_entry_stored_at(&mut node, tid(byte), now);
        }
        let root = store_root(&node);
        let file =
            |hash: &[u8; 16], suffix: &str| root.join(format!("{}{suffix}.peer", hex_encode(hash)));
        let mut b1 = LxmPeer::new([0xB1; 16]);
        b1.add_handled_message(&tid(0x40));
        b1.add_unhandled_message(&tid(0x41));
        let mut b2 = LxmPeer::new([0xB2; 16]);
        b2.add_handled_message(&tid(0x41));
        b2.add_unhandled_message(&tid(0x40));
        std::fs::write(file(&[0xB1; 16], ""), b1.to_bytes_with_handled()).unwrap();
        std::fs::write(file(&[0xB2; 16], ""), b2.to_bytes_with_handled()).unwrap();
        let mut backup = LxmPeer::new([0xB1; 16]);
        backup.add_handled_message(&tid(0x42));
        std::fs::write(file(&[0xB1; 16], ".bak"), backup.to_bytes_with_handled()).unwrap();

        let peers = node.load_peer_state().unwrap();
        let by = |byte: u8| {
            peers
                .iter()
                .find(|p| p.destination_hash == [byte; 16])
                .unwrap()
        };
        assert!(
            by(0xB1).has_handled(&tid(0x40)) && by(0xB1).unhandled_messages.contains(&tid(0x41))
        );
        assert!(
            !by(0xB1).has_handled(&tid(0x42)),
            "an operator's copy is not imported"
        );
        assert!(
            by(0xB2).has_handled(&tid(0x41)) && by(0xB2).unhandled_messages.contains(&tid(0x40))
        );
        assert!(file(&[0xB1; 16], ".bak").exists());
        assert!(!file(&[0xB1; 16], "").exists() && !file(&[0xB2; 16], "").exists());
    }

    #[cfg(feature = "sqlite-store")]
    #[test]
    fn reading_or_removing_peers_never_creates_the_peer_store() {
        let mut node = durable_test_node(PropagationNodeConfig::default(), [0xAA; 16]);
        insert_entry_stored_at(&mut node, tid(0x50), crate::now_f64());
        let _ = node.prepare_sync_offer([0xB1; 16]);
        node.delete_peer(&[0xB1; 16]).unwrap();
        assert!(node.load_peer(&[0xB1; 16]).is_none());
        assert!(
            !store_root(&node)
                .join(crate::peer_store::FILE_NAME)
                .exists()
        );
    }
}
