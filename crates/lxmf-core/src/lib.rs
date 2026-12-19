//! Core implementation of the LXMF (Lightweight Extensible Message
//! Format) protocol: messages, routing, propagation, peering, and the
//! PoW stamp primitives.
//!
//! This crate implements the LXMF wire model and is the core LXMF building
//! block for `lxmf-tools` (the `lxmd-rs` daemon) and embedding applications.
//! It uses rsReticulum for transport, links, identities and Resources; LXMF
//! sits one layer above the Reticulum stack.
//!
//! # Module map
//!
//! | Module                | What it does                                       |
//! | --------------------- | -------------------------------------------------- |
//! | [`message`]           | Message types, packing, verification and encryption hooks |
//! | [`delivery_ratchet`]  | Durable delivery-announce ratchet transaction      |
//! | [`inbound_resource`]  | Public inbound Resource tracking/cancellation      |
//! | [`presentation`]      | Safe bounded presentation of untrusted names       |
//! | [`router`]            | Caller-driven routing and delivery state machine    |
//! | [`peer`]              | Propagation-peer state and sync bookkeeping        |
//! | [`propagation`]       | In-memory propagation message index and selection             |
//! | [`propagation_node`]  | Propagation-node role logic                        |
//! | [`propagation_client`]| Client side of propagation sync                    |
//! | [`propagation_sync`]  | Outbound peer sync on a runtime Link (`runtime`)   |
//! | [`stamper`]           | Iterative and HKDF-expanded stamp workblocks       |
//! | [`stamp_events`]      | Stamp work reported for an activity view           |
//! | [`discovery_stamper`] | [`DiscoveryStamper`] impl for on-network discovery |
//! | [`sync`]              | Shared peer-to-peer sync primitives                |
//! | [`link_delivery`]     | Reticulum-link-based delivery path                 |
//! | [`handlers`]          | Announce parsing and propagation control handlers         |
//! | [`ticket`]            | Directional tickets for bypassing recipient stamp work   |
//! | [`persist`]           | MessagePack-based on-disk state                    |
//! | [`admission`]         | Durable inbox admission and receipt state         |
//! | [`admission_store`]   | Admission-store interface and file-backed adapter |
//! | [`propagation_admission`] | Inbound propagation offer and transfer states |
//! | [`propagation_offer`] | Propagation-offer evaluation outcomes             |
//! | [`propagation_send`]  | Outbound propagation payload preparation          |
//! | [`propagation_store_v2`] | Durable propagation store and recovery          |
//! | [`types`]             | Message, destination and identity hash aliases    |
//! | [`constants`]         | Wire constants: STATE, METHOD, field IDs, etc.     |
//!
//! See also `crates/lxmf-tools/` for the `lxmd-rs` binary, and `rsReticulum`
//! (sibling repo) for the Reticulum protocol stack itself.
//!
//! [`DiscoveryStamper`]: rns_transport::discovery::DiscoveryStamper

/// Unix time as f64 seconds — Python `time.time()` equivalent.
pub(crate) fn now_f64() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// `Instant::now() - age`, or return from the test when the monotonic clock is
/// younger than `age`: Windows counts from boot, so fresh CI runners can't.
#[cfg(test)]
macro_rules! ago_or_skip {
    ($age:expr) => {
        match std::time::Instant::now().checked_sub($age) {
            Some(instant) => instant,
            None => return,
        }
    };
}

pub mod admission;
pub mod admission_store;
pub mod constants;
#[cfg(feature = "runtime")]
pub mod delivery_links;
pub mod delivery_ratchet;
pub mod discovery_stamper;
pub mod handlers;
pub mod inbound_resource;
pub mod link_delivery;
mod link_key_search;
pub mod message;
pub mod peer;
pub mod peer_store;
pub mod persist;
pub mod presentation;
pub mod propagation;
pub mod propagation_admission;
pub mod propagation_client;
#[cfg(feature = "runtime")]
pub mod propagation_link;
pub mod propagation_node;
pub mod propagation_offer;
pub mod propagation_send;
pub mod propagation_store_v2;
#[cfg(feature = "runtime")]
pub mod propagation_sync;
pub mod router;
pub mod stamp_events;
pub mod stamper;
pub mod state_store;
pub mod sync;
#[cfg(all(test, feature = "runtime"))]
mod test_links;
pub mod ticket;
pub mod types;

/// Canonical message construction and inspection identities for applications.
///
/// These are exact re-exports of the existing module-qualified types. The
/// original paths remain supported. Router, delivery, propagation, handler,
/// and persistence ownership intentionally remain outside this first facade.
pub mod message_api {
    pub use crate::constants::{
        DeliveryMethod, DeliveryRepresentation, MessageState, UnverifiedReason,
    };
    pub use crate::message::{
        AudioField, EncodedFieldValue, FieldId, FieldMapKey, FieldValue, FieldValueRef, Fields,
        LxMessage, LxMessageDraft, MessageDecodeLimits, MessageError, MessageMetadata,
        OwnedVerifiedLxMessage, RecipientStamp, ResumableLxMessage, SignedLxMessage,
        UniqueFieldMap, VerifiedLxMessage,
    };
    pub use crate::types::{DestinationHash, IdentityHash, MessageId};
}

/// Encode an `rmpv::Value` into a byte buffer.
///
/// `Write` into a `Vec<u8>` is infallible, so the inner `expect` is unreachable.
pub(crate) fn encode_value(value: &rmpv::Value) -> Vec<u8> {
    let mut buf = Vec::new();
    rmpv::encode::write_value(&mut buf, value).expect("internal: Vec<u8> write is infallible");
    buf
}

/// rmpv spends two depth units per container level, so this admits the 63
/// nested containers the message decoder does. rmpv's default (1024) needs
/// over 2 MiB of stack in an unoptimised build.
const MAX_DECODE_DEPTH: usize = 128;

/// `rmpv::decode::read_value` for peer-supplied bytes, refusing deep nesting.
pub(crate) fn read_value<R: std::io::Read>(rd: &mut R) -> Result<rmpv::Value, rmpv::decode::Error> {
    rmpv::decode::read_value_with_max_depth(rd, MAX_DECODE_DEPTH)
}
