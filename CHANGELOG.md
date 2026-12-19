# Changelog

## Unreleased

- **Peer sync runs on rsReticulum's runtime Link**, as Python LXMF's `LXMPeer` uses `RNS.Link` and `RNS.Resource`. Offers above the Link MDU go out as request Resources, so a peer with a large backlog is offered it instead of 0 messages; large answers and multi-segment transfers arrive; and a long sync is no longer torn down after a fixed timeout. `PeerSync` replaces `PropagationSyncTask`; see the [1.6.1 migration guide](api/migrations/1.6.1.md).
- **Offline Inbox downloads run on the runtime Link too**, as `LXMRouter.request_messages_from_propagation_node`: one list, one `/get` with every have and want, then the purge, over a Link kept for the next download. Mailboxes of tens of thousands of messages sync in one request, `max_messages` bounds a download, and the client reports when more are waiting.
- **Messages are delivered over the runtime Link as well**, as `LXMRouter.process_outbound` and `LXMessage.send`: one Link per contact, kept for the next message; a packet up to the Link MDU or a compressed, segmented Resource; a rejected Resource is rejected and any other failure retries over a new Link; replies arrive over the same Link once it has identified, and a contact's own Link carries replies back. Deposits share the Offline Inbox Link and a node's invalid-stamp signal rejects them. `DeliveryLinks` replaces `LinkDeliveryManager`.
- Propagation nodes answer a `/get` with any number of haves, list up to about 123,000 messages, and serve up to the client's delivery limit, as Python's node does.
- A propagated message whose stamp is worth zero is not stored, as Python's node drops it.
- `lxmf-core` has a default `runtime` feature, on `rns-runtime`.
- **Propagation-node peering moves into `lxmf-core`** as `PropagationPeering`, the peer half of `LXMRouter.jobs()`: distribution, the sync pass, peering from announces and incoming syncs, unpeering, and `peers.db`. `lxmd-rs` runs on it unchanged, and other embedders can host a propagation node that syncs to its peers.
- A propagation store moved with its profile opens again for hosting.
- Propagated deposits too short to hold a message and a stamp are refused, as Python's node refuses them.

## 1.6.0 - 2026-12-16

- **Follows Python LXMF 1.3.2** with Reticulum 1.6.2 (rsReticulum 1.6.0), and reports LXMF 1.3.2, propagation-node announces included.
- Message, propagation-node, and peering stamps are made over the material itself, as LXMF 1.3.2 makes them; the expanded form is still accepted.
- LXMF 1.3.2 costs: propagation stamps 22.5, peering 23.2, and remote peering up to 31.5, in the defaults, the example `lxmd` config, and the README.
- Propagation-node announces carry and require the implementation name and version, and `lxmd-rs --status` shows what each peer runs.
- Reusable Direct links stay open through 20 minutes without data, stale links included.
- A peering key short of its peer's cost is regenerated; keys are checked on the 1/256 grid the peer validates with, so a key the peer accepts is kept.
- `lxmd-rs` delivery announces from one second are spaced as Reticulum 1.6.2 spaces them: one asked for in the same second waits 2.5 s.
- Embedders can show stamp work as it happens: `lxmf_core::stamp_events` reports message, propagation, and peering stamps started, finished, cancelled, or timed out.
- Links for Direct delivery, Offline Inbox downloads and peer sync find their stamped link-request keys off the main loop, so sending and syncing stay responsive while a key is made; keys an embedder supplies are used at once.
- Discovery stamps come from rsReticulum's discovery stamper alone.
- `lxmd-rs --migrate-propagation-store` takes `--propagation-writers-stopped` (the earlier spelling still works), and propagation store messages name the propagation store.

## 1.5.3 - 2026-12-12

- Built with rsReticulum 1.5.4.
- SQLite moves to rusqlite 0.43 (bundled SQLite from libsqlite3-sys 0.40), clearing RUSTSEC-2026-0459 (CVE-2026-119375).
- Built on curve25519-dalek 5.1 and serde_json 1.0.157, clearing RUSTSEC-2026-0620, -0649, -0650 and -0659.

## 1.5.2 - 2026-12-08

- Built with rsReticulum 1.5.2.
- **`lxmd-rs` no longer rewrites every peer's file every 24 seconds.** Since 1.5.0 a busy propagation node rewrote each peer's full list of handled and queued messages, with fsync, on nearly every sync pass: hundreds of GB a day on a backbone. Peer state now lives in `peers.db` in the message store, one row per message, and only what changed is written, every 5 minutes. New peers, removed peers, and peering keys are written at once. After a crash, messages stored since the last write are queued for peers again.
- Peer files from earlier releases are moved into `peers.db` on first start. Going back to 1.5.1 or earlier starts without them: static peers are recreated from the config, and other peers return with their next announce.
- Handled-message lists no longer keep IDs of messages that have left the store.
- A split Resource arriving on a reusable Direct link is dropped once its segments pass its advertised size, so a peer can't advertise a few bytes and send gigabytes.
- MessagePack from propagation nodes, peers, and Direct links is decoded at most 63 containers deep, as messages already are, instead of rmpv's 512, which overflowed the stack of a debug build.

## 1.5.1 - 2026-11-18

- **Follows Python LXMF 1.3.1** with Reticulum 1.6.1 (rsReticulum 1.5.1), and reports LXMF 1.3.1, propagation-node announces included.
- Message, propagation-node, and peering stamps are accepted in both workblock forms: the non-expanded one LXMF senders are moving to, tried first, then the expanded one. A stamp's value comes from the form that passed. Generation stays expanded until senders switch.
- Discovery stamps are validated in both forms through rsReticulum's discovery stamper.

## 1.5.0 - 2026-11-13

### Added

- **Fractional stamp costs**: stamp costs can be fractional, as in LXMF 1.3.0, and announces carry them where LXMF 1.3.0 reads them.
- **Stamped links**: delivery, propagation downloads, and peer sync stamp their link requests when the destination asks for it, following Reticulum's `[stamps]` settings. With stamping on, `lxmd-rs` also stamps its own announces.

### Fixed and improved

- `lxmd-rs` reads its config as Python's `lxmd` does: a malformed value, or a stamp cost of 100 or more, now stops it instead of being replaced by a default. It writes a default config on first run and, as a service, logs to `logfile` in its config directory.
- `lxmd-rs --version` prints `lxmd-rs 1.5.0 (LXMF 1.3.0, Reticulum 1.6.0)`, and it logs at Notice by default.
- Control commands (`--status`, `--peers`, `--sync`, `--break`) wait for a path to the node within `--timeout`.
- Propagation nodes follow LXMF 1.3.0 in storage limits, peering, and sync, throttle peers that send invalid stamps, and announce LXMF 1.3.0 as their version.
- The propagation client waits for a path, reuses an open link, and reports a missing path, refused access, and a missing identity as separate failures.
- Outgoing messages reuse an open link to the same destination, and a link that closes no longer fails messages it already delivered.
- Paper messages are checked for duplicates, and messages are compressed only when the recipient says it supports it.
- Message ids and signatures match Python LXMF for messages packed by any encoder. Display names in announces are passed through unchanged; use `presentation::sanitize_name` before showing one.

### Build and compatibility

- Delivered message ids, stamp costs, and tickets are stored in `lxmf/state.db`, the same SQLite store LXMF 1.3.0 uses, and ratchets and identities are left to Reticulum. The old cache files are imported on first start, and `lxmd-rs`'s old ratchet and identity files are removed: each contact's ratchet returns with its next announce. Going back to an older release starts without them.
- Breaking API changes are listed in the [1.5 migration guide](api/migrations/1.5.md); use the `~1.5.0` line with rsReticulum `~1.5.0`. The default `sqlite-store` feature builds a bundled SQLite, so builds need a C compiler.

## 1.4.0 - 2026-11-08

- Start a propagation node without rereading and flushing every stored message, so restarts with large stores no longer delay announces and hosting. Each message is still verified when it is served.
- Space `lxmd` announces like Python lxmd: the propagation and control announces follow their trigger by 20 seconds instead of going out together with the delivery announce, so Python transport nodes no longer hold the control announce after a restart. A node set not to announce at start now waits a full interval before its first periodic announce.
- Fall back from opportunistic to direct delivery whenever a message's content does not fit one encrypted packet, over 287 bytes, as in Python LXMF 1.2.0.
- `lxmd` learns the identities Reticulum validated before it subscribed to announces, and asks Reticulum for a missing identity before a propagation download, a delivery or a peer sync, as Python LXMF recalls them.
- Store a signed message so its delivery can resume after a restart under the same id. A message that is already queued is no longer queued twice.
- Generate deferred stamps in the order messages were sent, as Python LXMF does, so a reply no longer overtakes the message it answers.
- Keep a destination's identity in Reticulum once a message to it is delivered, as Python LXMF does. `lxmd` asks the shared instance when attached to one.
- Preserve each signed message exactly as received, including binary text and custom fields, and reject ambiguous field definitions.
- Remove downloaded messages from a propagation node only after the receiving application confirms durable acceptance. Failed items remain available for retry.
- Keep propagation messages encrypted in storage, quarantine untrusted legacy entries, and require storage recovery before a node becomes available.
- Keep stamps, encryption, and ticket state consistent across retries and restarts, and reject undecipherable messages instead of treating them as plaintext.
- Bound background delivery work, keep node downloads responsive during storage operations, and defer excess downloads without dropping valid messages during busy periods.
- Updated message construction and delivery APIs and require rsReticulum `~1.4.0`. Use the `~1.4.0` compatibility line for these source-breaking APIs.

## 1.3.0 - 2026-10-12

### Added

- Added delivery readiness hooks so applications can react promptly to incoming Link traffic and local send completion.
- Added support for updating pending Direct-message compression as peer capabilities become known.

### Fixed and improved

- Send oversized propagation `/get` and purge requests as request Resources,
  with sequential bounded chunks for larger inboxes. Match responses and
  Resource completion to the owning request, preserve partial downloads on
  failure, and keep healthy transfers alive beyond the former whole-phase
  timeout. Resource receipt alone is not successful purge completion.
- Kept active attachment transfers alive while data is moving and reduced delays between delivery steps.
- Corrected progress reporting for transfers split across multiple Resources by weighting each part by its payload size.
- Fixed intermittent propagation-node sync and unpeer failures caused by incorrectly encoded peer addresses.

### Build and compatibility

- Raised the host source-build minimum to Rust 1.89 and qualified the corresponding protocol dependency update.

- Migrated rsReticulum compatibility to the explicit `~1.3.0` line, including
  nullable interface discovery and bounded RNode announce admission.
- Updated the Python interoperability baseline to Reticulum 1.4.2 and LXMF 1.0.1, with separate LXMF 1.1.0 checks.


## 1.2.0 - 2026-08-17

- Added the exact-reexport `lxmf_core::message_api` facade, a compiled message
  example, and canonical/legacy external-consumer coverage while retaining all
  existing module paths and leaving router, delivery, propagation, wire, and
  persistence behavior unchanged.
- Classified `lxmf-core` as candidate stable and `lxmf-tools` as tool internal,
  with pinned CI-enforced public API snapshots and no visibility or signature
  change.
- Made source releases reproducible from an existing immutable component tag:
  packages are non-publishable by default and expose Rust 1.87 metadata,
  release builds use the committed lockfile and exact dependency commits,
  actions are commit-pinned, and CI verifies the release-source contract.
- Replaced temporary aspect-wide announce handlers in remote-control lookup
  with bounded validated destination recall, and made lxmd's delivery and
  propagation observers exact owned subscriptions with deterministic cleanup.
- Matched current Python LXMF 1.1.0's fresh `lxmd` direct-delivery Resource
  admission default of 1 decimal KB, while keeping the reusable router's
  separate 1000 KB library default and preserving explicit configured limits.
- Bound Direct-delivery, propagation-download, and propagation-sync Link
  initiators to the authenticated LRPROOF ingress interface before LRRTT,
  routed all established-Link traffic through ordered typed endpoints, and
  made reverse delivery proofs durable before plaintext publication.
- Bounded propagation-sync transport staging, scoped Link endpoint failures
  to their owning operation, and prevented Resource responses from becoming
  visible when their delivery proof cannot be retained.
- Made typed Link sends fail closed on rejected transport admission, delayed
  reverse plaintext and propagation responses until their proofs are reliably
  admitted, and made failed graceful closes unbind before deregistration.
- Added automatic pre-sign reply-ticket issue, signature-gated inbound
  learning, directional migration-safe persistence, and proof-gated delivery
  accounting, with live Python restart/reply interoperability.
- Made Opportunistic one-shot delivery wait for an authenticated Reticulum
  proof, with atomic receipt-first dispatch and bounded retries.
- Moved propagation-store persistence off the daemon loop through
  reserve/write/commit transactions so visibility, handled IDs and counters
  advance only after durable writes.
- Added coalescing announce handoff, live allow-list rotation and split
  peer-Resource convergence coverage.
- Made one-shot remote control commands wait for a real online Reticulum
  interface before opening their Link, avoiding stale-path startup loss.
- This source line targets the rsReticulum 1.2 dependency line and includes
  API evolution since the alpha-stage 1.1.0 source release.

## 1.1.0 - 2026-07-26

- Added bounded propagation-node admission, exact inbound Resource ownership,
  asynchronous validation, and peer-specific throttling.
- Completed live peer offer preparation, encrypted Resource synchronization,
  cancellation, and proof-gated convergence.
- Added public inbound Resource tracking and cancellation plus restart-safe
  persistence and packet/Resource deduplication.
- Unified safe name presentation and authoritative propagation transfer
  status, including restart protection.
- Aligned `lxmd-rs` delivery and stamp defaults with the proven Python LXMF
  compatibility target.
