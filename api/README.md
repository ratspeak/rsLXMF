# Rust API

This guide describes the 1.6.0 API, published as v1.6.0. Application code should use `lxmf_core::message_api`, which
re-exports the message types without wrappers. The equivalent module-qualified
paths remain available. The [1.6 migration guide](migrations/1.6.md) covers the move from 1.5; the [1.5 migration guide](migrations/1.5.md) covers
the changes since 1.4.0. The [1.6.1 migration guide](migrations/1.6.1.md) covers the unreleased move of
peer sync, Offline Inbox downloads and message delivery onto rsReticulum's
runtime Link.

The compiled `lxmf-core` `message` example demonstrates message construction,
signing, packing, and unpacking through this path.

## Stability

The 1.5 line follows LXMF 1.3.0. It makes stamp costs and values `f64`, keeps
the router's delivered ids, stamp costs, and tickets in LXMF's SQLite state
store, and marks the router and daemon configuration structs
`#[non_exhaustive]`. See the [1.5 migration guide](migrations/1.5.md).

`lxmf-core` is candidate stable, but that classification does not make every
public implementation detail a permanent API. The message facade is the
recommended application path. Router ownership, delivery orchestration,
propagation clients and nodes, handlers, persistence representations,
admission machinery, Link-delivery state, and raw Reticulum channels remain
provisional module-qualified APIs.

`lxmf-tools` supports the `lxmd-rs` binary and is not a public library
integration target.

Choosing the facade instead of the equivalent module-qualified path does not
change behavior. Upgrading from 1.3 to 1.4, and from 1.4 to 1.5, does change
message and persistence APIs; follow the migration guides. Further reductions
to the broader module tree require a reviewed API diff, downstream migration,
and an explicit version decision.

## Delivery-owner integration

`DeliveryLinks` (the `runtime` feature) carries Direct and propagated messages
over rsReticulum's runtime Links, as `LXMRouter.process_outbound` does. The
router plans each message; the embedder hands `DeliverOverLink` actions to
`start_direct` or `start_propagated` and reports `link_state`,
`propagation_link_state` and `owns` back in `OutboundInputs`. Each message ends
in one `DeliveryResult`: `Complete`, `Rejected`, or `Failed`, after which the
router's `outbound_link_closed` handles the Link as Python's CLOSED branch does.
`poll_ready` wakes one embedding task for `tick`; keep periodic ticks too.

Identified inbound Links become backchannels with `register_backchannel`, given
a `LinkHandle` for the responder Link (`DestinationHandle::link` or
`LinkHandle::responder`); report closed ones with `backchannel_closed`. After a
first delivery a direct Link identifies and takes the peer's packets and
Resources up to `set_inbound_resource_limit_bytes`, through the inbound packet
sender and the optional accept, completion and concluded handlers. Share the
propagation node's Link with Offline Inbox downloads by giving the pool
`PropagationClient::link_slot`. When an announce rules out compression,
`disable_pending_direct_compression` covers messages not yet on their Link.

## Propagation-node integration

`PropagationPeering` (the `runtime` and `sqlite-store` features) runs a
propagation node's peers over the embedder's `LxmRouter` and a shared
`PropagationNode`, as `LXMRouter.jobs()` does: open it on the store, feed it
announces, stored messages and incoming syncs, and call `tick` and `poll`. See
the [1.6.1 migration guide](migrations/1.6.1.md#propagation-node-peering).

## Compatibility checks

The `api/` directory contains the evidence used by CI:

- `stability.json` records package tiers, compatibility baselines, and snapshot
  hashes;
- `snapshots/` records the explicit all-feature Apple ARM64 Rust API and the
  manifest, feature, dependency, target, and MSRV contract; and
- `fixtures/` compiles recommended and retained imports as an external
  consumer.

These checks catch accidental changes, but they do not replace platform builds,
wire and persistence tests, Python interoperability, or manual review. The API
snapshot omits auto-derived, auto-trait, and blanket implementations and is not
by itself a complete SemVer verdict.

Run the checks with:

```sh
python3 tools/check-api-baseline.py
python3 tools/check-api-manifest.py
python3 tools/check-api-compatibility.py
cargo check --manifest-path api/fixtures/Cargo.toml --locked
```

After reviewing an API change, run
`python3 tools/check-api-baseline.py --update` and commit the source and snapshot
changes together. CI compares snapshots with the current source; compatibility
checks retain the historical baseline.
