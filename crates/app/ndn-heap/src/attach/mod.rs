//! Attach: a `Heap` in a process that does not hold the node (`SHAPES-ATTACH.md`).
//!
//! One process of a person's device **holds** the node (the agent, or the first app to start);
//! the others **attach** to it and use spaces through a link. This module is the shared ground
//! of both sides, and it builds everywhere (wasm32 included: no `std::os`, no `ring`):
//!
//! * [`link`]: the seam, [`AttachLink`](link::AttachLink). ndn-heap defines it and the program
//!   that owns the socket implements it.
//! * [`auth`]: what the holder asks of that program: [`AttachAuth`](auth::AttachAuth) (who may
//!   do what) and [`HolderSpaces`](auth::HolderSpaces) (how spaces are made and joined).
//! * [`wire`]: the codec of every record that crosses the link, with its limits.
//! * [`error_map`]: how a [`HeapError`](crate::HeapError) and its siblings cross as `REFUSED`
//!   and come out the other side as the same variant.
//!
//! Behind the cargo feature `attach` (they need a link, and the link is Linux's):
//!
//! * `holder`: the holder's dispatcher, `Dispatcher`, which serves each attached app's link: the
//!   kept and space verbs, a held `get` streamed as `WATCH`, the `SERVE` proxy.
//! * `limits`: what one app may cost the holder, `DispatcherLimits`.
//! * `state_hub`: the holder's one state `get` per open space, from which `SPACE_STATE` is pushed.
//!
//! The attached side, the same feature:
//!
//! * `node`: `AttachedNode`, what an app that does not hold the node uses
//!   where a holder uses a `Node`: the reader and writer tasks, the request table, the one-second
//!   rule, the registry of the live space cells.
//! * `space`: `AttachedSpace`, the backend of an attached [`Heap`](crate::Heap): the calls that
//!   cross, the local refusals, `RELEASE` when the last handle is dropped.
//! * `mirror`: the state mirror that answers `members()` and the other synchronous reads, and
//!   the set of entries a handle was told are applied.
//! * `feed`: the remote kept feed (the `Remote` source of `Items`' kept part) and the answers of
//!   an attached `get`.
//! * `serve`: the attached `serve`: `SERVE`, `QUESTION`, `REPLY`, `UNSERVE`.
//! * `outbox`: the app's two output queues and the writer's order.
//! * `test_kit`: the in-memory loopback link, also compiled for tests, with fault injection.

pub mod auth;
pub mod error_map;
pub mod link;
pub mod wire;

#[cfg(feature = "attach")]
pub(crate) mod channel;
#[cfg(feature = "attach")]
pub(crate) mod demote;
#[cfg(feature = "attach")]
pub mod extra;
#[cfg(feature = "attach")]
pub(crate) mod feed;
#[cfg(feature = "attach")]
pub mod holder;
#[cfg(feature = "attach")]
pub mod limits;
#[cfg(feature = "attach")]
pub(crate) mod mirror;
#[cfg(feature = "attach")]
pub mod node;
#[cfg(feature = "attach")]
mod outbox;
#[cfg(feature = "attach")]
mod promote;
#[cfg(feature = "attach")]
pub(crate) mod reader;
#[cfg(feature = "attach")]
mod rebind;
#[cfg(feature = "attach")]
pub(crate) mod serve;
#[cfg(feature = "attach")]
pub(crate) mod space;
#[cfg(feature = "attach")]
mod state_hub;

#[cfg(any(test, feature = "attach"))]
#[doc(hidden)]
pub mod test_kit;

#[cfg(all(test, feature = "attach"))]
mod demote_tests;
#[cfg(all(test, feature = "attach"))]
mod emit_tests;
#[cfg(all(test, feature = "attach"))]
mod equivalence_tests;
#[cfg(test)]
mod error_map_tests;
#[cfg(all(test, feature = "attach"))]
mod extra_tests;
#[cfg(all(test, feature = "attach"))]
mod holder_delegate_flow_tests;
#[cfg(all(test, feature = "attach"))]
mod holder_delegate_tests;
#[cfg(all(test, feature = "attach"))]
pub(crate) mod holder_kit;
#[cfg(all(test, feature = "attach"))]
mod holder_limits_tests;
#[cfg(all(test, feature = "attach"))]
mod holder_read_tests;
#[cfg(all(test, feature = "attach"))]
mod holder_security_tests;
#[cfg(all(test, feature = "attach"))]
mod holder_serve_tests;
#[cfg(all(test, feature = "attach"))]
mod holder_teardown_tests;
#[cfg(all(test, feature = "attach"))]
pub(crate) mod holder_tests;
#[cfg(all(test, feature = "attach"))]
mod kill_tests;
#[cfg(test)]
mod link_tests;
#[cfg(all(test, feature = "attach"))]
mod measure_tests;
#[cfg(all(test, feature = "attach"))]
mod node_kit;
#[cfg(all(test, feature = "attach"))]
mod node_security_tests;
#[cfg(all(test, feature = "attach"))]
mod node_tests;
#[cfg(all(test, feature = "attach"))]
mod promote_tests;
#[cfg(test)]
mod r9_wire_tests;
#[cfg(all(test, feature = "attach"))]
mod reader_flow_tests;
#[cfg(all(test, feature = "attach"))]
mod reader_tests;
#[cfg(all(test, feature = "attach"))]
mod reattach_tests;
#[cfg(test)]
mod wire_tests;
