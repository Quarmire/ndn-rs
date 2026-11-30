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
//! * `test_kit`: the in-memory loopback link, also compiled for tests, with fault injection.

pub mod auth;
pub mod error_map;
pub mod link;
pub mod wire;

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
pub(crate) mod serve;
#[cfg(feature = "attach")]
pub(crate) mod space;
#[cfg(feature = "attach")]
mod state_hub;

#[cfg(any(test, feature = "attach"))]
pub mod test_kit;

#[cfg(test)]
mod error_map_tests;
#[cfg(all(test, feature = "attach"))]
mod holder_kit;
#[cfg(all(test, feature = "attach"))]
mod holder_limits_tests;
#[cfg(all(test, feature = "attach"))]
mod holder_serve_tests;
#[cfg(all(test, feature = "attach"))]
mod holder_teardown_tests;
#[cfg(all(test, feature = "attach"))]
mod holder_tests;
#[cfg(test)]
mod link_tests;
#[cfg(all(test, feature = "attach"))]
mod node_kit;
#[cfg(all(test, feature = "attach"))]
mod node_tests;
#[cfg(test)]
mod wire_tests;
