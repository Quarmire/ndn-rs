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
//!
//! The in-memory loopback link [`test_kit`] is compiled for tests and behind the cargo feature
//! `attach`, which is also where the holder's dispatcher and the attached node live (they need
//! a link, and the link is Linux's).

pub mod auth;
pub mod link;
pub mod wire;

#[cfg(any(test, feature = "attach"))]
pub mod test_kit;

#[cfg(test)]
mod link_tests;
#[cfg(test)]
mod wire_tests;
