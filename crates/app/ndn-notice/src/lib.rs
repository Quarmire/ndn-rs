//! Notices (M2; `docs/specs/notice.md`).
//!
//! Every policy has one sync group. A device that writes under the policy signs numbered
//! notices, each listing the full names of new versions; a device that follows the group
//! fetches what they name. A notice decides nothing: whether a version counts is
//! `ndn-policy`'s verdict alone.

mod refusal;
pub mod wire;

pub use wire::{Notice, group_of};

#[cfg(test)]
mod tests;
