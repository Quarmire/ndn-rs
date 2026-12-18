//! Writer authority over `ndn-object` versions (`docs/specs/policy.md`).
//!
//! The `POLICY` wire (0x08AF, 0x08B1–0x08BF) is a `pol` version's value: the scope, the full
//! writer list and the complete standing removal set of a policy (owner `O`, `pid`).

mod refusal;
pub mod wire;

pub use wire::{
    Checkpoint, Cut, FromPos, Keep, PolicyBody, PolicyId, Readmit, Removal, Tip, Unknown,
};

#[cfg(test)]
mod tests;
