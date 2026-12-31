//! Writer authority over `ndn-object` versions (`docs/specs/policy.md`).
//!
//! The `POLICY` wire (0x08AF, 0x08B1–0x08BF) is a `pol` version's value: the scope, the full
//! writer list and the complete standing removal set of a policy (owner `O`, `pid`).
//! [`Policy`] is the only admission path on a device running it: every copy is
//! authenticated ([`Trust`], step 2) before it is stored, and [`Policy::judge`] decides a
//! held version by §4.1's steps in order. Authority never walks ancestors: a `pol` version
//! is in force on its own content and its held parents (one level).

mod changes;
mod cut;
mod heads;
mod judge;
mod lineage;
mod policy;
mod records;
mod refusal;
mod revocation;
mod said_again;
mod trust;
mod waits;
pub mod wire;
pub use changes::{Changed, is_final};
pub use cut::{CutBound, RemovalCut};
pub use heads::Heads;
pub use judge::Verdict;
pub use policy::{
    Admitted, FallenAccess, Fetching, MayAnnounce, Members, NotAdopted, Policy, PolicyAlert,
    Ratified, Tainted,
};
pub use revocation::{ContextRevocations, Manifest, MarkRevocations, Revocation, RevocationSource};
pub use said_again::{Anew, Torn};
pub use trust::{Signer, Trust, TrustVerdict, ValidatorTrust};
pub use wire::{
    Checkpoint, Cut, FromPos, Keep, PolicyBody, PolicyId, Readmit, Removal, Tip, Unknown,
};

#[cfg(test)]
pub(crate) use policy::Caps;

#[cfg(test)]
mod tests;
