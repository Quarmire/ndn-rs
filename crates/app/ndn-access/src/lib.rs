//! Access per reader person (M3; `docs/specs/access.md`).
//!
//! A policy's access list is one object, `lid` derived from the policy (D4.2); each list
//! version (`/<O>/32=acl/<lid>/162=<vd>`) carries a fresh tag key and its reader list sealed
//! under a fresh content key (CK), and one key packet per reader
//! (`/<O>/32=key/<lid>/<A vd>/<B>/162=<vd>`) wraps that CK to the reader person's KeyRole-3
//! key. `P_ACL` names the current list version; values are sealed under it.

mod refusal;
pub mod wire;

pub use wire::{
    Acl, AskName, From, KeyName, ListName, ReaderEntry, ReaderList, held_answer,
    key_list_prefix, lid_of, list_prefix,
};

#[cfg(test)]
mod tests;
