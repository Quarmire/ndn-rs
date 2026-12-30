//! Signed objects by exact name (`docs/specs/object.md`).
//!
//! **M1a** ([`Store`], [`Net`]): any signed Data, stored at its full name and served and
//! fetched byte for byte; values over one packet in pieces that verify by digest alone; a
//! forget by hand. It checks no signature and parses no Content.
//!
//! **M1b** ([`Objects`]): the `OBJECT` version envelope at
//! `/<W>/32=<kw>/<root>/<readable…>/162=<VersionDigest>`, signed through a
//! [`ndn_signer::PacketSigner`], at positions of a writer stream (`O_WSEQ`: signer key digest,
//! lane, seq) that the [`LocalLedger`] never issues twice, across a crash. It judges no
//! authority (that is `ndn-policy`).

mod held;
mod ledger;
mod net;
mod objects;
mod pieces;
mod refusal;
mod store;
mod wire;

pub use held::{HeldAsk, held_answer, held_ask};
pub use ledger::{LocalLedger, key_digest};
pub use net::{Net, REPLY_MAX};
pub use objects::{Admitted, Alert, Draft, Objects, Value};
pub use pieces::{CHUNK, FANOUT, PieceKind, piece_name, pieces_base};
pub use store::{Forget, Forgotten, Inserted, KeepPolicy, Store, VERSION_COPIES_MAX};
pub use wire::{
    Envelope, INLINE_MAX, KIND_ACL, KIND_ADDRESS, KIND_CAP, KIND_DATA_MIN, KIND_KEY, KIND_POL,
    KIND_SAID_AGAIN, O_BATCH, O_BLOB, O_INLINE, O_KIND, O_PARENT, O_PATH, O_POLICY, O_SEALED,
    O_WPREV, O_WSEQ, OBJECT, ObjectRoot, Oid, PARENTS_MAX, PRIVATE, SHARED, VALUE_MAX,
    VERSION_NAME_MAX, VersionName, envelope, is_for_few, is_value, version_digest,
};

#[cfg(test)]
mod tests;
