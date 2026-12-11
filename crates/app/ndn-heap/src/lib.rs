//! The data layer: one hash-chained log per (writer, space), membership as
//! an operation fold in which removal wins, epoch keys delivered by a grant
//! pull, the entry a sync notice names fetched directly, one newest-wins
//! register, and durability by sequence reservation. The normative text,
//! wire format included, is `ndn-rs/docs/specs/heap.md`.
//!
//! Under construction (Stage 3 of the re-founding): modules land one at a
//! time behind a `wip-<module>` feature; the public API is exported when the
//! last of them has.

#![cfg_attr(docsrs, feature(doc_cfg))]
#![deny(missing_docs)]

mod rt;
pub mod wire;

pub mod attach;
mod chan;
mod error;
mod face_up;
mod fetch;
mod fold;
#[cfg(test)]
mod forget_tests;
#[cfg(test)]
mod heads_tests;
mod heard;
mod herald;
pub mod host;
#[cfg(test)]
mod lazy_tests;
mod limit;
mod log;
mod node;
mod pieces;
mod query;
mod register;
mod reserve;
mod revocation;
mod seal;
mod serve;
mod space;
mod store;
#[cfg(feature = "attach")]
mod store_gate;
#[cfg(test)]
mod surface_tests;
mod sync;
#[cfg(test)]
mod test_kit;
mod text;
pub use text::words as peer_words;
mod trust;

pub use crate::chan::bar::IngressBar;
pub use crate::chan::carrier::{
    Carrier, CarrierFuture, CarrierHost, CarrierRefused, DelegatedOffered, RelayBound,
    RelayRingOffered, RingAttached, RingItem, RingOffered, RingReader, RingRefused,
};
pub use crate::chan::config::{
    CHECKPOINT_DEFAULT, CHECKPOINT_MAX, CHECKPOINT_MIN, ChannelConfig, VERIFY_EPSILON,
};
pub use crate::chan::error::ChanError;
pub use crate::chan::evidence::{
    ChannelEvidence, EVIDENCE_KEPT, EVIDENCE_OCTETS, EVIDENCE_PART_KEPT, EVIDENCE_VERSION,
    EvidenceDigest, EvidenceError, EvidenceKind,
};
pub use crate::chan::items::Items;
pub use crate::chan::route::{DATAGRAM_FRAME_MAX, SIDE_TTL};
pub use crate::chan::rx::{Delivery, Dropped};
pub use crate::chan::sessions::{ChannelInfo, EndReason};
pub use crate::chan::verbs::{
    Author, Congestion, EmitError, EmitOptions, Emitted, GetNotice, GetOptions, Got, HEADS_MAX,
    Heads, Kept, Kind, Live, LiveEnd, Mode, Modes, STAND_MAX, STANDING_BYTES_MAX,
    STANDING_NAMES_MAX, Select, StateNotices, Trust, Window,
};
pub use crate::chan::verify::UNVERIFIED_MAX;
pub use crate::chan::wire::{ChannelMode, RefusalCode};
pub use crate::error::{Access, Cut, HeapError, IntroRefused, NextStep, Refusal, Timestamp};
pub use crate::fold::Readers;
pub use crate::log::{Alert, Members};
pub use crate::node::{Clock, Config, Node, Transport};
pub use crate::query::{
    ANSWER_MAX_CHANNEL, ANSWER_MAX_DEFAULT, Answered, AppRefusal, Ask, Asker, CHANNEL_QUERY_MAX,
    DEADLINE_MAX, Handler, HandlerFuture, ProofError, ProvenAnswer, QUERY_MAX, Query, QueryError,
    QueryId, QueryPath, REFUSAL_TEXT_MAX, Reply, SERVE_PREFIX_MAX, SERVE_PREFIXES_MAX, ServeError,
    Serving, TARGETS_MAX, Targets, VerifiedAnswer, Via,
};
pub use crate::register::{EntryId, Item};
pub use crate::revocation::{CutBound, CutProposal};
pub use crate::space::{
    ASKED_MAX, FORGET_MAX, FORGET_VISIT_MAX, Follower, Forget, Forgotten, Heap, HeldHeap,
    MERGED_MAX, MembersChange, Merged, PUTS_MAX, PutOne, PutOptions, Share,
};
pub use crate::trust::{Adopter, Scoping};
// The API takes and returns names; a caller needs no `ndn-packet` dependency for them.
pub use ndn_packet::Name;
