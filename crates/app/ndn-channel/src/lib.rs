//! Live data for the members of a collection: one device's emissions, sealed once and carried as
//! frames to every member that listens now (the frame, its key schedule, the messages, the
//! checkpoints: `docs/specs/channel.md`).

// Nothing sends or receives yet: the sender and the receiver are the users of these parts.
#![expect(dead_code)]

mod aead;
#[cfg(test)]
pub(crate) mod alloc_probe;
mod checkpoint;
mod control;
mod core;
mod fifo;
mod frag;
mod frame;
mod gates;
mod history;
mod key;
mod latest;
mod limits;
mod message;
mod queues;
mod refusal;
mod replay;
mod ring;
mod rt;
mod rx_hold;
mod rx_names;
mod table;
mod varint;
mod wire;

#[cfg(test)]
mod corpus_tests;

pub use crate::core::{Core, Epoch, Parties};

/// The map of the per-message paths: `foldhash` is seeded per map, as SipHash is, and the
/// keys are the device's own or were authenticated before they were inserted.
type FastMap<K, V> = std::collections::HashMap<K, V, foldhash::fast::RandomState>;
