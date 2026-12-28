//! Live data for the members of a collection: one device's emissions, sealed once and carried as
//! frames to every member that listens now (the frame, its key schedule, the messages, the
//! checkpoints: `docs/specs/channel.md`).

mod aead;
#[cfg(test)]
pub(crate) mod alloc_probe;
mod api;
mod bar;
mod carrier;
mod channels;
mod checkpoint;
mod control;
mod core;
mod fifo;
mod frag;
mod frame;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the answer to an ask passes them")
)]
mod gates;
mod history;
mod items;
mod key;
mod latest;
mod limits;
mod local;
mod message;
mod queues;
mod refusal;
mod replay;
mod ring;
mod route;
mod rt;
mod rx;
mod rx_hold;
mod rx_names;
mod sessions;
mod table;
mod task;
mod tx;
mod varint;
mod verify;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "asks, answers and announces are written in them")
)]
mod wire;

#[cfg(test)]
mod carrier_kit;
#[cfg(test)]
mod checkpoint_flow_tests;
#[cfg(test)]
mod corpus_tests;
#[cfg(test)]
mod frag_tests;
#[cfg(test)]
mod kit;
#[cfg(test)]
mod local_tests;
#[cfg(test)]
mod proof_tests;
#[cfg(test)]
mod route_tests;
#[cfg(test)]
mod rx_tests;
#[cfg(test)]
mod task_tests;
#[cfg(test)]
mod tx_tests;

pub use crate::api::{Channels, Got, Live, Message, Mode, Notice, Select};
pub use crate::core::{Core, Epoch, Parties};
pub use crate::items::Items;

/// The map of the per-message paths: `foldhash` is seeded per map, as SipHash is, and the
/// keys are the device's own or were authenticated before they were inserted.
type FastMap<K, V> = std::collections::HashMap<K, V, foldhash::fast::RandomState>;
