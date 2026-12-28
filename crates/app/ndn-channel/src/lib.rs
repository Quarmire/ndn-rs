//! Live data for the members of a collection: one device's emissions, sealed once and carried as
//! frames to every member that listens now (the frame, its key schedule, the messages, the
//! checkpoints: `docs/specs/channel.md`).

mod aead;
#[cfg(test)]
pub(crate) mod alloc_probe;
mod announce;
mod answer;
mod api;
mod ask;
mod bar;
mod carrier;
mod channels;
mod checkpoint;
mod control;
mod core;
mod fifo;
mod frag;
mod frame;
mod gates;
mod history;
mod items;
mod kept;
mod key;
mod latest;
mod limits;
mod local;
mod local_core;
mod message;
mod names;
mod net;
mod queues;
mod read_clock;
mod refusal;
mod replay;
mod ring;
mod route;
mod rt;
mod rx;
mod rx_hold;
mod rx_names;
mod sessions;
mod since;
mod table;
mod task;
#[cfg(feature = "test-kit")]
pub mod test_kit;
mod tx;
mod varint;
mod verify;
mod wire;

#[cfg(test)]
mod bounds_tests;
#[cfg(test)]
mod carrier_kit;
#[cfg(test)]
mod checkpoint_flow_tests;
#[cfg(test)]
mod corpus_tests;
#[cfg(test)]
mod data_kit;
#[cfg(test)]
mod frag_tests;
#[cfg(test)]
mod hostile_tests;
#[cfg(test)]
mod kept_tests;
#[cfg(test)]
mod kit;
#[cfg(test)]
mod local_core_tests;
#[cfg(test)]
mod local_tests;
#[cfg(test)]
mod proof_tests;
#[cfg(test)]
mod route_tests;
#[cfg(test)]
mod rx_tests;
#[cfg(test)]
mod setup_tests;
#[cfg(test)]
mod task_tests;
#[cfg(test)]
mod tx_tests;

pub use crate::api::{Channels, Got, Kept, Live, Message, Mode, Notice, Select};
pub use crate::core::{Core, CoreFuture, Epoch, Found, Object, Parties, Standing};
pub use crate::items::Items;
pub use crate::local_core::LocalCore;

/// The map of the per-message paths: `foldhash` is seeded per map, as SipHash is, and the
/// keys are the device's own or were authenticated before they were inserted.
type FastMap<K, V> = std::collections::HashMap<K, V, foldhash::fast::RandomState>;
