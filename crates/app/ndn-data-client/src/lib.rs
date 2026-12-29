//! What a program needs to use the shared collections that another program of the person's keeps
//! on this device (`docs/specs/data-service.md`, §7b and §7d): [`Data`] and its [`Collection`]s,
//! the records between the two programs, and [`RemoteCore`], over which a program that isn't in
//! a sandbox has live channels of its own.

mod data;
mod items;
mod link;
mod queue;
mod refusal;
mod remote;
#[cfg(test)]
mod tests;
mod tied;
mod types;
pub mod wire;

pub use data::{Collection, Connecting, Data, Options, Session, Socket};
pub use items::Items;
pub use ndn_channel::{Got, Kept, Message, Mode, Notice, Select};
pub use ndn_join::{Code, CodeEntry, CodeState, Offer, Role};
pub use queue::Queue;
pub use remote::RemoteCore;
pub use types::{Alert, KeepSyncing, LetGo, Lost, Members, News, Sharing, Split, What};
