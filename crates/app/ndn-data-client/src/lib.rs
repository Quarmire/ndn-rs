//! What a program needs to use the shared collections that another program of the person's keeps
//! on this device (`docs/specs/data-service.md`, Another program's data core): the records
//! between the two, and [`RemoteCore`], by which a program opens live channels of its own.

mod queue;
mod refusal;
mod remote;
#[cfg(test)]
mod tests;
mod tied;
mod types;
pub mod wire;

pub use queue::Queue;
pub use remote::RemoteCore;
pub use types::{Alert, KeepSyncing, LetGo, Lost, Members, News, Sharing, Split, What};
