//! The program part that keeps a person's shared collections on one device
//! (`docs/specs/data-service.md`): one [`Service`] for each person and device, over one store,
//! signing in the name of the device through the person's [`Agent`].

mod address;
mod agent;
mod alerts;
mod answers;
mod apps;
mod budget;
mod contexts;
mod durable;
mod duties;
mod feed;
mod host;
mod index;
mod keys;
#[cfg(feature = "test-kit")]
pub mod kit;
mod live;
mod make;
mod out;
mod own_key;
mod peer;
mod places;
mod recovering;
mod refresh;
mod refusal;
mod revoke;
mod run;
mod service;
mod session;
mod sharers;
mod store;
mod suspects;
#[cfg(test)]
mod tests;
mod unasked;
mod values;
mod write;

pub use agent::{
    Agent, Allowed, App, AppId, Event, KeptOfKey, LostKey, Me, OtherDevice, Ready, Right, Serving,
    Told,
};
pub use feed::{Changes, FeedCore};
pub use ndn_data_client::{Alert, KeepSyncing, LetGo, Lost, Members, Sharing, Split, What};
pub use service::{Collection, Config, Ended, Service};
