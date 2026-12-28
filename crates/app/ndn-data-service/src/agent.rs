//! What the service needs of the person's agent, which holds the keys, the forwarder and the
//! links.

use std::sync::Arc;

use bytes::Bytes;
use ndn_access::PersonOpen;
use ndn_access::wire::WRAPPED_LEN;
use ndn_app::Connection;
use ndn_packet::Name;
use ndn_refusal::Refused;
use ndn_security::ContentKey;
use ndn_signer::{BoxFuture, OpenFuture, PacketSigner};
use tokio::sync::{mpsc, watch};

/// Whose device this is, and the key it signs with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Me {
    pub person: Name,
    pub device: Name,
    /// The key's name.
    pub key: Name,
    /// The raw Ed25519 public key.
    pub public: [u8; 32],
}

/// The role of the program that keeps the person's collections, held until it is dropped.
pub struct Serving {
    /// Every key the person marked as suspected, and since when (ms).
    pub marks: Vec<(Name, u64)>,
    /// What changes from now on. Its end is the agent's.
    pub events: mpsc::Receiver<Event>,
}

/// What the agent tells the service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Every key marked as suspected now, and since when (ms).
    Marks(Vec<(Name, u64)>),
    /// This device's certificate was renewed: [`Agent::chain`] gives the new one.
    Chain,
}

/// The person's agent.
pub trait Agent: Send + Sync {
    fn me(&self) -> Me;

    /// Signs as this device.
    fn signer(&self) -> Arc<dyn PacketSigner>;

    /// Take the role. `RetryLater` while another program of this person has it.
    fn serve(&self) -> BoxFuture<'_, Result<Serving, Refused>>;

    /// A connection of its own to the forwarder, a new one each time.
    fn connection(&self) -> BoxFuture<'_, Result<Arc<dyn Connection>, Refused>>;

    /// This device's certificate, then its issuers'.
    fn chain(&self) -> BoxFuture<'_, Result<Vec<Bytes>, Refused>>;

    /// The trust contexts of every person the agent keeps, as they were signed: the newest, and
    /// the first one of a person whose name proves their key.
    fn contexts(&self) -> watch::Receiver<Arc<Vec<Bytes>>>;

    /// This person's reader tags under the list's tag key `t_pub`.
    fn tags<'a>(&'a self, t_pub: &'a [u8; 32]) -> BoxFuture<'a, Result<Vec<[u8; 16]>, Refused>>;

    /// The content key in `wrapped`, the value of the key packet `name`.
    fn unwrap<'a>(
        &'a self,
        t_pub: &'a [u8; 32],
        name: &'a Name,
        wrapped: &'a [u8; WRAPPED_LEN],
    ) -> BoxFuture<'a, Result<ContentKey, Refused>>;

    /// Let the forwarder and the links carry these groups and these persons' names: the whole
    /// set, in place of the last one.
    fn carry<'a>(
        &'a self,
        groups: &'a [Name],
        persons: &'a [Name],
    ) -> BoxFuture<'a, Result<(), Refused>>;
}

/// Opens lists with the keys the agent holds.
pub(crate) struct AgentKeys(pub(crate) Arc<dyn Agent>);

impl PersonOpen for AgentKeys {
    fn unwrap<'a>(
        &'a self,
        t_pub: &'a [u8; 32],
        name: &'a Name,
        wrapped: &'a [u8; WRAPPED_LEN],
    ) -> OpenFuture<'a, Result<ContentKey, Refused>> {
        self.0.unwrap(t_pub, name, wrapped)
    }

    fn tags<'a>(&'a self, t_pub: &'a [u8; 32]) -> OpenFuture<'a, Result<Vec<[u8; 16]>, Refused>> {
        self.0.tags(t_pub)
    }
}
