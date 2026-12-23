//! Packet signing as a capability (`docs/specs/signer.md`).
//!
//! [`PacketSigner`] signs whole packets a caller built: a Data, several Data in order, or an
//! Interest. It never signs a bare byte region. A signed Interest's region is the name's
//! component TLVs (any types the caller chose), then AppParameters and InterestSignatureInfo;
//! [`LocalSigner`] refuses one whose first component is a Name TLV, since that region would
//! verify as a Data. The region primitive stays [`ndn_security::Signer`]; [`LocalSigner`] wraps
//! one. An agent-side signer (stage 7) implements the same trait and adds the scope rules of
//! signer.md. [`KeyOpener`] opens key packets to an [`OpenedKey`] for readers.

use std::pin::Pin;

use bytes::Bytes;
use ndn_packet::Name;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_refusal::Refused;

mod ledger;
pub use ledger::{Claim, Reservation, Signed, StreamKey, StreamLedger, ticket_input};

mod local;
pub use local::LocalSigner;

mod opener;
pub use opener::{KeyOpener, OpenFuture, OpenedKey, Unwrapped};

#[cfg(any(test, feature = "test-kit"))]
mod counting;
#[cfg(any(test, feature = "test-kit"))]
pub use counting::{Calls, CountingSigner};

/// A boxed `Send` future, so [`PacketSigner`] is object-safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Signs packets a caller built, as one key.
pub trait PacketSigner: Send + Sync {
    /// The name put in each packet's KeyLocator.
    fn key(&self) -> &Name;

    /// Signs one Data.
    fn sign<'a>(&'a self, data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>>;

    /// Signs each Data in order. On the first refusal it returns that refusal and no packet;
    /// nothing after it is signed. An empty input gives an empty output.
    fn sign_many<'a>(
        &'a self,
        data: Vec<DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>>;

    /// Signs one Interest (NDN signed Interest, v0.3 §5.4).
    fn sign_interest<'a>(
        &'a self,
        interest: InterestBuilder,
    ) -> BoxFuture<'a, Result<Bytes, Refused>>;
}

#[cfg(test)]
mod tests;
