use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use ndn_packet::Name;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_refusal::Refused;

use crate::{BoxFuture, PacketSigner};

/// Calls per verb, and packets returned to callers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Calls {
    pub sign: u64,
    pub sign_many: u64,
    pub sign_interest: u64,
    pub packets: u64,
}

/// A [`PacketSigner`] that counts what passes through it to `inner` (feature `test-kit`).
#[derive(Debug)]
pub struct CountingSigner<P> {
    inner: P,
    sign: AtomicU64,
    sign_many: AtomicU64,
    sign_interest: AtomicU64,
    packets: AtomicU64,
}

impl<P: PacketSigner> CountingSigner<P> {
    pub fn new(inner: P) -> Self {
        Self {
            inner,
            sign: AtomicU64::new(0),
            sign_many: AtomicU64::new(0),
            sign_interest: AtomicU64::new(0),
            packets: AtomicU64::new(0),
        }
    }

    /// The counts so far.
    pub fn calls(&self) -> Calls {
        Calls {
            sign: self.sign.load(Ordering::SeqCst),
            sign_many: self.sign_many.load(Ordering::SeqCst),
            sign_interest: self.sign_interest.load(Ordering::SeqCst),
            packets: self.packets.load(Ordering::SeqCst),
        }
    }

    fn returned(&self, n: usize) {
        self.packets.fetch_add(n as u64, Ordering::SeqCst);
    }
}

impl<P: PacketSigner> PacketSigner for CountingSigner<P> {
    fn key(&self) -> &Name {
        self.inner.key()
    }

    fn sign<'a>(&'a self, data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        self.sign.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let packet = self.inner.sign(data).await?;
            self.returned(1);
            Ok(packet)
        })
    }

    fn sign_many<'a>(
        &'a self,
        data: Vec<DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>> {
        self.sign_many.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let packets = self.inner.sign_many(data).await?;
            self.returned(packets.len());
            Ok(packets)
        })
    }

    fn sign_interest<'a>(
        &'a self,
        interest: InterestBuilder,
    ) -> BoxFuture<'a, Result<Bytes, Refused>> {
        self.sign_interest.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let packet = self.inner.sign_interest(interest).await?;
            self.returned(1);
            Ok(packet)
        })
    }
}
