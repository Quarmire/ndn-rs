//! A core for streams that hold nothing up over one value: what is long, isn't here, or can't be
//! read is given by its version alone, and who reads the stream asks for it when it comes to it.

use std::sync::Arc;

use bytes::Bytes;
use ndn_channel::{Core, CoreFuture, Epoch, Found, Parties, Standing};
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_policy::{Changed, PolicyId, Signer};
use ndn_refusal::Refused;
use tokio::sync::watch;

/// Told from every value by where it is, not by what it says.
static LEFT_OUT: &[u8] = b"left out";

/// Whether `value` stands for one that was left out.
pub fn is_left_out(value: &Bytes) -> bool {
    std::ptr::eq(value.as_ptr(), LEFT_OUT.as_ptr())
}

pub struct LeavesOut {
    pub core: Arc<dyn Core>,
    /// Which values aren't even read.
    pub long: Box<dyn Fn(&VersionName) -> bool + Send + Sync>,
}

impl Core for LeavesOut {
    fn epoch_of(&self, p: &PolicyId) -> Epoch {
        self.core.epoch_of(p)
    }
    fn moved(&self) -> watch::Receiver<u64> {
        self.core.moved()
    }
    fn parties<'a>(&'a self, p: &'a PolicyId) -> CoreFuture<'a, Result<(Parties, u64), Refused>> {
        self.core.parties(p)
    }
    fn me(&self) -> Result<Signer, Refused> {
        self.core.me()
    }
    fn stands(&self, s: &Signer) -> Result<u64, Refused> {
        self.core.stands(s)
    }
    fn authenticate<'a>(
        &'a self,
        wire: &'a Bytes,
        carried: &'a [Bytes],
    ) -> CoreFuture<'a, Result<Signer, Refused>> {
        self.core.authenticate(wire, carried)
    }
    fn chain(&self) -> Vec<Bytes> {
        self.core.chain()
    }
    fn may_read<'a>(&'a self, p: &'a PolicyId) -> CoreFuture<'a, Result<(), Refused>> {
        self.core.may_read(p)
    }
    fn take_changed(&self) -> Changed {
        self.core.take_changed()
    }
    fn objects<'a>(
        &'a self,
        p: &'a PolicyId,
        of: Option<&'a [Name]>,
    ) -> CoreFuture<'a, Result<Option<Found>, Refused>> {
        self.core.objects(p, of)
    }
    fn together<'a>(
        &'a self,
        p: &'a PolicyId,
        oids: &'a [Name],
    ) -> CoreFuture<'a, Result<Option<Standing>, Refused>> {
        self.core.together(p, oids)
    }
    fn value<'a>(
        &'a self,
        p: &'a PolicyId,
        v: &'a VersionName,
        fetch: bool,
    ) -> CoreFuture<'a, Result<Bytes, Refused>> {
        Box::pin(async move {
            let left_out = || Ok(Bytes::from_static(LEFT_OUT));
            if (self.long)(v) {
                return left_out();
            }
            self.core.value(p, v, fetch).await.or_else(|_| left_out())
        })
    }
}
