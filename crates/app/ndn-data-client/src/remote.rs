//! The data core of another program, over its socket (`docs/specs/data-service.md`, Another
//! program's data core).

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use ndn_app::Connection;
use ndn_channel::{Channels, Core, CoreFuture, Epoch, Found, Parties, Standing};
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_packet::fields::FieldError;
use ndn_policy::{Changed, PolicyId, Signer};
use ndn_refusal::Refused;
use ndn_signer::PacketSigner;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

use crate::link::{Board, Link};
use crate::refusal;
use crate::tied::Tied;
use crate::wire::{self, Ask};

/// The most octets of names in one request for objects; more are asked in several.
const NAMES_MAX: usize = wire::RECORD_MAX / 2;

/// The data core of the program that keeps the person's collections on this device, for a
/// program of its own with [`Channels`] of its own.
///
/// When that program ends, or the socket does, this ends for good: whatever waits and whatever
/// is asked later is refused `RetryLater` 134, every collection's epoch moves, so that nothing
/// more is sealed or believed by what was true before, and [`moved`](Core::moved) ends.
pub struct RemoteCore {
    pub(crate) link: Arc<Link>,
}

impl std::fmt::Debug for RemoteCore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteCore")
            .field("ended", &self.link.end.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl RemoteCore {
    /// Speak with the service over `socket`: `pass` is what this program's agent gave it for
    /// that, `label` how the program calls itself. `before`: the core this one follows, whose
    /// epochs it goes on from.
    ///
    /// # Errors
    ///
    /// `RetryLater` 192 when nobody answers there, `Upgrade` 192 for another version, and what
    /// the service refuses with.
    pub async fn connect<S>(
        socket: S,
        pass: [u8; 16],
        label: &str,
        before: Option<&RemoteCore>,
    ) -> Result<Arc<RemoteCore>, Refused>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        Self::with_news(socket, pass, label, before, Board::new()).await
    }

    /// [`connect`](Self::connect), where what isn't the core's goes to `news`.
    pub(crate) async fn with_news<S>(
        socket: S,
        pass: [u8; 16],
        label: &str,
        before: Option<&RemoteCore>,
        news: Arc<Board>,
    ) -> Result<Arc<RemoteCore>, Refused>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let before = before.map(|b| b.link.epochs()).unwrap_or_default();
        let link = Link::connect(socket, pass, label, before, news).await?;
        Ok(Arc::new(RemoteCore { link }))
    }

    /// Channels over `conn`, a connection of their own to this device's forwarder, that sign with
    /// `signer`, this device's key. They end when this does.
    pub async fn channels(
        self: &Arc<Self>,
        signer: Arc<dyn PacketSigner>,
        conn: Arc<dyn Connection>,
        clock: fn() -> u64,
    ) -> Result<Arc<Channels>, Refused> {
        let device = self.me()?.device;
        let conn = Tied {
            conn,
            end: self.link.end.clone(),
        };
        let core = Arc::clone(self) as Arc<dyn Core>;
        Channels::open(core, signer, Arc::new(conn), device, clock).await
    }

    /// Returns once this has ended.
    pub async fn ended(&self) {
        self.link.end.cancelled().await;
    }

    /// Ask, and read the answer with `decode`.
    async fn ask<T>(
        &self,
        ask: Ask,
        decode: impl FnOnce(&Bytes) -> Result<T, FieldError>,
    ) -> Result<T, Refused> {
        Ok(self.link.ask(&ask, None, decode).await?)
    }
}

impl Drop for RemoteCore {
    fn drop(&mut self) {
        self.link.end.cancel();
    }
}

impl Core for RemoteCore {
    fn epoch_of(&self, p: &PolicyId) -> Epoch {
        let row = self.link.row(p);
        Arc::new(move || row.now.load(Ordering::SeqCst))
    }

    fn moved(&self) -> watch::Receiver<u64> {
        let st = self.link.st.lock();
        match &st.moved {
            Some(moved) => moved.subscribe(),
            None => watch::channel(0).1,
        }
    }

    fn parties<'a>(&'a self, p: &'a PolicyId) -> CoreFuture<'a, Result<(Parties, u64), Refused>> {
        Box::pin(async move {
            let ask = Ask::Parties(p.clone());
            let (parties, epoch) = self.ask(ask, wire::decode_parties).await?;
            Ok((parties, self.link.row(p).base.saturating_add(epoch)))
        })
    }

    fn me(&self) -> Result<Signer, Refused> {
        let st = self.link.st.lock();
        match st.has_ended() {
            false => Ok(st.mine.signer.clone()),
            true => Err(refusal::ended()),
        }
    }

    fn stands(&self, s: &Signer) -> Result<u64, Refused> {
        let st = self.link.st.lock();
        if st.has_ended() {
            return Err(refusal::ended());
        }
        if *s == st.mine.signer {
            return st.mine.until.clone();
        }
        match st.signers.get(&s.key_digest) {
            Some((known, until)) if known == s => until.clone(),
            _ => Err(refusal::unknown_key(&s.key)),
        }
    }

    fn authenticate<'a>(
        &'a self,
        wire: &'a Bytes,
        carried: &'a [Bytes],
    ) -> CoreFuture<'a, Result<Signer, Refused>> {
        Box::pin(async move {
            let ask = Ask::Authenticate {
                packet: wire.clone(),
                carried: carried.to_vec(),
            };
            self.ask(ask, wire::decode_known).await.map(|known| known.0)
        })
    }

    fn chain(&self) -> Vec<Bytes> {
        self.link.st.lock().mine.chain.clone()
    }

    fn may_read<'a>(&'a self, p: &'a PolicyId) -> CoreFuture<'a, Result<(), Refused>> {
        Box::pin(self.ask(Ask::MayRead(p.clone()), |_| Ok(())))
    }

    fn take_changed(&self) -> Changed {
        self.link.st.lock().changed.take()
    }

    fn objects<'a>(
        &'a self,
        p: &'a PolicyId,
        of: Option<&'a [Name]>,
    ) -> CoreFuture<'a, Result<Option<Found>, Refused>> {
        Box::pin(async move {
            let ask = |oids| Ask::Objects {
                of: p.clone(),
                oids,
            };
            let Some(of) = of else {
                return self.ask(ask(None), wire::decode_found).await;
            };
            let mut all = Found::default();
            // As one request would: each object once.
            let mut names = of.iter().collect::<HashSet<_>>().into_iter().peekable();
            loop {
                let (mut some, mut octets) = (Vec::new(), 0);
                while octets < NAMES_MAX
                    && let Some(name) = names.next()
                {
                    octets += name.encode_to_tlv().len() + 8;
                    some.push(name.clone());
                }
                let Some(found) = self.ask(ask(Some(some)), wire::decode_found).await? else {
                    return Ok(None);
                };
                all.objects.extend(found.objects);
                all.later.extend(found.later);
                if names.peek().is_none() {
                    return Ok(Some(all));
                }
            }
        })
    }

    fn together<'a>(
        &'a self,
        p: &'a PolicyId,
        oids: &'a [Name],
    ) -> CoreFuture<'a, Result<Option<Standing>, Refused>> {
        Box::pin(async move {
            let ask = Ask::Together {
                of: p.clone(),
                oids: oids.to_vec(),
            };
            self.ask(ask, wire::decode_standing).await
        })
    }

    fn value<'a>(
        &'a self,
        p: &'a PolicyId,
        v: &'a VersionName,
        fetch: bool,
    ) -> CoreFuture<'a, Result<Bytes, Refused>> {
        Box::pin(async move {
            let ask = Ask::Value {
                of: p.clone(),
                version: v.clone(),
                fetch,
            };
            self.ask(ask, |octets| Ok(octets.clone())).await
        })
    }
}
