//! The data core of another program, over its socket (`docs/specs/data-service.md`, Another
//! program's data core).

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use ndn_app::Connection;
use ndn_channel::{Channels, Core, CoreFuture, Epoch, Found, Parties, Standing};
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_packet::fields::FieldError;
use ndn_policy::{Changed, PolicyId, Signer};
use ndn_refusal::Refused;
use ndn_signer::PacketSigner;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::queue::Queue;
use crate::refusal;
use crate::tied::Tied;
use crate::wire::{self, Ask, Done, Hello, Mine, Push, Record, broken};

/// How long the service may take to take this program in.
const WELCOME_WITHIN: Duration = Duration::from_secs(10);
/// The most octets of names in one request for objects; more are asked in several.
const NAMES_MAX: usize = wire::RECORD_MAX / 2;

/// The data core of the program that keeps the person's collections on this device, for a
/// program of its own with [`Channels`] of its own.
///
/// When that program ends, or the socket does, this ends for good: whatever waits and whatever
/// is asked later is refused `RetryLater` 134, every collection's epoch moves, so that nothing
/// more is sealed or believed by what was true before, and [`moved`](Core::moved) ends.
pub struct RemoteCore {
    link: Arc<Link>,
    /// The last epoch of each collection in the core before this one.
    before: HashMap<PolicyId, u64>,
}

impl std::fmt::Debug for RemoteCore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteCore")
            .field("ended", &self.link.end.is_cancelled())
            .finish_non_exhaustive()
    }
}

/// A collection's epoch: what the service told, on top of where an earlier core ended.
#[derive(Default)]
struct Row {
    base: u64,
    now: AtomicU64,
}

struct Waiting {
    tell: oneshot::Sender<Result<Bytes, Refused>>,
    /// The answer names a signer, to be known before anything later is told of it.
    names: bool,
    /// Of an answer in parts: how long it is, and what came.
    parts: Option<(usize, BytesMut)>,
}

struct State {
    /// `None` once it ended.
    waiting: Option<HashMap<u32, Waiting>>,
    last: u32,
    mine: Mine,
    /// By the digest of the key.
    signers: HashMap<[u8; 32], (Signer, Result<u64, Refused>)>,
    changed: Queue,
    moved: Option<watch::Sender<u64>>,
}

struct Link {
    st: Mutex<State>,
    epochs: Mutex<HashMap<PolicyId, Arc<Row>>>,
    out: mpsc::UnboundedSender<Bytes>,
    asks: Semaphore,
    end: CancellationToken,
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
        let (mut from, mut to) = tokio::io::split(socket);
        let hello = Hello {
            version: wire::VERSION,
            pass,
            label: label.into(),
        };
        let greeted = async {
            let hello = wire::record(wire::HELLO, 0, &hello.encode());
            to.write_all(&hello).await?;
            wire::read_record(&mut from, wire::RECORD_MAX).await
        };
        let greeted = tokio::time::timeout(WELCOME_WITHIN, greeted).await;
        let answer = greeted
            .unwrap_or_else(|late| Err(late.into()))
            .map_err(refusal::no_service)?
            .ok_or_else(|| refusal::no_service("it closed the connection"))?;
        let mine = match answer.typ {
            wire::WELCOME => Mine::decode(&answer.body).map_err(refusal::upgrade)?,
            wire::REFUSED => {
                return Err(wire::decode_refused(&answer.body).unwrap_or_else(refusal::upgrade));
            }
            typ => return Err(refusal::upgrade(format_args!("it answers with a {typ}"))),
        };

        let (out, mut next) = mpsc::unbounded_channel::<Bytes>();
        let end = CancellationToken::new();
        let link = Arc::new(Link {
            st: Mutex::new(State {
                waiting: Some(HashMap::new()),
                last: 0,
                mine,
                signers: HashMap::new(),
                changed: Queue::default(),
                moved: Some(watch::Sender::new(0)),
            }),
            epochs: Mutex::default(),
            out,
            asks: Semaphore::new(wire::ASKS_MAX),
            end: end.clone(),
        });
        let (reads, stop) = (Arc::clone(&link), end.clone());
        tokio::spawn(async move {
            let done = stop.run_until_cancelled(reads.read(&mut from)).await;
            if let Some(Err(e)) = done {
                tracing::warn!(%e, "the program that keeps the collections isn't understood");
            }
            reads.ended();
        });
        tokio::spawn(end.run_until_cancelled_owned(async move {
            while let Some(record) = next.recv().await {
                // The reader sees the end too.
                if to.write_all(&record).await.is_err() {
                    return;
                }
            }
        }));
        let before = before.map(RemoteCore::epochs).unwrap_or_default();
        Ok(Arc::new(RemoteCore { link, before }))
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

    /// Where each collection's epoch is, also those only an earlier core knew.
    fn epochs(&self) -> HashMap<PolicyId, u64> {
        let mut all = self.before.clone();
        let rows = self.link.epochs.lock();
        all.extend((rows.iter()).map(|(p, row)| (p.clone(), row.now.load(Ordering::SeqCst))));
        all
    }

    fn row(&self, p: &PolicyId) -> Arc<Row> {
        let mut rows = self.link.epochs.lock();
        if let Some(row) = rows.get(p) {
            return Arc::clone(row);
        }
        let base = self.before.get(p).map_or(0, |last| last + 1);
        let row = Arc::new(Row {
            base,
            now: AtomicU64::new(base),
        });
        rows.insert(p.clone(), Arc::clone(&row));
        row
    }

    /// Ask, and read the answer with `decode`.
    async fn ask<T>(
        &self,
        ask: Ask,
        decode: impl FnOnce(&Bytes) -> Result<T, FieldError>,
    ) -> Result<T, Refused> {
        // What the service tells of its epoch from now on has a place.
        if let Some(p) = ask.of() {
            self.row(p);
        }
        let answer = self.link.ask(&ask).await?;
        decode(&answer).map_err(|e| {
            self.link.end.cancel();
            refusal::upgrade(e)
        })
    }
}

impl Drop for RemoteCore {
    fn drop(&mut self) {
        self.link.end.cancel();
    }
}

/// Takes back a request nobody waits for any more.
struct Given<'a> {
    link: &'a Link,
    request: u32,
}

impl Drop for Given<'_> {
    fn drop(&mut self) {
        let mut st = self.link.st.lock();
        let waiting = st.waiting.as_mut();
        if waiting.is_some_and(|w| w.remove(&self.request).is_some()) {
            let _ = self
                .link
                .out
                .send(wire::record(wire::STOP, self.request, &[]));
        }
    }
}

impl Link {
    async fn ask(&self, ask: &Ask) -> Result<Bytes, Refused> {
        let (typ, body) = ask.encode();
        if body.len() > wire::RECORD_MAX - 5 {
            return Err(refusal::too_long());
        }
        let _place = self.asks.acquire().await.map_err(|_| refusal::ended())?;
        let (tell, answer) = oneshot::channel();
        let request = {
            let mut st = self.st.lock();
            // Not 0, which stands for none; one that runs is 32 behind at most.
            st.last = st.last.checked_add(1).unwrap_or(1);
            let request = st.last;
            let waiting = Waiting {
                tell,
                names: matches!(ask, Ask::Authenticate { .. }),
                parts: None,
            };
            let all = st.waiting.as_mut().ok_or_else(refusal::ended)?;
            all.insert(request, waiting);
            let _ = self.out.send(wire::record(typ, request, &body));
            request
        };
        let _given = Given {
            link: self,
            request,
        };
        answer.await.unwrap_or_else(|_| Err(refusal::ended()))
    }

    /// Take in what the service tells, until it ends.
    async fn read(&self, from: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
        while let Some(record) = wire::read_record(from, wire::RECORD_MAX).await? {
            self.take(record).map_err(broken)?;
        }
        Ok(())
    }

    fn take(&self, record: Record) -> Result<(), FieldError> {
        let of = match record.typ {
            wire::DONE | wire::PART | wire::REFUSED => record.request,
            typ => return self.told(Push::decode(typ, &record.body)?),
        };
        let mut st = self.st.lock();
        let State {
            waiting, signers, ..
        } = &mut *st;
        // Given up meanwhile, or ended.
        let Some(waiting) = waiting.as_mut() else {
            return Ok(());
        };
        let Some(mut one) = waiting.remove(&of) else {
            return Ok(());
        };
        let wrong = |why: &str| FieldError::Shape(why.into());
        let answer = match (record.typ, one.parts.take()) {
            (wire::REFUSED, _) => Err(wire::decode_refused(&record.body)?),
            (wire::DONE, None) => match Done::decode(&record.body)? {
                Done::Whole(octets) => Ok(octets),
                Done::InParts(size) if size <= wire::ANSWER_MAX => {
                    let size = size as usize;
                    one.parts = Some((size, BytesMut::with_capacity(size)));
                    waiting.insert(of, one);
                    return Ok(());
                }
                Done::InParts(_) => return Err(wrong("an answer longer than any")),
            },
            (wire::PART, Some((size, mut got))) => {
                got.extend_from_slice(&record.body);
                match (record.body.is_empty(), got.len()) {
                    (true, n) if n == size => Ok(got.freeze()),
                    (false, n) if n <= size => {
                        one.parts = Some((size, got));
                        waiting.insert(of, one);
                        return Ok(());
                    }
                    _ => return Err(wrong("an answer isn't as long as it says")),
                }
            }
            _ => return Err(wrong("an answer goes on that didn't begin")),
        };
        if let (Ok(octets), true) = (&answer, one.names) {
            let (signer, until) = wire::decode_known(octets)?;
            signers.insert(signer.key_digest, (signer, until));
        }
        // Who asked may have gone.
        let _ = one.tell.send(answer);
        Ok(())
    }

    fn told(&self, push: Push) -> Result<(), FieldError> {
        // An epoch moves before anything else is done with what comes behind it.
        if let Push::Epoch(p, n) = &push
            && let Some(row) = self.epochs.lock().get(p)
        {
            let now = row.base.saturating_add(*n);
            row.now.fetch_max(now, Ordering::SeqCst);
        }
        let mut st = self.st.lock();
        match push {
            Push::Epoch(..) => {}
            Push::Changed(changed) => st.changed.add(&changed),
            Push::Stands { digest, until } => match until {
                Some(until) => {
                    if let Some(known) = st.signers.get_mut(&digest) {
                        known.1 = until;
                    }
                }
                None => {
                    st.signers.remove(&digest);
                }
            },
            Push::Mine(mine) => st.mine = mine,
        }
        if let Some(moved) = &st.moved {
            moved.send_modify(|n| *n += 1);
        }
        Ok(())
    }

    fn ended(&self) {
        self.end.cancel();
        self.asks.close();
        let (waiting, moved) = {
            let mut st = self.st.lock();
            (st.waiting.take(), st.moved.take())
        };
        for row in self.epochs.lock().values() {
            row.now.fetch_add(1, Ordering::SeqCst);
        }
        // Only now does anybody hear of it.
        drop((waiting, moved));
    }
}

impl Core for RemoteCore {
    fn epoch_of(&self, p: &PolicyId) -> Epoch {
        let row = self.row(p);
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
            Ok((parties, self.row(p).base.saturating_add(epoch)))
        })
    }

    fn me(&self) -> Result<Signer, Refused> {
        let st = self.link.st.lock();
        match st.waiting {
            Some(_) => Ok(st.mine.signer.clone()),
            None => Err(refusal::ended()),
        }
    }

    fn stands(&self, s: &Signer) -> Result<u64, Refused> {
        let st = self.link.st.lock();
        if st.waiting.is_none() {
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
