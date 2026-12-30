//! One connection to the program that keeps the collections: what is asked over it, what comes
//! back, and what is told without being asked.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures::Stream;
use ndn_channel::{Message, Notice};
use ndn_packet::fields::FieldError;
use ndn_policy::{PolicyId, Signer};
use ndn_refusal::Refused;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, Semaphore, broadcast, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::queue::Queue;
use crate::refusal;
use crate::types::News;
use crate::wire::{self, Ask, Hello, Item, Load, Mine, Push, Record, Welcome, broken};

/// How long the service may take to take this program in: it may be opening its store.
const WELCOME_WITHIN: Duration = Duration::from_secs(30);

/// Why there is no answer.
#[derive(Debug)]
pub(crate) enum Fail {
    /// The connection ended. `heard`: the service may have had all of the request.
    Ended {
        heard: bool,
    },
    Refused(Refused),
}

impl From<Fail> for Refused {
    fn from(fail: Fail) -> Refused {
        match fail {
            Fail::Ended { .. } => refusal::ended(),
            Fail::Refused(e) => e,
        }
    }
}

/// The news told over the connection there is, for whoever asks later, and what comes.
#[derive(Debug)]
pub struct Board {
    told: Mutex<Vec<News>>,
    tell: broadcast::Sender<News>,
}

impl Board {
    /// What is told and not read yet; past it the oldest goes.
    const KEPT: usize = 64;

    pub fn new() -> Arc<Board> {
        Arc::new(Board {
            told: Mutex::default(),
            tell: broadcast::Sender::new(Self::KEPT),
        })
    }

    /// A new connection tells everything anew.
    pub(crate) fn clear(&self) {
        self.told.lock().clear();
    }

    pub(crate) fn listen(&self) -> (Vec<News>, broadcast::Receiver<News>) {
        let told = self.told.lock();
        (told.clone(), self.tell.subscribe())
    }

    fn told(&self, news: News) {
        let mut told = self.told.lock();
        if told.len() == Self::KEPT {
            told.remove(0);
        }
        told.push(news.clone());
        // Nobody may listen.
        let _ = self.tell.send(news);
    }
}

/// A collection's epoch: what the service told, on top of where an earlier connection ended.
#[derive(Default)]
pub(crate) struct Row {
    pub(crate) base: u64,
    pub(crate) now: AtomicU64,
}

struct Waiting {
    tell: oneshot::Sender<Result<Bytes, Refused>>,
    /// The answer names a signer, to be known before anything later is told of it.
    names: bool,
    /// Of an answer in parts: how long it is, and what came.
    parts: Option<(usize, BytesMut)>,
    /// What goes with the request once there is room for it.
    octets: Option<Bytes>,
    heard: Arc<AtomicBool>,
}

/// What came of a stream and wasn't taken yet.
#[derive(Default)]
struct Flow {
    items: VecDeque<(Item, u64)>,
    /// A message whose octets still come: how long they are, and what its first record weighs.
    parts: Option<(Message, usize, BytesMut, u64)>,
    /// The last item wasn't known: what comes behind it is of it.
    skips: bool,
    waker: Option<Waker>,
}

pub(crate) struct State {
    /// `None` once it ended.
    waiting: Option<HashMap<u32, Waiting>>,
    last: u32,
    pub(crate) mine: Mine,
    /// By the digest of the key.
    pub(crate) signers: HashMap<[u8; 32], (Signer, Result<u64, Refused>)>,
    pub(crate) changed: Queue,
    pub(crate) moved: Option<watch::Sender<u64>>,
    streams: HashMap<u32, Flow>,
    /// Why the service ends the connection, if it says so.
    why: Option<Refused>,
}

impl State {
    pub(crate) fn has_ended(&self) -> bool {
        self.waiting.is_none()
    }
}

/// What is to be written, in its order; long values a part at a time between the rest.
#[derive(Default)]
struct Outbox {
    st: Mutex<Queued>,
    ready: Notify,
}

#[derive(Default)]
struct Queued {
    records: VecDeque<(Bytes, Option<Arc<AtomicBool>>)>,
    long: VecDeque<(u32, Bytes, Arc<AtomicBool>)>,
}

impl Outbox {
    /// `heard` is set when the service may have all of the record.
    fn send(&self, record: Bytes, heard: Option<Arc<AtomicBool>>) {
        self.st.lock().records.push_back((record, heard));
        self.ready.notify_one();
    }

    fn send_long(&self, request: u32, octets: Bytes, heard: Arc<AtomicBool>) {
        self.st.lock().long.push_back((request, octets, heard));
        self.ready.notify_one();
    }

    fn stop(&self, request: u32) {
        self.st.lock().long.retain(|l| l.0 != request);
    }

    fn next(&self) -> Option<Bytes> {
        let mut st = self.st.lock();
        if let Some((record, heard)) = st.records.pop_front() {
            if let Some(heard) = heard {
                heard.store(true, Ordering::SeqCst);
            }
            return Some(record);
        }
        let (request, mut left, heard) = st.long.pop_front()?;
        let part = left.split_to(left.len().min(wire::PART_MAX));
        let record = wire::record(wire::PART, request, &part);
        match part.is_empty() {
            true => heard.store(true, Ordering::SeqCst),
            false => st.long.push_back((request, left, heard)),
        }
        Some(record)
    }

    async fn write(&self, to: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        loop {
            match self.next() {
                Some(record) => to.write_all(&record).await?,
                None => self.ready.notified().await,
            }
        }
    }
}

/// The epochs of the collections the service tells of. Who holds one of them uses the collection.
struct Epochs {
    rows: HashMap<PolicyId, Arc<Row>>,
    /// Where each was last, in an earlier connection or before it was closed.
    before: HashMap<PolicyId, u64>,
}

pub(crate) struct Link {
    pub(crate) st: Mutex<State>,
    epochs: Mutex<Epochs>,
    out: Outbox,
    asks: Semaphore,
    news: Arc<Board>,
    pub(crate) sandboxed: bool,
    pub(crate) end: CancellationToken,
}

impl Link {
    /// Speak with the service over `socket`: `pass` is what this program's agent gave it for
    /// that, `label` how the program calls itself, `before` where each epoch was.
    pub(crate) async fn connect<S>(
        socket: S,
        pass: [u8; 16],
        label: &str,
        before: HashMap<PolicyId, u64>,
        news: Arc<Board>,
    ) -> Result<Arc<Link>, Refused>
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
        let welcome = match answer.typ {
            wire::WELCOME => Welcome::decode(&answer.body).map_err(refusal::unread)?,
            wire::REFUSED => {
                return Err(wire::decode_refused(&answer.body).unwrap_or_else(refusal::unread));
            }
            typ => return Err(refusal::upgrade(format_args!("it answers with a {typ}"))),
        };

        let end = CancellationToken::new();
        let link = Arc::new(Link {
            st: Mutex::new(State {
                waiting: Some(HashMap::new()),
                last: 0,
                mine: welcome.mine,
                signers: HashMap::new(),
                changed: Queue::default(),
                moved: Some(watch::Sender::new(0)),
                streams: HashMap::new(),
                why: None,
            }),
            epochs: Mutex::new(Epochs {
                rows: HashMap::new(),
                before,
            }),
            out: Outbox::default(),
            asks: Semaphore::new(wire::ASKS_MAX),
            news,
            sandboxed: welcome.sandboxed,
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
        let writes = Arc::clone(&link);
        tokio::spawn(end.run_until_cancelled_owned(async move {
            // The reader sees the end too.
            let _ = writes.out.write(&mut to).await;
        }));
        Ok(link)
    }

    /// Where each collection's epoch is, also those only an earlier connection knew.
    pub(crate) fn epochs(&self) -> HashMap<PolicyId, u64> {
        let epochs = self.epochs.lock();
        let mut all = epochs.before.clone();
        let now = |row: &Row| row.now.load(Ordering::SeqCst);
        all.extend((epochs.rows.iter()).map(|(p, row)| (p.clone(), now(row))));
        all
    }

    /// The epoch of `p`. While it is held the service tells of `p`; when there is no place for one
    /// more, one that nobody holds is closed.
    pub(crate) fn row(&self, p: &PolicyId) -> Arc<Row> {
        let Epochs { rows, before } = &mut *self.epochs.lock();
        if let Some(row) = rows.get(p) {
            return Arc::clone(row);
        }
        let idle = |(_, row): &(&PolicyId, &Arc<Row>)| Arc::strong_count(row) == 1;
        if rows.len() >= wire::OPEN_MAX
            && !self.sandboxed
            && let Some(idle) = rows.iter().find(idle).map(|(p, _)| p.clone())
            && let Some(row) = rows.remove(&idle)
        {
            let close = wire::encode_collections(std::slice::from_ref(&idle));
            self.out.send(wire::record(wire::CLOSE, 0, &close), None);
            before.insert(idle, row.now.load(Ordering::SeqCst));
        }
        let base = before.get(p).map_or(0, |last| last + 1);
        let row = Arc::new(Row {
            base,
            now: AtomicU64::new(base),
        });
        rows.insert(p.clone(), Arc::clone(&row));
        row
    }

    /// Ask, with `octets` if the request says that they come behind it, and read the answer with
    /// `decode`. One that isn't understood is refused, and the rest goes on.
    pub(crate) async fn ask<T>(
        &self,
        ask: &Ask,
        octets: Option<Bytes>,
        decode: impl FnOnce(&Bytes) -> Result<T, FieldError>,
    ) -> Result<T, Fail> {
        let answer = self.begin(ask, octets, false).await?.1;
        decode(&answer).map_err(|e| Fail::Refused(refusal::unread(e)))
    }

    /// Ask for a stream.
    pub(crate) async fn stream(self: &Arc<Self>, ask: &Ask) -> Result<Far, Fail> {
        let (request, _) = self.begin(ask, None, true).await?;
        Ok(Far {
            link: Arc::clone(self),
            request,
            taken: 0,
            over: false,
        })
    }

    async fn begin(
        &self,
        ask: &Ask,
        octets: Option<Bytes>,
        streams: bool,
    ) -> Result<(u32, Bytes), Fail> {
        // What the service tells of its epoch from now on has a place.
        let _used = ask.of().map(|p| self.row(p));
        let (typ, body) = ask.encode();
        if body.len() > wire::RECORD_MAX - 5 {
            return Err(Fail::Refused(refusal::too_long()));
        }
        let _place = self.asks.acquire().await;
        let (tell, answer) = oneshot::channel();
        let heard = Arc::<AtomicBool>::default();
        let mut given = {
            let mut st = self.st.lock();
            // Not 0, which stands for none; one that runs is 32 behind at most, a stream may be
            // older.
            loop {
                st.last = st.last.checked_add(1).unwrap_or(1);
                if !st.streams.contains_key(&st.last) {
                    break;
                }
            }
            let request = st.last;
            let waiting = Waiting {
                tell,
                names: matches!(ask, Ask::Authenticate { .. }),
                parts: None,
                octets: octets.filter(|_| matches!(ask.load(), Some(Load::InParts(_)))),
                heard: Arc::clone(&heard),
            };
            // In parts, the last of them is what the service has to have.
            let whole = waiting.octets.is_none().then(|| Arc::clone(&heard));
            let all = st.waiting.as_mut().ok_or(Fail::Ended { heard: false })?;
            all.insert(request, waiting);
            if streams {
                st.streams.insert(request, Flow::default());
            }
            self.out.send(wire::record(typ, request, &body), whole);
            Given {
                link: self,
                request,
                streams,
            }
        };
        match answer.await {
            Ok(Ok(octets)) => {
                given.streams = false;
                Ok((given.request, octets))
            }
            Ok(Err(e)) => Err(Fail::Refused(e)),
            Err(_) => Err(Fail::Ended {
                heard: heard.load(Ordering::SeqCst),
            }),
        }
    }

    /// Take in what the service tells, until it ends.
    async fn read(&self, from: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
        while let Some(record) = wire::read_record(from, wire::RECORD_MAX).await? {
            self.take(record).map_err(|e| {
                self.st.lock().why = Some(refusal::unread(e.clone()));
                broken(e)
            })?;
        }
        Ok(())
    }

    fn take(&self, record: Record) -> Result<(), FieldError> {
        match record.typ {
            wire::REFUSED if record.request == 0 => {
                self.st.lock().why = Some(wire::decode_refused(&record.body)?);
                Ok(())
            }
            wire::DONE | wire::REFUSED => self.answered(record),
            wire::PART => {
                let of_stream = self.st.lock().streams.contains_key(&record.request);
                match of_stream {
                    true => self.streamed(record),
                    false => self.answered(record),
                }
            }
            wire::ITEM => self.streamed(record),
            wire::MORE => self.may_send(record),
            typ if Push::is_known(typ) => self.told(Push::decode(typ, &record.body)?),
            // What an older program has to know comes otherwise.
            typ => {
                tracing::debug!(typ, "a record of a newer service is left out");
                Ok(())
            }
        }
    }

    /// There is room for what goes with a request.
    fn may_send(&self, record: Record) -> Result<(), FieldError> {
        let octets = wire::decode_more(&record.body)?;
        let mut st = self.st.lock();
        let of = st.waiting.as_mut().and_then(|w| w.get_mut(&record.request));
        // Given up meanwhile.
        let Some(waiting) = of else { return Ok(()) };
        match waiting.octets.take() {
            Some(of) if octets >= of.len() as u64 => {
                let heard = Arc::clone(&waiting.heard);
                self.out.send_long(record.request, of, heard);
                Ok(())
            }
            _ => Err(wrong("room for what isn't sent")),
        }
    }

    fn answered(&self, record: Record) -> Result<(), FieldError> {
        let of = record.request;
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
        let answer = match (record.typ, one.parts.take()) {
            (wire::REFUSED, _) => {
                Err(wire::decode_refused(&record.body).unwrap_or_else(refusal::unread))
            }
            (wire::DONE, None) => match Load::decode(&record.body) {
                Err(e) => Err(refusal::unread(e)),
                Ok(Load::Whole(octets)) => Ok(octets),
                Ok(Load::InParts(size)) if size <= wire::ANSWER_MAX => {
                    let size = size as usize;
                    one.parts = Some((size, BytesMut::with_capacity(size)));
                    waiting.insert(of, one);
                    return Ok(());
                }
                Ok(Load::InParts(_)) => return Err(wrong("an answer longer than any")),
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
        self.out.stop(of);
        // One that can't be read is refused to who asked.
        if let (Ok(octets), true) = (&answer, one.names)
            && let Ok((signer, until)) = wire::decode_known(octets)
        {
            signers.insert(signer.key_digest, (signer, until));
        }
        // Who asked may have gone.
        let _ = one.tell.send(answer);
        Ok(())
    }

    /// An item of a stream, or a part of one.
    fn streamed(&self, record: Record) -> Result<(), FieldError> {
        let weight = record.body.len() as u64;
        let mut st = self.st.lock();
        // Given up meanwhile.
        let Some(flow) = st.streams.get_mut(&record.request) else {
            return Ok(());
        };
        if record.typ == wire::PART && flow.skips {
            self.took(record.request, weight);
            return Ok(());
        }
        let (item, weight) = match (record.typ, flow.parts.take()) {
            // Another item: the rest of a message that didn't come whole won't.
            (wire::ITEM, _) => match Item::decode(&record.body) {
                // It may be that something was taken away: whoever isn't told of it believes the
                // stream no more.
                Err(e @ FieldError::Unknown(_)) => {
                    flow.skips = true;
                    let stop = wire::record(wire::STOP, record.request, &[]);
                    self.out.send(stop, None);
                    let why = refusal::unread(e);
                    (Item::Notice(Notice::KeptEnded { why }), weight)
                }
                Err(e) => return Err(e),
                Ok(Item::Live {
                    message,
                    load: Load::InParts(size),
                }) => {
                    if size > wire::ANSWER_MAX {
                        return Err(wrong("a message longer than any"));
                    }
                    let size = size as usize;
                    let got = BytesMut::with_capacity(size);
                    flow.parts = Some((message, size, got, weight));
                    flow.skips = false;
                    return Ok(());
                }
                Ok(item) => {
                    flow.skips = matches!(item, Item::Newer(_));
                    (item, weight)
                }
            },
            (wire::PART, Some((message, size, mut got, first))) => {
                got.extend_from_slice(&record.body);
                match (record.body.is_empty(), got.len()) {
                    (true, n) if n == size => {
                        let load = Load::Whole(got.freeze());
                        (Item::Live { message, load }, first)
                    }
                    (false, n) if n <= size => {
                        flow.parts = Some((message, size, got, first));
                        // Taken as it comes: nobody can take a half, and more is to come.
                        self.took(record.request, weight);
                        return Ok(());
                    }
                    _ => return Err(wrong("a message isn't as long as it says")),
                }
            }
            _ => return Err(wrong("a message goes on that didn't begin")),
        };
        flow.items.push_back((item, weight));
        let waker = flow.waker.take();
        drop(st);
        waker.into_iter().for_each(Waker::wake);
        Ok(())
    }

    /// So many octets more of the stream may come.
    fn took(&self, request: u32, octets: u64) {
        let more = wire::record(wire::MORE, request, &wire::encode_more(octets));
        self.out.send(more, None);
    }

    fn told(&self, push: Push) -> Result<(), FieldError> {
        // An epoch moves before anything else is done with what comes behind it.
        if let Push::Epoch(p, n) = &push
            && let Some(row) = self.epochs.lock().rows.get(p)
        {
            let now = row.base.saturating_add(*n);
            row.now.fetch_max(now, Ordering::SeqCst);
        }
        let mut st = self.st.lock();
        let news = match push {
            Push::Epoch(..) => None,
            Push::Changed(changed) => {
                st.changed.add(&changed);
                None
            }
            Push::Stands { digest, until } => {
                match until {
                    Some(until) => {
                        if let Some(known) = st.signers.get_mut(&digest) {
                            known.1 = until;
                        }
                    }
                    None => {
                        st.signers.remove(&digest);
                    }
                }
                None
            }
            Push::Mine(mine) => {
                st.mine = mine;
                None
            }
            Push::Alert(alert) => Some(News::Alert(alert)),
            Push::Needs(p) => Some(News::Split(p.prefix())),
            Push::Ended(p, why) => {
                let collection = p.prefix();
                Some(News::Ended { collection, why })
            }
        };
        if let Some(news) = news {
            self.news.told(news);
        }
        if let Some(moved) = &st.moved {
            moved.send_modify(|n| *n += 1);
        }
        Ok(())
    }

    fn ended(&self) {
        self.end.cancel();
        let (waiting, moved, wakers) = {
            let mut st = self.st.lock();
            let mut wakers = Vec::new();
            let why = st.why.take().unwrap_or_else(refusal::ended);
            for flow in st.streams.values_mut() {
                let why = why.clone();
                let last = Item::Notice(Notice::KeptEnded { why });
                flow.items.push_back((last, 0));
                wakers.extend(flow.waker.take());
            }
            (st.waiting.take(), st.moved.take(), wakers)
        };
        for row in self.epochs.lock().rows.values() {
            row.now.fetch_add(1, Ordering::SeqCst);
        }
        // Only now does anybody hear of it.
        drop((waiting, moved));
        self.asks.close();
        wakers.into_iter().for_each(Waker::wake);
    }
}

fn wrong(why: &str) -> FieldError {
    FieldError::Shape(why.into())
}

/// Takes back a request nobody waits for any more.
struct Given<'a> {
    link: &'a Link,
    request: u32,
    /// A stream was asked for and hasn't begun.
    streams: bool,
}

impl Drop for Given<'_> {
    fn drop(&mut self) {
        let mut st = self.link.st.lock();
        if self.streams {
            st.streams.remove(&self.request);
        }
        let waiting = st.waiting.as_mut();
        if waiting.is_some_and(|w| w.remove(&self.request).is_some()) {
            self.link.out.stop(self.request);
            let stop = wire::record(wire::STOP, self.request, &[]);
            self.link.out.send(stop, None);
        }
    }
}

/// A stream of the service's. It ends after a [`Notice::KeptEnded`].
pub(crate) struct Far {
    link: Arc<Link>,
    request: u32,
    /// The octets taken that the service hasn't heard of.
    taken: u64,
    over: bool,
}

impl Stream for Far {
    type Item = Item;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Item>> {
        let this = self.get_mut();
        if this.over {
            return Poll::Ready(None);
        }
        let next = {
            let mut st = this.link.st.lock();
            let Some(flow) = st.streams.get_mut(&this.request) else {
                return Poll::Ready(None);
            };
            let next = flow.items.pop_front();
            if next.is_none() {
                flow.waker = Some(cx.waker().clone());
            }
            next
        };
        let Some((item, weight)) = next else {
            return Poll::Pending;
        };
        this.over = matches!(item, Item::Notice(Notice::KeptEnded { .. }));
        this.taken += weight;
        if this.taken >= wire::WINDOW / 4 && !this.over {
            this.link
                .took(this.request, std::mem::take(&mut this.taken));
        }
        Poll::Ready(Some(item))
    }
}

impl Drop for Far {
    fn drop(&mut self) {
        let mut st = self.link.st.lock();
        st.streams.remove(&self.request);
        if !self.over && !st.has_ended() {
            let stop = wire::record(wire::STOP, self.request, &[]);
            self.link.out.send(stop, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// cl11: a request goes before the rest of every long value, and long values take turns.
    #[test]
    fn cl11_a_request_passes_what_is_long() {
        let out = Outbox::default();
        let long = |request| {
            let octets = Bytes::from(vec![0; wire::PART_MAX * 2]);
            out.send_long(request, octets, Arc::default());
        };
        let next = || {
            let record = out.next().unwrap();
            u32::from_be_bytes(record[5..9].try_into().unwrap())
        };
        long(1);
        long(2);
        assert_eq!([next(), next(), next()], [1, 2, 1]);
        out.send(wire::record(wire::STOP, 3, &[]), None);
        assert_eq!([next(), next()], [3, 2]);
    }
}
