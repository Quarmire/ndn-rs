//! What a stream of a collection gives, whoever hears it: this program over channels of its own,
//! or the program that keeps the collections for it; and over as many connections as it takes.

use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use futures::Stream;
use ndn_channel::{CoreFuture, Got, Kept, Select};
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Reason, Refused};
use sha2::{Digest, Sha256};
use tokio::time::{Instant, Sleep};

use crate::NOT_ALLOWED;
use crate::data::{Conn, Shared};
use crate::leaves::is_left_out;
use crate::link::{Fail, Far};
use crate::refusal;
use crate::types::{Cause, Notice};
use crate::wire::{self, Ask, Item, Load};

/// How long after something came to nothing it is tried again: at first, and at most.
const AGAIN: Duration = Duration::from_secs(2);
const AGAIN_MAX: Duration = Duration::from_secs(60);

/// What stands in a collection, then every change of it and every message, at the paths asked
/// for: see [`Collection::get`](crate::Collection::get).
///
/// * What is kept comes first, in the order of the paths; then a path that changed is given as it
///   is when its turn comes. A value that isn't here yet is given once it is, and one that can't
///   be read is told ([`Notice::Unreadable`]) and given if it can be later.
/// * **What can't be opened here yet has no path.** Then [`Notice::Unreadable`] comes once with the
///   empty path, whatever was asked for: something is there, and it may be this, so what isn't
///   given is not to be taken for empty. When that is over comes [`Notice::NoneHidden`]. What is
///   given as [`Got::Kept`] always has a path.
/// * [`Notice::Lagged`] tells how many messages were left out. A program that runs with the
///   person's login misses none by being slow, and holds up what its own connection carries; for
///   an app in a sandbox up to 1 MiB of messages wait, and then the oldest go.
/// * **It goes on when the program that keeps the collections is started again**, however long
///   that takes. Then comes a [`Notice::Gap`]: messages sent meanwhile are lost, and nobody can
///   say whether there were any. What must arrive is to be saved, not sent. Of what is kept only
///   that is given which stands otherwise than it was given before, and until all of it was
///   looked through no message comes. Only that nothing stands at a path any more, though it
///   isn't said who removed it, is told once that is sure, and messages may come before.
/// * [`Notice::Newer`] tells that something of a newer ndn-agent was left out.
/// * It ends only for good, after [`Notice::KeptEnded`], which says why.
///
/// For each path something was given at it remembers the path and some 100 octets, until nothing
/// stands there any more.
#[must_use = "a stream gives nothing unless it is read"]
pub struct Items(Box<Resumes>);

#[cfg(not(target_family = "wasm"))]
const _: () = {
    const fn sends<T: Send>() {}
    sends::<Items>();
};

/// Where the items of one connection come from.
pub(crate) enum Source {
    /// Channels of this program's.
    Own {
        items: Box<ndn_channel::Items>,
        begun: bool,
        /// What came when it had just begun.
        next: Option<Option<Item>>,
    },
    Far(Far),
}

impl Source {
    pub(crate) fn own(items: ndn_channel::Items) -> Source {
        Source::Own {
            items: Box::new(items),
            begun: false,
            next: None,
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<Item>> {
        let (items, begun, next) = match self {
            Source::Far(far) => return Pin::new(far).poll_next(cx),
            Source::Own { items, begun, next } => (items, begun, next),
        };
        if let Some(next) = next.take() {
            return Poll::Ready(next);
        }
        let got = Pin::new(&mut **items).poll_next(cx).map(|got| {
            got.map(|got| match got {
                Ok(Got::Live(mut message)) => {
                    let load = Load::Whole(std::mem::take(&mut message.bytes));
                    Item::Live { message, load }
                }
                Ok(Got::Kept(mut kept)) => {
                    kept.value = kept.value.filter(|v| !is_left_out(v));
                    Item::Kept(kept)
                }
                Err(notice) => Item::Notice(notice),
            })
        });
        if !*begun && items.has_begun() {
            *begun = true;
            if let Poll::Ready(got) = got {
                *next = Some(got);
            }
            return Poll::Ready(Some(Item::Begun));
        }
        got
    }
}

type Connected = Result<(Source, Arc<Conn>), Refused>;

enum From {
    Stream(Source, Arc<Conn>),
    Connects(CoreFuture<'static, Connected>),
}

/// What was given at a path.
struct Told {
    /// Of what stood there.
    digest: [u8; 16],
    /// The connection that said so last.
    run: u32,
    /// It was given, not only told that it can't be read.
    read: bool,
}

/// Asked for, and given when it comes; nothing waits for it.
struct Late {
    path: Name,
    what: Want,
    due: Instant,
    /// How long after the next failure it is asked for again.
    pause: Duration,
    /// It was told that it can't be read.
    told: bool,
}

enum Want {
    Value(Kept),
    /// Whether anything stands there still.
    Look,
}

enum Came {
    Value(Bytes),
    Stands(Option<Kept>),
}

type Asked<T> = Pin<Box<dyn Future<Output = Result<T, Fail>> + Send>>;

struct Resumes {
    shared: Arc<Shared>,
    of: PolicyId,
    what: Select,
    /// `None` once it is over.
    from: Option<From>,
    /// How many connections there were.
    run: u32,
    /// It was told of this one that something newer came.
    newer: bool,
    /// How long before the next try, if this connection or try comes to nothing.
    pause: Duration,
    told: HashMap<Name, Told>,
    out: VecDeque<Result<Got, Notice>>,
    /// Asked for whether it is here: it has its place before what comes next.
    reading: Option<(Kept, Asked<Bytes>)>,
    late: Vec<Late>,
    fetching: Option<(Late, Asked<Came>)>,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl Items {
    pub(crate) async fn open(
        shared: Arc<Shared>,
        of: PolicyId,
        what: Select,
    ) -> Result<Items, Refused> {
        let (source, conn) = shared.stream(&of, &what).await?;
        Ok(Items(Box::new(Resumes {
            shared,
            of,
            what,
            from: Some(From::Stream(source, conn)),
            run: 1,
            newer: false,
            pause: Duration::ZERO,
            told: HashMap::new(),
            out: VecDeque::new(),
            reading: None,
            late: Vec::new(),
            fetching: None,
            sleep: None,
        })))
    }
}

impl std::fmt::Debug for Items {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Items").finish_non_exhaustive()
    }
}

impl Stream for Items {
    type Item = Result<Got, Notice>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut().0.poll(cx)
    }
}

/// Why no other connection helps, if none does.
fn for_good(why: &Refused) -> Option<Cause> {
    match why.reason {
        NOT_ALLOWED => Some(Cause::NotAllowed),
        r if r.next() == NextStep::AskOwner => Some(Cause::NotAllowed),
        r if r == Reason::new(NextStep::FixRequest, 200) => Some(Cause::Gone),
        r if r == Reason::new(NextStep::Upgrade, 192) => Some(Cause::Outdated),
        _ => None,
    }
}

fn digest(k: &Kept) -> [u8; 16] {
    let whole = Sha256::digest(wire::encode_standing(wire::standing_of(k).as_ref()));
    let mut some = [0; 16];
    some.copy_from_slice(&whole[..16]);
    some
}

impl Resumes {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Got, Notice>>> {
        loop {
            if let Some(got) = self.out.pop_front() {
                return Poll::Ready(Some(got));
            }
            if let Some((_, value)) = &mut self.reading {
                let value = ready!(value.as_mut().poll(cx));
                if let Some((kept, _)) = self.reading.take() {
                    self.read(kept, value, None);
                }
                continue;
            }
            if self.poll_late(cx).is_ready() {
                continue;
            }
            match &mut self.from {
                None => return Poll::Ready(None),
                Some(From::Connects(connects)) => {
                    let done = ready!(connects.as_mut().poll(cx));
                    self.connected(done);
                }
                Some(From::Stream(source, _)) => {
                    let item = ready!(source.poll(cx));
                    self.came(item);
                }
            }
        }
    }

    fn connected(&mut self, done: Connected) {
        match done {
            Ok((source, conn)) => {
                self.from = Some(From::Stream(source, conn));
                self.run += 1;
                self.newer = false;
                self.out.push_back(Err(Notice::Gap));
            }
            Err(why) => self.broke(why),
        }
    }

    /// This connection is over, or none came.
    fn broke(&mut self, why: Refused) {
        // What they were to give stands in the next one's beginning.
        (self.reading, self.fetching, self.sleep) = (None, None, None);
        self.late.clear();
        self.from = None;
        let closed = self.shared.closed.is_cancelled();
        if let Some(why) = self.shared.over().filter(|_| !closed) {
            let cause = match why.reason.next() {
                NextStep::FixRequest => Cause::Closed,
                _ => Cause::Failed,
            };
            self.told.clear();
            self.out.push_back(Err(Notice::KeptEnded { cause, why }));
            return;
        }
        if closed || for_good(&why).is_some() {
            let (cause, why) = match for_good(&why) {
                Some(cause) if !closed => (cause, why),
                _ => (Cause::Closed, refusal::closed()),
            };
            self.told.clear();
            self.out.push_back(Err(Notice::KeptEnded { cause, why }));
            return;
        }
        tracing::debug!(why = %why.why, "a stream begins again");
        let asked = why.retry_after_ms.map(u64::from).map(Duration::from_millis);
        let wait = self.pause.max(asked.unwrap_or_default()).min(AGAIN_MAX);
        self.pause = (self.pause * 2).clamp(AGAIN, AGAIN_MAX);
        let (shared, of, what) = (Arc::clone(&self.shared), self.of.clone(), self.what.clone());
        self.from = Some(From::Connects(Box::pin(async move {
            let connects = async {
                tokio::time::sleep(wait).await;
                shared.stream(&of, &what).await
            };
            let done = shared.closed.run_until_cancelled(connects).await;
            done.unwrap_or_else(|| Err(refusal::closed()))
        })));
    }

    fn came(&mut self, item: Option<Item>) {
        match item {
            None => self.broke(refusal::ended()),
            Some(Item::Notice(notice)) => match Notice::of(notice) {
                Ok(notice) => self.out.push_back(Err(notice)),
                Err(why) => self.broke(why),
            },
            Some(Item::Live { mut message, load }) => {
                if let Load::Whole(octets) = load {
                    message.bytes = octets;
                }
                self.out.push_back(Ok(Got::Live(message)));
            }
            Some(Item::Kept(kept)) => self.kept(kept),
            Some(Item::Begun) => self.begun(),
            Some(Item::Newer(what)) => {
                if !std::mem::replace(&mut self.newer, true) {
                    let what = format_args!("a stream gives something of the kind {what}");
                    let why = refusal::old_app(what);
                    self.out.push_back(Err(Notice::Newer { why }));
                }
            }
        }
    }

    /// All there was at the beginning of this connection was said.
    fn begun(&mut self) {
        self.pause = Duration::ZERO;
        let missing = self.told.iter().filter(|(_, t)| t.run != self.run);
        let mut missing: Vec<Name> = missing.map(|(path, _)| path.clone()).collect();
        missing.sort_unstable();
        // It may only be unknown for the moment what stands there.
        let due = Instant::now();
        self.late.extend(missing.into_iter().map(|path| Late {
            path,
            what: Want::Look,
            due,
            pause: AGAIN,
            told: false,
        }));
    }

    fn kept(&mut self, kept: Kept) {
        self.forget(&kept.path);
        if kept.version.is_none() {
            if self.told.remove(&kept.path).is_some() {
                self.out.push_back(match kept.path.is_empty() {
                    true => Err(Notice::NoneHidden),
                    false => Ok(Got::Kept(kept)),
                });
            }
            return;
        }
        if kept.path.is_empty() {
            let untold = !self.told.contains_key(&kept.path);
            self.tell(&kept, false);
            if let Some(version) = kept.version.filter(|_| untold) {
                self.out.push_back(Err(Notice::Unreadable {
                    path: kept.path,
                    version,
                    why: refusal::hidden(&self.of.owner),
                }));
            }
            return;
        }
        let now = digest(&kept);
        if let Some(told) = self.told.get_mut(&kept.path) {
            told.run = self.run;
            if told.digest == now {
                if !told.read {
                    self.late(kept, Duration::ZERO, AGAIN_MAX, true);
                }
                return;
            }
        }
        if kept.value.is_none()
            && let Some(value) = self.value(&kept, false)
        {
            self.reading = Some((kept, value));
            return;
        }
        self.give(kept);
    }

    fn give(&mut self, kept: Kept) {
        self.tell(&kept, true);
        self.out.push_back(Ok(Got::Kept(kept)));
    }

    fn tell(&mut self, kept: &Kept, read: bool) {
        let told = Told {
            digest: digest(kept),
            run: self.run,
            read,
        };
        self.told.insert(kept.path.clone(), told);
    }

    /// Something else stands at `path`: what was to be told of it isn't any more.
    fn forget(&mut self, path: &Name) {
        self.late.retain(|l| l.path != *path);
        if self.fetching.as_ref().is_some_and(|f| f.0.path == *path) {
            self.fetching = None;
        }
    }

    fn late(&mut self, kept: Kept, wait: Duration, pause: Duration, told: bool) {
        self.late.push(Late {
            path: kept.path.clone(),
            what: Want::Value(kept),
            due: Instant::now() + wait,
            pause,
            told,
        });
    }

    fn asks<T: 'static>(
        &self,
        ask: Ask,
        decode: impl FnOnce(&Bytes) -> Result<T, ndn_packet::fields::FieldError> + Send + 'static,
    ) -> Option<Asked<T>> {
        let Some(From::Stream(_, conn)) = &self.from else {
            return None;
        };
        let link = Arc::clone(&conn.core.link);
        Some(Box::pin(async move { link.ask(&ask, None, decode).await }))
    }

    fn value(&self, k: &Kept, fetch: bool) -> Option<Asked<Bytes>> {
        let ask = Ask::Value {
            of: self.of.clone(),
            version: k.version.clone()?,
            fetch,
        };
        self.asks(ask, |octets| Ok(octets.clone()))
    }

    /// What came of asking for the value of `kept`; `tried`: of the others too, with how it is
    /// to be asked for again.
    fn read(
        &mut self,
        mut kept: Kept,
        value: Result<Bytes, Fail>,
        tried: Option<(Duration, bool)>,
    ) {
        let e = match value {
            Ok(value) => {
                kept.value = Some(value);
                return self.give(kept);
            }
            // The stream says so.
            Err(Fail::Ended { .. }) => return,
            Err(Fail::Refused(e)) if e.reason == NOT_ALLOWED => return,
            Err(Fail::Refused(e)) => e,
        };
        let (pause, told) = tried.unwrap_or((AGAIN, false));
        if e.reason.next() == NextStep::RetryLater {
            let wait = if tried.is_some() {
                pause
            } else {
                Duration::ZERO
            };
            let next = match tried {
                Some(_) => (pause * 2).min(AGAIN_MAX),
                None => pause,
            };
            return self.late(kept, wait, next, told);
        }
        if !told && let Some(version) = kept.version.clone() {
            self.tell(&kept, false);
            self.out.push_back(Err(Notice::Unreadable {
                path: kept.path.clone(),
                version,
                why: e,
            }));
        }
        self.late(kept, AGAIN_MAX, AGAIN_MAX, true);
    }

    /// Ready when something of what is late moved.
    fn poll_late(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if let Some((_, asked)) = &mut self.fetching {
            let came = ready!(asked.as_mut().poll(cx));
            if let Some((late, _)) = self.fetching.take() {
                self.fetched(late, came);
            }
            return Poll::Ready(());
        }
        let Some((at, due)) = (self.late.iter().enumerate())
            .map(|(at, l)| (at, l.due))
            .min_by_key(|(at, due)| (*due, *at))
        else {
            return Poll::Pending;
        };
        if due > Instant::now() {
            let sleep = self
                .sleep
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(due)));
            if sleep.deadline() != due {
                sleep.as_mut().reset(due);
            }
            ready!(sleep.as_mut().poll(cx));
        }
        self.sleep = None;
        let late = self.late.remove(at);
        let asked: Option<Asked<Came>> = match &late.what {
            Want::Value(kept) => self.value(kept, true).map(|value| -> Asked<Came> {
                Box::pin(async move { value.await.map(Came::Value) })
            }),
            Want::Look => {
                let ask = Ask::Read {
                    of: self.of.clone(),
                    path: late.path.clone(),
                };
                let path = late.path.clone();
                self.asks(ask, move |b| wire::decode_read(b, &path).map(Came::Stands))
            }
        };
        self.fetching = asked.map(|asked| (late, asked));
        Poll::Ready(())
    }

    fn fetched(&mut self, late: Late, came: Result<Came, Fail>) {
        match (late.what, came) {
            (Want::Value(kept), came) => {
                let value = match came {
                    Ok(Came::Value(value)) => Ok(value),
                    Ok(Came::Stands(_)) => return,
                    Err(e) => Err(e),
                };
                self.read(kept, value, Some((late.pause, late.told)));
            }
            (Want::Look, Ok(Came::Stands(Some(kept)))) => self.kept(kept),
            (Want::Look, Ok(_)) => self.kept(Kept {
                path: late.path,
                value: None,
                version: None,
                by: Name::root(),
                device: Name::root(),
                said_again_by: None,
                heads: Vec::new(),
                omitted: 0,
            }),
            (Want::Look, Err(Fail::Ended { .. })) => {}
            (Want::Look, Err(Fail::Refused(_))) => self.late.push(Late {
                due: Instant::now() + late.pause,
                pause: (late.pause * 2).min(AGAIN_MAX),
                what: Want::Look,
                ..late
            }),
        }
    }
}
