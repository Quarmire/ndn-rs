//! What a stream of a collection gives, whoever hears it: this program over channels of its own,
//! or the program that keeps the collections for it.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures::Stream;
use ndn_channel::{Got, Kept, Notice};
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::NextStep;
use tokio::time::Sleep;

use crate::data::Conn;
use crate::link::{Fail, Far};
use crate::wire::{Ask, Item, Load};

/// How long after nobody gave a value it is asked for again: at first, and at most.
const AGAIN: Duration = Duration::from_secs(2);
const AGAIN_MAX: Duration = Duration::from_secs(60);

/// What stands in a collection, then every change of it and every message, at the paths asked
/// for: see [`Collection::get`](crate::Collection::get).
///
/// * What is kept comes first, in the order of the paths; then a path that changed is given as it
///   is when its turn comes. A value that isn't here yet is given once it is.
/// * [`Notice::Lagged`] tells how many messages were left out. A program that runs with the
///   person's login misses none by being slow, and holds up what its own connection carries; for
///   an app in a sandbox up to 1 MiB of messages wait, and then the oldest go.
/// * After [`Notice::KeptEnded`] nothing comes: the person may no longer read, the app was taken
///   the right, or the connection ended (`RetryLater` 134).
///
/// **When the program that keeps the collections is started again the stream ends**, and nothing
/// starts it anew: call `get` again after `RetryLater` 134. What is kept comes again from the
/// beginning, each path as it stands then, so nothing kept is missed and much is given twice.
/// Messages sent in between are lost, and nobody can say how many: this stream may end without a
/// [`Notice::Lagged`] though there were some. What must arrive is to be saved, not sent.
#[must_use = "a stream gives nothing unless it is read"]
pub struct Items(Inner);

const _: () = {
    const fn sends<T: Send>() {}
    sends::<Items>();
};

enum Inner {
    Own {
        items: Box<ndn_channel::Items>,
        /// The channels end with it.
        _conn: Arc<Conn>,
    },
    Far(Box<Heard>),
}

type Value = Pin<Box<dyn Future<Output = Result<Bytes, Fail>> + Send>>;

/// A stream of the service's: a long value it only names, and it is asked for here.
struct Heard {
    far: Far,
    conn: Arc<Conn>,
    of: PolicyId,
    /// Asked for whether it is here: it has its place before what comes next.
    reading: Option<(Kept, Value)>,
    /// Asked for of the others: nothing waits for it.
    fetching: Option<(Kept, Duration, Value)>,
    /// To be fetched, and how long after a try that came to nothing.
    later: VecDeque<(Kept, Duration)>,
    pause: Option<Pin<Box<Sleep>>>,
    over: bool,
}

impl Items {
    pub(crate) fn own(items: ndn_channel::Items, conn: Arc<Conn>) -> Items {
        let items = Box::new(items);
        Items(Inner::Own { items, _conn: conn })
    }

    pub(crate) fn far(far: Far, conn: Arc<Conn>, of: PolicyId) -> Items {
        Items(Inner::Far(Box::new(Heard {
            far,
            conn,
            of,
            reading: None,
            fetching: None,
            later: VecDeque::new(),
            pause: None,
            over: false,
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
        match &mut self.get_mut().0 {
            Inner::Own { items, .. } => Pin::new(items).poll_next(cx),
            Inner::Far(heard) => heard.poll(cx),
        }
    }
}

impl Heard {
    fn value(&self, k: &Kept, fetch: bool) -> Option<Value> {
        let ask = Ask::Value {
            of: self.of.clone(),
            version: k.version.clone()?,
            fetch,
        };
        let link = Arc::clone(&self.conn.core.link);
        Some(Box::pin(async move {
            link.ask(&ask, None, |octets| Ok(octets.clone())).await
        }))
    }

    /// Something else stands at `path`: what was to be told of it isn't any more.
    fn forget(&mut self, path: &Name) {
        self.later.retain(|(k, _)| k.path != *path);
        if self.fetching.as_ref().is_some_and(|f| f.0.path == *path) {
            self.fetching = None;
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Got, Notice>>> {
        if self.over {
            return Poll::Ready(None);
        }
        loop {
            if let Some((_, value)) = &mut self.reading {
                let Poll::Ready(value) = value.as_mut().poll(cx) else {
                    return Poll::Pending;
                };
                let Some((kept, _)) = self.reading.take() else {
                    continue;
                };
                if let Some(got) = self.read(kept, AGAIN, value) {
                    return Poll::Ready(Some(got));
                }
            }
            if let Poll::Ready(Some(got)) = self.poll_fetched(cx) {
                return Poll::Ready(Some(got));
            }
            let Poll::Ready(item) = Pin::new(&mut self.far).poll_next(cx) else {
                return Poll::Pending;
            };
            let got = match item {
                None => {
                    self.over = true;
                    return Poll::Ready(None);
                }
                Some(Item::Kept(kept)) => {
                    self.forget(&kept.path);
                    if kept.value.is_none()
                        && let Some(value) = self.value(&kept, false)
                    {
                        self.reading = Some((kept, value));
                        continue;
                    }
                    Ok(Got::Kept(kept))
                }
                Some(Item::Live { mut message, load }) => {
                    if let Load::Whole(octets) = load {
                        message.bytes = octets;
                    }
                    Ok(Got::Live(message))
                }
                Some(Item::Notice(notice)) => {
                    self.over = matches!(notice, Notice::KeptEnded { .. });
                    Err(notice)
                }
            };
            return Poll::Ready(Some(got));
        }
    }

    /// What to give of `kept`, whose value was asked for.
    fn read(
        &mut self,
        mut kept: Kept,
        pause: Duration,
        value: Result<Bytes, Fail>,
    ) -> Option<Result<Got, Notice>> {
        match value {
            Ok(value) => {
                kept.value = Some(value);
                Some(Ok(Got::Kept(kept)))
            }
            Err(Fail::Refused(e)) if e.reason.next() == NextStep::RetryLater => {
                self.later.push_back((kept, pause));
                None
            }
            Err(Fail::Refused(e)) => {
                tracing::warn!(path = %kept.path, why = %e.why, "a value cannot be read");
                None
            }
            // The stream says so.
            Err(Fail::Ended { .. }) => None,
        }
    }

    fn poll_fetched(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Got, Notice>>> {
        loop {
            if let Some((_, _, value)) = &mut self.fetching {
                let Poll::Ready(value) = value.as_mut().poll(cx) else {
                    return Poll::Pending;
                };
                let Some((kept, pause, _)) = self.fetching.take() else {
                    continue;
                };
                let failed = value.is_err();
                let got = self.read(kept, (pause * 2).min(AGAIN_MAX), value);
                if got.is_some() {
                    return Poll::Ready(got);
                }
                if failed {
                    self.pause = Some(Box::pin(tokio::time::sleep(pause)));
                }
            }
            if let Some(pause) = &mut self.pause {
                if pause.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.pause = None;
            }
            let Some((kept, pause)) = self.later.pop_front() else {
                return Poll::Ready(None);
            };
            if let Some(value) = self.value(&kept, true) {
                self.fetching = Some((kept, pause, value));
            }
        }
    }
}
