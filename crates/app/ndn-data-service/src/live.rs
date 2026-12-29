//! Live data for the apps in sandboxes (`docs/specs/data-service.md`, §7d): they have no channels
//! of their own, so the service sends and hears for them, as one sender for all.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures::Stream;
use ndn_channel::{
    Channels, Core, CoreFuture, Epoch, Found, Got, Items, Message, Mode, Notice, Parties, Select,
    Standing,
};
use ndn_data_client::wire::{Item, KEPT_MAX};
use ndn_notice::Changed;
use ndn_object::{Objects, VersionName};
use ndn_packet::Name;
use ndn_policy::{PolicyId, Signer};
use ndn_refusal::Refused;
use parking_lot::Mutex;
use tokio::sync::{Notify, OnceCell, watch};

use crate::agent::Right;
use crate::apps::Caller;
use crate::budget::Program;
use crate::feed::FeedCore;
use crate::out::Out;
use crate::refusal;
use crate::service::Parts;

/// Who emits where, and how: apps take turns for one channel, and the messages of one are in
/// their order.
type Turn = Arc<tokio::sync::Mutex<()>>;
type At = (PolicyId, u8);

/// The live half of the service.
#[derive(Default)]
pub(crate) struct Lives {
    channels: OnceCell<Arc<Channels>>,
    turns: Mutex<HashMap<At, Turn>>,
    own: Mutex<HashMap<(Caller, At), Turn>>,
}

/// The one at `k`; those nobody waits at are let go.
fn turn<K: Eq + std::hash::Hash>(all: &Mutex<HashMap<K, Turn>>, k: K) -> Turn {
    let mut all = all.lock();
    all.retain(|_, t| Arc::strong_count(t) > 1);
    Arc::clone(all.entry(k).or_default())
}

fn at(p: &PolicyId, mode: Mode) -> At {
    let mode = match mode {
        Mode::Latest => 0,
        Mode::Reliable => 1,
        Mode::Window(_) => 2,
    };
    (p.clone(), mode)
}

impl Lives {
    pub(crate) fn turn_of(&self, p: &PolicyId, mode: Mode) -> Turn {
        turn(&self.turns, at(p, mode))
    }

    /// Whoever listens is told that nothing more comes.
    pub(crate) async fn close(&self) {
        if let Some(channels) = self.channels.get() {
            channels.close().await;
        }
    }
}

/// How many octets the value of `v` has, whether they are here or not, and whether it is sealed.
/// `None` if the version itself isn't here.
pub(crate) fn size_of(objects: &Objects, v: &VersionName) -> Result<Option<(u64, bool)>, Refused> {
    let Some(wire) = objects.store().fetch(v.name())? else {
        return Ok(None);
    };
    let held = ndn_object::envelope(&wire)?;
    let size = match (held.blob, &held.inline) {
        (Some((size, _)), _) => size,
        (None, inline) => inline.as_ref().map_or(0, |v| v.len() as u64),
    };
    Ok(Some((size, held.acl.is_some())))
}

/// Whether the value of `v` is given by its version alone in a stream.
fn is_long(objects: &Objects, v: &VersionName) -> Result<bool, Refused> {
    Ok(size_of(objects, v)?.is_none_or(|(size, _)| size > KEPT_MAX))
}

/// The core of the service's own channels. A long value is not read for a stream: the app asks
/// for it when it comes to it, and there is room for it then.
struct LiveCore {
    core: Arc<FeedCore>,
    objects: Arc<Objects>,
}

impl Core for LiveCore {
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
            match is_long(&self.objects, v)? {
                true => Ok(Bytes::new()),
                false => self.core.value(p, v, fetch).await,
            }
        })
    }
}

/// What a stream gave.
enum Step {
    Next(Option<Result<Got, Notice>>),
    Message(Result<Message, Notice>),
    /// Nobody reads it any more.
    Gone,
}

impl Parts {
    async fn channels(&self) -> Result<&Arc<Channels>, Refused> {
        let opens = async || {
            let core = LiveCore {
                core: self.feed.core(),
                objects: Arc::clone(&self.objects),
            };
            let over = self.agent.connection().await?;
            let (signer, device) = (self.agent.signer(), self.me.device.clone());
            Channels::open(Arc::new(core), signer, over, device, self.clock).await
        };
        if self.stopping().is_cancelled() {
            return Err(refusal::ended());
        }
        self.lives.channels.get_or_try_init(opens).await
    }

    /// Send `bytes` for `who`: once it is queued, after what others send in the same way had its
    /// turn.
    pub(crate) async fn emit(
        &self,
        (who, program): (&Caller, &Program),
        p: &PolicyId,
        path: &Name,
        mode: Mode,
        bytes: Bytes,
    ) -> Result<(), Refused> {
        let _room = program.may_queue(bytes.len()).await?;
        let own = turn(&self.lives.own, (who.clone(), at(p, mode)));
        let _own = own.lock().await;
        // First come, first served, and of each app one waits here: they take turns.
        let all = self.lives.turn_of(p, mode);
        let _all = all.lock().await;
        self.may(who, p, Right::Write)?;
        let live = self.channels().await?.at(p);
        live.emit(path, bytes, mode).await
    }

    /// The stream of `what` in `p`.
    pub(crate) async fn hear(&self, p: &PolicyId, what: Select) -> Result<Items, Refused> {
        self.channels().await?.at(p).get(what).await
    }

    /// Take from `items` for the stream `request` of `out`, however slow its program is: its
    /// messages wait there, and what is kept waits in `items`.
    pub(crate) async fn give(
        self: Arc<Self>,
        mut items: Items,
        (out, program): (Arc<Out>, Arc<Program>),
        request: u32,
        freed: Arc<Notify>,
    ) {
        let mut begun = false;
        loop {
            let step = std::future::poll_fn(|cx: &mut Context<'_>| {
                let step = match out.takes_kept(request) {
                    None => return Poll::Ready(Step::Gone),
                    Some(true) => Pin::new(&mut items).poll_next(cx).map(Step::Next),
                    Some(false) => Poll::Pending,
                };
                if !begun && items.has_begun() {
                    begun = true;
                    out.begun(request);
                }
                match step {
                    Poll::Ready(step) => Poll::Ready(step),
                    // Messages are taken all the same: others' would wait behind them.
                    Poll::Pending => match items.poll_message(cx) {
                        Poll::Ready(Some(got)) => Poll::Ready(Step::Message(got)),
                        _ => Poll::Pending,
                    },
                }
            });
            let step = tokio::select! {
                step = step => step,
                () = freed.notified() => continue,
            };
            match step {
                Step::Gone => return,
                Step::Message(got) => out.live(request, got),
                Step::Next(Some(Ok(Got::Live(message)))) => out.live(request, Ok(message)),
                Step::Next(Some(Ok(got))) => {
                    let mut item = Item::from(got);
                    let mut room = None;
                    if let Item::Kept(k) = &mut item
                        && let Some(value) = &k.value
                        && let Some(v) = &k.version
                    {
                        room = program.spare(value.len() as u64);
                        if room.is_none() || is_long(&self.objects, v).unwrap_or(true) {
                            k.value = None;
                        }
                    }
                    out.kept(request, item, room);
                }
                Step::Next(Some(Err(last @ Notice::KeptEnded { .. }))) => {
                    return out.last(request, last);
                }
                Step::Next(Some(Err(notice))) => out.live(request, Err(notice)),
                Step::Next(None) => {
                    let why = refusal::ended();
                    return out.last(request, Notice::KeptEnded { why });
                }
            }
        }
    }
}
