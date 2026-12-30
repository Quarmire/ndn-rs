//! What the codes and joins need of their host, which the agent does or the service has, and what
//! the links are told of them.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use ndn_join::{Adoption, Anchor, Host, Line, Stands, Stranger, Surface, Telling};
use ndn_notice::Changed;
use ndn_packet::Name;
use ndn_pair_code::LinkHint;
use ndn_policy::PolicyId;
use ndn_refusal::Refused;
use ndn_signer::BoxFuture;
use ndn_surface::{Departure, Entry, Grant, LinkChange, Surfaced, encode};
use parking_lot::Mutex;
use tokio::sync::{Notify, watch};

use crate::feed::Changes;
use crate::refusal;
use crate::service::Parts;

/// How long one answer of the agent is waited for, where a call must not be left open.
const ANSWERS_WITHIN: Duration = Duration::from_secs(5);
/// How long after a call the agent didn't take it is made again: at first, and at most.
const PAUSE: Duration = Duration::from_secs(1);
const PAUSE_MAX: Duration = Duration::from_secs(60);

/// What the joins told, and what was got for them.
#[derive(Default)]
pub(crate) struct Hosted {
    /// This person as others are shown them.
    anchor: Mutex<Option<Anchor>>,
    /// Where this device can be reached, as the agent said last.
    pub(crate) address: Mutex<Option<LinkHint>>,
    /// Which devices of other people can't be reached, as the agent said last.
    pub(crate) unreached: Mutex<BTreeSet<Name>>,
    /// Ticks when one of these two changed.
    pub(crate) whereabouts: watch::Sender<u64>,
    /// Everyone the joins know of.
    pub(crate) persons: Mutex<BTreeSet<Name>>,
    /// Whom to carry may have changed.
    pub(crate) persons_moved: Notify,
    /// For the links, not told yet.
    entries: Mutex<Vec<Entry>>,
    entered: Notify,
    /// How often somebody waited for the links to be told, and up to which of them they were.
    waits: AtomicU64,
    told: watch::Sender<u64>,
    /// The inviters whose way is to be ended, and held while the agent does so.
    released: Mutex<Vec<Name>>,
    releasing: tokio::sync::Mutex<()>,
}

impl Hosted {
    fn enter(&self, entry: Entry) {
        self.entries.lock().push(entry);
        self.entered.notify_one();
    }

    /// Ends once the links took all there is to tell them now.
    async fn links_told(&self) {
        let mine = self.waits.fetch_add(1, Ordering::SeqCst) + 1;
        self.entered.notify_one();
        let _ = self.told.subscribe().wait_for(|n| *n >= mine).await;
    }
}

impl Parts {
    /// Get anew how this person is shown to others.
    pub(crate) async fn renew_anchor(&self) {
        match self.agent.anchor().await {
            Ok(a) => *self.hosted.anchor.lock() = Some(a),
            Err(e) => tracing::warn!(why = %e.why, "nobody can be invited or joined for now"),
        }
    }

    /// Tell the links what the codes and joins say, at each change; everything again when they
    /// did not take it. At each round all of it is compared with what they were told.
    pub(crate) async fn tell_links(me: Weak<Parts>, joins: Surface, changed: Changes) {
        let mut telling = Telling::default();
        let mut number = 0;
        let mut pause = PAUSE;
        let (mut views, mut ticks) = (joins.changes(), changed.ticks());
        let mut rounds = {
            let Some(me) = me.upgrade() else { return };
            me.rounds.subscribe()
        };
        let mut compare = false;
        loop {
            {
                let Some(me) = me.upgrade() else { return };
                // Read before what is told: who waits from now on is told of at the next look.
                let waits = me.hosted.waits.load(Ordering::SeqCst);
                views.borrow_and_update();
                ticks.borrow_and_update();
                let entries = std::mem::take(&mut *me.hosted.entries.lock());
                let mut told: Vec<LinkChange> = (entries.into_iter())
                    .filter_map(|e| telling.entry(e))
                    .collect();
                let since = match (changed.take(), compare) {
                    (_, true) => Changed::All,
                    (since, false) => since,
                };
                told.extend(telling.changes(&joins, &since));
                let mut refused = None;
                for command in encode(number, &told) {
                    number += 1;
                    refused = me.agent.links(&command).await.err();
                    if refused.is_some() {
                        break;
                    }
                }
                let Some(e) = refused else {
                    pause = PAUSE;
                    me.hosted.told.send_replace(waits);
                    // What the links did not let through until now is asked for again.
                    if (told.iter()).any(|c| matches!(c, LinkChange::Collection(_))) {
                        me.notices.ways_changed();
                    }
                    compare = false;
                    tokio::select! {
                        r = views.changed() => if r.is_err() { return },
                        r = ticks.changed() => if r.is_err() { return },
                        r = rounds.changed() => match r {
                            Ok(()) => compare = true,
                            Err(_) => return,
                        },
                        () = me.hosted.entered.notified() => {}
                    }
                    continue;
                };
                tracing::warn!(why = %e.why, "the links are told of the collections again");
                telling.again();
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(PAUSE_MAX);
        }
    }

    /// End the ways that no join needs any more. Returns once none of them can end one opened
    /// after this.
    async fn end_ways(&self) {
        let _one = self.hosted.releasing.lock().await;
        loop {
            let Some(inviter) = self.hosted.released.lock().pop() else {
                return;
            };
            if let Err(e) = self.agent.release(&inviter).await {
                tracing::warn!(%inviter, why = %e.why, "the way to them is not closed");
            }
        }
    }

    /// Take in the person of `a`, or nobody: whatever is not answered with a yes is undone.
    async fn adopt(self: &Arc<Self>, a: &Adoption) -> Result<(), Refused> {
        let mut id = [0; 16];
        getrandom::getrandom(&mut id)
            .map_err(|e| refusal::store_failed("the system's random source failed", e))?;
        let link = a.link();
        let known = self.validator.keyring().held(&link.namespace).is_some();
        let undo = Undo {
            parts: Arc::clone(self),
            id,
            stranger: (!known).then(|| link.namespace.clone()),
            armed: true,
        };
        self.agent.adopt(id, a).await?;
        let version = link.min_version.unwrap_or(1);
        self.persons.arrived(&link.namespace, version).await;
        undo.keep();
        Ok(())
    }
}

/// Undoes an adoption that was not finished, also of a call that was given up.
struct Undo {
    parts: Arc<Parts>,
    id: [u8; 16],
    /// Whom this device didn't know before.
    stranger: Option<Name>,
    armed: bool,
}

impl Undo {
    fn keep(mut self) {
        self.armed = false;
    }
}

impl Drop for Undo {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let (agent, stop, id) = (
            Arc::clone(&self.parts.agent),
            self.parts.stopping(),
            self.id,
        );
        let (persons, stranger) = (Arc::clone(&self.parts.persons), self.stranger.take());
        // Ending waits for one try more.
        self.parts.tasks.spawn(async move {
            let mut pause = PAUSE;
            loop {
                let undone = tokio::time::timeout(ANSWERS_WITHIN, agent.unadopt(id)).await;
                match undone {
                    Ok(Ok(())) => {
                        if let Some(x) = &stranger {
                            let forget = tokio::time::timeout(ANSWERS_WITHIN, persons.forget(x));
                            stop.run_until_cancelled(forget).await;
                        }
                        return;
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(why = %e.why, "a person taken in is not let go yet")
                    }
                    Err(_) => tracing::warn!("a person taken in is not let go yet"),
                }
                let wait = tokio::time::sleep(pause);
                if stop.run_until_cancelled(wait).await.is_none() {
                    return;
                }
                pause = (pause * 2).min(PAUSE_MAX);
            }
        });
    }
}

/// The host of the codes and joins; once the service is gone it does nothing.
pub(crate) struct Hosting(pub(crate) Weak<Parts>);

impl Hosting {
    fn parts(&self) -> Result<Arc<Parts>, Refused> {
        self.0.upgrade().ok_or_else(refusal::ended)
    }

    fn enter(&self, entry: Entry) {
        if let Some(parts) = self.0.upgrade() {
            parts.hosted.enter(entry);
        }
    }
}

impl Host for Hosting {
    fn anchor(&self) -> Option<Anchor> {
        self.0.upgrade()?.hosted.anchor.lock().clone()
    }

    fn adopt<'a>(&'a self, a: &'a Adoption) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move { self.parts()?.adopt(a).await })
    }

    fn refresh<'a>(&'a self, person: &'a Name) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move { self.parts()?.refresh(person).await })
    }

    fn line_of<'a>(&'a self, from: &'a Stranger) -> BoxFuture<'a, Result<Line, Refused>> {
        Box::pin(async move {
            let parts = self.parts()?;
            let line = parts.agent.line_of(from).await?;
            if line.stands == Stands::Held {
                parts.persons.arrived(&from.person, line.version).await;
            }
            Ok(line)
        })
    }

    fn ask_about(&self, from: &Stranger, line: &Line) {
        if let Some(parts) = self.0.upgrade() {
            parts.agent.ask_about(from, line);
        }
    }

    fn follow<'a>(
        &'a self,
        p: &'a PolicyId,
        want: &'a [Name],
        by: &'a Name,
    ) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            let parts = self.parts()?;
            parts.follow(p).await?;
            parts.notices.want_from(p, want, by);
            Ok(())
        })
    }

    fn carry(&self, persons: &BTreeSet<Name>) {
        if let Some(parts) = self.0.upgrade() {
            parts.hosted.persons.lock().clone_from(persons);
            parts.hosted.persons_moved.notify_one();
        }
    }

    fn addresses(&self) -> Option<LinkHint> {
        self.0.upgrade()?.hosted.address.lock().clone()
    }

    fn reach<'a>(
        &'a self,
        inviter: &'a Name,
        at: Option<SocketAddr>,
        within: Duration,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let parts = self.parts().map_err(|e| e.why)?;
            parts.end_ways().await;
            let reached = parts.agent.reach(inviter, at, within).await;
            reached.map_err(|e| e.why)
        })
    }

    fn release(&self, inviter: &Name) {
        let Some(parts) = self.0.upgrade() else {
            return;
        };
        parts.hosted.released.lock().push(inviter.clone());
        let me = Arc::clone(&parts);
        parts.run(async move { me.end_ways().await });
    }

    fn grant(&self, g: &Grant) {
        self.enter(Entry::Grant(g.clone()));
    }

    fn revoke_grant(&self, key: &[u8; 32], folder: &Name) {
        let (key, folder) = (*key, folder.clone());
        self.enter(Entry::Revoke { key, folder });
    }

    fn departure(&self, d: &Departure) {
        self.enter(Entry::Departure(d.clone()));
    }

    fn links_told(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Some(parts) = self.0.upgrade() {
                parts.hosted.links_told().await;
            }
        })
    }
}
