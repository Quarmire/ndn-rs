//! This device's own notices (`docs/specs/notice.md`, Publishing): what it names, in what
//! order, and what outlives another device's notice.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::time::Duration;

use bytes::Bytes;
use ndn_object::{VersionName, envelope};
use ndn_packet::Name;
use ndn_packet::encode::DataBuilder;
use ndn_policy::{MayAnnounce, PolicyId, Verdict};
use ndn_refusal::Refused;
use sha2::{Digest, Sha256};

use crate::log::digest_of;
use crate::owed::doubled;
use crate::rt::Instant;
use crate::wire::{NAMES_MAX, NOTICE_MAX, Notice, SEQ_MAX};
use crate::{Inner, log, record, refusal};

/// The pause before a failed sync is tried again, doubling up to the longest.
const RETRY: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(64);
/// What a notice packet holds beside its Name, its KeyLocator and the listed Names: TLV headers,
/// `N_PREV`, MetaInfo and an Ed25519 signature, rounded up.
const FRAME: usize = 200;

/// One group's publishing.
#[derive(Debug, Default)]
pub(crate) struct State {
    /// The admission number up to which own versions were looked for.
    scanned: u64,
    /// Own versions not announced yet, by admission number.
    queue: VecDeque<(u64, Name)>,
    /// Versions to be named again (full names).
    again: BTreeSet<Name>,
    /// The highest own number announced: nothing above it is given to anybody.
    pub announced: u64,
    /// An own notice stored and not yet synced and announced.
    unsynced: Option<u64>,
    failed: Option<(Refused, Instant, u32)>,
    /// Look at every version for what is to be named again, or at these objects' alone.
    pub check_all: bool,
    pub check: Vec<Name>,
}

impl State {
    /// Everything admitted before `scanned` was announced.
    pub(crate) fn from(scanned: u64) -> State {
        State {
            scanned,
            ..State::default()
        }
    }

    /// Whether every own version admitted before `until` is announced.
    pub(crate) fn covers(&self, until: u64) -> bool {
        self.unsynced.is_none()
            && self.scanned >= until
            && self.queue.front().is_none_or(|(at, _)| *at >= until)
    }

    /// `names` are to be named again.
    #[cfg(test)]
    pub(crate) fn name_too(&mut self, names: &[Name]) {
        self.again.extend(names.iter().cloned());
    }

    pub(crate) fn failed(&self) -> Option<Refused> {
        self.failed.as_ref().map(|(e, _, _)| e.clone())
    }

    pub(crate) fn retry(&self) -> Option<Instant> {
        self.failed.as_ref().map(|(_, at, _)| *at)
    }
}

/// The full name of the copy `wire` of `name`.
fn full(name: &Name, wire: &Bytes) -> Name {
    name.clone()
        .append_implicit_digest(Sha256::digest(wire).into())
}

impl Inner {
    /// Queue the own versions admitted since each group last looked, except capabilities.
    fn scan(&self, p: &PolicyId) -> Result<(), Refused> {
        let from = match self.st.lock().groups.get(p) {
            Some(g) => g.publish.scanned,
            None => return Ok(()),
        };
        let (names, next) = self.objects.admitted_since(from);
        let whole = names.len() as u64 == next.saturating_sub(from);
        let own = self.objects.key_digest();
        let mut found = Vec::new();
        for (i, n) in names.into_iter().enumerate() {
            let Ok(v) = VersionName::parse(n.clone()) else {
                continue;
            };
            if v.keyword() == b"cap" || v.writer() != self.person {
                continue;
            }
            // Forgotten by the person since: nothing to announce.
            let Ok(Some(wire)) = self.objects.store().fetch(&n) else {
                continue;
            };
            let env = envelope(&wire)?;
            let of = match &env.policy {
                None => PolicyId::of(&v),
                Some(pv) => PolicyId::of(&VersionName::parse(pv.clone())?),
            };
            if env.signer == own && of == *p {
                let at = if whole { from + i as u64 } else { from };
                found.push((at, full(&n, &wire)));
            }
        }
        if let Some(g) = self.st.lock().groups.get_mut(p) {
            g.publish.queue.extend(found);
            g.publish.scanned = next;
        }
        Ok(())
    }

    /// Announce what is queued in `p`, a notice at a time: signed, stored, synced, and only then
    /// told to the group.
    pub(crate) async fn announce(&self, p: &PolicyId) -> Result<(), Refused> {
        self.scan(p)?;
        loop {
            {
                let st = self.st.lock();
                let waits = (st.groups.get(p).and_then(|g| g.publish.retry()))
                    .is_some_and(|at| Instant::now() < at);
                if st.hold || waits {
                    return Ok(());
                }
            }
            let made = match self.finish(p).await {
                Ok(()) => self.make(p).await,
                Err(e) => Err(e),
            };
            match made {
                Ok(true) => {}
                Ok(false) => {
                    if let Some(g) = self.st.lock().groups.get_mut(p) {
                        g.publish.failed = None;
                    }
                    return Ok(());
                }
                Err(e) => {
                    if let Some(g) = self.st.lock().groups.get_mut(p) {
                        let tries = g.publish.failed.take().map_or(0, |(_, _, n)| n);
                        let at = Instant::now() + doubled(RETRY, tries, RETRY_MAX);
                        g.publish.failed = Some((e.clone(), at, tries + 1));
                    }
                    return Err(e);
                }
            }
        }
    }

    /// Sync the own notice stored last and announce it, if that is still to do.
    async fn finish(&self, p: &PolicyId) -> Result<(), Refused> {
        let (seq, gid) = {
            let st = self.st.lock();
            let Some(g) = st.groups.get(p) else {
                return Ok(());
            };
            let Some(seq) = g.publish.unsynced else {
                return Ok(());
            };
            (seq, g.gid)
        };
        self.objects.store().barrier().await.map_err(|e| {
            refusal::local(format_args!(
                "a notice is stored but not durable, so it was not announced ({})",
                e.why
            ))
        })?;
        let covered = {
            let mut st = self.st.lock();
            let Some(g) = st.groups.get_mut(p) else {
                return Ok(());
            };
            g.publish.unsynced = None;
            g.publish.failed = None;
            g.publish.announced = g.publish.announced.max(seq);
            (g.publish.queue.front()).map_or(g.publish.scanned, |(at, _)| *at)
        };
        self.svs.publish_at(crate::group_of(p), seq).await;
        self.records.insert(
            record("own", &gid, None),
            Bytes::copy_from_slice(&covered.to_be_bytes()),
        );
        self.told.notify_waiters();
        Ok(())
    }

    /// Sign and store the next notice, if there is anything to name and this device may. Whether
    /// it did.
    async fn make(&self, p: &PolicyId) -> Result<bool, Refused> {
        let (seq, prev, gid, names) = {
            let mut st = self.st.lock();
            let Some(g) = st.groups.get_mut(p) else {
                return Ok(false);
            };
            if g.publish.unsynced.is_some() || g.own != MayAnnounce::Yes {
                return Ok(false);
            }
            let crate::Group {
                logs, may, publish, ..
            } = g;
            let of = |k: &Name| may.get(k).copied().unwrap_or(MayAnnounce::NotYet);
            let log = logs.entry(self.device.clone()).or_default();
            // Named already: a crash came between the notice and its record.
            let live = log.live(of);
            let named = |n: &Name| digest_of(n).is_some_and(|d| live.names.contains(&d));
            publish.queue.retain(|(_, n)| !named(n));
            publish.again.retain(|n| !named(n));
            let fixed = FRAME
                + Notice::name_of(&self.device, &g.gid, SEQ_MAX)
                    .encode_to_tlv()
                    .len()
                + self.me.key.encode_to_tlv().len();
            // Another person's, made without `Objects::put`'s limit: nobody could be told of it.
            publish.again.retain(|n| {
                let fits = fixed + n.encode_to_tlv().len() <= NOTICE_MAX;
                if !fits {
                    tracing::warn!(name = %n, "too long for any notice; not announced again");
                }
                fits
            });
            let (last, prev) = match log.end(of) {
                Some((s, d)) => (s, Some(d)),
                None => (0, None),
            };
            if last >= SEQ_MAX {
                return Err(refusal::local(
                    "a notice of this device already has the highest number, which only a copy of \
                     its key can have signed; revoke the device and enrol it again",
                ));
            }
            let mut names = Vec::new();
            let mut seen = HashSet::new();
            let mut octets = fixed;
            let all = (publish.queue.iter().map(|(_, n)| n)).chain(&publish.again);
            for n in all {
                let len = n.encode_to_tlv().len();
                if names.len() == NAMES_MAX || octets + len > NOTICE_MAX {
                    break;
                }
                if seen.insert(n.clone()) {
                    octets += len;
                    names.push(n.clone());
                }
            }
            (last + 1, prev, g.gid, names)
        };
        if names.is_empty() {
            return Ok(false);
        }
        let notice = Notice {
            device: self.device.clone(),
            gid,
            seq,
            prev,
            names,
        };
        let content = notice.content();
        let wire = self
            .signer
            .sign(DataBuilder::new(notice.name(), &content))
            .await?;
        let (_, held) = log::read(&wire)?;
        self.objects.store().insert(wire)?;
        let mut st = self.st.lock();
        let Some(g) = st.groups.get_mut(p) else {
            return Ok(false);
        };
        g.may.insert(held.key.clone(), MayAnnounce::Yes);
        let crate::Group {
            logs, may, publish, ..
        } = g;
        let of = |k: &Name| may.get(k).copied().unwrap_or(MayAnnounce::NotYet);
        let named: HashSet<&Name> = notice.names.iter().collect();
        publish.queue.retain(|(_, n)| !named.contains(n));
        publish.again.retain(|n| !named.contains(n));
        publish.unsynced = Some(seq);
        logs.entry(self.device.clone())
            .or_default()
            .insert(seq, held, of);
        Ok(true)
    }

    /// Queue what outlives its notice: a valid version no live notice names, of a device that
    /// may no longer announce or named on a branch its device's chain left out, if this device
    /// may name it.
    pub(crate) async fn name_again(&self, p: &PolicyId) {
        let (all, objects) = {
            let mut st = self.st.lock();
            let Some(g) = st.groups.get_mut(p) else {
                return;
            };
            let c = (
                std::mem::take(&mut g.publish.check_all),
                std::mem::take(&mut g.publish.check),
            );
            if g.own != MayAnnounce::Yes {
                return;
            }
            c
        };
        if !all && objects.is_empty() {
            return;
        }
        // The keys whose notices no longer tell of what they signed.
        let mut gone: HashSet<Name> = HashSet::new();
        for s in self.policy.signers(p) {
            if s.key_digest != self.me.key_digest
                && self.policy.may_announce(p, &s).await == Ok(MayAnnounce::No)
            {
                gone.insert(s.key);
            }
        }
        {
            let mut st = self.st.lock();
            let Some(g) = st.groups.get_mut(p) else {
                return;
            };
            let crate::Group { logs, may, .. } = g;
            let of = |k: &Name| may.get(k).copied().unwrap_or(MayAnnounce::NotYet);
            if gone.is_empty() && logs.values_mut().all(|l| l.live(of).off.is_empty()) {
                return;
            }
        }
        let root = self.is_root(&p.owner);
        let removed = self.policy.removed_by(p, &self.me.key_digest);
        let versions = if all {
            self.policy.versions(p, None)
        } else {
            let of: BTreeSet<Name> = objects.into_iter().collect();
            of.iter()
                .flat_map(|o| self.policy.versions(p, Some(o)))
                .collect()
        };
        for (v, signer) in versions {
            let may = root || signer.person == self.person || removed.contains(&signer.person);
            if v.keyword() == b"cap" || !may {
                continue;
            }
            // Each copy taken here for itself: a cut may keep another one than the first.
            let mut copies = self.policy.copies(v.name());
            {
                let mut st = self.st.lock();
                let Some(g) = st.groups.get_mut(p) else {
                    return;
                };
                let crate::Group { logs, may, .. } = g;
                let of = |k: &Name| may.get(k).copied().unwrap_or(MayAnnounce::NotYet);
                copies.retain(|c| {
                    let (mut named, mut off, mut open) = (false, false, false);
                    for log in logs.values_mut() {
                        let l = log.live(of);
                        named |= l.names.contains(c);
                        off |= l.off.contains(c);
                        // Not known whole: what it names may be on it yet.
                        open |= !l.whole && l.off.contains(c);
                    }
                    !named && !open && (off || gone.contains(&signer.key))
                });
            }
            if copies.is_empty() || self.policy.judge(&v).await != Verdict::Valid {
                continue;
            }
            if let Some(g) = self.st.lock().groups.get_mut(p) {
                let again = copies
                    .into_iter()
                    .map(|c| v.name().clone().append_implicit_digest(c));
                g.publish.again.extend(again);
            }
        }
    }
}
