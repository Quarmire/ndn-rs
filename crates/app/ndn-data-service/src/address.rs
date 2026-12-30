//! Where the owner's devices can be reached, told inside each collection they share
//! (`docs/specs/data-service.md` §7g), and when anything of others came last.
//!
//! Members' devices dial, the owner's only accept: nobody is told a member's address. A device
//! says so for itself alone, in one object it writes over, and only of the newest version the
//! octets are kept.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Weak;
use std::time::Duration;

use bytes::Bytes;
use ndn_cert::roles::{Role, parse_device_identity};
use ndn_channel::Core as _;
use ndn_object::{Forget, KIND_ADDRESS, VersionName};
use ndn_packet::fields::{FieldError, Fields, write_name, write_number};
use ndn_packet::{Name, NameComponent};
use ndn_pair_code::{HintCandidate, LinkHint};
use ndn_policy::{PolicyId, Signer};
use ndn_refusal::Refused;
use ndn_tlv::TlvWriter;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::index::is_index;
use crate::service::Parts;
use crate::store::record;
use crate::write::{Not, Writes};

/// The octets of the value, whatever it says: longer than what comes within a version, so that
/// those of an older one can be forgotten.
const LEN: usize = 1_100;
/// The addresses in it.
const ADDRESSES: usize = 4;
/// In one collection it is written at most once in this time (ms).
const EVERY_MS: u64 = 3_600_000;
/// The devices the agent is told of.
const KNOWN: usize = 16;
/// Of one owner, while others' would have no place.
const OF_ONE_OWNER: usize = 4;
/// How long nothing of others comes before a person hears that there may be no way (ms).
const QUIET_MS: u64 = 7 * 24 * 3_600_000;
/// How long after something failed it is tried again.
const AGAIN: Duration = Duration::from_secs(600);
/// What changes within this time is looked at once.
const TOGETHER: Duration = Duration::from_secs(1);

const HINT: u64 = 0x81;
const AT: u64 = 0x83;
/// Even: a reader passes it over.
const FILLER: u64 = 0x84;

const LIST: u64 = 0x85;
const LAST: u64 = 0x87;

/// What a device says of itself, and when it said so.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Said {
    hint: LinkHint,
    at_ms: u64,
}

impl Said {
    fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        w.write_tlv(HINT, &self.hint.encode());
        write_number(&mut w, AT, self.at_ms);
        // Its type takes one octet and its length three.
        let filler = LEN.saturating_sub(w.len() + 4);
        w.write_tlv(FILLER, &vec![0; filler.max(253)]);
        w.finish()
    }

    fn decode(value: Bytes) -> Option<Said> {
        let mut f = Fields::read(value).ok()?;
        Some(Said {
            hint: LinkHint::decode(&f.one(HINT).ok()?, true).ok()?,
            at_ms: f.number(AT).ok()?,
        })
    }
}

/// What this device said last in a collection, and under which list.
struct Written {
    said: Said,
    list: Name,
}

impl Written {
    fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        w.write_tlv(HINT, &self.said.hint.encode());
        write_number(&mut w, AT, self.said.at_ms);
        write_name(&mut w, LIST, &self.list);
        w.finish()
    }

    fn decode(kept: Bytes) -> Result<Option<Written>, FieldError> {
        let mut f = Fields::read(kept)?;
        let hint = LinkHint::decode(&f.one(HINT)?, true);
        let (at_ms, list) = (f.number(AT)?, f.name(LIST)?);
        let said = |hint| Said { hint, at_ms };
        Ok(hint.ok().map(|hint| Written {
            said: said(hint),
            list,
        }))
    }
}

/// When something of others came last, and which version that was; or since when nothing did.
struct Heard {
    last: Option<Name>,
    at_ms: u64,
}

impl Heard {
    fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        write_number(&mut w, AT, self.at_ms);
        if let Some(last) = &self.last {
            write_name(&mut w, LAST, last);
        }
        w.finish()
    }

    fn decode(kept: Bytes) -> Result<Heard, FieldError> {
        let mut f = Fields::read(kept)?;
        let at_ms = f.number(AT)?;
        let last = f.maybe(LAST).map(Name::decode_from_tlv);
        let last = last.transpose().ok().flatten();
        Ok(Heard { last, at_ms })
    }
}

/// `/localhost/ndn-data/<kind>/<collection>`.
fn of(kind: &str, p: &PolicyId) -> Name {
    record(kind).append_component(NameComponent::generic(p.prefix().encode_to_tlv()))
}

/// The present addresses, then those used last before.
fn merged(now: &LinkHint, before: Option<&LinkHint>) -> LinkHint {
    let mut candidates: Vec<HintCandidate> = Vec::new();
    let before = before.into_iter().flat_map(|h| &h.candidates);
    for c in now.candidates.iter().chain(before) {
        if candidates.len() < ADDRESSES && !candidates.iter().any(|x| x.addr == c.addr) {
            candidates.push(*c);
        }
    }
    LinkHint {
        key: now.key,
        candidates,
    }
}

/// The first [`KNOWN`] of `all`, [`OF_ONE_OWNER`] of each owner's before any more of one: who
/// has many devices, or makes them up, takes nobody else's place.
fn in_turn<T>(all: Vec<(Name, T)>) -> Vec<(Name, T)> {
    let mut of: BTreeMap<Name, usize> = BTreeMap::new();
    let (mut first, more): (Vec<_>, Vec<_>) = all.into_iter().partition(|(device, _)| {
        // `<person>/<role>/<name>`.
        let c = device.components();
        let owner = Name::from_components(c[..c.len().saturating_sub(2)].iter().cloned());
        let n = of.entry(owner).or_default();
        *n += 1;
        *n <= OF_ONE_OWNER
    });
    first.extend(more);
    first.truncate(KNOWN);
    first
}

/// Whether one of the present addresses is among those told.
fn says_one(told: &LinkHint, now: &LinkHint) -> bool {
    let told: BTreeSet<_> = told.candidates.iter().map(|c| c.addr).collect();
    now.candidates.iter().any(|c| told.contains(&c.addr))
}

/// Whether `device` is an admin's or member's of `person`.
fn is_persons(person: &Name, device: &Name) -> bool {
    parse_device_identity(person, device)
        .is_some_and(|d| matches!(d.role, Role::Admin | Role::Member))
}

/// When to look again, whatever comes first.
#[derive(Default)]
struct Due(Option<Instant>);

impl Due {
    fn within(&mut self, wait: Duration) {
        let at = Instant::now() + wait;
        self.0 = Some(self.0.map_or(at, |before| before.min(at)));
    }

    /// At `at_ms`, on a clock that says `now_ms`.
    fn at(&mut self, at_ms: u64, now_ms: u64) {
        self.within(Duration::from_millis(at_ms.saturating_sub(now_ms)));
    }
}

impl Parts {
    /// Tell and read addresses at each change, for ever.
    pub(crate) async fn tell_addresses(me: Weak<Parts>, mut ticks: watch::Receiver<u64>) {
        let mut whereabouts = {
            let Some(me) = me.upgrade() else { return };
            me.hosted.whereabouts.subscribe()
        };
        let mut told: Option<Vec<(Name, LinkHint)>> = None;
        loop {
            let mut due = Due::default();
            {
                let Some(me) = me.upgrade() else { return };
                ticks.borrow_and_update();
                whereabouts.borrow_and_update();
                me.see_addresses(&mut told, &mut due).await;
            }
            let due = async {
                match due.0 {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                r = ticks.changed() => if r.is_err() { return },
                r = whereabouts.changed() => if r.is_err() { return },
                () = due => {}
            }
            tokio::time::sleep(TOGETHER).await;
        }
    }

    async fn see_addresses(&self, told: &mut Option<Vec<(Name, LinkHint)>>, due: &mut Due) {
        let now_ms = (self.clock)();
        let kept: Vec<PolicyId> = self.kept().into_iter().filter(|p| !is_index(p)).collect();
        if self.see_sharers(&kept).await.is_err() {
            due.within(AGAIN);
        }
        // Those of whom nothing came longest go first.
        let mut known: Vec<(u64, u64, Name, LinkHint)> = Vec::new();
        for p in &kept {
            let heard = self.hears(p, now_ms);
            if p.owner == self.me.person {
                if let Err(e) = self.say_address(p, now_ms, due).await {
                    tracing::debug!(collection = %p.prefix(), why = %e.why, "no address is told");
                    due.within(AGAIN);
                }
                continue;
            }
            // Let go, this person has no part in it, and no way is missed.
            let gone = self.policy.removed(p).await.unwrap_or_default();
            if gone.contains(&self.me.person) {
                self.alerts.no_way(&p.prefix(), &p.owner, true);
                continue;
            }
            let theirs = self.read_addresses(p, due).await;
            self.see_way(p, &heard, &theirs, now_ms, due);
            for (device, said) in theirs {
                match known.iter_mut().find(|(_, _, d, _)| *d == device) {
                    Some(had) if had.1 >= said.at_ms => had.0 = had.0.min(heard.at_ms),
                    Some(had) => {
                        *had = (had.0.min(heard.at_ms), said.at_ms, device, said.hint);
                    }
                    None => known.push((heard.at_ms, said.at_ms, device, said.hint)),
                }
            }
        }
        known.sort_by(|a, b| (a.0, &a.2).cmp(&(b.0, &b.2)));
        let known = known.into_iter().map(|(_, _, d, h)| (d, h)).collect();
        let mut now: Vec<(Name, LinkHint)> = in_turn(known);
        // In whatever order: only another set is told.
        now.sort_by(|a, b| a.0.cmp(&b.0));
        if told.as_ref().map_or(now.is_empty(), |t| *t == now) {
            return;
        }
        match self.agent.known(&now).await {
            Ok(()) => *told = Some(now),
            Err(e) => {
                tracing::debug!(why = %e.why, "the agent dials nobody it was told of");
                due.within(AGAIN);
            }
        }
    }

    /// When anything another person's device made came here last (ms).
    pub(crate) fn heard(&self, p: &PolicyId) -> Option<u64> {
        let kept = self.ds.get(&of("heard", p))?;
        let heard = Heard::decode(kept).ok()?;
        heard.last.map(|_| heard.at_ms)
    }

    fn hears(&self, p: &PolicyId, now_ms: u64) -> Heard {
        let at = of("heard", p);
        let last = self.policy.last_of_others(p, &self.me.person);
        let last = last.map(|v| v.name().clone());
        let before = self.ds.get(&at).and_then(|kept| Heard::decode(kept).ok());
        if let Some(before) = before
            && (last.is_none() || before.last == last)
            && before.at_ms <= now_ms
        {
            return before;
        }
        let heard = Heard {
            last,
            at_ms: now_ms,
        };
        self.ds.insert(at, heard.encode());
        heard
    }

    /// Whether the person should hear that there is no way to the owner of `p`.
    fn see_way(
        &self,
        p: &PolicyId,
        heard: &Heard,
        theirs: &[(Name, Said)],
        now_ms: u64,
        due: &mut Due,
    ) {
        let unreached = self.hosted.unreached.lock().clone();
        let tried = theirs.iter().all(|(d, _)| unreached.contains(d));
        let ends = heard.at_ms.saturating_add(QUIET_MS);
        if ends > now_ms {
            due.at(ends, now_ms);
        }
        let over = !tried || ends > now_ms;
        self.alerts.no_way(&p.prefix(), &p.owner, over);
    }

    /// The versions of `p` that say an address and stand, each with its signer; the octets of
    /// those that don't stand any more go.
    async fn addresses(&self, p: &PolicyId) -> Result<Vec<(VersionName, Signer)>, Refused> {
        let mut stand = Vec::new();
        for (v, signer) in self.policy.of_kind(p, KIND_ADDRESS) {
            if self.policy.heads(p, &v.pid()).await?.all.contains(&v) {
                stand.push((v, signer));
            } else if !self.is_forgotten(&v)? {
                self.objects.store().forget(v.name(), Forget::Value)?;
            }
        }
        Ok(stand)
    }

    /// Whether the octets of the held version `v` were forgotten.
    pub(crate) fn is_forgotten(&self, v: &VersionName) -> Result<bool, Refused> {
        let store = self.objects.store();
        let Some(wire) = store.fetch(v.name())? else {
            return Ok(true);
        };
        let digest: [u8; 32] = Sha256::digest(&wire).into();
        let full = v.name().clone().append_implicit_digest(digest);
        Ok(store.forgotten(&full)?.is_some())
    }

    /// What the owner's devices say in `p` of where they are.
    async fn read_addresses(&self, p: &PolicyId, due: &mut Due) -> Vec<(Name, Said)> {
        let stand = self.addresses(p).await.unwrap_or_default();
        let mut out = Vec::new();
        for (v, signer) in stand {
            // Nobody gives an address in another device's name.
            if signer.person != p.owner || !is_persons(&p.owner, &signer.device) {
                continue;
            }
            match self.feed.local().value(p, &v, true).await {
                Ok(value) => {
                    let said = Said::decode(value).filter(|s| s.hint.key == signer.key_digest);
                    out.extend(said.map(|mut said| {
                        said.hint.candidates.truncate(ADDRESSES);
                        (signer.device, said)
                    }));
                }
                Err(e) => {
                    tracing::debug!(version = %v.name(), why = %e.why, "an address isn't read yet");
                    due.within(AGAIN);
                }
            }
        }
        out
    }

    /// Say in `p`, an own collection, where this device is, if what it said last is of no use any
    /// more: none of its addresses is among them, or whoever is in now can't read it.
    async fn say_address(&self, p: &PolicyId, now_ms: u64, due: &mut Due) -> Result<(), Refused> {
        let stand = self.addresses(p).await?;
        let now = self.hosted.address.lock().clone();
        let Some(now) = now.filter(|h| !h.candidates.is_empty()) else {
            return Ok(());
        };
        if !is_persons(&self.me.person, &self.me.device) || !self.has_others(p).await? {
            return Ok(());
        }
        let at = of("address", p);
        loop {
            let (head, heads) = self.may_write(p).await?;
            let Some(list) = self.policy.acl_of(&head) else {
                return Ok(());
            };
            let kept = self.ds.get(&at);
            let before = kept.and_then(|kept| Written::decode(kept).ok().flatten());
            let own = |s: &Signer| s.key_digest == self.objects.key_digest();
            let parents: Vec<VersionName> = (stand.iter())
                .filter(|(_, s)| own(s))
                .map(|(v, _)| v.clone())
                .take(1)
                .collect();
            if let Some(b) = &before {
                if b.list == list && says_one(&b.said.hint, &now) && !parents.is_empty() {
                    return Ok(());
                }
                let next = b.said.at_ms.saturating_add(EVERY_MS);
                if b.said.at_ms <= now_ms && next > now_ms {
                    due.at(next, now_ms);
                    return Ok(());
                }
            }
            let said = Said {
                hint: merged(&now, before.as_ref().map(|b| &b.said.hint)),
                at_ms: now_ms,
            };
            let claim = self.claim(p).await?;
            let nowhere = Name::root();
            let what = Writes {
                kind: KIND_ADDRESS,
                parents,
                sealed: true,
                path: &nowhere,
                value: &said.encode(),
            };
            let draft = match self.draft(p, &head, &claim, what).await {
                Ok(draft) => draft,
                Err(Not::Moved) => continue,
                Err(Not::Refused(e) | Not::Yet(e)) => return Err(e),
            };
            // As with any value: not under a list that has been replaced since.
            let place = self.places.of(p);
            let _signing = place.signing.lock().await;
            if self.heads(p).await? != heads {
                continue;
            }
            self.ds.insert(at, Written { said, list }.encode());
            self.sign_all(p, vec![draft]).await?;
            drop(_signing);
            self.addresses(p).await?;
            return Ok(());
        }
    }

    /// Say `hint` as it is, as a device with a changed program can.
    #[cfg(test)]
    pub(crate) async fn says_address(&self, p: &PolicyId, hint: LinkHint) -> Result<(), Refused> {
        let stand = self.addresses(p).await?;
        let (head, _) = self.may_write(p).await?;
        let claim = self.claim(p).await?;
        let at_ms = (self.clock)();
        let what = Writes {
            kind: KIND_ADDRESS,
            parents: stand.into_iter().map(|(v, _)| v).collect(),
            sealed: true,
            path: &Name::root(),
            value: &Said { hint, at_ms }.encode(),
        };
        let draft = self.draft(p, &head, &claim, what).await;
        let draft = draft.unwrap_or_else(|_| panic!("it isn't signed"));
        self.sign_all(p, vec![draft]).await.map(drop)
    }

    /// Whether anybody but this person is in `p` now.
    async fn has_others(&self, p: &PolicyId) -> Result<bool, Refused> {
        let (parties, _) = self.feed.local().parties(p).await?;
        let mut all = parties.writers.iter().chain(&parties.readers);
        Ok(all.any(|x| *x != self.me.person))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An owner with as many devices as there are places, all silent longest, leaves some to the
    /// others; alone they have them all.
    #[test]
    fn who_has_many_devices_takes_nobodys_place() {
        let of = |who: &str, n: usize| {
            let device = move |i| (format!("/{who}/member/d{i:02}").parse().unwrap(), i);
            (0..n).map(device).collect::<Vec<(Name, usize)>>()
        };
        assert_eq!(in_turn(of("mallory", 20)), of("mallory", KNOWN));
        let told = in_turn([of("mallory", 20), of("ann", 2), of("bob", 1)].concat());
        assert_eq!(told.len(), KNOWN);
        let ann: Name = "/ann".parse().unwrap();
        assert_eq!(told.iter().filter(|(d, _)| d.has_prefix(&ann)).count(), 2);
        assert!(told.contains(&of("bob", 1)[0]));
    }
}
