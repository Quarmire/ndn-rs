//! The inviting side: making and ending codes, and answering whoever asks with one.
//!
//! A code belongs to the first key whose ask is judged good, from the moment that claim is
//! synced; nothing is done for anyone before. What an asker can't mend leaves the claim
//! standing, so no code ever lets in a second person.

use std::time::Duration;

use bytes::Bytes;
use ndn_access::{Admission, Admitted};
use ndn_packet::encode::DataBuilder;
use ndn_packet::tlv_type::VERSION_DIGEST;
use ndn_packet::{Interest, Name, NameComponent, tlv_type};
use ndn_pair_code::{Contact, ShortCode, intro_prefix, keyed_fingerprint};
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::self_certifying::self_certifying_digest;
use ndn_surface::Grant;
use zeroize::{Zeroize, Zeroizing};

use crate::credentials::{
    Opened, Shown, SignedBy, another_key, overlaps, signs_versions, unreached,
};
use crate::keys::CodeKeys;
use crate::records::{Back, Claim, CodeRecord};
use crate::refusal::{self, is};
use crate::rt::{self, Instant};
use crate::wire::{Answer, Ask, AskBody, Fault, PACKET_MAX, encode_answer};
use crate::{Code, CodeEntry, CodeState, HeldCode, Inner, Offer, Role, Stands, Stranger};

const DAY_MS: u64 = 24 * 3_600_000;
/// How long the holder of a code that ended unused is told why.
const TOLD_MS: u64 = DAY_MS;
/// How long a person let go is told so.
pub(crate) const DEPARTED_MS: u64 = 7 * DAY_MS;
const VALID: std::ops::RangeInclusive<Duration> =
    Duration::from_secs(60)..=Duration::from_secs(7 * 24 * 3_600);
/// The most codes open at once.
const OPEN_MAX: usize = 64;
/// How long the host may take to take in a person.
pub(crate) const ADOPT_WITHIN: Duration = Duration::from_secs(5);
/// How long the trust contexts of an asker known under another root key may take.
const LINE_WITHIN: Duration = Duration::from_secs(15);
/// How often something that may change by itself is looked at again.
pub(crate) const LOOK: Duration = Duration::from_millis(250);

/// Why an ask lets nobody in.
enum Stop {
    /// No answer, as for an ask that means nothing here; the reason goes to the log.
    Silent(&'static str),
    Told(Reason),
}

impl CodeRecord {
    pub(crate) fn state(&self, now: u64) -> CodeState {
        match (&self.claim, &self.used) {
            (Some(c), Some(_)) => CodeState::Used {
                person: c.person.clone(),
            },
            _ if self.closed_ms.is_some() => CodeState::Closed,
            _ if now >= self.until_ms => CodeState::Expired,
            _ => CodeState::Open,
        }
    }

    /// Whether nobody is told of it any more: 24 h after it ended unused, or 7 days after its
    /// person was let go.
    pub(crate) fn forgotten(&self, now: u64) -> bool {
        match self.used {
            Some(_) => (self.let_go_ms).is_some_and(|at| now >= at.saturating_add(DEPARTED_MS)),
            None => now >= self.told_until(),
        }
    }

    /// Until when whoever has it is told how it stands: 24 h after its end.
    pub(crate) fn told_until(&self) -> u64 {
        let ended = self.until_ms.min(self.closed_ms.unwrap_or(u64::MAX));
        ended.saturating_add(TOLD_MS)
    }

    /// Whether the claim is `by`'s; `None` while there is none.
    fn claimed_by(&self, by: &SignedBy) -> Option<bool> {
        let c = self.claim.as_ref()?;
        Some(c.key == by.key && c.digest == by.digest)
    }
}

/// Whom a new list leaves without a key is told in the log; what `person` lacks is returned.
pub(crate) fn lacks(p: &PolicyId, a: &Admitted, person: &Name) -> Option<Refused> {
    for (who, why) in &a.pending {
        tracing::info!(pid = %p.pid, person = %who, %why, "a list leaves somebody without a key");
    }
    let of = a.pending.iter().find(|(who, _)| who == person);
    of.map(|(_, why)| why.clone())
}

impl Inner {
    fn now(&self) -> u64 {
        (self.parts.clock)()
    }

    /// The code of `token`, unless it is forgotten.
    pub(crate) fn code(&self, token: &[u8; 16]) -> Option<CodeRecord> {
        let now = self.now();
        let codes = self.codes.lock();
        let rec = &codes.get(token)?.rec;
        (!rec.forgotten(now)).then(|| rec.clone())
    }

    /// Drop the codes nobody is told of any more.
    pub(crate) fn forget(&self) {
        let now = self.now();
        self.codes.lock().retain(|token, c| {
            let gone = c.rec.forgotten(now);
            if gone {
                self.records.forget_code(token);
            }
            !gone
        });
    }

    /// Make `rec` durable, then what this device goes by. The policy version a code or its use
    /// rests on, which lists or removes its person, is durable before: `ndn-policy` goes by none
    /// that isn't.
    pub(crate) async fn save(&self, rec: &CodeRecord) -> Result<(), Refused> {
        self.records.put_code(rec).await?;
        let mut codes = self.codes.lock();
        let waiting = codes.remove(&rec.token).and_then(|c| c.waiting);
        let rec = rec.clone();
        codes.insert(rec.token, HeldCode { rec, waiting });
        // Strangers may be told something for longer, or no more.
        self.view_changes.send_modify(|n| *n += 1);
        self.wake.notify_one();
        Ok(())
    }

    /// What `CodeEntry::waiting` says.
    pub(crate) fn wait_for(&self, token: &[u8; 16], why: Option<Refused>) {
        if let Some(c) = self.codes.lock().get_mut(token) {
            c.waiting = why;
        }
    }

    /// Whether this device may sign for its person: an admin or member device.
    pub(crate) fn writing_device(&self) -> Result<(), Refused> {
        let key = ndn_security::cert_name::key_name_of(self.parts.signer.key());
        let ctx = self.parts.validator.keyring().context_for(&key);
        let cert = self.parts.validator.cert_cache().get_valid(&key);
        if *ctx.namespace() == self.person
            && signs_versions(&ctx, &key, cert.as_ref().map(|c| &*c.name))
        {
            return Ok(());
        }
        Err(refusal::no_writing_device(&self.parts.device))
    }

    pub(crate) async fn invite(&self, p: &PolicyId, offer: Offer) -> Result<Code, Refused> {
        if p.owner != self.person {
            return Err(refusal::not_owner(&p.owner));
        }
        self.writing_device()?;
        if !VALID.contains(&offer.valid_for) {
            return Err(refusal::bad_offer(
                "a code is good for at least a minute and at most seven days; choose a time between",
            ));
        }
        self.could_let_in(p, offer.role).await?;
        let readmit = match offer.readmit {
            None => None,
            Some(person) => {
                let rids = self.removals(p, &person).await?;
                if rids.is_empty() {
                    return Err(refusal::bad_offer(format_args!(
                        "{person} wasn't let go of this collection, so there is nothing to take \
                         back; make an ordinary code"
                    )));
                }
                let rids = rids.into_iter().collect();
                Some(Back { person, rids })
            }
        };
        let shown = Shown::new(&self.parts).await?;
        let mut secret = Zeroizing::new([0u8; 16]);
        getrandom::getrandom(&mut *secret)
            .map_err(|e| refusal::setup(format_args!("the system's random source failed ({e})")))?;
        let keys = CodeKeys::new(&secret, &self.parts.device);
        // The largest answer this code can bring, made whole.
        let ask = intro_prefix(&self.parts.device).append_component(NameComponent::new(
            tlv_type::PARAMETERS_SHA256,
            vec![0; 32].into(),
        ));
        let version = NameComponent::new(VERSION_DIGEST, vec![0; 32].into());
        let version = p.prefix().append_component(version);
        self.let_in_answer(&keys, &ask, &shown, offer.role, version)
            .await?;

        let contact = self.first_contact(&shown.me).await?;
        let anchor = shown.opened.fingerprint();
        let whole = matches!(self_certifying_digest(&self.person), Ok(Some(d)) if d == anchor);
        let mut code = ShortCode {
            device: self.parts.device.clone(),
            contact: Some(contact),
            secret: *secret,
            fingerprint: match whole {
                true => anchor.to_vec(),
                false => keyed_fingerprint(&secret, &anchor).to_vec(),
            },
        };
        let text = code.encode().map_err(refusal::setup)?;
        code.secret.zeroize();

        let _turn = self.turn().await?;
        self.forget();
        let now = self.now();
        let open = |c: &&HeldCode| c.rec.state(now) == CodeState::Open;
        if self.codes.lock().values().filter(open).count() >= OPEN_MAX {
            return Err(refusal::bad_offer(format_args!(
                "{OPEN_MAX} codes are open already; close one first"
            )));
        }
        let rec = CodeRecord {
            token: keys.token,
            collection: p.clone(),
            role: offer.role,
            until_ms: now.saturating_add(offer.valid_for.as_millis() as u64),
            secret,
            claim: None,
            used: None,
            let_go_ms: None,
            closed_ms: None,
            readmit,
        };
        self.save(&rec).await?;
        Ok(Code {
            text,
            id: rec.token,
            until_ms: rec.until_ms,
        })
    }

    /// Whether a code for `p` made now could let anybody in as `role`.
    async fn could_let_in(&self, p: &PolicyId, role: Role) -> Result<(), Refused> {
        let mut ready = self.ready_to_admit(p).await;
        if (ready.as_ref()).is_err_and(|e| e.reason.next() == NextStep::RetryLater) {
            let fresh = self.parts.host.refresh(&self.person);
            let fresh = rt::within(rt::ANSWERS_WITHIN, "this device's service", fresh).await;
            if let Err(e) = fresh {
                tracing::debug!(why = %e, "the person's own context was not fetched fresh");
            }
            ready = self.ready_to_admit(p).await;
        }
        ready?;
        if role == Role::Read && !self.has_list(p).await? {
            return Err(refusal::bad_offer(
                "anyone can read this collection, so it has no readers to let in; invite the \
                 person to write",
            ));
        }
        Ok(())
    }

    async fn ready_to_admit(&self, p: &PolicyId) -> Result<(), Refused> {
        if self.parts.policy.on_hold(p).await? {
            return Err(refusal::not_now(
                "a device of yours was revoked, and what it had changed in this collection isn't \
                 restated yet; nobody can be let in until then",
            ));
        }
        self.parts.access.mergeable(p).await.map_err(|e| {
            let why = refusal::words(&e, true);
            match is(&e, NextStep::RetryLater, 65) {
                true => refusal::bad_offer(why),
                false => refusal::not_now(why),
            }
        })?;
        if self.has_list(p).await? {
            let own = self.parts.access.own_current().await;
            own.map_err(|e| refusal::not_now(refusal::words(&e, true)))?;
        }
        Ok(())
    }

    async fn has_list(&self, p: &PolicyId) -> Result<bool, Refused> {
        let heads = self.parts.policy.policy_heads(p).await?;
        Ok((heads.iter()).any(|h| self.parts.policy.acl_of(h).is_some()))
    }

    /// The address to put in a code, or a relay; looked for again until `address_within`.
    async fn first_contact(&self, me: &SignedBy) -> Result<Contact, Refused> {
        let until = Instant::now() + self.cfg.address_within;
        loop {
            if let Some(hint) = self.parts.host.addresses() {
                if hint.key != me.digest {
                    return Err(refusal::setup(
                        "it links with another key than its device key; give its links the device \
                         key",
                    ));
                }
                let dialable =
                    |c: &&ndn_pair_code::HintCandidate| c.dialable(self.cfg.local_addresses);
                if let Some(c) = hint.candidates.iter().find(dialable) {
                    return Ok(Contact::Address(c.addr));
                }
            }
            let ctx = (self.parts.validator.keyring()).context_for(&self.parts.device);
            if let Some(relay) = ctx.relays().first() {
                return Ok(Contact::Relay(relay.device.clone()));
            }
            if Instant::now() >= until {
                return Err(refusal::no_address());
            }
            rt::sleep(LOOK).await;
        }
    }

    /// The turn, unless the joins were closed while it was waited for.
    pub(crate) async fn turn(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, Refused> {
        let turn = self.turn.lock().await;
        if self.stop.is_cancelled() {
            return Err(refusal::stopped());
        }
        Ok(turn)
    }

    /// The version that lists the person of `rec`'s claim, if they are known to be in.
    pub(crate) async fn used_already(&self, rec: &CodeRecord) -> Option<Name> {
        let c = rec.claim.as_ref()?;
        let now = self.now_in(&rec.collection).await.ok()??;
        (now.is_in_as(&c.person, rec.role) == Some(true)).then(|| now.listing(&c.person))?
    }

    /// End a code. It is ended even while nobody can say whether its person is in: whoever then
    /// turns out to be in used it, and nobody comes in by it any more.
    pub(crate) async fn close_code(&self, id: &[u8; 16]) -> Result<(), Refused> {
        let _turn = self.turn().await?;
        if let Some(e) = self.bad_codes.get(id) {
            return Err(e.clone());
        }
        let Some(mut rec) = self.code(id) else {
            return Err(refusal::bad_offer("this device has no such code"));
        };
        let now = self.now();
        if rec.used.is_some() || rec.closed_ms.is_some() {
            return Ok(());
        }
        rec.used = self.used_already(&rec).await;
        if rec.used.is_none() {
            if now >= rec.until_ms {
                return Ok(());
            }
            rec.closed_ms = Some(now);
        }
        self.save(&rec).await?;
        self.grant_joiner(&rec);
        Ok(())
    }

    pub(crate) fn codes(&self) -> Vec<CodeEntry> {
        let now = self.now();
        let codes = self.codes.lock();
        let told = codes.values().filter(|c| !c.rec.forgotten(now));
        told.map(|c| CodeEntry {
            id: c.rec.token,
            collection: c.rec.collection.clone(),
            role: c.rec.role,
            until_ms: c.rec.until_ms,
            state: c.rec.state(now),
            waiting: c.waiting.clone(),
        })
        .collect()
    }

    /// Tell the links of a used code's person, once their key is judged.
    fn grant_joiner(&self, rec: &CodeRecord) {
        if let (Some(c), Some(_)) = (rec.claim.as_ref().filter(|c| c.proved), &rec.used) {
            self.parts.host.grant(&Grant {
                key: c.digest,
                person: c.person.clone(),
                folder: rec.collection.prefix(),
                write: rec.role == Role::Write,
            });
        }
    }

    /// What this device answers the ask `i` with; `None` for whatever means nothing here, the
    /// same for all of it.
    pub(crate) async fn answer(&self, i: &Interest) -> Option<Bytes> {
        let prefix = intro_prefix(&self.parts.device);
        let last = i.name.components().last()?;
        if i.name.len() != prefix.len() + 1
            || !i.name.has_prefix(&prefix)
            || last.typ != tlv_type::PARAMETERS_SHA256
        {
            return None;
        }
        let ask = Ask::decode(i.app_parameters()?).ok()?;
        let rec = self.code(&ask.token)?;
        let keys = CodeKeys::new(&rec.secret, &self.parts.device);
        let body = match AskBody::decode(keys.open_ask(&ask.sealed)?) {
            Ok(b) => b,
            Err(Fault::Unknown(typ)) => {
                tracing::warn!(
                    typ,
                    "an ask of newer software has a field this one doesn't know"
                );
                return None;
            }
            Err(Fault::Broken(why)) => {
                tracing::warn!(why, "an ask that opens is broken");
                return None;
            }
        };
        let why = match self.judge(&ask.token, &body).await {
            Ok(version) => {
                // The links here know of them before they do.
                self.settle().await;
                let told = self.parts.host.links_told();
                if rt::timeout(rt::ANSWERS_WITHIN, told).await.is_err() {
                    tracing::warn!("a person is let in before this device's links know of it");
                }
                let wire = match Shown::new(&self.parts).await {
                    Ok(s) => {
                        self.let_in_answer(&keys, &i.name, &s, rec.role, version)
                            .await
                    }
                    Err(e) => Err(e),
                };
                match wire {
                    Ok(w) => return Some(w),
                    Err(e) => self.later(&ask.token, e),
                }
            }
            Err(why) => why,
        };
        match why {
            Stop::Silent(why) => {
                tracing::warn!(why, "an ask by a code of ours shows no person");
                None
            }
            Stop::Told(reason) => {
                let sealed = keys.seal_answer(&Answer::No(reason).encode(), &i.name);
                self.sign_answer(&i.name, &sealed)
                    .await
                    .map_err(|e| tracing::warn!(why = %e, "an answer was not signed"))
                    .ok()
            }
        }
    }

    async fn let_in_answer(
        &self,
        keys: &CodeKeys,
        ask: &Name,
        shown: &Shown,
        role: Role,
        version: Name,
    ) -> Result<Bytes, Refused> {
        let plain = Answer::In {
            role,
            version,
            credentials: shown.packets.clone(),
            lineage: shown.lineage.clone(),
        };
        let wire = self
            .sign_answer(ask, &keys.seal_answer(&plain.encode(), ask))
            .await?;
        if wire.len() > PACKET_MAX {
            return Err(refusal::setup(format_args!(
                "its certificates and its person's history take {} octets, and an answer has room \
                 for {PACKET_MAX}; renew a shorter certificate chain",
                wire.len()
            )));
        }
        Ok(wire)
    }

    async fn sign_answer(&self, ask: &Name, sealed: &[u8]) -> Result<Bytes, Refused> {
        let data = DataBuilder::new(ask.clone(), &encode_answer(sealed)).freshness(Duration::ZERO);
        let signed = self.parts.signer.sign(data);
        rt::within(
            rt::ANSWERS_WITHIN,
            "the keeper of this device's key",
            signed,
        )
        .await
    }

    /// Let `a`'s person in: by which version, and what they lack there, if anything. An older
    /// version that couldn't be given to them is told in the log alone: they read what is there
    /// now, and the rest comes with the next round of missing keys.
    pub(crate) async fn admit(
        &self,
        p: &PolicyId,
        a: &Admission,
    ) -> Result<(Name, Option<Refused>), Refused> {
        let access = &self.parts.access;
        let once = || {
            // On the heap: it is far larger than what asks for it.
            let signed = Box::pin(access.admit(p, a));
            rt::within(rt::ADMITS_WITHIN, "the keeper of this device's key", signed)
        };
        let mut admitted = once().await?;
        let mut owed = admitted.history_pending > 0;
        if lacks(p, &admitted, &a.person).is_some() {
            // Listed without a key, if theirs changed meanwhile; or only the history is owed.
            admitted = once().await?;
            owed = true;
        }
        if owed {
            let wrapped = access.wrap_pending(p);
            let wrapped = rt::within(
                rt::ADMITS_WITHIN,
                "the keeper of this device's key",
                wrapped,
            )
            .await;
            let left = wrapped.map(|c| c.history_pending);
            tracing::info!(pid = %p.pid, ?left, "a list's history was owed to somebody let in");
        }
        let why = lacks(p, &admitted, &a.person);
        Ok((admitted.policy.name().clone(), why))
    }

    /// "Later", its cause for this device's person alone.
    fn later(&self, token: &[u8; 16], why: Refused) -> Stop {
        tracing::debug!(%why, "an ask has to wait");
        let why = Refused {
            why: refusal::words(&why, true),
            ..why
        };
        self.no(token, refusal::LATER, why)
    }

    fn no(&self, token: &[u8; 16], told: Reason, why: Refused) -> Stop {
        tracing::info!(%why, "an ask by a code of ours lets nobody in");
        self.wait_for(token, Some(why));
        Stop::Told(told)
    }

    /// Whether the asker of `body` is let in: the version that did it.
    async fn judge(&self, token: &[u8; 16], body: &AskBody) -> Result<Name, Stop> {
        let parts = &self.parts;
        let keyring = parts.validator.keyring();
        let (enc, packets) = (body.credentials.split_last()).ok_or(Stop::Silent("credentials"))?;
        let who = (Opened::open(packets, &body.lineage).await)
            .ok_or(Stop::Silent("its trust context doesn't hold"))?;
        let by = who.asker(&body.proof, &parts.device, token, enc).await;
        let by = by.ok_or(Stop::Silent("its proof doesn't hold"))?;
        let adoption = who.adoption().ok_or(Stop::Silent("its lineage"))?;
        let person = who.person().clone();
        // On what is shown alone, before anything is done for them.
        let another = another_key(parts, &person, &who.fingerprint());
        if !another && unreached(keyring, &adoption).await.is_some() {
            return Err(Stop::Told(refusal::CONFLICT));
        }
        if !who.may_sign(&who.ctx, &by) {
            return Err(Stop::Told(refusal::NO_WRITING_DEVICE));
        }
        if who.check_enc(enc, self.now()).await.is_err() {
            return Err(Stop::Told(refusal::CONFLICT));
        }
        // They may have recovered: what their device has then follows from what is held here. A
        // code of this device never leads to a question; one of theirs, typed here, does.
        if another {
            let from = Stranger {
                person: person.clone(),
                device: by.device().ok_or(Stop::Silent("its key's name"))?,
                key: Some(by.digest),
                app: None,
            };
            match rt::timeout(LINE_WITHIN, parts.host.line_of(&from)).await {
                Ok(Ok(line)) if line.stands == Stands::Held => {}
                Ok(Ok(_)) => {
                    let why = refusal::type_theirs(&person);
                    return Err(self.no(token, refusal::CONFLICT, why));
                }
                Ok(Err(e)) => return Err(self.later(token, e)),
                Err(_) => {
                    let why = format!("the trust contexts of {person} didn't come");
                    return Err(self.later(token, refusal::local_wait(why)));
                }
            }
            if unreached(keyring, &adoption).await.is_some() {
                return Err(Stop::Told(refusal::CONFLICT));
            }
        }

        let _turn = self.turn().await.map_err(|_| Stop::Silent("closing"))?;
        let mut rec = self.code(token).ok_or(Stop::Silent("the code is gone"))?;
        let p = rec.collection.clone();
        let now = self.now();
        let mine = rec.claimed_by(&by);
        if mine == Some(false) {
            return Err(Stop::Told(refusal::USED));
        }
        if rec.claim.as_ref().is_some_and(|c| c.person != person) {
            return Err(Stop::Told(refusal::CONFLICT));
        }
        let known = self.now_in(&p).await.map_err(|e| self.later(token, e))?;
        if let Some(version) = &rec.used {
            // Let go, or dropped from the list.
            if known.as_ref().and_then(|n| n.is_in(&person)) == Some(false) {
                return Err(Stop::Told(refusal::LET_GO));
            }
            if rec.claim.as_ref().is_some_and(|c| c.proved) {
                return Ok(version.clone());
            }
        }
        let ended = match rec.closed_ms {
            Some(_) => Some(refusal::CLOSED),
            None => (now >= rec.until_ms).then_some(refusal::EXPIRED),
        };
        if let Some(why) = ended.filter(|_| rec.used.is_none()) {
            // Whoever is in by it already is answered so, and nobody else comes in.
            let is_in = known.as_ref().and_then(|n| n.is_in_as(&person, rec.role));
            match is_in {
                Some(true) if mine.is_some() => {}
                None if mine.is_some() => {
                    let why = "the code has ended, and who is in the collection isn't known just \
                               now";
                    return Err(self.later(token, refusal::not_now(why)));
                }
                _ => return Err(Stop::Told(why)),
            }
        }
        let overlap = |why: String| {
            let why = refusal::conflict(format_args!("{person} {why}, so it isn't let in"));
            self.no(token, refusal::CONFLICT, why)
        };
        if let Some(why) = self.overlaps(&person, &who.fingerprint()) {
            return Err(overlap(why));
        }
        if let Some(b) = rec.readmit.as_ref().filter(|b| b.person != person) {
            let why = refusal::for_another(&person, &b.person);
            return Err(self.no(token, refusal::FOR_ANOTHER, why));
        }
        if let Some(stop) = self.let_go(&rec, &person).await {
            return Err(stop);
        }

        let held = match &rec.claim {
            Some(c) => c.held,
            None => {
                let held = keyring.held(&person).is_some();
                rec.claim = Some(Claim {
                    key: by.key.clone(),
                    digest: by.digest,
                    person: person.clone(),
                    held,
                    proved: false,
                });
                self.save(&rec).await.map_err(|e| self.later(token, e))?;
                held
            }
        };
        match self.adopt(&adoption).await {
            // Another may have been taken in by a call given up on before.
            Ok(Ok(())) => {
                if let Some(why) = self.overlaps(&person, &who.fingerprint()) {
                    return Err(overlap(why));
                }
            }
            Ok(Err(e)) if matches!(e.next(), NextStep::FixRequest | NextStep::AskOwner) => {
                // Nobody new came of this claim if it is this ask's own.
                if held || mine.is_none() {
                    self.unclaim(rec).await.map_err(|e| self.later(token, e))?;
                }
                return Err(self.no(token, refusal::CONFLICT, e));
            }
            Ok(Err(e)) => return Err(self.later(token, e)),
            Err(_) => {
                let why = format!("this device didn't take in {person} within 5 seconds");
                return Err(self.later(token, refusal::local_wait(why)));
            }
        }
        if let Err((told, why)) = self.judge_held(&who, &by, body, enc).await {
            if !held {
                return Err(self.later(token, why));
            }
            self.unclaim(rec).await.map_err(|e| self.later(token, e))?;
            return Err(self.no(token, told, why));
        }
        if let Some(c) = &mut rec.claim {
            c.proved = true;
        }
        // Checked by what is held now: others may have both.
        parts
            .objects
            .store()
            .insert(enc.clone())
            .map_err(|e| self.later(token, e))?;
        who.keep_chain(&by, parts.validator.cert_cache()).await;

        let admission = Admission {
            person: person.clone(),
            write: rec.role == Role::Write,
            readmit: rec.readmit.iter().flat_map(|b| b.rids.clone()).collect(),
        };
        let (version, lacks) = match self.admit(&p, &admission).await {
            Ok(a) => a,
            Err(e) if is(&e, NextStep::AskOwner, 69) => {
                let why = refusal::let_go_tried(&person);
                return Err(self.no(token, refusal::LET_GO, why));
            }
            Err(e) => return Err(self.later(token, e)),
        };
        // A head that may not be merged yet can remove them all the same.
        if let Some(stop) = self.let_go(&rec, &person).await {
            return Err(stop);
        }
        // Listed, but without a key: the next ask gives them one.
        if let Some(why) = lacks {
            return Err(self.later(token, why));
        }
        rec.used = Some(version.clone());
        self.save(&rec).await.map_err(|e| self.later(token, e))?;
        self.wait_for(token, None);
        self.grant_joiner(&rec);
        Ok(version)
    }

    /// Why `person` isn't let in by the code of `rec`, when a head, mergeable or not, lets them
    /// go by an entry the code doesn't undo.
    async fn let_go(&self, rec: &CodeRecord, person: &Name) -> Option<Stop> {
        let undoes = |rid| rec.readmit.iter().any(|b| b.rids.contains(rid));
        match self.removals(&rec.collection, person).await {
            Ok(rids) if rids.iter().all(undoes) => None,
            Ok(_) => Some(self.no(&rec.token, refusal::LET_GO, refusal::let_go_tried(person))),
            Err(e) => Some(self.later(&rec.token, e)),
        }
    }

    /// Have the host take in the person of `a`. While it is asked, and after it was given up
    /// on, nobody whose name lies above or below theirs is.
    pub(crate) async fn adopt(
        &self,
        a: &crate::Adoption,
    ) -> Result<Result<(), Refused>, ndn_app::rt::Elapsed> {
        let person = &a.link().namespace;
        self.taking.lock().insert(person.clone());
        let done = rt::timeout(ADOPT_WITHIN, self.parts.host.adopt(a)).await;
        if done.is_ok() {
            self.taking.lock().remove(person);
        }
        done
    }

    /// Why `person` may not be taken in, by who is held and who is about to be: whoever the
    /// host was asked for, and whose claim on a code of this device stands.
    pub(crate) fn overlaps(&self, person: &Name, fingerprint: &[u8; 32]) -> Option<String> {
        if let Some(why) = overlaps(&self.parts, person, fingerprint) {
            return Some(why);
        }
        let beside = |x: &&Name| *x != person && (x.has_prefix(person) || person.has_prefix(x));
        let taking = self.taking.lock().iter().find(beside).cloned();
        let codes = self.codes.lock();
        let claims = codes.values().filter(|c| c.rec.used.is_none());
        let mut claimed = claims.filter_map(|c| Some(&c.rec.claim.as_ref()?.person));
        let other = taking.or_else(|| claimed.find(beside).cloned())?;
        Some(format!("overlaps {other}, whom this device is taking in"))
    }

    async fn unclaim(&self, mut rec: CodeRecord) -> Result<(), Refused> {
        rec.claim = None;
        self.save(&rec).await
    }

    /// The asker again, by what is held of their person now: a key since revoked, shown with an
    /// older context, fails here.
    async fn judge_held(
        &self,
        who: &Opened,
        by: &SignedBy,
        body: &AskBody,
        enc: &Bytes,
    ) -> Result<(), (Reason, Refused)> {
        let keyring = self.parts.validator.keyring();
        let person = who.person();
        let no = |why: &str| {
            let why = refusal::conflict(format_args!("{person} {why}"));
            Err((refusal::CONFLICT, why))
        };
        let Some(held) = keyring.held(person) else {
            return no("was not taken in");
        };
        if !who.anchored_in(&held) {
            return no("shows a root key this device doesn't know as theirs");
        }
        let proof = ndn_packet::Data::decode(body.proof.clone()).ok();
        let signer = match &proof {
            Some(d) => who.signer_held(keyring, d).await,
            None => None,
        };
        if signer.as_ref() != Some(by) {
            return no(
                "asked with a key that is revoked, or that their trust context doesn't know",
            );
        }
        if !who.may_sign(&held, by) {
            let device = by.device().unwrap_or_else(|| by.key.clone());
            let why = refusal::no_writing_device(&device);
            return Err((refusal::NO_WRITING_DEVICE, why));
        }
        if let Err(why) = who.check_enc_held(keyring, &held, enc, self.now()).await {
            return no(&format!(
                "shows an encryption key that isn't their current one ({why})"
            ));
        }
        Ok(())
    }
}
