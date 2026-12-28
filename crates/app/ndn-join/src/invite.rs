//! The inviting side: making and ending codes, and answering whoever asks with one.
//!
//! A code belongs to the first key whose ask is judged good, from the moment that claim is
//! synced; nothing is done for anyone before. What an asker can't mend leaves the claim
//! standing, so no code ever lets in a second person.

use std::time::Duration;

use bytes::Bytes;
use ndn_access::{Admission, Admitted};
use ndn_object::VERSION_DIGEST;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Interest, Name, NameComponent, tlv_type};
use ndn_pair_code::{Contact, ShortCode, intro_prefix, keyed_fingerprint};
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::self_certifying::self_certifying_digest;
use zeroize::Zeroizing;

use crate::credentials::{Opened, Shown, SignedBy, overlaps, signs_versions, unreached};
use crate::keys::CodeKeys;
use crate::records::{Claim, CodeRecord};
use crate::refusal::{self, is};
use crate::rt::{self, Instant};
use crate::wire::{Answer, Ask, AskBody, Fault, PACKET_MAX, encode_answer};
use crate::{Code, CodeEntry, CodeState, Grant, HeldCode, Inner, Offer, Role};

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
            None => !self.tells(now),
        }
    }

    /// Whether it is open or ended less than 24 h ago, so that whoever has it is told how it
    /// stands.
    pub(crate) fn tells(&self, now: u64) -> bool {
        let ended = self.until_ms.min(self.closed_ms.unwrap_or(u64::MAX));
        now < ended.saturating_add(TOLD_MS)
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
    fn code(&self, token: &[u8; 16]) -> Option<CodeRecord> {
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

    /// Make `rec` durable, then what this device goes by.
    pub(crate) async fn save(&self, rec: &CodeRecord) -> Result<(), Refused> {
        self.records.put_code(rec).await?;
        let mut codes = self.codes.lock();
        let waiting = codes.remove(&rec.token).and_then(|c| c.waiting);
        let rec = rec.clone();
        codes.insert(rec.token, HeldCode { rec, waiting });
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
        let version = pol_prefix(p).append_component(version);
        self.let_in_answer(&keys, &ask, &shown, offer.role, version)
            .await?;

        let contact = self.first_contact(&shown.me).await?;
        let anchor = shown.opened.fingerprint();
        let whole = matches!(self_certifying_digest(&self.person), Ok(Some(d)) if d == anchor);
        let code = ShortCode {
            device: self.parts.device.clone(),
            contact: Some(contact),
            secret: *secret,
            fingerprint: match whole {
                true => anchor.to_vec(),
                false => keyed_fingerprint(&secret, &anchor).to_vec(),
            },
        };
        let text = code.encode().map_err(refusal::setup)?;

        let _turn = self.turn.lock().await;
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
            if let Err(e) = self.parts.host.refresh(&self.person).await {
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
            if is(&e, NextStep::RetryLater, 65) {
                return refusal::bad_offer(
                    "your devices changed who is in this collection in different ways; look at \
                     both lists and settle it first",
                );
            }
            refusal::not_now(e.why)
        })?;
        if self.has_list(p).await? {
            let own = self.parts.access.own_current().await;
            own.map_err(|e| refusal::not_now(e.why))?;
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

    pub(crate) async fn close_code(&self, id: &[u8; 16]) -> Result<(), Refused> {
        let _turn = self.turn.lock().await;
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
        if let Some(c) = &rec.claim {
            // Whoever is in keeps being answered so.
            rec.used = (self.is_in(&rec.collection, &c.person, rec.role).await)
                .map_err(|e| refusal::not_now(e.why))?;
        }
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

    /// Tell the links of a used code's person.
    fn grant_joiner(&self, rec: &CodeRecord) {
        if let (Some(c), Some(_)) = (&rec.claim, &rec.used) {
            self.parts.host.grant(&Grant {
                key: c.digest,
                person: c.person.clone(),
                collection: rec.collection.clone(),
                write: rec.role == Role::Write,
            });
        }
    }

    /// A version of `p` in force that lists `person` as `role` asks, if no head removes them.
    async fn is_in(
        &self,
        p: &PolicyId,
        person: &Name,
        role: Role,
    ) -> Result<Option<Name>, Refused> {
        let policy = &self.parts.policy;
        if policy.on_hold(p).await? {
            return Err(refusal::not_now(
                "the collection is on hold, so who is in it isn't known just now",
            ));
        }
        if policy.removed(p).await?.contains(person) {
            return Ok(None);
        }
        let heads = policy.policy_heads(p).await?;
        for h in &heads {
            if policy.body(h).await?.writers.contains(person) {
                return Ok(Some(h.name().clone()));
            }
        }
        let list = heads.iter().find(|h| policy.acl_of(h).is_some());
        let (Role::Read, Some(h)) = (role, list) else {
            return Ok(None);
        };
        let r = self.parts.access.readers(p).await?;
        let named = [&r.agreed, &r.confirm, &r.elsewhere];
        let is_named = named
            .iter()
            .any(|of| of.iter().any(|x| x.person == *person));
        Ok(is_named.then(|| h.name().clone()))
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
        self.parts.signer.sign(data).await
    }

    /// "Later", its cause for this device's person alone.
    fn later(&self, token: &[u8; 16], why: Refused) -> Stop {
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
        if unreached(keyring, &adoption).await.is_some() {
            return Err(Stop::Told(refusal::CONFLICT));
        }
        if !who.may_sign(&who.ctx, &by.key) {
            return Err(Stop::Told(refusal::NO_WRITING_DEVICE));
        }
        if who.check_enc(enc, self.now()).await.is_err() {
            return Err(Stop::Told(refusal::CONFLICT));
        }

        let _turn = self.turn.lock().await;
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
        if let Some(version) = rec.used {
            return match self.removed(&p, &person).await {
                Ok(false) => Ok(version),
                Ok(true) => Err(Stop::Told(refusal::LET_GO)),
                Err(e) => Err(self.later(token, e)),
            };
        }
        if rec.closed_ms.is_some() {
            return Err(Stop::Told(refusal::CLOSED));
        }
        if now >= rec.until_ms {
            let in_already = match mine {
                Some(_) => self.is_in(&p, &person, rec.role).await,
                None => Ok(None),
            };
            match in_already {
                Ok(Some(_)) => {}
                Ok(None) => return Err(Stop::Told(refusal::EXPIRED)),
                Err(e) => return Err(self.later(token, e)),
            }
        }
        if let Some(why) = overlaps(parts, &person, &who.fingerprint()) {
            let why = refusal::conflict(format_args!("{person} {why}, so it isn't let in"));
            return Err(self.no(token, refusal::CONFLICT, why));
        }
        if let Some(stop) = self.let_go(token, &p, &person).await {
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
                });
                self.save(&rec).await.map_err(|e| self.later(token, e))?;
                held
            }
        };
        match rt::timeout(ADOPT_WITHIN, parts.host.adopt(&adoption)).await {
            Ok(Ok(())) => {}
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
                return Err(self.later(token, refusal::not_now(why)));
            }
        }
        if let Err((told, why)) = self.judge_held(&who, &by, body, enc).await {
            if !held {
                return Err(self.later(token, why));
            }
            self.unclaim(rec).await.map_err(|e| self.later(token, e))?;
            return Err(self.no(token, told, why));
        }
        // Checked by what is held now: others may have both.
        parts
            .objects
            .store()
            .insert(enc.clone())
            .map_err(|e| self.later(token, e))?;
        for cert in who.chain(&by.key) {
            parts.validator.cert_cache().insert(cert);
        }

        let admission = Admission {
            person: person.clone(),
            write: rec.role == Role::Write,
            readmit: Vec::new(),
        };
        let admitted = match parts.access.admit(&p, &admission).await {
            Ok(a) => a,
            Err(e) if is(&e, NextStep::AskOwner, 69) => {
                let why = refusal::let_go_tried(&person);
                return Err(self.no(token, refusal::LET_GO, why));
            }
            Err(e) => return Err(self.later(token, e)),
        };
        // A head that may not be merged yet can remove them all the same.
        if let Some(stop) = self.let_go(token, &p, &person).await {
            return Err(stop);
        }
        // Listed, but without a key: the next ask gives them one.
        if let Some(why) = lacks(&p, &admitted, &person) {
            return Err(self.later(token, why));
        }
        let version = admitted.policy.name().clone();
        rec.used = Some(version.clone());
        self.save(&rec).await.map_err(|e| self.later(token, e))?;
        self.wait_for(token, None);
        self.grant_joiner(&rec);
        Ok(version)
    }

    /// Why `person` isn't let in when a head, mergeable or not, removes them.
    async fn let_go(&self, token: &[u8; 16], p: &PolicyId, person: &Name) -> Option<Stop> {
        match self.removed(p, person).await {
            Ok(false) => None,
            Ok(true) => Some(self.no(token, refusal::LET_GO, refusal::let_go_tried(person))),
            Err(e) => Some(self.later(token, e)),
        }
    }

    async fn removed(&self, p: &PolicyId, person: &Name) -> Result<bool, Refused> {
        Ok(self.parts.policy.removed(p).await?.contains(person))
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
        if !who.may_sign(&held, &by.key) {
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

/// `/<O>/32=pol/<pid>`.
pub(crate) fn pol_prefix(p: &PolicyId) -> Name {
    let mut n =
        (p.owner.clone()).append_component(NameComponent::keyword(Bytes::from_static(b"pol")));
    for c in p.pid.components() {
        n = n.append_component(c.clone());
    }
    n
}
