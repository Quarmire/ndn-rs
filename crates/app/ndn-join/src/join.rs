//! The joining side: read a code, ask the device that made it, take in its person, and wait
//! until the collection can really be used.
//!
//! Nothing is sent before the code and this device are judged, and nothing of the inviter's is
//! taken in before the answer proves to come from the person the code names.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use ndn_access::Sealed;
use ndn_object::ObjectRoot;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Interest, Name};
use ndn_pair_code::{Contact, ShortCode, intro_prefix};
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Refused};
use ndn_security::anchor_fingerprint;
use ndn_surface::Grant;
use zeroize::Zeroize;

use crate::credentials::{Opened, Shown, SignedBy, unreached};
use crate::invite::LOOK;
use crate::keys::CodeKeys;
use crate::records::JoinedRecord;
use crate::refusal;
use crate::rt::{self, Instant};
use crate::wire::{Answer, Ask, AskBody, Fault, PACKET_MAX, binding, decode_answer, proof_name};
use crate::{HeldJoin, Inner, Joined, JoinedEntry, Role, Stands, Stranger};

/// The lifetime of one ask.
const ASK_FOR: Duration = Duration::from_secs(4);
/// The longest pause between asks after "later".
const PAUSE_MAX: Duration = Duration::from_secs(8);
/// How long a dial that failed is left alone.
const REDIAL: Duration = Duration::from_secs(1);
/// How often what is still missing is asked of the host again.
const WANT_AGAIN: Duration = Duration::from_secs(5);

/// What is left until `until`.
fn left(until: Instant) -> Duration {
    until.saturating_duration_since(Instant::now())
}

/// Sleep for `d`, and not past `until`.
async fn pause_for(d: Duration, until: Instant) {
    rt::sleep(d.min(left(until))).await;
}

/// Ends what `Host::reach` began, however the join ends, and with the last of several to one
/// device.
struct Reached<'a> {
    inner: &'a Inner,
    inviter: &'a Name,
}

impl<'a> Reached<'a> {
    fn new(inner: &'a Inner, inviter: &'a Name) -> Reached<'a> {
        *inner.reaching.lock().entry(inviter.clone()).or_default() += 1;
        Reached { inner, inviter }
    }
}

impl Drop for Reached<'_> {
    fn drop(&mut self) {
        let mut reaching = self.inner.reaching.lock();
        let left = reaching.get_mut(self.inviter).map(|n| {
            *n -= 1;
            *n
        });
        if left == Some(0) {
            reaching.remove(self.inviter);
            self.inner.parts.host.release(self.inviter);
        }
    }
}

/// A code as read, whose secret is wiped once it is done with.
struct Read(ShortCode);

impl Drop for Read {
    fn drop(&mut self) {
        self.0.secret.zeroize();
    }
}

/// An answer that lets this person in, checked against the code.
pub(crate) struct LetIn {
    role: Role,
    version: Name,
    who: Opened,
    by: SignedBy,
    data: Data,
}

/// What a collection still lacks to be used here.
pub(crate) struct Missing {
    pub(crate) why: String,
    pub(crate) want: Vec<Name>,
}

impl Missing {
    fn of(why: impl Into<String>, want: Vec<Name>) -> Missing {
        Missing {
            why: why.into(),
            want,
        }
    }
}

impl From<Refused> for Missing {
    fn from(e: Refused) -> Missing {
        tracing::debug!(why = %e, "a collection is not usable yet");
        Missing::of(refusal::words(&e, false), Vec::new())
    }
}

impl Inner {
    pub(crate) async fn join(&self, text: &str, app: Option<&str>) -> Result<Joined, Refused> {
        let code = self.read(text)?;
        let code = &code.0;
        let keys = CodeKeys::new(&code.secret, &code.device);
        let known = {
            let joined = self.joined.lock();
            let by = |j: &&HeldJoin| j.rec.token == keys.token;
            joined.values().find(by).map(|j| j.rec.clone())
        };
        if let Some(rec) = known {
            let removed = self.parts.policy.removed(&rec.collection).await?;
            if !removed.contains(&self.person) {
                return self.until_usable(rec).await;
            }
            self.records.drop_joined(&rec.collection).await?;
            self.joined.lock().remove(&rec.collection);
        }

        let stranger = self.judge_code(code, app)?;
        self.writing_device()?;
        let shown = Shown::new(&self.parts).await?;
        let enc = self.own_enc_certificate(&shown).await?;
        let body = self.ask_body(code, &keys, shown, enc).await?;

        let until = Instant::now() + self.cfg.reach;
        let (at, relay) = match &code.contact {
            Some(Contact::Address(at)) => (Some(*at), None),
            Some(Contact::Relay(r)) => (None, Some(r.clone())),
            None => (None, None),
        };
        let _reached = Reached::new(self, &code.device);
        self.reach(&code.device, at, until).await?;
        let root = match stranger {
            Some(from) => self.line_of_code(code, &from, until).await?,
            None => None,
        };
        let let_in = self.ask(code, &keys, &body, relay, root, until).await?;
        let rec = self.take_in(code, &keys, let_in).await?;
        self.until_usable(rec).await
    }

    fn read(&self, text: &str) -> Result<Read, Refused> {
        let code = ShortCode::parse(text, self.cfg.local_addresses).map_err(refusal::unread)?;
        if code.device.is_host_scoped() {
            return Err(refusal::unread(format_args!(
                "the code names the device {}, and a name under /localhost or /localhop is no \
                 other device's; ask for a new code",
                code.device
            )));
        }
        Ok(Read(code))
    }

    pub(crate) fn inviter_of(&self, text: &str) -> Result<Name, Refused> {
        let code = self.read(text)?;
        let of = code.0.device.components();
        Ok(Name::from_components(
            of[..of.len().saturating_sub(2)].iter().cloned(),
        ))
    }

    pub(crate) fn joined_by(&self, text: &str) -> Result<Option<PolicyId>, Refused> {
        let code = self.read(text)?;
        let keys = CodeKeys::new(&code.0.secret, &code.0.device);
        let joined = self.joined.lock();
        let of = joined.values().find(|j| j.rec.token == keys.token);
        Ok(of.map(|j| j.rec.collection.clone()))
    }

    /// Whether `code` may be another person's, and one known here if its device is. With the
    /// device, if its person is known here under another root key than the code's. A kit is none:
    /// that one signed says that somebody recovered with it, and whether it counts here is
    /// still to be seen.
    fn judge_code(&self, code: &ShortCode, app: Option<&str>) -> Result<Option<Stranger>, Refused> {
        if code.device.has_prefix(&self.person) {
            return Err(refusal::own_code(&code.device));
        }
        for ctx in self.parts.validator.keyring().contexts() {
            let named = |a: &ndn_security::Certificate| {
                code.matches(&anchor_fingerprint(a)) && !ctx.lists_kit(&a.public_key)
            };
            if code.device.has_prefix(ctx.namespace())
                && !ctx.anchors().iter().any(|a| named(a.value()))
            {
                let person = ctx.namespace();
                // `<P>/<role>/<name>`: else a name that lies under theirs.
                if code.device.len() == person.len() + 2 {
                    return Ok(Some(Stranger {
                        person: person.clone(),
                        device: code.device.clone(),
                        key: None,
                        app: app.map(Into::into),
                    }));
                }
                return Err(refusal::inviter_conflicts(format_args!(
                    "{person} is trusted here under another key than the code names"
                )));
            }
        }
        Ok(None)
    }

    /// Before the inviter hears who asks: what its device has as the last trust context of its
    /// person must be signed by the code's root key, or somebody shows their real, public line
    /// beside a context of his own; or it is held here, and the key is a kit's that counts. If it
    /// follows from what is known here, the join goes on; else this device's person is asked. The
    /// root key that answers for a kit's, if that is so.
    async fn line_of_code(
        &self,
        code: &ShortCode,
        from: &Stranger,
        until: Instant,
    ) -> Result<Option<[u8; 32]>, Refused> {
        let line = loop {
            match rt::timeout(left(until), self.parts.host.line_of(from)).await {
                Ok(Ok(line)) => break line,
                Ok(Err(e)) => {
                    tracing::debug!(why = %e, "the inviter's trust contexts didn't come");
                    pause_for(REDIAL, until).await;
                }
                Err(_) => {}
            }
            if left(until).is_zero() {
                return Err(refusal::no_answer(&from.device));
            }
        };
        let held = self.parts.validator.keyring().held(&from.person);
        let named = held.as_ref().and_then(|ctx| {
            let mut anchors = ctx.anchors().iter().map(|a| a.value().clone());
            let named = anchors.find(|a| code.matches(&anchor_fingerprint(a)))?;
            Some(ctx.kits().counts(&named.public_key))
        });
        let known = named.is_some();
        // Made halfway through a recovery: the new root has signed the second version since.
        let halfway = line.stands == Stands::Held && named == Some(true);
        if !code.matches(&line.anchor) && !halfway {
            return Err(refusal::inviter_conflicts(format_args!(
                "{} is trusted here under another key than the code names, and the last trust \
                 context its device has isn't signed by the code's key either",
                from.person
            )));
        }
        match line.stands {
            Stands::Held if known => Ok(halfway.then_some(line.anchor)),
            Stands::Apart => {
                self.parts.host.ask_about(from, &line);
                Err(refusal::another_line(&from.person))
            }
            // A device of theirs from before a recovery, or whoever has it now.
            Stands::Older | Stands::Held => Err(refusal::inviter_conflicts(format_args!(
                "{} is known here by a newer trust context than the device of the code has, and \
                 its key is none of theirs any more",
                from.person
            ))),
        }
    }

    /// The certificate of this person's encryption key, which this device holds: without the
    /// first the inviter can't wrap a key for it, without the second nobody here opens one.
    async fn own_enc_certificate(&self, shown: &Shown) -> Result<Bytes, Refused> {
        let key = self.parts.access.own_current().await?;
        let cert = self.parts.objects.store().fetch(&key.cert)?;
        let cert = cert.ok_or_else(|| {
            refusal::setup(format_args!("the certificate {} isn't held", key.cert))
        })?;
        let now = (self.parts.clock)();
        let good = shown.opened.check_enc(&cert, now).await;
        good.map_err(refusal::setup)?;
        Ok(cert)
    }

    async fn ask_body(
        &self,
        code: &ShortCode,
        keys: &CodeKeys,
        shown: Shown,
        enc: Bytes,
    ) -> Result<Bytes, Refused> {
        let mut credentials = shown.packets;
        credentials.push(enc);
        let bound = binding(&code.device, &keys.token, &credentials, &shown.lineage);
        let proof = DataBuilder::new(proof_name(&self.parts.device, &bound), &[]);
        let proof = self.parts.signer.sign(proof);
        let keeper = "the keeper of this device's key";
        let body = AskBody {
            credentials,
            lineage: shown.lineage,
            proof: rt::within(rt::ANSWERS_WITHIN, keeper, proof).await?,
        };
        Ok(body.encode())
    }

    async fn reach(
        &self,
        device: &Name,
        at: Option<SocketAddr>,
        until: Instant,
    ) -> Result<(), Refused> {
        loop {
            let within = left(until);
            if within.is_zero() {
                return Err(refusal::no_answer(device));
            }
            match rt::timeout(within, self.parts.host.reach(device, at, within)).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(why)) => {
                    tracing::debug!(%device, why, "the inviter was not reached");
                    pause_for(REDIAL, until).await;
                }
                Err(_) => {}
            }
        }
    }

    /// Ask until `until`: the same ask while nothing comes, a new one after each "later", so
    /// that no cache answers it.
    async fn ask(
        &self,
        code: &ShortCode,
        keys: &CodeKeys,
        body: &[u8],
        relay: Option<Name>,
        root: Option<[u8; 32]>,
        until: Instant,
    ) -> Result<LetIn, Refused> {
        let mut pause = Duration::from_secs(1);
        let mut said = refusal::no_answer(&code.device);
        let mut consumer = ndn_app::Consumer::new(self.parts.app.connection());
        loop {
            let params = Ask {
                token: keys.token,
                sealed: keys.seal_ask(body),
            };
            let params = params.encode();
            let interest = || {
                let b = InterestBuilder::new(intro_prefix(&code.device))
                    .lifetime(ASK_FOR)
                    .must_be_fresh()
                    .app_parameters(params.to_vec());
                match &relay {
                    Some(r) => b.forwarding_hint(vec![r.clone()]),
                    None => b,
                }
            };
            let wire = interest().build();
            if wire.len() > PACKET_MAX {
                return Err(refusal::setup(format_args!(
                    "its certificates and its person's history take {} octets, and an ask has \
                     room for {PACKET_MAX}; renew a shorter certificate chain",
                    wire.len()
                )));
            }
            let name = Interest::decode(wire).map_err(refusal::setup)?.name;
            let mut miss = LOOK;
            loop {
                let within = left(until);
                if within.is_zero() {
                    return Err(said);
                }
                let got = rt::timeout(within, consumer.fetch_with(interest())).await;
                let answer = match got {
                    Ok(Ok(data)) if data.name == name => read(keys, &name, data),
                    _ => None,
                };
                match answer {
                    // Nothing, or something only a stranger on the way can have made.
                    None => {}
                    Some((_, Err(typ))) => return Err(refusal::upgrade(typ)),
                    Some((data, Ok(answer))) => match answer {
                        Answer::No(refusal::LATER) => {
                            said = refusal::from_wire(&code.device, refusal::LATER);
                            pause_for(pause, until).await;
                            pause = (pause * 2).min(PAUSE_MAX);
                            break;
                        }
                        Answer::No(r) => return Err(refusal::from_wire(&code.device, r)),
                        Answer::In {
                            role,
                            version,
                            credentials,
                            lineage,
                        } => {
                            let who = Opened::open(&credentials, &lineage).await;
                            if let Some(let_in) =
                                check(code, root, who, role, version, data).await?
                            {
                                return Ok(let_in);
                            }
                            tracing::debug!(device = %code.device, "an answer isn't signed by it");
                            // The inviter's own word tells more.
                            if said.reason != refusal::LATER {
                                said = refusal::unverified_answer(&code.device);
                            }
                        }
                    },
                }
                pause_for(miss, until).await;
                miss = (miss * 2).min(ASK_FOR);
            }
        }
    }

    /// Take in the inviter's person, and write down that this one is let in.
    async fn take_in(
        &self,
        code: &ShortCode,
        keys: &CodeKeys,
        a: LetIn,
    ) -> Result<JoinedRecord, Refused> {
        let parts = &self.parts;
        let keyring = parts.validator.keyring();
        let person = a.who.person().clone();
        let _turn = self.turn().await?;
        let overlap = || {
            let why = self.overlaps(&person, &a.who.fingerprint());
            why.map(|why| refusal::inviter_conflicts(format_args!("{person} {why}")))
        };
        if let Some(e) = overlap() {
            return Err(e);
        }
        let mut adoption = (a.who.adoption())
            .ok_or_else(|| refusal::not_the_inviter("its history isn't whole"))?;
        if let Some(why) = unreached(keyring, &adoption).await {
            return Err(refusal::inviter_conflicts(format_args!(
                "{person} comes with a history that doesn't prove it ({why})"
            )));
        }
        let certified = async || match keyring.held(&person) {
            Some(held) => {
                a.who.anchored_in(&held)
                    && a.who.signer_held(keyring, &a.data).await.as_ref() == Some(&a.by)
            }
            None => false,
        };
        adoption.typed = certified().await;
        (self.adopt(&adoption).await).map_err(|_| refusal::not_taken_in(&person))??;
        // Another may have been taken in by a call given up on before.
        if let Some(e) = overlap() {
            return Err(e);
        }
        // By what is held now: a key revoked since, shown with an older context, fails here.
        if !certified().await {
            return Err(refusal::not_the_inviter(format_args!(
                "{} is not a key of {person}'s as this device knows them",
                a.by.key
            )));
        }
        a.who.keep_chain(&a.by, parts.validator.cert_cache()).await;
        let version = ndn_object::VersionName::parse(a.version.clone())
            .map_err(|e| refusal::not_the_inviter(e.why))?;
        let rec = JoinedRecord {
            token: keys.token,
            collection: PolicyId::of(&version),
            role: a.role,
            inviter: code.device.clone(),
            inviter_key: a.by.digest,
            version: a.version,
        };
        self.records.put_joined(&rec).await?;
        let held = HeldJoin {
            rec: rec.clone(),
            waiting: Some(refusal::not_usable("nothing of it has come yet")),
        };
        let before = self.joined.lock().insert(rec.collection.clone(), held);
        // Joined by another device of theirs before, which has no part in it any more.
        if let Some(old) = before.filter(|j| j.rec.inviter_key != rec.inviter_key) {
            let host = &self.parts.host;
            host.revoke_grant(&old.rec.inviter_key, &rec.collection.prefix());
        }
        Ok(rec)
    }

    /// Follow the collection of `rec`, and return once this person can use it as its role says.
    async fn until_usable(&self, rec: JoinedRecord) -> Result<Joined, Refused> {
        let p = &rec.collection;
        let until = Instant::now() + self.cfg.ready;
        self.grant_inviter(&rec, rec.role == Role::Write);
        // The forwarder carries the owner before anything of theirs is asked for.
        if rt::timeout(left(until), self.settle()).await.is_err() {
            return Err(refusal::slow("this device's service", self.cfg.ready));
        }
        let mut changes = self.parts.notices.changes();
        let mut want = vec![rec.version.clone()];
        let mut asked: Option<(Vec<Name>, Instant)> = None;
        loop {
            changes.borrow_and_update();
            let again =
                (asked.as_ref()).is_none_or(|(of, at)| *of != want || at.elapsed() >= WANT_AGAIN);
            let mut unfollowed = None;
            if again {
                let most = left(until).min(rt::ANSWERS_WITHIN);
                let follow = self.parts.host.follow(p, &want, &rec.inviter);
                unfollowed = (rt::within(most, "this device's service", follow).await).err();
                asked = Some((want.clone(), Instant::now()));
            }
            let Some(mut missing) = self.look_at(&rec).await else {
                // What its links carry is told by another look, which may not have seen this yet.
                let known = async {
                    self.settle().await;
                    self.parts.host.links_told().await;
                };
                if rt::timeout(left(until), known).await.is_err() {
                    return Err(refusal::slow("this device's service", self.cfg.ready));
                }
                return Ok(joined(&rec));
            };
            if left(until).is_zero() {
                if let Some(e) = unfollowed {
                    missing.why = e.why;
                }
                return Err(refusal::not_usable(missing.why));
            }
            want = missing.want;
            tokio::select! {
                Ok(()) = changes.changed() => {}
                () = pause_for(LOOK, until) => {}
            }
        }
    }

    /// What the collection of `rec` lacks, kept for [`Joins::joined`](crate::Joins::joined) too.
    pub(crate) async fn look_at(&self, rec: &JoinedRecord) -> Option<Missing> {
        let missing = self.usable(&rec.collection, rec.role).await.err();
        if let Some(j) = self.joined.lock().get_mut(&rec.collection) {
            j.waiting = missing.as_ref().map(|m| refusal::not_usable(&m.why));
        }
        missing
    }

    /// Whether this person can use `p` as `role`: every head that says who is in counts them,
    /// and with a list a value seals, or the list opens, here and now.
    async fn usable(&self, p: &PolicyId, role: Role) -> Result<(), Missing> {
        let (policy, access) = (&self.parts.policy, &self.parts.access);
        if policy.on_hold(p).await? {
            return Err(Missing::of(
                "it is on hold until its owner's devices restate what a revoked one had changed",
                Vec::new(),
            ));
        }
        let now = self.now_in(p).await?;
        let now = now.as_ref();
        if now.is_some_and(|n| n.removed.contains(&self.person)) {
            return Err(Missing::of(
                format!("what is held of it still says {} was let go", self.person),
                Vec::new(),
            ));
        }
        let version = || {
            let joined = self.joined.lock();
            let want = joined.get(p).map(|j| j.rec.version.clone());
            if want.as_ref().is_some_and(|v| policy.is_of(p, v)) {
                let why = format!(
                    "what is held of it doesn't name {}; ask its owner whether you are still in",
                    self.person
                );
                return Missing::of(why, Vec::new());
            }
            Missing::of(
                format!(
                    "the policy version that lets {} in hasn't come",
                    self.person
                ),
                want.into_iter().collect(),
            )
        };
        let now = now.ok_or_else(version)?;
        if role == Role::Read {
            return match now.is_in(&self.person) {
                Some(true) => Ok(()),
                Some(false) => Err(version()),
                None if now.doubtful.contains(&self.person) => {
                    Err(Missing::of(refusal::SPLIT, Vec::new()))
                }
                None => match access.readers_want(p).await? {
                    want if want.is_empty() => match access.readers(p).await {
                        // It opened just now: the next look tells.
                        Ok(_) => Err(version()),
                        Err(e) if e.reason.next() == NextStep::RetryLater => Err(e.into()),
                        // Its list is here, and nothing opens it.
                        Err(e) => {
                            tracing::debug!(why = %e, "a list doesn't open here");
                            let why = format!(
                                "the key packet that opens its list to {} hasn't come",
                                self.person
                            );
                            Err(Missing::of(why, Vec::new()))
                        }
                    },
                    want => Err(to_fetch(want)),
                },
            };
        }
        let lists = |(_, b): &&(_, ndn_policy::PolicyBody)| b.writers.contains(&self.person);
        let (listing, _) = now.heads.iter().find(lists).ok_or_else(version)?;
        if now.heads.iter().all(|(_, b)| b.acl.is_none()) {
            return Ok(());
        }
        // Not a reserved root, which would write a record at every look.
        match access.seal(listing, ObjectRoot::random()?, &[]).await? {
            Sealed::Value(_) => Ok(()),
            Sealed::Unproven { want } => Err(to_fetch(want)),
        }
    }

    /// Tell the links that the inviter's device may link back.
    pub(crate) fn grant_inviter(&self, rec: &JoinedRecord, write: bool) {
        self.parts.host.grant(&Grant {
            key: rec.inviter_key,
            person: rec.collection.owner.clone(),
            folder: rec.collection.prefix(),
            write,
        });
    }

    pub(crate) fn joined(&self) -> Vec<JoinedEntry> {
        let all = self.joined.lock();
        (all.values())
            .map(|j| JoinedEntry {
                joined: joined(&j.rec),
                waiting: j.waiting.clone(),
            })
            .collect()
    }
}

fn to_fetch(want: Vec<Name>) -> Missing {
    let names: Vec<String> = want.iter().map(Name::to_string).collect();
    Missing::of(format!("still to be fetched: {}", names.join(", ")), want)
}

fn joined(rec: &JoinedRecord) -> Joined {
    Joined {
        collection: rec.collection.clone(),
        role: rec.role,
        inviter: rec.collection.owner.clone(),
    }
}

/// What `data` answers the ask `name` with, or the critical field it has that this software
/// doesn't know; `None` when it doesn't open, or is broken.
pub(crate) fn read(
    keys: &CodeKeys,
    name: &Name,
    data: Data,
) -> Option<(Data, Result<Answer, u64>)> {
    let sealed = decode_answer(data.content()?).ok()?;
    match Answer::decode(keys.open_answer(&sealed, name)?) {
        Ok(a) => Some((data, Ok(a))),
        Err(Fault::Unknown(typ)) => Some((data, Err(typ))),
        Err(Fault::Broken(_)) => None,
    }
}

/// What lets this person in, if it comes from the device `code` names, of the person whose root
/// key it names, or `root` in the place of that; `None` when only its
/// packet's signature doesn't hold, which anybody on the way can bring about. Refused is what is
/// sealed in it alone: only who holds the code can have made that.
pub(crate) async fn check(
    code: &ShortCode,
    root: Option<[u8; 32]>,
    who: Option<Opened>,
    role: Role,
    version: Name,
    data: Data,
) -> Result<Option<LetIn>, Refused> {
    let who = who.ok_or_else(|| refusal::not_the_inviter("its trust context doesn't hold"))?;
    let shown = who.fingerprint();
    if !code.device.has_prefix(who.person()) {
        return Err(refusal::not_the_inviter(format_args!(
            "{} isn't the person of the code",
            who.person()
        )));
    }
    if !code.matches(&shown) && root != Some(shown) {
        return Err(refusal::not_the_inviter(format_args!(
            "{} has another key than the code names, as after a recovery",
            who.person()
        )));
    }
    if !who.certifies(&code.device).await {
        return Err(refusal::not_the_inviter(format_args!(
            "it shows no valid certificate of {}",
            code.device
        )));
    }
    let by = who.signer(&data).await;
    let Some(by) = by.filter(|b| b.device().as_ref() == Some(&code.device)) else {
        return Ok(None);
    };
    if !who.may_sign(&who.ctx, &by) {
        return Err(refusal::not_the_inviter(format_args!(
            "{} is a guest or node device, which lets nobody in",
            code.device
        )));
    }
    let admits = ndn_object::VersionName::parse(version.clone())
        .is_ok_and(|v| *who.person() == v.writer() && v.keyword() == b"pol");
    if !admits {
        return Err(refusal::not_the_inviter(format_args!(
            "{version} is no policy version of {}",
            who.person()
        )));
    }
    Ok(Some(LetIn {
        role,
        version,
        who,
        by,
        data,
    }))
}
