//! Access per reader person (M3; `docs/specs/access.md`).
//!
//! A policy's access list is one object, `lid` derived from the policy (D4.2); each list
//! version (`/<O>/32=acl/<lid>/162=<vd>`) carries a fresh tag key and its reader list sealed
//! under a fresh content key (CK), and one key packet per reader
//! (`/<O>/32=key/<lid>/<A vd>/<B>/162=<vd>`) wraps that CK to the reader person's KeyRole-3
//! key. `P_ACL` names the current list version; values are sealed under it ([`Access::seal`])
//! and opened through a [`KeyOpener`] ([`Access::open_value`]). [`LocalOpener`] is the
//! in-process opener (U0–U6). Hold proofs let a holder forget a payload others keep.

mod held;
mod keys;
mod lists;
mod opener;
mod refusal;
mod rekey;
mod seal;
pub mod wire;

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use bytes::Bytes;
use ndn_object::{Draft, Envelope, Objects, Value, VersionName, envelope};
use ndn_packet::Name;
use ndn_policy::{Policy, PolicyBody, PolicyId, Verdict};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_signer::{Claim, KeyOpener, OpenedKey, PacketSigner, StreamLedger, Unwrapped};
use parking_lot::Mutex;

pub use held::{HoldProof, Opening, Pending};
pub use keys::{KeyAnswer, PersonKeys, Reader, ValidatorPersonKeys};
pub use lists::REFRESH;
pub use lists::{Admission, Admitted, Changed, LetGo, Readers};
pub use opener::{HeldPersonKeys, LocalOpener, PersonOpen};
pub use refusal::LEFT_OUT;
pub use rekey::Reissued;
pub use seal::{Opened, Placed, Sealed};
pub use wire::{
    Acl, AskName, From, KeyName, ListName, ReaderEntry, ReaderList, held_answer, key_list_prefix,
    lid_of, list_prefix,
};

/// The most drafts signed in one `put_many`.
const BATCH: usize = 64;

/// What a step that may wait came to: a value, or the Names to fetch first.
pub(crate) enum Got<T> {
    Yes(T),
    Want(Vec<Name>),
}

/// An earlier list version, and the current key of this person's.
#[derive(Clone, Copy)]
pub(crate) enum Older {
    /// The key's packet has this tag.
    Tag([u8; 16]),
    /// It wasn't made for a key that is revoked.
    Kept,
    /// It doesn't open here with the so many packets held.
    Shut(usize),
}

/// Access lists, sealing and hold proofs for one device (`docs/specs/access.md`).
pub struct Access {
    pub(crate) policy: Arc<Policy>,
    pub(crate) objects: Arc<Objects>,
    pub(crate) signer: Arc<dyn PacketSigner>,
    pub(crate) keys: Arc<dyn PersonKeys>,
    pub(crate) opener: Arc<dyn KeyOpener>,
    instance: [u8; 16],
    /// The claim of each `pid` under which something was to be signed and wasn't, or isn't
    /// yet: positions reserved for it may be open, and a claim has room for few.
    unfinished: Mutex<HashMap<Name, Claim>>,
    /// When a caller last refreshed each person's context (`Access::refreshed`, ms; L3).
    pub(crate) refreshed: Mutex<HashMap<Name, u64>>,
    /// The keys of this person's that the host gives older lists to (`Access::gives_older_to`).
    pub(crate) older_to: Mutex<BTreeSet<[u8; 32]>>,
    /// What an earlier list version is to a key of this person's, so that it is opened once to
    /// know it.
    pub(crate) older: Mutex<HashMap<(ListName, Name), Older>>,
    /// The earlier list versions looked at: `None` for one that opened here once, else with how
    /// many key packets held it didn't.
    pub(crate) looked: Mutex<HashMap<ListName, Option<usize>>>,
    /// This person's tags for a tag key of no list, when `looked` and `older` were written: they
    /// say which keys were held here.
    pub(crate) held_then: Mutex<Vec<[u8; 16]>>,
    pub(crate) held: held::State,
    /// Held for the whole of every call that signs a list, a key packet or a policy change:
    /// what one of them read about the readers and the removals is still so when it signs.
    pub(crate) turn: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for Access {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Access")
            .field("person", self.objects.writer())
            .finish_non_exhaustive()
    }
}

impl Access {
    /// Access over this device's `policy` and `objects`; `signer` signs `HELD` answers and
    /// proof asks, `keys` resolves readers' keys, `opener` opens this person's key packets.
    ///
    /// `instance` is what this device's claims are made as: the same at each start, and no other
    /// writer's of it. Another each time would leave a live claim behind and sign on in a lane
    /// of its own, and a removal can name no more than 64 streams of a person.
    pub fn open(
        policy: Arc<Policy>,
        objects: Arc<Objects>,
        signer: Arc<dyn PacketSigner>,
        keys: Arc<dyn PersonKeys>,
        opener: Arc<dyn KeyOpener>,
        instance: [u8; 16],
    ) -> Self {
        Access {
            policy,
            objects,
            signer,
            keys,
            opener,
            instance,
            unfinished: Mutex::new(HashMap::new()),
            refreshed: Mutex::new(HashMap::new()),
            older_to: Mutex::new(BTreeSet::new()),
            looked: Mutex::new(HashMap::new()),
            held_then: Mutex::default(),
            older: Mutex::new(HashMap::new()),
            held: held::State::default(),
            turn: tokio::sync::Mutex::new(()),
        }
    }

    /// This device's person (the writer of its versions).
    pub(crate) fn person(&self) -> &Name {
        self.objects.writer()
    }

    /// This device's live claim on the stream (its key, `pid`). To be asked for right before
    /// signing: an instance holds a few claims, so one for another `pid` may end this one. Those
    /// a failed or dropped signature left open are released first, or they would lock their
    /// collections, and at last every other. Only for a call that has its turn.
    pub(crate) async fn claim(&self, pid: &Name) -> Result<Claim, Refused> {
        let ledger = self.objects.ledger();
        let open: Vec<Claim> = self.unfinished.lock().values().cloned().collect();
        for c in open {
            match ledger.release(&c).await {
                // 32: it had lapsed already.
                Err(e) if !is(&e, NextStep::FixLocal, 32) => return Err(e),
                _ => self.unfinished.lock().remove(&c.stream.pid),
            };
        }
        ledger
            .claim(self.objects.key_digest(), pid, self.instance)
            .await
    }

    /// Await `sign`, which signs under `claims`: unless it ends well they are released before the
    /// next claim, also when this future is dropped.
    async fn signing<T>(
        &self,
        claims: impl Iterator<Item = &Claim> + Clone,
        sign: impl Future<Output = Result<T, Refused>>,
    ) -> Result<T, Refused> {
        let pid = |c: &Claim| c.stream.pid.clone();
        (self.unfinished.lock()).extend(claims.clone().map(|c| (pid(c), c.clone())));
        let out = sign.await?;
        let mut unfinished = self.unfinished.lock();
        for c in claims {
            unfinished.remove(&c.stream.pid);
        }
        Ok(out)
    }

    /// `Policy::change_over` under this device's claim: `with` is what [`put`](Self::put) gave
    /// for it.
    pub(crate) async fn change(
        &self,
        p: &PolicyId,
        body: PolicyBody,
        with: &[VersionName],
    ) -> Result<VersionName, Refused> {
        let c = self.claim(&p.pid).await?;
        let change = self.policy.change_over(&c, p, body, with);
        self.signing([&c].into_iter(), change).await
    }

    /// Sign `drafts` in order, in batches of ≤ 64, and store them. Nobody is told of them, nor
    /// are they durable, before [`change`](Self::change) or [`show`](Self::show) took them:
    /// so a call syncs once, however many there are. Their claims are the last this took.
    pub(crate) async fn put(&self, drafts: Vec<Draft>) -> Result<Vec<VersionName>, Refused> {
        let mut out = Vec::with_capacity(drafts.len());
        let mut it = drafts.into_iter().peekable();
        while it.peek().is_some() {
            let batch: Vec<Draft> = it.by_ref().take(BATCH).collect();
            let claims: Vec<Claim> = batch.iter().map(|d| d.claim.clone()).collect();
            let put = self.objects.put_many(batch);
            out.extend(self.signing(claims.iter(), put).await?);
        }
        Ok(out)
    }

    /// Admit what [`put`](Self::put) stored into the policy, durable by then: its own versions
    /// are judged like any other. One the policy holds back is durable too, and a refusal.
    pub(crate) async fn show(&self, made: &[VersionName]) -> Result<(), Refused> {
        let mut held_back = None;
        for v in made {
            let wire = self.wire(v.name())?.ok_or_else(|| {
                refusal::local(format_args!("{} was put and is not held", v.name()))
            })?;
            if let ndn_policy::Admitted::Pending { want } = self.policy.admit(wire).await?
                && held_back.is_none()
            {
                held_back = Some(refusal::held_back(v.name(), &want));
            }
        }
        match held_back {
            Some(e) => {
                self.objects.store().barrier().await?;
                Err(e)
            }
            None => Ok(()),
        }
    }

    /// The held copy of the version Name `n`.
    pub(crate) fn wire(&self, n: &Name) -> Result<Option<Bytes>, Refused> {
        self.objects.store().fetch(n)
    }

    /// The envelope of the held version `n`.
    pub(crate) fn envelope_of(&self, n: &Name) -> Result<Option<Envelope>, Refused> {
        envelope_of(&self.objects, n)
    }

    /// `p`'s in-force heads and their bodies.
    pub(crate) async fn heads(
        &self,
        p: &PolicyId,
    ) -> Result<Vec<(VersionName, PolicyBody)>, Refused> {
        let mut out = Vec::new();
        for h in self.policy.policy_heads(p).await? {
            let b = self.policy.body(&h).await?;
            out.push((h, b));
        }
        Ok(out)
    }

    /// What a change of `p` is built on (`Policy::merge_base`), and the bodies: the heads, but
    /// for one that may not be merged yet what it was made from. Every change of a list starts
    /// here, so it neither waits for such a head nor names its list. `RetryLater` 68 when
    /// nothing may be merged, 67 when no version is in force.
    pub(crate) async fn base(
        &self,
        p: &PolicyId,
    ) -> Result<Vec<(VersionName, PolicyBody)>, Refused> {
        let (parents, _) = self.policy.merge_base(p).await?;
        if parents.is_empty() {
            return Err(if self.policy.policy_heads(p).await?.is_empty() {
                refusal::not_held(std::slice::from_ref(&p.owner))
            } else {
                refusal::refresh_first(&p.pid)
            });
        }
        let mut out = Vec::new();
        for h in parents {
            let b = self.policy.body(&h).await?;
            out.push((h, b));
        }
        Ok(out)
    }

    /// A list version's `ACL`, authenticated as its owner's (U3).
    pub(crate) async fn list_value(&self, a: &ListName) -> Result<Got<Acl>, Refused> {
        list_value(&self.policy, &self.objects, a).await
    }

    /// This person's key packet under list version `a`, opened (V3: the copies are tried in
    /// order and the first that opens wins, so one unwrap when one copy is held). Every copy
    /// under every tag is tried (RK4 re-signs at the same prefix, so an out-of-force copy may
    /// sit beside an in-force one): the first `Key`; else, if any copy was `Unproven`, the
    /// union of their wants; else the last refusal. `Ok(None)` when no packet under any of
    /// this person's tags is held here (a revocation that arrived meanwhile may have
    /// forgotten the last); `tags` names them.
    pub(crate) async fn open_own(
        &self,
        a: &ListName,
        acl: &Acl,
    ) -> Result<(Option<Got<OpenedKey>>, Vec<[u8; 16]>), Refused> {
        let tags = self.opener.tags(&acl.tag_key).await?;
        let mut want: Vec<Name> = Vec::new();
        let mut unproven = false;
        let mut refused = None;
        for tag in &tags {
            let prefix = a.key_prefix(tag);
            for full in self.objects.store().held(&prefix) {
                if full.len() != prefix.len() + 2 {
                    continue;
                }
                // Trying one copy may bring a revocation up to date, which forgets the
                // revoked key's other copies (policy.md A4): those are no longer held.
                let Some(wire) = unforgotten(&self.objects, &full)? else {
                    continue;
                };
                match self.opener.unwrap(&wire).await {
                    Ok(Unwrapped::Key(k)) => return Ok((Some(Got::Yes(k)), tags)),
                    Ok(Unwrapped::Unproven { want: w }) => {
                        unproven = true;
                        for n in w {
                            if !want.contains(&n) {
                                want.push(n);
                            }
                        }
                    }
                    Err(e) => refused = Some(e),
                }
            }
        }
        if unproven {
            return Ok((Some(Got::Want(want)), tags));
        }
        if let Some(e) = refused
            && !(is(&e, NextStep::AskOwner, 38) && self.none_held(a, &tags)?)
        {
            return Err(e);
        }
        Ok((None, tags))
    }

    /// Whether no packet under `tags` of list version `a` is held (any more).
    fn none_held(&self, a: &ListName, tags: &[[u8; 16]]) -> Result<bool, Refused> {
        for tag in tags {
            for full in self.objects.store().held(&a.key_prefix(tag)) {
                if unforgotten(&self.objects, &full)?.is_some() {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Open list version `a` with this person's packet: its CK and reader list. `Err` with
    /// `none` when no packet of this person is held under it.
    pub(crate) async fn open_list(
        &self,
        a: &ListName,
        none: impl FnOnce(&[[u8; 16]]) -> Refused,
    ) -> Result<Got<(OpenedKey, Acl, ReaderList)>, Refused> {
        let acl = match self.list_value(a).await? {
            Got::Yes(acl) => acl,
            Got::Want(w) => return Ok(Got::Want(w)),
        };
        let ck = match self.open_own(a, &acl).await? {
            (Some(Got::Yes(ck)), _) => ck,
            (Some(Got::Want(w)), _) => return Ok(Got::Want(w)),
            (None, tags) => return Err(none(&tags)),
        };
        let rl = acl.open(&ck, a)?;
        Ok(Got::Yes((ck, acl, rl)))
    }

    /// The distinct `P_ACL`s of `heads`, `None` for a head without one.
    pub(crate) fn acls(heads: &[(VersionName, PolicyBody)]) -> Vec<Option<Name>> {
        let mut out: Vec<Option<Name>> = heads.iter().map(|(_, b)| b.acl.clone()).collect();
        out.sort();
        out.dedup();
        out
    }

    /// Forget which lists didn't open, if other keys of this person's are held than then.
    pub(crate) async fn forget_shut(&self) -> Result<(), Refused> {
        let none = ndn_security::RecipientKey::from_bytes([1; 32]).public();
        let mut now = self.opener.tags(&none).await?;
        now.sort_unstable();
        let mut then = self.held_then.lock();
        if *then != now {
            self.looked.lock().retain(|_, with| with.is_none());
            let mut older = self.older.lock();
            older.retain(|_, was| !matches!(was, Older::Shut(_)));
            *then = now;
        }
        Ok(())
    }

    /// This device holds the person key whose X25519 public is `public`: a random tag key's
    /// tag for it is among this person's tags (the opener computes them from private keys).
    pub(crate) async fn holds_key(&self, public: &[u8; 32]) -> Result<bool, Refused> {
        let t = ndn_security::RecipientKey::generate();
        let want = ndn_security::reader_tag_for(t.expose(), public)?;
        Ok(self.opener.tags(&t.public()).await?.contains(&want))
    }
}

/// Whether `e` is `class` `n`.
pub(crate) fn is(e: &Refused, class: NextStep, n: u8) -> bool {
    e.reason == Reason::new(class, n)
}

/// The held copy at `n`; `None` also when it was forgotten here.
pub(crate) fn unforgotten(objects: &Objects, n: &Name) -> Result<Option<Bytes>, Refused> {
    match objects.store().fetch(n) {
        Err(e) if is(&e, NextStep::RetryLater, 1) => Ok(None),
        r => r,
    }
}

/// The envelope of the held version `n`.
pub(crate) fn envelope_of(objects: &Objects, n: &Name) -> Result<Option<Envelope>, Refused> {
    objects.store().fetch(n)?.map(|w| envelope(&w)).transpose()
}

/// A list version's `ACL`, authenticated as its owner's (U3: steps 1–3 and 5, held whole).
pub(crate) async fn list_value(
    policy: &Policy,
    objects: &Objects,
    a: &ListName,
) -> Result<Got<Acl>, Refused> {
    let v = VersionName::parse(a.name())?;
    match policy.authenticated_owner(&v).await {
        Verdict::Valid => {}
        Verdict::Unproven { want, .. } => return Ok(Got::Want(want)),
        Verdict::Refused(e) => return Err(e),
    }
    match objects.value(&v, None).await {
        Ok(Value::Plain(b)) => Ok(Got::Yes(Acl::decode(&b)?)),
        Ok(Value::Sealed { .. }) => Err(refusal::malformed(format_args!(
            "the list version {} carries a sealed value",
            a.name()
        ))),
        // Pieces not held, or forgotten: fetch the version whole (`Objects::value`).
        Err(e) if e.reason.next() == NextStep::RetryLater => Ok(Got::Want(vec![a.name()])),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests;
