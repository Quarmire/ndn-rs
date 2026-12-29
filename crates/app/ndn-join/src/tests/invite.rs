//! ji1–ji11: making codes, and answering whoever asks, against a scripted joiner.

use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use ndn_access::Admission;
use ndn_object::KIND_POL;
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Data, Interest, Name, NameComponent};
use ndn_pair_code::{Contact, ShortCode, intro_prefix};
use ndn_policy::PolicyId;
use ndn_refusal::NextStep::{
    self, AskInviter, AskOwner, FixLocal, FixRequest, RetryLater, UseOtherDevice,
};
use ndn_refusal::{Reason, Refused};
use ndn_security::{AdvertisedRelay, RevocationCut};
use tokio::time::Instant;

use super::assert_reason;
use super::people::{Key, Person, cert, n, plain};
use super::world::*;
use crate::credentials::Opened;
use crate::keys::CodeKeys;
use crate::refusal::{
    CLOSED, CONFLICT, EXPIRED, FOR_ANOTHER, LATER, LET_GO, NO_WRITING_DEVICE, USED,
};
use crate::wire::{Answer, Ask, AskBody, binding, decode_answer, proof_name};
use crate::{Code, CodeState, Offer, Role};

/// An ask by a code, and the keys that open its answer.
pub(crate) struct Scripted {
    pub(crate) ask: Interest,
    keys: CodeKeys,
}

fn keys(code: &Code) -> CodeKeys {
    let c = ShortCode::parse(&code.text, true).unwrap();
    CodeKeys::new(&c.secret, &c.device)
}

fn asking(to: &Name, params: Bytes) -> Interest {
    let b = InterestBuilder::new(intro_prefix(to)).app_parameters(params.to_vec());
    Interest::decode(b.must_be_fresh().build()).unwrap()
}

/// The ask of `p`'s device `d`, showing `shows`.
fn ask_with(p: &Person, d: &str, code: &Code, shows: &[Bytes], lineage: &[Bytes]) -> Scripted {
    let keys = keys(code);
    let to = ShortCode::parse(&code.text, true).unwrap().device;
    let body = AskBody {
        credentials: shows.to_vec(),
        lineage: lineage.to_vec(),
        proof: p.proof(d, &to, &keys.token, shows, lineage),
    };
    let params = Ask {
        token: keys.token,
        sealed: keys.seal_ask(&body.encode()),
    };
    Scripted {
        ask: asking(&to, params.encode()),
        keys,
    }
}

pub(crate) fn ask(p: &Person, d: &str, code: &Code) -> Scripted {
    ask_with(p, d, code, &p.shows(d), &p.lineage())
}

impl Scripted {
    pub(crate) async fn to(&self, dev: &Dev) -> Option<Answer> {
        let wire = dev.joins.inner.answer(&self.ask).await?;
        let data = Data::decode(wire).unwrap();
        assert_eq!(data.name, self.ask.name);
        let sealed = decode_answer(data.content().unwrap()).unwrap();
        let plain = self.keys.open_answer(&sealed, &self.ask.name).unwrap();
        Some(Answer::decode(plain).unwrap())
    }

    /// Let in: by which version.
    async fn is_let_in(&self, dev: &Dev) -> Name {
        match self.to(dev).await {
            Some(Answer::In { version, .. }) => version,
            other => panic!("{other:?}"),
        }
    }

    #[track_caller]
    fn is_told<'a>(&'a self, dev: &'a Dev, why: Reason) -> impl Future<Output = ()> + 'a {
        let at = std::panic::Location::caller();
        async move {
            let got = self.to(dev).await;
            assert_eq!(got, Some(Answer::No(why)), "{at}");
        }
    }
}

fn read() -> Offer {
    Offer {
        role: Role::Read,
        ..Offer::default()
    }
}

fn waiting(dev: &Dev, code: &Code) -> Option<Refused> {
    entry(dev, code).unwrap().waiting
}

fn entry(dev: &Dev, code: &Code) -> Option<crate::CodeEntry> {
    dev.joins.codes().into_iter().find(|c| c.id == code.id)
}

fn state(dev: &Dev, code: &Code) -> CodeState {
    entry(dev, code).unwrap().state
}

fn used(person: &str) -> CodeState {
    CodeState::Used { person: n(person) }
}

fn recorded(dev: &Dev) -> usize {
    dev.kept.disks[3].under(&n("/localhost/ndn-join")).len()
}

/// Alice's laptop or phone holds a revocation that names a version it lacks.
pub(crate) fn hold(w: &mut World, p: &PolicyId) {
    let missing = p
        .prefix()
        .append_component(NameComponent::new(162, Bytes::from_static(&[9; 32])))
        .append_implicit_digest([9; 32]);
    w.publish("alice", |a| {
        let k = a.device("phone").clone();
        let mut cut = RevocationCut::new(k.name.clone());
        cut.set_key_digest(k.digest());
        cut.readmit(missing).unwrap();
        a.revoked.push(k.name);
        a.cuts.push(cut);
    });
}

#[tokio::test(start_paused = true)]
async fn ji1_what_can_t_be_offered_leaves_no_record() {
    let mut w = World::new().await;
    let (laptop, p) = w.alice().await;
    let plain = laptop.plain("notes", &[]).await;
    let bobs = PolicyId {
        owner: n("/bob"),
        pid: p.pid.clone(),
    };
    let invite = async |dev: &Dev, p: &PolicyId, o: Offer, class: NextStep, n: u8| {
        let r = dev.joins.invite(p, o).await;
        assert_eq!(recorded(dev), 0);
        assert_reason(r, class, n)
    };
    let write = Offer::default;
    invite(&laptop, &bobs, write(), AskOwner, 160).await;
    let tv = w.device("bob", "tv").await;
    invite(&tv, &bobs, write(), UseOtherDevice, 160).await;
    let of = |secs| Offer {
        valid_for: Duration::from_secs(secs),
        ..Offer::default()
    };
    invite(&laptop, &p, of(59), FixRequest, 162).await;
    invite(&laptop, &p, of(7 * 24 * 3_600 + 1), FixRequest, 162).await;
    invite(&laptop, &plain, read(), FixRequest, 162).await;

    // Who it is, whole and its own.
    let shows = laptop.host.shows.lock().clone().unwrap();
    for bad in [
        None,
        Some(w.p("bob").contexts[0].clone()),
        Some(Bytes::from_static(b"no")),
    ] {
        *laptop.host.shows.lock() = bad.map(|context| crate::Anchor {
            context,
            lineage: Vec::new(),
        });
        invite(&laptop, &p, write(), FixLocal, 161).await;
    }
    *laptop.host.shows.lock() = Some(shows.clone());
    laptop.told(|t| t.link_key = Some([1; 32]));
    invite(&laptop, &p, write(), FixLocal, 161).await;
    laptop.told(|t| t.link_key = None);

    // An address none can reach, for five seconds.
    laptop.told(|t| t.addresses = Some(vec!["224.0.0.1:1".parse().unwrap()]));
    let began = Instant::now();
    invite(&laptop, &p, write(), RetryLater, 160).await;
    assert!(began.elapsed() >= Duration::from_secs(5));
    assert!(began.elapsed() < Duration::from_secs(6));
    // One that comes after three.
    let later = async {
        secs(3).await;
        laptop.told(|t| t.addresses = Some(vec!["198.51.100.9:7".parse().unwrap()]));
    };
    let offer = laptop.joins.invite(&p, write());
    let (code, ()) = tokio::join!(offer, later);
    let code = ShortCode::parse(&code.unwrap().text, false).unwrap();
    let at = "198.51.100.9:7".parse().unwrap();
    assert_eq!(code.contact, Some(Contact::Address(at)));
    assert_eq!(recorded(&laptop), 1);

    // A relay alone.
    let relay = AdvertisedRelay {
        device: n("/alice/node/relay"),
        key: None,
        endpoints: vec!["relay.example.net:6363".into()],
        preference: 0,
    };
    w.publish("alice", |a| a.relays.push(relay));
    laptop.refresh().await;
    laptop.told(|t| t.addresses = None);
    let code = laptop.joins.invite(&p, write()).await.unwrap();
    let code = ShortCode::parse(&code.text, false).unwrap();
    assert_eq!(code.contact, Some(Contact::Relay(n("/alice/node/relay"))));

    // More than one packet holds.
    let many = (0..1_500).map(|i| n(&format!("/alice/member/gone-a-long-time-ago-{i}/KEY/1")));
    w.publish("alice", |a| a.revoked.extend(many));
    let tablet = w.device("alice", "tablet").await;
    let q = tablet.plain("other", &[]).await;
    let e = invite(&tablet, &q, write(), FixLocal, 161).await;
    assert!(e.why.contains("65536"), "{}", e.why);
}

#[tokio::test(start_paused = true)]
async fn ji1_a_collection_nobody_can_be_let_into_now() {
    let mut w = World::new().await;
    let (laptop, p) = w.alice().await;
    // A device whose versions came before its person's context was fetched again.
    let tablet = w.device("alice", "tablet").await;
    tablet.take_raw(&laptop, &p.owner).await;
    tablet.told(|t| t.no_refresh = true);
    let r = tablet.joins.invite(&p, Offer::default()).await;
    assert_reason(r, RetryLater, 162);
    assert_eq!((tablet.told(|t| t.refreshed), recorded(&tablet)), (1, 0));
    tablet.told(|t| (t.no_refresh, t.refresh_hangs) = (false, true));
    let began = Instant::now();
    let r = tablet.joins.invite(&p, Offer::default()).await;
    let e = assert_reason(r, RetryLater, 162);
    assert!(e.why.contains("aren't checked yet"), "{}", e.why);
    assert!(began.elapsed() < Duration::from_secs(12));
    tablet.told(|t| t.refresh_hangs = false);
    tablet.joins.invite(&p, Offer::default()).await.unwrap();

    // Two steps on one side, one on the other.
    let list = |of: &[&str]| of.iter().map(|x| reader(&n(x))).collect::<Vec<_>>();
    for c in ["/bob", "/carol"] {
        for d in [&laptop, &tablet] {
            take_in(&d.kept.keyring, &w.p(&c[1..]).contexts).await;
        }
    }
    let one = laptop.access.change_list(&p, list(&["/bob"])).await;
    one.unwrap();
    let two = laptop
        .access
        .change_list(&p, list(&["/bob", "/carol"]))
        .await;
    two.unwrap();
    let other = tablet.access.change_list(&p, list(&["/carol"])).await;
    other.unwrap();
    laptop.take(&tablet, &p).await;
    let r = laptop.joins.invite(&p, Offer::default()).await;
    let e = assert_reason(r, FixRequest, 162);
    assert!(e.why.contains("settle it"), "{}", e.why);
    assert_eq!(recorded(&laptop), 0);

    let q = laptop.plain("notes", &[]).await;
    for i in 0..64 {
        let r = laptop.joins.invite(&q, Offer::default()).await;
        assert!(r.is_ok(), "{i}: {r:?}");
    }
    let r = laptop.joins.invite(&q, Offer::default()).await;
    assert_reason(r, FixRequest, 162);
    assert_eq!(recorded(&laptop), 64);
    let first = laptop.joins.codes()[0].id;
    laptop.joins.close_code(&first).await.unwrap();
    laptop.joins.invite(&q, Offer::default()).await.unwrap();

    hold(&mut w, &q);
    laptop.refresh().await;
    assert!(laptop.policy.on_hold(&q).await.unwrap());
    let r = laptop.joins.invite(&q, Offer::default()).await;
    assert_reason(r, RetryLater, 162);
    assert_eq!(recorded(&laptop), 65);
}

#[tokio::test(start_paused = true)]
async fn ji2_every_miss_is_the_same_silence() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let code = laptop.joins.invite(&p, Offer::default()).await.unwrap();
    let bob = w.p("bob");
    let to = laptop.name();
    let good = ask(bob, "phone", &code);
    let params = good.ask.app_parameters().unwrap().clone();
    let real = Ask::decode(&params).unwrap();
    let k = keys(&code);
    let sealing = |plain: &[u8]| {
        asking(
            &to,
            Ask {
                sealed: k.seal_ask(plain),
                ..real.clone()
            }
            .encode(),
        )
    };
    let body = AskBody::decode(k.open_ask(&real.sealed).unwrap()).unwrap();
    let with = |f: &dyn Fn(&mut AskBody)| {
        let mut b = body.clone();
        f(&mut b);
        sealing(&b.encode())
    };
    let bend = |at: usize| {
        let mut x = params.to_vec();
        x[at] ^= 1;
        asking(&to, x.into())
    };
    let mut other = real.clone();
    other.token = [0; 16];
    let foreign = CodeKeys::new(&[7; 16], &to);
    let mut foreign_seal = real.clone();
    foreign_seal.sealed = foreign.seal_ask(&body.encode());
    let proof_for = |to: &Name, token: &[u8; 16]| {
        let proof = bob.proof("phone", to, token, &body.credentials, &body.lineage);
        with(&|b| b.proof = proof.clone())
    };
    let plain = InterestBuilder::new(intro_prefix(&to));
    let unasked = InterestBuilder::new(intro_prefix(&to).append("offer").append("x"));
    let deeper =
        InterestBuilder::new(intro_prefix(&to).append("x")).app_parameters(params.to_vec());
    let odd = [&body.encode()[..], &[0xFD, 0x08, 0xF1, 0]].concat();
    let misses: Vec<Interest> = vec![
        Interest::decode(plain.build()).unwrap(),
        Interest::decode(unasked.build()).unwrap(),
        Interest::decode(deeper.build()).unwrap(),
        asking(&to, Bytes::new()),
        asking(&to, Bytes::from_static(b"\x01\x02")),
        asking(&to, params.slice(..params.len() - 1)),
        asking(&to, [&params[..], &[0]].concat().into()),
        asking(&to, other.encode()),
        asking(&to, foreign_seal.encode()),
        bend(params.len() - 1),
        bend(40),
        sealing(b""),
        sealing(&odd),
        sealing(&body.encode()[..100]),
        with(&|b| b.credentials.truncate(1)),
        with(&|b| b.credentials[0] = b.credentials[1].clone()),
        with(&|b| {
            b.credentials.remove(1);
        }),
        with(&|b| b.lineage = vec![b.credentials[0].clone()]),
        with(&|b| b.proof = b.credentials[1].clone()),
        proof_for(&n("/alice/admin/tablet"), &real.token),
        proof_for(&to, &[1; 16]),
        ask_with(bob, "tv", &code, &body.credentials, &[]).ask,
    ];
    // Whatever octet is changed on the way.
    let bent = (0..params.len()).map(bend);
    let misses: Vec<Interest> = misses.into_iter().chain(bent).collect();
    for (i, m) in misses.iter().enumerate() {
        assert_eq!(laptop.joins.inner.answer(m).await, None, "{i}");
    }
    assert_eq!(state(&laptop, &code), CodeState::Open);
    assert_eq!(waiting(&laptop, &code), None);
    assert!(laptop.told(|t| t.adopted.is_empty()));
    good.is_let_in(&laptop).await;
}

/// `len` certificates from bob's phone to his root.
async fn long_chain(bob: &mut Person, len: usize) {
    let mut by = bob.root.clone();
    let mut chain = Vec::new();
    for i in 1..len {
        let k = Key::new(n(&format!("/bob/KEY/ca{i}")));
        chain.insert(0, k.certified(&by, 1).await);
        by = k;
    }
    chain.insert(0, bob.device("phone").certified(&by, 1).await);
    bob.chains.insert("phone".into(), chain);
}

#[tokio::test(start_paused = true)]
async fn ji3_nobody_poses_as_another() {
    let mut w = World::new().await;
    let (laptop, p) = w.alice().await;
    let code = laptop.joins.invite(&p, Offer::default()).await.unwrap();
    let (bob, mallory) = (w.p("bob"), w.p("mallory"));
    // Bob's public credentials with a key of one's own, certified by oneself or by nobody.
    let mut shows = bob.shows("phone");
    assert_eq!(
        ask_with(mallory, "d", &code, &shows, &[]).to(&laptop).await,
        None
    );
    shows[1] = mallory.chains["d"][0].clone();
    assert_eq!(
        ask_with(mallory, "d", &code, &shows, &[]).to(&laptop).await,
        None
    );
    let mut own = Person::posing("/bob", &["member/phone"]).await;
    own.devices
        .insert("phone".into(), Key::new(n("/bob/member/phone/KEY/1x")));
    let mut shows = bob.shows("phone");
    shows[1] = own.device("phone").certified(&own.root, 1).await;
    assert_eq!(
        ask_with(&own, "phone", &code, &shows, &[])
            .to(&laptop)
            .await,
        None
    );
    // Another's encryption key: what is sealed for bob would be hers.
    let mut shows = bob.shows("phone");
    *shows.last_mut().unwrap() = mallory.enc[0].2.clone();
    ask_with(bob, "phone", &code, &shows, &[])
        .is_told(&laptop, CONFLICT)
        .await;
    ask(bob, "tv", &code)
        .is_told(&laptop, NO_WRITING_DEVICE)
        .await;
    // A person whose name is her key's, with a history that isn't hers, or none.
    let first = Person::proven(7, &["member/d"]).await;
    let (erin, other) = (&first, Person::proven(8, &["member/d"]).await);
    let mut newer = Person::proven(7, &["member/d"]).await;
    newer.publish(|_| ());
    ask_with(&newer, "d", &code, &newer.shows("d"), &[])
        .is_told(&laptop, CONFLICT)
        .await;
    ask_with(&newer, "d", &code, &newer.shows("d"), &other.contexts)
        .is_told(&laptop, CONFLICT)
        .await;
    assert!(laptop.told(|t| t.adopted.is_empty()));
    assert_eq!(state(&laptop, &code), CodeState::Open);
    let first = ask(erin, "d", &code).is_let_in(&laptop).await;
    assert_eq!(laptop.writers(&p).await, std::slice::from_ref(&erin.ns));
    assert_eq!(laptop.readers(&p).await, std::slice::from_ref(&erin.ns));
    assert_eq!(laptop.heads(&p).await[0].name(), &first);

    // A key the version held here revokes, shown with the one before it.
    let old = ask(
        bob,
        "phone",
        &laptop.joins.invite(&p, Offer::default()).await.unwrap(),
    );
    w.publish("bob", |b| b.revoked.push(n("/bob/member/phone/KEY/1")));
    take_in(&laptop.kept.keyring, &w.p("bob").contexts).await;
    old.is_told(&laptop, CONFLICT).await;
    assert_eq!(laptop.writers(&p).await.len(), 1);
    // He was held before, so nobody new came of it: the claim is gone, and his laptop may.
    let second = laptop
        .joins
        .codes()
        .iter()
        .find(|c| c.state == CodeState::Open)
        .unwrap()
        .id;
    let rec = laptop.joins.inner.codes.lock()[&second].rec.clone();
    assert_eq!(rec.claim, None);
}

/// A newer certificate a device's key made for itself, shown beside the one its person issued:
/// the person's is kept, and not the other, though the key's own chain verifies it.
#[tokio::test]
async fn a_self_made_certificate_is_not_kept_in_the_real_ones_place() {
    let bob = Person::named("/bob", &["member/phone"]).await;
    let phone = bob.device("phone");
    let mut shows = bob.shows("phone");
    let real = cert(&shows[1]).name;
    let made = phone.certified(phone, 9).await;
    shows.insert(2, made.clone());
    let who = Opened::open(&shows, &[]).await.unwrap();
    let signed = phone.data(phone.device().append("said"), b"x");
    let by = who.signer(&Data::decode(signed).unwrap()).await.unwrap();
    let certs = ndn_security::CertCache::new();
    who.keep_chain(&by, &certs).await;
    let kept = certs.all(&phone.name);
    let kept: Vec<_> = kept.iter().map(|c| c.name.clone()).collect();
    assert_eq!(kept, [real]);
}

/// Certificates of one's own making, among the real ones: a newer one of the same key, issued
/// in the name of another person's device, and one of that device.
pub(crate) async fn forged(own: &Person, d: &str, victim: &Key) -> [Bytes; 2] {
    let thief = Key::new(plain("/thief/member/d/KEY/1"));
    let as_victim = thief.posing_as(victim);
    let newer = thief.posing_as(own.device(d));
    [
        newer.certified(&as_victim, 9).await,
        as_victim.certified(&as_victim, 9).await,
    ]
}

#[tokio::test(start_paused = true)]
async fn ji3_a_forged_certificate_among_the_real_ones() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let code = laptop.joins.invite(&p, Offer::default()).await.unwrap();
    let (bob, own) = (w.p("bob"), &laptop.kept.key);
    let phone = bob.device("phone");
    let mut shows = bob.shows("phone");
    let real = cert(&shows[1]).name;
    let extra = forged(bob, "phone", own).await;
    shows.splice(2..2, extra.clone());
    // The proof names the very certificate it holds under.
    let keys = keys(&code);
    let bound = binding(&laptop.name(), &keys.token, &shows, &bob.lineage());
    let body = AskBody {
        credentials: shows,
        lineage: bob.lineage(),
        proof: phone.data_as(&real, proof_name(&phone.device(), &bound), &[]),
    };
    let ask = Ask {
        token: keys.token,
        sealed: keys.seal_ask(&body.encode()),
    };
    let asked = Scripted {
        ask: asking(&laptop.name(), ask.encode()),
        keys,
    };
    asked.is_let_in(&laptop).await;
    let granted = laptop.told(|t| t.grants.last().unwrap().key);
    assert_eq!(granted, phone.digest(), "the key that signed, and no other");
    let certs = &laptop.kept.certs;
    assert_eq!(
        certs.get_valid(&own.name).unwrap().public_key[..],
        own.raw()
    );
    assert_eq!(
        certs.get_valid(&phone.name).unwrap().public_key[..],
        phone.raw()
    );
    for wire in &extra {
        assert!(certs.all(&cert(wire).name).is_empty());
    }
    laptop.joins.invite(&p, Offer::default()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn ji3_the_longest_chain() {
    let mut w = World::new().await;
    let (laptop, p) = w.alice().await;
    let code = laptop.joins.invite(&p, Offer::default()).await.unwrap();
    let bob = w.people.get_mut("bob").unwrap();
    long_chain(bob, 9).await;
    assert_eq!(ask(bob, "phone", &code).to(&laptop).await, None);
    long_chain(bob, 8).await;
    ask(bob, "phone", &code).is_let_in(&laptop).await;
}

/// The policy versions `dev` signed for `p`.
fn policies(dev: &Dev, p: &PolicyId) -> usize {
    let own = dev.kept.key.digest();
    let of = dev.policy.versions(p, None);
    let kind = |v: &Name| {
        let w = dev.objects.store().fetch(v).unwrap().unwrap();
        ndn_object::envelope(&w).unwrap().kind
    };
    (of.iter())
        .filter(|(v, s)| s.key_digest == own && kind(v.name()) == KIND_POL)
        .count()
}

#[test]
fn ji4_killed_at_any_write_and_asked_again() {
    on_eight_threads(|i| killed_at(i, 8));
}

/// `f` of 0 to 7, each on a thread and a paused runtime of its own.
fn on_eight_threads<T: Send, F: Future<Output = T>>(f: impl Fn(usize) -> F + Sync) -> Vec<T> {
    let run = |i: usize| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        rt.block_on(f(i))
    };
    std::thread::scope(|s| {
        let run = &run;
        let all: Vec<_> = (0..8).map(|i| s.spawn(move || run(i))).collect();
        all.into_iter().map(|t| t.join().unwrap()).collect()
    })
}

/// Killed after `first` writes, and after every `step` more, until none is left to be killed at.
async fn killed_at(first: usize, step: usize) {
    let w = World::new().await;
    for k in (first as u64..).step_by(step) {
        let laptop = w.device("alice", "laptop").await;
        let who = Person::proven(100 + k as u8, &["member/d", "member/e"]).await;
        let p = laptop.sealed(&format!("c{k}"), &[]).await;
        let code = laptop.joins.invite(&p, Offer::default()).await.unwrap();
        let before = policies(&laptop, &p);
        let asked = ask(&who, "d", &code);
        laptop.die_after(k);
        let _ = asked.to(&laptop).await;
        let died = laptop.died();
        let laptop = laptop.restart().await;
        // Whoever is in was written down before.
        if !laptop.writers(&p).await.is_empty() {
            ask(w.p("dave"), "d", &code).is_told(&laptop, USED).await;
        }
        let version = asked.is_let_in(&laptop).await;
        let one = std::slice::from_ref(&who.ns);
        assert_eq!(laptop.writers(&p).await, one, "{k}");
        assert_eq!(laptop.readers(&p).await, one, "{k}");
        assert_eq!(policies(&laptop, &p), before + 1, "{k}");
        let signed = laptop.signed(&p);
        assert_eq!(asked.is_let_in(&laptop).await, version);
        assert_eq!(ask(&who, "d", &code).is_let_in(&laptop).await, version);
        for other in [ask(&who, "e", &code), ask(w.p("dave"), "d", &code)] {
            other.is_told(&laptop, USED).await;
        }
        assert_eq!(laptop.signed(&p), signed);
        if !died {
            assert!(k > 6, "only {k} writes");
            break;
        }
    }
}

/// The keeper of the device's key stops answering at each of its signatures in turn.
#[tokio::test(start_paused = true)]
async fn ji4_a_signature_that_never_comes() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    for k in 0.. {
        let p = laptop.sealed(&format!("c{k}"), &[]).await;
        let code = laptop.joins.invite(&p, Offer::default()).await.unwrap();
        let before = policies(&laptop, &p);
        let asked = ask(w.p("bob"), "phone", &code);
        laptop.told(|t| t.signs = Some(k));
        let began = Instant::now();
        let got = asked.to(&laptop).await;
        assert!(began.elapsed() < Duration::from_secs(60), "{k}");
        laptop.told(|t| t.signs = None);
        let all = matches!(got, Some(Answer::In { .. }));
        if !all {
            // Nobody else waits for it any longer.
            let other = laptop.joins.invite(&p, Offer::default()).await.unwrap();
            ask(w.p("carol"), "d", &other).is_let_in(&laptop).await;
        }
        let others = usize::from(!all);
        asked.is_let_in(&laptop).await;
        assert_eq!(policies(&laptop, &p), before + 1 + others, "{k}");
        assert!(laptop.readers(&p).await.contains(&n("/bob")), "{k}");
        if all {
            assert!(k > 3, "only {k} signatures");
            break;
        }
    }
}

#[test]
fn ji5_two_at_once_and_one_is_in() {
    let firsts = on_eight_threads(|i| race(i * 25..(i + 1) * 25));
    let firsts = (firsts.into_iter()).fold([0; 2], |sum, [a, b]| [sum[0] + a, sum[1] + b]);
    assert!(firsts[0] > 20 && firsts[1] > 20, "{firsts:?}");
}

/// Bob and Carol ask by one code at once, each run at other moments: how often each was in.
async fn race(runs: std::ops::Range<usize>) -> [usize; 2] {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    laptop.told(|t| t.yields = true);
    let mut firsts = [0; 2];
    for run in runs {
        let p = match run % 25 {
            0 => laptop.plain(&format!("c{run}"), &[]).await,
            _ => laptop.joins.codes()[0].collection.clone(),
        };
        let code = laptop.joins.invite(&p, Offer::default()).await.unwrap();
        let asks = [
            ask(w.p("bob"), "phone", &code),
            ask(w.p("carol"), "d", &code),
        ];
        let after = |i: usize| async move {
            for _ in 0..(run / 2 % 7) * (run + i) % 9 {
                tokio::task::yield_now().await;
            }
        };
        let one = async {
            after(0).await;
            asks[0].to(&laptop).await
        };
        let two = async {
            after(1).await;
            asks[1].to(&laptop).await
        };
        let got = tokio::join!(one, two);
        let first = match &got {
            (Some(Answer::In { .. }), Some(Answer::No(r))) if *r == USED => 0,
            (Some(Answer::No(r)), Some(Answer::In { .. })) if *r == USED => 1,
            other => panic!("run {run}: {other:?}"),
        };
        firsts[first] += 1;
        assert_eq!(state(&laptop, &code), used(["/bob", "/carol"][first]));
        for id in laptop
            .joins
            .codes()
            .iter()
            .skip(1)
            .map(|c| c.id)
            .collect::<Vec<_>>()
        {
            laptop.joins.inner.codes.lock().remove(&id);
        }
    }
    firsts
}

/// A code of `laptop` for `p` that `who` claimed, their admission still to come.
async fn claimed(laptop: &Dev, p: &PolicyId, who: &Person) -> Code {
    let code = laptop.joins.invite(p, Offer::default()).await.unwrap();
    let busy = Refused {
        reason: Reason::new(RetryLater, 9),
        why: "busy".into(),
        retry_after_ms: None,
    };
    laptop.told(|t| t.refuses = Some(busy.clone()));
    ask(who, "d", &code).is_told(laptop, LATER).await;
    assert_eq!(waiting(laptop, &code), Some(busy));
    laptop.told(|t| t.refuses = None);
    code
}

async fn admitted(laptop: &Dev, p: &PolicyId, who: &Person) {
    let keyring = &laptop.kept.keyring;
    if keyring.held(&who.ns).is_none() {
        take_in(keyring, &who.contexts).await;
    }
    laptop.objects.store().insert(who.enc[0].2.clone()).unwrap();
    let a = Admission {
        person: who.ns.clone(),
        write: true,
        readmit: Vec::new(),
    };
    laptop.access.admit(p, &a).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn ji6_closing_and_the_end_of_its_time_around_a_claim() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let (carol, dave) = (w.p("carol"), w.p("dave"));
    // Closed before the admission, and it stays so.
    let code = claimed(&laptop, &p, carol).await;
    laptop.joins.close_code(&code.id).await.unwrap();
    laptop.joins.close_code(&code.id).await.unwrap();
    assert_eq!(state(&laptop, &code), CodeState::Closed);
    ask(carol, "d", &code).is_told(&laptop, CLOSED).await;
    ask(dave, "d", &code).is_told(&laptop, USED).await;
    assert!(laptop.writers(&p).await.is_empty());
    // After it: she is in, so the code is used.
    let code = claimed(&laptop, &p, carol).await;
    admitted(&laptop, &p, carol).await;
    laptop.joins.close_code(&code.id).await.unwrap();
    assert_eq!(state(&laptop, &code), used("/carol"));
    // Her key wasn't judged yet, so that it may not link before it is.
    secs(5).await;
    assert!(laptop.told(|t| t.grants.is_empty()));
    ask(carol, "d", &code).is_let_in(&laptop).await;
    assert_eq!(
        laptop.told(|t| t.grants.last().cloned()).unwrap().person,
        n("/carol")
    );

    // Its time ends between the claim and the admission, or between that and the use.
    let code = claimed(&laptop, &p, dave).await;
    set_clock(START + 24 * HOUR);
    assert_eq!(state(&laptop, &code), CodeState::Expired);
    ask(dave, "d", &code).is_told(&laptop, EXPIRED).await;
    assert_eq!(laptop.writers(&p).await, [n("/carol")]);
    set_clock(START);
    admitted(&laptop, &p, dave).await;
    set_clock(START + 24 * HOUR);
    ask(dave, "d", &code).is_let_in(&laptop).await;
    assert_eq!(state(&laptop, &code), used("/dave"));

    let r = laptop.joins.close_code(&[0; 16]).await;
    assert_reason(r, FixRequest, 162);
}

#[tokio::test(start_paused = true)]
async fn ji6_closed_on_hold_and_let_in_without_a_word() {
    let mut w = World::new().await;
    let (laptop, p) = w.alice().await;
    let q = laptop.sealed("notes", &[]).await;
    // Let in, and the ask never came back: the code is used, and stays so past its time.
    let code = claimed(&laptop, &q, w.p("dave")).await;
    admitted(&laptop, &q, w.p("dave")).await;
    until("used", Duration::from_secs(5), async || {
        state(&laptop, &code) == used("/dave")
    })
    .await;
    set_clock(START + 100 * HOUR);
    assert_eq!(state(&laptop, &code), used("/dave"));
    set_clock(START);

    let code = claimed(&laptop, &p, w.p("carol")).await;
    hold(&mut w, &p);
    laptop.refresh().await;
    laptop.joins.close_code(&code.id).await.unwrap();
    assert_eq!(state(&laptop, &code), CodeState::Closed);
    // Whether she is in isn't known, so she isn't told that she is out.
    ask(w.p("carol"), "d", &code).is_told(&laptop, LATER).await;
    ask(w.p("bob"), "phone", &code).is_told(&laptop, USED).await;
}

/// Another ask waits its turn while the joins are closed.
#[tokio::test(start_paused = true)]
async fn ji6_nothing_begins_once_the_joins_are_closed() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let mut codes = Vec::new();
    for _ in 0..3 {
        codes.push(laptop.joins.invite(&p, Offer::default()).await.unwrap());
    }
    laptop.told(|t| t.hangs = true);
    let first = ask(w.p("bob"), "phone", &codes[0]);
    let second = ask(w.p("carol"), "d", &codes[1]);
    let close = async {
        secs(1).await;
        laptop.joins.close().await.unwrap();
    };
    let begins = async {
        secs(2).await;
        assert_reason(laptop.joins.close_code(&codes[2].id).await, RetryLater, 164);
        let r = laptop.joins.invite(&p, Offer::default()).await;
        assert_reason(r, RetryLater, 164);
    };
    let (_, got, (), ()) = tokio::join!(first.to(&laptop), second.to(&laptop), close, begins);
    assert_eq!(got, None);
    let all = laptop.joins.inner.codes.lock();
    let of = |c: &Code| all[&c.id].rec.clone();
    assert!(of(&codes[1]).claim.is_none() && of(&codes[2]).closed_ms.is_none());
}

#[tokio::test(start_paused = true)]
async fn ji7_names_that_would_speak_for_another_and_whoever_was_let_go() {
    let w = World::new().await;
    // Whose name proves nothing, so that others can be made under it.
    let laptop = w.device("erin", "d").await;
    let p = laptop.sealed("photos", &[]).await;
    let keyring = &laptop.kept.keyring;
    let known = Person::named("/known/one", &["member/d"]).await;
    take_in(keyring, &known.contexts).await;
    let code = laptop.joins.invite(&p, Offer::default()).await.unwrap();
    let mut bad = vec![Person::posing("/known/one", &["member/d"]).await];
    for name in [
        "/erin",
        "/erin/member",
        "/known",
        "/known/one/member",
        "/localhost/x",
        "/localhop",
        "/com",
        "/user",
        "/ndn",
    ] {
        bad.push(Person::named(name, &["member/d"]).await);
    }
    for who in &bad {
        ask(who, "d", &code).is_told(&laptop, CONFLICT).await;
        let why = waiting(&laptop, &code).unwrap().why;
        assert!(why.contains(&who.ns.to_string()), "{why}");
        assert_eq!(state(&laptop, &code), CodeState::Open);
    }
    assert!(laptop.told(|t| t.adopted.is_empty()));

    // Mallory was in, and was let go.
    admitted(&laptop, &p, w.p("mallory")).await;
    laptop.let_go(&p, &n("/mallory")).await;
    let signed = laptop.signed(&p);
    ask(w.p("mallory"), "d", &code)
        .is_told(&laptop, LET_GO)
        .await;
    assert_eq!(laptop.signed(&p), signed);
    let why = assert_reason::<()>(Err(waiting(&laptop, &code).unwrap()), AskInviter, 165);
    assert!(why.why.contains(&n("/mallory").to_string()), "{}", why.why);
    assert!(why.why.contains("invites them back by name"));

    // A code that brings her back: only somebody let go, and nobody else by it.
    let back = |who: &str| Offer {
        readmit: Some(n(who)),
        ..Offer::default()
    };
    let r = laptop.joins.invite(&p, back("/dave")).await;
    assert_reason(r, FixRequest, 162);
    let hers = laptop.joins.invite(&p, back("/mallory")).await.unwrap();
    let laptop = laptop.restart().await;
    ask(w.p("dave"), "d", &hers)
        .is_told(&laptop, FOR_ANOTHER)
        .await;
    let why = assert_reason::<()>(Err(waiting(&laptop, &hers).unwrap()), AskInviter, 166).why;
    assert!(why.contains(&n("/dave").to_string()) && why.contains(&n("/mallory").to_string()));
    assert_eq!(state(&laptop, &hers), CodeState::Open);
    assert_eq!(laptop.signed(&p), signed);
    ask(w.p("mallory"), "d", &hers).is_let_in(&laptop).await;
    assert_eq!(waiting(&laptop, &hers), None);
    assert_eq!(laptop.writers(&p).await, [n("/mallory")]);
    laptop.let_go(&p, &n("/mallory")).await;
    // The one it was meant for is still let in by it. A name under a shared one is a person's.
    let acme = Person::named("/com/acme", &["member/d"]).await;
    ask(&acme, "d", &code).is_let_in(&laptop).await;
    assert_eq!(waiting(&laptop, &code), None);
    assert_eq!(laptop.writers(&p).await, [acme.ns]);
}

#[test]
fn ji8_how_long_a_code_is_told_of() {
    let rec = crate::records::CodeRecord {
        token: [0; 16],
        collection: PolicyId {
            owner: n("/alice"),
            pid: n("/x"),
        },
        role: Role::Write,
        until_ms: 100 * HOUR,
        secret: [0xAB; 16].into(),
        claim: None,
        used: None,
        let_go_ms: None,
        closed_ms: None,
        readmit: None,
    };
    let gone = |r: &crate::records::CodeRecord, at: u64| {
        assert!(!r.forgotten(at - 1));
        assert!(r.forgotten(at));
    };
    gone(&rec, 124 * HOUR);
    let mut closed = rec.clone();
    closed.closed_ms = Some(50 * HOUR);
    gone(&closed, 74 * HOUR);
    let mut used = rec.clone();
    used.used = Some(n("/v"));
    assert!(!used.forgotten(u64::MAX));
    used.let_go_ms = Some(300 * HOUR);
    gone(&used, 468 * HOUR);
    let said = format!("{rec:?}");
    assert!(
        !said.contains("171") && !said.to_lowercase().contains("ab, ab"),
        "{said}"
    );
}

#[tokio::test(start_paused = true)]
async fn ji8_the_four_states_and_no_word_of_the_secret() {
    let log = Log::default();
    let _on = tracing::subscriber::set_default(log.clone());
    // With one subscriber alone, an event first met on another test's thread stays off for all.
    let _second = tracing::Dispatch::new(Log::default());
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let mut codes = Vec::new();
    for _ in 0..4 {
        codes.push(laptop.joins.invite(&p, Offer::default()).await.unwrap());
        let shown = format!("{:?} {:?}", codes.last(), laptop.joins.codes());
        assert_unsaid(&shown, codes.last().unwrap());
    }
    ask(w.p("bob"), "phone", &codes[0]).is_let_in(&laptop).await;
    ask(w.p("bob"), "tv", &codes[1])
        .is_told(&laptop, NO_WRITING_DEVICE)
        .await;
    let com = Person::named("/com", &["member/d"]).await;
    ask(&com, "d", &codes[3]).is_told(&laptop, CONFLICT).await;
    laptop.joins.close_code(&codes[1].id).await.unwrap();
    let short = Offer {
        valid_for: Duration::from_secs(60),
        ..Offer::default()
    };
    codes[2] = laptop.joins.invite(&p, short).await.unwrap();
    set_clock(START + 60_000);
    let states = |dev: &Dev| {
        codes
            .iter()
            .map(|c| entry(dev, c).map(|e| e.state))
            .collect::<Vec<_>>()
    };
    let all = [
        used("/bob"),
        CodeState::Closed,
        CodeState::Expired,
        CodeState::Open,
    ]
    .map(Some);
    assert_eq!(states(&laptop), all);
    let laptop = laptop.restart().await;
    assert_eq!(states(&laptop), all);
    ask(w.p("dave"), "d", &codes[1])
        .is_told(&laptop, CLOSED)
        .await;
    ask(w.p("dave"), "d", &codes[2])
        .is_told(&laptop, EXPIRED)
        .await;
    // A day later nobody is told of what ended unused.
    set_clock(START + 24 * HOUR + 60_000);
    assert_eq!(
        states(&laptop),
        [Some(used("/bob")), None, None, Some(CodeState::Expired)]
    );
    for c in [&codes[1], &codes[2]] {
        assert_eq!(ask(w.p("dave"), "d", c).to(&laptop).await, None);
        assert_reason(laptop.joins.close_code(&c.id).await, FixRequest, 162);
    }
    let before = recorded(&laptop);
    laptop.joins.invite(&p, Offer::default()).await.unwrap();
    assert_eq!(recorded(&laptop), before - 2 + 1);
    assert!(log.0.lock().contains("/com"));
    for c in &codes {
        assert_unsaid(&log.0.lock(), c);
    }
}

/// Neither the words nor the secret of `code` stand in `said`.
fn assert_unsaid(said: &str, code: &Code) {
    let secret = ShortCode::parse(&code.text, true).unwrap().secret;
    let words = code.text.splitn(3, ' ').nth(2).unwrap();
    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let listed = format!("{secret:?}");
    for x in [words, &hex, listed.trim_matches(['[', ']'])] {
        assert!(!said.contains(x), "{x} in {said}");
    }
}

/// Everything logged.
#[derive(Clone, Default)]
struct Log(Arc<parking_lot::Mutex<String>>);

impl tracing::field::Visit for Log {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
        self.0.lock().push_str(&format!("{f}={v:?} "));
    }
}

impl tracing::Subscriber for Log {
    fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
        m.target().starts_with("ndn_join")
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        e.record(&mut self.clone());
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test(start_paused = true)]
async fn ji9_no_code_undoes_a_removal() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let (carol, bob) = (w.p("carol"), n("/bob"));
    // Two codes made before; the first is used, he is let go, and neither brings him back.
    let codes = [(); 2].map(|()| laptop.joins.invite(&p, Offer::default()));
    let [a, b] = codes;
    let (a, b) = (a.await.unwrap(), b.await.unwrap());
    let first = ask(w.p("bob"), "phone", &a);
    first.is_let_in(&laptop).await;
    laptop.let_go(&p, &bob).await;
    let signed = laptop.signed(&p);
    for _ in 0..2 {
        first.is_told(&laptop, LET_GO).await;
        ask(w.p("bob"), "phone", &b).is_told(&laptop, LET_GO).await;
    }
    assert_eq!(laptop.signed(&p), signed);
    // A reader is let go by leaving the list.
    let q = laptop.sealed("letters", &[]).await;
    let code = laptop.joins.invite(&q, read()).await.unwrap();
    let reads = ask(w.p("dave"), "d", &code);
    reads.is_let_in(&laptop).await;
    laptop.access.change_list(&q, Vec::new()).await.unwrap();
    reads.is_told(&laptop, LET_GO).await;

    // The tablet lets Carol go between her claim and her admission. Its head isn't one the
    // laptop may merge yet, and a relay sends her ask again.
    let tablet = w.device("alice", "tablet").await;
    tablet.take(&laptop, &p).await;
    let code = claimed(&laptop, &p, carol).await;
    let sent = ask(carol, "d", &code);
    take_in(&tablet.kept.keyring, &carol.contexts).await;
    tablet.let_go(&p, &carol.ns).await;
    laptop.take_raw(&tablet, &p.owner).await;
    let signed = laptop.signed(&p);
    for _ in 0..3 {
        sent.is_told(&laptop, LET_GO).await;
    }
    assert_eq!(laptop.signed(&p), signed);
    assert!(laptop.writers(&p).await.is_empty());
    laptop.refresh().await;
    sent.is_told(&laptop, LET_GO).await;

    // Dave is in by what this device wrote last, and a head it may not merge lets him go.
    let dave = w.p("dave");
    let code = claimed(&laptop, &p, dave).await;
    admitted(&laptop, &p, dave).await;
    take_in(&tablet.kept.keyring, &dave.contexts).await;
    tablet.take(&laptop, &p).await;
    tablet.let_go(&p, &dave.ns).await;
    laptop.take_raw(&tablet, &p.owner).await;
    for _ in 0..2 {
        ask(dave, "d", &code).is_told(&laptop, LET_GO).await;
    }
}

#[tokio::test(start_paused = true)]
async fn ji9_a_code_undoes_only_the_removals_it_was_made_for() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let (bob, name) = (w.p("bob"), n("/bob"));
    let back = Offer {
        readmit: Some(name.clone()),
        ..Offer::default()
    };
    let first = laptop.joins.invite(&p, Offer::default()).await.unwrap();
    ask(bob, "phone", &first).is_let_in(&laptop).await;
    // Somebody stays: lists made apart from one that names nobody aren't merged.
    let dave = laptop.joins.invite(&p, Offer::default()).await.unwrap();
    ask(w.p("dave"), "d", &dave).is_let_in(&laptop).await;
    laptop.let_go(&p, &name).await;
    let codes = [
        laptop.joins.invite(&p, back.clone()).await.unwrap(),
        laptop.joins.invite(&p, back.clone()).await.unwrap(),
    ];
    // The tablet, apart, still has the removal.
    let tablet = w.device("alice", "tablet").await;
    tablet.take(&laptop, &p).await;
    let asked = ask(bob, "phone", &codes[0]);
    asked.is_let_in(&laptop).await;
    assert!(laptop.writers(&p).await.contains(&name));
    until(
        "the link is his again",
        Duration::from_secs(5),
        async || laptop.told(|t| t.grants.last().is_some_and(|g| g.person == name)),
    )
    .await;
    let let_go = laptop.told(|t| t.revoked.len());

    // It lets Carol in beside that, and its head comes: he stays in, and the merge says so.
    admitted(&tablet, &p, w.p("carol")).await;
    laptop.take(&tablet, &p).await;
    until("one again", Duration::from_secs(60), async || {
        let both = [name.clone(), n("/carol")];
        let all = laptop.writers(&p).await;
        laptop.heads(&p).await.len() == 1 && both.iter().all(|x| all.contains(x))
    })
    .await;
    asked.is_let_in(&laptop).await;
    assert_eq!(
        laptop.told(|t| t.revoked.len()),
        let_go,
        "never let go again"
    );

    // Let go once more: neither code undoes that.
    laptop.let_go(&p, &name).await;
    let signed = laptop.signed(&p);
    asked.is_told(&laptop, LET_GO).await;
    ask(bob, "phone", &codes[1]).is_told(&laptop, LET_GO).await;
    ask(bob, "phone", &first).is_told(&laptop, LET_GO).await;
    assert_eq!(laptop.signed(&p), signed);
}

#[tokio::test(start_paused = true)]
async fn ji10_a_code_brings_in_one_person_and_no_more() {
    let mut w = World::new().await;
    let (laptop, p) = w.alice().await;
    let code = laptop.joins.invite(&p, Offer::default()).await.unwrap();
    for i in 0..20 {
        let who = Person::named(&format!("/made-up-{i}"), &["guest/tv"]).await;
        ask(&who, "tv", &code)
            .is_told(&laptop, NO_WRITING_DEVICE)
            .await;
    }
    assert!(laptop.told(|t| t.adopted.is_empty()));
    assert_eq!(state(&laptop, &code), CodeState::Open);

    // A hold: she is taken in, and has to wait.
    hold(&mut w, &p);
    laptop.refresh().await;
    let zed = Person::named("/zed", &["member/d"]).await;
    let asked = ask(&zed, "d", &code);
    asked.is_told(&laptop, LATER).await;
    assert_eq!(laptop.told(|t| t.adopted.clone()), [n("/zed")]);
    // The same key, certified by another root of the same name, and under another name.
    let other = Person::posing("/zed", &["member/d"]).await;
    for _ in 0..3 {
        ask(&other, "d", &code).is_told(&laptop, CONFLICT).await;
        ask(w.p("dave"), "d", &code).is_told(&laptop, USED).await;
        asked.is_told(&laptop, LATER).await;
    }
    assert!(laptop.kept.keyring.held(&n("/dave")).is_none());

    // The host refuses her after that: the code stays hers.
    let no = Refused {
        reason: Reason::new(FixRequest, 9),
        why: "no".into(),
        retry_after_ms: None,
    };
    laptop.told(|t| t.refuses = Some(no.clone()));
    asked.is_told(&laptop, CONFLICT).await;
    ask(w.p("dave"), "d", &code).is_told(&laptop, USED).await;
}

#[tokio::test(start_paused = true)]
async fn ji10_a_host_that_doesn_t_answer_holds_up_nothing() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let mut codes = Vec::new();
    for _ in 0..3 {
        codes.push(laptop.joins.invite(&p, Offer::default()).await.unwrap());
    }
    laptop.told(|t| t.hangs = true);
    let began = Instant::now();
    ask(w.p("bob"), "phone", &codes[0])
        .is_told(&laptop, LATER)
        .await;
    assert_eq!(began.elapsed(), Duration::from_secs(5));
    laptop.told(|t| t.hangs = false);
    ask(w.p("carol"), "d", &codes[1]).is_let_in(&laptop).await;
    ask(w.p("bob"), "phone", &codes[0]).is_let_in(&laptop).await;
    assert!(began.elapsed() < Duration::from_secs(6));

    // What the host refuses for good, and took in nothing of, leaves the code to another.
    let no = Refused {
        reason: Reason::new(AskOwner, 9),
        why: "a fork".into(),
        retry_after_ms: None,
    };
    laptop.told(|t| t.refuses = Some(no.clone()));
    ask(w.p("dave"), "d", &codes[2])
        .is_told(&laptop, CONFLICT)
        .await;
    assert_eq!(waiting(&laptop, &codes[2]), Some(no));
    laptop.told(|t| t.refuses = None);
    let erin = ask(w.p("erin"), "d", &codes[2]);
    // A disk that fails: nothing is said to be done.
    laptop.fail_sync(true);
    erin.is_told(&laptop, LATER).await;
    assert!(laptop.kept.keyring.held(&w.ns("erin")).is_none());
    let r = laptop.joins.close_code(&codes[2].id).await;
    assert_reason(r, FixLocal, 160);
    assert_eq!(state(&laptop, &codes[2]), CodeState::Open);
    // It is trusted again once it was opened anew.
    let laptop = laptop.restart().await;
    erin.is_let_in(&laptop).await;
}

/// Run `a` up to its `k`-th stop, then `b` beside it. Whether `a` had ended by then.
pub(crate) async fn beside<A, B>(
    k: usize,
    a: impl Future<Output = A>,
    b: impl Future<Output = B>,
) -> (A, B, bool) {
    let mut a = pin!(a);
    let mut early = None;
    for _ in 0..k {
        if let Poll::Ready(x) = poll_fn(|cx| Poll::Ready(a.as_mut().poll(cx))).await {
            early = Some(x);
            break;
        }
        tokio::task::yield_now().await;
    }
    match early {
        Some(x) => (x, b.await, true),
        None => {
            let (x, y) = tokio::join!(a, b);
            (x, y, false)
        }
    }
}

#[tokio::test(start_paused = true)]
async fn ji11_closing_never_strands_somebody() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    laptop.told(|t| t.yields = true);
    let mut ends = [0; 2];
    for (k, close_first) in (0..).flat_map(|k| [(k, true), (k, false)]) {
        let p = laptop.plain(&format!("c{k}{close_first}"), &[]).await;
        let code = laptop.joins.invite(&p, Offer::default()).await.unwrap();
        let asked = ask(w.p("bob"), "phone", &code);
        let close = laptop.joins.close_code(&code.id);
        let (got, closed, through) = if close_first {
            let (closed, got, _) = beside(k, close, asked.to(&laptop)).await;
            (got, closed, false)
        } else {
            beside(k, asked.to(&laptop), close).await
        };
        closed.unwrap();
        let member = laptop.writers(&p).await == [n("/bob")];
        match state(&laptop, &code) {
            CodeState::Closed => {
                assert!(!member, "{k}: a member whose code says closed");
                assert_eq!(got, Some(Answer::No(CLOSED)));
                ends[0] += 1;
            }
            CodeState::Used { .. } => {
                assert!(member, "{k}");
                assert!(matches!(got, Some(Answer::In { .. })), "{got:?}");
                ends[1] += 1;
            }
            other => panic!("{k}: {other:?}"),
        }
        if through {
            assert!(k > 3, "stopped only {k} times");
            break;
        }
    }
    assert!(ends[0] > 0 && ends[1] > 0, "{ends:?}");
}

/// The first is given up on, and may still be taken in; the other comes after it.
#[tokio::test(start_paused = true)]
async fn ji11_two_names_one_under_the_other_one_given_up_on() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let under = Person::named("/erin/member", &["member/d"]).await;
    let mut codes = Vec::new();
    for _ in 0..2 {
        codes.push(laptop.joins.invite(&p, Offer::default()).await.unwrap());
    }
    laptop.told(|t| t.hangs = true);
    ask(w.p("erin"), "d", &codes[0])
        .is_told(&laptop, LATER)
        .await;
    laptop.told(|t| t.hangs = false);
    let other = ask(&under, "d", &codes[1]);
    other.is_told(&laptop, CONFLICT).await;
    // Her claim says so after a restart as well.
    let laptop = laptop.restart().await;
    other.is_told(&laptop, CONFLICT).await;
    ask(w.p("erin"), "d", &codes[0]).is_let_in(&laptop).await;

    // The same for an inviter who was to be taken in.
    let erin = w.device("erin", "d").await;
    let hers = erin.plain("notes", &[]).await;
    let made = erin.joins.invite(&hers, Offer::default()).await.unwrap();
    let phone = w.device("bob", "phone").await;
    let own = phone.plain("notes", &[]).await;
    phone.told(|t| t.hangs = true);
    assert_reason(phone.joins.join(&made.text).await, RetryLater, 163);
    phone.told(|t| t.hangs = false);
    let code = phone.joins.invite(&own, Offer::default()).await.unwrap();
    ask(&under, "d", &code).is_told(&phone, CONFLICT).await;
}

#[tokio::test(start_paused = true)]
async fn ji11_two_names_one_under_the_other_at_the_same_moment() {
    for k in 0..12 {
        let w = World::new().await;
        let laptop = w.device("alice", "laptop").await;
        laptop.told(|t| t.yields = true);
        let p = laptop.plain("c", &[]).await;
        let codes = [
            laptop.joins.invite(&p, Offer::default()).await.unwrap(),
            laptop.joins.invite(&p, Offer::default()).await.unwrap(),
        ];
        let under = Person::named("/erin/member", &["member/d"]).await;
        let (above, below) = (
            ask(w.p("erin"), "d", &codes[0]),
            ask(&under, "d", &codes[1]),
        );
        let (one, two, _) = beside(k, above.to(&laptop), below.to(&laptop)).await;
        let refused = |a: &Option<Answer>| *a == Some(Answer::No(CONFLICT));
        let taken = |a: &Option<Answer>| matches!(a, Some(Answer::In { .. }));
        assert!(
            taken(&one) && refused(&two) || refused(&one) && taken(&two),
            "{k}: {one:?} {two:?}"
        );
        assert_eq!(laptop.told(|t| t.adopted.len()), 1);
    }
}

/// Over the network: the answer comes back over the link, signed by the laptop, and a miss is
/// a Nack.
#[tokio::test(start_paused = true)]
async fn ji_an_ask_over_the_network() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let code = laptop.joins.invite(&p, read()).await.unwrap();
    let phone = w.device("bob", "phone").await;
    let asked = ask(w.p("bob"), "phone", &code);
    crate::Host::reach(&*phone.host, &laptop.name(), None, Duration::from_secs(1))
        .await
        .unwrap();
    let app = &phone.joins.inner.parts.app;
    let mut consumer = ndn_app::Consumer::new(app.connection());
    let lifetime = Duration::from_secs(4);
    let data = consumer.fetch_wire(asked.ask.raw().clone(), lifetime).await;
    let data = data.unwrap();
    let sealed = decode_answer(data.content().unwrap()).unwrap();
    let plain = asked.keys.open_answer(&sealed, &asked.ask.name).unwrap();
    let Answer::In {
        role, credentials, ..
    } = Answer::decode(plain).unwrap()
    else {
        panic!("not let in");
    };
    assert_eq!(role, Role::Read);
    assert_eq!(laptop.writers(&p).await, [] as [Name; 0]);
    assert_eq!(laptop.readers(&p).await, [n("/bob")]);
    let alice = Opened::open(&credentials, &[]).await.unwrap();
    let by = alice.signer(&data).await.unwrap();
    assert_eq!(by.digest, laptop.kept.key.digest());

    let miss = asking(&laptop.name(), Bytes::from_static(b"x"));
    let r = consumer.fetch_wire(miss.raw().clone(), lifetime).await;
    assert!(matches!(r, Err(ndn_app::AppError::Nacked { .. })), "{r:?}");
}
