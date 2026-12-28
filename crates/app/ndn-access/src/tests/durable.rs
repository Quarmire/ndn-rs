//! What a call that signs says stands is on the disk by then, and nobody sees it before: on a
//! disk that loses what was not synced.

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;

use ndn_object::{VersionName, envelope};
use ndn_packet::Name;
use ndn_policy::{PolicyBody, PolicyId, Verdict};
use ndn_refusal::{NextStep, Refused};
use ndn_signer::StreamLedger as _;
use ndn_sync::test_kit::{Disk, Life};

use super::admit::{the_list, writer};
use super::lists::nothing_of;
use super::world::*;
use crate::{From, ListName};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Act {
    Create,
    Change,
    Put,
    CreateList,
    ChangeList,
    Admit,
    AdmitPlain,
    LetGo,
    Wrap,
}

const ACTS: [Act; 9] = [
    Act::Create,
    Act::Change,
    Act::Put,
    Act::CreateList,
    Act::ChangeList,
    Act::Admit,
    Act::AdmitPlain,
    Act::LetGo,
    Act::Wrap,
];

struct Scene {
    w: World,
    disks: [Arc<Disk>; 2],
    life: Arc<Life>,
    d: Dev,
    p: PolicyId,
    pv: VersionName,
}

impl Scene {
    /// Alice's laptop with a collection as `act` needs it, all of it durable.
    async fn new(act: Act) -> Scene {
        let w = World::new().await;
        let disks = [Arc::default(), Arc::default()];
        let life = Arc::<Life>::default();
        let d = w.device_on_disks("alice", "laptop", &disks, &life).await;
        for person in ["bob", "carol"] {
            d.fetched_fresh(&w.ns(person));
        }
        let (p, mut pv) = d.create("photos", &[]).await;
        if !matches!(
            act,
            Act::Create | Act::Change | Act::Put | Act::CreateList | Act::AdmitPlain
        ) {
            // Carol's packet is still to be made.
            d.spec.stops.hide(Some(w.ns("carol")));
            let one = readers(&w.all(&["carol"]));
            pv = (d.access.create_list(&p, one).await.unwrap()).policy;
            d.spec.stops.hide(None);
            d.put_sealed(&pv, b"a value").await;
        }
        d.policy.refresh().await.unwrap();
        d.spec.sync();
        Scene {
            w,
            disks,
            life,
            d,
            p,
            pv,
        }
    }

    /// What `act` says stands: the policy version it signed, or the one there was.
    async fn act(&self, act: Act) -> Result<VersionName, Refused> {
        let (d, w, p) = (&self.d, &self.w, &self.p);
        let access = &d.access;
        let bob = w.ns("bob");
        Ok(match act {
            Act::Create => {
                let o = oid(d.person(), "another");
                let claim = d.claim(&o.pid()).await;
                let body = PolicyBody {
                    scope: vec![Name::root()],
                    ..PolicyBody::default()
                };
                let p = d.policy.create(&claim, o, body).await?;
                let heads = d.policy.policy_heads(&p).await?;
                heads
                    .first()
                    .cloned()
                    .ok_or_else(|| crate::refusal::local("no head"))?
            }
            Act::Change => {
                let (_, mut body) = d.policy.merge_base(p).await?;
                body.writers = vec![bob];
                let claim = d.claim(&p.pid).await;
                d.policy.change(&claim, p, body).await?
            }
            Act::Put => {
                let value = ndn_object::Value::Plain(bytes::Bytes::from_static(b"x"));
                let o = oid(d.person(), "note");
                d.put(&self.pv, Some(o), Vec::new(), value).await?;
                d.policy.refresh().await?;
                self.pv.clone()
            }
            Act::CreateList => {
                let two = readers(&w.all(&["bob", "carol"]));
                access.create_list(p, two).await?.policy
            }
            Act::ChangeList => {
                let two = readers_from(&w.all(&["bob", "carol"]), From::History);
                access.change_list(p, two).await?.policy
            }
            Act::Admit | Act::AdmitPlain => access.admit(p, &writer(&bob)).await?.policy,
            Act::LetGo => {
                let carol = w.ns("carol");
                let r = access.let_go(p, &carol, nothing_of(p), &[]).await?;
                r.policy().clone()
            }
            Act::Wrap => access.wrap_pending(p).await?.policy,
        })
    }

    /// Every version this device ever wrote, by its key's position.
    fn positions(&self) -> BTreeMap<(Name, u16, u64), Name> {
        let store = self.d.objects.store();
        let mut out = BTreeMap::new();
        for (full, wire) in self.disks[0].under(&self.p.owner) {
            if !is_version(&full) || !store.held(&bare(&full)).contains(&full) {
                continue;
            }
            let env = envelope(&wire).unwrap();
            let pid = match &env.policy {
                Some(pv) => VersionName::parse(pv.clone()).unwrap().pid(),
                None => env.name.pid(),
            };
            out.insert((pid, env.lane, env.seq), bare(&full));
        }
        out
    }
}

/// Run `f`, and `meanwhile` beside it; `check` after every step of either.
async fn watched<T>(
    f: impl Future<Output = T>,
    meanwhile: impl Future<Output = ()>,
    mut check: impl FnMut(),
) -> T {
    let (mut f, mut beside) = (pin!(f), pin!(meanwhile));
    let mut going = true;
    poll_fn(|cx| {
        let r = f.as_mut().poll(cx);
        check();
        if r.is_pending() && going {
            going = beside.as_mut().poll(cx).is_pending();
            check();
        }
        r
    })
    .await
}

/// The policy versions, lists and key packets a power loss would take back, but for data, which
/// this device alone hears of until a notice names it.
fn at_risk(s: &Scene) -> Vec<VersionName> {
    let unsynced = s.disks[0].unsynced();
    (unsynced.iter().filter(|n| is_version(n)))
        .map(|full| VersionName::parse(bare(full)).unwrap())
        .filter(|v| v.keyword() != b"obj")
        .collect()
}

/// Such a version is one the disk keeps once the policy knows it, at every step of every call
/// that signs, also while the host refreshes beside it: so no feed tells of it, no head is it
/// and no notice names it sooner.
#[tokio::test]
async fn nobody_sees_what_is_not_on_the_disk_yet() {
    for act in ACTS {
        let s = Scene::new(act).await;
        s.d.spec.stops.set(true);
        let mut before = s.d.policy.changes();
        before.mark_unchanged();
        let refresh = async {
            loop {
                s.d.policy.refresh().await.unwrap();
                tokio::task::yield_now().await;
            }
        };
        let mut steps = 0;
        let check = || {
            steps += 1;
            for v in at_risk(&s) {
                assert!(!s.d.policy.known(&v), "{act:?}, step {steps}: {v:?}");
            }
        };
        watched(s.act(act), refresh, check).await.unwrap();
        assert!(before.has_changed().unwrap(), "{act:?} is told");
        assert_eq!(at_risk(&s), Vec::new(), "{act:?}");
    }
}

/// After a power loss at any write of a call, and right after it answered: what it said stands,
/// the policy names a list that is there with its packets, and what is signed from then on
/// takes no position used before.
#[tokio::test]
async fn a_power_loss_at_any_write_takes_back_nothing_said() {
    for act in ACTS {
        for k in 0.. {
            let mut s = Scene::new(act).await;
            s.life.die_after(k);
            let syncs = s.life.syncs();
            let said = s.act(act).await;
            let alive = !s.life.is_dead();
            // The ledger's for a new claim and for new positions; one for all that was signed;
            // one more for the history.
            let history = matches!(act, Act::ChangeList | Act::Admit | Act::Wrap);
            let syncs = s.life.syncs() - syncs;
            assert!(syncs <= 3 + u64::from(history), "{act:?}: {syncs} syncs");
            let written = s.positions();
            let life = Arc::<Life>::default();
            s.d = s.d.after_power_loss(&s.disks, &life).await;
            s.life = life;
            let d = &s.d;
            for person in ["bob", "carol"] {
                d.fetched_fresh(&s.w.ns(person));
            }
            if alive {
                let v = said.unwrap();
                let judged = d.policy.judge(&v).await;
                assert_eq!(judged, Verdict::Valid, "{act:?}: said and gone");
                match act {
                    Act::Create => {}
                    Act::Put => {}
                    Act::Change | Act::AdmitPlain => {
                        let m = d.policy.members(&s.p).await.unwrap();
                        assert!(m.writers.contains(&s.w.ns("bob")), "{act:?}");
                    }
                    _ => {
                        let (a, of) = the_list(d, &s.p).await;
                        assert_eq!(of.contains(&s.w.ns("carol")), act != Act::LetGo);
                        assert_eq!(packets(d, &a).len(), of.len() + 1, "{act:?}");
                    }
                }
            }
            for a in d.acls(&s.p).await.into_iter().flatten() {
                let l = ListName::parse(&a).unwrap();
                assert!(!d.versions(&l.prefix()).is_empty());
                reader_list(d, &a).await;
            }
            d.refresh().await;
            // Again, or the first time: the same thing stands in the end, at new positions.
            let again = s.act(act).await;
            if act != Act::Create && act != Act::CreateList {
                again.unwrap();
            }
            for (at, v) in s.positions() {
                let was = written.get(&at);
                assert!(
                    was.is_none_or(|w| *w == v),
                    "{act:?}, killed at {k}: {at:?} was {was:?}, is {v}"
                );
            }
            if alive {
                assert!(k > 2 || act == Act::Put, "{act:?} wrote only {k} times");
                break;
            }
        }
    }
}

/// What the calls take on a real disk: median and 99th percentile over 200 collections.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement; run in release: cargo test --release -p ndn-access --lib -- --ignored --nocapture what_the_calls_take"]
async fn what_the_calls_take() {
    use std::time::{Duration, Instant};
    let w = World::new().await;
    let dir = tempfile::tempdir().unwrap();
    let open = |which: &str| -> Arc<dyn ndn_sync::DataStore> {
        Arc::new(ndn_sync::BackendStore::open_fjall(dir.path().join(which)).unwrap())
    };
    let ds = [open("objects"), open("records")];
    let d = w.device_in("alice", "laptop", ds).await;
    let bob = w.ns("bob");
    let mut took: Vec<(&str, Vec<Duration>)> = Vec::new();
    let mut note = |what: &'static str, since: Instant| {
        let t = since.elapsed();
        match took.iter_mut().find(|(w, _)| *w == what) {
            Some((_, v)) => v.push(t),
            None => took.push((what, vec![t])),
        }
    };
    for i in 0..200 {
        let t = Instant::now();
        let (p, _) = d.create(&format!("plain{i}"), &[]).await;
        note("create, and a claim", t);
        let t = Instant::now();
        d.access.admit(&p, &writer(&bob)).await.unwrap();
        note("admit, no list, and a claim", t);
        let t = Instant::now();
        let r = d.access.let_go(&p, &bob, nothing_of(&p), &[]).await;
        note("let_go, no list", t);
        r.unwrap();

        let (p, _) = d.create(&format!("sealed{i}"), &[]).await;
        let t = Instant::now();
        let c = d.access.create_list(&p, Vec::new()).await.unwrap();
        note("create_list, and a claim", t);
        let t = Instant::now();
        d.put_sealed(&c.policy, b"a value").await;
        note("seal and put", t);
        d.policy.refresh().await.unwrap();
        let t = Instant::now();
        let a = d.access.admit(&p, &writer(&bob)).await.unwrap();
        note("admit, with history", t);
        assert!(a.pending.is_empty());
        let t = Instant::now();
        let r = d.access.let_go(&p, &bob, nothing_of(&p), &[]).await;
        note("let_go", t);
        r.unwrap();
    }
    for (what, mut v) in took {
        v.sort();
        let ms = |i: usize| v[i].as_secs_f64() * 1e3;
        println!("| {what} | {:.2} | {:.2} |", ms(100), ms(197));
    }
}

/// A disk that syncs no more: the call is refused, and nobody sees what it signed.
#[tokio::test]
async fn a_sync_that_fails_is_a_refusal() {
    for act in [Act::Create, Act::Change] {
        let s = Scene::new(act).await;
        let heads = s.d.policy.policy_heads(&s.p).await.unwrap();
        // Claimed and with positions to give: the ledger syncs nothing for this call.
        for pid in [&s.p.pid, &oid(s.d.person(), "another").pid()] {
            let claim = s.d.claim(pid).await;
            (s.d.objects.ledger().reserve(&claim, 1).await).unwrap();
        }
        s.life.fail_sync(true);
        let e = s.act(act).await.expect_err("not durable");
        assert_eq!(e.reason.next(), NextStep::FixLocal, "{act:?}: {e:?}");
        assert_eq!(s.d.policy.policy_heads(&s.p).await.unwrap(), heads);
        let signed = at_risk(&s);
        assert!(!signed.is_empty());
        for v in signed {
            assert!(!s.d.policy.known(&v), "{act:?}: {v:?}");
        }
    }
}
