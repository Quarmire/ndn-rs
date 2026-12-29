//! The client library over a real service, for programs with the person's login and for apps in
//! sandboxes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures::{FutureExt, StreamExt};
use ndn_data_client::wire::{self, Ask, Load, Secret};
use ndn_data_client::{
    Cause, Collection, Connecting, Data, Got, Items, LetGo, LiveParts, Mode, News, Notice, Offer,
    Options, Role, Select, Session, Sharing, Socket,
};
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_signer::BoxFuture;
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;

use super::is;
use super::world::{Dev, Kept, World, clock, until};
use crate::apps::Caller;
use crate::budget::Of;
use crate::{Agent, Alert, App, AppId, Ended, KeepSyncing, Right, What};

const MIB: usize = 1 << 20;
const EVERYBODY: &[&str] = &["alice", "bob", "carol"];

/// The device a program runs on, whose service may end and be started again.
struct Host {
    kept: Kept,
    dev: Mutex<Option<Arc<Dev>>>,
    /// The connections made.
    connects: AtomicU64,
    /// The service is killed once so many records passed, in either direction; and whether it was.
    kills: Mutex<Option<u64>>,
    killed: AtomicBool,
    passed: AtomicU64,
}

impl Host {
    fn new(dev: Dev) -> Arc<Host> {
        Arc::new(Host {
            kept: dev.kept.clone(),
            dev: Mutex::new(Some(Arc::new(dev))),
            connects: AtomicU64::new(0),
            kills: Mutex::default(),
            killed: AtomicBool::new(false),
            passed: AtomicU64::new(0),
        })
    }

    fn dev(&self) -> Arc<Dev> {
        self.dev.lock().clone().expect("it runs")
    }

    /// The service's program is killed; the next connection starts it again.
    async fn dies(&self) {
        let dev = self.dev.lock().take();
        if let Some(dev) = dev {
            dev.life.die_after(0);
            let _ = dev.service.close().await;
        }
    }

    async fn runs(&self) -> Arc<Dev> {
        let runs = self.dev.lock().clone();
        if let Some(dev) = runs.filter(|d| d.service.ended().now_or_never().is_none()) {
            return dev;
        }
        let dev = Arc::new(self.kept.open().await.unwrap());
        *self.dev.lock() = Some(Arc::clone(&dev));
        dev
    }
}

/// How a program of the case reaches the service of its host.
struct Here {
    host: Arc<Host>,
    id: AppId,
    refuses: Option<Refused>,
}

impl Here {
    fn new(host: &Arc<Host>, id: AppId) -> Here {
        Here {
            host: Arc::clone(host),
            id,
            refuses: None,
        }
    }

    fn pass(&self) -> [u8; 16] {
        let nth = self.host.connects.fetch_add(1, Ordering::SeqCst);
        let mut pass = [77; 16];
        pass[..8].copy_from_slice(&nth.to_be_bytes());
        let app = App {
            pid: std::process::id(),
            id: self.id.clone(),
        };
        self.host.kept.agent().passes.lock().insert(pass, app);
        pass
    }
}

impl Session for Here {
    fn connect(&self) -> Connecting<'_> {
        Box::pin(async move {
            let dev = self.host.runs().await;
            let pass = self.pass();
            let (ours, theirs) = UnixStream::pair().unwrap();
            dev.service.accept(theirs);
            let kills = self.host.kills.lock().take();
            let socket: Box<dyn Socket> = match kills {
                None => Box::new(ours),
                Some(after) => Box::new(killed_after(Arc::clone(&self.host), ours, after)),
            };
            Ok((socket, pass))
        })
    }
    fn live(&self) -> BoxFuture<'_, Result<LiveParts, Refused>> {
        assert_eq!(self.id, AppId::Regular, "an app in a sandbox signs nothing");
        Box::pin(async move {
            let agent = self.host.kept.agent();
            match &self.refuses {
                Some(e) => Err(e.clone()),
                None => Ok((agent.connection().await?, agent.signer())),
            }
        })
    }
    fn clock(&self) -> fn() -> u64 {
        clock
    }
}

/// `real`, whose service is killed once `after` records went over it.
fn killed_after(host: Arc<Host>, real: UnixStream, after: u64) -> tokio::io::DuplexStream {
    let (ours, middle) = tokio::io::duplex(1 << 20);
    let (mut a, mut b) = (tokio::io::split(middle), tokio::io::split(real));
    tokio::spawn(async move {
        for passed in 0.. {
            host.passed.store(passed, Ordering::SeqCst);
            if passed == after {
                host.killed.store(true, Ordering::SeqCst);
                host.dies().await;
                return;
            }
            let (record, up) = tokio::select! {
                r = wire::read_record(&mut a.0, wire::RECORD_MAX) => (r, true),
                r = wire::read_record(&mut b.0, wire::RECORD_MAX) => (r, false),
            };
            let Ok(Some(r)) = record else { return };
            let r = wire::record(r.typ, r.request, &r.body);
            let done = match up {
                true => b.1.write_all(&r).await,
                false => a.1.write_all(&r).await,
            };
            if done.is_err() {
                return;
            }
        }
    });
    ours
}

async fn opened(host: &Arc<Host>, id: AppId) -> Data {
    let here = Here::new(host, id);
    let of = Options::new("case");
    Data::open(Arc::new(here), of).await.unwrap()
}

async fn program(host: &Arc<Host>) -> Data {
    opened(host, AppId::Regular).await
}

async fn sandboxed(host: &Arc<Host>, id: &str) -> Data {
    opened(host, AppId::Restricted(id.into())).await
}

/// The person allows `app` this in the collection `name`, and nothing else.
async fn allow(host: &Host, app: &str, right: Option<Right>, name: &Name) {
    let rights = right.map(|r| (r, name.clone())).into_iter().collect();
    host.kept.agent().allow(app, |a| a.rights = rights).await;
    // The event is taken in.
    tokio::time::sleep(Duration::from_millis(20)).await;
}

fn n(path: &str) -> Name {
    path.parse().unwrap()
}

fn text(value: &str) -> Bytes {
    Bytes::copy_from_slice(value.as_bytes())
}

async fn put(c: &Collection, path: &str, value: &str) -> VersionName {
    c.put(&n(path), text(value)).await.unwrap()
}

async fn read(c: &Collection, path: &str) -> Option<String> {
    let kept = c.read(&n(path)).await.unwrap()?;
    Some(String::from_utf8(kept.value.unwrap().to_vec()).unwrap())
}

async fn next(items: &mut Items) -> Result<Got, Notice> {
    let next = tokio::time::timeout(Duration::from_secs(60), items.next()).await;
    next.expect("nothing comes").expect("it is over")
}

/// The next thing that is kept: its path and its value.
async fn next_kept(items: &mut Items) -> (String, Option<Bytes>) {
    match next(items).await {
        Ok(Got::Kept(k)) => (k.path.to_string(), k.value),
        other => panic!("{other:?}"),
    }
}

/// The next message.
async fn next_live(items: &mut Items) -> Bytes {
    loop {
        match next(items).await {
            Ok(Got::Live(m)) => return m.bytes,
            Ok(Got::Kept(_)) => {}
            other => panic!("{other:?}"),
        }
    }
}

async fn alice(w: &World) -> Arc<Host> {
    Host::new(w.device("alice", "admin/laptop", EVERYBODY).await)
}

/// A program of the person's, one in a sandbox, and the service's own have all of it: make,
/// save, read, remove, stream, and who is in.
#[tokio::test(start_paused = true)]
async fn the_library_does_all_of_it_for_every_kind_of_program() {
    let w = World::new().await;
    let host = alice(&w).await;
    let within = host.dev().service.data(Options::default()).await.unwrap();
    let all = [
        program(&host).await,
        sandboxed(&host, "org.one").await,
        within,
    ];
    for data in all {
        assert_eq!(data.me(), w.ns("alice"));
        for sharing in [Sharing::Private, Sharing::Shared, Sharing::Public] {
            let c = data.create(sharing).await.unwrap();
            assert_eq!(c.sharing(), sharing);
            assert!(data.collections().await.unwrap().contains(c.name()));
            let same = data.open_collection(c.name()).await.unwrap();
            assert_eq!((same.name(), same.sharing()), (c.name(), sharing));
            assert_eq!(c.read(&n("/a")).await.unwrap(), None);
            let e = c.put(&n("/a"), Bytes::new()).await.unwrap_err();
            assert!(is(&e, NextStep::FixRequest, 204), "{e}");
            let one = put(&c, "/a", "one").await;
            let kept = c.read(&n("/a")).await.unwrap().unwrap();
            assert_eq!(kept.version.as_ref(), Some(&one));
            assert_eq!((kept.by, kept.heads.len()), (w.ns("alice"), 1));
            assert_eq!(c.value(&one).await.unwrap(), "one");
            let long = "l".repeat(3 * MIB / 2);
            put(&c, "/long", &long).await;

            let mut items = c.get(Select::Prefix(Name::root())).await.unwrap();
            assert_eq!(
                next_kept(&mut items).await,
                ("/a".into(), Some(text("one")))
            );
            let (path, value) = next_kept(&mut items).await;
            assert_eq!((&*path, value.unwrap().len()), ("/long", long.len()));
            for mode in [Mode::Latest, Mode::Reliable, Mode::Window(4)] {
                c.emit(&n("/b"), text("hi"), mode).await.unwrap();
                assert_eq!(next_live(&mut items).await, "hi");
            }
            let large = Bytes::from(vec![7; 2 * MIB]);
            c.emit(&n("/b"), large.clone(), Mode::Reliable)
                .await
                .unwrap();
            assert_eq!(next_live(&mut items).await, large);
            c.remove(&n("/a")).await.unwrap();
            assert_eq!(
                next_kept(&mut items).await,
                ("/a".into(), Some(Bytes::new()))
            );
            assert_eq!(read(&c, "/a").await, None);
            c.remove(&n("/a")).await.unwrap();
            let members = c.members().await.unwrap();
            assert_eq!(members.owner, w.ns("alice"));
            assert!(members.settled);
            assert_eq!(c.split().await.unwrap(), None);
        }
        assert!(data.open_collection(&n("/alice/notes")).await.is_err());
        let c = data.create(Sharing::Shared).await.unwrap();
        let other = data.create(Sharing::Shared).await.unwrap();
        let code = c.invite(Offer::default()).await.unwrap();
        assert_eq!(c.codes().await.unwrap()[0].id, code.id);
        assert!(other.codes().await.unwrap().is_empty());
        let e = other.close_code(code.id).await.unwrap_err();
        assert!(is(&e, NextStep::FixRequest, 206), "{e}");
        c.close_code(code.id).await.unwrap();

        let e = data.close().await.unwrap_err();
        assert!(is(&e, NextStep::FixRequest, 194), "{e}");
        // The collections go on without it.
        put(&c, "/a", "x").await;
    }
}

/// What two people do in one collection, each by a program of their own.
#[tokio::test(start_paused = true)]
async fn two_people_share_a_collection_and_one_is_let_go() {
    let w = World::new().await;
    let _online = (w.publishes("alice").await, w.publishes("bob").await);
    let hers = alice(&w).await;
    let his = Host::new(w.device("bob", "member/phone", EVERYBODY).await);
    let (hers, his) = (program(&hers).await, sandboxed(&his, "org.notes").await);
    let c = hers.create(Sharing::Shared).await.unwrap();
    let code = c.invite(Offer::default()).await.unwrap();
    let joined = his.join(&code.text).await.unwrap();
    assert_eq!(
        (joined.name(), joined.sharing()),
        (c.name(), Sharing::Shared)
    );
    until(60, async || {
        joined.put(&n("/b"), text("of bob")).await.is_ok()
    })
    .await;
    until(60, async || read(&c, "/b").await.is_some()).await;
    let (mut a, mut b) = (
        c.get(Select::Path(n("/l"))).await.unwrap(),
        joined.get(Select::Path(n("/l"))).await.unwrap(),
    );
    until(60, async || {
        joined
            .emit(&n("/l"), text("from bob"), Mode::Reliable)
            .await
            .unwrap();
        c.emit(&n("/l"), text("from alice"), Mode::Reliable)
            .await
            .unwrap();
        let hears = async |of: &mut Items, what: &str| {
            let one = async {
                loop {
                    if let Some(Ok(Got::Live(m))) = of.next().await
                        && m.bytes == what
                    {
                        return;
                    }
                }
            };
            (tokio::time::timeout(Duration::from_secs(1), one).await).is_ok()
        };
        hears(&mut a, "from bob").await && hears(&mut b, "from alice").await
    })
    .await;

    let members = c.members().await.unwrap();
    assert!(members.writers.contains(&w.ns("bob")));
    let gone = match c.let_go(&w.ns("bob"), None).await.unwrap() {
        LetGo::WouldLose { lost, .. } => c.let_go(&w.ns("bob"), Some(lost)).await.unwrap(),
        done => done,
    };
    assert_eq!(gone, LetGo::Done);
    let ends = async {
        loop {
            match b.next().await {
                Some(Err(Notice::KeptEnded {
                    cause: Cause::NotAllowed,
                    why,
                })) => return why,
                Some(_) => {}
                None => panic!("it doesn't say why"),
            }
        }
    };
    let why = tokio::time::timeout(Duration::from_secs(120), ends).await;
    assert!(is(&why.unwrap(), NextStep::AskOwner, 129));
    let e = joined.let_go(&w.ns("alice"), None).await.unwrap_err();
    assert!(is(&e, NextStep::AskOwner, 194), "{e}");

    // Let in again, he is let go once more, by who never asked who is in and by who did before.
    let all = [Role::Read, Role::Write].map(|role| [(role, true), (role, false)]);
    for (role, fresh) in all.concat() {
        let c = match fresh {
            true => hers.open_collection(c.name()).await.unwrap(),
            false => c.clone(),
        };
        let offer = Offer {
            role,
            readmit: Some(w.ns("bob")),
            ..Offer::default()
        };
        let code = c.invite(offer).await.unwrap();
        his.join(&code.text).await.unwrap();
        let other = hers.open_collection(c.name()).await.unwrap();
        let is_in = async || {
            let members = other.members().await.unwrap();
            [members.writers, members.readers]
                .concat()
                .contains(&w.ns("bob"))
        };
        assert!(is_in().await);
        if let LetGo::WouldLose { lost, .. } = c.let_go(&w.ns("bob"), None).await.unwrap() {
            let done = c.let_go(&w.ns("bob"), Some(lost)).await;
            assert_eq!(done.unwrap(), LetGo::Done);
        }
        assert!(!is_in().await, "{role:?} {fresh}");
    }
}

/// Speaks for a program that does with the records what the case makes it do.
struct Raw {
    socket: UnixStream,
    last: u32,
    /// Everything it was ever sent.
    heard: Vec<u8>,
}

impl Raw {
    async fn new(host: &Arc<Host>, id: AppId) -> Raw {
        let pass = Here::new(host, id).pass();
        let (mut socket, theirs) = UnixStream::pair().unwrap();
        host.runs().await.service.accept(theirs);
        let hello = wire::Hello {
            version: wire::VERSION,
            pass,
            label: "raw".into(),
        };
        let hello = wire::record(wire::HELLO, 0, &hello.encode());
        socket.write_all(&hello).await.unwrap();
        let mut raw = Raw {
            socket,
            last: 0,
            heard: Vec::new(),
        };
        assert_eq!(raw.next().await.unwrap().typ, wire::WELCOME);
        raw
    }

    async fn next(&mut self) -> Option<wire::Record> {
        let next = wire::read_record(&mut self.socket, wire::RECORD_MAX);
        let record = next.await.ok()??;
        self.heard.extend_from_slice(&record.body);
        Some(record)
    }

    async fn sends(&mut self, ask: &Ask) -> u32 {
        self.last += 1;
        let (typ, body) = ask.encode();
        let record = wire::record(typ, self.last, &body);
        // It may be closed already.
        let _ = self.socket.write_all(&record).await;
        self.last
    }

    /// The answer to `ask`, whose octets come with it.
    async fn asks(&mut self, ask: &Ask) -> Result<Bytes, Refused> {
        let request = self.sends(ask).await;
        loop {
            let r = self.next().await.expect("it answers");
            match r.typ {
                wire::DONE if r.request == request => match Load::decode(&r.body).unwrap() {
                    Load::Whole(octets) => return Ok(octets),
                    Load::InParts(_) => return Ok(Bytes::new()),
                },
                wire::REFUSED if r.request == request => {
                    return Err(wire::decode_refused(&r.body).unwrap());
                }
                _ => {}
            }
        }
    }
}

/// Every request that names a collection, and what an app needs for it.
fn requests(p: &PolicyId, v: &VersionName) -> Vec<(Right, Ask)> {
    let (of, path) = (p.clone(), n("/a"));
    let reads = |ask| (Right::Read, ask);
    let owns = |ask| (Right::Own, ask);
    vec![
        reads(Ask::Open(of.clone())),
        reads(Ask::Read {
            of: of.clone(),
            path: path.clone(),
        }),
        reads(Ask::Value {
            of: of.clone(),
            version: v.clone(),
            fetch: true,
        }),
        reads(Ask::Members(of.clone())),
        reads(Ask::Get {
            of: of.clone(),
            what: Select::Path(path.clone()),
        }),
        (
            Right::Write,
            Ask::Put {
                of: of.clone(),
                path: path.clone(),
                id: [5; 16],
                again: false,
                value: Load::Whole(text("x")),
            },
        ),
        (
            Right::Write,
            Ask::Emit {
                of: of.clone(),
                path,
                mode: Mode::Latest,
                message: Load::Whole(text("x")),
            },
        ),
        owns(Ask::Invite {
            of: of.clone(),
            offer: Offer::default(),
        }),
        owns(Ask::Codes(of.clone())),
        owns(Ask::CloseCode {
            of: of.clone(),
            id: [1; 16],
        }),
        owns(Ask::Split(of.clone())),
        owns(Ask::Leave(of.clone())),
        owns(Ask::Settle {
            of: of.clone(),
            people: Vec::new(),
        }),
        owns(Ask::LetGo {
            of,
            person: n("/nobody"),
            seen: None,
            agreed: None,
        }),
    ]
}

/// cl4: an app does what its right to the collection of exactly that name gives, and nothing of
/// any other collection is in whatever it is sent; one it may not use reads as one that isn't
/// there.
#[tokio::test(start_paused = true)]
async fn cl4_an_app_does_what_it_may_and_hears_of_nothing_else() {
    let w = World::new().await;
    let host = alice(&w).await;
    let own = program(&host).await;
    let (c, secret) = (
        own.create(Sharing::Shared).await.unwrap(),
        own.create(Sharing::Private).await.unwrap(),
    );
    let v = put(&c, "/a", "one").await;
    let hidden = put(&secret, "/deeply-hidden", "a-secret-value").await;
    secret.remove(&n("/other-hidden")).await.unwrap();
    let id = |c: &Collection| PolicyId::of_prefix(c.name()).unwrap();
    let (p, s) = (id(&c), id(&secret));
    let nowhere = PolicyId {
        owner: w.ns("alice"),
        pid: Name::root().append([200; 16]),
    };
    let not_allowed = |e: &Refused| is(e, NextStep::FixLocal, 199);
    let app = AppId::Restricted("org.one".into());
    let rights = [
        None,
        Some(Right::Read),
        Some(Right::Write),
        Some(Right::Own),
    ];
    for has in rights {
        allow(&host, "org.one", has, c.name()).await;
        let mut raw = Raw::new(&host, app.clone()).await;
        for (needs, ask) in requests(&p, &v) {
            let got = raw.asks(&ask).await;
            let refused = matches!(&got, Err(e) if not_allowed(e));
            assert_eq!(refused, has < Some(needs), "{has:?} {ask:?}: {got:?}");
        }
        // Its own right gives nothing elsewhere, and what is there isn't told from what isn't.
        let mut words = Vec::new();
        for of in [&s, &nowhere] {
            let all = requests(of, &hidden).into_iter();
            let mut said = Vec::new();
            for (_, ask) in all {
                said.push(raw.asks(&ask).await.unwrap_err());
            }
            assert!(said.iter().all(not_allowed));
            words.push(said);
        }
        assert_eq!(words[0], words[1]);
        // A version of another collection, under the name of its own.
        if has.is_some() {
            let ask = |version: &VersionName| Ask::Value {
                of: p.clone(),
                version: version.clone(),
                fetch: true,
            };
            let e = raw.asks(&ask(&hidden)).await.unwrap_err();
            assert!(is(&e, NextStep::FixRequest, 196), "{e}");
            let makes = Ask::Create {
                root: [has.map_or(0, |r| r as u8); 16],
                sharing: Sharing::Shared,
            };
            raw.asks(&makes).await.unwrap();
        }
        let all = raw.asks(&Ask::Collections).await.unwrap();
        let all = wire::decode_collections(&all).unwrap();
        assert_eq!(all.contains(&p), has.is_some());
        assert!(!all.contains(&s));
        for ask in [
            Ask::KeepSyncing(Some(true)),
            Ask::Parties(p.clone()),
            Ask::MayRead(p.clone()),
            Ask::Objects {
                of: p.clone(),
                oids: None,
            },
            Ask::Together {
                of: p.clone(),
                oids: Vec::new(),
            },
            Ask::Authenticate {
                packet: Bytes::new(),
                carried: Vec::new(),
            },
        ] {
            let e = raw.asks(&ask).await.unwrap_err();
            assert!(is(&e, NextStep::FixLocal, 201), "{e}");
        }
        assert!(
            raw.asks(&Ask::Join(Secret("no code".into())))
                .await
                .is_err()
        );
        // Changes elsewhere, too.
        put(&secret, "/deeply-hidden", "a-secret-value").await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        raw.asks(&Ask::Collections).await.unwrap();
        let root = s.pid.components()[0].value.clone();
        let version = hidden.name().encode_to_tlv();
        for hidden in [
            &root[..],
            b"deeply-hidden",
            b"a-secret-value",
            b"other-hidden",
        ] {
            let heard = raw.heard.windows(hidden.len()).any(|w| w == hidden);
            assert!(!heard, "{has:?} {:?}", String::from_utf8_lossy(hidden));
        }
        // It named that version itself, and is told so.
        assert!(version.len() > 40);
    }

    // What the name only begins with, and the person's own devices' list.
    let owner = w.ns("alice");
    let word = p.prefix().components()[owner.len()].clone();
    let begins = owner.clone().append_component(word);
    let root = Name::from_components(s.prefix().components()[..begins.len() + 1].to_vec());
    let index = PolicyId {
        owner: owner.clone(),
        pid: Name::root()
            .append(ndn_object::ObjectRoot::derived(&owner, b"ndn-data/index/1").0)
            .append("private"),
    };
    let all = [&owner, &begins, &root, &index.prefix()].map(|n| (Right::Own, n.clone()));
    let agent = host.kept.agent();
    agent.allow("org.one", |a| a.rights = all.to_vec()).await;
    let mut raw = Raw::new(&host, app).await;
    for of in [&p, &s, &index] {
        for (_, ask) in requests(of, &hidden) {
            let e = raw.asks(&ask).await.unwrap_err();
            assert!(not_allowed(&e), "{ask:?}: {e}");
        }
    }
    let all = raw.asks(&Ask::Collections).await.unwrap();
    assert!(wire::decode_collections(&all).unwrap().is_empty());
    let mut raw = Raw::new(&host, AppId::Regular).await;
    for (_, ask) in requests(&index, &hidden) {
        let e = raw.asks(&ask).await.unwrap_err();
        assert_eq!(e.reason.next(), NextStep::FixRequest, "{ask:?}: {e}");
    }
    let wishes = agent.wishes.lock().clone();
    let of = |name: &Name| wishes.iter().filter(|w| w.1 == *name).count();
    assert_eq!((of(c.name()), of(secret.name())), (1, 1), "{wishes:?}");
    assert_eq!(wishes.len(), 2);
}

/// cl13: a program that has the person's login gets of a collection what is of it, whatever
/// else it names.
#[tokio::test(start_paused = true)]
async fn cl13_nothing_of_another_collection_is_given_by_a_name_of_this_one() {
    let w = World::new().await;
    let host = alice(&w).await;
    let own = program(&host).await;
    let (a, b) = (
        own.create(Sharing::Shared).await.unwrap(),
        own.create(Sharing::Public).await.unwrap(),
    );
    let of = PolicyId::of_prefix(a.name()).unwrap();
    let theirs = put(&b, "/b", "of b").await;
    let policy = b.members().await.unwrap().version;
    let policy = VersionName::parse(policy).unwrap();
    put(&a, "/a", "of a").await;
    let mut raw = Raw::new(&host, AppId::Regular).await;
    let unknown = n("/alice/x");
    for v in [&theirs, &policy] {
        let e = a.value(v).await.unwrap_err();
        assert!(is(&e, NextStep::FixRequest, 196), "{e}");
        let found = async |raw: &mut Raw, oid: Name| {
            let (of, oids) = (of.clone(), vec![oid]);
            let ask = Ask::Objects {
                of: of.clone(),
                oids: Some(oids.clone()),
            };
            let found = raw.asks(&ask).await.unwrap();
            let together = raw.asks(&Ask::Together { of, oids }).await.unwrap();
            (found, together)
        };
        let got = found(&mut raw, v.pid()).await;
        assert_eq!(got, found(&mut raw, unknown.clone()).await);
        let none = wire::decode_found(&got.0).unwrap().unwrap();
        assert!(none.objects.is_empty() && none.later.is_empty());
        assert_eq!(wire::decode_standing(&got.1).unwrap(), None);
    }
}

/// cl6: the person takes a right away while a save, a stream and a message are under way: what
/// isn't signed isn't any more, and everything else ends with the reason. Left with the right to
/// read the streams go on.
#[tokio::test(start_paused = true)]
async fn cl6_a_right_that_ends_ends_what_runs() {
    let w = World::new().await;
    let host = alice(&w).await;
    let own = program(&host).await;
    let c = own.create(Sharing::Shared).await.unwrap();
    put(&c, "/a", "one").await;
    let mine = |e: &Refused| is(e, NextStep::FixLocal, 199);
    let app = "org.one";
    allow(&host, app, Some(Right::Write), c.name()).await;
    let data = sandboxed(&host, app).await;
    let mut news = data.news();
    let theirs = data.open_collection(c.name()).await.unwrap();
    let mut items = theirs.get(Select::Prefix(Name::root())).await.unwrap();
    assert_eq!(next_kept(&mut items).await.0, "/a");

    // Only to read: the stream goes on, a save that waits for its turn is refused.
    let place = host.dev().service.parts().places.of(&id_of(&c));
    let turn = place.turn.lock().await;
    let (path, late) = (n("/late"), text("late"));
    let saves = theirs.put(&path, late);
    let takes = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        allow(&host, app, Some(Right::Read), c.name()).await;
        drop(turn);
    };
    let (saved, ()) = tokio::join!(saves, takes);
    assert!(mine(&saved.unwrap_err()));
    let e = theirs.emit(&path, text("x"), Mode::Latest).await;
    assert!(mine(&e.unwrap_err()));
    put(&c, "/b", "two").await;
    assert_eq!(next_kept(&mut items).await.0, "/b");
    assert_eq!(read(&theirs, "/a").await, Some("one".into()));

    // At the last step before the signature: the agent opens the list for it, slowly.
    allow(&host, app, Some(Right::Write), c.name()).await;
    put(&c, "/x", "x").await;
    let signing = place.signing.lock().await;
    let saves = theirs.put(&path, text("late"));
    let takes = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        allow(&host, app, Some(Right::Read), c.name()).await;
        drop(signing);
    };
    let (saved, ()) = tokio::join!(saves, takes);
    assert!(mine(&saved.unwrap_err()), "it may still read");
    allow(&host, app, Some(Right::Write), c.name()).await;
    let signing = place.signing.lock().await;
    let saves = theirs.put(&path, text("late"));
    let reads = async {
        // A long read that waits for room it doesn't get while the right goes.
        let of = Of::App(app.into());
        let dev = host.dev();
        let budgets = &dev.service.parts().budgets;
        let program = budgets.program(of);
        let half = || budgets.take(&program, crate::service::APP_ROOM / 2);
        let all = (half().await, half().await);
        let e = theirs.members().await.unwrap_err();
        drop(all);
        e
    };
    let takes = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        allow(&host, app, None, c.name()).await;
        drop(signing);
    };
    let (saved, refused, ()) = tokio::join!(saves, reads, takes);
    assert!(mine(&saved.unwrap_err()) && mine(&refused));
    let used = crate::store::record("used").append(app);
    assert!(host.dev().service.parts().ds.get(&used).is_none());
    assert_eq!(read(&c, "/late").await, None);
    let mut last = next(&mut items).await;
    while last.is_ok() {
        last = next(&mut items).await;
    }
    assert!(
        matches!(&last, Err(Notice::KeptEnded { cause: Cause::NotAllowed, why }) if mine(why)),
        "{last:?}"
    );
    assert!(items.next().await.is_none());
    let told = tokio::time::timeout(Duration::from_secs(5), news.next()).await;
    let ended = News::Ended {
        collection: c.name().clone(),
        why: refused,
    };
    assert_eq!(told.unwrap().unwrap(), ended);
    assert!(data.collections().await.unwrap().is_empty());

    // A message that waits for its turn.
    allow(&host, app, Some(Right::Write), c.name()).await;
    let mut hears = c.get(Select::Path(n("/m"))).await.unwrap();
    let dev = host.dev();
    let lives = &dev.service.parts().lives;
    let turn = lives.turn_of(&id_of(&c), Mode::Reliable);
    let held = turn.lock().await;
    let m = n("/m");
    let emits = theirs.emit(&m, text("late"), Mode::Reliable);
    let takes = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        allow(&host, app, None, c.name()).await;
        drop(held);
    };
    let (sent, ()) = tokio::join!(emits, takes);
    assert!(mine(&sent.unwrap_err()));
    // Also when its session hasn't heard yet: the last look is the service's.
    allow(&host, app, Some(Right::Write), c.name()).await;
    let held = turn.lock().await;
    let (parts, who) = (dev.service.parts(), Caller::App(app.into()));
    let program = parts.budgets.program(Of::App(app.into()));
    let p = id_of(&c);
    let emits = parts.emit((&who, &program), &p, &m, Mode::Reliable, text("late"));
    let takes = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        allow(&host, app, None, c.name()).await;
        drop(held);
    };
    let (sent, ()) = tokio::join!(emits, takes);
    assert!(mine(&sent.unwrap_err()));
    let heard = tokio::time::timeout(Duration::from_secs(5), hears.next()).await;
    assert!(heard.is_err(), "{heard:?}");
}

fn id_of(c: &Collection) -> PolicyId {
    PolicyId::of_prefix(c.name()).unwrap()
}

/// cl7, cl15: an app that reads nothing and one that sends without end hold up nobody: the
/// other apps, in the same collection, hear every message and send at their pace. The first is
/// told how many messages it missed, exactly.
#[tokio::test(start_paused = true)]
async fn cl7_cl15_one_app_holds_up_no_other() {
    let w = World::new().await;
    let host = alice(&w).await;
    let own = program(&host).await;
    let c = own.create(Sharing::Shared).await.unwrap();
    let mut apps = Vec::new();
    for app in ["org.lazy", "org.loud", "org.well"] {
        allow(&host, app, Some(Right::Write), c.name()).await;
        let data = sandboxed(&host, app).await;
        apps.push(data.open_collection(c.name()).await.unwrap());
    }
    let [lazy, loud, well] = &apps[..] else {
        panic!()
    };
    // More than goes ahead of who reads nothing: what is kept waits, and the messages don't.
    for i in 0..8 {
        put(&c, &format!("/kept/{i}"), &"k".repeat(60 << 10)).await;
    }
    let everything = || Select::Prefix(Name::root());
    let mut reads_not = lazy.get(everything()).await.unwrap();
    let mut reads = well.get(everything()).await.unwrap();
    const EACH: usize = 10 << 10;
    const COUNT: u64 = 1_000;
    let turns = AtomicU64::new(0);
    let floods = async {
        // As many at once as it may.
        let sends = futures::stream::iter(0..COUNT).map(async |i| {
            // Fast enough for whoever reads nothing, and not for who does.
            tokio::time::sleep(Duration::from_millis(i / 32)).await;
            let mut m = vec![0; EACH];
            m[..8].copy_from_slice(&i.to_be_bytes());
            let sent = loud.emit(&n("/loud"), m.into(), Mode::Reliable).await;
            sent.unwrap();
            turns.fetch_add(1, Ordering::SeqCst);
        });
        sends.buffer_unordered(32).collect::<Vec<()>>().await;
    };
    let paces = async {
        for i in 0..20u8 {
            let m = Bytes::from(vec![i]);
            well.emit(&n("/well"), m, Mode::Reliable).await.unwrap();
        }
        let gone = turns.load(Ordering::SeqCst);
        assert!(gone < COUNT, "it sent all {gone} first");
    };
    let hears = async {
        let (mut loud, mut well) = (0, 0);
        while loud < COUNT || well < 20 {
            match next(&mut reads).await {
                Ok(Got::Live(m)) if m.path == n("/loud") => loud += 1,
                Ok(Got::Live(_)) => well += 1,
                Ok(Got::Kept(_)) => {}
                other => panic!("{other:?}"),
            }
        }
    };
    let ((), (), ()) = tokio::join!(floods, paces, hears);
    // Answered all the while, on the very connection whose stream it doesn't read.
    lazy.members().await.unwrap();

    let (mut got, mut missed) = (0, 0);
    let until_quiet = async {
        while let Ok(Some(next)) =
            tokio::time::timeout(Duration::from_secs(5), reads_not.next()).await
        {
            match next {
                Ok(Got::Live(_)) => got += 1,
                Ok(Got::Kept(_)) => {}
                Err(Notice::Lagged { missed: n }) => missed += n,
                other => panic!("{other:?}"),
            }
        }
    };
    until_quiet.await;
    assert_eq!(got + missed, COUNT + 20, "{got} and {missed}");
    assert!((90..=160).contains(&got), "{got}");
}

/// cl15: of the messages that wait for one channel each app's have every second turn, whoever has
/// more of them and whoever came first; those of one app keep their order.
#[tokio::test(start_paused = true)]
async fn cl15_apps_take_turns() {
    let w = World::new().await;
    let host = alice(&w).await;
    let own = program(&host).await;
    let c = own.create(Sharing::Shared).await.unwrap();
    let mut apps = Vec::new();
    for app in ["org.loud", "org.well"] {
        allow(&host, app, Some(Right::Write), c.name()).await;
        let data = sandboxed(&host, app).await;
        apps.push(data.open_collection(c.name()).await.unwrap());
    }
    let mut hears = apps[1].get(Select::Path(n("/m"))).await.unwrap();
    let dev = host.dev();
    let turn = dev
        .service
        .parts()
        .lives
        .turn_of(&id_of(&c), Mode::Reliable);
    let held = turn.lock().await;
    let mut sends = tokio::task::JoinSet::new();
    for (of, count) in apps.iter().zip([12u8, 4]) {
        for i in 0..count {
            let c = of.clone();
            let m = Bytes::from(vec![count, i]);
            sends.spawn(async move { c.emit(&n("/m"), m, Mode::Reliable).await });
            // Each is asked for by the time the next is.
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    drop(held);
    for done in sends.join_all().await {
        done.unwrap();
    }
    let mut order = Vec::new();
    for _ in 0..16 {
        order.push(next_live(&mut hears).await.to_vec());
    }
    let turns: Vec<u8> = order.iter().map(|m| m[0]).collect();
    let expected = [&[12, 4, 12, 4, 12, 4, 12, 4][..], &[12; 8]].concat();
    assert_eq!(turns, expected);
    for count in [12, 4] {
        let of: Vec<u8> = (order.iter().filter(|m| m[0] == count))
            .map(|m| m[1])
            .collect();
        assert_eq!(of, (0..count).collect::<Vec<u8>>());
    }
}

/// cl8: whatever an app in a sandbox asks for and doesn't read, over all the sessions it may
/// have, takes its room and no more, and another app is served all the while. Then the same for
/// what it says it will send, and doesn't.
#[tokio::test(start_paused = true)]
async fn cl8_an_app_takes_its_room_and_no_more() {
    let w = World::new().await;
    let mut kept = w.kept("alice", "admin/laptop", EVERYBODY).await;
    kept.app_room = 8 * MIB as u64;
    let dev = kept.open().await.unwrap();
    let host = Host::new(dev);
    let own = program(&host).await;
    let c = own.create(Sharing::Public).await.unwrap();
    let long = put(&c, "/long", &"l".repeat(3 * MIB)).await;
    let p = id_of(&c);
    for app in ["org.lazy", "org.well"] {
        allow(&host, app, Some(Right::Write), c.name()).await;
    }
    let well = sandboxed(&host, "org.well").await;
    let well = well.open_collection(c.name()).await.unwrap();
    let lazy = AppId::Restricted("org.lazy".into());
    let ask = Ask::Value {
        of: p.clone(),
        version: long.clone(),
        fetch: false,
    };
    let mut sessions = Vec::new();
    for _ in 0..8 {
        let mut raw = Raw::new(&host, lazy.clone()).await;
        for _ in 0..32 {
            raw.sends(&Ask::Get {
                of: p.clone(),
                what: Select::Prefix(Name::root()),
            })
            .await;
        }
        for _ in 0..32 {
            raw.next().await.unwrap();
        }
        for _ in 0..4 {
            raw.sends(&ask).await;
        }
        sessions.push(raw);
    }
    // One session more than it may have.
    let here = Here::new(&host, lazy.clone());
    let e = Data::open(Arc::new(here), Options::default()).await;
    assert!(is(&e.unwrap_err(), NextStep::RetryLater, 194));
    let of = Of::App("org.lazy".into());
    let taken = || host.dev().service.parts().budgets.taken(&of);
    let message = Bytes::from(vec![1; 100 << 10]);
    for i in 0..200 {
        c.emit(&n("/m"), message.clone(), Mode::Reliable)
            .await
            .unwrap();
        assert!(taken() <= 8 * MIB as u64, "{}", taken());
        if i % 20 == 0 {
            assert_eq!(read(&well, "/long").await.unwrap().len(), 3 * MIB);
            put(&well, "/w", "x").await;
        }
    }
    assert!(taken() > 3 * MIB as u64);
    drop(sessions);
    until(30, async || taken() == 0).await;

    let mut raw = Raw::new(&host, lazy).await;
    let puts = |id: u8| Ask::Put {
        of: p.clone(),
        path: n("/p"),
        id: [id; 16],
        again: false,
        value: Load::InParts(3 * MIB as u64),
    };
    for id in 0..32 {
        raw.sends(&puts(id)).await;
    }
    let begun = tokio::time::Instant::now();
    let mut granted = 0;
    let last = loop {
        let r = raw.next().await.unwrap();
        if r.typ != wire::MORE {
            break r;
        }
        granted += 1;
    };
    assert_eq!((last.typ, last.request), (wire::REFUSED, 0));
    let why = wire::decode_refused(&last.body).unwrap();
    assert!(is(&why, NextStep::RetryLater, 134), "{why}");
    assert!(raw.next().await.is_none());
    assert_eq!(granted, 2, "as many as there is room for");
    let after = begun.elapsed().as_secs();
    assert!((9..=11).contains(&after), "{after} s");
    until(5, async || taken() == 0).await;
}

/// cl9: whatever comes instead of a record that means something, the service goes on and the
/// other programs with it.
#[tokio::test(start_paused = true)]
async fn cl9_no_octets_hurt_the_service() {
    let w = World::new().await;
    let host = alice(&w).await;
    let own = program(&host).await;
    let c = own.create(Sharing::Shared).await.unwrap();
    let v = put(&c, "/a", "one").await;
    let app = AppId::Restricted("org.one".into());
    allow(&host, "org.one", Some(Right::Own), c.name()).await;
    let members = c.members().await.unwrap();
    for (_, ask) in requests(&id_of(&c), &v) {
        let (typ, body) = ask.encode();
        let whole = wire::record(typ, 1, &body);
        for at in (0..whole.len()).step_by(7) {
            for flip in [1, 0x80] {
                let mut record = whole.to_vec();
                record[at] ^= flip;
                // Let nobody go by accident.
                let mut raw = Raw::new(&host, app.clone()).await;
                raw.socket.write_all(&record).await.unwrap();
                raw.socket.shutdown().await.unwrap();
                let mut rest = Vec::new();
                let read = raw.socket.read_to_end(&mut rest);
                let read = tokio::time::timeout(Duration::from_secs(120), read).await;
                assert!(read.is_ok(), "{ask:?} changed at {at}: it hangs");
            }
        }
    }
    // One octet now and then doesn't keep the room for a long value.
    let mut raw = Raw::new(&host, app.clone()).await;
    let ask = Ask::Put {
        of: id_of(&c),
        path: n("/p"),
        id: [1; 16],
        again: false,
        value: Load::InParts(MIB as u64),
    };
    let request = raw.sends(&ask).await;
    assert_eq!(raw.next().await.unwrap().typ, wire::MORE);
    let part = wire::record(wire::PART, request, b"x");
    let begun = tokio::time::Instant::now();
    raw.socket.write_all(&part).await.unwrap();
    assert_eq!(raw.next().await.unwrap().typ, wire::REFUSED);
    assert!(begun.elapsed() < Duration::from_secs(5), "at once");
    assert!(raw.next().await.is_none());

    for (typ, body) in [
        (wire::PART, &b"x"[..]),
        (wire::MORE, &b"x"[..]),
        (wire::STOP, &b""[..]),
        (wire::DONE, &b""[..]),
        (200, &b""[..]),
    ] {
        let mut raw = Raw::new(&host, app.clone()).await;
        let record = wire::record(typ, 9, body);
        raw.socket.write_all(&record).await.unwrap();
    }
    assert_eq!(c.members().await.unwrap(), members);
}

/// cl6: what was saved is said to be, though the app may do nothing any more by the time it
/// reads that.
#[tokio::test(start_paused = true)]
async fn cl6_what_is_saved_is_answered_as_saved() {
    let w = World::new().await;
    let host = alice(&w).await;
    let own = program(&host).await;
    let c = own.create(Sharing::Public).await.unwrap();
    let long = put(&c, "/long", &"l".repeat(3 * MIB)).await;
    let app = "org.one";
    allow(&host, app, Some(Right::Write), c.name()).await;
    let mut raw = Raw::new(&host, AppId::Restricted(app.into())).await;
    let fills = raw
        .sends(&Ask::Value {
            of: id_of(&c),
            version: long,
            fetch: false,
        })
        .await;
    let saves = raw
        .sends(&Ask::Put {
            of: id_of(&c),
            path: n("/p"),
            id: [1; 16],
            again: false,
            value: Load::Whole(text("x")),
        })
        .await;
    until(5, async || read(&c, "/p").await.is_some()).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    allow(&host, app, None, c.name()).await;
    let mut ends = Vec::new();
    while ends.len() < 2 {
        let r = raw.next().await.unwrap();
        let begins = r.request == fills && r.typ == wire::DONE;
        if matches!(r.typ, wire::DONE | wire::REFUSED) && !begins {
            ends.push((r.request, r.typ));
        }
    }
    ends.sort_unstable();
    assert_eq!(ends, [(fills, wire::REFUSED), (saves, wire::DONE)]);
}

/// cl8, cl11: a value larger than half of an app's room comes, though a stream nobody reads has
/// the rest; and an app that lets either lie keeps no other app's from coming.
#[tokio::test(start_paused = true)]
async fn cl11_a_long_value_comes_beside_a_stream() {
    let w = World::new().await;
    let mut kept = w.kept("alice", "admin/laptop", EVERYBODY).await;
    kept.app_room = 8 * MIB as u64;
    let host = Host::new(kept.open().await.unwrap());
    let store = Arc::clone(&host.dev().service.parts().objects);
    let cert = w.people["alice"].enc_cert();
    store.store().insert(cert).unwrap();
    let own = program(&host).await;
    let c = own.create(Sharing::Shared).await.unwrap();
    let long = put(&c, "/a", &"l".repeat(5 * MIB)).await;
    for i in 10..30 {
        put(&c, &format!("/b/{i}"), &"b".repeat(60 << 10)).await;
    }
    for app in ["org.bad", "org.one", "org.two"] {
        allow(&host, app, Some(Right::Write), c.name()).await;
    }
    let two = sandboxed(&host, "org.two").await;
    let two = two.open_collection(c.name()).await.unwrap();

    let data = sandboxed(&host, "org.one").await;
    let one = data.open_collection(c.name()).await.unwrap();
    let mut items = one.get(Select::Prefix(Name::root())).await.unwrap();
    for _ in 0..21 {
        let (path, value) = next_kept(&mut items).await;
        let size = if path == "/a" { 5 * MIB } else { 60 << 10 };
        assert_eq!(value.unwrap().len(), size, "{path}");
    }

    let mut bad = Raw::new(&host, AppId::Restricted("org.bad".into())).await;
    let p = id_of(&c);
    let what = Select::Prefix(Name::root());
    bad.asks(&Ask::Get {
        of: p.clone(),
        what,
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let ask = Ask::Value {
        of: p.clone(),
        version: long,
        fetch: false,
    };
    // It comes, and then nobody reads it.
    bad.asks(&ask).await.unwrap();
    let begun = tokio::time::Instant::now();
    assert_eq!(read(&two, "/a").await.unwrap().len(), 5 * MIB);
    assert!(begun.elapsed() < Duration::from_secs(12));

    // Nor does one that takes a little of it now and then, or sends so.
    let begun = tokio::time::Instant::now();
    let mut bad = Raw::new(&host, AppId::Restricted("org.bad".into())).await;
    bad.asks(&ask).await.unwrap();
    let takes = async {
        while bad.next().await.is_some() {
            tokio::time::sleep(Duration::from_secs(9)).await;
        }
    };
    let reads = async {
        assert_eq!(read(&two, "/a").await.unwrap().len(), 5 * MIB);
        // Twice 5 MiB while it is opened.
        let after = begun.elapsed().as_secs();
        assert!((15..=22).contains(&after), "{after} s");
    };
    tokio::join!(takes, reads);

    let mut bad = Raw::new(&host, AppId::Restricted("org.bad".into())).await;
    let puts = Ask::Put {
        of: p.clone(),
        path: n("/slow"),
        id: [1; 16],
        again: false,
        value: Load::InParts(5 * MIB as u64),
    };
    let request = bad.sends(&puts).await;
    assert_eq!(bad.next().await.unwrap().typ, wire::MORE);
    let begun = tokio::time::Instant::now();
    let part = wire::record(wire::PART, request, &vec![1; wire::PART_MAX]);
    let sends = async {
        while bad.socket.write_all(&part).await.is_ok() {
            tokio::time::sleep(Duration::from_secs(9)).await;
        }
        let last = bad.next().await.unwrap();
        let why = wire::decode_refused(&last.body).unwrap();
        assert!(is(&why, NextStep::RetryLater, 134), "{why}");
    };
    let reads = async {
        assert_eq!(read(&two, "/a").await.unwrap().len(), 5 * MIB);
        let after = begun.elapsed().as_secs();
        assert!((14..=17).contains(&after), "{after} s");
    };
    tokio::join!(sends, reads);

    // Nor does a long one that is to be saved wait for ever in the place of the others.
    let dev = host.dev();
    let place = dev.service.parts().places.of(&p);
    let turn = place.turn.lock().await;
    let path = n("/c");
    let saves = async {
        let e = one.put(&path, Bytes::from(vec![1; 5 * MIB])).await;
        assert!(is(&e.unwrap_err(), NextStep::RetryLater, 194));
        drop(turn);
    };
    let reads = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(read(&two, "/a").await.unwrap().len(), 5 * MIB);
    };
    tokio::join!(saves, reads);
    assert!(one.read(&path).await.unwrap().is_none());
}

/// cl8: one session has 64 streams, and one that ended by itself makes room for another.
#[tokio::test(start_paused = true)]
async fn cl8_a_session_has_so_many_streams() {
    let w = World::new().await;
    let host = alice(&w).await;
    let own = program(&host).await;
    let c = own.create(Sharing::Public).await.unwrap();
    let app = "org.one";
    allow(&host, app, Some(Right::Read), c.name()).await;
    let data = sandboxed(&host, app).await;
    let theirs = data.open_collection(c.name()).await.unwrap();
    for _ in 0..2 {
        let mut all = Vec::new();
        for _ in 0..64 {
            all.push(theirs.get(Select::Prefix(Name::root())).await.unwrap());
        }
        let e = theirs.get(Select::Prefix(Name::root())).await.unwrap_err();
        assert!(is(&e, NextStep::RetryLater, 194), "{e}");
        allow(&host, app, None, c.name()).await;
        allow(&host, app, Some(Right::Read), c.name()).await;
        for mut items in all {
            assert!(matches!(
                items.next().await,
                Some(Err(Notice::KeptEnded { .. }))
            ));
        }
    }
}

/// What a stream said, as an app that keeps a copy takes it in.
struct Follows {
    items: Items,
    /// What stands at each path, by what the stream said.
    kept: BTreeMap<String, Bytes>,
    /// Everything of what is kept that it gave.
    given: Vec<(String, Option<VersionName>)>,
    messages: Vec<Bytes>,
    gaps: usize,
}

impl Follows {
    async fn new(c: &Collection) -> Follows {
        Follows {
            items: c.get(Select::Prefix(Name::root())).await.unwrap(),
            kept: BTreeMap::new(),
            given: Vec::new(),
            messages: Vec::new(),
            gaps: 0,
        }
    }

    async fn takes_one(&mut self) {
        match next(&mut self.items).await {
            Ok(Got::Kept(k)) => {
                let path = k.path.to_string();
                self.given.push((path.clone(), k.version));
                match k.value.filter(|v| !v.is_empty()) {
                    Some(value) => self.kept.insert(path, value),
                    None => self.kept.remove(&path),
                };
            }
            Ok(Got::Live(m)) => self.messages.push(m.bytes),
            Err(Notice::Gap) => self.gaps += 1,
            // What the service sent last isn't proven when it is killed.
            Err(Notice::SenderEnded { .. } | Notice::Retracted { .. } | Notice::Lagged { .. }) => {}
            other => panic!("{other:?}"),
        }
    }

    /// It said that there were so many gaps, and what stands, each version once.
    async fn agrees(&mut self, gaps: usize, stands: &BTreeMap<String, Bytes>) {
        let comes = async {
            while self.gaps < gaps || self.kept != *stands {
                self.takes_one().await;
            }
        };
        let comes = tokio::time::timeout(Duration::from_secs(120), comes).await;
        assert!(comes.is_ok(), "{gaps} gaps: {:?}", self.kept.keys());
        // And nothing more.
        let more = async {
            loop {
                self.takes_one().await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(5), more).await;
        assert_eq!((self.gaps, &self.kept), (gaps, stands));
        let once: BTreeSet<_> = self.given.iter().map(|g| format!("{g:?}")).collect();
        assert_eq!(once.len(), self.given.len(), "{:?}", self.given);
    }
}

/// A stream goes on over the end of the service, wherever it is by then: what is kept is given
/// once, also what changed meanwhile, and that messages may be lost is said. It ends when the
/// program closes its session.
#[tokio::test(start_paused = true)]
async fn cl18_a_stream_goes_on_when_the_service_is_started_again() {
    for sandbox in [false, true] {
        let w = World::new().await;
        let mut kept = w.kept("alice", "admin/laptop", EVERYBODY).await;
        kept.after_kill = true;
        let host = Host::new(kept.open().await.unwrap());
        let own = program(&host).await;
        let c = own.create(Sharing::Public).await.unwrap();
        let mut stands = BTreeMap::new();
        let put = async |stands: &mut BTreeMap<String, Bytes>, path: &str, value: Bytes| {
            match value.is_empty() {
                true => c.remove(&n(path)).await.unwrap(),
                false => drop(c.put(&n(path), value.clone()).await.unwrap()),
            }
            stands.insert(path.to_owned(), value);
            stands.retain(|_, v| !v.is_empty());
        };
        for path in ["/a", "/b", "/c", "/d"] {
            put(&mut stands, path, text("one")).await;
        }
        let data = match sandbox {
            true => {
                allow(&host, "org.one", Some(Right::Write), c.name()).await;
                sandboxed(&host, "org.one").await
            }
            false => program(&host).await,
        };
        let theirs = data.open_collection(c.name()).await.unwrap();

        // While what was kept is given.
        let mut follows = Follows::new(&theirs).await;
        follows.takes_one().await;
        host.dies().await;
        put(&mut stands, "/a", text("two")).await;
        put(&mut stands, "/b", Bytes::new()).await;
        put(&mut stands, "/e", text("new")).await;
        follows.agrees(1, &stands).await;

        // Once all of it was given, and twice in a row.
        host.dies().await;
        put(&mut stands, "/c", text("two")).await;
        while follows.gaps < 2 {
            follows.takes_one().await;
        }
        host.dies().await;
        put(&mut stands, "/d", Bytes::new()).await;
        follows.agrees(3, &stands).await;

        // While messages come.
        let hears = async |follows: &mut Follows, what: &str| {
            // Again and again: the two may not have found each other yet.
            let says = async {
                loop {
                    c.emit(&n("/m"), text(what), Mode::Reliable).await.unwrap();
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            };
            let hears = async {
                while !follows.messages.contains(&text(what)) {
                    follows.takes_one().await;
                }
            };
            tokio::select! {
                () = says => {}
                () = hears => {}
            }
        };
        hears(&mut follows, "before").await;
        host.dies().await;
        follows.agrees(4, &stands).await;
        hears(&mut follows, "after").await;

        // While a long value comes.
        put(&mut stands, "/long", vec![7; 3 * MIB].into()).await;
        let some = async {
            loop {
                follows.takes_one().await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_millis(1), some).await;
        host.dies().await;
        follows.agrees(5, &stands).await;

        drop(theirs);
        data.close().await.unwrap();
        let mut last = next(&mut follows.items).await;
        while last.is_ok() {
            last = next(&mut follows.items).await;
        }
        assert!(
            matches!(
                &last,
                Err(Notice::KeptEnded {
                    cause: Cause::Closed,
                    ..
                })
            ),
            "{last:?}"
        );
        assert!(follows.items.next().await.is_none());
    }
}

/// cl10: a pass of one app gives another process, or the same a second time, nothing, and
/// whoever it is gets its own rights.
#[tokio::test(start_paused = true)]
async fn cl10_a_pass_makes_nobody_somebody_else() {
    let w = World::new().await;
    let host = alice(&w).await;
    let own = program(&host).await;
    let c = own.create(Sharing::Private).await.unwrap();
    let connects = async |pass: [u8; 16]| {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        host.dev().service.accept(theirs);
        let hello = wire::Hello {
            version: wire::VERSION,
            pass,
            label: "x".into(),
        };
        let hello = wire::record(wire::HELLO, 0, &hello.encode());
        ours.write_all(&hello).await.unwrap();
        let answer = wire::read_record(&mut ours, wire::RECORD_MAX).await;
        answer.unwrap().unwrap()
    };
    let passes = |pass: [u8; 16], pid: u32, id: AppId| {
        let app = App { pid, id };
        host.kept.agent().passes.lock().insert(pass, app);
    };
    let me = std::process::id();
    let sandbox = || AppId::Restricted("org.one".into());
    passes([1; 16], me + 1, AppId::Regular);
    passes([2; 16], me + 1, sandbox());
    for pass in [[1; 16], [2; 16]] {
        let no = connects(pass).await;
        let e = wire::decode_refused(&no.body).unwrap();
        assert!(is(&e, NextStep::FixRequest, 198), "{e}");
    }
    passes([3; 16], me, sandbox());
    let welcome = connects([3; 16]).await;
    let welcome = wire::Welcome::decode(&welcome.body).unwrap();
    assert!(welcome.sandboxed);
    for pass in [[3; 16], [1; 16], [9; 16]] {
        assert_eq!(connects(pass).await.typ, wire::REFUSED);
    }
    let theirs = sandboxed(&host, "org.one").await;
    let e = theirs.open_collection(c.name()).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 199), "{e}");

    // An app this program knows by itself is that app, whatever pass it shows.
    let (ours, theirs) = tokio::io::duplex(1 << 16);
    host.dev().service.accept_app(theirs, "android:one");
    passes([4; 16], me, AppId::Regular);
    let (mut from, mut to) = tokio::io::split(ours);
    let hello = wire::Hello {
        version: wire::VERSION,
        pass: [4; 16],
        label: "x".into(),
    };
    let hello = wire::record(wire::HELLO, 0, &hello.encode());
    to.write_all(&hello).await.unwrap();
    let welcome = wire::read_record(&mut from, wire::RECORD_MAX).await;
    let welcome = wire::Welcome::decode(&welcome.unwrap().unwrap().body).unwrap();
    assert!(welcome.sandboxed);
}

/// cl11: the longest values each way hold up no small one on the same connection.
#[tokio::test(start_paused = true)]
async fn cl11_long_values_let_small_ones_pass() {
    let w = World::new().await;
    let host = alice(&w).await;
    let all = [
        (program(&host).await, 64),
        (sandboxed(&host, "org.one").await, 30),
    ];
    for (data, size) in all {
        let c = data.create(Sharing::Public).await.unwrap();
        put(&c, "/small", "s").await;
        // One larger than an app's room is alone on its way.
        let most = Bytes::from(vec![7; size * MIB]);
        let there = std::cell::Cell::new(false);
        let long = async {
            c.put(&n("/long"), most.clone()).await.unwrap();
            let kept = c.read(&n("/long")).await.unwrap().unwrap();
            assert_eq!(kept.value.unwrap(), most);
            there.set(true);
        };
        let small = async {
            let mut done = 0;
            while !there.get() {
                assert_eq!(read(&c, "/small").await, Some("s".into()));
                done += 1;
                tokio::task::yield_now().await;
            }
            done
        };
        let ((), done) = tokio::join!(long, small);
        assert!(done >= 20, "{done} small ones beside it");
        let e = c.put(&n("/x"), Bytes::from(vec![7; 64 * MIB + 1])).await;
        assert!(is(&e.unwrap_err(), NextStep::FixRequest, 130));
        let e = c.put(&n(&format!("/{}", "x".repeat(255))), text("x")).await;
        assert!(is(&e.unwrap_err(), NextStep::FixRequest, 128));
    }
}

/// cl12: the service is killed after each record of each request. What is asked for again is
/// done once, and what can't be known is said.
#[tokio::test(start_paused = true)]
async fn cl12_a_service_killed_at_any_record_does_each_thing_once() {
    let w = World::new().await;
    let mut kept = w.kept("alice", "admin/laptop", EVERYBODY).await;
    kept.after_kill = true;
    let dev = kept.open().await.unwrap();
    let store = dev.service.parts().objects.store();
    store.insert(w.people["alice"].enc_cert()).unwrap();
    let host = Host::new(dev);
    let own = program(&host).await;
    let c = own.create(Sharing::Shared).await.unwrap();
    put(&c, "/a", "one").await;
    let name = c.name().clone();
    let long = Bytes::from(vec![7; 600 << 10]);
    let mut unknown = 0;
    // What comes before the request is looked at with the first of them.
    let mut from = 2;
    // Each collection more makes the start of the service longer: they are made last.
    for what in [0, 2, 3, 4, 5, 6, 7, 8, 1] {
        let mut done = false;
        for after in from..40 {
            // The connection it is killed on is this program's first.
            *host.kills.lock() = Some(after);
            host.killed.store(false, Ordering::SeqCst);
            let data = program(&host).await;
            let c = data.open_collection(&name).await.unwrap();
            let path = n(&format!("/{what}/{after}"));
            let all = data.collections().await.unwrap().len();
            let before = host.passed.load(Ordering::SeqCst);
            match what {
                0 => assert_eq!(read(&c, "/a").await, Some("one".into())),
                1 => {
                    let made = data.create(Sharing::Shared).await.unwrap();
                    let now = data.collections().await.unwrap();
                    assert!(now.contains(made.name()));
                    assert_eq!(now.len(), all + 1);
                }
                2 | 3 => {
                    let value = if what == 2 { text("x") } else { long.clone() };
                    let saved = c.put(&path, value.clone()).await;
                    let there = c.read(&path).await.unwrap();
                    match (saved, there) {
                        (Ok(v), Some(kept)) => {
                            assert_eq!(kept.version, Some(v), "after {after}");
                            assert_eq!(kept.value, Some(value));
                            let dev = host.runs().await;
                            let policy = &dev.service.parts().policy;
                            let of = kept.version.unwrap().pid();
                            let versions = policy.versions(&id_of(&c), Some(&of));
                            assert_eq!(versions.len(), 1, "after {after}");
                        }
                        (Err(e), None) => {
                            assert!(is(&e, NextStep::RetryLater, 196), "{e}");
                            unknown += 1;
                        }
                        other => panic!("after {after}: {other:?}"),
                    }
                }
                4 => match c.invite(Offer::default()).await {
                    Ok(code) => {
                        assert!(c.codes().await.unwrap().iter().any(|e| e.id == code.id));
                    }
                    Err(e) => assert!(is(&e, NextStep::RetryLater, 195), "{e}"),
                },
                5 => assert!(c.members().await.unwrap().settled),
                6 => {
                    let gone = c.let_go(&n("/nobody"), None).await.unwrap();
                    assert_eq!(gone, LetGo::Done);
                }
                7 => {
                    let mut items = c.get(Select::Path(n("/a"))).await.unwrap();
                    loop {
                        match next(&mut items).await {
                            Ok(Got::Kept(k)) => {
                                assert_eq!(k.value.unwrap(), "one");
                                break;
                            }
                            Err(Notice::Gap) => {}
                            other => panic!("{other:?}"),
                        }
                    }
                }
                _ => match c.emit(&path, text("x"), Mode::Latest).await {
                    Ok(()) => {}
                    Err(e) => assert!(is(&e, NextStep::RetryLater, 134), "{e}"),
                },
            }
            done = !host.killed.load(Ordering::SeqCst);
            if done {
                from = before;
                break;
            }
        }
        assert!(done, "request {what} never finishes");
    }
    assert!(unknown > 0, "no save was ever in doubt");
}

/// What a program hears without asking: what a person should know, from the beginning; an app in
/// a sandbox doesn't.
#[tokio::test(start_paused = true)]
async fn a_program_hears_what_a_person_should_know() {
    let w = World::new().await;
    let host = alice(&w).await;
    let alerts = |i: u64| {
        let what = What::Odd;
        let why = format!("the {i}th");
        host.dev()
            .service
            .parts()
            .alerts
            .told(Alert::new(what, why))
    };
    alerts(1);
    let (own, theirs) = (program(&host).await, sandboxed(&host, "org.one").await);
    own.collections().await.unwrap();
    let mut news = own.news();
    let why = |n: Option<News>| match n.unwrap() {
        News::Alert(a) => a.why,
        other => panic!("{other:?}"),
    };
    assert_eq!(why(news.next().await), "the 1th");
    alerts(2);
    assert_eq!(why(news.next().await), "the 2th");
    theirs.collections().await.unwrap();
    assert!(theirs.news().next().now_or_never().is_none());
}

/// A connection for live data that the agent doesn't give says why; what is kept goes on.
#[tokio::test(start_paused = true)]
async fn without_a_connection_for_live_data_the_rest_goes_on() {
    let w = World::new().await;
    let host = alice(&w).await;
    let no = Refused {
        reason: Reason::new(NextStep::FixLocal, 9),
        why: "no face left".into(),
        retry_after_ms: None,
    };
    let here = Here {
        refuses: Some(no.clone()),
        ..Here::new(&host, AppId::Regular)
    };
    let data = Data::open(Arc::new(here), Options::default())
        .await
        .unwrap();
    let c = data.create(Sharing::Shared).await.unwrap();
    let e = c.emit(&n("/a"), text("x"), Mode::Latest).await;
    assert_eq!(e.unwrap_err(), no);
    let e = c.get(Select::Prefix(Name::root())).await.unwrap_err();
    assert_eq!(e, no);
    put(&c, "/a", "one").await;
    assert_eq!(read(&c, "/a").await, Some("one".into()));
}

/// The disk is full, once: what an app saves then is refused, and why. The service has ended, and
/// another one goes on from what is on the disk; the app saves again, and that is all it does.
#[tokio::test(start_paused = true)]
async fn a_full_disk_costs_one_save_and_no_more() {
    let w = World::new().await;
    let host = Host::new(w.device("alice", "admin/laptop", EVERYBODY).await);
    let data = program(&host).await;
    let c = data.create(Sharing::Private).await.unwrap();
    put(&c, "/a", "one").await;
    let first = host.dev();
    let space = first.kept.free(10 << 20);
    first.life.fail_sync(true);
    let save = async |text: &str| {
        let path = "/a".parse().unwrap();
        c.put(&path, Bytes::copy_from_slice(text.as_bytes())).await
    };
    let e = save("two").await.unwrap_err();
    assert_eq!(e.reason, Reason::new(NextStep::FixLocal, 194), "{}", e.why);
    assert!(e.why.contains("make room on the disk"), "{}", e.why);
    until(30, async || first.service.ended().now_or_never().is_some()).await;
    let ended = first.service.close().await.unwrap_err();
    assert_eq!(ended, e);

    // While it is full what is there can still be read, and the person hears of it.
    assert_eq!(read(&c, "/a").await, Some("one".into()));
    let second = host.dev();
    let low = || {
        let (told, _) = second.service.alerts();
        told.iter().any(|a| a.what == What::DiskLow)
    };
    until(10, async || low()).await;
    first.kept.free(space);
    until(120, async || !low()).await;
    save("three").await.unwrap();
    assert_eq!(read(&c, "/a").await, Some("three".into()));
    assert!(second.service.ended().now_or_never().is_none());
}

/// In the service's own program nothing starts it again: once it has ended, whatever is asked and
/// every stream ends with the reason why, in words that hold there.
#[tokio::test(start_paused = true)]
async fn within_one_program_the_end_is_the_end() {
    for fails in [true, false] {
        let w = World::new().await;
        let dev = w.device("alice", "admin/laptop", EVERYBODY).await;
        let data = dev.service.data(Options::default()).await.unwrap();
        let c = data.create(Sharing::Private).await.unwrap();
        put(&c, "/a", "one").await;
        let mut items = c.get(Select::Prefix(Name::root())).await.unwrap();
        assert!(matches!(next(&mut items).await, Ok(Got::Kept(_))));
        let why = |e: &Refused| match fails {
            true => {
                assert!(is(e, NextStep::FixLocal, 194), "{e}");
                assert!(e.why.contains("open your collections again"), "{e}");
                assert!(!e.why.contains("by itself"), "{e}");
            }
            false => {
                assert!(is(e, NextStep::FixRequest, 207), "{e}");
                assert!(e.why.contains("were closed"), "{e}");
            }
        };
        match fails {
            true => {
                dev.life.fail_sync(true);
                why(&c.put(&n("/a"), text("two")).await.unwrap_err());
                dev.service.ended().await;
            }
            false => dev.service.close().await.unwrap(),
        }
        let last = next(&mut items).await;
        let Err(Notice::KeptEnded { cause, why: last }) = last else {
            panic!("{last:?}");
        };
        let expected = if fails { Cause::Failed } else { Cause::Closed };
        assert_eq!(cause, expected);
        why(&last);
        assert!(items.next().await.is_none());
        why(&c.read(&n("/a")).await.unwrap_err());
        why(&c.put(&n("/a"), text("three")).await.unwrap_err());
        let again = c.get(Select::Prefix(Name::root())).await;
        why(&again.map(|_| ()).unwrap_err());
        why(&data.collections().await.unwrap_err());
        let more = dev.service.data(Options::default()).await;
        why(&more.map(|_| ()).unwrap_err());
        drop(dev);
        why(&data.collections().await.unwrap_err());
    }
}

/// The program that runs the service ends with the reason, and doesn't begin while the disk
/// can't be written to.
#[tokio::test(start_paused = true)]
async fn a_store_that_fails_ends_the_program() {
    let w = World::new().await;
    let dev = w.device("alice", "admin/laptop", EVERYBODY).await;
    let kept = dev.kept.clone();
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("s")).unwrap();
    let p = dev.service.create([1; 16], Sharing::Private).await.unwrap();
    dev.life.fail_sync(true);
    let (path, value) = ("/a".parse().unwrap(), Bytes::from("x"));
    let saves = dev.service.put(&p, &path, &value, &[1; 16], false);
    let runs = dev.service.run(listener, CancellationToken::new());
    let (saved, ended) = tokio::join!(saves, runs);
    let why = Reason::new(NextStep::FixLocal, 194);
    assert_eq!(saved.unwrap_err().reason, why);
    assert_eq!(ended.unwrap_err().reason, why);
    let life = Arc::<ndn_sync::test_kit::Life>::default();
    life.fail_sync(true);
    assert_eq!(kept.open_as(&life).await.err().unwrap().reason, why);
}

/// T3: on a battery the service ends some time after the last program left, unless it is to
/// stay; what the person chose is kept.
#[tokio::test(start_paused = true)]
async fn on_a_battery_it_ends_when_nobody_uses_it() {
    let w = World::new().await;
    let mut kept = w.kept("alice", "admin/laptop", EVERYBODY).await;
    kept.on_battery = true;
    kept.after_kill = true;
    let dir = tempfile::tempdir().unwrap();
    let grace = Duration::from_secs(60);
    // A program that uses it for a while, then chooses, sees what holds now, and leaves.
    let runs = async |chooses: Option<bool>, holds: KeepSyncing| {
        let at = dir.path().join("s");
        let _ = std::fs::remove_file(&at);
        let listener = UnixListener::bind(&at).unwrap();
        let host = Host::new(kept.open().await.unwrap());
        let dev = host.dev();
        let stop = CancellationToken::new();
        let serves = dev.service.run(listener, stop.clone());
        let uses = async {
            let data = program(&host).await;
            tokio::time::sleep(grace * 5).await;
            assert_eq!(data.keep_syncing(chooses).await.unwrap(), holds);
            data.close().await.unwrap();
            let left = tokio::time::Instant::now();
            tokio::time::sleep(grace * 3).await;
            stop.cancel();
            left
        };
        let begun = async {
            let ended = serves.await.unwrap();
            (ended, tokio::time::Instant::now())
        };
        let (left, (ended, at)) = tokio::join!(uses, begun);
        (ended, at.saturating_duration_since(left))
    };
    let (ended, after) = runs(None, KeepSyncing::Ask).await;
    assert_eq!(ended, Ended::NoApps);
    assert!((59..=62).contains(&after.as_secs()), "{after:?}");
    let (ended, _) = runs(Some(true), KeepSyncing::On).await;
    assert_eq!(ended, Ended::Closed);
    let (ended, _) = runs(None, KeepSyncing::On).await;
    assert_eq!(ended, Ended::Closed, "it is remembered");
    let (ended, _) = runs(Some(false), KeepSyncing::Off).await;
    assert_eq!(ended, Ended::NoApps);
}
