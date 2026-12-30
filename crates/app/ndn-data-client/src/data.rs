//! What an app calls: [`Data`] and its [`Collection`]s.

use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures::Stream;
use futures::stream::BoxStream;
use ndn_app::Connection;
use ndn_channel::{Channels, Kept, Live, Mode, Select};
use ndn_join::{Code, CodeEntry, Offer};
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_packet::fields::FieldError;
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_signer::{BoxFuture, PacketSigner};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::OnceCell;
use tokio::sync::broadcast::error::RecvError;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::items::{Items, Source};
use crate::link::{Board, Fail};
use crate::refusal;
use crate::remote::RemoteCore;
use crate::types::{KeepSyncing, LetGo, Lost, Members, News, Sharing, Split};
use crate::wire::{self, Ask, Load, Secret};

/// How long after a write was asked for it is asked for once more.
const AGAIN_WITHIN: Duration = Duration::from_secs(60);

/// What the two programs speak over.
pub trait Socket: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Socket for T {}

/// A connection to the program that keeps the collections, and the pass to show there.
pub type Connecting<'a> = BoxFuture<'a, Result<(Box<dyn Socket>, [u8; 16]), Refused>>;

/// A new connection to the forwarder, for live channels, and what signs as this device.
pub type LiveParts = (Arc<dyn Connection>, Arc<dyn PacketSigner>);

/// How a program reaches the one that keeps the collections, and its person's agent.
pub trait Session: Send + Sync {
    /// A new connection to the program that keeps the collections, started if need be, once it is
    /// sure who serves there; and the pass this program's agent gave it for that.
    fn connect(&self) -> Connecting<'_>;

    /// What a program that runs with the person's login needs for channels of its own. An app in
    /// a sandbox is never asked: it has neither, and the program that keeps the collections sends
    /// and hears for it. Without it such a program saves and reads, and has no live data.
    fn live(&self) -> BoxFuture<'_, Result<LiveParts, Refused>> {
        Box::pin(async { Err(refusal::no_live()) })
    }

    /// Why the collections are kept here no more, once nothing will keep them again by itself:
    /// what is asked then is refused with this, and streams end. `FixRequest` if this program
    /// closed them, any other step if they failed. Never for a program that runs apart, which may
    /// be started again.
    fn over(&self) -> Option<Refused> {
        None
    }

    /// The time in ms since 1970, where the system has another clock than its own.
    fn clock(&self) -> fn() -> u64 {
        now_ms
    }
}

fn now_ms() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// What an app says of itself.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct Options {
    /// What it is called in logs and on screens. It proves nothing.
    pub app: String,
}

impl Options {
    pub fn new(app: impl Into<String>) -> Options {
        Options { app: app.into() }
    }
}

/// What a program is told without asking: see [`Data::news`]. It never ends by itself; of one
/// that reads nothing for long the oldest are left out.
#[must_use = "it gives nothing unless it is read"]
pub struct NewsStream(BoxStream<'static, News>);

impl fmt::Debug for NewsStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewsStream").finish_non_exhaustive()
    }
}

impl Stream for NewsStream {
    type Item = News;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<News>> {
        self.get_mut().0.as_mut().poll_next(cx)
    }
}

/// One connection to the service, and the channels over it.
pub(crate) struct Conn {
    pub(crate) core: Arc<RemoteCore>,
    channels: OnceCell<Arc<Channels>>,
}

#[derive(Default)]
struct Held {
    conn: Option<Arc<Conn>>,
    /// What the last try to connect came to.
    failed: Option<Refused>,
}

pub(crate) struct Shared {
    session: Arc<dyn Session>,
    app: String,
    held: tokio::sync::Mutex<Held>,
    /// How often it was tried to connect.
    tries: AtomicU64,
    news: Arc<Board>,
    /// The program closed it.
    pub(crate) closed: CancellationToken,
}

/// The person's collections on this device, for one program.
///
/// The program that keeps them may end and be started again: then this connects again by itself,
/// and what was asked is asked again. Streams go on ([`Items`]).
pub struct Data {
    shared: Arc<Shared>,
    me: Name,
    /// One for this and for each collection in use.
    used: Arc<()>,
}

/// The channels last sent over.
type LastLive = Mutex<Option<(Arc<Conn>, Live)>>;

/// One collection. Cheap to clone.
#[derive(Clone)]
pub struct Collection {
    shared: Arc<Shared>,
    id: PolicyId,
    name: Name,
    sharing: Sharing,
    /// The version of the rules by which it was last shown who is in.
    seen: Arc<Mutex<Option<Name>>>,
    live: Arc<LastLive>,
    _used: Arc<()>,
}

impl fmt::Debug for Data {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut f = f.debug_struct("Data");
        f.field("app", &self.shared.app).finish_non_exhaustive()
    }
}

impl fmt::Debug for Collection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut f = f.debug_struct("Collection");
        f.field("name", &self.name).finish_non_exhaustive()
    }
}

fn random() -> Result<[u8; 16], Refused> {
    let mut drawn = [0; 16];
    getrandom::getrandom(&mut drawn).map_err(refusal::no_random)?;
    Ok(drawn)
}

fn has_ended(e: &Refused) -> bool {
    e.reason == Reason::new(NextStep::RetryLater, 134)
}

impl Shared {
    pub(crate) fn over(&self) -> Option<Refused> {
        self.session.over()
    }

    /// `e`, in the words of the end if it says the same.
    fn told(&self, e: Refused) -> Refused {
        let same = self.over().filter(|why| why.reason == e.reason);
        same.unwrap_or(e)
    }

    /// The connection there is, or a new one.
    async fn conn(&self) -> Result<Arc<Conn>, Refused> {
        if let Some(why) = self.over() {
            return Err(why);
        }
        let tries = self.tries.load(Ordering::SeqCst);
        let mut held = self.held.lock().await;
        if let Some(conn) = &held.conn
            && !conn.core.link.end.is_cancelled()
        {
            return Ok(Arc::clone(conn));
        }
        // Somebody tried while this waited: it is no use to try as often as somebody waits.
        if self.tries.load(Ordering::SeqCst) != tries
            && let Some(e) = &held.failed
        {
            return Err(e.clone());
        }
        let before = held.conn.as_ref().map(|c| &*c.core);
        let connects = async {
            let (socket, pass) = self.session.connect().await?;
            self.news.clear();
            let news = Arc::clone(&self.news);
            RemoteCore::connect(socket, pass, &self.app, before, news).await
        };
        let done = connects.await;
        self.tries.fetch_add(1, Ordering::SeqCst);
        match done {
            Ok(core) => {
                let conn = Arc::new(Conn {
                    core,
                    channels: OnceCell::new(),
                });
                held.failed = None;
                held.conn = Some(Arc::clone(&conn));
                Ok(conn)
            }
            Err(e) => {
                held.failed = Some(e.clone());
                Err(e)
            }
        }
    }

    async fn channels<'a>(&self, conn: &'a Conn) -> Result<&'a Arc<Channels>, Refused> {
        let opens = async || {
            let (over, signer) = self.session.live().await?;
            let clock = self.session.clock();
            conn.core.channels(signer, over, clock).await
        };
        conn.channels.get_or_try_init(opens).await
    }

    /// A stream of `what` in `of`, and the connection it comes over.
    pub(crate) async fn stream(
        &self,
        of: &PolicyId,
        what: &Select,
    ) -> Result<(Source, Arc<Conn>), Refused> {
        let ask = Ask::Get {
            of: of.clone(),
            what: what.clone(),
        };
        for _ in 0..2 {
            let conn = self.conn().await?;
            let link = &conn.core.link;
            if link.sandboxed {
                match link.stream(&ask).await {
                    Ok(far) => return Ok((Source::Far(far), conn)),
                    Err(Fail::Ended { .. }) => continue,
                    Err(Fail::Refused(e)) => return Err(e),
                }
            }
            // The channels don't say whether it is kept here.
            let opens = Ask::Open(of.clone());
            match link.ask(&opens, None, wire::decode_sharing).await {
                Ok(_) => {}
                Err(Fail::Ended { .. }) => continue,
                Err(Fail::Refused(e)) => return Err(e),
            }
            let items = match self.channels(&conn).await {
                Ok(channels) => channels.at(of).get(what.clone()).await,
                Err(e) => Err(e),
            };
            match items {
                Ok(items) => return Ok((Source::own(items), conn)),
                // A new start for both, if the channels alone ended: the forwarder is gone.
                Err(e) if has_ended(&e) => link.end.cancel(),
                Err(e) => return Err(e),
            }
        }
        Err(refusal::ended())
    }

    /// Ask, and once more on a new connection if this one ends before there is an answer.
    async fn call<T>(
        &self,
        ask: &Ask,
        decode: impl Fn(&Bytes) -> Result<T, FieldError>,
    ) -> Result<T, Refused> {
        for _ in 0..2 {
            let conn = self.conn().await?;
            match conn.core.link.ask(ask, None, &decode).await {
                Err(Fail::Ended { .. }) => {}
                done => return done.map_err(|e| self.told(e.into())),
            }
        }
        Err(refusal::no_service("it ended twice while it was asked"))
    }

    /// Save `value` once, however often it has to be asked for.
    async fn put(
        &self,
        of: &PolicyId,
        path: &Name,
        value: Bytes,
    ) -> Result<Option<VersionName>, Refused> {
        let (id, begun) = (random()?, Instant::now());
        let mut again = false;
        // Twice until all of it was heard, and once more then.
        for _ in 0..3 {
            if again && begun.elapsed() > AGAIN_WITHIN {
                break;
            }
            let conn = match self.conn().await {
                Err(_) if again => return Err(refusal::not_known_if_saved()),
                conn => conn?,
            };
            let ask = Ask::Put {
                of: of.clone(),
                path: path.clone(),
                id,
                again,
                value: Load::of(&value),
            };
            let octets = Some(value.clone());
            match conn.core.link.ask(&ask, octets, wire::decode_saved).await {
                Err(Fail::Ended { .. }) if again => break,
                Err(Fail::Ended { heard }) => again = heard,
                done => return done.map_err(|e| self.told(e.into())),
            }
        }
        match again {
            true => Err(refusal::not_known_if_saved()),
            false => Err(refusal::no_service("it ended twice while it was asked")),
        }
    }
}

impl Data {
    /// Connect to the program that keeps the collections.
    pub async fn open(s: Arc<dyn Session>, o: Options) -> Result<Data, Refused> {
        let shared = Arc::new(Shared {
            session: s,
            app: o.app,
            held: tokio::sync::Mutex::default(),
            tries: AtomicU64::new(0),
            news: Board::new(),
            closed: CancellationToken::new(),
        });
        let conn = shared.conn().await?;
        let me = conn.core.link.st.lock().mine.signer.person.clone();
        Ok(Data {
            shared,
            me,
            used: Arc::new(()),
        })
    }

    /// The person.
    pub fn me(&self) -> Name {
        self.me.clone()
    }

    fn collection(&self, id: PolicyId, sharing: Sharing) -> Collection {
        Collection {
            shared: Arc::clone(&self.shared),
            name: id.prefix(),
            id,
            sharing,
            seen: Arc::default(),
            live: Arc::default(),
            _used: Arc::clone(&self.used),
        }
    }

    /// Make a collection of this person's.
    pub async fn create(&self, s: Sharing) -> Result<Collection, Refused> {
        let root = random()?;
        let ask = Ask::Create { root, sharing: s };
        let made = self.shared.call(&ask, wire::decode_collections).await?;
        let id = made.into_iter().next();
        let id = id.ok_or_else(|| refusal::upgrade("it names nothing it made"))?;
        Ok(self.collection(id, s))
    }

    /// Join the collection somebody gave `code` for. An app in a sandbox may use it from then on,
    /// unless this person was in it before: then they are asked whether it may
    /// ([`NOT_ALLOWED`](crate::NOT_ALLOWED)).
    pub async fn join(&self, code: &str) -> Result<Collection, Refused> {
        let ask = Ask::Join(Secret(code.into()));
        let (id, _, sharing) = self.shared.call(&ask, wire::decode_joined).await?;
        Ok(self.collection(id, sharing))
    }

    /// The collections this program may use, by name, as far as they are known on this device now.
    /// One that is missing isn't gone: only `FixRequest` 200 from
    /// [`open_collection`](Self::open_collection), or [`Cause::Gone`](crate::Cause::Gone), says
    /// that. Until then keep what you have of it.
    pub async fn collections(&self) -> Result<Vec<Name>, Refused> {
        let ask = Ask::Collections;
        let all = self.shared.call(&ask, wire::decode_collections).await?;
        Ok(all.iter().map(PolicyId::prefix).collect())
    }

    /// The collection called `name`, as [`collections`](Self::collections) gives it.
    pub async fn open_collection(&self, name: &Name) -> Result<Collection, Refused> {
        let id = PolicyId::of_prefix(name).ok_or_else(refusal::not_a_collection)?;
        let ask = Ask::Open(id.clone());
        let sharing = self.shared.call(&ask, wire::decode_sharing).await?;
        Ok(self.collection(id, sharing))
    }

    /// Whether the collections are kept up to date while no program uses them; with `set`, from
    /// now on so. [`KeepSyncing::Ask`]: ask the person once, then say what they chose. Refused to
    /// an app in a sandbox (`FixLocal` 201).
    pub async fn keep_syncing(&self, set: Option<bool>) -> Result<KeepSyncing, Refused> {
        let ask = Ask::KeepSyncing(set);
        self.shared.call(&ask, wire::decode_syncing).await
    }

    /// What this program is told without asking, so far and from now on: what a person should
    /// hear of, a collection whose lists don't agree, a right that ended. All but the last are
    /// told again whenever the program that keeps the collections was started again.
    pub fn news(&self) -> NewsStream {
        let (so_far, comes) = self.shared.news.listen();
        let comes = futures::stream::unfold(comes, |mut comes| async {
            loop {
                match comes.recv().await {
                    Ok(news) => return Some((news, comes)),
                    Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => return None,
                }
            }
        });
        let so_far = futures::stream::iter(so_far);
        NewsStream(Box::pin(futures::StreamExt::chain(so_far, comes)))
    }

    /// End the connection, and with it every stream there is still. While a [`Collection`] is in
    /// use it is refused (`FixRequest` 194), and ends once the last of them is dropped.
    pub async fn close(self) -> Result<(), Refused> {
        if Arc::strong_count(&self.used) > 1 {
            return Err(refusal::in_use());
        }
        self.shared.closed.cancel();
        let conn = self.shared.held.lock().await.conn.take();
        if let Some(conn) = conn {
            if let Some(channels) = conn.channels.get() {
                channels.close().await;
            }
            conn.core.link.end.cancel();
        }
        Ok(())
    }
}

impl Collection {
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// Who it is for. A label: who really is in it say its [`members`](Self::members).
    pub fn sharing(&self) -> Sharing {
        self.sharing
    }

    /// Save `bytes` at `path` over what stands there. It is on the disk once this returns, and it
    /// was saved once, also when the program that keeps the collections ended meanwhile. If that
    /// can't be told, it is refused `RetryLater` 196: read what stands, then decide.
    ///
    /// What can't be opened here yet, as [`read`](Self::read) says, it doesn't replace: both stand
    /// at the path, and whoever can open both sees two `heads`. Save there only if the person wants
    /// to, never a default of the program's.
    ///
    /// It waits for nobody else and not for the network. What goes into a shared collection is
    /// sealed for its readers, and where that can't be done now it is refused at once,
    /// `RetryLater`, naming who can help: 65, the owner's devices disagree about who is in, and
    /// the owner has to decide; 66, somebody took a key back, and a device of the owner's has to
    /// make a new list first (on the owner's own device that is done meanwhile, within 2 s); 67,
    /// the key hasn't come yet, as right after joining. Keep the text and save it again later.
    ///
    /// # Errors
    ///
    /// `AskOwner` 128 for a person who may not write; [`NOT_ALLOWED`](crate::NOT_ALLOWED) for an
    /// app that may not, `FixLocal` 200 for one that stored as much as it may; `RetryLater` 128
    /// while nobody's right is known, 65 to 67 while nothing can be sealed for the readers;
    /// `FixRequest` 128 for a path of no or more than [`PATH_MAX`](crate::PATH_MAX) octets, 130 for
    /// a value over [`VALUE_MAX`](crate::VALUE_MAX), 192 for a path with a part named `KEY`, 204
    /// for no octets.
    pub async fn put(&self, path: &Name, bytes: Bytes) -> Result<VersionName, Refused> {
        if bytes.is_empty() {
            return Err(refusal::nothing_to_save());
        }
        let saved = self.shared.put(&self.id, path, bytes).await?;
        saved.ok_or_else(|| refusal::upgrade("it saved something and names no version"))
    }

    /// Remove what stands at `path`, as [`put`](Self::put) saves. If nothing does, nothing is
    /// done; if that can't be told, it is refused `RetryLater` 67, however long that lasts.
    pub async fn remove(&self, path: &Name) -> Result<(), Refused> {
        let done = self.shared.put(&self.id, path, Bytes::new()).await;
        done.map(drop)
    }

    /// What stands at `path` now, fetched from the others if it isn't here; `None` for nothing.
    /// More than one of `heads` were saved at the same time by several; the next `put` joins them.
    ///
    /// **Not `None` but `RetryLater` 67** while something in the collection can't be opened here
    /// yet, as on a new device before its keys come: it doesn't even say where it lies, so it may
    /// be this. What the program would save where there is nothing it must not save then. The key
    /// may never come, so 10 minutes after the first such was met here it is `None` all the same: a
    /// save then stands beside it.
    ///
    /// **[`Kept::by`] is who wrote the value.** When a person removes one of their devices,
    /// another of theirs may save a value of somebody else's again, for it would be lost or show
    /// an older one otherwise. `by` still names the one who wrote it, and `said_again_by` the
    /// device that saved it again, **if this device can check that**. It can't when the first
    /// version, or one of the lost device's between them, never came here, when the first writer
    /// may no longer be believed, or when the value is sealed and has over 4 MiB: then `by` is who
    /// saved it again. So one device may show another person than the next, for good, and it can
    /// change later for the same `version`: a stream gives it once more then. The value is right in
    /// every case. An app that must always show who said something, as a chat, saves each as an
    /// object of its own at a path nobody else writes.
    pub async fn read(&self, path: &Name) -> Result<Option<Kept>, Refused> {
        let ask = Ask::Read {
            of: self.id.clone(),
            path: path.clone(),
        };
        let read = |b: &Bytes| wire::decode_read(b, path);
        self.shared.call(&ask, read).await
    }

    /// The value of `v`, one of the `heads` of something kept here.
    pub async fn value(&self, v: &VersionName) -> Result<Bytes, Refused> {
        let ask = Ask::Value {
            of: self.id.clone(),
            version: v.clone(),
            fetch: true,
        };
        self.shared.call(&ask, |b| Ok(b.clone())).await
    }

    /// What stands under `what`, then every change of it and every message sent there from now
    /// on; who wrote what is kept says [`Kept::by`], as [`read`](Self::read) explains.
    pub async fn get(&self, what: Select) -> Result<Items, Refused> {
        Items::open(Arc::clone(&self.shared), self.id.clone(), what).await
    }

    /// Send `bytes` to everyone who listens at `path` now; nothing is kept. Returns once it is
    /// queued. While your own streams have no room for it, it waits: read them in another task.
    ///
    /// If the program that keeps the collections ends meanwhile, it is `RetryLater` 134: whether
    /// anybody got it isn't known.
    pub async fn emit(&self, path: &Name, bytes: Bytes, mode: Mode) -> Result<(), Refused> {
        for _ in 0..2 {
            let conn = self.shared.conn().await?;
            if conn.core.link.sandboxed {
                let ask = Ask::Emit {
                    of: self.id.clone(),
                    path: path.clone(),
                    mode,
                    message: Load::of(&bytes),
                };
                let octets = Some(bytes.clone());
                match conn.core.link.ask(&ask, octets, |_| Ok(())).await {
                    Err(Fail::Ended { heard: false }) => continue,
                    done => return Ok(done?),
                }
            }
            let live = self.live(&conn).await;
            let sent = match live {
                Ok(live) => live.emit(path, bytes.clone(), mode).await,
                Err(e) => Err(e),
            };
            match sent {
                Err(e) if has_ended(&e) => conn.core.link.end.cancel(),
                done => return done,
            }
        }
        Err(refusal::ended())
    }

    /// The live half of this collection over `conn`.
    async fn live(&self, conn: &Arc<Conn>) -> Result<Live, Refused> {
        if let Some((over, live)) = &*self.live.lock()
            && Arc::ptr_eq(over, conn)
        {
            return Ok(live.clone());
        }
        let live = self.shared.channels(conn).await?.at(&self.id);
        *self.live.lock() = Some((Arc::clone(conn), live.clone()));
        Ok(live)
    }

    /// Who is in it.
    pub async fn members(&self) -> Result<Members, Refused> {
        let ask = Ask::Members(self.id.clone());
        let members = self.shared.call(&ask, wire::decode_members).await?;
        *self.seen.lock() = Some(members.version.clone());
        Ok(members)
    }

    /// `person` is in it no more. If something they wrote would be lost by it to everybody,
    /// nothing is done and the answer says how much: ask, then call again with that as `agreed`.
    /// Only its owner may. From the moment this returns nothing is sealed for them here.
    pub async fn let_go(&self, person: &Name, agreed: Option<Lost>) -> Result<LetGo, Refused> {
        // Who is in it now: somebody let go before and let in again since is let go once more.
        // Who isn't its owner, and may not be told, is refused below.
        let conn = self.shared.conn().await?;
        let owns = conn.core.link.st.lock().mine.signer.person == self.id.owner;
        if owns && (agreed.is_none() || self.seen.lock().is_none()) {
            self.members().await?;
        }
        let ask = Ask::LetGo {
            of: self.id.clone(),
            person: person.clone(),
            seen: self.seen.lock().clone(),
            agreed,
        };
        self.shared.call(&ask, wire::decode_let_go).await
    }

    /// A code that lets one person in. Its text is shown once and kept nowhere; if it couldn't
    /// be shown (`RetryLater` 195), close it in [`codes`](Self::codes) and make another.
    pub async fn invite(&self, o: Offer) -> Result<Code, Refused> {
        let ask = Ask::Invite {
            of: self.id.clone(),
            offer: o,
        };
        for _ in 0..2 {
            let conn = self.shared.conn().await?;
            match conn.core.link.ask(&ask, None, wire::decode_code).await {
                Err(Fail::Ended { heard: false }) => {}
                Err(Fail::Ended { heard: true }) => return Err(refusal::code_not_shown()),
                done => return Ok(done?),
            }
        }
        Err(refusal::no_service("it ended twice while it was asked"))
    }

    /// This device's codes for this collection.
    pub async fn codes(&self) -> Result<Vec<CodeEntry>, Refused> {
        let ask = Ask::Codes(self.id.clone());
        self.shared.call(&ask, wire::decode_codes).await
    }

    /// End the code `id`; if somebody is in by it, it counts as used.
    pub async fn close_code(&self, id: [u8; 16]) -> Result<(), Refused> {
        let ask = Ask::CloseCode {
            of: self.id.clone(),
            id,
        };
        self.shared.call(&ask, |_| Ok(())).await
    }

    /// Leave it: it is somebody else's, and this person wants it no more. It goes from all their
    /// devices, except what was read or written there; whose it is isn't told, and lets them in
    /// again by a new code. `FixRequest` 208 for one's own.
    pub async fn leave(&self) -> Result<(), Refused> {
        let ask = Ask::Leave(self.id.clone());
        self.shared.call(&ask, |_| Ok(())).await
    }

    /// Whom its lists agree on and whom only some name, if they don't agree: then nobody can
    /// write in it until a person says who is in, with [`settle`](Self::settle).
    pub async fn split(&self) -> Result<Option<Split>, Refused> {
        let ask = Ask::Split(self.id.clone());
        self.shared.call(&ask, wire::decode_split).await
    }

    /// End the split: beside its writers, just `readers` are in.
    pub async fn settle(&self, readers: &[Name]) -> Result<(), Refused> {
        let ask = Ask::Settle {
            of: self.id.clone(),
            people: readers.to_vec(),
        };
        self.shared.call(&ask, |_| Ok(())).await
    }
}
