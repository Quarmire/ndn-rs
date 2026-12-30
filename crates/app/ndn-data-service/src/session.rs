//! Other programs of the person on this device, each over a socket (`docs/specs/data-service.md`,
//! §7b and §7d): who is taken in, what each may ask, what it is told and in which order.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use futures::future::BoxFuture;
use futures::stream::FuturesUnordered;
use ndn_channel::{Core, Epoch};
use ndn_data_client::Alert;
use ndn_data_client::wire::{self, Ask, Hello, Mine, Push, Record, Welcome, broken};
use ndn_notice::Changed;
use ndn_packet::fields::FieldError;
use ndn_policy::{PolicyId, Signer};
use ndn_refusal::Refused;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, broadcast, mpsc};
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::agent::{AppId, Right};
use crate::answers::{Arriving, Asker, Came};
use crate::apps::Caller;
use crate::budget::{Of, Place};
use crate::out::{Answer, By, Out};
use crate::peer::{Peer, Whose};
use crate::refusal;
use crate::service::Parts;

/// How long a program may take to say who it is.
const HELLO_WITHIN: Duration = Duration::from_secs(5);
/// The signers one session hears of; past them, the one named longest ago is forgotten.
const SIGNERS_MAX: usize = 4_096;
/// The streams of one session.
const STREAMS_MAX: usize = 64;
/// How long a program that has room for what it sends may send nothing.
const SENDS_WITHIN: Duration = Duration::from_secs(10);

/// Who is at the other end of a socket.
pub(crate) enum Comes {
    /// A process, that shows a pass of the agent's.
    With(Peer),
    /// This program knows: the process that does it for them, and for whom.
    Known(u32, Caller),
}

impl Comes {
    fn pid(&self) -> Option<u32> {
        match self {
            Comes::With(peer) => peer.pid(),
            Comes::Known(pid, _) => Some(*pid),
        }
    }

    fn whose(&self) -> Whose {
        match self {
            Comes::With(peer) => peer.whose(),
            Comes::Known(_, Caller::App(id)) => Whose::Sandbox(Some(id.to_string())),
            Comes::Known(pid, _) => Whose::Process(Some(*pid)),
        }
    }
}

/// A request that runs.
struct Asked {
    stop: CancellationToken,
    by: By,
    /// It ends by itself, and says what came of it.
    saves: bool,
}

struct Session {
    parts: Arc<Parts>,
    asker: Asker,
    out: Arc<Out>,
    /// The epoch of each collection it hears of, and the one told last; none in a sandbox.
    open: BTreeMap<PolicyId, (Epoch, u64)>,
    /// By the digest of the key: what was told, and when it was named last.
    signers: HashMap<[u8; 32], (Signer, Result<u64, Refused>, u64)>,
    named: u64,
    mine: Mine,
    /// What decided who stands, when that was told.
    rights: u64,
    /// The collections an app in a sandbox used.
    used: BTreeSet<PolicyId>,
    /// The splits told.
    splits: Arc<BTreeSet<PolicyId>>,
    asked: HashMap<u32, Asked>,
    /// What comes behind requests, and when the last of it did.
    arriving: HashMap<u32, Arriving>,
    arrived: Instant,
    streams: HashMap<u32, DropGuard>,
}

impl Parts {
    /// Moves when a key may stand otherwise than before.
    fn rights(&self) -> u64 {
        let marks = self.validator.suspect_marks().map_or(0, |m| m.epoch());
        self.validator.keyring().generation() + marks + self.renewals.load(Ordering::SeqCst)
    }

    /// Speak with a program of this person over `socket` until one of the two ends.
    pub(crate) async fn attend_to<S>(self: Arc<Self>, socket: S, comes: Comes)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let pid = comes.pid();
        let (mut from, mut to) = tokio::io::split(socket);
        let Some(greeting) = self.budgets.greets(comes.whose()) else {
            tracing::warn!(
                ?pid,
                "too many connections say nothing; another one is closed"
            );
            return;
        };
        let hello = wire::read_record(&mut from, wire::HELLO_MAX);
        let Ok(Ok(Some(hello))) = tokio::time::timeout(HELLO_WITHIN, hello).await else {
            return;
        };
        drop(greeting);
        let (comes_behind, behind) = mpsc::unbounded_channel();
        let taken = self.take_in(&hello, comes, comes_behind).await;
        let (session, label) = match taken {
            Ok(taken) => taken,
            Err(e) => return refuse(&mut to, pid, &e).await,
        };
        let program = Arc::clone(&session.asker.program);
        let _place: Place<'_> = match self.budgets.enters(&program) {
            Ok(place) => place,
            Err(e) => return refuse(&mut to, pid, &e).await,
        };
        let welcome = Welcome {
            mine: session.mine.clone(),
            sandboxed: session.is_restricted(),
        };
        let welcome = wire::record(wire::WELCOME, 0, &welcome.encode());
        let out = Arc::clone(&session.out);
        let (records, next) = mpsc::channel(1);
        let reads = async {
            while let Some(record) = wire::read_record(&mut from, wire::RECORD_MAX).await? {
                if records.send(record).await.is_err() {
                    break;
                }
            }
            Ok(())
        };
        let writes = async {
            tokio::time::timeout(HELLO_WITHIN, to.write_all(&welcome)).await??;
            out.write(&mut to).await
        };
        let done: io::Result<()> = tokio::select! {
            r = reads => r,
            r = writes => r,
            r = session.work(next, behind) => r,
        };
        if let Err(e) = done {
            tracing::info!(?pid, label, %e, "a program's session is closed");
            // In the middle of a record nothing else can be said.
            if e.kind() == io::ErrorKind::InvalidData && !out.is_amid() {
                refuse(&mut to, pid, &refusal::closed(e)).await;
            }
        }
    }

    async fn take_in(
        self: &Arc<Self>,
        hello: &Record,
        comes: Comes,
        behind: mpsc::UnboundedSender<(u32, Arriving)>,
    ) -> Result<(Session, String), Refused> {
        if hello.typ != wire::HELLO {
            return Err(refusal::upgrade("it does not greet"));
        }
        let hello = Hello::decode(&hello.body).map_err(|e| match e {
            FieldError::Unknown(_) => refusal::old_service(e),
            FieldError::Shape(_) => refusal::upgrade(e),
        })?;
        let (theirs, ours) = (hello.version, wire::VERSION);
        if theirs != ours {
            let speaks = format!("the app speaks {theirs}, ndn-agent {ours}");
            return Err(match theirs < ours {
                true => refusal::old_app(speaks),
                false => refusal::old_service(speaks),
            });
        }
        let (pid, who) = match comes {
            Comes::Known(pid, who) => (pid, who),
            Comes::With(peer) => {
                let who = tokio::time::timeout(HELLO_WITHIN, self.agent.who(&hello.pass)).await;
                let app = who.map_err(|_| refusal::agent_silent())??;
                if !peer.is(app.pid) {
                    return Err(refusal::not_its_pass());
                }
                let who = match app.id {
                    AppId::Regular => Caller::Person,
                    AppId::Restricted(id) => Caller::App(id.into()),
                };
                (app.pid, who)
            }
        };
        let core = self.feed.core();
        let rights = self.rights();
        let session = Session {
            mine: mine(&*core)?,
            parts: Arc::clone(self),
            asker: Asker {
                program: self.budgets.program(Of::new(&who, pid)),
                who,
                core,
                comes: behind,
                late: Arc::default(),
            },
            out: Arc::default(),
            open: BTreeMap::new(),
            signers: HashMap::new(),
            named: 0,
            rights,
            used: BTreeSet::new(),
            splits: Arc::default(),
            asked: HashMap::new(),
            arriving: HashMap::new(),
            arrived: Instant::now(),
            streams: HashMap::new(),
        };
        Ok((session, hello.label))
    }
}

/// Say why nobody is taken in.
async fn refuse(to: &mut (impl AsyncWrite + Unpin), pid: Option<u32>, e: &Refused) {
    tracing::info!(?pid, why = %e.why, "a program is told why it is not spoken with");
    let no = wire::record(wire::REFUSED, 0, &wire::encode_refused(e));
    let _ = tokio::time::timeout(HELLO_WITHIN, async {
        to.write_all(&no).await?;
        to.shutdown().await
    })
    .await;
}

fn mine(core: &dyn Core) -> Result<Mine, Refused> {
    let signer = core.me()?;
    Ok(Mine {
        until: core.stands(&signer),
        chain: core.chain(),
        signer,
    })
}

/// What an app in a sandbox needs for `ask` where it names a collection.
fn needs(ask: &Ask) -> Right {
    match ask {
        Ask::Put { .. } | Ask::Emit { .. } => Right::Write,
        Ask::Invite { .. } | Ask::Codes(_) | Ask::CloseCode { .. } | Ask::LetGo { .. } => {
            Right::Own
        }
        Ask::Split(_) | Ask::Settle { .. } | Ask::Leave(_) => Right::Own,
        _ => Right::Read,
    }
}

/// The requests that run; nothing comes of one that was given up.
type Running = FuturesUnordered<BoxFuture<'static, (u32, Option<Result<Came, Refused>>)>>;

impl Session {
    fn is_restricted(&self) -> bool {
        matches!(self.asker.who, Caller::App(_))
    }

    async fn work(
        mut self,
        mut next: mpsc::Receiver<Record>,
        mut behind: mpsc::UnboundedReceiver<(u32, Arriving)>,
    ) -> io::Result<()> {
        let mut ticks = self.asker.core.moved();
        let mut allowed = self.parts.apps.moved();
        let mut splits = self.parts.splits.subscribe();
        splits.mark_changed();
        let (so_far, mut alerts) = self.parts.alerts.listen();
        so_far.into_iter().try_for_each(|a| self.alert(a))?;
        let mut running = Running::new();
        let too_late = Arc::clone(&self.asker.late);
        loop {
            let late = self.arrived + SENDS_WITHIN;
            tokio::select! {
                record = next.recv() => match record {
                    Some(record) => self.take(record, &running)?,
                    None => std::future::pending().await,
                },
                Some((request, came)) = running.next() => {
                    if let Some(came) = came
                        && let Some(asked) = self.asked.remove(&request)
                    {
                        self.came(request, asked, came)?;
                    }
                }
                Some((request, arriving)) = behind.recv() => {
                    // Given up meanwhile, it is nobody's.
                    if self.asked.contains_key(&request) {
                        self.out.more(request, arriving.size as u64);
                        self.arriving.insert(request, arriving);
                        self.arrived = Instant::now();
                    }
                }
                () = too_late.notified() => {
                    return Err(broken("a value as large as this one may take 10 s, and 1 s for \
                                       each MiB, and it took longer"));
                }
                () = tokio::time::sleep_until(late), if !self.arriving.is_empty() => {
                    return Err(broken("it takes up room and sends nothing"));
                }
                r = ticks.changed() => {
                    if r.is_err() {
                        return Ok(());
                    }
                    self.tell()?;
                }
                Ok(()) = allowed.changed() => self.lose()?,
                Ok(()) = splits.changed() => {
                    let now = Arc::clone(&splits.borrow_and_update());
                    self.split(&now)?;
                }
                alert = alerts.recv() => match alert {
                    Ok(alert) => self.alert(alert)?,
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                },
            }
        }
    }

    /// Whether `ask` may be asked, and by what right.
    fn may(&self, ask: &Ask) -> Result<By, Refused> {
        let own_channels = matches!(ask, Ask::Emit { .. } | Ask::Get { .. });
        let for_the_person = matches!(
            ask,
            Ask::KeepSyncing(_)
                | Ask::Parties(_)
                | Ask::MayRead(_)
                | Ask::Authenticate { .. }
                | Ask::Objects { .. }
                | Ask::Together { .. }
        );
        match self.is_restricted() {
            true if for_the_person => return Err(refusal::not_from_a_sandbox()),
            false if own_channels => return Err(refusal::own_channels()),
            _ => {}
        }
        let Some(p) = ask.of() else { return Ok(None) };
        let right = needs(ask);
        self.parts.may(&self.asker.who, p, right)?;
        Ok(Some((p.clone(), right)))
    }

    fn take(&mut self, record: Record, running: &Running) -> io::Result<()> {
        let request = record.request;
        match record.typ {
            wire::STOP => {
                if let Some(asked) = self.asked.remove(&request)
                    && !asked.saves
                {
                    asked.stop.cancel();
                }
                self.arriving.remove(&request);
                self.streams.remove(&request);
                self.out.stop(request);
                return Ok(());
            }
            wire::MORE => {
                let octets = wire::decode_more(&record.body).map_err(broken)?;
                self.out.took(request, octets);
                return Ok(());
            }
            wire::PART => return self.arrives(request, &record.body),
            wire::CLOSE => {
                for p in wire::decode_collections(&record.body).map_err(broken)? {
                    self.open.remove(&p);
                }
                return Ok(());
            }
            _ => {}
        }
        let ask = match Ask::decode(record.typ, &record.body) {
            // Of a newer program: what is told is left out, what is asked is refused, by itself.
            Err(FieldError::Unknown(_)) if request == 0 => return Ok(()),
            Err(e @ FieldError::Unknown(_)) => Err(refusal::old_service(e)),
            ask => Ok(ask.map_err(broken)?),
        };
        // One whose answer it just read may be counted as unread for a moment still.
        if request == 0
            || self.asked.contains_key(&request)
            || self.streams.contains_key(&request)
            || self.asked.len() >= wire::ASKS_MAX
            || self.asked.len() + self.out.unread() >= 2 * wire::ASKS_MAX
        {
            return Err(broken("it asks more, or otherwise, than was agreed"));
        }
        let ask = match ask {
            Ok(ask) => ask,
            Err(e) => {
                self.out.answer(request, None, Err(e));
                return Ok(());
            }
        };
        let by = match (self.may(&ask), ask.of()) {
            (Ok(by), Some(p)) => self.hears_of(p)?.map(|()| by),
            (by, _) => by,
        };
        let by = match by {
            Ok(by) => by,
            Err(e) => {
                self.out.answer(request, None, Err(e));
                return Ok(());
            }
        };
        let stop = CancellationToken::new();
        let asked = Asked {
            stop: stop.clone(),
            by,
            saves: matches!(ask, Ask::Put { .. }),
        };
        self.asked.insert(request, asked);
        let (parts, asker) = (Arc::clone(&self.parts), self.asker.clone());
        running.push(Box::pin(async move {
            let came = asker.answer(parts, request, ask);
            (request, stop.run_until_cancelled(came).await)
        }));
        Ok(())
    }

    /// A part of what a request brings. Those of one that was refused or given up are nobody's.
    fn arrives(&mut self, request: u32, part: &Bytes) -> io::Result<()> {
        let Some(mut a) = self.arriving.remove(&request) else {
            return Ok(());
        };
        self.arrived = Instant::now();
        a.got.extend_from_slice(part);
        match (part.is_empty(), a.got.len()) {
            (true, n) if n == a.size => {
                let _ = a.tell.send(a.got.freeze());
                Ok(())
            }
            // Each but the last is whole: else a few octets now and then would hold the room.
            (false, n) if n == a.size || n < a.size && part.len() == wire::PART_MAX => {
                self.arriving.insert(request, a);
                Ok(())
            }
            _ => Err(broken("a value isn't as long as it says")),
        }
    }

    /// From now on it hears of `p`, or, in a sandbox, of its right to it.
    fn hears_of(&mut self, p: &PolicyId) -> io::Result<Result<(), Refused>> {
        if self.is_restricted() {
            self.used.insert(p.clone());
            return Ok(Ok(()));
        }
        if self.open.contains_key(p) {
            return Ok(Ok(()));
        }
        if self.open.len() >= wire::OPEN_MAX {
            return Ok(Err(refusal::too_many_open()));
        }
        let epoch = self.asker.core.epoch_of(p);
        let now = epoch();
        self.open.insert(p.clone(), (epoch, now));
        self.out.told(&Push::Epoch(p.clone(), now))?;
        Ok(Ok(()))
    }

    /// Tell what changed before `came`, then that.
    fn came(&mut self, request: u32, asked: Asked, came: Result<Came, Refused>) -> io::Result<()> {
        self.tell()?;
        // The person may have changed their mind meanwhile.
        let still = match &asked.by {
            Some((p, right)) if !asked.saves => self.parts.may(&self.asker.who, p, *right),
            _ => Ok(()),
        };
        let answer = match still.and(came) {
            Err(e) => Err(self.parts.as_told(e)),
            Ok(Came::Answer(answer)) => Ok(answer),
            Ok(Came::Signer(signer)) => {
                let until = self.asker.core.stands(&signer);
                let octets = wire::encode_known(&signer, &until);
                self.names(signer, until)?;
                Ok(Answer::short(octets))
            }
            Ok(Came::Items(_)) if self.streams() >= STREAMS_MAX => Err(refusal::too_many_streams()),
            Ok(Came::Items(items)) => {
                let begins = Ok(Answer::short(Bytes::new()));
                self.out.answer(request, asked.by.clone(), begins);
                let (stop, freed) = (CancellationToken::new(), Arc::<Notify>::default());
                self.streams.insert(request, stop.clone().drop_guard());
                let (out, program) = (Arc::clone(&self.out), Arc::clone(&self.asker.program));
                let of = Arc::clone(&program);
                self.out.flows(request, asked.by, of, Arc::clone(&freed));
                let parts = Arc::clone(&self.parts);
                let gives = parts.give(items, (out, program), request, freed);
                self.parts.run(async move {
                    stop.run_until_cancelled(gives).await;
                });
                return Ok(());
            }
        };
        // What is saved is saved, whatever the app may do by the time it hears so.
        let by = if asked.saves { None } else { asked.by };
        self.out.answer(request, by, answer);
        Ok(())
    }

    /// How many streams there are; those that ended by themselves are let go.
    fn streams(&mut self) -> usize {
        let out = &self.out;
        self.streams.retain(|n, _| out.takes_kept(*n).is_some());
        self.streams.len()
    }

    /// From now on it hears whether `signer` stands.
    fn names(&mut self, signer: Signer, until: Result<u64, Refused>) -> io::Result<()> {
        self.named += 1;
        let digest = signer.key_digest;
        self.signers.insert(digest, (signer, until, self.named));
        if self.signers.len() > SIGNERS_MAX
            && let Some(oldest) = (self.signers.iter())
                .min_by_key(|(_, known)| known.2)
                .map(|(digest, _)| *digest)
        {
            self.signers.remove(&oldest);
            self.out.told(&Push::Stands {
                digest: oldest,
                until: None,
            })?;
        }
        Ok(())
    }

    /// An app in a sandbox may not do any more what it did until now: what runs for it ends, and
    /// nothing of it goes out.
    fn lose(&mut self) -> io::Result<()> {
        let Caller::App(app) = &self.asker.who else {
            return Ok(());
        };
        let (app, why) = (Arc::clone(app), refusal::not_allowed());
        for p in std::mem::take(&mut self.used) {
            let now = self.parts.apps.right(&app, &p);
            let lost = |by: &By| (by.as_ref()).is_some_and(|(of, r)| *of == p && now < Some(*r));
            let gone: Vec<u32> = (self.asked.iter())
                .filter(|(_, a)| !a.saves && lost(&a.by))
                .map(|(request, _)| *request)
                .collect();
            for request in gone {
                if let Some(asked) = self.asked.remove(&request) {
                    asked.stop.cancel();
                    self.arriving.remove(&request);
                    self.out.answer(request, asked.by, Err(why.clone()));
                }
            }
            self.out.lose(&p, now, &why);
            match now {
                Some(_) => {
                    self.used.insert(p);
                }
                None => self.out.told(&Push::Ended(p, why.clone()))?,
            }
        }
        Ok(())
    }

    /// Tell of the splits that are new among `now`, if it may settle them.
    fn split(&mut self, now: &Arc<BTreeSet<PolicyId>>) -> io::Result<()> {
        for p in now.difference(&self.splits) {
            let may = match &self.asker.who {
                Caller::Service | Caller::Person => true,
                Caller::App(app) => self.parts.apps.right(app, p) == Some(Right::Own),
            };
            if may {
                self.out.told(&Push::Needs(p.clone()))?;
            }
        }
        self.splits = Arc::clone(now);
        Ok(())
    }

    fn alert(&self, alert: Alert) -> io::Result<()> {
        match self.is_restricted() {
            true => Ok(()),
            false => self.out.told(&Push::Alert(alert)),
        }
    }

    /// Tell everything that changed: who stands and what changed first, then the epochs, so
    /// that who sees an epoch move knows the rest already. An app in a sandbox has no use for it,
    /// and would learn of what it may not use.
    fn tell(&mut self) -> io::Result<()> {
        if self.is_restricted() {
            return Ok(());
        }
        let mut moved = Vec::new();
        for (p, (epoch, told)) in &mut self.open {
            let now = epoch();
            if now != *told {
                *told = now;
                moved.push((p.clone(), now));
            }
        }
        if !moved.is_empty() {
            self.parts.feed.turn();
        }
        let rights = self.parts.rights();
        if rights != self.rights {
            self.rights = rights;
            for (digest, (signer, told, _)) in &mut self.signers {
                let now = self.asker.core.stands(signer);
                if now != *told {
                    self.out.told(&Push::Stands {
                        digest: *digest,
                        until: Some(now.clone()),
                    })?;
                    *told = now;
                }
            }
            let mine = mine(&*self.asker.core).map_err(broken)?;
            if mine != self.mine {
                self.out.told(&Push::Mine(mine.clone()))?;
                self.mine = mine;
            }
        }
        match self.asker.core.take_changed() {
            Changed::All => self.out.told(&Push::Changed(Changed::All))?,
            Changed::These(mut these) => {
                these.retain(|(p, _)| self.open.contains_key(p));
                if !these.is_empty() {
                    self.out.told(&Push::Changed(Changed::These(these)))?;
                }
            }
        }
        for (p, now) in moved {
            self.out.told(&Push::Epoch(p, now))?;
        }
        Ok(())
    }
}
