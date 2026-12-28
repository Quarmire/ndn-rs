//! Other programs of the person on this device, each over a socket (`docs/specs/data-service.md`,
//! Another program's data core): who is taken in, what each is told and in which order, and how
//! much memory each may take.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use futures::future::BoxFuture;
use futures::stream::FuturesUnordered;
use ndn_channel::{Core, Epoch};
use ndn_data_client::wire::{self, Ask, Done, Hello, Mine, PART_MAX, Push, Record, broken};
use ndn_notice::Changed;
use ndn_object::{VersionName, envelope};
use ndn_policy::{PolicyId, Signer};
use ndn_refusal::Refused;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

use crate::feed::FeedCore;
use crate::peer::{Peer, Whose};
use crate::refusal;
use crate::service::Parts;

/// The sessions at once.
const SESSIONS_MAX: usize = 64;
/// How long a program may take to say who it is.
const HELLO_WITHIN: Duration = Duration::from_secs(5);
/// The connections at once that have not said so yet, in all and of one program.
const GREETING_MAX: usize = 16;
const GREETING_OF_ONE: usize = 2;
/// The collections one session hears of.
const OPEN_MAX: usize = 256;
/// The signers one session hears of; past them, the one named longest ago is forgotten.
const SIGNERS_MAX: usize = 4_096;
/// The octets told and not read yet.
const TOLD_MAX: usize = 4 << 20;
/// The requests of one program that wait for room.
const WAITING_MAX: usize = 32;
/// How long a program that takes up room may read nothing.
const READS_WITHIN: Duration = Duration::from_secs(10);
/// The octets a permit stands for.
const UNIT: u64 = 1024;

/// What the programs take up.
pub(crate) struct Budgets {
    sessions: Arc<Semaphore>,
    /// How many of whose haven't said who they are.
    greeting: Mutex<HashMap<Whose, usize>>,
    /// By process.
    programs: Mutex<HashMap<u32, Weak<Program>>>,
    /// The one value at a time that is larger than a program's room.
    large: Arc<Semaphore>,
    units: u32,
}

/// The room of one program, over all its sessions.
struct Program {
    room: Arc<Semaphore>,
    waiting: AtomicUsize,
}

/// Room taken, until this is dropped.
struct Room {
    units: OwnedSemaphorePermit,
    large: Option<OwnedSemaphorePermit>,
}

impl Budgets {
    /// `octets`: how many the values on their way to one program may have together.
    pub(crate) fn new(octets: u64) -> Budgets {
        Budgets {
            sessions: Arc::new(Semaphore::new(SESSIONS_MAX)),
            greeting: Mutex::default(),
            programs: Mutex::default(),
            large: Arc::new(Semaphore::new(1)),
            units: u32::try_from(octets / UNIT).unwrap_or(u32::MAX),
        }
    }

    /// A place for one more that hasn't said who it is, if there is one.
    fn greets(&self, whose: Whose) -> Option<Greets<'_>> {
        let mut all = self.greeting.lock();
        let of_one = all.get(&whose).copied().unwrap_or(0);
        if of_one >= GREETING_OF_ONE || all.values().sum::<usize>() >= GREETING_MAX {
            return None;
        }
        all.insert(whose.clone(), of_one + 1);
        Some(Greets(self, whose))
    }

    fn program(&self, pid: u32) -> Arc<Program> {
        let mut all = self.programs.lock();
        all.retain(|_, p| p.strong_count() > 0);
        if let Some(known) = all.get(&pid).and_then(Weak::upgrade) {
            return known;
        }
        let new = Arc::new(Program {
            room: Arc::new(Semaphore::new(self.units as usize)),
            waiting: AtomicUsize::new(0),
        });
        all.insert(pid, Arc::downgrade(&new));
        new
    }

    /// How many octets of room the process `pid` takes up.
    #[cfg(test)]
    pub(crate) fn taken(&self, pid: u32) -> u64 {
        let of = self.programs.lock().get(&pid).and_then(Weak::upgrade);
        let free = of.map_or(self.units as usize, |p| p.room.available_permits());
        (self.units as usize - free) as u64 * UNIT
    }

    /// Room for `octets` of `of`, once there is some. What is larger than all of its room gets
    /// in when nothing else of it is on the way, and nobody's else that is so large.
    async fn take(&self, of: &Program, octets: u64) -> Result<Room, Refused> {
        let units = u32::try_from(octets.div_ceil(UNIT)).unwrap_or(u32::MAX);
        let waits = Waits::new(&of.waiting)?;
        let ended = |_| refusal::ended();
        let large = match units > self.units {
            true => {
                let one = Arc::clone(&self.large).acquire_owned().await;
                Some(one.map_err(ended)?)
            }
            false => None,
        };
        let of = Arc::clone(&of.room).acquire_many_owned(units.min(self.units));
        let units = of.await.map_err(ended)?;
        drop(waits);
        Ok(Room { units, large })
    }
}

impl Room {
    /// It is `octets` after all.
    fn shrink(&mut self, octets: u64) {
        let units = usize::try_from(octets.div_ceil(UNIT)).unwrap_or(usize::MAX);
        if self.large.is_none()
            && let Some(more) = self.units.num_permits().checked_sub(units)
        {
            drop(self.units.split(more));
        }
    }
}

/// A connection that hasn't said who it is, until this is dropped.
struct Greets<'a>(&'a Budgets, Whose);

impl Drop for Greets<'_> {
    fn drop(&mut self) {
        let mut all = self.0.greeting.lock();
        if let Some(n) = all.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                all.remove(&self.1);
            }
        }
    }
}

/// One of the requests that wait.
struct Waits<'a>(&'a AtomicUsize);

impl<'a> Waits<'a> {
    fn new(of: &'a AtomicUsize) -> Result<Waits<'a>, Refused> {
        let me = Waits(of);
        match of.fetch_add(1, Ordering::SeqCst) < WAITING_MAX {
            true => Ok(me),
            false => Err(refusal::no_room()),
        }
    }
}

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// What is to be written, in its order; the parts of long answers between the rest.
#[derive(Default)]
struct Out {
    st: Mutex<Queued>,
    ready: Notify,
}

#[derive(Default)]
struct Queued {
    /// Each with how many octets of it nobody asked for.
    records: VecDeque<(Line, usize)>,
    told: usize,
    long: VecDeque<Long>,
    /// How many of all these take up room.
    rooms: usize,
    /// The answers not written to their end.
    answers: usize,
}

/// The next record to write.
struct Line {
    record: Bytes,
    /// Freed once it is written.
    room: Option<Room>,
    /// An answer ends with it.
    ends: bool,
}

/// An answer in parts.
struct Long {
    request: u32,
    left: Bytes,
    room: Option<Room>,
}

impl Out {
    fn told(&self, push: &Push) -> io::Result<()> {
        let record = push.encode();
        let mut st = self.st.lock();
        st.told += record.len();
        if st.told > TOLD_MAX {
            return Err(broken("it reads nothing of what it is told"));
        }
        let octets = record.len();
        let line = Line {
            record,
            room: None,
            ends: false,
        };
        st.records.push_back((line, octets));
        self.ready.notify_one();
        Ok(())
    }

    /// How many answers aren't read yet.
    fn unread(&self) -> usize {
        self.st.lock().answers
    }

    fn answer(&self, request: u32, answer: Result<Answer, Refused>) {
        let mut st = self.st.lock();
        st.answers += 1;
        let (record, room, ends) = match answer {
            Err(e) => {
                let record = wire::record(wire::REFUSED, request, &wire::encode_refused(&e));
                (record, None, true)
            }
            Ok(Answer { octets, room }) if octets.len() <= PART_MAX => {
                let done = Done::Whole(octets).encode();
                (wire::record(wire::DONE, request, &done), room, true)
            }
            Ok(Answer { octets, room }) => {
                let done = Done::InParts(octets.len() as u64).encode();
                st.rooms += usize::from(room.is_some());
                st.long.push_back(Long {
                    request,
                    left: octets,
                    room,
                });
                (wire::record(wire::DONE, request, &done), None, false)
            }
        };
        st.rooms += usize::from(room.is_some());
        st.records.push_back((Line { record, room, ends }, 0));
        self.ready.notify_one();
    }

    /// Nobody waits for the rest of this answer.
    fn stop(&self, request: u32) {
        let mut st = self.st.lock();
        let st = &mut *st;
        st.long.retain(|l| {
            let stays = l.request != request;
            st.rooms -= usize::from(!stays && l.room.is_some());
            st.answers -= usize::from(!stays);
            stays
        });
    }

    fn next(&self) -> Option<Line> {
        let mut st = self.st.lock();
        if let Some((line, told)) = st.records.pop_front() {
            st.told -= told;
            st.rooms -= usize::from(line.room.is_some());
            return Some(line);
        }
        let mut long = st.long.pop_front()?;
        let part = long.left.split_to(long.left.len().min(PART_MAX));
        let record = wire::record(wire::PART, long.request, &part);
        let ends = part.is_empty();
        let room = match ends {
            true => {
                st.rooms -= usize::from(long.room.is_some());
                long.room
            }
            false => {
                st.long.push_back(long);
                None
            }
        };
        Some(Line { record, room, ends })
    }

    /// Write what there is, for ever.
    async fn write(&self, to: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        loop {
            let Some(line) = self.next() else {
                self.ready.notified().await;
                continue;
            };
            let mut left = &line.record[..];
            while !left.is_empty() {
                let some = to.write(left);
                let holds = line.room.is_some() || self.st.lock().rooms > 0;
                let n = match holds {
                    true => tokio::time::timeout(READS_WITHIN, some)
                        .await
                        .map_err(|_| broken("it takes up room and reads nothing"))??,
                    false => some.await?,
                };
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                left = &left[n..];
            }
            if line.ends {
                self.st.lock().answers -= 1;
            }
        }
    }
}

struct Answer {
    octets: Bytes,
    room: Option<Room>,
}

/// What came of a request.
enum Came {
    Answer(Answer),
    /// Whether they stand is read when it is told.
    Signer(Signer),
}

struct Session {
    parts: Arc<Parts>,
    core: Arc<FeedCore>,
    program: Arc<Program>,
    out: Arc<Out>,
    /// The epoch of each collection it hears of, and the one told last.
    open: BTreeMap<PolicyId, (Epoch, u64)>,
    /// By the digest of the key: what was told, and when it was named last.
    signers: HashMap<[u8; 32], (Signer, Result<u64, Refused>, u64)>,
    named: u64,
    mine: Mine,
    /// What decided who stands, when that was told.
    rights: u64,
    asked: HashMap<u32, CancellationToken>,
}

impl Parts {
    /// Moves when a key may stand otherwise than before.
    fn rights(&self) -> u64 {
        let marks = self.validator.suspect_marks().map_or(0, |m| m.epoch());
        self.validator.keyring().generation() + marks + self.renewals.load(Ordering::SeqCst)
    }

    /// Speak with a program of this person over `socket`, whose process is `peer`, until one of
    /// the two ends.
    pub(crate) async fn attend_to<S>(self: Arc<Self>, socket: S, peer: Peer)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let pid = peer.pid();
        let (mut from, mut to) = tokio::io::split(socket);
        let (Some(greeting), Ok(_place)) = (
            self.budgets.greets(peer.whose()),
            Arc::clone(&self.budgets.sessions).try_acquire_owned(),
        ) else {
            tracing::warn!(
                ?pid,
                "too many programs are connected; another one is turned away"
            );
            return;
        };
        let hello = wire::read_record(&mut from, wire::HELLO_MAX);
        let Ok(Ok(Some(hello))) = tokio::time::timeout(HELLO_WITHIN, hello).await else {
            return;
        };
        drop(greeting);
        let taken = self.take_in(&hello, &peer).await;
        let (session, label) = match taken {
            Ok(taken) => taken,
            Err(e) => {
                tracing::info!(?pid, why = %e.why, "a program is not taken in");
                let no = wire::record(wire::REFUSED, 0, &wire::encode_refused(&e));
                let _ = tokio::time::timeout(HELLO_WITHIN, async {
                    to.write_all(&no).await?;
                    to.shutdown().await
                })
                .await;
                return;
            }
        };
        let welcome = wire::record(wire::WELCOME, 0, &session.mine.encode());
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
            r = session.work(next) => r,
        };
        if let Err(e) = done {
            tracing::info!(?pid, label, %e, "a program's session is closed");
        }
    }

    async fn take_in(
        self: &Arc<Self>,
        hello: &Record,
        peer: &Peer,
    ) -> Result<(Session, String), Refused> {
        if hello.typ != wire::HELLO {
            return Err(refusal::other_version("it does not greet"));
        }
        let hello = Hello::decode(&hello.body).map_err(refusal::other_version)?;
        if hello.version != wire::VERSION {
            return Err(refusal::other_version(format_args!(
                "it speaks {}, this one {}",
                hello.version,
                wire::VERSION
            )));
        }
        let who = tokio::time::timeout(HELLO_WITHIN, self.agent.who(&hello.pass)).await;
        let app = who.map_err(|_| refusal::agent_silent())??;
        if !peer.is(app.pid) {
            return Err(refusal::not_its_pass());
        }
        let core = self.feed.core();
        let rights = self.rights();
        let session = Session {
            mine: mine(&core)?,
            parts: Arc::clone(self),
            core,
            program: self.budgets.program(app.pid),
            out: Arc::default(),
            open: BTreeMap::new(),
            signers: HashMap::new(),
            named: 0,
            rights,
            asked: HashMap::new(),
        };
        Ok((session, hello.label))
    }

    /// Answer `ask`; what is long takes its room first.
    async fn answer(&self, core: &FeedCore, program: &Program, ask: &Ask) -> Result<Came, Refused> {
        let octets = match ask {
            Ask::Value { of, version, fetch } => {
                let value = self.value(core, program, of, version, *fetch).await;
                return value.map(Came::Answer);
            }
            Ask::Authenticate { packet, carried } => {
                return core.authenticate(packet, carried).await.map(Came::Signer);
            }
            Ask::Parties(p) => {
                let (parties, epoch) = core.parties(p).await?;
                wire::encode_parties(&parties, epoch)
            }
            Ask::MayRead(p) => core.may_read(p).await.map(|()| Bytes::new())?,
            Ask::Objects { of, oids } => {
                let found = core.objects(of, oids.as_deref()).await?;
                wire::encode_found(found.as_ref())
            }
            Ask::Together { of, oids } => {
                let stands = core.together(of, oids).await?;
                wire::encode_standing(stands.as_ref())
            }
        };
        let room = self.budgets.take(program, octets.len() as u64).await?;
        Ok(Came::Answer(Answer {
            octets,
            room: Some(room),
        }))
    }

    async fn value(
        &self,
        core: &FeedCore,
        program: &Program,
        p: &PolicyId,
        v: &VersionName,
        fetch: bool,
    ) -> Result<Answer, Refused> {
        // The core opens whatever it is given.
        if v.keyword() != b"obj" || !self.policy.is_of(p, v.name()) {
            return Err(refusal::not_in_it(v.name()));
        }
        let held = self.objects.store().fetch(v.name())?;
        let held = held.map(|wire| envelope(&wire)).transpose()?;
        let size = held.as_ref().map_or(0, |e| match (e.blob, &e.inline) {
            (Some((size, _)), _) => size,
            (None, inline) => inline.as_ref().map_or(0, |v| v.len() as u64),
        });
        // Sealed and opened, both are there for a while.
        let sealed = held.is_some_and(|e| e.acl.is_some());
        let mut room = self
            .budgets
            .take(program, size * (1 + u64::from(sealed)))
            .await?;
        let octets = core.value(p, v, fetch).await?;
        room.shrink(octets.len() as u64);
        Ok(Answer {
            octets,
            room: Some(room),
        })
    }
}

fn mine(core: &FeedCore) -> Result<Mine, Refused> {
    let signer = core.me()?;
    Ok(Mine {
        until: core.stands(&signer),
        chain: core.chain(),
        signer,
    })
}

/// The requests that run; nothing comes of one that was given up.
type Running = FuturesUnordered<BoxFuture<'static, (u32, Option<Result<Came, Refused>>)>>;

impl Session {
    async fn work(mut self, mut next: mpsc::Receiver<Record>) -> io::Result<()> {
        let mut ticks = self.core.moved();
        let mut running = Running::new();
        loop {
            tokio::select! {
                record = next.recv() => match record {
                    Some(record) => self.take(record, &running)?,
                    None => std::future::pending().await,
                },
                Some((request, came)) = running.next() => {
                    if let Some(came) = came
                        && self.asked.remove(&request).is_some()
                    {
                        self.came(request, came)?;
                    }
                }
                r = ticks.changed() => {
                    if r.is_err() {
                        return Ok(());
                    }
                    self.tell()?;
                }
            }
        }
    }

    fn take(&mut self, record: Record, running: &Running) -> io::Result<()> {
        let request = record.request;
        if record.typ == wire::STOP {
            if let Some(asked) = self.asked.remove(&request) {
                asked.cancel();
            }
            self.out.stop(request);
            return Ok(());
        }
        let ask = Ask::decode(record.typ, &record.body).map_err(broken)?;
        // One whose answer it just read may be counted as unread for a moment still.
        if request == 0
            || self.asked.contains_key(&request)
            || self.asked.len() >= wire::ASKS_MAX
            || self.asked.len() + self.out.unread() >= 2 * wire::ASKS_MAX
        {
            return Err(broken("it asks more, or otherwise, than was agreed"));
        }
        if let Some(p) = ask.of()
            && let Err(e) = self.hears_of(p)?
        {
            self.out.answer(request, Err(e));
            return Ok(());
        }
        let given_up = CancellationToken::new();
        self.asked.insert(request, given_up.clone());
        let (parts, core, program) = (
            Arc::clone(&self.parts),
            Arc::clone(&self.core),
            Arc::clone(&self.program),
        );
        running.push(Box::pin(async move {
            let came = parts.answer(&core, &program, &ask);
            (request, given_up.run_until_cancelled(came).await)
        }));
        Ok(())
    }

    /// From now on it hears of `p`.
    fn hears_of(&mut self, p: &PolicyId) -> io::Result<Result<(), Refused>> {
        if self.open.contains_key(p) {
            return Ok(Ok(()));
        }
        if self.open.len() >= OPEN_MAX {
            return Ok(Err(refusal::too_many_open()));
        }
        let epoch = self.core.epoch_of(p);
        let now = epoch();
        self.open.insert(p.clone(), (epoch, now));
        self.out.told(&Push::Epoch(p.clone(), now))?;
        Ok(Ok(()))
    }

    /// Tell what changed before `came`, then that.
    fn came(&mut self, request: u32, came: Result<Came, Refused>) -> io::Result<()> {
        self.tell()?;
        let answer = match came {
            Err(e) => Err(e),
            Ok(Came::Answer(answer)) => Ok(answer),
            Ok(Came::Signer(signer)) => {
                let until = self.core.stands(&signer);
                let octets = wire::encode_known(&signer, &until);
                self.names(signer, until)?;
                Ok(Answer { octets, room: None })
            }
        };
        self.out.answer(request, answer);
        Ok(())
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

    /// Tell everything that changed: who stands and what changed first, then the epochs, so
    /// that who sees an epoch move knows the rest already.
    fn tell(&mut self) -> io::Result<()> {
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
                let now = self.core.stands(signer);
                if now != *told {
                    self.out.told(&Push::Stands {
                        digest: *digest,
                        until: Some(now.clone()),
                    })?;
                    *told = now;
                }
            }
            let mine = mine(&self.core).map_err(broken)?;
            if mine != self.mine {
                self.out.told(&Push::Mine(mine.clone()))?;
                self.mine = mine;
            }
        }
        match self.core.take_changed() {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// K5: a program that reads nothing of what it is told is given up at 4 MiB, and what it
    /// read makes room again.
    #[test]
    fn what_is_told_and_not_read_has_an_end() {
        let out = Out::default();
        let push = Push::Stands {
            digest: [0; 32],
            until: Some(Ok(1)),
        };
        let one = push.encode().len();
        for _ in 0..TOLD_MAX / one {
            out.told(&push).unwrap();
        }
        assert!(out.next().is_some_and(|line| !line.ends));
        out.told(&push).unwrap();
        assert!(out.told(&push).is_err());
    }
}
