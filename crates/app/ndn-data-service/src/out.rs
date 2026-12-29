//! What a session writes to its program, in its order: what is told, the answers, long ones a part
//! at a time between the rest, and what its streams give, as fast as the program takes it.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_channel::{Got, Message, Notice};
use ndn_data_client::wire::{self, Item, Load, PART_MAX, Push, broken};
use ndn_policy::PolicyId;
use ndn_refusal::Refused;
use parking_lot::Mutex;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;

use crate::agent::Right;
use crate::budget::{Program, Room};

/// The octets told and not read yet.
pub(crate) const TOLD_MAX: usize = 4 << 20;
/// How long a program that takes up room may read nothing.
const READS_WITHIN: Duration = Duration::from_secs(10);
/// The octets of messages that wait in one stream; past them the oldest go.
const FLOW_MAX: u64 = 1 << 20;
/// What a message weighs beside its own octets and its path.
const MESSAGE: u64 = 64;

/// The right that something is given by.
pub(crate) type By = Option<(PolicyId, Right)>;

fn lost(by: &By, p: &PolicyId, now: Option<Right>) -> bool {
    by.as_ref()
        .is_some_and(|(of, needs)| of == p && now < Some(*needs))
}

/// What is to be written.
#[derive(Default)]
pub(crate) struct Out {
    st: Mutex<Queued>,
    ready: Notify,
}

#[derive(Default)]
struct Queued {
    records: VecDeque<Line>,
    told: usize,
    long: VecDeque<Long>,
    /// How many of all these take up room.
    rooms: usize,
    /// The answers not written to their end.
    answers: usize,
    /// A record is being written.
    amid: bool,
}

/// The next record to write.
struct Line {
    record: Bytes,
    /// Which request it answers.
    of: Option<(u32, By)>,
    /// How many octets of it nobody asked for.
    told: usize,
    /// Freed once it is written.
    room: Option<Room>,
    /// An answer ends with it.
    ends: bool,
}

/// Something that takes turns with what else is long.
struct Long {
    request: u32,
    by: By,
    what: What,
}

enum What {
    /// The rest of an answer in parts.
    Answer {
        left: [Bytes; 2],
        room: Option<Room>,
    },
    Flow(Box<Flow>),
}

/// An answer: two pieces, so that a value isn't copied behind what is said of it.
pub(crate) struct Answer {
    pub(crate) octets: [Bytes; 2],
    pub(crate) room: Option<Room>,
}

impl Answer {
    pub(crate) fn short(octets: Bytes) -> Answer {
        Answer {
            octets: [octets, Bytes::new()],
            room: None,
        }
    }
}

/// What waits of one stream.
struct Flow {
    program: Arc<Program>,
    /// Told when what is kept has its place again.
    freed: Arc<Notify>,
    live: VecDeque<Queueing>,
    octets: u64,
    /// For what is in `live`.
    room: Option<Room>,
    /// How many messages went before the first in `live`.
    missed: u64,
    /// The one thing of what is kept that is ready.
    kept: Option<(Item, Option<Room>)>,
    /// What was kept at the beginning was given: messages come too.
    begun: bool,
    /// The program was told so.
    says_so: bool,
    /// It is the turn of what is live.
    turn: bool,
    /// The octets of the message being sent.
    parts: Option<(Bytes, Option<Room>)>,
    /// How many octets the program hasn't taken.
    ahead: u64,
    last: Option<Notice>,
}

struct Queueing {
    got: Result<Message, Notice>,
    weight: u64,
}

impl Flow {
    fn has_room(&self) -> bool {
        self.ahead < wire::WINDOW
    }

    /// The oldest message goes; whether there was one.
    fn drop_oldest(&mut self) -> bool {
        let messages = |q: &Queueing| matches!(q.got, Ok(_) | Err(Notice::Lagged { .. }));
        let Some(at) = self.live.iter().position(messages) else {
            return false;
        };
        let Some(gone) = self.live.remove(at) else {
            return false;
        };
        self.missed += match gone.got {
            Err(Notice::Lagged { missed }) => missed,
            _ => 1,
        };
        self.octets -= gone.weight;
        true
    }

    fn fits(&mut self, more: u64) -> bool {
        let need = self.octets + more;
        if need > FLOW_MAX && self.octets > 0 {
            return false;
        }
        let have = self.room.as_ref().map_or(0, Room::octets);
        if need <= have {
            return true;
        }
        let Some(more) = self.program.spare(need - have) else {
            return false;
        };
        match &mut self.room {
            Some(room) => room.join(more),
            None => self.room = Some(more),
        }
        true
    }

    fn push(&mut self, got: Result<Message, Notice>) {
        let weight = match &got {
            Ok(m) => m.bytes.len() as u64 + m.path.encode_to_tlv().len() as u64 + MESSAGE,
            Err(_) => MESSAGE,
        };
        while !self.fits(weight) {
            if !self.drop_oldest() {
                // What is said of a device is kept to, whatever room there is.
                if got.is_ok() {
                    self.missed += 1;
                    return;
                }
                break;
            }
        }
        self.octets += weight;
        self.live.push_back(Queueing { got, weight });
    }

    fn next_live(&mut self) -> Option<(Item, Option<Room>)> {
        if self.missed > 0 {
            let missed = std::mem::take(&mut self.missed);
            return Some((Item::Notice(Notice::Lagged { missed }), None));
        }
        let next = self.live.pop_front()?;
        self.octets -= next.weight;
        let left = self.octets;
        let room = self.room.as_mut().and_then(|r| r.split(left));
        if left == 0 {
            self.room = None;
        }
        let item = match next.got {
            Ok(message) => {
                // The octets of a long one follow in parts.
                if message.bytes.len() > PART_MAX {
                    self.parts = Some((message.bytes.clone(), room));
                    return Some((Item::from(Got::Live(message)), None));
                }
                Item::from(Got::Live(message))
            }
            Err(notice) => Item::Notice(notice),
        };
        Some((item, room))
    }

    fn next_kept(&mut self) -> Option<(Item, Option<Room>)> {
        let kept = self.kept.take();
        if kept.is_some() {
            self.freed.notify_one();
        }
        kept
    }

    /// The next record, and whether it is the last.
    fn next(&mut self, request: u32) -> Option<(Bytes, Option<Room>, bool)> {
        if !self.has_room() {
            return None;
        }
        if let Some((mut left, room)) = self.parts.take() {
            let part = left.split_to(left.len().min(PART_MAX));
            self.ahead += part.len() as u64;
            let record = wire::record(wire::PART, request, &part);
            if part.is_empty() {
                return Some((record, room, false));
            }
            self.parts = Some((left, room));
            return Some((record, None, false));
        }
        if self.begun && !std::mem::replace(&mut self.says_so, true) {
            let body = Item::Begun.encode();
            self.ahead += body.len() as u64;
            return Some((wire::record(wire::ITEM, request, &body), None, false));
        }
        self.turn = !self.turn;
        let next = match (self.begun || self.last.is_some(), self.turn) {
            (false, _) => self.next_kept(),
            (true, true) => self.next_live().or_else(|| self.next_kept()),
            (true, false) => self.next_kept().or_else(|| self.next_live()),
        };
        let (item, room, last) = match next {
            Some((item, room)) => (item, room, false),
            None => (Item::Notice(self.last.take()?), None, true),
        };
        let body = item.encode();
        self.ahead += body.len() as u64;
        Some((wire::record(wire::ITEM, request, &body), room, last))
    }

    fn holds(&self) -> bool {
        self.room.is_some()
            || matches!(self.kept, Some((_, Some(_))))
            || matches!(self.parts, Some((_, Some(_))))
    }
}

impl Queued {
    fn push(&mut self, line: Line) {
        self.rooms += usize::from(line.room.is_some());
        self.told += line.told;
        self.records.push_back(line);
    }

    /// Whether anything of this takes up room.
    fn holds(&self) -> bool {
        let flows = |l: &Long| matches!(&l.what, What::Flow(f) if f.holds());
        self.rooms > 0 || self.long.iter().any(flows)
    }

    /// `long` is no more.
    fn goes(&mut self, long: &Long) {
        if let What::Answer { room, .. } = &long.what {
            self.rooms -= usize::from(room.is_some());
            self.answers -= 1;
        }
    }

    fn flow(&mut self, request: u32) -> Option<&mut Flow> {
        self.long.iter_mut().find_map(|l| match &mut l.what {
            What::Flow(flow) if l.request == request => Some(&mut **flow),
            _ => None,
        })
    }
}

impl Out {
    pub(crate) fn told(&self, push: &Push) -> io::Result<()> {
        let record = push.encode();
        let mut st = self.st.lock();
        if st.told + record.len() > TOLD_MAX {
            return Err(broken("it reads nothing of what it is told"));
        }
        st.push(Line {
            told: record.len(),
            record,
            of: None,
            room: None,
            ends: false,
        });
        self.ready.notify_one();
        Ok(())
    }

    /// There is room for `octets` of the request.
    pub(crate) fn more(&self, request: u32, octets: u64) {
        self.st.lock().push(Line {
            record: wire::record(wire::MORE, request, &wire::encode_more(octets)),
            of: None,
            told: 0,
            room: None,
            ends: false,
        });
        self.ready.notify_one();
    }

    /// Whether what was written last may be a part of a record.
    pub(crate) fn is_amid(&self) -> bool {
        self.st.lock().amid
    }

    /// How many answers aren't read yet.
    pub(crate) fn unread(&self) -> usize {
        self.st.lock().answers
    }

    pub(crate) fn answer(&self, request: u32, by: By, answer: Result<Answer, Refused>) {
        let mut st = self.st.lock();
        st.answers += 1;
        let mut line = Line {
            record: Bytes::new(),
            of: Some((request, by.clone())),
            told: 0,
            room: None,
            ends: true,
        };
        match answer {
            Err(e) => {
                line.record = wire::record(wire::REFUSED, request, &wire::encode_refused(&e));
            }
            Ok(Answer { octets, room }) => {
                let size = octets[0].len() + octets[1].len();
                if size <= PART_MAX {
                    let [first, rest] = octets;
                    let whole = match rest.is_empty() {
                        true => first,
                        false => [&first[..], &rest[..]].concat().into(),
                    };
                    let done = Load::Whole(whole).encode();
                    line.record = wire::record(wire::DONE, request, &done);
                    line.room = room;
                } else {
                    let done = Load::InParts(size as u64).encode();
                    line.record = wire::record(wire::DONE, request, &done);
                    line.ends = false;
                    st.rooms += usize::from(room.is_some());
                    let left = octets;
                    let what = What::Answer { left, room };
                    st.long.push_back(Long { request, by, what });
                }
            }
        }
        st.push(line);
        self.ready.notify_one();
    }

    /// Nobody waits for the rest of this answer or stream.
    pub(crate) fn stop(&self, request: u32) {
        let mut st = self.st.lock();
        while let Some(at) = st.long.iter().position(|l| l.request == request)
            && let Some(long) = st.long.remove(at)
        {
            st.goes(&long);
        }
    }

    /// The right in `p` is `now`: what was given by a higher one, and isn't written yet, is
    /// refused with `why`.
    pub(crate) fn lose(&self, p: &PolicyId, now: Option<Right>, why: &Refused) {
        let mut st = self.st.lock();
        let st = &mut *st;
        let mut no = Vec::new();
        let long = std::mem::take(&mut st.long);
        for l in long {
            if !lost(&l.by, p, now) {
                st.long.push_back(l);
                continue;
            }
            st.goes(&l);
            match l.what {
                What::Answer { .. } => no.push((l.request, l.by)),
                What::Flow(_) => {
                    let last = Item::Notice(Notice::KeptEnded { why: why.clone() });
                    st.push(Line {
                        record: wire::record(wire::ITEM, l.request, &last.encode()),
                        of: None,
                        told: 0,
                        room: None,
                        ends: false,
                    });
                }
            }
        }
        let refused = |request| wire::record(wire::REFUSED, request, &wire::encode_refused(why));
        for line in &mut st.records {
            if let Some((request, by)) = &line.of
                && line.ends
                && lost(by, p, now)
            {
                line.record = refused(*request);
                st.rooms -= usize::from(line.room.take().is_some());
            }
        }
        for (request, by) in no {
            st.answers += 1;
            st.push(Line {
                record: refused(request),
                of: Some((request, by)),
                told: 0,
                room: None,
                ends: true,
            });
        }
        self.ready.notify_one();
    }

    /// A stream begins; `freed` is told when there is a place for what is kept again.
    pub(crate) fn flows(&self, request: u32, by: By, program: Arc<Program>, freed: Arc<Notify>) {
        let flow = Flow {
            program,
            freed,
            live: VecDeque::new(),
            octets: 0,
            room: None,
            missed: 0,
            kept: None,
            begun: false,
            says_so: false,
            turn: false,
            parts: None,
            ahead: 0,
            last: None,
        };
        let what = What::Flow(Box::new(flow));
        self.st.lock().long.push_back(Long { request, by, what });
    }

    /// Whether the stream has a place for something of what is kept; `None` once it is gone.
    pub(crate) fn takes_kept(&self, request: u32) -> Option<bool> {
        let mut st = self.st.lock();
        st.flow(request).map(|f| f.kept.is_none())
    }

    pub(crate) fn kept(&self, request: u32, item: Item, room: Option<Room>) {
        if let Some(flow) = self.st.lock().flow(request) {
            flow.kept = Some((item, room));
        }
        self.ready.notify_one();
    }

    pub(crate) fn live(&self, request: u32, got: Result<Message, Notice>) {
        if let Some(flow) = self.st.lock().flow(request) {
            flow.push(got);
        }
        self.ready.notify_one();
    }

    /// The stream gave what was kept at its beginning.
    pub(crate) fn begun(&self, request: u32) {
        if let Some(flow) = self.st.lock().flow(request) {
            flow.begun = true;
        }
        self.ready.notify_one();
    }

    /// Nothing more comes of the stream but what it has.
    pub(crate) fn last(&self, request: u32, last: Notice) {
        if let Some(flow) = self.st.lock().flow(request) {
            flow.last = Some(last);
        }
        self.ready.notify_one();
    }

    /// The program took `octets` of the stream.
    pub(crate) fn took(&self, request: u32, octets: u64) {
        if let Some(flow) = self.st.lock().flow(request) {
            flow.ahead = flow.ahead.saturating_sub(octets);
        }
        self.ready.notify_one();
    }

    fn next(&self) -> Option<Line> {
        let mut st = self.st.lock();
        let st = &mut *st;
        if let Some(line) = st.records.pop_front() {
            st.told -= line.told;
            st.rooms -= usize::from(line.room.is_some());
            return Some(line);
        }
        for _ in 0..st.long.len() {
            let mut long = st.long.pop_front()?;
            let request = long.request;
            let (record, room, ends) = match &mut long.what {
                What::Answer { left, room } => {
                    let from = usize::from(left[0].is_empty());
                    let part = left[from].split_to(left[from].len().min(PART_MAX));
                    let record = wire::record(wire::PART, request, &part);
                    let ends = part.is_empty();
                    let room = if ends { room.take() } else { None };
                    st.rooms -= usize::from(room.is_some());
                    if !ends {
                        st.long.push_back(long);
                    }
                    (record, room, ends)
                }
                What::Flow(flow) => {
                    let next = flow.next(request);
                    let last = matches!(next, Some((.., true)));
                    if !last {
                        st.long.push_back(long);
                    }
                    let Some((record, room, _)) = next else {
                        continue;
                    };
                    (record, room, false)
                }
            };
            return Some(Line {
                record,
                of: None,
                told: 0,
                room,
                ends,
            });
        }
        None
    }

    /// Write what there is, for ever.
    pub(crate) async fn write(&self, to: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        loop {
            let Some(line) = self.next() else {
                self.ready.notified().await;
                continue;
            };
            self.st.lock().amid = true;
            // Each record has its time from when anything takes up room: an octet now and then
            // is not reading.
            let late = async {
                loop {
                    while line.room.is_none() && !self.st.lock().holds() {
                        self.ready.notified().await;
                    }
                    tokio::time::sleep(READS_WITHIN).await;
                    if line.room.is_some() || self.st.lock().holds() {
                        return;
                    }
                }
            };
            tokio::select! {
                biased;
                done = to.write_all(&line.record) => done?,
                () = late => return Err(broken("it takes up room and reads nothing")),
            }
            let mut st = self.st.lock();
            st.amid = false;
            st.answers -= usize::from(line.ends);
        }
    }
}

#[cfg(test)]
mod tests {
    use ndn_packet::Name;

    use super::*;
    use crate::budget::{Budgets, Of};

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

    /// cl8: whoever takes up room has 10 s for each record, also for one that was on its way
    /// before, and an octet now and then doesn't help.
    #[tokio::test(start_paused = true)]
    async fn cl8_an_octet_now_and_then_is_not_reading() {
        use tokio::io::AsyncReadExt;
        let budgets = Budgets::new(1, 8 << 20);
        let program = budgets.program(Of::App("a".into()));
        let out = Out::default();
        let (mut to, mut from) = tokio::io::duplex(16);
        let digest = [0; 32];
        out.told(&Push::Stands {
            digest,
            until: None,
        })
        .unwrap();
        let answers = async {
            // Nobody hurries who takes up nothing.
            tokio::time::sleep(Duration::from_secs(60)).await;
            let room = budgets.take(&program, 1 << 20).await.unwrap();
            let octets = [Bytes::from(vec![0; 1 << 20]), Bytes::new()];
            let room = Some(room);
            out.answer(1, None, Ok(Answer { octets, room }));
        };
        let begun = tokio::time::Instant::now();
        let reads = async {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                from.read_u8().await.unwrap();
            }
        };
        let ends = tokio::select! {
            (ends, ()) = async { tokio::join!(out.write(&mut to), answers) } => ends,
            () = reads => panic!(),
        };
        assert!(ends.is_err());
        let after = begun.elapsed().as_secs();
        assert!((69..=71).contains(&after), "{after} s");
    }

    /// cl8: what one that is gone left behind is still its own.
    #[tokio::test]
    async fn cl8_a_program_that_comes_again_has_the_room_it_left() {
        let budgets = Budgets::new(1, 8 << 20);
        let of = || Of::App("a".into());
        let left = budgets.take(&budgets.program(of()), 3 << 20).await.unwrap();
        assert_eq!(budgets.taken(&of()), 3 << 20);
        let again = budgets.program(of());
        assert_eq!(budgets.taken(&of()), 3 << 20);
        drop(left);
        assert_eq!(budgets.taken(&of()), 0);
        drop(again);
    }

    fn message(seq: u64, octets: usize) -> Message {
        Message {
            path: "/a".parse().unwrap(),
            bytes: Bytes::from(vec![0; octets]),
            by: Name::root(),
            device: Name::root(),
            channel: 1,
            seq,
        }
    }

    /// Where the stream says that what was kept at the beginning was given.
    const BEGUN: i64 = i64::MIN;

    /// The items of the stream `1` that are written now: the numbers of messages, and how many
    /// were missed before the next as a negative one.
    fn written(out: &Out) -> Vec<i64> {
        let mut all = Vec::new();
        while let Some(line) = out.next() {
            let body = line.record.slice(9..);
            match (line.record[4], Item::decode(&body)) {
                (wire::ITEM, Ok(Item::Live { message, .. })) => all.push(message.seq as i64),
                (wire::ITEM, Ok(Item::Notice(Notice::Lagged { missed }))) => {
                    all.push(-(missed as i64));
                }
                (wire::PART, _) => {}
                (wire::ITEM, Ok(Item::Begun)) => all.push(BEGUN),
                other => panic!("{other:?}"),
            }
        }
        all
    }

    /// cl7: of what a program doesn't take the oldest goes, and it is told how much; what it takes
    /// makes room, whatever the other streams hold; and what is asked for finds room beside all of
    /// them.
    #[tokio::test]
    async fn cl7_the_oldest_messages_go_and_are_counted() {
        const KIB: u64 = 1024;
        let budgets = Budgets::new(1, 8 << 20);
        let program = budgets.program(Of::App("a".into()));
        let out = Out::default();
        let flows = |n| out.flows(n, None, Arc::clone(&program), Arc::default());
        flows(1);
        out.live(1, Ok(message(0, 10)));
        assert!(written(&out).is_empty(), "what is kept comes first");
        out.begun(1);
        assert_eq!(written(&out), [BEGUN, 0]);
        for seq in 1..=100 {
            out.live(1, Ok(message(seq, 100 << 10)));
        }
        // Three are on the way at once, and ten fit in the queue.
        assert_eq!(written(&out), [-90, 91, 92, 93]);
        assert!(written(&out).is_empty());
        out.took(1, 300 * KIB);
        out.live(1, Ok(message(101, 2 << 20)));
        // One larger than the queue has it alone.
        assert_eq!(written(&out), [-7, 101]);
        for _ in 0..9 {
            out.took(1, 256 * KIB);
            assert!(written(&out).is_empty(), "its parts");
        }

        for n in 2..=10 {
            flows(n);
            (0..100).for_each(|seq| out.live(n, Ok(message(seq, 100 << 10))));
        }
        let taken = budgets.taken(&Of::App("a".into()));
        assert!((3 << 20..=4 << 20).contains(&taken), "{taken}");
        budgets.take(&program, 4 << 20).await.unwrap();
        (2..=10).for_each(|n| out.stop(n));
        assert_eq!(budgets.taken(&Of::App("a".into())), 0);
    }
}
