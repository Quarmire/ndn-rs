//! Asks, answers and announces, as packets: what a process sends for what comes to it. Every case
//! goes through `Channels` alone, with a table for the data core.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use futures::{FutureExt, StreamExt};
use ndn_notice::group_of;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::lp::encode_lp_nack;
use ndn_packet::{Interest, NackReason, Name, NameComponent};
use ndn_policy::{PolicyId, Signer};
use ndn_refusal::{NextStep, Refused};
use ndn_security::confidentiality::{RecipientKey, Sealed, wrap_secret_to};
use ndn_signer::PacketSigner;

use crate::announce::{Hearing, Wanted};
use crate::api::{Mode, Select};
use crate::channels::Opening;
use crate::core::table::Signatures;
use crate::kit::*;
use crate::rt::Instant;
use crate::wire::{
    Announce, Answer, ChanAsk, ChannelMode, RefusalCode, RefusalRecord, SessionRecord,
};

fn kw(word: &'static [u8]) -> NameComponent {
    NameComponent::keyword(Bytes::from_static(word))
}

fn n(name: &str) -> Name {
    name.parse().unwrap()
}

fn x() -> Bytes {
    Bytes::from_static(b"x")
}

/// The collection as the records name it.
fn collection() -> Name {
    n("/alice").append_component(kw(b"pol")).append("notes")
}

fn a_sender(device: &str, inst: &[u8]) -> Name {
    n(device).append_component(kw(b"chan")).append(inst)
}

/// An ask somebody makes by hand, with the key its answer is wrapped to.
struct Hand {
    signer: Arc<TestSigner>,
    recipient: RecipientKey,
}

impl Hand {
    fn new(who: &Signer, all: &Signatures) -> Hand {
        Hand {
            signer: TestSigner::new(who, all),
            recipient: RecipientKey::generate(),
        }
    }

    fn record(&self) -> ChanAsk {
        ChanAsk {
            policy: collection(),
            mode: ChannelMode::Latest,
            recipient: self.recipient.public(),
            carriers: vec![1, 2],
            lifetime: 3_600,
            since: None,
            new: false,
            chain: Vec::new(),
        }
    }

    /// The ask of `sender` for what `record` says, signed at `at`.
    async fn ask_at(&self, sender: &Name, record: &ChanAsk, at: u64) -> Bytes {
        let ask = InterestBuilder::new(sender.clone())
            .must_be_fresh()
            .app_parameters(record.encode().unwrap().to_vec())
            .signature_time(at);
        self.signer.sign_interest(ask).await.unwrap()
    }

    async fn ask(&self, sender: &Name) -> Bytes {
        self.ask_at(sender, &self.record(), clock()).await
    }

    /// The key `record`, which the Data named `name` carried, wraps to this asker.
    fn opens(&self, record: &SessionRecord, name: &Name) -> Option<Vec<u8>> {
        let ephemeral = record.wrap[..32].try_into().unwrap();
        let sealed = Sealed::from_bytes(&record.wrap[32..]).ok()?;
        let aad = name.encode_to_tlv();
        let key = self
            .recipient
            .unwrap_secret(&ephemeral, &sealed, &aad)
            .ok()?;
        Some(key.to_vec())
    }
}

/// What came back for one ask, in a word.
fn said(packets: Vec<Packet>) -> Vec<String> {
    let word = |p: Packet| match p {
        Packet::Nack(why, ..) => format!("{why:?}"),
        Packet::Data(_, data, label) => match Answer::decode(data.content().unwrap().clone()) {
            Ok(Answer::Session(s)) => {
                assert_eq!(
                    label,
                    Some(s.id),
                    "the answer sets the route of its channel"
                );
                "session".into()
            }
            Ok(Answer::Refusal(r)) => format!("{:?}", r.code),
            Err(e) => format!("{e}"),
        },
        Packet::Interest(_, i) => format!("asks {}", i.name),
    };
    packets.into_iter().map(word).collect()
}

fn session_of(packets: Vec<Packet>) -> (SessionRecord, Name) {
    for p in packets {
        if let Packet::Data(_, data, _) = p
            && let Ok(Answer::Session(s)) = Answer::decode(data.content().unwrap().clone())
        {
            return (*s, (*data.name).clone());
        }
    }
    panic!("no session came back")
}

/// Alice's laptop has a channel in `Latest`; Bob writes and Rita reads. `sender` is its name.
struct Alone {
    alice: Peer,
    sender: Name,
    all: Signatures,
}

fn id_of(r: &SessionRecord) -> u64 {
    crate::wire::channel_id(&r.sender, &r.policy, r.mode, &r.ckpt_key)
}

fn people() -> [Signer; 3] {
    [alice(), signer("/bob", "phone"), signer("/rita", "phone")]
}

impl Alone {
    async fn new() -> Alone {
        let [me, bob, rita] = people();
        let all = Signatures::default();
        let alice = Peer::open(&me, &[&me, &bob], &[&rita], &all).await;
        alice.live.emit(&n("/a"), x(), Mode::Latest).await.unwrap();
        after(5).await;
        let _ = alice.conn.take_packets();
        let sender = alice.sender().expect("its name is registered");
        Alone { alice, sender, all }
    }

    /// What comes back for `packet`, which came over `face`.
    async fn send(&self, packet: &Bytes, face: u64) -> Vec<Packet> {
        self.alice.conn.arrive(packet.clone(), face);
        after(20).await;
        self.alice.conn.take_packets()
    }

    async fn asked(&self, who: &Hand, face: u64) -> Vec<String> {
        said(self.send(&who.ask(&self.sender).await, face).await)
    }

    fn checks(&self) -> u64 {
        self.alice.core.checks.load(Ordering::SeqCst)
    }

    fn signed(&self) -> u64 {
        self.alice.signer.data.load(Ordering::SeqCst)
    }
}

/// The announce of `record` in the group of the tests' collection.
fn announce(record: &Announce) -> Bytes {
    let group = group_of(&policy()).append_component(kw(b"chan"));
    InterestBuilder::new(group)
        .lifetime(Duration::from_secs(1))
        .app_parameters(record.encode().to_vec())
        .build()
}

fn sends(sender: &Name, mode: ChannelMode) -> Announce {
    Announce::Sender {
        sender: sender.clone(),
        modes: vec![mode],
    }
}

// -- What is registered, and what no Interest is sent for ------------------------------------------

/// Nothing is registered when the channels open. The first channel registers its own name, under
/// which nobody else answers; the first use of a collection, sending or listening, its owner's sync
/// prefix, once, and no longer one.
#[tokio::test(start_paused = true)]
async fn a_process_registers_its_name_and_the_owners_group_when_it_needs_them() {
    let [me, bob, rita] = people();
    let all = Signatures::default();
    let peer = Peer::open(&me, &[&me, &bob], &[&rita], &all).await;
    after(5).await;
    assert!(peer.conn.prefixes.lock().is_empty());
    let sync = n("/alice").append_component(kw(b"sync"));
    let _items = peer.live.get(Select::Prefix(Name::root())).await.unwrap();
    assert_eq!(*peer.conn.prefixes.lock(), std::slice::from_ref(&sync));
    for mode in [Mode::Latest, Mode::Reliable] {
        peer.live.emit(&n("/a"), x(), mode).await.unwrap();
    }
    let prefixes = peer.conn.prefixes.lock().clone();
    assert_eq!(prefixes.len(), 2, "{prefixes:?}");
    let own = peer.sender().unwrap();
    let parts = own.components();
    assert_eq!(parts.len(), me.device.len() + 2);
    assert_eq!(parts[parts.len() - 2], kw(b"chan"));
    assert_eq!(parts[parts.len() - 1].value.len(), 8);
    // Another program of the device has another name.
    let other = Peer::open(&me, &[&me], &[], &all).await;
    other.live.emit(&n("/a"), x(), Mode::Latest).await.unwrap();
    assert_ne!(other.sender(), Some(own));
}

/// An owner of the host's own names is refused before anything is registered.
#[tokio::test(start_paused = true)]
async fn an_owner_under_localhost_or_localhop_is_refused() {
    let me = alice();
    let peer = Peer::open(&me, &[&me], &[], &Signatures::default()).await;
    for owner in ["/localhost/a", "/localhop/a"] {
        let p = ndn_policy::PolicyId {
            owner: n(owner),
            pid: n("/notes"),
        };
        peer.core.set(&p, Some(parties(&[&me], &[])));
        let live = peer.channels.at(&p);
        let sent = live.emit(&n("/a"), x(), Mode::Latest).await.unwrap_err();
        let heard = live
            .get(Select::Path(n("/a")))
            .await
            .map(|_| ())
            .unwrap_err();
        for refused in [sent, heard] {
            assert_eq!(
                (refused.next(), refused.reason.n()),
                (NextStep::FixRequest, 128)
            );
        }
    }
    after(5).await;
    assert!(peer.conn.prefixes.lock().is_empty() && peer.conn.take_packets().is_empty());
}

/// An announce is unsigned: a name that is no program of a writer's device gets no ask, and the ask
/// of a good one is a signed Interest under exactly the name it said.
#[tokio::test(start_paused = true)]
async fn an_announce_of_a_name_no_device_has_gets_no_ask() {
    let [me, bob, rita] = people();
    let all = Signatures::default();
    let peer = Peer::open(&bob, &[&me, &bob], &[&rita], &all).await;
    let long = format!("/alice/{}", "x".repeat(100));
    let bad = [
        a_sender("/localhost/alice", b"12345678"),
        a_sender("/localhop/alice", b"12345678"),
        a_sender(&long, b"12345678"),
        n("/alice")
            .append_component(kw(b"x"))
            .append_component(kw(b"chan"))
            .append("12345678"),
        n("/alice/laptop"),
        a_sender("/alice/laptop", b"1234567"),
        a_sender("/alice/laptop", b"12345678").append("more"),
        // Only writers send.
        a_sender("/rita/phone", b"12345678"),
        a_sender("/mallory/phone", b"12345678"),
    ];
    let good = a_sender("/alice/laptop", b"12345678");
    // Nobody here listens yet.
    peer.conn
        .arrive(announce(&sends(&good, ChannelMode::Latest)), 7);
    after(20).await;
    assert!(peer.conn.take_packets().is_empty());
    let _items = peer.live.get(Select::Prefix(Name::root())).await.unwrap();
    after(5_000).await;
    let _ = peer.conn.take_packets();
    for name in &bad {
        peer.conn
            .arrive(announce(&sends(name, ChannelMode::Latest)), 7);
    }
    after(20).await;
    assert_eq!(said(peer.conn.take_packets()), [""; 0]);
    // Parameters that are not what the name's digest says, or too long, are not read.
    let real = announce(&sends(&good, ChannelMode::Latest));
    let mut other = real.to_vec();
    let at = other.windows(8).position(|w| w == b"12345678").unwrap();
    other[at] ^= 1;
    peer.conn.arrive(other.into(), 7);
    after(20).await;
    assert!(peer.conn.take_packets().is_empty());

    peer.conn.arrive(real, 7);
    after(20).await;
    let sent = peer.conn.take_packets();
    let [Packet::Interest(_, ask)] = &sent[..] else {
        panic!("{sent:?}")
    };
    assert!(ask.name.has_prefix(&good) && ask.name.len() == good.len() + 1);
    let record = ChanAsk::decode(ask.app_parameters().unwrap().clone()).unwrap();
    assert_eq!(
        (record.policy, record.mode),
        (collection(), ChannelMode::Latest)
    );
    assert!(record.new && record.lifetime == 3_600);
    let locator = ask.sig_info().unwrap().key_locator_name().unwrap();
    assert_eq!(*locator, bob.key);
}

// -- What an ask costs, and whom it costs -----------------------------------------------------------

/// A stranger costs a lookup and no signature check, a forged ask in a listener's name one check and
/// none of her budget, an old ask none. A listener is answered, a copy of her ask is not.
#[tokio::test(start_paused = true)]
async fn an_ask_is_judged_cheapest_first() {
    let w = Alone::new().await;
    let [_, bob, rita] = people();
    let mallory = Hand::new(&signer("/mallory", "phone"), &w.all);
    assert_eq!(w.asked(&mallory, 7).await, ["NoRoute"]);
    assert_eq!((w.checks(), w.signed()), (0, 0));

    // Mallory signs in Bob's name: the signature is not Bob's.
    let bobs = Hand::new(&bob, &Signatures::default());
    for _ in 0..12 {
        assert_eq!(w.asked(&bobs, 7).await, ["NoRoute"]);
    }
    assert_eq!((w.checks(), w.signed()), (12, 0));

    let bobs = Hand::new(&bob, &w.all);
    for off in [-120_001i64, 120_001] {
        let at = clock().checked_add_signed(off).unwrap();
        let old = bobs.ask_at(&w.sender, &bobs.record(), at).await;
        assert_eq!(said(w.send(&old, 7).await), ["NoRoute"]);
    }
    assert_eq!(w.checks(), 12);
    // His budget is whole though twelve asks named him.
    for _ in 0..8 {
        let ask = bobs.ask(&w.sender).await;
        w.alice.conn.arrive(ask, 7);
    }
    after(20).await;
    let sent = said(w.alice.conn.take_packets());
    assert_eq!(sent, ["session"; 8]);
    // One more is over her rate, and is not checked.
    let checks = w.checks();
    assert_eq!(w.asked(&bobs, 7).await, ["Congestion"]);
    assert_eq!(w.checks(), checks);

    let ritas = Hand::new(&rita, &w.all);
    let ask = ritas.ask(&w.sender).await;
    assert_eq!(said(w.send(&ask, 7).await), ["session"]);
    assert_eq!(said(w.send(&ask, 8).await), ["Duplicate"]);
}

/// What does not have the shape of an ask costs less still.
#[tokio::test(start_paused = true)]
async fn what_is_no_ask_of_this_program_is_refused_before_anything_is_looked_up() {
    let w = Alone::new().await;
    let bob = Hand::new(&people()[1], &w.all);
    let looks = w.alice.core.looks.load(Ordering::SeqCst);
    let elsewhere = a_sender("/alice/laptop", b"otherone");
    let mut garbled = bob.ask(&w.sender).await.to_vec();
    let key = bob.recipient.public();
    let at = garbled.windows(32).position(|w| w == key).unwrap();
    garbled[at] ^= 1;
    let no_params = InterestBuilder::new(w.sender.clone().append("x")).build();
    let not_an_ask = InterestBuilder::new(w.sender.clone())
        .app_parameters(vec![1, 2, 3])
        .build();
    let mut other = bob.record();
    other.policy = n("/alice/notes");
    let no_policy = bob.ask_at(&w.sender, &other, clock()).await;
    for packet in [garbled.into(), no_params, not_an_ask, no_policy] {
        let back = w.send(&packet, 7).await;
        assert!(
            matches!(&back[..], [Packet::Nack(NackReason::NoRoute, ..)]),
            "{back:?}"
        );
    }
    // Another program's ask is that program's to answer.
    let of_another = bob.ask(&elsewhere).await;
    assert!(w.send(&of_another, 7).await.is_empty());
    assert_eq!(w.alice.core.looks.load(Ordering::SeqCst), looks);
    assert_eq!((w.checks(), w.signed()), (0, 0));
}

/// One face's flood of forged asks is refused after its burst and leaves another face's asks
/// answered.
#[tokio::test(start_paused = true)]
async fn a_flood_over_one_face_leaves_the_other_faces_answered() {
    let w = Alone::new().await;
    let [_, bob, rita] = people();
    let forger = Hand::new(&bob, &Signatures::default());
    for _ in 0..600 {
        w.alice.conn.arrive(forger.ask(&w.sender).await, 7);
    }
    after(1).await;
    let checks = w.checks();
    assert!(
        (256..=260).contains(&checks),
        "{checks} checks for 600 asks"
    );
    let sent = said(w.alice.conn.take_packets());
    assert!(sent.iter().filter(|s| *s == "Congestion").count() >= 340);
    let ritas = Hand::new(&rita, &w.all);
    assert_eq!(w.asked(&ritas, 8).await, ["session"]);
}

/// Each certificate an ask carries is one signature more to check, so it takes a token more.
#[tokio::test(start_paused = true)]
async fn carried_certificates_count_against_the_faces_budget() {
    let w = Alone::new().await;
    let forger = Hand::new(&people()[1], &Signatures::default());
    let mut record = forger.record();
    record.chain = vec![Bytes::from_static(b"\x06\x01a"); 4];
    for _ in 0..100 {
        let ask = forger.ask_at(&w.sender, &record, clock()).await;
        w.alice.conn.arrive(ask, 7);
    }
    after(1).await;
    assert_eq!(w.checks(), 256 / 5);
}

/// At most 64 answers wait for the signer; the next ask is told to come again.
#[tokio::test(start_paused = true)]
async fn the_65th_answer_being_signed_is_refused_for_now() {
    let me = alice();
    let all = Signatures::default();
    let many: Vec<Signer> = (0..9).map(|i| signer(&format!("/p{i}"), "phone")).collect();
    let readers: Vec<&Signer> = many.iter().collect();
    let peer = Peer::open(&me, &[&me], &readers, &all).await;
    peer.live.emit(&n("/a"), x(), Mode::Latest).await.unwrap();
    after(5).await;
    let _ = peer.conn.take_packets();
    let sender = peer.sender().unwrap();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *peer.signer.waits.lock() = Some(Arc::clone(&gate));
    for (at, who) in many.iter().enumerate() {
        let hand = Hand::new(who, &all);
        for _ in 0..if at == 8 { 1 } else { 8 } {
            peer.conn.arrive(hand.ask(&sender).await, 7);
        }
    }
    after(20).await;
    assert_eq!(said(peer.conn.take_packets()), ["Congestion"]);
    gate.add_permits(64);
    after(20).await;
    assert_eq!(said(peer.conn.take_packets()), ["session"; 64]);
}

// -- Who may take part ------------------------------------------------------------------------------

/// Writers send and listen, readers listen, nobody else does either; a key that does not stand, for
/// whatever reason, does neither.
#[tokio::test(start_paused = true)]
async fn writers_send_and_listen_readers_listen_and_nobody_else_does() {
    let [me, bob, rita] = people();
    let mallory = signer("/mallory", "phone");
    for (who, stands, may_send, may_listen) in [
        (&me, true, true, true),
        (&bob, true, true, true),
        (&rita, true, false, true),
        (&mallory, true, false, false),
        (&bob, false, false, false),
        (&rita, false, false, false),
    ] {
        let all = Signatures::default();
        let peer = Peer::open(who, &[&me, &bob], &[&rita], &all).await;
        peer.core.key(who, stands.then_some(FOREVER));
        let sent = peer.live.emit(&n("/a"), x(), Mode::Latest).await;
        assert_eq!(sent.is_ok(), may_send, "{} sends", who.key);
        if let Err(why) = sent {
            assert_eq!((why.next(), why.reason.n()), (NextStep::AskOwner, 128));
        }

        // The same person's other device asks Alice.
        let w = Alone::new().await;
        let device = signer(&who.person.to_string(), "other");
        w.alice.core.key(&device, stands.then_some(FOREVER));
        let hand = Hand::new(&device, &w.all);
        let want = if may_listen { "session" } else { "NoRoute" };
        assert_eq!(w.asked(&hand, 7).await, [want], "{} listens", who.key);
    }
}

/// While nobody's right is known an ask is answered as a stranger's and nothing is signed.
#[tokio::test(start_paused = true)]
async fn while_nobodys_right_is_known_an_ask_gets_the_strangers_answer() {
    let w = Alone::new().await;
    let [me, bob, rita] = people();
    w.alice.core.set(&policy(), None);
    let hand = Hand::new(&bob, &w.all);
    assert_eq!(w.asked(&hand, 7).await, ["NoRoute"]);
    assert_eq!((w.checks(), w.signed()), (0, 0));
    // The announce that ends the pause goes out, and he asks again.
    w.alice
        .core
        .set(&policy(), Some(parties(&[&me, &bob], &[&rita])));
    after(20).await;
    let sent = w.alice.conn.take_packets();
    let [Packet::Interest(_, heard)] = &sent[..] else {
        panic!("{sent:?}")
    };
    assert!(heard.name.has_prefix(&group_of(&policy())));
    let record = Announce::decode(heard.app_parameters().unwrap().clone()).unwrap();
    assert_eq!(record, sends(&w.sender, ChannelMode::Latest));
    assert_eq!(w.asked(&hand, 7).await, ["session"]);
}

/// An answer whose collection moves each time it is judged comes to nothing, and nobody was given a
/// key.
#[tokio::test(start_paused = true)]
async fn a_collection_that_never_holds_still_gives_nobody_a_key() {
    let w = Alone::new().await;
    let [_, bob, rita] = people();
    let again = move |core: &crate::core::table::Table| core.key(&rita, Some(FOREVER));
    *w.alice.core.after_look.lock() = Some(Box::new(again));
    let hand = Hand::new(&bob, &w.all);
    w.alice.conn.arrive(hand.ask(&w.sender).await, 7);
    after(20_000).await;
    let back = said(w.alice.conn.take_packets());
    assert!(back.contains(&"NoRoute".to_string()), "{back:?}");
    assert_eq!(w.signed(), 0);
    let hub = &w.alice.channels.hub;
    assert_eq!(hub.channels.holder_count(&policy(), ChannelMode::Latest), 0);
}

// -- Removed while he is being answered ---------------------------------------------------------------

/// Bob is removed while his signature is checked: he is refused.
#[tokio::test(start_paused = true)]
async fn somebody_removed_while_his_signature_is_checked_is_refused() {
    let w = Alone::new().await;
    let [me, bob, rita] = people();
    let without = parties(&[&me], &[&rita]);
    let remove = move |core: &crate::core::table::Table| core.set(&policy(), Some(without.clone()));
    *w.alice.core.during_check.lock() = Some(Box::new(remove));
    let hand = Hand::new(&bob, &w.all);
    let back = w.asked(&hand, 7).await;
    assert!(!back.contains(&"session".to_string()), "{back:?}");
    assert_eq!((w.checks(), w.signed()), (1, 0));
}

/// Bob is removed, and the holders of the key judged, between his second judgement and his entry:
/// he is judged again and refused, and holds nothing.
#[tokio::test(start_paused = true)]
async fn somebody_removed_between_his_judgement_and_his_entry_never_has_the_key() {
    let w = Alone::new().await;
    let [me, bob, rita] = people();
    let hub = Arc::downgrade(&w.alice.channels.hub);
    let looks = Arc::clone(&w.alice.core);
    let first = looks.looks.load(Ordering::SeqCst);
    let remove = move |core: &crate::core::table::Table| {
        // The second look is the one after his signature was checked.
        if core.looks.load(Ordering::SeqCst) != first + 2 {
            return;
        }
        core.set(&policy(), Some(parties(&[&me], &[&rita])));
        let epoch = crate::core::Core::epoch_of(core, &policy())();
        let far = Instant::now() + Duration::from_secs(1 << 20);
        let hub = hub.upgrade().unwrap();
        let listens = |s: &Signer| (s.person != n("/bob")).then_some(far);
        hub.channels
            .judged(&policy(), epoch, far, Instant::now(), listens);
    };
    *w.alice.core.after_look.lock() = Some(Box::new(remove));
    let hand = Hand::new(&bob, &w.all);
    let back = w.asked(&hand, 7).await;
    assert_eq!(back, ["NoRoute"]);
    assert_eq!(w.signed(), 0);
    let hub = &w.alice.channels.hub;
    assert_eq!(hub.channels.holder_count(&policy(), ChannelMode::Latest), 0);
}

/// Bob is removed while his session is being signed: the key in it opens nothing that is sent from
/// then on.
#[tokio::test(start_paused = true)]
async fn somebody_removed_while_his_session_is_signed_has_a_key_of_no_use() {
    let w = Alone::new().await;
    let [me, bob, rita] = people();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *w.alice.signer.waits.lock() = Some(Arc::clone(&gate));
    let hand = Hand::new(&bob, &w.all);
    assert!(w.asked(&hand, 7).await.is_empty());
    w.alice.core.set(&policy(), Some(parties(&[&me], &[&rita])));
    after(20).await;
    gate.add_permits(1);
    after(20).await;
    let hub = &w.alice.channels.hub;
    let current = hub
        .channels
        .current(&policy(), ChannelMode::Latest)
        .unwrap();
    for packet in w.alice.conn.take_packets() {
        let Packet::Data(_, data, _) = packet else {
            continue;
        };
        let Ok(Answer::Session(record)) = Answer::decode(data.content().unwrap().clone()) else {
            panic!("a refusal")
        };
        let key = hand
            .opens(&record, &data.name)
            .expect("it is wrapped to him");
        let key = crate::key::ChannelKey::from_bytes(key.try_into().unwrap());
        let his = key.frame_key(record.id, current.key_epoch);
        assert_ne!(his.expose(), current.frame_key.expose());
        assert!(record.key_epoch < current.key_epoch);
    }
}

// -- The answer -------------------------------------------------------------------------------------

/// A session says what the channel is, is wrapped to the asker under the answer's own name, and is
/// the only thing signed for it.
#[tokio::test(start_paused = true)]
async fn a_session_is_for_the_asker_alone_and_costs_one_signature() {
    let w = Alone::new().await;
    let [_, bob, rita] = people();
    let (bobs, ritas) = (Hand::new(&bob, &w.all), Hand::new(&rita, &w.all));
    let ask = bobs.ask(&w.sender).await;
    let name = (*Interest::decode(ask.clone()).unwrap().name).clone();
    let (record, at) = session_of(w.send(&ask, 7).await);
    assert_eq!(at, name);
    let hub = &w.alice.channels.hub;
    let channel = hub
        .channels
        .current(&policy(), ChannelMode::Latest)
        .unwrap();
    assert_eq!(
        (record.id, record.key_epoch),
        (channel.id, channel.key_epoch)
    );
    assert_eq!((&record.sender, &record.policy), (&w.sender, &collection()));
    assert_eq!((record.mode, record.lifetime), (ChannelMode::Latest, 3_600));
    assert_eq!(
        (record.ckpt_key, record.carriers.clone()),
        (channel.ckpt.public(), vec![1, 2])
    );
    let key = bobs.opens(&record, &name).expect("wrapped to him");
    let key = crate::key::ChannelKey::from_bytes(key.try_into().unwrap());
    assert_eq!(key.id(), record.key_id);
    let frame = key.frame_key(record.id, record.key_epoch);
    assert_eq!(frame.expose(), channel.frame_key.expose());
    assert!(ritas.opens(&record, &name).is_none());
    assert!(
        bobs.opens(&record, &w.sender).is_none(),
        "under this name alone"
    );
    assert_eq!(w.signed(), 1);
    for i in 0..500 {
        w.alice
            .live
            .emit(&n("/a"), Bytes::from(vec![i as u8; 64]), Mode::Latest)
            .await
            .unwrap();
        after(1).await;
    }
    let signer = &w.alice.signer;
    assert_eq!(
        (w.signed(), signer.interests.load(Ordering::SeqCst)),
        (1, 0)
    );
}

/// An asker whose path has no ordered stream is refused, signed, with what to do; so is one past a
/// cap.
#[tokio::test(start_paused = true)]
async fn an_asker_without_a_stream_or_past_a_cap_is_told_so() {
    let w = Alone::new().await;
    let [_, bob, _] = people();
    w.alice.conn.datagrams_only.lock().push(7);
    assert_eq!(w.asked(&Hand::new(&bob, &w.all), 7).await, ["NoStream"]);
    for i in 0..33 {
        let device = signer("/bob", &format!("d{i}"));
        w.alice.core.key(&device, Some(FOREVER));
        after(1_000).await;
        let want = if i < 32 { "session" } else { "TooMany" };
        let back = w.asked(&Hand::new(&device, &w.all), 8).await;
        assert!(back.contains(&want.to_string()), "{i}: {back:?}");
    }
}

// -- What an asker takes for an answer -----------------------------------------------------------------

/// Bob listens and has asked Alice's laptop: his process, the ask, and who can answer it by hand.
struct Asking {
    bob: Peer,
    sender: Name,
    ask: Interest,
    record: ChanAsk,
    all: Signatures,
}

impl Asking {
    async fn new() -> Asking {
        let [me, bob, rita] = people();
        let all = Signatures::default();
        let bob = Peer::open(&bob, &[&me, &bob], &[&rita], &all).await;
        let sender = a_sender("/alice/laptop", b"12345678");
        let items = bob.live.get(Select::Prefix(Name::root())).await.unwrap();
        after(5_000).await;
        let _ = bob.conn.take_packets();
        bob.conn
            .arrive(announce(&sends(&sender, ChannelMode::Latest)), 7);
        after(20).await;
        let Some(Packet::Interest(_, ask)) = bob.conn.take_packets().pop() else {
            panic!("he does not ask")
        };
        let record = ChanAsk::decode(ask.app_parameters().unwrap().clone()).unwrap();
        // The stream stays open for the case.
        tokio::spawn(async move { items.collect::<Vec<_>>().await });
        Asking {
            bob,
            sender,
            ask,
            record,
            all,
        }
    }

    /// A session as Alice's laptop would answer, with its key.
    fn session(&self, wrap_to: &[u8; 32], aad: &Name) -> SessionRecord {
        let mut ch = Forge::new(ChannelMode::Latest, &alice());
        ch.inst = "12345678";
        let mut record = ch.record(1, 3_600);
        let key = ch.key.expose();
        let (ephemeral, sealed) = wrap_secret_to(wrap_to, key, &aad.encode_to_tlv()).unwrap();
        record.wrap = [&ephemeral[..], &sealed.to_bytes()[..]].concat().into();
        record.policy = collection();
        record.id = id_of(&record);
        assert_eq!(record.sender, self.sender);
        record
    }

    async fn answer(&self, by: &Signer, name: &Name, content: &[u8]) -> bool {
        let data = DataBuilder::new(name.clone(), content).freshness(Duration::ZERO);
        let data = TestSigner::new(by, &self.all).sign(data).await.unwrap();
        self.bob.conn.arrive(data, 7);
        after(20).await;
        !self.bob.channels.hub.sessions.all().is_empty()
    }
}

/// A session is installed when the device that was asked signed it, a writer's, for what was asked,
/// with a key wrapped to this ask; and for no other.
#[tokio::test(start_paused = true)]
async fn only_the_session_that_was_asked_for_is_taken() {
    type Bend = fn(&mut SessionRecord);
    let bends: [(&str, Bend); 5] = [
        ("another sender", |r| {
            r.sender = a_sender("/alice/laptop", b"87654321")
        }),
        ("another collection", |r| {
            r.policy = n("/alice").append_component(kw(b"pol")).append("other")
        }),
        ("another mode", |r| r.mode = ChannelMode::Reliable),
        ("another key than it names", |r| r.key_id[0] ^= 1),
        ("no checkpoint key", |r| r.ckpt_key = [2; 32]),
    ];
    for (what, bend) in bends {
        let w = Asking::new().await;
        let name = (*w.ask.name).clone();
        let mut record = w.session(&w.record.recipient, &name);
        bend(&mut record);
        record.id = id_of(&record);
        assert!(
            !w.answer(&alice(), &name, &record.encode().unwrap()).await,
            "{what}"
        );
    }
    let w = Asking::new().await;
    let name = (*w.ask.name).clone();
    let to_another = w.session(&RecipientKey::generate().public(), &name);
    assert!(
        !w.answer(&alice(), &name, &to_another.encode().unwrap())
            .await
    );
    let w = Asking::new().await;
    let elsewhere = w.session(&w.record.recipient, &w.sender);
    assert!(
        !w.answer(&alice(), &name, &elsewhere.encode().unwrap())
            .await
    );
    // Another device of hers, somebody who only reads, a stranger, nobody.
    for by in [
        signer("/alice", "tablet"),
        signer("/rita", "phone"),
        signer("/mallory", "phone"),
    ] {
        let w = Asking::new().await;
        w.bob.core.key(&by, Some(FOREVER));
        let name = (*w.ask.name).clone();
        let record = w.session(&w.record.recipient, &name);
        assert!(
            !w.answer(&by, &name, &record.encode().unwrap()).await,
            "{}",
            by.key
        );
    }
    let w = Asking::new().await;
    let name = (*w.ask.name).clone();
    let record = w.session(&w.record.recipient, &name).encode().unwrap();
    assert!(
        w.answer(&alice(), &name, &record).await,
        "and the right one is"
    );
}

/// A device that is no writer any more when its answer comes, or whose key ended, is not heard.
#[tokio::test(start_paused = true)]
async fn the_session_of_somebody_who_may_not_write_is_not_taken() {
    for removed in [true, false] {
        let w = Asking::new().await;
        let [me, bob, rita] = people();
        if removed {
            w.bob.core.set(&policy(), Some(parties(&[&bob], &[&rita])));
        } else {
            w.bob.core.key(&me, None);
        }
        let name = (*w.ask.name).clone();
        let record = w.session(&w.record.recipient, &name).encode().unwrap();
        assert!(!w.answer(&me, &name, &record).await);
    }
}

/// What the network cannot carry, and what this program cannot read, is told to the readers: time
/// mends neither.
#[tokio::test(start_paused = true)]
async fn a_refusal_time_does_not_mend_is_told_to_the_readers() {
    let [me, bob, _] = people();
    let all = Signatures::default();
    let peer = Peer::open(&bob, &[&me, &bob], &[], &all).await;
    let mut items = peer.live.get(Select::Prefix(Name::root())).await.unwrap();
    after(5_000).await;
    let sender = a_sender("/alice/laptop", b"12345678");
    for (refuses, class, number) in [
        (true, NextStep::FixRequest, 129),
        (false, NextStep::Upgrade, 128),
    ] {
        let _ = peer.conn.take_packets();
        peer.conn
            .arrive(announce(&sends(&sender, ChannelMode::Latest)), 7);
        after(20).await;
        let Some(Packet::Interest(_, ask)) = peer.conn.take_packets().pop() else {
            panic!("he does not ask")
        };
        let content = if refuses {
            let refusal = RefusalRecord {
                code: RefusalCode::NoStream,
                text: "no stream".into(),
                retry_ms: 0,
            };
            refusal.encode()
        } else {
            // A session with a critical field nobody knows.
            Bytes::from_static(&[0xfd, 0x06, 0x73, 0x04, 0xfd, 0x06, 0xbd, 0x00])
        };
        let data = DataBuilder::new((*ask.name).clone(), &content);
        let data = TestSigner::new(&me, &all).sign(data).await.unwrap();
        peer.conn.arrive(data, 7);
        after(20).await;
        let Some(Some(Err(crate::Notice::SenderEnded { device, why }))) =
            items.next().now_or_never()
        else {
            panic!("nobody is told")
        };
        assert_eq!(device, me.device);
        assert_eq!((why.next(), why.reason.n()), (class, number), "{}", why.why);
    }
}

// -- Together --------------------------------------------------------------------------------------------

/// Alice sends and Bob listens, whichever began first: he has her messages in order, the session is
/// renewed at three quarters of its hour under the same key, and nobody asks more than that.
#[tokio::test(start_paused = true)]
async fn a_listener_hears_a_sender_and_renews_its_session() {
    for listens_first in [true, false] {
        let [me, bob, _] = people();
        let all = Signatures::default();
        let alice = Peer::open(&me, &[&me, &bob], &[], &all).await;
        let bob = Peer::open(&bob, &[&me, &bob], &[], &all).await;
        let _switch = switch(vec![Arc::clone(&alice.conn), Arc::clone(&bob.conn)]);
        let emit = async |i: u32| {
            let word = Bytes::from(i.to_string());
            alice.live.emit(&n_of(0), word, Mode::Reliable).await
        };
        if !listens_first {
            emit(0).await.unwrap();
            after(1_000).await;
        }
        let mut items = bob.live.get(Select::Prefix(Name::root())).await.unwrap();
        if listens_first {
            emit(0).await.unwrap();
        }
        after(31_000).await;
        let _ = told(&mut items);
        for i in 1..=50 {
            emit(i).await.unwrap();
        }
        after(200).await;
        let got = told(&mut items);
        assert_eq!(got.len(), 50, "{got:?}");
        assert!(
            got.iter()
                .zip(1..)
                .all(|(w, i)| w.starts_with(&format!("/n0={i}@")))
        );
        let asked = || bob.signer.interests.load(Ordering::SeqCst);
        assert_eq!(asked(), 1, "one session, one ask");
        let session = &bob.channels.hub.sessions.all()[0];
        for _ in 0..46 {
            after(60_000).await;
            emit(0).await.unwrap();
        }
        after(200).await;
        assert_eq!(asked(), 2, "renewed once");
        let held = &bob.channels.hub.sessions.all()[0];
        assert!(Arc::ptr_eq(session, held) && held.key_epoch() == 0);
        assert!(held.lapses_at() > Instant::now() + Duration::from_secs(3_000));
        let got = told(&mut items);
        assert_eq!(got.len(), 46, "{got:?}");
    }
}

fn n_of(i: usize) -> Name {
    Name::root().append(format!("n{i}"))
}

/// Carol is removed: the key changes, and Bob, who stays, misses nothing.
#[tokio::test(start_paused = true)]
async fn a_removal_changes_the_key_and_the_others_miss_nothing() {
    let [me, bob, carol] = people();
    let all = Signatures::default();
    let alice = Peer::open(&me, &[&me], &[&bob, &carol], &all).await;
    let hears = Peer::open(&bob, &[&me], &[&bob, &carol], &all).await;
    let removed = Peer::open(&carol, &[&me], &[&bob, &carol], &all).await;
    let _switch = switch(vec![
        Arc::clone(&alice.conn),
        Arc::clone(&hears.conn),
        Arc::clone(&removed.conn),
    ]);
    let mut items = hears.live.get(everything()).await.unwrap();
    let mut hers = removed.live.get(everything()).await.unwrap();
    let emit = async |i: u32| {
        let word = Bytes::from(i.to_string());
        alice
            .live
            .emit(&n_of(0), word, Mode::Reliable)
            .await
            .unwrap();
        after(5).await;
    };
    emit(0).await;
    after(2_000).await;
    let _ = (told(&mut items), told(&mut hers));
    for i in 1..=100 {
        if i == 50 {
            alice.core.set(&policy(), Some(parties(&[&me], &[&bob])));
        }
        emit(i).await;
    }
    after(1_000).await;
    let got = told(&mut items);
    let words: Vec<_> = got.iter().map(|w| w.split('@').next().unwrap()).collect();
    let want: Vec<_> = (1..=100).map(|i| format!("/n0={i}")).collect();
    assert_eq!(words, want);
    let hers = told(&mut hers);
    assert!(hers.iter().all(|w| !w.starts_with("/n0=100")), "{hers:?}");
    assert!(hers.iter().filter(|w| w.starts_with("/n0")).count() <= 50);
    assert_eq!(alice.channels.hub.stats.rekeys.get(), 1);
}

// -- The task --------------------------------------------------------------------------------------------

/// Ten quiet minutes with a channel and a session: the task wakes for `Keep`s, announces and the
/// empty checkpoints, and for nothing else.
#[tokio::test(start_paused = true)]
async fn a_quiet_process_wakes_only_for_what_it_must_send() {
    let [me, bob, _] = people();
    let all = Signatures::default();
    let alice = Peer::open(&me, &[&me, &bob], &[], &all).await;
    let bob = Peer::open(&bob, &[&me, &bob], &[], &all).await;
    let _switch = switch(vec![Arc::clone(&alice.conn), Arc::clone(&bob.conn)]);
    let _hers = alice.live.get(Select::Prefix(Name::root())).await.unwrap();
    let _his = bob.live.get(Select::Prefix(Name::root())).await.unwrap();
    alice
        .live
        .emit(&n("/a"), x(), Mode::Reliable)
        .await
        .unwrap();
    after(200).await;
    bob.live.emit(&n("/a"), x(), Mode::Reliable).await.unwrap();
    after(40_000).await;
    assert_eq!(alice.channels.hub.sessions.all().len(), 1);
    let passes = || alice.channels.hub.stats.passes.get();
    let before = passes();
    after(600_000).await;
    let cost = passes() - before;
    // 60 `Keep`s, 20 announces, 120 checkpoints of its own, and what its stream asks for.
    assert!((120..=205).contains(&cost), "{cost} passes in ten minutes");
}

/// What wakes the task: an adoption or a change at once, a mark at the next frame or emission; and
/// after it judged nothing is sealed for, or given of, who lost the right.
#[tokio::test(start_paused = true)]
async fn a_change_wakes_the_task_and_a_mark_is_seen_by_the_next_frame() {
    let [me, bob, _] = people();
    let all = Signatures::default();
    let alice = Peer::open(&me, &[&me, &bob], &[], &all).await;
    let peer = Peer::open(&bob, &[&me, &bob], &[], &all).await;
    let _switch = switch(vec![Arc::clone(&alice.conn), Arc::clone(&peer.conn)]);
    let mut items = peer.live.get(Select::Prefix(Name::root())).await.unwrap();
    let emit = async || {
        let _ = alice.live.emit(&n("/a"), x(), Mode::Latest).await;
        after(50).await;
    };
    emit().await;
    after(2_000).await;
    emit().await;
    assert!(!told(&mut items).is_empty());
    // Bob's device suspects Alice's key: nothing ticks, and the next frame finds it.
    let passes = || peer.channels.hub.stats.passes.get();
    after(12_000).await;
    peer.core.key(&me, None);
    let before = passes();
    after(100).await;
    assert_eq!((passes(), told(&mut items).len()), (before, 0));
    emit().await;
    let got = told(&mut items);
    assert_eq!(got.last().unwrap(), "ended 130", "{got:?}");
    emit().await;
    assert!(told(&mut items).is_empty());
    // A change is seen at once.
    let hub = &alice.channels.hub;
    assert_eq!(hub.stats.rekeys.get(), 0);
    alice.core.set(&policy(), Some(parties(&[&me], &[])));
    after(5).await;
    assert_eq!(hub.stats.rekeys.get(), 1);
}

// -- Sessions that fell silent -------------------------------------------------------------------------------

/// Eight programs of a device crashed and their sessions stand; eight new ones are heard, each at its
/// first announce, and the one that is alive and says nothing is never the one that gives way.
#[tokio::test(start_paused = true)]
async fn new_programs_take_the_place_of_those_that_crashed_and_never_of_a_live_one() {
    let [me, bob, _] = people();
    let all = Signatures::default();
    let hears = Peer::open(&bob, &[&me, &bob], &[], &all).await;
    let _items = hears.live.get(Select::Prefix(Name::root())).await.unwrap();
    let hub = &hears.channels.hub;
    let mut programs = Vec::new();
    let mut conns = vec![Arc::clone(&hears.conn)];
    for _ in 0..16 {
        let program = Peer::open(&me, &[&me, &bob], &[], &all).await;
        conns.push(Arc::clone(&program.conn));
        programs.push(program);
    }
    let _switch = switch(conns);
    // The first lives on in silence.
    let emit = async |p: &Peer| {
        p.live.emit(&n("/a"), x(), Mode::Reliable).await.unwrap();
        after(3_000).await;
    };
    for p in &programs[..8] {
        emit(p).await;
        let sender = p.sender().unwrap();
        assert!(hub.sessions.all().iter().any(|s| *s.sender() == sender));
    }
    let alive = programs[0].sender().unwrap();
    for p in &programs[1..8] {
        // It crashed: nothing of it comes any more.
        p.channels.hub.crash();
    }
    after(6_000).await;
    for p in &programs[8..15] {
        emit(p).await;
        let held = hub.sessions.all();
        let of = |name: &Name| held.iter().any(|s| s.sender() == name);
        assert!(of(&p.sender().unwrap()), "a new program is not heard");
        assert!(of(&alive), "the live one gave way");
        assert!(held.len() <= 8);
    }
}

/// An ask answered with `Congestion`, or `Busy`, is made again after a second or the time it says,
/// five times at most; one answered with `NoRoute` waits for the next announce.
#[tokio::test(start_paused = true)]
async fn a_busy_sender_is_asked_again_and_an_absent_one_is_not() {
    let [me, bob, _] = people();
    let all = Signatures::default();
    let sender = a_sender("/alice/laptop", b"12345678");
    for (answer, asks) in [
        ("NoRoute", 1),
        ("Congestion", 6),
        ("Busy", 6),
        ("nothing", 1),
    ] {
        let peer = Peer::open(&bob, &[&me, &bob], &[], &all).await;
        let _items = peer.live.get(Select::Prefix(Name::root())).await.unwrap();
        after(5_000).await;
        let _ = peer.conn.take_packets();
        let heard = announce(&sends(&sender, ChannelMode::Latest));
        peer.conn.arrive(heard.clone(), 7);
        let mut at = Vec::new();
        for ms in 0..15_000u32 {
            after(1).await;
            for packet in peer.conn.take_packets() {
                let Packet::Interest(wire, ask) = packet else {
                    panic!("{packet:?}")
                };
                at.push(ms);
                let nack = |why| encode_lp_nack(why, &wire);
                let back = match answer {
                    "NoRoute" => nack(NackReason::NoRoute),
                    "Congestion" => nack(NackReason::Congestion),
                    "Busy" => {
                        let refusal = RefusalRecord {
                            code: RefusalCode::Busy,
                            text: "busy".into(),
                            retry_ms: 700,
                        };
                        let data = DataBuilder::new((*ask.name).clone(), &refusal.encode());
                        TestSigner::new(&me, &all).sign(data).await.unwrap()
                    }
                    _ => continue,
                };
                peer.conn.arrive(back, 7);
            }
        }
        assert_eq!(at.len(), asks, "{answer}: {at:?}");
        let gap = if answer == "Busy" { 700 } else { 1_000 };
        assert!(
            at.windows(2)
                .all(|w| (gap..gap + 20).contains(&(w[1] - w[0]))),
            "{at:?}"
        );
        // The next announce is a new occasion, also soon after.
        peer.conn.arrive(heard, 7);
        after(20).await;
        assert_eq!(said(peer.conn.take_packets()).len(), 1, "{answer}");
    }
}

/// When a session ends though its sender did not say so, it is asked again at once and then after 1,
/// 2, 4 and 8 s, for as long as nobody is there; then its announces are waited for. Whoever refuses is
/// not asked again.
#[tokio::test(start_paused = true)]
async fn a_sender_that_was_lost_is_asked_again_at_once_and_then_less_often() {
    let [me, bob, _] = people();
    let all = Signatures::default();
    for (answer, want) in [
        ("NoRoute", &[0, 1_000, 3_000, 7_000, 15_000][..]),
        // An answer is waited for 4.5 s.
        ("nothing", &[0, 4_500, 9_000, 13_500, 21_500]),
        ("another refuses", &[0, 1_000, 3_000, 7_000, 15_000]),
        ("refuses", &[0]),
    ] {
        let peer = Peer::open(&bob, &[&me, &bob], &[], &all).await;
        let _items = peer.live.get(everything()).await.unwrap();
        after(5_000).await;
        let mut ch = Forge::new(ChannelMode::Latest, &me);
        ch.inst = "12345678";
        let hub = &peer.channels.hub;
        let epoch = hub.core.epoch_of(&policy());
        let answered = crate::sessions::Answered {
            record: ch.record(1, 3_600),
            policy: policy(),
            key: crate::key::ChannelKey::from_bytes(*ch.key.expose()),
            signer: me.clone(),
            until: Instant::now() + Duration::from_secs(1 << 24),
            judged: epoch(),
            epoch,
        };
        let installed = hub.install(answered, true, Instant::now()).await;
        installed.unwrap();
        after(1_998).await;
        let _ = peer.conn.take_packets();
        // Nothing came of it for 2 s.
        let mut at = Vec::new();
        for ms in 0..60_000u32 {
            after(1).await;
            for packet in peer.conn.take_packets() {
                let Packet::Interest(wire, ask) = packet else {
                    panic!("{packet:?}")
                };
                if !ask.name.has_prefix(&ch.sender()) {
                    continue;
                }
                at.push(ms);
                let back = match answer {
                    "NoRoute" => encode_lp_nack(NackReason::NoRoute, &wire),
                    "refuses" | "another refuses" => {
                        let refusal = RefusalRecord {
                            code: RefusalCode::TooMany,
                            text: "no".into(),
                            retry_ms: 0,
                        };
                        let by = if answer == "refuses" { &me } else { &bob };
                        let data = DataBuilder::new((*ask.name).clone(), &refusal.encode());
                        TestSigner::new(by, &all).sign(data).await.unwrap()
                    }
                    _ => continue,
                };
                peer.conn.arrive(back, 7);
            }
        }
        let near = |(got, want): (&u32, &u32)| (*want..want + 50).contains(got);
        assert!(
            at.len() == want.len() && at.iter().zip(want).all(near),
            "{answer}: {at:?}"
        );
    }
}

/// Sessions that end again and again as soon as they were given cost their sender five asks; one that
/// ran begins anew.
#[test]
fn a_sender_that_is_lost_again_and_again_is_asked_five_times() {
    let mut hearing = Hearing::default();
    let wanted = Wanted {
        policy: policy(),
        sender: a_sender("/alice/laptop", b"12345678"),
        mode: ChannelMode::Latest,
    };
    let t0 = Instant::now();
    let mut asked = Vec::new();
    for ms in (0..200_000).step_by(100) {
        let now = t0 + Duration::from_millis(ms);
        hearing.lost(&wanted, ms == 100_000, now);
        if !hearing.take_lost(now).0.is_empty() {
            asked.push(ms);
        }
    }
    let series = [0, 1_000, 3_000, 7_000, 15_000];
    assert_eq!(asked[..5], series);
    assert_eq!(asked[5..], series.map(|ms| 100_000 + ms));
}

/// An ask for a channel this program did not open gets the stranger's answer, whoever asks, and
/// leaves nothing behind: nothing is looked up for it, and no channel is made that would take the
/// place of one the program wants.
#[tokio::test(start_paused = true)]
async fn an_ask_opens_no_channel() {
    let [me, bob, _] = people();
    let all = Signatures::default();
    let alice = Peer::open(&me, &[&me], &[&bob], &all).await;
    let hand = Hand::new(&bob, &all);
    alice.live.emit(&n("/a"), x(), Mode::Latest).await.unwrap();
    after(10).await;
    let _ = alice.conn.take_packets();
    let (looks, checks) = (&alice.core.looks, &alice.core.checks);
    let before = (looks.load(Ordering::SeqCst), checks.load(Ordering::SeqCst));
    let sender = alice.sender().unwrap();
    let mut reliable = hand.record();
    reliable.mode = ChannelMode::Reliable;
    let mut elsewhere = hand.record();
    elsewhere.policy = n("/alice").append_component(kw(b"pol")).append("other");
    for record in [&reliable, &elsewhere] {
        alice
            .conn
            .arrive(hand.ask_at(&sender, record, clock()).await, 7);
        after(10).await;
        let sent = alice.conn.take_packets();
        assert!(
            matches!(&sent[..], [Packet::Nack(NackReason::NoRoute, ..)]),
            "{sent:?}"
        );
    }
    assert_eq!(
        (looks.load(Ordering::SeqCst), checks.load(Ordering::SeqCst)),
        before
    );
    let channels = &alice.channels.hub.channels;
    assert_eq!(channels.modes(&policy()), [ChannelMode::Latest]);
    assert_eq!(channels.count(), 1);
    // The one that is open answers.
    alice.conn.arrive(hand.ask(&sender).await, 7);
    after(10).await;
    let sent = alice.conn.take_packets();
    assert!(matches!(&sent[..], [Packet::Data(..)]), "{sent:?}");
}

/// Anybody can announce: programs nobody heard yet share one budget, eight at once and one a second,
/// and one that answered before is not kept out by it.
#[tokio::test(start_paused = true)]
async fn announces_of_programs_nobody_knows_share_one_budget() {
    let [me, bob, _] = people();
    let all = Signatures::default();
    let alice = Peer::open(&me, &[&me, &bob], &[], &all).await;
    let hears = Peer::open(&bob, &[&me, &bob], &[], &all).await;
    let _items = hears.live.get(Select::Prefix(Name::root())).await.unwrap();
    {
        let _switch = switch(vec![Arc::clone(&alice.conn), Arc::clone(&hears.conn)]);
        alice.live.emit(&n("/a"), x(), Mode::Latest).await.unwrap();
        after(2_000).await;
        assert_eq!(hears.channels.hub.sessions.all().len(), 1);
    }
    // The budget is full again, and the silence of the known one is not long yet.
    after(8_500).await;
    let _ = hears.conn.take_packets();
    let known = alice.sender().unwrap();
    for i in 0..100u64 {
        let ghost = a_sender("/alice/laptop", &i.to_be_bytes());
        hears
            .conn
            .arrive(announce(&sends(&ghost, ChannelMode::Latest)), 7);
    }
    after(20).await;
    let asks = hears.conn.take_packets().len();
    assert_eq!(asks, 8);
    // A mode of the known one that he has no session of.
    hears
        .conn
        .arrive(announce(&sends(&known, ChannelMode::Reliable)), 7);
    after(20).await;
    assert_eq!(hears.conn.take_packets().len(), 1);
    after(3_000).await;
    for i in 200..300u64 {
        let ghost = a_sender("/alice/laptop", &i.to_be_bytes());
        hears
            .conn
            .arrive(announce(&sends(&ghost, ChannelMode::Latest)), 7);
    }
    after(20).await;
    assert_eq!(hears.conn.take_packets().len(), 3);
    // What a session covers is not asked for again.
    hears
        .conn
        .arrive(announce(&sends(&known, ChannelMode::Latest)), 7);
    after(20).await;
    assert!(hears.conn.take_packets().is_empty());
}

/// The announces among what was sent.
fn announces(packets: Vec<Packet>) -> Vec<Announce> {
    let group = group_of(&policy());
    let read = |p| match p {
        Packet::Interest(_, i) if i.name.has_prefix(&group) => {
            Some(Announce::decode(i.app_parameters().unwrap().clone()).unwrap())
        }
        _ => None,
    };
    packets.into_iter().filter_map(read).collect()
}

/// Who begins to listen asks who sends, at once and again two seconds later, and not after that; a
/// stream that is gone by then asks nothing.
#[tokio::test(start_paused = true)]
async fn who_begins_to_listen_asks_who_sends_there() {
    let [me, bob, _] = people();
    let peer = Peer::open(&bob, &[&me, &bob], &[], &Signatures::default()).await;
    let items = peer.live.get(everything()).await.unwrap();
    after(5).await;
    assert_eq!(announces(peer.conn.take_packets()), [Announce::Who]);
    after(1_990).await;
    assert!(peer.conn.take_packets().is_empty());
    after(10).await;
    assert_eq!(announces(peer.conn.take_packets()), [Announce::Who]);
    after(60_000).await;
    assert!(peer.conn.take_packets().is_empty());
    drop(items);
    drop(peer.live.get(everything()).await.unwrap());
    after(5_000).await;
    assert_eq!(announces(peer.conn.take_packets()), [Announce::Who]);
}

/// A sender that is asked says so again within 100 ms, once a second however many ask; who sends
/// nothing there says nothing.
#[tokio::test(start_paused = true)]
async fn a_sender_that_is_asked_who_sends_announces_at_most_once_a_second() {
    let w = Alone::new().await;
    let ask = async |ms: u64| {
        for _ in 0..50 {
            w.alice.conn.arrive(announce(&Announce::Who), 7);
        }
        after(ms).await;
        announces(w.alice.conn.take_packets())
    };
    after(5_000).await;
    let _ = w.alice.conn.take_packets();
    let says = [sends(&w.sender, ChannelMode::Latest)];
    assert_eq!(ask(101).await, says);
    assert!(ask(500).await.is_empty());
    after(400).await;
    assert_eq!(ask(200).await, says);

    let [me, bob, _] = people();
    let silent = Peer::open(&bob, &[&me, &bob], &[], &Signatures::default()).await;
    let _items = silent.live.get(Select::Prefix(Name::root())).await.unwrap();
    after(5_000).await;
    let _ = silent.conn.take_packets();
    silent.conn.arrive(announce(&Announce::Who), 7);
    after(200).await;
    assert!(silent.conn.take_packets().is_empty());
}

/// Who begins to listen long after the sender's channel began hears it at once, and not at its next
/// announce.
#[tokio::test(start_paused = true)]
async fn a_late_listener_hears_a_sender_at_once() {
    let [me, bob, _] = people();
    let all = Signatures::default();
    let alice = Peer::open(&me, &[&me, &bob], &[], &all).await;
    let peer = Peer::open(&bob, &[&me, &bob], &[], &all).await;
    let _switch = switch(vec![Arc::clone(&alice.conn), Arc::clone(&peer.conn)]);
    alice.live.emit(&n("/a"), x(), Mode::Latest).await.unwrap();
    after(35_000).await;
    let mut items = peer.live.get(Select::Prefix(Name::root())).await.unwrap();
    after(300).await;
    alice.live.emit(&n("/a"), x(), Mode::Latest).await.unwrap();
    after(50).await;
    assert_eq!(told(&mut items).len(), 1);
}

/// The only listener is removed and let in again within its lease: it hears the sender again, though
/// it holds a session that says it need not ask.
#[tokio::test(start_paused = true)]
async fn a_listener_that_is_let_in_again_hears_the_sender_again() {
    // Which of the two knows first that he is in again.
    for sender_first in [true, false] {
        let [me, bob, _] = people();
        let all = Signatures::default();
        let alice = Peer::open(&me, &[&me], &[&bob], &all).await;
        let peer = Peer::open(&bob, &[&me], &[&bob], &all).await;
        let _switch = switch(vec![Arc::clone(&alice.conn), Arc::clone(&peer.conn)]);
        let mut items = peer.live.get(Select::Prefix(Name::root())).await.unwrap();
        let emit = async || {
            alice
                .live
                .emit(&n("/a"), x(), Mode::Reliable)
                .await
                .unwrap();
            after(100).await;
        };
        emit().await;
        after(2_000).await;
        emit().await;
        assert_eq!(told(&mut items).len(), 1);
        let order: [&Peer; 2] = if sender_first {
            [&alice, &peer]
        } else {
            [&peer, &alice]
        };
        for readers in [&[][..], &[&bob][..]] {
            for peer in order {
                peer.core.set(&policy(), Some(parties(&[&me], readers)));
                after(500).await;
            }
        }
        after(2_000).await;
        let _ = told(&mut items);
        emit().await;
        let got = told(&mut items);
        assert!(
            got.iter().any(|w| w.starts_with("/a=x@")),
            "{sender_first}: {got:?}"
        );
    }
}

/// A sender removed a listener and let it in again, and the listener, which was away, never knew:
/// that the sender it holds a session of is silent makes it ask at the next announce.
#[tokio::test(start_paused = true)]
async fn a_listener_that_never_knew_it_was_out_hears_the_sender_again() {
    let [me, bob, _] = people();
    let all = Signatures::default();
    let alice = Peer::open(&me, &[&me], &[&bob], &all).await;
    let peer = Peer::open(&bob, &[&me], &[&bob], &all).await;
    let _switch = switch(vec![Arc::clone(&alice.conn), Arc::clone(&peer.conn)]);
    let mut items = peer.live.get(Select::Prefix(Name::root())).await.unwrap();
    let emit = async || {
        let (path, live) = (n("/a"), &alice.live);
        live.emit(&path, x(), Mode::Reliable).await.unwrap();
        after(100).await;
    };
    emit().await;
    after(2_000).await;
    let _ = told(&mut items);
    for readers in [&[][..], &[&bob][..]] {
        alice.core.set(&policy(), Some(parties(&[&me], readers)));
        after(500).await;
    }
    // Two announces: the silence is not long yet at the first.
    after(62_000).await;
    let _ = told(&mut items);
    emit().await;
    let got = told(&mut items);
    assert!(got.iter().any(|w| w.starts_with("/a=x@")), "{got:?}");
}

/// A listener that is let in keeps its place: the channel's silence is proven to it though nothing
/// else wakes the sender.
#[tokio::test(start_paused = true)]
async fn an_answer_wakes_the_task_for_what_its_listener_needs() {
    let w = Alone::new().await;
    let hub = &w.alice.channels.hub;
    after(200).await;
    let hand = Hand::new(&people()[1], &w.all);
    assert_eq!(w.asked(&hand, 7).await, ["session"]);
    let ids = hub
        .channels
        .current(&policy(), ChannelMode::Latest)
        .unwrap()
        .id;
    // His `Keep` came: the route is up.
    hub.route.note_keep(ids);
    after(200).await;
    let _ = w.alice.conn.take();
    let signed = hub.tx.stats.checkpoints.get();
    after(5_100).await;
    assert!(hub.tx.stats.checkpoints.get() > signed, "no word in 5 s");
}

/// A joiner is given the window first, and a frame lost inside what follows is asked for and comes
/// once.
#[tokio::test(start_paused = true)]
async fn a_window_is_replayed_to_a_late_listener_and_a_gap_in_it_is_filled() {
    let [me, bob, _] = people();
    let all = Signatures::default();
    let alice = Peer::open(&me, &[&me, &bob], &[], &all).await;
    let peer = Peer::open(&bob, &[&me, &bob], &[], &all).await;
    let _switch = switch(vec![Arc::clone(&alice.conn), Arc::clone(&peer.conn)]);
    let say = async |i: u32| {
        let word = Bytes::from(i.to_string());
        alice
            .live
            .emit(&n("/chat"), word, Mode::Window(256))
            .await
            .unwrap();
        after(20).await;
    };
    for i in 0..5 {
        say(i).await;
    }
    let mut items = peer.live.get(Select::Prefix(Name::root())).await.unwrap();
    after(2_000).await;
    let words = |got: Vec<String>| -> Vec<String> {
        let word = |w: String| w.split('@').next().unwrap().to_string();
        got.into_iter().map(word).collect()
    };
    let want: Vec<_> = (0..5).map(|i| format!("/chat={i}")).collect();
    assert_eq!(words(told(&mut items)), want);
    say(5).await;
    *peer.conn.loses.lock() = 1;
    say(6).await;
    say(7).await;
    after(2_000).await;
    let got = words(told(&mut items));
    assert_eq!(got[..2], ["/chat=5", "lagged 1"], "{got:?}");
    let mut rest: Vec<_> = got[2..].iter().filter(|w| w.starts_with("/chat")).collect();
    rest.sort();
    assert_eq!(rest, ["/chat=6", "/chat=7"], "each once: {got:?}");
    assert!(peer.channels.hub.stats.rx.reasks.get() >= 1);
}

/// The answer to a renewal comes when its session was let go, and somebody listens again: the sender
/// begins nothing anew for it, so it is not taken; the next announce brings a session that works.
#[tokio::test(start_paused = true)]
async fn the_answer_to_a_renewal_of_a_session_that_is_gone_is_not_taken() {
    let [me, bob, _] = people();
    let all = Signatures::default();
    let alice = Peer::open(&me, &[&me, &bob], &[], &all).await;
    let peer = Peer::open(&bob, &[&me, &bob], &[], &all).await;
    let _switch = switch(vec![Arc::clone(&alice.conn), Arc::clone(&peer.conn)]);
    let items = peer.live.get(everything()).await.unwrap();
    alice.live.emit(&n("/a"), x(), Mode::Latest).await.unwrap();
    after(2_000).await;
    let hub = &peer.channels.hub;
    let session = Arc::clone(&hub.sessions.all()[0]);
    // The renewal waits for the sender's signature.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *alice.signer.waits.lock() = Some(Arc::clone(&gate));
    hub.ask(session.wanted(), None, false);
    after(100).await;
    drop(items);
    let mut items = peer.live.get(everything()).await.unwrap();
    gate.add_permits(1);
    after(100).await;
    assert!(
        hub.sessions.all().is_empty(),
        "it is held and hears nothing"
    );
    gate.add_permits(100);
    after(3_000).await;
    alice.live.emit(&n("/a"), x(), Mode::Latest).await.unwrap();
    after(100).await;
    assert_eq!(told(&mut items).len(), 1);
}

/// A `get` that waits for the forwarder while the channels close is refused, and no stream is left
/// that never ends.
#[tokio::test(start_paused = true)]
async fn a_get_that_meets_the_end_of_the_channels_is_refused() {
    let me = alice();
    let peer = Peer::open(&me, &[&me], &[], &Signatures::default()).await;
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *peer.conn.registers.lock() = Some(Arc::clone(&gate));
    let live = peer.live.clone();
    let get = tokio::spawn(async move { live.get(Select::Path(n("/a"))).await.map(|_| ()) });
    after(5).await;
    peer.channels.close().await;
    gate.add_permits(1);
    let refused = get.await.unwrap().unwrap_err();
    assert_eq!(
        (refused.next(), refused.reason.n()),
        (NextStep::FixLocal, 128)
    );
}

fn everything() -> Select {
    Select::Prefix(Name::root())
}

fn ended_by_the_connection<T: std::fmt::Debug>(got: Result<T, Refused>) {
    let why = got.unwrap_err();
    assert_eq!((why.next(), why.reason.n()), (NextStep::RetryLater, 134));
    assert!(why.why.contains("open it again"), "{}", why.why);
}

/// The forwarder goes (ndn-agent stopped): a stream gives what it has, says so, and ends; whoever
/// sends, listens or asks for a value from then on is told the same; no key is left and nothing is
/// sent.
#[tokio::test(start_paused = true)]
async fn when_the_connection_ends_every_stream_says_so_and_everything_is_refused() {
    let (alice, bob) = (signer("/alice", "laptop"), signer("/bob", "phone"));
    let all = Signatures::default();
    let who: &[&Signer] = &[&alice, &bob];
    let sends = Peer::open(&alice, who, &[], &all).await;
    let hears = Peer::open(&bob, who, &[], &all).await;
    let _net = switch(vec![sends.conn.clone(), hears.conn.clone()]);
    let mut items = hears.live.get(everything()).await.unwrap();
    let mut other = hears.live.get(Select::Path(n("/z"))).await.unwrap();
    let _hers = sends.live.get(everything()).await.unwrap();
    // The first is what makes the listener ask; both sides hold a channel then.
    for payload in ["1", "2"] {
        let payload = Bytes::from_static(payload.as_bytes());
        let sent = sends.live.emit(&n("/a"), payload, Mode::Reliable).await;
        sent.unwrap();
        after(3_000).await;
    }
    hears.live.emit(&n("/b"), x(), Mode::Latest).await.unwrap();
    after(3_000).await;
    let hub = Arc::clone(&hears.channels.hub);
    assert!(hub.channels.count() == 1 && hub.sessions.all().len() == 1);
    // Somebody hears it, so closing would send an `END`; and a handle keeps the sender.
    let device = alice.device.clone();
    assert_eq!(
        hub.channels.receivers(&policy(), ChannelMode::Latest),
        [device]
    );
    let mine = hub.tx.all().remove(0);
    let sealed_by = mine.sealed_by();
    assert!(mine.holds_checkpoint_key() && sealed_by.strong_count() > 0);
    let _ = hears.conn.take();
    let _ = hears.conn.take_packets();

    hears.conn.end();
    after(1).await;
    let said = told(&mut items);
    assert_eq!(said.len(), 4, "{said:?}");
    assert!(said[..2].iter().any(|s| s.starts_with("/a=2")), "{said:?}");
    assert!(said[..2].iter().any(|s| s.starts_with("/b=x")), "{said:?}");
    assert_eq!(said[2..], ["kept ended 134", "over"]);
    assert_eq!(told(&mut other), ["kept ended 134", "over"]);

    let live = &hears.live;
    ended_by_the_connection(live.emit(&n("/a"), x(), Mode::Latest).await);
    ended_by_the_connection(live.emit(&n("/b"), x(), Mode::Latest).await);
    ended_by_the_connection(live.get(everything()).await);
    assert!(hub.channels.count() == 0 && hub.sessions.all().is_empty());
    assert!(hub.tx.all().is_empty() && !mine.holds_checkpoint_key());
    assert_eq!(sealed_by.strong_count(), 0, "what sealed frames is kept");
    after(10_000).await;
    assert!(hears.conn.take().is_empty() && hears.conn.take_packets().is_empty());
    // Closing them after it says nothing else, and does not wait.
    hears.channels.close().await;
    ended_by_the_connection(live.emit(&n("/a"), x(), Mode::Latest).await);
}

/// A sender that is made while the connection ends keeps no key either.
#[tokio::test(start_paused = true)]
async fn a_sender_made_as_the_connection_ends_keeps_no_key() {
    let me = alice();
    let world = World::of(&World::core(&[&me], &[]), &me);
    let hub = &world.hub;
    let epoch = hub.core.epoch_of(&policy());
    let opening = Opening {
        judged: epoch(),
        epoch,
        task: Arc::clone(&hub.wake),
        until: Instant::now() + Duration::from_secs(3_600),
        sender: hub.me.clone(),
    };
    let mode = ChannelMode::Latest;
    let opened = hub.channels.open(&policy(), mode, opening, Instant::now());
    let key = opened.unwrap();
    hub.connection_ended();
    let tx = hub.tx_for(&policy(), mode, &key, me.clone());
    assert!(!tx.holds_checkpoint_key());
}

/// A stream that has not begun when the connection ends gives what is kept, though its value takes a
/// moment, and what was queued behind it.
#[tokio::test(start_paused = true)]
async fn a_stream_that_has_not_begun_gives_what_it_has_when_the_connection_ends() {
    let me = alice();
    let peer = Peer::open(&me, &[&me], &[], &Signatures::default()).await;
    peer.core.put(&policy(), "/kept", 1, "value");
    let mut items = peer.live.get(everything()).await.unwrap();
    peer.live.emit(&n("/a"), x(), Mode::Reliable).await.unwrap();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *peer.core.opens.lock() = Some(Arc::clone(&gate));
    assert!(told(&mut items).is_empty());
    peer.conn.end();
    after(1).await;
    assert!(told(&mut items).is_empty(), "the value is being read");
    gate.add_permits(1);
    let said = told(&mut items);
    assert_eq!(said[0], "/kept holds value");
    assert!(said[1].starts_with("/a=x@"), "{said:?}");
    assert_eq!(said[2..], ["kept ended 134", "over"]);
}

/// So does one whose collection is on hold: nothing is kept that it may be given.
#[tokio::test(start_paused = true)]
async fn a_stream_on_hold_gives_the_messages_when_the_connection_ends() {
    let me = alice();
    let peer = Peer::open(&me, &[&me], &[], &Signatures::default()).await;
    peer.live.emit(&n("/a"), x(), Mode::Reliable).await.unwrap();
    peer.core.hold(&policy(), true);
    let mut items = peer.live.get(everything()).await.unwrap();
    peer.live.emit(&n("/a"), x(), Mode::Reliable).await.unwrap();
    peer.conn.end();
    after(1).await;
    let said = told(&mut items);
    assert!(said[0].starts_with("/a=x@"), "{said:?}");
    assert_eq!(said[1..], ["kept ended 134", "over"]);
}

/// Who waits when the connection ends does not wait on: an emission for room, a `get` for the
/// forwarder, a stream for its first value.
#[tokio::test(start_paused = true)]
async fn when_the_connection_ends_nobody_waits_on() {
    let me = alice();
    let peer = Peer::open(&me, &[&me], &[], &Signatures::default()).await;
    let full = peer.live.get(everything()).await.unwrap();
    let live = peer.live.clone();
    let emits = tokio::spawn(async move {
        let big = Bytes::from(vec![0; 60_000]);
        loop {
            live.emit(&n("/a"), big.clone(), Mode::Reliable).await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), Refused>(())
    });
    after(100).await;
    assert!(!emits.is_finished(), "the stream here has no room");
    peer.core.hold(&policy(), true);
    let mut waits = peer.live.get(everything()).await.unwrap();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *peer.conn.registers.lock() = Some(Arc::clone(&gate));
    let elsewhere = PolicyId {
        owner: n("/carol"),
        pid: n("/notes"),
    };
    peer.core.set(&elsewhere, Some(parties(&[&me], &[])));
    let live = peer.channels.at(&elsewhere);
    let gets = tokio::spawn(async move { live.get(everything()).await.map(drop) });
    after(5).await;
    assert!(!gets.is_finished());

    peer.conn.end();
    gate.add_permits(1);
    after(5).await;
    ended_by_the_connection(emits.await.unwrap());
    ended_by_the_connection(gets.await.unwrap());
    assert_eq!(told(&mut waits), ["kept ended 134", "over"]);
    drop(full);
}

/// However often an announce comes while its ask waits, it makes no other.
#[tokio::test(start_paused = true)]
async fn an_announce_repeated_while_its_ask_waits_makes_no_other() {
    let w = Asking::new().await;
    for _ in 0..100 {
        let heard = announce(&sends(&w.sender, ChannelMode::Latest));
        w.bob.conn.arrive(heard, 7);
    }
    after(1_000).await;
    assert!(w.bob.conn.take_packets().is_empty());
}

/// A pause of ten seconds at both ends: nothing is sent or given in it, and what is sent after it is
/// heard.
#[tokio::test(start_paused = true)]
async fn after_a_pause_the_listener_hears_the_sender_again() {
    let [me, bob, _] = people();
    let all = Signatures::default();
    let alice = Peer::open(&me, &[&me, &bob], &[], &all).await;
    let peer = Peer::open(&bob, &[&me, &bob], &[], &all).await;
    let _switch = switch(vec![Arc::clone(&alice.conn), Arc::clone(&peer.conn)]);
    let mut items = peer.live.get(Select::Prefix(Name::root())).await.unwrap();
    let emit = async || {
        let sent = alice.live.emit(&n("/a"), x(), Mode::Reliable).await;
        after(100).await;
        sent
    };
    emit().await.unwrap();
    after(2_000).await;
    emit().await.unwrap();
    assert_eq!(
        told(&mut items).len(),
        1,
        "the one sent before he was heard"
    );
    for peer in [&alice, &peer] {
        peer.core.set(&policy(), None);
    }
    after(10).await;
    let why = emit().await.unwrap_err();
    assert_eq!((why.next(), why.reason.n()), (NextStep::RetryLater, 128));
    after(10_000).await;
    assert!(told(&mut items).is_empty());
    for peer in [&alice, &peer] {
        peer.core.set(&policy(), Some(parties(&[&me, &bob], &[])));
    }
    after(1_000).await;
    emit().await.unwrap();
    let got = told(&mut items);
    assert!(got.len() == 1 && got[0].starts_with("/a=x@"), "{got:?}");
}

/// The answer to an ask made before the channel was let go comes while a newer ask is on its way: it
/// installs no session, and gives up no route, for the newer answer lays the same one.
#[tokio::test(start_paused = true)]
async fn a_stale_answer_beside_a_newer_ask_installs_nothing_and_gives_up_no_route() {
    let w = Asking::new().await;
    let hub = &w.bob.channels.hub;
    let sinks: Vec<_> = hub.rx.sink_set().lock().clone();
    for sink in &sinks {
        hub.let_go(sink);
    }
    let _again = w.bob.live.get(Select::Prefix(Name::root())).await.unwrap();
    after(5_000).await;
    let _ = w.bob.conn.take_packets();
    let announced = announce(&sends(&w.sender, ChannelMode::Latest));
    w.bob.conn.arrive(announced, 7);
    after(20).await;
    let unsubs = hub.route.unsubs.get();
    let name = (*w.ask.name).clone();
    let record = w.session(&w.record.recipient, &name).encode().unwrap();
    assert!(!w.answer(&alice(), &name, &record).await);
    assert_eq!(hub.route.unsubs.get(), unsubs);
}

/// A listener that let the session go while its ask was on the way installs nothing.
#[tokio::test(start_paused = true)]
async fn an_answer_nobody_waits_for_any_more_is_not_taken() {
    let w = Asking::new().await;
    let hub = &w.bob.channels.hub;
    let sinks: Vec<_> = hub.rx.sink_set().lock().clone();
    for sink in &sinks {
        hub.let_go(sink);
    }
    let name = (*w.ask.name).clone();
    let record = w.session(&w.record.recipient, &name).encode().unwrap();
    assert!(!w.answer(&alice(), &name, &record).await);
}
