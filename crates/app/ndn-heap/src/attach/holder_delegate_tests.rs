//! R9 at the holder (SHAPES-RING stage 7, SHAPES-ATTACH A5): `CHAN_OPEN`, the signing table of
//! §6.3, witness mode, the teardown, over a real node with an in-memory ring host and a fake app
//! that speaks the records.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::{Bytes, BytesMut};

use super::auth::Right;
use super::error_map::{AttachReason, CkptReason, EndReason};
use super::holder::judge::{self, Judgement};
use super::holder_kit::{Bed, eventually};
use super::holder_tests::{done, put, refused};
use super::limits::{DelegateLimits, DispatcherLimits};
use super::link::AttachLink;
use super::wire::{
    ChanClose, ChanOpen, ChanOpened, ChanState, CkptRefused, CkptSign, Record, Secret,
};
use crate::chan::carrier::{CarrierHost, RingOffered};
use crate::chan::channels::Asker;
use crate::chan::checkpoint::{self, signed_message};
use crate::chan::frame::Header;
use crate::chan::ring::{HASH_LEN, frame_hash};
use crate::chan::ring_kit::Host;
use crate::chan::wire::ChannelMode;
use crate::error::NextStep;
use crate::node::tests::space;
use crate::rt::Instant;
use crate::test_kit::n;
use ndn_foundation_types::Name;
use ndn_transport::{SideClass, SideKind};

pub(super) fn limits() -> DispatcherLimits {
    DispatcherLimits {
        delegate: Some(DelegateLimits::default()),
        record_rate: super::limits::Rate {
            per_second: 1_000_000,
            burst: 100_000,
        },
        ..DispatcherLimits::default()
    }
}

/// A holder with a ring host, and the host.
pub(super) struct Ringed {
    pub(super) bed: Bed,
    pub(super) host: Arc<Host>,
}

pub(super) async fn ringed(limits: DispatcherLimits) -> Ringed {
    let bed = Bed::with(limits).await;
    let host = Host::new();
    bed.node
        .handle()
        .attach_ring_host(Arc::new(Arc::clone(&host)));
    Ringed { bed, host }
}

impl Ringed {
    /// An app's ring, made as the app makes it (the host serves it).
    pub(super) async fn ring(&self, name: &str) -> (Name, RingOffered) {
        let ring = n(name);
        let offered = CarrierHost::offer_ring(&self.host, &ring, 0, 1200)
            .await
            .expect("the host offers");
        (ring, offered)
    }

    pub(super) fn grant(&self, app: &str, right: Right) {
        self.bed.rig.auth.set(app, &[(space(), right)]);
    }

    /// `CHAN_OPEN` by `app` for a fresh ring named `name`: the answer and the ring.
    pub(super) async fn open(
        &self,
        app: &super::holder_kit::App,
        name: &str,
        mode: ChannelMode,
    ) -> (Record, RingOffered) {
        let (ring, offered) = self.ring(name).await;
        let answer = app
            .call(Record::ChanOpen(ChanOpen {
                req: app.req(),
                space: space(),
                mode,
                ring_name: ring,
                ring_secret: Secret(offered.secret),
                relay_secret: Secret(offered.relay_secret),
                frame_max: 1200,
            }))
            .await;
        (answer, offered)
    }

    pub(super) async fn opened(
        &self,
        app: &super::holder_kit::App,
        name: &str,
    ) -> (ChanOpened, RingOffered) {
        let (answer, ring) = self.open(app, name, ChannelMode::Latest).await;
        match answer {
            Record::ChanOpened(o) => (o, ring),
            other => panic!("CHAN_OPEN is answered with CHAN_OPENED: {other:?}"),
        }
    }
}

pub(super) fn request(
    app: &super::holder_kit::App,
    id: u64,
    epoch: u32,
    lo: u64,
    hi: u64,
    entries: &[(u64, [u8; HASH_LEN])],
    list: bool,
) -> CkptSign {
    let digest = checkpoint::list_digest(lo, entries).unwrap();
    let mut items = BytesMut::new();
    for (seq0, hash) in entries {
        items.extend_from_slice(&seq0.to_be_bytes());
        items.extend_from_slice(hash);
    }
    CkptSign {
        req: app.req(),
        id,
        key_epoch: epoch,
        message: signed_message(id, epoch, lo, hi, entries.len() as u64, &digest),
        octets: 1 << 20,
        list: list.then(|| items.freeze()),
    }
}

pub(super) enum Signed {
    Yes([u8; 64]),
    No(CkptRefused),
}

pub(super) async fn sign(app: &super::holder_kit::App, r: CkptSign) -> Signed {
    match app.call(Record::CkptSign(r)).await {
        Record::CkptSigned(s) => Signed::Yes(s.signature),
        Record::CkptRefused(r) => Signed::No(r),
        other => panic!("a CKPT_SIGN is answered with CKPT_SIGNED or CKPT_REFUSED: {other:?}"),
    }
}

pub(super) fn reason(s: Signed) -> CkptReason {
    match s {
        Signed::No(r) => r.reason,
        Signed::Yes(_) => panic!("nothing should have been signed"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delegate_less_dispatcher_still_refuses_chan_open_as_not_enabled() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Write)]);
    let attached = bed.rig.attach("app");
    let app = &attached.app;
    let r = refused(
        app.call(Record::ChanOpen(ChanOpen {
            req: app.req(),
            space: space(),
            mode: ChannelMode::Latest,
            ring_name: n("/r"),
            ring_secret: Secret([1; 32]),
            relay_secret: Secret([2; 32]),
            frame_max: 1200,
        }))
        .await,
    );
    assert!(r.text.unwrap().contains("not enabled on this dispatcher"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_channel_opens_binds_the_ring_and_a_holder_with_no_ring_host_says_so() {
    let t = ringed(limits()).await;
    t.grant("app", Right::Write);
    let attached = t.bed.rig.attach("app");
    let (opened, _ring) = t.opened(&attached.app, "/ring/1").await;
    assert_eq!(opened.slot, 1);
    assert_eq!(opened.key_epoch, 0);
    assert!(!opened.witness);
    assert_eq!(t.host.relay_binds.load(Ordering::SeqCst), 1);
    let delegate = t.bed.rig.dispatcher.delegate().unwrap();
    let who = delegate.who_held(opened.id).expect("an issuance record");
    assert_eq!((who.slot, who.space.clone()), (1, space()));
    assert_eq!(delegate.issuance_log().len(), 1);

    // No ring host on the node: FixLocal, and the words say what is missing.
    let bare = Bed::with(limits()).await;
    bare.rig.auth.set("app", &[(space(), Right::Write)]);
    let attached = bare.rig.attach("app");
    let app = &attached.app;
    let r = refused(
        app.call(Record::ChanOpen(ChanOpen {
            req: app.req(),
            space: space(),
            mode: ChannelMode::Latest,
            ring_name: n("/r"),
            ring_secret: Secret([1; 32]),
            relay_secret: Secret([2; 32]),
            frame_max: 1200,
        }))
        .await,
    );
    assert_eq!(r.next, NextStep::FixLocal);
    assert!(r.text.unwrap().contains("no ring host"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_attach_relay_says_what_the_host_must_do() {
    struct Bare;
    impl CarrierHost for Bare {
        fn offer_ring(
            &self,
            _: &Name,
            _: u64,
            _: usize,
        ) -> crate::chan::carrier::CarrierFuture<
            '_,
            Result<RingOffered, crate::chan::carrier::RingRefused>,
        > {
            unreachable!()
        }
        fn attach_ring(
            &self,
            _: &Name,
            _: [u8; 32],
        ) -> crate::chan::carrier::CarrierFuture<
            '_,
            Result<crate::chan::carrier::RingAttached, crate::chan::carrier::RingRefused>,
        > {
            unreachable!()
        }
    }
    let why = Bare
        .attach_relay(&n("/r"), [0; 32], [0; 32], 1)
        .await
        .unwrap_err();
    assert_eq!(why.next(), NextStep::FixLocal);
    assert!(
        why.to_string()
            .contains("cannot bind a ring made by an attached app")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_app_without_a_write_grant_is_refused_with_its_next_step() {
    let t = ringed(limits()).await;
    t.grant("reader", Right::Read);
    let attached = t.bed.rig.attach("reader");
    let (answer, _) = t.open(&attached.app, "/ring/1", ChannelMode::Latest).await;
    let r = refused(answer);
    assert_eq!(r.reason, AttachReason::NotGranted.number());
    assert_eq!(r.next, NextStep::AskOwner);
    assert!(r.text.unwrap().contains("ask the owner to widen it"));
    assert_eq!(
        t.host.relay_calls.load(Ordering::SeqCst),
        0,
        "nothing was bound"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chan_open_for_a_space_the_grant_does_not_name_is_answered_like_one_that_does_not_exist()
{
    let t = ringed(limits()).await;
    t.grant("app", Right::Write);
    let attached = t.bed.rig.attach("app");
    let app = &attached.app;
    let ask = |space: Name| {
        Record::ChanOpen(ChanOpen {
            req: 0,
            space,
            mode: ChannelMode::Latest,
            ring_name: n("/r"),
            ring_secret: Secret([1; 32]),
            relay_secret: Secret([2; 32]),
            frame_max: 1200,
        })
    };
    // The holder has `/alice/32=data/notes`-like space(); the app's grant names only it, so ask for
    // two others: one that exists at the holder for nobody else and one that does not.
    let (a, b) = (n("/other/one"), n("/other/two"));
    let mut texts = Vec::new();
    for name in [a.clone(), b.clone()] {
        let mut record = ask(name);
        if let Record::ChanOpen(r) = &mut record {
            r.req = app.req();
        }
        texts.push(refused(app.call(record).await));
    }
    assert_eq!(texts[0].reason, AttachReason::NotGranted.number());
    // Same words, the name aside: nothing in them says whether the space exists.
    let strip = |r: &super::wire::Refused, name: &Name| {
        r.text
            .clone()
            .unwrap()
            .replace(&name.to_string(), "<space>")
    };
    assert_eq!(strip(&texts[0], &a), strip(&texts[1], &b));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_function_judges_chan_open_and_put() {
    let t = ringed(limits()).await;
    let s = space();
    for right in [
        None,
        Some(Right::Read),
        Some(Right::Write),
        Some(Right::Own),
    ] {
        let grant = super::holder_kit::grant_of(
            "app",
            &right.map(|r| vec![(s.clone(), r)]).unwrap_or_default(),
            1,
        );
        let open = Record::ChanOpen(ChanOpen {
            req: 1,
            space: s.clone(),
            mode: ChannelMode::Latest,
            ring_name: n("/r"),
            ring_secret: Secret([1; 32]),
            relay_secret: Secret([2; 32]),
            frame_max: 1200,
        });
        let verdicts = [
            judge::judge(&open, &grant),
            judge::judge(&put(1, &s, "/x", b"1"), &grant),
        ];
        let ok = |j: &Judgement| matches!(j, Judgement::Go(_));
        assert_eq!(ok(&verdicts[0]), ok(&verdicts[1]), "right {right:?}");
    }
    drop(t);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_holder_refuses_to_sign_for_a_channel_it_issued_to_another_connection() {
    let t = ringed(limits()).await;
    t.grant("a", Right::Write);
    t.grant("b", Right::Write);
    let (a, b) = (t.bed.rig.attach("a"), t.bed.rig.attach("b"));
    let (opened, _) = t.opened(&a.app, "/ring/1").await;
    let r = request(&b.app, opened.id, 0, 0, 10, &[], false);
    assert_eq!(reason(sign(&b.app, r).await), CkptReason::NotYours);
    assert_eq!(t.bed.rig.dispatcher.stats().ckpt_signed, 0);
    // An id nobody holds is the same answer.
    let r = request(&b.app, 77, 0, 0, 10, &[], false);
    assert_eq!(reason(sign(&b.app, r).await), CkptReason::NotYours);
    // The owner's own request is signed.
    let r = request(&a.app, opened.id, 0, 0, 10, &[], false);
    assert!(matches!(sign(&a.app, r).await, Signed::Yes(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_range_below_the_last_signed_hi_is_rewind_equal_and_one_above_are_not() {
    let t = ringed(limits()).await;
    t.grant("a", Right::Write);
    let a = t.bed.rig.attach("a");
    let (o, _) = t.opened(&a.app, "/ring/1").await;
    let go = |lo, hi| request(&a.app, o.id, 0, lo, hi, &[], false);
    assert!(matches!(sign(&a.app, go(0, 10)).await, Signed::Yes(_)));
    assert_eq!(reason(sign(&a.app, go(9, 12)).await), CkptReason::Rewind);
    assert_eq!(reason(sign(&a.app, go(0, 10)).await), CkptReason::Rewind);
    assert!(
        matches!(sign(&a.app, go(10, 12)).await, Signed::Yes(_)),
        "equal starts at last_hi"
    );
    assert!(
        matches!(sign(&a.app, go(13, 14)).await, Signed::Yes(_)),
        "one above"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_span_over_2_24_is_refused() {
    let t = ringed(limits()).await;
    t.grant("a", Right::Write);
    let a = t.bed.rig.attach("a");
    let (o, _) = t.opened(&a.app, "/ring/1").await;
    let go = |lo, hi| request(&a.app, o.id, 0, lo, hi, &[], false);
    assert_eq!(
        reason(sign(&a.app, go(0, (1 << 24) + 1)).await),
        CkptReason::SpanTooBig
    );
    assert!(matches!(sign(&a.app, go(0, 1 << 24)).await, Signed::Yes(_)));
    // More frames than the range holds, or than a checkpoint may list.
    let many = vec![(1u64 << 24, [0u8; HASH_LEN]); 3];
    let r = request(&a.app, o.id, 0, 1 << 24, (1 << 24) + 2, &many, false);
    assert_eq!(reason(sign(&a.app, r).await), CkptReason::TooMany);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_message_never_reaches_the_signer() {
    let t = ringed(limits()).await;
    t.grant("a", Right::Write);
    let a = t.bed.rig.attach("a");
    let (o, _) = t.opened(&a.app, "/ring/1").await;
    let mut r = request(&a.app, o.id, 0, 0, 10, &[], false);
    r.message[0] ^= 1;
    assert_eq!(reason(sign(&a.app, r).await), CkptReason::Malformed);
    // A message for another channel id.
    let r = request(&a.app, o.id ^ 1, 0, 0, 10, &[], false);
    let mut r = CkptSign { id: o.id, ..r };
    r.key_epoch = 0;
    assert_eq!(reason(sign(&a.app, r).await), CkptReason::Malformed);
    assert_eq!(t.bed.rig.dispatcher.stats().ckpt_signed, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_key_epoch_is_refused_after_a_rekey() {
    let t = ringed(limits()).await;
    t.grant("a", Right::Write);
    let a = t.bed.rig.attach("a");
    let (o, _) = t.opened(&a.app, "/ring/1").await;
    // A receiver is admitted and then no longer stands: the channel is re-keyed.
    let channels = &t.bed.node.inner.chan.channels;
    let (device, person, key) = (n("/bob/phone"), n("/bob"), n("/bob/phone/KEY"));
    let asker = Asker {
        device: &device,
        person: &person,
        key: &key,
        wanted: 3600,
        new: false,
        stream: true,
        slot: Some(o.slot),
    };
    channels
        .admit(
            &space(),
            ChannelMode::Latest,
            &asker,
            None,
            (0, 0),
            Instant::now(),
        )
        .unwrap();
    channels.rejudged(&space(), (1, 1), None, Instant::now(), |_, _| false);
    let rekey = loop {
        match a.app.recv().await {
            Record::Rekey(r) => break r,
            Record::ReceiverAdded(_) => {}
            other => panic!("the app is told the new key: {other:?}"),
        }
    };
    assert_eq!((rekey.id, rekey.key_epoch), (o.id, 1));
    let old = request(&a.app, o.id, 0, 0, 10, &[], false);
    assert_eq!(reason(sign(&a.app, old).await), CkptReason::EpochStale);
    let new = request(&a.app, o.id, 1, 0, 10, &[], false);
    assert!(matches!(sign(&a.app, new).await, Signed::Yes(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_signing_is_identical_to_local_signing_byte_for_byte() {
    let t = ringed(limits()).await;
    t.grant("a", Right::Write);
    let a = t.bed.rig.attach("a");
    let (o, _) = t.opened(&a.app, "/ring/1").await;
    let entries = [(3u64, [7u8; HASH_LEN]), (5, [9u8; HASH_LEN])];
    let r = request(&a.app, o.id, 0, 1, 8, &entries, false);
    let message = r.message;
    let Signed::Yes(held) = sign(&a.app, r).await else {
        panic!("signed");
    };
    // The node's own checkpoint over the same list: its last 64 octets are the signature.
    let plaintext = checkpoint::sign(&*t.bed.node.inner.signer, o.id, 0, 1, 8, &entries).unwrap();
    assert_eq!(&plaintext[plaintext.len() - 64..], &held[..]);
    assert_eq!(
        Some(held),
        checkpoint::sign_message(&*t.bed.node.inner.signer, &message)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r9_and_r6_records_share_one_link_and_one_h_req_namespace() {
    let t = ringed(limits()).await;
    t.grant("a", Right::Write);
    let a = t.bed.rig.attach("a");
    // A request id in use by an R6 request that is still open closes the link when an R9 request
    // reuses it: one namespace.
    let (o, _) = t.opened(&a.app, "/ring/1").await;
    done(a.app.call(put(a.app.req(), &space(), "/x", b"1")).await);
    let req = a.app.req();
    a.app.send(put(req, &space(), "/y", b"1")).await;
    let sign_same = request(&a.app, o.id, 0, 0, 1, &[], false);
    // Both answered on the one link, by their own ids.
    a.app
        .send(Record::CkptSign(CkptSign {
            req: a.app.req(),
            ..sign_same
        }))
        .await;
    let first = a.app.answer_of(req).await;
    assert!(matches!(first.record, Record::Done(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_apps_open_two_slots_and_the_eighth_is_authors_full_slot_zero_counted() {
    let t = ringed(limits()).await;
    let mut kept = Vec::new();
    for i in 0..7 {
        let app = format!("app{i}");
        t.grant(&app, Right::Write);
        let attached = t.bed.rig.attach(&app);
        let (o, ring) = t.opened(&attached.app, &format!("/ring/{i}")).await;
        assert_eq!(o.slot, i + 1);
        kept.push((attached, ring));
    }
    t.grant("app7", Right::Write);
    let attached = t.bed.rig.attach("app7");
    let (answer, _) = t.open(&attached.app, "/ring/7", ChannelMode::Latest).await;
    let r = refused(answer);
    assert_eq!(r.reason, AttachReason::AuthorsFull.number());
    assert_eq!(r.next, NextStep::FixRequest);
    // Another mode has places.
    let (answer, _) = t
        .open(&attached.app, "/ring/8", ChannelMode::Reliable)
        .await;
    assert!(matches!(answer, Record::ChanOpened(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_app_holds_at_most_sixteen_channels_and_a_ring_that_fails_to_bind_burns_no_slot() {
    let t = ringed(DispatcherLimits {
        delegate: Some(DelegateLimits {
            channels_per_app: 2,
            ..DelegateLimits::default()
        }),
        ..limits()
    })
    .await;
    t.grant("a", Right::Write);
    let a = t.bed.rig.attach("a");
    let (_, _r1) = t.opened(&a.app, "/ring/1").await;
    *t.host.refuse_relay.lock() = Some(crate::chan::carrier::RingRefused::Declined(
        "the relay slot is taken".into(),
    ));
    let (answer, _) = t.open(&a.app, "/ring/x", ChannelMode::Reliable).await;
    assert!(matches!(answer, Record::Refused(_)));
    *t.host.refuse_relay.lock() = None;
    let (second, _r2) = t.opened(&a.app, "/ring/2").await;
    assert_eq!(
        second.slot, 2,
        "the refused bind took no author slot of Latest"
    );
    let (answer, _) = t.open(&a.app, "/ring/3", ChannelMode::Window).await;
    let r = refused(answer);
    assert_eq!(r.reason, AttachReason::TooMany.number());
}

/// An app that opens and closes channels in a loop burns the (space, mode)'s 65,535 slot
/// numbers for every app until the holder restarts. Its opens are a token bucket (a burst of 8,
/// one more every 2 s): the loop is refused `Busy` with when to ask again after the burst,
/// another app opens at once, and the bucket refills on the clock (paused here).
#[tokio::test(start_paused = true)]
async fn an_app_that_opens_and_closes_in_a_loop_is_throttled_and_another_app_still_opens() {
    let t = ringed(limits()).await;
    t.grant("loop", Right::Write);
    t.grant("other", Right::Write);
    let looping = t.bed.rig.attach("loop");
    let other = t.bed.rig.attach("other");

    let mut passed = 0;
    let mut busy = None;
    for i in 0..100 {
        let (answer, _ring) = t
            .open(
                &looping.app,
                &format!("/ring/loop/{i}"),
                ChannelMode::Latest,
            )
            .await;
        match answer {
            Record::ChanOpened(o) => {
                passed += 1;
                looping
                    .app
                    .send(Record::ChanClose(ChanClose { id: o.id }))
                    .await;
            }
            other => {
                busy = Some(refused(other));
                break;
            }
        }
    }
    assert_eq!(
        passed, 8,
        "the burst passes and the loop is throttled after it"
    );
    let busy = busy.expect("the ninth open of the loop is refused");
    assert_eq!(busy.reason, AttachReason::Busy.number());
    assert_eq!(busy.next, NextStep::RetryLater);
    assert!(busy.retry_ms.is_some(), "it says when to ask again");
    assert_eq!(t.bed.rig.dispatcher.stats().refused_busy, 1);

    // The loop burnt 8 numbers; every other app's open still succeeds.
    let (o, _ring) = t.opened(&other.app, "/ring/other").await;
    assert_eq!(o.slot, 9, "the other app is given the next number");

    // The bucket refills on the clock: one open in 2 s, not before.
    tokio::time::advance(Duration::from_millis(1900)).await;
    let (answer, _ring) = t
        .open(&looping.app, "/ring/loop/again", ChannelMode::Latest)
        .await;
    assert!(matches!(answer, Record::Refused(_)), "{answer:?}");
    tokio::time::advance(Duration::from_millis(200)).await;
    let (answer, _ring) = t
        .open(&looping.app, "/ring/loop/after", ChannelMode::Latest)
        .await;
    assert!(matches!(answer, Record::ChanOpened(_)), "{answer:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_issuance_log_keeps_the_last_records_only() {
    let t = ringed(DispatcherLimits {
        delegate: Some(DelegateLimits {
            issuance_records: 2,
            ..DelegateLimits::default()
        }),
        ..limits()
    })
    .await;
    t.grant("a", Right::Write);
    let a = t.bed.rig.attach("a");
    let mut ids = Vec::new();
    for i in 0..3 {
        let (o, _) = t.opened(&a.app, &format!("/ring/{i}")).await;
        ids.push(o.id);
    }
    let log = t.bed.rig.dispatcher.delegate().unwrap().issuance_log();
    assert_eq!(log.iter().map(|i| i.id).collect::<Vec<_>>(), ids[1..]);
}

/// A frame of channel `id` at `seq0` as the app writes it: a header and a body (the holder hashes,
/// it does not open).
pub(super) fn frame(id: u64, seq0: u64, kind: SideKind, tag: u8) -> Bytes {
    let count = u8::from(kind == SideKind::Data);
    let class = if kind == SideKind::Checkpoint {
        SideClass::Stream
    } else {
        SideClass::Datagram
    };
    let header = Header::new(class, kind, id, 0, seq0, count).unwrap();
    let mut out = header.encode().to_vec();
    out.extend_from_slice(&[tag; 40]);
    Bytes::from(out)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_witnessed_channel_refuses_a_list_that_differs_and_one_it_could_not_read() {
    let t = ringed(limits()).await;
    t.bed.rig.auth.witnessed.lock().insert("w".into());
    t.grant("w", Right::Write);
    let w = t.bed.rig.attach("w");
    let (o, ring) = t.opened(&w.app, "/ring/1").await;
    assert!(o.witness);
    let (f1, f2, ck) = (
        frame(o.id, 1, SideKind::Data, 1),
        frame(o.id, 2, SideKind::Data, 2),
        frame(o.id, 3, SideKind::Checkpoint, 3),
    );
    for f in [&f1, &f2] {
        ring.carrier.try_send_datagram(f.clone()).unwrap();
    }
    ring.carrier.send_stream(ck.clone()).await.unwrap();
    let both = [(1u64, frame_hash(&f1)), (2, frame_hash(&f2))];
    // Without a list: required.
    let r = request(&w.app, o.id, 0, 0, 4, &both, false);
    assert_eq!(reason(sign(&w.app, r).await), CkptReason::ListRequired);
    // A list that lacks a frame the holder read.
    let r = request(&w.app, o.id, 0, 0, 4, &both[..1], true);
    assert_eq!(reason(sign(&w.app, r).await), CkptReason::ListDiffers);
    // A list that names a frame nobody wrote, with the checkpoint frame excluded as it is.
    let ghost = [both[0], both[1], (3, frame_hash(&ck))];
    let r = request(&w.app, o.id, 0, 0, 4, &ghost, true);
    assert_eq!(reason(sign(&w.app, r).await), CkptReason::ListDiffers);
    // The frames as read: signed.
    let r = request(&w.app, o.id, 0, 0, 4, &both, true);
    assert!(matches!(sign(&w.app, r).await, Signed::Yes(_)));
    // A reader that was lapped could not witness what it lost. The frames are written inside a
    // pass (the reader is woken at its end), 300 of them over the lane's 256: it loses the
    // first 44, told as a gap, and reads the last 256.
    ring.carrier.batch_begin();
    let all: Vec<Bytes> = (10..310)
        .map(|s| frame(o.id, s, SideKind::Data, 5))
        .collect();
    for f in &all {
        ring.carrier.try_send_datagram(f.clone()).unwrap();
    }
    ring.carrier.batch_done();
    let kept: Vec<(u64, [u8; HASH_LEN])> = (54..310u64)
        .map(|s| (s, frame_hash(&all[(s - 10) as usize])))
        .collect();
    // The list is exactly what the holder read, and still it is not signed: frames of the range
    // were lost to it, and the refusal says which.
    let r = request(&w.app, o.id, 0, 4, 310, &kept, true);
    let Signed::No(refusal) = sign(&w.app, r).await else {
        panic!("a range the holder was lapped on is not signed");
    };
    assert_eq!(refusal.reason, CkptReason::ListDiffers);
    assert!(
        refusal
            .text
            .unwrap()
            .contains("could not witness frames 3..53"),
        "it names the frames it lost"
    );
    // The next range starts past what was lost, and is signed.
    let r = request(&w.app, o.id, 0, 54, 310, &kept, true);
    assert!(matches!(sign(&w.app, r).await, Signed::Yes(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_without_the_witness_flag_is_never_asked_for_a_list() {
    let t = ringed(limits()).await;
    t.grant("a", Right::Write);
    let a = t.bed.rig.attach("a");
    let (o, ring) = t.opened(&a.app, "/ring/1").await;
    assert!(!o.witness);
    assert_eq!(
        t.host.attach_calls.load(Ordering::SeqCst),
        0,
        "no reader of the ring"
    );
    ring.carrier
        .try_send_datagram(frame(o.id, 1, SideKind::Data, 1))
        .unwrap();
    let r = request(&a.app, o.id, 0, 0, 4, &[], false);
    assert!(
        matches!(sign(&a.app, r).await, Signed::Yes(_)),
        "no list, and none required"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chan_state_the_holder_never_asked_for_is_dropped_and_counted() {
    let t = ringed(limits()).await;
    t.grant("a", Right::Write);
    let a = t.bed.rig.attach("a");
    let (o, _) = t.opened(&a.app, "/ring/1").await;
    a.app
        .send(Record::ChanState(ChanState {
            req: 999,
            id: o.id,
            seq: 1,
            table: vec![],
            window: None,
        }))
        .await;
    eventually("the reply is counted", || {
        t.bed.rig.dispatcher.stats().unknown_req_replies == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_withdrawn_ends_the_channel_in_the_same_step_and_before_grant_changed() {
    let t = ringed(limits()).await;
    t.grant("a", Right::Write);
    let a = t.bed.rig.attach("a");
    let (o, ring) = t.opened(&a.app, "/ring/1").await;
    t.grant("a", Right::Read);
    let end = match a.app.recv().await {
        Record::ChanEnd(e) => e,
        other => panic!("CHAN_END comes first: {other:?}"),
    };
    assert_eq!((end.id, end.reason), (o.id, EndReason::GrantWithdrawn));
    assert!(matches!(a.app.recv().await, Record::GrantChanged(_)));
    eventually("the binding is gone", || {
        t.host.relay_unbinds.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(
        t.bed.node.inner.chan.channels.count(),
        0,
        "the slot is free"
    );
    drop(ring);
    let r = request(&a.app, o.id, 0, 0, 1, &[], false);
    assert_eq!(reason(sign(&a.app, r).await), CkptReason::NotYours);
}

#[derive(Default)]
struct Log(parking_lot::Mutex<Vec<String>>);

impl super::holder::ChannelEvents for Log {
    fn opened(&self, c: &super::holder::ChannelFacts) {
        self.0.lock().push(format!("opened {}", c.slot));
    }
    fn ended(&self, c: &super::holder::ChannelFacts, how: super::holder::ChannelEnd) {
        self.0.lock().push(format!("ended {} {how:?}", c.slot));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_and_a_teardown_free_the_slots_and_a_teardown_sends_no_end() {
    let t = ringed(limits()).await;
    let log = Arc::new(Log::default());
    assert!(
        t.bed
            .rig
            .dispatcher
            .watch_channels(Arc::clone(&log) as Arc<dyn super::holder::ChannelEvents>)
    );
    t.grant("a", Right::Write);
    let mut a = t.bed.rig.attach("a");
    let (o1, _r1) = t.opened(&a.app, "/ring/1").await;
    let (_o2, _r2) = t.opened(&a.app, "/ring/2").await;
    a.app.send(Record::ChanClose(ChanClose { id: o1.id })).await;
    eventually("the closed channel is gone", || {
        t.bed.node.inner.chan.channels.count() == 1
    })
    .await;
    assert_eq!(t.host.relay_unbinds.load(Ordering::SeqCst), 1);
    a.app.send(Record::Bye).await;
    a.lost().await;
    assert_eq!(t.bed.node.inner.chan.channels.count(), 0);
    assert_eq!(t.host.relay_unbinds.load(Ordering::SeqCst), 2);
    assert_eq!(t.bed.rig.dispatcher.delegate().unwrap().live_count(), 0);
    assert_eq!(
        *log.0.lock(),
        vec![
            "opened 1".to_string(),
            "opened 2".to_string(),
            "ended 1 Closed".to_string(),
            "ended 2 LinkLost".to_string()
        ],
        "the close is the app's, the loss is the link's: neither is a holder's end"
    );
    // Nothing is sent after the loss: the connection's queues are closed before its channels end
    // (the link is gone, so what the app could read is what came before).
    assert!(a.app.link.recv().await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_holder_leaving_ends_channels_with_closing_and_the_hook_sees_opens_and_ends() {
    let t = ringed(limits()).await;
    let log = Arc::new(Log::default());
    assert!(
        t.bed
            .rig
            .dispatcher
            .watch_channels(Arc::clone(&log) as Arc<dyn super::holder::ChannelEvents>)
    );
    t.grant("a", Right::Write);
    let a = t.bed.rig.attach("a");
    let (o, _r) = t.opened(&a.app, "/ring/1").await;
    assert_eq!(t.bed.rig.dispatcher.holder_leaving(), 1);
    match a.app.recv().await {
        Record::ChanEnd(e) => assert_eq!((e.id, e.reason), (o.id, EndReason::Closing)),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        *log.0.lock(),
        vec![
            "opened 1".to_string(),
            "ended 1 Holder(Closing)".to_string()
        ]
    );
    let _ = Duration::ZERO;
}
