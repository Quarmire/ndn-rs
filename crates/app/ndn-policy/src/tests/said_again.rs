//! by1–by8, what the policy decides of them: whose word a version of kind 17 is.

use ndn_object::{KIND_DATA_MIN, KIND_SAID_AGAIN, Oid, VersionName};
use ndn_packet::Name;

use super::n;
use super::world::*;
use crate::{Caps, Changed, PolicyBody, PolicyId};

/// `O`'s collection in which Bob, Carol and Alice write; what Mallory writes there doesn't count,
/// as what a removed device wrote.
struct By {
    pp: People,
    d: Device,
    p: PolicyId,
    pv: VersionName,
    o: Oid,
    pens: [Pen; 4],
}

const BOB: usize = 0;
const CAROL: usize = 1;
const ALICE: usize = 2;
const LOST: usize = 3;

async fn by() -> By {
    let pp = people();
    let writers = body(&[&pp.bob, &pp.carol, &pp.alice]);
    of(pp, writers).await
}

/// The same with everybody a writer.
async fn by_all_four() -> By {
    let pp = people();
    let writers = body(&[&pp.bob, &pp.carol, &pp.alice, &pp.mallory]);
    of(pp, writers).await
}

async fn of(pp: People, writers: PolicyBody) -> By {
    set_clock(1_000);
    let owner = Device::new(&pp, &pp.k2).await;
    let o = oid(&n("/o"), "photos");
    let (p, pv) = owner.create(&o, writers).await;
    let d = Device::new(&pp, &pp.k3).await;
    d.take(&[owner.wire(pv.name())]).await;
    let pens = [
        Pen::new(&pp.bob),
        Pen::new(&pp.carol),
        Pen::new(&pp.alice),
        Pen::new(&pp.mallory),
    ];
    By {
        pp,
        d,
        p,
        pv,
        o,
        pens,
    }
}

impl By {
    /// What `who` writes over `parents`, and nobody has yet.
    async fn makes(&self, who: usize, kind: u64, parents: &[&VersionName]) -> VersionName {
        let parents = parents.iter().map(|v| (*v).clone()).collect();
        let pen = &self.pens[who];
        pen.put(&self.pv, &self.o, kind, parents, 1, b"v").await.0
    }

    async fn takes(&self, who: usize, v: &VersionName) {
        let wire = self.pens[who].wire(v);
        self.d.take(&[wire]).await;
    }

    async fn writes(&self, who: usize, parents: &[&VersionName]) -> VersionName {
        let v = self.makes(who, KIND_DATA_MIN, parents).await;
        self.takes(who, &v).await;
        v
    }

    async fn says_again(&self, who: usize, parents: &[&VersionName]) -> VersionName {
        let v = self.makes(who, KIND_SAID_AGAIN, parents).await;
        self.takes(who, &v).await;
        v
    }

    /// The version said again by `v`.
    async fn of(&self, v: &VersionName) -> Option<VersionName> {
        let said = self.d.policy.said_again(&self.p, v).await.unwrap();
        if let Some((h, signer)) = &said {
            assert_eq!(signer.person, h.writer());
        }
        said.map(|(h, _)| h)
    }

    async fn heads(&self) -> Vec<Name> {
        let heads = self.d.policy.heads(&self.p, &self.o.pid()).await.unwrap();
        heads.all.iter().map(|v| v.name().clone()).collect()
    }
}

/// by1: Bob wrote over a removed device's version, which was over Carol's. Alice says his again,
/// over both, and it stays his; so does a row of them, when there is more beneath than one
/// version names.
#[tokio::test]
async fn by1_what_is_said_again_stays_its_writers() {
    let w = by().await;
    let v0 = w.writes(CAROL, &[]).await;
    let v1 = w.writes(LOST, &[&v0]).await;
    let v2 = w.writes(BOB, &[&v1]).await;
    assert_eq!(w.heads().await.len(), 2, "Carol's is back beside Bob's");
    let x = w.says_again(ALICE, &[&v2, &v0]).await;
    assert_eq!(w.heads().await, [x.name().clone()]);
    assert_eq!(w.of(&x).await, Some(v2.clone()));
    assert_eq!(w.of(&v2).await, None, "his own");

    let w = by().await;
    let mut old = Vec::new();
    let mut last = w.writes(CAROL, &[]).await;
    for _ in 0..12 {
        old.push(last.clone());
        let lost = w.writes(LOST, &[&last]).await;
        last = w.writes(BOB, &[&lost]).await;
    }
    assert_eq!(w.heads().await.len(), 13);
    let mut first: Vec<&VersionName> = vec![&last];
    first.extend(&old[..7]);
    let one = w.says_again(ALICE, &first).await;
    let mut second: Vec<&VersionName> = vec![&last, &one];
    second.extend(&old[7..]);
    let two = w.says_again(ALICE, &second).await;
    assert_eq!(w.heads().await, [two.name().clone()]);
    assert_eq!(w.of(&two).await, Some(last));
}

/// by2, by7: whoever puts Bob's words where he didn't: over a newer one of his, beside it, over
/// somebody else's, or to decide a conflict nobody's removal caused.
#[tokio::test]
async fn by2_words_in_somebodys_mouth_are_the_signers() {
    let w = by().await;
    let v0 = w.writes(CAROL, &[]).await;
    let v1 = w.writes(LOST, &[&v0]).await;
    let old = w.writes(BOB, &[&v1]).await;
    let new = w.writes(BOB, &[&old]).await;
    // Over his newer one: that isn't beneath the old one.
    let x = w.says_again(ALICE, &[&old, &new, &v0]).await;
    assert_eq!(w.of(&x).await, None);

    // Beside his newer one: he replaced it.
    let w = by().await;
    let v0 = w.writes(CAROL, &[]).await;
    let v1 = w.writes(LOST, &[&v0]).await;
    let old = w.writes(BOB, &[&v1]).await;
    let x = w.says_again(ALICE, &[&old, &v0]).await;
    assert_eq!(w.of(&x).await, Some(old.clone()));
    let new = w.writes(BOB, &[&old]).await;
    assert_eq!(w.heads().await.len(), 2);
    assert_eq!(w.of(&x).await, None, "by4: he wrote on");
    drop(new);

    // Over Carol's, that he never built on.
    let w = by().await;
    let v0 = w.writes(CAROL, &[]).await;
    let v1 = w.writes(LOST, &[&v0]).await;
    let bobs = w.writes(BOB, &[&v1]).await;
    let carols = w.writes(CAROL, &[]).await;
    let x = w.says_again(ALICE, &[&bobs, &v0, &carols]).await;
    assert_eq!(w.of(&x).await, None);

    // by7: a conflict, and no reason.
    let w = by().await;
    let v0 = w.writes(CAROL, &[]).await;
    let bobs = w.writes(BOB, &[&v0]).await;
    let _carols = w.writes(CAROL, &[&v0]).await;
    for parents in [vec![&bobs], vec![&bobs, &v0]] {
        let x = w.says_again(ALICE, &parents).await;
        assert_eq!(w.of(&x).await, None);
    }
}

/// by4: two devices say it again at once: both are Bob's word.
#[tokio::test]
async fn by4_two_devices_at_once_do_not_disturb_each_other() {
    let w = by().await;
    let v0 = w.writes(CAROL, &[]).await;
    let v1 = w.writes(LOST, &[&v0]).await;
    let v2 = w.writes(BOB, &[&v1]).await;
    let one = w.says_again(ALICE, &[&v2, &v0]).await;
    let two = w.says_again(CAROL, &[&v2, &v0]).await;
    assert_eq!(w.heads().await.len(), 2);
    for x in [&one, &two] {
        assert_eq!(w.of(x).await, Some(v2.clone()));
    }
    // A repetition of both is one still.
    let both = w.says_again(ALICE, &[&v2, &one, &two, &v0]).await;
    assert_eq!(w.of(&both).await, Some(v2));
}

/// by3, by8: what is said again comes later, or what was between never does; the object is told
/// as changed when the answer may be another, and only then is it looked at again.
#[tokio::test]
async fn by3_an_answer_lasts_until_something_of_the_object_moves() {
    let w = by().await;
    let v0 = w.writes(CAROL, &[]).await;
    let v1 = w.makes(LOST, KIND_DATA_MIN, &[&v0]).await;
    let v2 = w.makes(BOB, KIND_DATA_MIN, &[&v1]).await;
    let x = w.says_again(ALICE, &[&v2, &v0]).await;
    assert_eq!(w.of(&x).await, None);
    w.takes(BOB, &v2).await;
    // The version between is missing: that nothing newer is under it can't be shown.
    assert_eq!(w.of(&x).await, None);
    w.d.policy.refresh().await.unwrap();
    w.d.policy.take_changed();
    assert_eq!(w.of(&x).await, None);
    let before = w.heads().await;
    let walks = || w.d.policy.st().said.walks;
    let walked = walks();
    for _ in 0..10 {
        w.of(&x).await;
    }
    assert_eq!(walks(), walked);

    // It counts for nothing and changes no head, and yet the answer is another one.
    w.takes(LOST, &v1).await;
    assert_eq!(w.heads().await, before);
    let told = Changed::These(vec![(w.p.clone(), w.o.pid())]);
    assert_eq!(w.d.policy.take_changed(), told);
    assert_eq!(w.of(&x).await, Some(v2));
}

/// by8: whose 10,000 values are is still known when the last of them was looked at.
#[test]
fn by8_the_answers_of_a_large_collection_are_kept() {
    let o = oid(&n("/o"), "photos");
    let p = PolicyId {
        owner: n("/o"),
        pid: o.pid(),
    };
    let mut answers = crate::said_again::Answers::default();
    for i in 0..10_000 {
        let at = (p.clone(), oid(&n("/o"), &i.to_string()).pid());
        answers.keep(at, n(&format!("/v/{i}")), None);
    }
    assert_eq!(answers.of.len(), 10_000);
}

/// by3: Bob's device is revoked: what it wrote counts no more, and nobody is shown for it.
#[tokio::test]
async fn by3_a_revoked_writer_is_shown_no_more() {
    let w = by().await;
    let v0 = w.writes(CAROL, &[]).await;
    let v1 = w.writes(LOST, &[&v0]).await;
    let v2 = w.writes(BOB, &[&v1]).await;
    let x = w.says_again(ALICE, &[&v2, &v0]).await;
    assert_eq!(w.of(&x).await, Some(v2));
    let root = w.pp.root_of(&w.pp.bob);
    w.d.adopt(revoking(root, 2, &w.pp.bob, &[]));
    w.d.policy.refresh().await.unwrap();
    assert_eq!(w.of(&x).await, None);
}

/// by5: what is beneath is looked at once each, and no answer takes more than its steps.
#[tokio::test]
async fn by5_a_walk_has_an_end() {
    let w = by().await;
    let v0 = w.writes(CAROL, &[]).await;
    let mut last = w.writes(LOST, &[&v0]).await;
    // Each of 40 levels names the 8 before it: few versions, however many ways through them.
    let mut level = vec![last.clone()];
    for _ in 0..40 {
        let on: Vec<&VersionName> = level.iter().rev().take(8).collect();
        last = w.writes(BOB, &on).await;
        level.push(last.clone());
    }
    let x = w.says_again(ALICE, &[&last, &v0]).await;
    // 42 versions, looked at once each, and `x`.
    let within = async |said_steps: usize| {
        w.d.policy.set_caps(Caps {
            said_steps,
            ..Caps::DEFAULT
        });
        w.d.policy.st().said = Default::default();
        w.of(&x).await
    };
    assert_eq!(within(45).await, Some(last));
    assert_eq!(within(40).await, None);
}

/// by5: Carol's 3,000 versions, a lost device's one in the middle of them, against the 4,096
/// steps, both a tenth here: what is said again stays hers, also beside another head that
/// branched off just before the end.
#[tokio::test]
async fn by5_a_long_history_does_not_hide_whose_it_is() {
    let w = by().await;
    w.d.policy.set_caps(Caps {
        said_steps: Caps::DEFAULT.said_steps / 10,
        ..Caps::DEFAULT
    });
    let mut all: Vec<VersionName> = Vec::new();
    for i in 0..300 {
        let on: Vec<&VersionName> = all.last().into_iter().collect();
        let who = if i == 150 { LOST } else { CAROL };
        all.push(w.writes(who, &on).await);
    }
    let (before, last) = (&all[149], &all[299]);
    assert_eq!(w.heads().await.len(), 2);
    let x = w.says_again(ALICE, &[last, before]).await;
    assert_eq!(w.of(&x).await, Some(last.clone()));
    let bobs = w.writes(BOB, &[&all[290]]).await;
    assert_eq!(w.heads().await.len(), 2);
    assert_eq!(w.of(&x).await, Some(last.clone()));
    // Whoever wrote on ends it, however far away.
    let mut on = bobs;
    for _ in 0..100 {
        on = w.writes(BOB, &[&on]).await;
    }
    assert_eq!(w.of(&x).await, Some(last.clone()));
    w.writes(BOB, &[&on, last]).await;
    assert_eq!(w.of(&x).await, None);
}

/// sr12: two values stand beside one another because what lay between doesn't count, and that
/// was so before. A loss of somebody else's who wrote there once leaves it so.
#[tokio::test]
async fn sr12_a_conflict_the_loss_did_not_make_stays() {
    let w = by().await;
    let v0 = w.writes(CAROL, &[]).await;
    let v1 = w.writes(BOB, &[&v0]).await;
    let v2 = w.writes(LOST, &[&v1]).await;
    let v3 = w.writes(BOB, &[&v2]).await;
    let mut both = [v1.name().clone(), v3.name().clone()];
    both.sort();
    let heads = async || {
        let mut heads = w.heads().await;
        heads.sort();
        heads
    };
    assert_eq!(heads().await, both);
    let keys = [w.pens[CAROL].key.digest()].into();
    assert_eq!(w.d.policy.torn(&w.p, &keys).await.unwrap(), []);
    loses(&w, &[CAROL]).await;
    assert_eq!(heads().await, both);
}

/// Whatever lies beneath one of them that counts is replaced, through whoever's versions; the one
/// itself isn't, nor what is beneath one that doesn't count.
#[tokio::test]
async fn what_is_replaced_lies_beneath_one_that_counts() {
    let w = by().await;
    let v0 = w.writes(CAROL, &[]).await;
    let v1 = w.writes(LOST, &[&v0]).await;
    let v2 = w.writes(BOB, &[&v1]).await;
    let v3 = w.writes(CAROL, &[&v2]).await;
    assert_eq!(w.heads().await[0], *v3.name());
    let beneath = |v: &VersionName| w.d.policy.replaced(&w.p, &[v.name().clone()].into());
    assert_eq!(beneath(&v2), [v0.name().clone(), v1.name().clone()].into());
    assert_eq!(beneath(&v1), [].into());
    assert_eq!(beneath(&v0), [].into());
}

/// What stands of the object: each value, and whose it is shown to be.
async fn shown(w: &By) -> Vec<(String, Name)> {
    let mut out = Vec::new();
    for head in w.d.policy.heads(&w.p, &w.o.pid()).await.unwrap().all {
        let wire = w.d.wire(head.name());
        let value = ndn_object::envelope(&wire).unwrap().inline.unwrap();
        let said = w.d.policy.said_again(&w.p, &head).await.unwrap();
        let by = said.map_or_else(|| head.writer(), |(of, _)| of.writer());
        out.push((String::from_utf8(value.to_vec()).unwrap(), by));
    }
    out.sort();
    out
}

/// Alice's device joins what the loss of `who` tears, and then they are lost.
async fn loses(w: &By, who: &[usize]) {
    let keys = who.iter().map(|i| w.pens[*i].key.digest()).collect();
    for torn in w.d.policy.torn(&w.p, &keys).await.unwrap() {
        let Some(anew) = torn.anew() else { continue };
        let wire = w.d.wire(anew.of.name());
        let value = ndn_object::envelope(&wire).unwrap().inline.unwrap();
        let mut before: Option<VersionName> = None;
        for row in anew.rows {
            assert!((1..=8).contains(&row.len()));
            let parents = row.into_iter().map(|q| q.or(before.clone()).unwrap());
            let (v, wire) = w.pens[ALICE]
                .put(&w.pv, &w.o, anew.kind, parents.collect(), 1, &value)
                .await;
            w.d.take(&[wire]).await;
            before = Some(v);
        }
    }
    for i in who {
        let key = &w.pens[*i].key;
        w.d.adopt(revoking(w.pp.root_of(key), 2, key, &[]));
    }
    w.d.policy.refresh().await.unwrap();
}

/// sr11: whatever several people wrote over one another, after one of them, then another, or
/// both at once are lost, the same values stand as before, one for one; and whoever is not lost
/// is shown as before, too.
#[tokio::test]
async fn sr11_what_stood_stands_after_a_loss() {
    const OTHER: usize = LOST;
    // A history: who wrote over which earlier ones. First those of the plan's table.
    let mut all: Vec<Vec<(usize, Vec<usize>)>> = vec![
        vec![(OTHER, vec![]), (BOB, vec![0])],
        vec![
            (CAROL, vec![]),
            (BOB, vec![0]),
            (BOB, vec![1]),
            (OTHER, vec![2]),
            (BOB, vec![3]),
        ],
        vec![(OTHER, vec![]), (BOB, vec![0]), (CAROL, vec![1])],
        vec![(OTHER, vec![]), (BOB, vec![0]), (OTHER, vec![1])],
        vec![(OTHER, vec![]), (BOB, vec![0]), (OTHER, vec![0])],
    ];
    // Thirty turns between somebody lost and somebody who isn't.
    let turns = |i: usize| {
        (
            if i.is_multiple_of(2) { OTHER } else { BOB },
            Vec::from_iter(i.checked_sub(1)),
        )
    };
    all.push((0..60).map(turns).collect());
    let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
    let mut roll = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        usize::try_from(seed % n).unwrap()
    };
    for _ in 0..40 {
        let len = 3 + roll(12);
        let mut one = Vec::new();
        for i in 0..len {
            let named = if i == 0 { 0 } else { roll(3) };
            let on: Vec<usize> = (0..named).map(|_| roll(i as u64)).collect();
            one.push((roll(4), on));
        }
        all.push(one);
    }
    for (n, history) in all.iter().enumerate() {
        for losses in [
            vec![vec![BOB]],
            vec![vec![BOB, CAROL]],
            vec![vec![BOB], vec![CAROL]],
        ] {
            let w = by_all_four().await;
            let mut made: Vec<VersionName> = Vec::new();
            for (i, (who, on)) in history.iter().enumerate() {
                let mut on: Vec<VersionName> = on.iter().map(|j| made[*j].clone()).collect();
                on.sort();
                on.dedup();
                let pen = &w.pens[*who];
                let value = format!("v{i}");
                let put = pen.put(&w.pv, &w.o, KIND_DATA_MIN, on, 1, value.as_bytes());
                let (v, wire) = put.await;
                w.d.take(&[wire]).await;
                made.push(v);
            }
            let before = shown(&w).await;
            for who in &losses {
                loses(&w, who).await;
            }
            let lost: Vec<Name> = (losses.iter().flatten())
                .map(|i| w.pens[*i].key.person())
                .collect();
            let alice = w.pens[ALICE].key.person();
            let expected: Vec<(String, Name)> = (before.into_iter())
                .map(|(value, by)| match lost.contains(&by) {
                    true => (value, alice.clone()),
                    false => (value, by),
                })
                .collect();
            assert_eq!(
                shown(&w).await,
                expected,
                "{n}: {history:?}, losing {losses:?}"
            );
        }
    }
}

/// by6: a version of another collection is nobody's word here.
#[tokio::test]
async fn by6_another_collections_version_says_nothing_here() {
    let w = by().await;
    let owner = Device::new(&w.pp, &w.pp.k2).await;
    let other = oid(&n("/o"), "others");
    let (q, qv) = owner
        .create(&other, body(&[&w.pp.bob, &w.pp.carol, &w.pp.alice]))
        .await;
    w.d.take(&[owner.wire(qv.name())]).await;
    // Bob's version of the same object, but written in the other collection.
    let v0 = w.writes(CAROL, &[]).await;
    let v1 = w.writes(LOST, &[&v0]).await;
    let (bobs, wire) = w.pens[BOB]
        .put(&qv, &w.o, KIND_DATA_MIN, vec![v1.clone()], 1, b"v")
        .await;
    w.d.take(&[wire]).await;
    assert!(w.d.policy.is_of(&q, bobs.name()));
    let x = w.says_again(ALICE, &[&bobs, &v0]).await;
    assert_eq!(w.of(&x).await, None);
    assert_eq!(w.d.policy.said_again(&q, &x).await.unwrap(), None);
}
