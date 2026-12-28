//! ao1 (U0–U6, the first failure decides) and ao2 (U3: a K-signed list version, whatever
//! order its policy, the revocation and the re-signed packet arrive in; a list version of
//! another policy).

use std::sync::Arc;

use bytes::Bytes;
use ndn_object::{Draft, KIND_ACL, Oid, Value, VersionName, envelope};
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::NextStep::{AskOwner, FixRequest};
use ndn_refusal::Refused;
use ndn_security::{Keyring, SignedTrustContext};
use ndn_signer::{KeyOpener, OpenFuture, Unwrapped};

use super::assert_reason;
use super::world::*;
use crate::lists::key_draft;
use crate::wire::{KeyName, ListName, decode_wrapped, lid_of};
use crate::{LocalOpener, Opened, Reissued};

/// The `WRAPPED` of a key packet wire.
fn wrapped_of(wire: &Bytes) -> [u8; 92] {
    decode_wrapped(&envelope(wire).unwrap().inline.unwrap()).unwrap()
}

/// Sign key packets `(list, tag, wrapped, pv)` on `d` (as `O`); their wires.
async fn sign_packets(d: &Dev, ps: &[(&ListName, [u8; 16], [u8; 92], &VersionName)]) -> Vec<Bytes> {
    let mut drafts = Vec::new();
    for (l, tag, w, pv) in ps {
        let claim = d.access.claim(&pv.pid()).await.unwrap();
        drafts.push(key_draft(l, l.lid, tag, w, pv, &claim));
    }
    let made = d.access.put(drafts).await.unwrap();
    made.iter().map(|v| d.wire(v.name())).collect()
}

#[tokio::test]
async fn ao1_u0_to_u6_each_step_fails_there() {
    let mut w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    let bob = w.device("bob", "laptop").await;
    let mallory = w.device("mallory", "d").await;
    let (p, _) = laptop.create("photos", &[]).await;
    let (p2, pv2) = laptop.create("notes", &[]).await;
    let c = laptop
        .access
        .create_list(&p, readers(&[w.ns("bob"), w.ns("carol")]))
        .await
        .unwrap();
    let a = c.version.name().clone();
    let l = ListName::parse(&a).unwrap();
    // A list in pieces: 40 readers no device here knows (pending, listed with empty keys).
    let (p3, _) = laptop.create("big", &[]).await;
    let mut many = vec![w.ns("bob")];
    many.extend((0..40).map(|i| n(&format!("/stranger-with-a-long-name-{i:03}"))));
    let big = laptop
        .access
        .create_list(&p3, readers(&many))
        .await
        .unwrap();
    assert!(
        envelope(&laptop.wire(big.version.name()))
            .unwrap()
            .inline
            .is_none(),
        "the list version's value is in pieces"
    );
    // Bob holds every version envelope (his store has the certificates), no piece.
    let held: Vec<Name> = laptop
        .objects
        .store()
        .held(&w.ns("alice"))
        .into_iter()
        .filter(is_version)
        .collect();
    assert!(bob.sync_names(&laptop, &held).await.is_empty());
    mallory.take(&laptop, &w.ns("alice")).await;
    let (_, good) = own_packet(&bob, &*bob.opener, &a).await.unwrap();
    let bob_tag = KeyName::parse(&envelope(&good).unwrap().name.name().clone())
        .unwrap()
        .tag;

    // Each step passes for Bob's own packet.
    unwrapped(&*bob.opener, &good).await;

    // U3 Unproven: the list version's pieces are not held → want exactly [A].
    let big_acl = list_acl(&laptop, big.version.name()).await;
    let (_, big_packet) = own_packet_by(&bob, &*bob.opener, big.version.name(), &big_acl)
        .await
        .unwrap();
    match bob.opener.unwrap(&big_packet).await {
        Ok(Unwrapped::Unproven { want }) => assert_eq!(want, vec![big.version.name().clone()]),
        other => panic!("expected Unproven [A], got {:?}", shown(other)),
    }

    // U0: the list version, a policy version, bytes that are no Data → 64.
    for not in [
        laptop.wire(&a),
        laptop.wire(c.policy.name()),
        Bytes::from_static(b"\x06\x00"),
    ] {
        assert_reason(shown(bob.opener.unwrap(&not).await), FixRequest, 64);
    }

    // U1: a key packet whose signature is broken, not held here: admit's own refusal.
    let mut broken = good.to_vec();
    let last = broken.len() - 1;
    broken[last] ^= 1;
    let broken = Bytes::from(broken);
    let fresh = w.device("carol", "d").await;
    let fresh2 = w.device("carol", "d").await;
    let direct = fresh2.policy.admit(broken.clone()).await.unwrap_err();
    let got = fresh.opener.unwrap(&broken).await;
    match got {
        Err(e) => assert_eq!(e.reason, direct.reason, "{}", e.why),
        Ok(_) => panic!("a broken signature opened"),
    }

    // U2 Unproven: a device holding nothing of the policy gets Ok(Unproven), not an Err.
    let empty = w.device("carol", "d").await;
    match empty.opener.unwrap(&good).await {
        Ok(Unwrapped::Unproven { want }) => assert!(!want.is_empty()),
        Ok(Unwrapped::Key(_)) => panic!("opened before the policy is held"),
        Err(e) => panic!("U2's wait is not a refusal: {e:?}"),
    }

    // U2 refused: a tablet-signed (K) key packet after K's revocation → M4's 38.
    tablet.take(&laptop, &w.ns("alice")).await;
    let kc = tablet
        .access
        .create_list(&p2, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    bob.take(&tablet, &w.ns("alice")).await;
    let (_, k_packet) = own_packet(&bob, &*bob.opener, kc.version.name())
        .await
        .unwrap();
    unwrapped(&*bob.opener, &k_packet).await;
    let ctx = w.revoke_device("alice", "tablet", &[], |_| {});
    bob.adopt(&ctx);
    // The same again: the first forgot the revoked packet here (A4), which changes nothing.
    for _ in 0..2 {
        assert_reason(shown(bob.opener.unwrap(&k_packet).await), AskOwner, 38);
    }

    // U3 refused: a key packet naming another policy (`notes`) under `photos`' list → 65.
    let other_policy = sign_packets(&laptop, &[(&l, bob_tag, wrapped_of(&good), &pv2)]).await;
    bob.take(&laptop, &w.ns("alice")).await;
    assert_reason(
        shown(bob.opener.unwrap(&other_policy[0]).await),
        FixRequest,
        65,
    );

    // U4: Mallory holds every key her context lists and none is a reader → AskOwner 8.
    assert_reason(shown(mallory.opener.unwrap(&good).await), AskOwner, 8);

    // U5/U6: at Bob's tag under A, signed by O: a low-order ephemeral → 14; a changed
    // octet of the wrapped key (the AAD check fails) → 15.
    let pv = laptop.head(&p).await;
    let mut low = wrapped_of(&good);
    low[..32].copy_from_slice(&[0u8; 32]);
    let mut tampered = wrapped_of(&good);
    tampered[91] ^= 1;
    let forged = sign_packets(
        &laptop,
        &[(&l, bob_tag, low, &pv), (&l, bob_tag, tampered, &pv)],
    )
    .await;
    bob.take(&laptop, &w.ns("alice")).await;
    assert_reason(shown(bob.opener.unwrap(&forged[0]).await), FixRequest, 14);
    assert_reason(shown(bob.opener.unwrap(&forged[1]).await), FixRequest, 15);
    let _ = p2;
}

/// The owner's re-key after her tablet (K) changed `photos`' list and was revoked.
struct Rekeyed {
    w: World,
    phone: Dev,
    /// A reader's device that recorded A before the revocation.
    bob: Dev,
    p: PolicyId,
    pv2: VersionName,
    /// The K-signed list version A.
    ka: Name,
    re: Reissued,
}

/// Bob records A and holds `N+1`, then everything the root has. `k_last`: K's policy
/// version is the last of the policy's to reach him, else the first (by Name, as `take`
/// sorts them, either comes up at random). `judged_first`: Bob reads the policy between
/// `N+1` and the root's checkpoint and packets.
async fn rekeyed(k_last: bool, judged_first: bool) -> Rekeyed {
    set_clock(1_000_000);
    let mut w = World::new().await;
    let phone = w.device("alice", "phone").await; // the root device
    let tablet = w.device("alice", "tablet").await;
    let bob = w.device("bob", "laptop").await;
    let (p, _) = phone.create("photos", &[]).await;
    let (p2, pv2) = phone.create("notes", &[]).await;
    phone
        .access
        .create_list(&p, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    tablet.take(&phone, &w.ns("alice")).await;
    // The tablet (K) signs a list version and its packets; Bob and the root record them.
    let kc = tablet
        .access
        .change_list(&p, readers(&[w.ns("bob"), w.ns("carol")]))
        .await
        .unwrap();
    let ka = kc.version.name().clone();
    phone.take(&tablet, &w.ns("alice")).await;
    let by_k = full(&tablet, kc.policy.name());
    let (by_k, rest): (Vec<Name>, Vec<Name>) = tablet
        .objects
        .store()
        .held(&w.ns("alice"))
        .into_iter()
        .partition(|f| *f == by_k);
    let order = if k_last { [rest, by_k] } else { [by_k, rest] };
    for names in &order {
        assert!(bob.sync_names(&tablet, names).await.is_empty());
    }
    bob.refresh().await;
    // RK1, RK3, RK4 on the root: K's pre-bound packets re-signed; then N+1.
    set_clock(3_000_000);
    let tablet_key = w.p("alice").device("tablet").clone();
    let tops = ratify(&phone, &tablet_key, 2_000_000, &[&p, &p2]).await;
    let re = phone
        .access
        .reissue(&[run(&tablet_key, 2_000_000)])
        .await
        .unwrap();
    assert!(!re.resigned.is_empty(), "{re:?}");
    let listed = phone
        .access
        .readmits(&[run(&tablet_key, 2_000_000)], &tops)
        .unwrap();
    let ctx = w.revoke_device("alice", "tablet", &listed, |_| {});
    phone.adopt(&ctx);
    // The device that recorded A (before the revocation).
    bob.adopt(&ctx);
    if judged_first {
        bob.policy.policy_heads(&p).await.unwrap();
    }
    assert!(bob.sync(&phone, &w.ns("alice")).await.is_empty());
    Rekeyed {
        w,
        phone,
        bob,
        p,
        pv2,
        ka,
        re,
    }
}

#[tokio::test]
async fn ao2_a_reader_keeps_the_list_a_re_signed_packet_names_in_every_order() {
    for k_last in [true, false] {
        for judged_first in [true, false] {
            let r = rekeyed(k_last, judged_first).await;
            let at = format!("k_last {k_last}, judged_first {judged_first}");
            assert!(r.bob.holds(&r.re.resigned[0]), "{at}");
            let l = ListName::parse(&r.ka).unwrap();
            let got = r
                .bob
                .access
                .open_list(&l, |_| panic!("{at}: Bob holds a packet"))
                .await;
            match got {
                Ok(crate::Got::Yes(_)) => {}
                Ok(crate::Got::Want(want)) => panic!("{at}: Bob lacks {want:?}"),
                Err(e) => panic!("{at}: {e:?}"),
            }
        }
    }
}

/// A `KeyOpener` whose first unwrap finds a new context just adopted (it arrived while an
/// open was under way).
struct Arriving {
    inner: Arc<LocalOpener>,
    keyring: Arc<Keyring>,
    ctx: Arc<SignedTrustContext>,
}

impl KeyOpener for Arriving {
    fn unwrap<'a>(&'a self, packet: &'a Bytes) -> OpenFuture<'a, Result<Unwrapped, Refused>> {
        let held = self.keyring.held(self.ctx.namespace()).unwrap();
        if held.version() < self.ctx.version() {
            self.keyring
                .adopt_update_from(&held, Arc::clone(&self.ctx))
                .unwrap();
        }
        self.inner.unwrap(packet)
    }
    fn tags<'a>(&'a self, t_pub: &'a [u8; 32]) -> OpenFuture<'a, Result<Vec<[u8; 16]>, Refused>> {
        self.inner.tags(t_pub)
    }
}

/// ao-lane: a device that starts again and again signs on in the lane it had: a cut names no more
/// than 64 streams of a person.
#[tokio::test]
async fn ao_a_hundred_openings_use_one_lane() {
    let w = World::new().await;
    let mut laptop = w.device("alice", "laptop").await;
    let (p, _) = laptop.create("photos", &[]).await;
    laptop.access.create_list(&p, Vec::new()).await.unwrap();
    let lanes = |d: &Dev| -> std::collections::BTreeSet<_> {
        let of = d.policy.positions(&p, &w.ns("alice"));
        of.into_keys().map(|s| (s.pid, s.lane)).collect()
    };
    let before = lanes(&laptop);
    for i in 0..100 {
        laptop = laptop.restart().await;
        laptop.refresh().await;
        laptop.access.change_list(&p, Vec::new()).await.unwrap();
        assert_eq!(lanes(&laptop), before, "at start {i}");
    }
}

/// Bob's laptop, holding only K's packet under his tag, whose opener finds `N+1` on its
/// first unwrap.
async fn arriving(spec: DevSpec, ctx: &Arc<SignedTrustContext>) -> Dev {
    let keyring = Arc::clone(&spec.keyring);
    let wrap = |inner: Arc<LocalOpener>| {
        Arc::new(Arriving {
            inner,
            keyring: Arc::clone(&keyring),
            ctx: Arc::clone(ctx),
        }) as Arc<dyn KeyOpener>
    };
    Dev::build_with(spec, Some(&wrap)).await
}

/// `N+1` arrives while Bob opens a value with K's packet: that call already asks for his
/// packets' prefix, where the owner's re-signed packet lies, and the value then opens.
#[tokio::test]
async fn ao2_a_revocation_during_an_open_asks_for_the_re_signed_packet() {
    set_clock(1_000_000);
    let mut w = World::new().await;
    let phone = w.device("alice", "phone").await; // the root device
    let tablet = w.device("alice", "tablet").await;
    let (p, _) = phone.create("photos", &[]).await;
    tablet.take(&phone, &w.ns("alice")).await;
    let kc = tablet
        .access
        .create_list(&p, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    phone.take(&tablet, &w.ns("alice")).await;
    let x = phone.put_sealed(&phone.head(&p).await, b"hello").await;
    let mut early = tablet.objects.store().held(&w.ns("alice"));
    early.push(full(&phone, x.name()));
    tablet.take(&phone, &w.ns("alice")).await;
    // RK1, RK3, RK4, RK6 on the root.
    set_clock(3_000_000);
    let k = w.p("alice").device("tablet").clone();
    let spec = w.device("bob", "laptop").await.spec.clone();
    let tops = ratify(&phone, &k, 2_000_000, &[&p]).await;
    phone.access.reissue(&[run(&k, 2_000_000)]).await.unwrap();
    let listed = phone.access.readmits(&[run(&k, 2_000_000)], &tops).unwrap();
    let ctx = w.revoke_device("alice", "tablet", &listed, |_| {});
    phone.adopt(&ctx);

    let bob = arriving(spec, &ctx).await;
    assert!(bob.sync_names(&tablet, &early).await.is_empty());
    let l = ListName::parse(kc.version.name()).unwrap();
    let acl = list_acl(&tablet, kc.version.name()).await;
    let prefixes: Vec<Name> = bob
        .opener
        .tags(&acl.tag_key)
        .await
        .unwrap()
        .iter()
        .map(|t| l.key_prefix(t))
        .collect();
    assert_eq!(
        bob.access.open_value(&x).await.unwrap(),
        Opened::Unproven { want: prefixes },
        "the first call"
    );
    bob.take(&phone, &w.ns("alice")).await;
    assert_eq!(
        bob.access.open_value(&x).await.unwrap(),
        Opened::Value(Bytes::from_static(b"hello"))
    );
}

/// A revocation that arrives while a person's copies are tried forgets the revoked key's
/// other copies: they are passed over, and no packet is held (never "forgotten here; fetch
/// it again").
#[tokio::test]
async fn ao2_copies_forgotten_while_they_are_tried_are_not_held() {
    let mut w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    let (p, _) = laptop.create("photos", &[]).await;
    tablet.take(&laptop, &w.ns("alice")).await;
    let kc = tablet
        .access
        .create_list(&p, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    let l = ListName::parse(kc.version.name()).unwrap();
    let spec = w.device("bob", "laptop").await.spec.clone();
    let ctx = w.revoke_device("alice", "tablet", &[], |_| {});
    let bob = arriving(spec, &ctx).await;
    // Two copies by K under Bob's tag.
    let acl = list_acl(&tablet, kc.version.name()).await;
    let tag = bob.opener.tags(&acl.tag_key).await.unwrap()[0];
    let first = tablet.versions(&l.key_prefix(&tag)).remove(0);
    let wrapped = wrapped_of(&tablet.wire(&first));
    let pv = tablet.head(&p).await;
    sign_packets(&tablet, &[(&l, tag, wrapped, &pv)]).await;
    bob.take(&tablet, &w.ns("alice")).await;
    assert_eq!(bob.versions(&l.key_prefix(&tag)).len(), 2);
    let (got, _) = bob.access.open_own(&l, &acl).await.unwrap();
    assert!(got.is_none(), "no packet is held any more");
    assert!(bob.versions(&l.key_prefix(&tag)).is_empty(), "forgotten");
}

#[tokio::test]
async fn ao2_a_k_signed_list_version_still_gives_t_pub() {
    let Rekeyed {
        w,
        phone,
        bob,
        p,
        pv2,
        ka,
        re,
    } = rekeyed(true, false).await;
    let (resigned, wire) = own_packet(&bob, &*bob.opener, &ka).await.unwrap();
    assert!(
        re.resigned.contains(&resigned),
        "Bob's packet under A is the re-signed one"
    );
    unwrapped(&*bob.opener, &wire).await;
    // A device paired after the revocation: the in-force packet first, then A.
    let late = w.device("bob", "phone").await;
    let l = ListName::parse(&ka).unwrap();
    let all = phone.objects.store().held(&w.ns("alice"));
    let (lists, rest): (Vec<Name>, Vec<Name>) =
        all.into_iter().partition(|f| f.has_prefix(&l.prefix()));
    assert!(late.sync_names(&phone, &rest).await.is_empty());
    assert!(late.sync_names(&phone, &lists).await.is_empty());
    let (_, wire) = own_packet(&late, &*late.opener, &ka).await.unwrap();
    unwrapped(&*late.opener, &wire).await;

    // A list version of another policy: at `photos`' list, naming `notes` → 65.
    let acl = list_acl(&phone, &ka).await;
    let claim = phone.access.claim(&pv2.pid()).await.unwrap();
    let odd = phone
        .access
        .put(vec![Draft {
            oid: Some(Oid {
                root: lid_of(&p),
                readable: Vec::new(),
            }),
            kind: KIND_ACL,
            parents: Vec::new(),
            policy: Some(pv2.clone()),
            claim,
            value: Value::Plain(acl.encode()),
            path: None,
        }])
        .await
        .unwrap()
        .remove(0);
    let odd_l = ListName::parse(odd.name()).unwrap();
    // Same tag key, so Bob's tag under it is his tag under A.
    let tag = KeyName::parse(&resigned).unwrap().tag;
    let pv = phone.head(&p).await;
    let packet = sign_packets(&phone, &[(&odd_l, tag, wrapped_of(&wire), &pv)]).await;
    bob.take(&phone, &w.ns("alice")).await;
    assert_reason(shown(bob.opener.unwrap(&packet[0]).await), FixRequest, 65);
}
