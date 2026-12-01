//! The listing of this device's own offers ([`Invites::offers`](crate::Invites::offers),
//! SHAPES-R4R5 §2.2): each state decided by its mark or by the signed `until`, the order
//! (open first, then the newest `until`, then the id), an offer note that does not verify
//! counted and named rather than listed, and never the code, the link, the words or the
//! secret in what is shown.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use ndn_heap::Timestamp;
use ndn_sync::{DataStore, MemoryStore};

use crate::host::{Offer, Role};
use crate::offers::{ClosedWhy, OfferState};
use crate::policy::IntroPolicy;
use crate::store;
use crate::test_kit::{
    Person, Setup, accepted, alice, alice_offers, answer, ask, heap, key, n, notebook, skewed,
    start,
};
use crate::wire::parse_offer_name;

/// An offer of Alice's notebook by `laptop`, expiring `ms` from now by its clock.
async fn offer_for(laptop: &crate::test_kit::Rig, ms: u64) -> ndn_foundation_types::Name {
    laptop
        .invites
        .offer(
            &notebook(),
            Offer {
                role: Role::Reader,
                until: Timestamp(laptop.node.now().0 + ms),
                tries: 3,
            },
        )
        .await
        .unwrap()
        .offer
}

#[tokio::test]
async fn offers_list_open_used_closed_expired_from_their_marks() {
    let (clock, skew) = skewed();
    let alice_person = Person::new("/alice");
    let laptop = Setup::new(&alice_person, "/alice/laptop")
        .clock(clock)
        .start()
        .await;
    // `used`: the one alice_offers makes (an hour), answered for Bob.
    let a = alice_offers(laptop, alice_person, Role::Writer).await;
    let used = a.offer();
    let withdrawn = offer_for(&a.laptop, 2 * 3_600_000).await;
    let expiring = offer_for(&a.laptop, 600_000).await;
    let open = offer_for(&a.laptop, 3 * 3_600_000).await;
    let bob = Person::new("/bob");
    let bob_phone = start(&bob, "/bob/phone").await;
    let got = answer(&a.laptop, ask(&bob_phone, &a.laptop, &used, &a.secret, &[])).await;
    assert!(accepted(&got), "bob was answered {got:?}");
    a.laptop.invites.close_offer(&withdrawn).await.unwrap();
    // Half an hour later by the laptop's clock: the ten-minute offer has expired.
    skew.store(1_800_000, Ordering::SeqCst);

    let listing = a.laptop.invites.offers();
    assert!(listing.unreadable.is_empty(), "{:?}", listing.unreadable);
    let names: Vec<String> = listing.offers.iter().map(|e| e.offer.clone()).collect();
    assert_eq!(
        names,
        vec![
            open.to_string(),
            withdrawn.to_string(),
            used.to_string(),
            expiring.to_string()
        ],
        "open first, then the newest until"
    );
    let max = IntroPolicy::new().wrong_tries_max;
    let e = &listing.offers;
    assert!(
        matches!(&e[0].state, OfferState::Open { until, tries_left } if *until == e[0].until && *tries_left == max),
        "{:?}",
        e[0]
    );
    assert_eq!(e[0].role, Role::Reader);
    assert_eq!(e[0].space, notebook().to_string());
    assert_eq!(
        e[0].id,
        parse_offer_name(&open)
            .unwrap()
            .1
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    assert_eq!(
        e[1].state,
        OfferState::Closed {
            why: ClosedWhy::Withdrawn
        }
    );
    assert_eq!(
        e[2].state,
        OfferState::Used {
            by: key(&n("/bob/phone")).to_string()
        }
    );
    assert_eq!(e[2].role, Role::Writer);
    assert_eq!(e[3].state, OfferState::Expired { at: e[3].until });
}

/// The members' removal of the person an offer admitted closes the offer, by derivation
/// from the members in force: no mark is written, and the listing says `removed`.
#[tokio::test]
async fn a_removed_members_offer_is_closed_by_derivation() {
    let a = alice().await;
    let bob = Person::new("/bob");
    let bob_phone = start(&bob, "/bob/phone").await;
    let got = answer(
        &a.laptop,
        ask(&bob_phone, &a.laptop, &a.offer(), &a.secret, &[]),
    )
    .await;
    assert!(accepted(&got), "bob was answered {got:?}");
    heap(&a.laptop, &notebook())
        .change(ndn_heap::MembersChange {
            remove: vec![n("/bob")],
            ..Default::default()
        })
        .await
        .unwrap();
    let listing = a.laptop.invites.offers();
    assert_eq!(
        listing.offers[0].state,
        OfferState::Closed {
            why: ClosedWhy::Removed
        }
    );
    let (_, id) = parse_offer_name(&a.offer()).unwrap();
    assert!(
        !a.laptop.store.contains(&store::closed_key(&id)),
        "derived, not marked"
    );
}

/// What a listing shows is what the device keeps, and it keeps no code: the serialized
/// listing holds neither the link, the words, the short code nor the secret.
#[tokio::test]
async fn an_offer_listing_never_carries_the_code() {
    let a = alice().await;
    let listing = a.laptop.invites.offers();
    assert_eq!(listing.offers.len(), 1);
    let json = serde_json::to_string(&listing).unwrap();
    let secret_hex: String = a.secret.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!json.contains(&a.code.link), "the link is shown: {json}");
    assert!(!json.contains(&a.code.words), "the words are shown: {json}");
    if let Some(short) = &a.code.short {
        assert!(
            !json.contains(short.as_str()),
            "the short code is shown: {json}"
        );
    }
    assert!(!json.contains(&secret_hex), "the secret is shown: {json}");
    for field in [
        "\"code\"",
        "\"link\"",
        "\"words\"",
        "\"secret\"",
        "\"short\"",
    ] {
        assert!(!json.contains(field), "a {field} field is shown: {json}");
    }
}

/// An offer note that fails verification is skipped, as `restore` skips it, and counted
/// with its key named, so the person is told a note on this device is damaged.
#[tokio::test]
async fn a_damaged_note_is_counted_not_listed() {
    let store: Arc<dyn DataStore> = Arc::new(MemoryStore::new());
    let damaged = store::offer_key(&[5u8; 16]);
    store.insert(damaged.clone(), Bytes::from_static(b"not an offer"));
    let alice_person = Person::new("/alice");
    let laptop = Setup::new(&alice_person, "/alice/laptop")
        .store(store)
        .start()
        .await;
    let a = alice_offers(laptop, alice_person, Role::Writer).await;
    let listing = a.laptop.invites.offers();
    assert_eq!(listing.offers.len(), 1, "only the offer that verifies");
    assert_eq!(listing.unreadable, vec![damaged.to_string()]);
}

/// A use under way (`using/<id>`) that does not read closes the offer for every ask
/// (`offer_closed`), so the listing never shows that offer open: it names the note damaged.
#[tokio::test]
async fn an_unreadable_use_under_way_is_not_listed_open() {
    let a = alice().await;
    let (_, id) = parse_offer_name(&a.offer()).unwrap();
    a.laptop
        .store
        .insert(store::using_key(&id), Bytes::from_static(b"junk"));
    let listing = a.laptop.invites.offers();
    assert!(listing.offers.is_empty(), "listed: {:?}", listing.offers);
    assert_eq!(listing.unreadable, vec![store::using_key(&id).to_string()]);
}
