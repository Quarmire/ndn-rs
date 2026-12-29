//! What a call that signs leaves behind when it is stopped at any of its signatures, and what it
//! makes of a removal that arrives while it runs.

use std::sync::Arc;

use ndn_packet::Name;
use ndn_policy::{PolicyBody, PolicyId, Removal};
use ndn_refusal::NextStep::RetryLater;
use ndn_security::reader_tag_for;

use super::admit::{stopped_at, the_list, writer};
use super::lists::nothing_of;
use super::world::*;
use crate::wire::{lid_of, list_prefix};
use crate::{From, ListName, Opened};

/// The packets for `who`'s current key that `d` holds under `lists`.
async fn packets_of(d: &Dev, w: &World, lists: &[Name], who: &str) -> Vec<Name> {
    let public = w.p(who).enc_now().public();
    let mut out = Vec::new();
    for a in lists {
        let rl = reader_list(d, a).await;
        let tag = reader_tag_for(rl.t.expose(), &public).unwrap();
        out.extend(d.versions(&ListName::parse(a).unwrap().key_prefix(&tag)));
    }
    out
}

/// Whoever isn't in yet has no key to a list that was there before them, at whatever
/// signature the call that lets them in is stopped; and once they are in, `wrap_pending` gives
/// them what is missing.
#[tokio::test]
async fn whoever_is_not_in_yet_opens_nothing() {
    let w = World::new().await;
    let (bob, carol) = (w.ns("bob"), w.ns("carol"));
    for from in [None, Some(From::Current), Some(From::History)] {
        let laptop = w.device("alice", "laptop").await;
        let bob_dev = w.device("bob", "laptop").await;
        laptop.fetched_fresh(&bob);
        laptop.fetched_fresh(&carol);
        let access = &laptop.access;
        let stops = &laptop.spec.stops;
        let mut between = 0;
        for k in 0.. {
            let (p, _) = laptop.create(&format!("{from:?}{k}"), &[]).await;
            let one = readers(std::slice::from_ref(&carol));
            access.create_list(&p, one.clone()).await.unwrap();
            let old = laptop.put_sealed(&laptop.head(&p).await, b"old").await;
            access.change_list(&p, one.clone()).await.unwrap();
            let new = laptop.put_sealed(&laptop.head(&p).await, b"new").await;
            let before = laptop.versions(&list_prefix(&p.owner, &lid_of(&p)));
            laptop.policy.refresh().await.unwrap();

            stops.sign_only(Some(k));
            let through = match from {
                None => {
                    let r = access.admit(&p, &writer(&bob)).await;
                    r.is_ok_and(|a| a.pending.is_empty())
                }
                Some(from) => {
                    let two = [one, readers_from(std::slice::from_ref(&bob), from)].concat();
                    let r = access.change_list(&p, two).await;
                    r.is_ok_and(|c| c.pending.is_empty())
                }
            };
            stops.sign_only(None);

            bob_dev.take(&laptop, &p.owner).await;
            let opens = async |v| {
                let got = bob_dev.access.open_value(v).await;
                matches!(got, Ok(Opened::Value(_)))
            };
            let is_in = the_list(&laptop, &p).await.1.contains(&bob);
            if !is_in {
                assert!(!through);
                for v in [&old, &new] {
                    assert!(!opens(v).await, "{from:?}, stopped at {k}: Bob reads {v:?}");
                }
                let his = packets_of(&laptop, &w, &before, "bob").await;
                assert!(his.is_empty(), "{from:?}, stopped at {k}: {his:?}");
                continue;
            }
            if !through {
                between += 1;
                access.wrap_pending(&p).await.unwrap();
                bob_dev.take(&laptop, &p.owner).await;
            }
            for v in [&old, &new] {
                assert!(opens(v).await, "{from:?}, stopped at {k}: {v:?}");
            }
            if through {
                assert!(k > 2, "{from:?} signed only {k} times");
                break;
            }
        }
        assert!(between > 0, "{from:?} was never stopped before the history");
    }
}

/// A device killed at any write of `admit` lets in once: what it had signed it knows when it is
/// up again, and nobody has to call `refresh` first.
#[tokio::test]
async fn a_device_killed_at_any_write_lets_in_once() {
    let w = World::new().await;
    let bob = writer(&w.ns("bob"));
    for sealed in [false, true] {
        let mut signed_before = 0;
        for k in 0.. {
            let crash = Arc::new(Crash::new());
            let laptop = w.device_on("alice", "laptop", crash.clone()).await;
            let (p, pv) = match sealed {
                true => laptop.create("photos", &[]).await,
                false => laptop.create_public("photos", &[]).await,
            };
            let mut before = 1;
            if sealed {
                let one = readers(&w.all(&["carol"]));
                laptop.access.create_list(&p, one).await.unwrap();
                before += 1;
            }
            laptop.policy.refresh().await.unwrap();
            let end = crash.writes() + k;
            crash.die_at(end);
            let _ = laptop.access.admit(&p, &bob).await;
            let through = crash.writes() <= end;
            crash.die_at(u64::MAX);
            let laptop = laptop.restart().await;
            let pols = || laptop.versions(&pv.object_prefix()).len();
            let lists = || laptop.versions(&list_prefix(&p.owner, &lid_of(&p)));
            let had = pols() == before + 1;
            signed_before += usize::from(had);
            let held = lists();
            for v in &held {
                assert!(laptop.policy.is_of(&p, v), "sealed {sealed}, at {k}: {v}");
            }
            laptop.access.admit(&p, &bob).await.unwrap();
            assert_eq!(pols(), before + 1, "sealed {sealed}, killed at {k}");
            assert!(!had || lists() == held, "nothing more is signed");
            if through {
                break;
            }
        }
        assert!(signed_before > 1, "sealed {sealed}");
    }
}

/// However often signing fails, or a call is dropped while it signs, the next one signs: also in
/// another collection than those it happened in.
#[tokio::test]
async fn a_failed_or_dropped_signature_locks_no_collection() {
    let w = World::new().await;
    let (bob, dave) = (w.ns("bob"), w.ns("dave"));
    for dropped in [false, true] {
        let laptop = w.device("alice", "laptop").await;
        let access = &laptop.access;
        let stops = &laptop.spec.stops;
        let fails = async |p: PolicyId| {
            let bob = writer(&bob);
            if dropped {
                stops.hang(true);
                let while_it_waits = async {
                    for _ in 0..50 {
                        tokio::task::yield_now().await;
                    }
                };
                tokio::select! {
                    biased;
                    r = access.admit(&p, &bob) => panic!("{r:?}"),
                    () = while_it_waits => {}
                }
                stops.hang(false);
            } else {
                stops.sign_only(Some(0));
                access.admit(&p, &bob).await.unwrap_err();
                stops.sign_only(None);
            }
        };
        let (sealed, _) = laptop.create("sealed", &[]).await;
        let list = readers(&w.all(&["carol"]));
        access.create_list(&sealed, list).await.unwrap();
        let (plain, _) = laptop.create_public("plain", &[]).await;
        for p in [&sealed, &plain] {
            for _ in 0..9 {
                fails(p.clone()).await;
            }
            access.admit(p, &writer(&bob)).await.unwrap();
            let r = access.let_go(p, &bob, nothing_of(p), &[]).await;
            r.unwrap();
        }
        // One left open in each of more collections than an instance holds claims.
        for i in 0..20 {
            let (p, _) = laptop.create_public(&format!("more{i}"), &[]).await;
            fails(p).await;
        }
        access.admit(&plain, &writer(&dave)).await.unwrap();
    }
}

/// An instance holds a claim on 16 streams at most; a person has more collections.
#[tokio::test]
async fn the_seventeenth_collection_and_the_first_again() {
    let w = World::new().await;
    let phone = w.device("alice", "phone").await;
    let tablet = w.device("alice", "tablet").await;
    let bob = writer(&w.ns("bob"));
    let mut ps = Vec::new();
    for i in 0..18 {
        let (p, _) = tablet.create(&format!("c{i}"), &[]).await;
        let list = readers(&w.all(&["carol"]));
        tablet.access.create_list(&p, list).await.unwrap();
        ps.push(p);
    }
    for p in &ps {
        tablet.access.admit(p, &bob).await.unwrap();
    }
    // One call that signs in all of them.
    phone.take(&tablet, &w.ns("alice")).await;
    let k = w.p("alice").device("tablet").clone();
    set_clock(3_000_000);
    ratify(&phone, &k, 2_000_000, &ps.iter().collect::<Vec<_>>()).await;
    let r = phone.access.reissue(&[run(&k, 2_000_000)]).await.unwrap();
    assert!(r.resigned.len() >= 2 * ps.len(), "{}", r.resigned.len());
}

/// A removal that comes while a list is being made, signed by the host itself or on another
/// device, isn't answered with a key for whom it lets go.
#[tokio::test]
async fn a_removal_that_comes_meanwhile_stops_the_list() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    let (alice, carol) = (w.ns("alice"), w.ns("carol"));
    let stops = &laptop.spec.stops;
    let two = readers(&w.all(&["bob", "carol"]));
    let removes = async |d: &Dev, p: &PolicyId| {
        let (_, mut body) = d.policy.merge_base(p).await.unwrap();
        body.removes.push(Removal {
            person: carol.clone(),
            rid: [7; 16],
            cuts: Vec::new(),
        });
        let claim = d.claim(&p.pid).await;
        d.policy.change(&claim, p, body).await.unwrap();
    };
    for elsewhere in [false, true] {
        let mut stopped = 0;
        for k in 0.. {
            let (p, _) = laptop.create(&format!("{elsewhere}{k}"), &[]).await;
            if elsewhere {
                tablet.take(&laptop, &alice).await;
                removes(&tablet, &p).await;
            } else {
                let one = readers(&w.all(&["bob"]));
                laptop.access.create_list(&p, one).await.unwrap();
            }
            stops.set(true);
            let removal = async {
                if elsewhere {
                    laptop.take(&tablet, &alice).await;
                    return;
                }
                removes(&laptop, &p).await;
            };
            let call = async {
                match elsewhere {
                    true => laptop.access.create_list(&p, two.clone()).await,
                    false => laptop.access.change_list(&p, two.clone()).await,
                }
            };
            let (made, (), through) = stopped_at(k, call, removal).await;
            stops.set(false);
            assert!(laptop.policy.removed(&p).await.unwrap().contains(&carol));
            match made {
                Ok(c) => {
                    let body: PolicyBody = laptop.policy.body(&c.policy).await.unwrap();
                    let gone = body.removes.iter().any(|e| e.person == carol);
                    assert!(!gone, "elsewhere {elsewhere}, at {k}: she is given a key");
                }
                Err(e) if crate::is(&e, RetryLater, 68) && e.why.contains("carol") => stopped += 1,
                Err(e) => assert!(!e.why.is_empty()),
            }
            if through {
                break;
            }
        }
        assert!(stopped > 0, "elsewhere {elsewhere}");
    }
}
