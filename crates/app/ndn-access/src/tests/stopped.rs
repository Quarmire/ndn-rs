//! What a call that signs leaves behind when it is stopped at any of its signatures, and what it
//! makes of a removal that arrives while it runs.

use ndn_packet::Name;
use ndn_policy::{PolicyBody, Removal};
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
    for elsewhere in [false, true] {
        let mut stopped = 0;
        for k in 0.. {
            let (p, _) = laptop.create(&format!("{elsewhere}{k}"), &[]).await;
            if elsewhere {
                tablet.take(&laptop, &alice).await;
                let r = tablet.access.let_go(&p, &carol, nothing_of(&p), &[]);
                r.await.unwrap();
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
                let (_, mut body) = laptop.policy.merge_base(&p).await.unwrap();
                body.removes.push(Removal {
                    person: carol.clone(),
                    rid: [7; 16],
                    cuts: Vec::new(),
                });
                let claim = laptop.claim(&p.pid).await;
                laptop.policy.change(&claim, &p, body).await.unwrap();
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
