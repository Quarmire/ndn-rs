//! ja9: the calls that sign a list or a policy change take turns.

use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;

use ndn_object::{VersionName, envelope};
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_security::reader_tag_for;

use super::lists::nothing_of;
use super::world::*;
use crate::ListName;
use crate::wire::{key_list_prefix, lid_of, list_prefix};

/// Run `a` up to its `k`-th stop, then `b` as far as it comes alone, then both to their ends.
/// Whether `a` was through before `b` began.
async fn stopped_at<A, B>(
    k: usize,
    a: impl Future<Output = A>,
    b: impl Future<Output = B>,
) -> (A, B, bool) {
    let (mut a, mut b) = (pin!(a), pin!(b));
    let run = poll_fn(|cx| {
        let (mut x, mut y) = (None, None);
        for _ in 0..k {
            if let Poll::Ready(r) = a.as_mut().poll(cx) {
                x = Some(r);
                break;
            }
        }
        let first = x.is_some();
        for _ in 0..1_000 {
            if let Poll::Ready(r) = b.as_mut().poll(cx) {
                y = Some(r);
                break;
            }
        }
        for _ in 0..10_000 {
            if x.is_none()
                && let Poll::Ready(r) = a.as_mut().poll(cx)
            {
                x = Some(r);
            }
            if y.is_none()
                && let Poll::Ready(r) = b.as_mut().poll(cx)
            {
                y = Some(r);
            }
            if x.is_some() && y.is_some() {
                break;
            }
        }
        Poll::Ready((x.expect("a ends"), y.expect("b ends"), first))
    });
    tokio::task::unconstrained(run).await
}

/// Nothing `d` signed for `p` after `removal`, the version that lets `gone` go, gives them a
/// key: no list names them and no key packet is theirs; nor does a list a head names.
async fn no_key_after(d: &Dev, w: &World, p: &PolicyId, gone: &str, removal: &VersionName) {
    let person = w.ns(gone);
    let public = w.p(gone).enc_now().public();
    let seq = |n: &Name| envelope(&d.wire(n)).unwrap().seq;
    let from = seq(removal.name());
    let lid = lid_of(p);
    let lists = d.versions(&list_prefix(&p.owner, &lid));
    let named = d.acls(p).await;
    for a in &lists {
        let rl = reader_list(d, a).await;
        let names_them = rl.readers.iter().any(|e| e.person == person);
        let current = named.contains(&Some(a.clone()));
        assert!(
            !names_them || (seq(a) < from && !current),
            "{a} lists {person}"
        );
        let l = ListName::parse(a).unwrap();
        let tag = reader_tag_for(rl.t.expose(), &public).unwrap();
        for k in d.versions(&l.key_prefix(&tag)) {
            assert!(seq(&k) < from, "{k} gives {person} a key");
        }
    }
    assert!(!d.versions(&key_list_prefix(&p.owner, &lid)).is_empty());
    assert!(d.policy.removed(p).await.unwrap().contains(&person));
}

#[derive(Clone, Copy, Debug)]
enum Other {
    Change,
    Wrap,
}

#[tokio::test]
async fn ja9_whoever_is_let_go_gets_no_key_from_a_call_under_way() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let stops = &laptop.spec.stops;
    let (bob, carol) = (w.ns("bob"), w.ns("carol"));
    laptop.fetched_fresh(&bob);
    laptop.fetched_fresh(&carol);
    for other in [Other::Change, Other::Wrap] {
        for let_go_first in [false, true] {
            for k in 0.. {
                let (p, _) = laptop
                    .create(&format!("{other:?}{let_go_first}{k}"), &[])
                    .await;
                // Carol's packet is still to be wrapped.
                stops.hide(Some(carol.clone()));
                let two = readers(&[bob.clone(), carol.clone()]);
                laptop.access.create_list(&p, two.clone()).await.unwrap();
                stops.hide(None);
                stops.set(true);
                let gone = laptop.access.let_go(&p, &carol, nothing_of(&p), &[]);
                let call = async {
                    let _ = match other {
                        Other::Change => laptop.access.change_list(&p, two).await,
                        Other::Wrap => laptop.access.wrap_pending(&p).await,
                    };
                };
                let (gone, through) = if let_go_first {
                    let (g, (), through) = stopped_at(k, gone, call).await;
                    (g, through)
                } else {
                    let ((), g, through) = stopped_at(k, call, gone).await;
                    (g, through)
                };
                stops.set(false);
                let gone = gone.unwrap();
                no_key_after(&laptop, &w, &p, "carol", gone.policy()).await;
                if through {
                    assert!(k > 5, "{other:?} stopped only {k} times");
                    break;
                }
            }
        }
    }
}
