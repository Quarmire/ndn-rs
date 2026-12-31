//! What a person should hear of: what the objects, the policies and the notices found that no
//! honest device does, in words, each once.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use ndn_data_client::{Alert, What};
use ndn_notice::NoticeAlert;
use ndn_packet::Name;
use ndn_policy::{PolicyAlert, Signer};
use ndn_refusal::Refused;
use parking_lot::Mutex;
use tokio::sync::broadcast;

use crate::agent::Me;

/// The alerts kept for whoever asks later.
const KEPT: usize = 64;

/// The alerts told so far.
pub(crate) struct Alerts {
    me: Me,
    st: Mutex<State>,
    tell: broadcast::Sender<Alert>,
}

#[derive(Default)]
struct State {
    known: HashSet<What>,
    odd: HashSet<String>,
    told: Vec<Alert>,
}

impl Alerts {
    pub(crate) fn new(me: Me) -> Self {
        Alerts {
            me,
            st: Mutex::default(),
            tell: broadcast::Sender::new(KEPT),
        }
    }

    /// The alerts so far, and those to come.
    pub(crate) fn listen(&self) -> (Vec<Alert>, broadcast::Receiver<Alert>) {
        let st = self.st.lock();
        (st.told.clone(), self.tell.subscribe())
    }

    pub(crate) fn told(&self, alert: Alert) {
        let mut st = self.st.lock();
        let news = match &alert.what {
            What::Odd => st.odd.len() < KEPT && st.odd.insert(alert.why.clone()),
            what => st.known.insert(what.clone()),
        };
        if !news {
            return;
        }
        tracing::warn!(what = ?alert.what, why = %alert.why, "a person should know");
        if st.told.len() < KEPT {
            st.told.push(alert.clone());
        }
        let _ = self.tell.send(alert);
    }

    /// This device was put back.
    fn restored(&self, found: impl std::fmt::Display) {
        let why = format!(
            "this device was put back from a backup ({found}); what it wrote since then comes \
             back from the other devices, and nothing needs doing unless it was not you who put \
             it back: then remove this device from your others"
        );
        let what = What::Restored;
        self.told(Alert::new(what, why));
    }

    /// Two things signed as `signer` can't both be from one honest device.
    fn doubled(&self, signer: &Name, found: impl std::fmt::Display) {
        if *signer == self.me.device {
            return self.restored(found);
        }
        if signer.has_prefix(&self.me.person) {
            let why = format!(
                "somebody signs as your device {signer}, or it was put back from a backup \
                 ({found}); if you did not put it back, remove it"
            );
            let what = What::Copied {
                device: signer.clone(),
            };
            return self.told(Alert::new(what, why));
        }
        self.odd(format_args!(
            "the device {signer} signed two things that exclude each other ({found})"
        ));
    }

    /// `free`: how many octets are; `None` when that can't be told. `most`: who else's values
    /// take most of the room, in which collection, and how much.
    pub(crate) fn disk_low(&self, free: Option<u64>, most: Option<(&Name, &Name, u64)>) {
        let left = match free {
            Some(free) => format!("has only {} MiB left", free >> 20),
            None => "does not say how much room is left".into(),
        };
        let most = most.map_or(String::new(), |(person, collection, octets)| {
            format!(
                ". {person} takes most of the room your collections do, {} MiB in {collection}: \
                 if that is not wanted, let them go or leave it",
                octets >> 20
            )
        });
        let why = format!(
            "the disk {left}: longer contents of your collections come to this device only when \
             you open them, and can't be opened here offline; make room on the disk{most}"
        );
        let what = What::DiskLow;
        self.told(Alert::new(what, why));
    }

    /// The disk was full when the service began.
    pub(crate) fn disk_full(&self) {
        let why = "the disk is full: nothing more of your collections can be saved on this \
                   device, neither what you write nor what comes from others; make room on the \
                   disk";
        self.told(Alert::new(What::DiskLow, why.into()));
    }

    /// [`disk_low`](Self::disk_low) or [`disk_full`](Self::disk_full) is over.
    pub(crate) fn disk_has_room(&self) {
        self.over(&What::DiskLow);
    }

    /// Nothing of `collection` has a way to or from its owner now, or `over`: it has again.
    pub(crate) fn no_way(&self, collection: &Name, owner: &Name, over: bool) {
        let what = What::NoWay {
            collection: collection.clone(),
            owner: owner.clone(),
        };
        if over {
            return self.over(&what);
        }
        let why = format!(
            "none of your devices has a way to {owner}'s devices now. What you save in \
             {collection} stays here until there is one. If this doesn't end, ask {owner} for a \
             new code and type it on this device"
        );
        self.told(Alert::new(what, why));
    }

    /// `person` is in the rules in force of `collection`, and a look for their identity brought
    /// nothing. Told once per person, across all collections.
    pub(crate) fn unknown_member(&self, collection: &Name, person: &Name) {
        {
            let st = self.st.lock();
            if st
                .known
                .iter()
                .any(|w| matches!(w, What::UnknownMember { person: p, .. } if p == person))
            {
                return;
            }
        }
        let what = What::UnknownMember {
            collection: collection.clone(),
            person: person.clone(),
        };
        let why = format!(
            "{person} is in {collection}, but this computer doesn't know their identity yet. Turn \
             on another device of yours that knows them, or send them a new code"
        );
        self.told(Alert::new(what, why));
    }

    /// Clear every [`What::UnknownMember`] whose person `keep` no longer names as unknown.
    pub(crate) fn clear_unknown_members(&self, keep: impl Fn(&Name) -> bool) {
        let mut st = self.st.lock();
        let drop_it = |w: &What| matches!(w, What::UnknownMember { person, .. } if !keep(person));
        st.known.retain(|w| !drop_it(w));
        st.told.retain(|a| !drop_it(&a.what));
    }

    fn over(&self, what: &What) {
        let mut st = self.st.lock();
        st.known.remove(what);
        st.told.retain(|a| a.what != *what);
    }

    /// No more of what the person's devices write can be noted here.
    pub(crate) fn unrecorded(&self) {
        let why = "your devices wrote more in the last day than this device can note; if one of \
                   them is lost now, what it wrote from here on is lost with it when you remove \
                   it, for nobody can tell it from what a thief writes; end the program that \
                   writes so much"
            .to_owned();
        let what = What::Unrecorded;
        self.told(Alert::new(what, why));
    }

    /// [`unrecorded`](Self::unrecorded) is over.
    pub(crate) fn recorded_again(&self) {
        self.over(&What::Unrecorded);
    }

    /// `key` was revoked: how many things of its device are lost, and how many collections of
    /// others left that only it named; or `None` when all that wasn't written over is lost:
    /// nobody said since when the device was, or writing it anew kept failing.
    pub(crate) fn lost(&self, key: &Name, count: Option<(usize, usize)>) {
        let why = match count {
            Some((0, left)) => format!(
                "your devices left the collections of others that only your removed device {key} \
                 had joined, as far as this one knows after it was lost ({left} in all); if one of \
                 them is yours to keep, ask who shared it for a new invitation"
            ),
            Some((n, left)) => {
                let left = match left {
                    0 => String::new(),
                    left => format!(
                        "; and your devices left the collections of others that only it had \
                         joined ({left} in all): ask who shared one for a new invitation if you \
                         want it"
                    ),
                };
                format!(
                    "of what your removed device {key} wrote in your collections, {n} things are \
                     not here whole, or can't be written anew by you; they are lost, or an older \
                     version of them shows{left}"
                )
            }
            None => format!(
                "nothing your removed device {key} wrote in your collections counts any more, \
                 and it could not be written anew; look through them, and save again what is \
                 missing"
            ),
        };
        let what = What::Lost { key: key.clone() };
        self.told(Alert::new(what, why));
    }

    /// After a recovery what this device shares is still being signed anew.
    pub(crate) fn shared_coming(&self) {
        let why = "after the recovery of your identity this device signs anew what you share; \
                   until that is done it is not all shown, here and to the people you share with"
            .to_owned();
        self.told(Alert::new(What::SharedComing, why));
    }

    /// All of what stood in `collections` before a recovery stands.
    pub(crate) fn shared_kept(&self, collections: usize) {
        self.shared_over();
        let why = format!("what you share is here after the recovery: {collections} collections");
        self.told(Alert::new(What::SharedKept { collections }, why));
    }

    /// So many things that stood before a recovery don't, by the prefix of their collection.
    pub(crate) fn shared_missing(&self, missing: &BTreeMap<Name, usize>) {
        let things = missing.values().sum();
        let what = What::SharedMissing {
            collections: missing.keys().cloned().collect(),
            things,
        };
        if self.st.lock().known.contains(&what) {
            return;
        }
        self.shared_over();
        let why = format!(
            "in {} of your collections, {things} things do not show since the recovery of your \
             identity; pair your other devices with this one, for they may have them",
            missing.len()
        );
        self.told(Alert::new(what, why));
    }

    /// So many things don't open here, by the prefix of their collection: they were saved for an
    /// encryption key this device never had.
    pub(crate) fn older_shut(&self, shut: &BTreeMap<Name, usize>) {
        let things = shut.values().sum();
        let what = What::SharedMissing {
            collections: shut.keys().cloned().collect(),
            things,
        };
        if self.st.lock().known.contains(&what) {
            return;
        }
        self.shared_over();
        let why = format!(
            "in {} of your collections, {things} things from before your encryption key was changed \
             do not open on this device; if your identity was recovered here, pair a device that \
             had them with this one again, else start the device you made the change on",
            shut.len()
        );
        self.told(Alert::new(what, why));
    }

    /// It can't be told what stands after a recovery.
    pub(crate) fn shared_unknown(&self, e: &Refused) {
        self.shared_over();
        let why = format!(
            "it can't be told whether all that you share is here after the recovery of your \
             identity ({}); look through your collections",
            e.why
        );
        let what = What::SharedMissing {
            collections: Vec::new(),
            things: 0,
        };
        self.told(Alert::new(what, why));
    }

    /// What stands in `collections`, by their prefix, from before doesn't open on the devices the
    /// person pairs with this one; none: it all does.
    pub(crate) fn too_old_to_give(&self, collections: BTreeSet<Name>) {
        let what = What::TooOldToGive {
            collections: collections.into_iter().collect(),
        };
        if self.st.lock().known.contains(&what) {
            return;
        }
        let of = |what: &What| matches!(what, What::TooOldToGive { .. });
        {
            let mut st = self.st.lock();
            st.known.retain(|what| !of(what));
            st.told.retain(|a| !of(&a.what));
        }
        let What::TooOldToGive { collections } = &what else {
            return;
        };
        if collections.is_empty() {
            return;
        }
        let why = format!(
            "what was saved long ago in {} of your collections does not open on devices you pair \
             with this one, as your encryption key was changed too often since; to have it there, \
             open it on this device and save it again",
            collections.len()
        );
        self.told(Alert::new(what, why));
    }

    pub(crate) fn shared_over(&self) {
        let mut st = self.st.lock();
        let of = |what: &What| {
            matches!(
                what,
                What::SharedComing | What::SharedKept { .. } | What::SharedMissing { .. }
            )
        };
        st.known.retain(|what| !of(what));
        st.told.retain(|a| !of(&a.what));
    }

    fn odd(&self, found: impl std::fmt::Display) {
        let why = format!("{found}; tell its owner, whose device may be stolen or put back");
        let what = What::Odd;
        self.told(Alert::new(what, why));
    }

    pub(crate) fn of_objects(&self, alert: ndn_object::Alert) {
        match alert {
            ndn_object::Alert::RolledBack { reserved, seen, .. } => self.restored(format_args!(
                "a version of its own numbered {seen} came, and it had numbered {reserved}"
            )),
            ndn_object::Alert::Equivocation { name, .. } => {
                self.odd(format_args!("two copies of the version {name} came"));
            }
        }
    }

    /// `whose` tells who signs with a key, by its digest.
    pub(crate) fn of_policies(
        &self,
        alert: PolicyAlert,
        whose: impl Fn(&[u8; 32]) -> Option<Signer>,
    ) {
        match alert {
            PolicyAlert::Equivocation { stream, wseq, .. } => {
                let found = format!("two versions numbered {wseq} came");
                match whose(&stream.key_digest) {
                    Some(signer) => self.doubled(&signer.device, found),
                    None => self.odd(found),
                }
            }
            PolicyAlert::BadChain { name } => self.odd(format_args!(
                "the version {name} does not name the one its device wrote before it"
            )),
            PolicyAlert::Tainted { version, .. } => self.odd(format_args!(
                "the version {version} of a collection's rules rests on one of a removed device"
            )),
        }
    }

    pub(crate) fn of_notices(&self, NoticeAlert::Forked { device, seq }: NoticeAlert) {
        self.doubled(&device, format_args!("two notices numbered {seq} came"));
    }
}
