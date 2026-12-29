//! What a person should hear of: what the objects, the policies and the notices found that no
//! honest device does, in words, each once.

use std::collections::HashSet;

use ndn_notice::NoticeAlert;
use ndn_packet::Name;
use ndn_policy::{PolicyAlert, Signer};
use parking_lot::Mutex;
use tokio::sync::broadcast;

use crate::agent::Me;

/// The alerts kept for whoever asks later.
const KEPT: usize = 64;

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum What {
    /// This device was put back from a backup.
    Restored,
    /// Somebody signs as this other device of the person's, or it was put back from a backup.
    Copied { device: Name },
    /// Somebody else's device signed what no honest device signs.
    Odd,
    /// A device of the person's was removed, and something it wrote is lost.
    Lost { key: Name },
    /// The disk has little room, and nothing long is fetched before somebody reads it. It is
    /// told no more once there is room.
    DiskLow,
}

/// Something a person should hear of.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Alert {
    pub what: What,
    /// What was found and what to do.
    pub why: String,
}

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

    fn told(&self, alert: Alert) {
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
        self.told(Alert { what, why });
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
            return self.told(Alert { what, why });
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
        self.told(Alert { what, why });
    }

    /// [`disk_low`](Self::disk_low) is over.
    pub(crate) fn disk_has_room(&self) {
        let mut st = self.st.lock();
        st.known.remove(&What::DiskLow);
        st.told.retain(|a| a.what != What::DiskLow);
    }

    /// `key` was revoked: how many things of its device are lost, or `None` when all that wasn't
    /// written over is: nobody said since when it was lost, or writing it anew kept failing.
    pub(crate) fn lost(&self, key: &Name, count: Option<usize>) {
        let why = match count {
            Some(n) => format!(
                "of what your removed device {key} wrote in your collections, {n} things are not \
                 here whole, or can't be written anew by you; they are lost, or an older version \
                 of them shows"
            ),
            None => format!(
                "nothing your removed device {key} wrote in your collections counts any more, \
                 and it could not be written anew; look through them, and save again what is \
                 missing"
            ),
        };
        let what = What::Lost { key: key.clone() };
        self.told(Alert { what, why });
    }

    fn odd(&self, found: impl std::fmt::Display) {
        let why = format!("{found}; tell its owner, whose device may be stolen or put back");
        let what = What::Odd;
        self.told(Alert { what, why });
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
