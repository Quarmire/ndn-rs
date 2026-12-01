//! The listing of this device's own offers (SHAPES-R4R5 §2.2): one entry per offer the
//! device made and still holds, its state decided by the offer's marks and its signed
//! `until`, never by a timer. What is shown is what is kept: the offer holds only the
//! commitment to its secret, so neither the code, the link, the words nor the secret can
//! be listed.

use crate::host::Role;
use crate::invites::Invites;
use crate::wire::{OfferBody, OfferId, offer_name};

/// Why an offer is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClosedWhy {
    /// [`Invites::close_offer`] closed it.
    Withdrawn,
    /// The wrong tries of all askers together reached
    /// [`IntroPolicy::wrong_tries_max`](crate::IntroPolicy::wrong_tries_max).
    Tries,
    /// The space no longer lists the person the offer admitted (derived from the members
    /// in force, spec §19.7).
    Removed,
    /// A space the offers name was opened after a stop the node did not make.
    UncleanStop,
    /// A space the offers name raised `Alert::RolledBack`.
    RolledBack,
}

/// A reason an offer is closed by its closing mark `closed/<id>`: every [`ClosedWhy`] but
/// `Removed`, which is derived from the members in force and never marked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mark {
    Withdrawn,
    Tries,
    UncleanStop,
    RolledBack,
}

impl Mark {
    /// The closing mark written for this reason: one octet, `1` to `4`.
    pub(crate) fn octet(self) -> bytes::Bytes {
        bytes::Bytes::from_static(match self {
            Mark::Withdrawn => &[1],
            Mark::Tries => &[2],
            Mark::UncleanStop => &[3],
            Mark::RolledBack => &[4],
        })
    }

    /// The reason a closing mark gives; `None` for a mark of no known form (it still
    /// closes the offer: a forged closing mark only closes).
    pub(crate) fn read(mark: &[u8]) -> Option<Mark> {
        match mark {
            [1] => Some(Mark::Withdrawn),
            [2] => Some(Mark::Tries),
            [3] => Some(Mark::UncleanStop),
            [4] => Some(Mark::RolledBack),
            _ => None,
        }
    }
}

impl From<Mark> for ClosedWhy {
    fn from(mark: Mark) -> ClosedWhy {
        match mark {
            Mark::Withdrawn => ClosedWhy::Withdrawn,
            Mark::Tries => ClosedWhy::Tries,
            Mark::UncleanStop => ClosedWhy::UncleanStop,
            Mark::RolledBack => ClosedWhy::RolledBack,
        }
    }
}

/// The state of one offer, decided by the first that holds: closed because the member
/// it admitted was removed; used; closed by its mark or by the wrong tries; expired;
/// open.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum OfferState {
    /// The use mark names the key that used it (the first mark stands).
    Used {
        /// The key the offer admitted.
        by: String,
    },
    /// Closed: no one new is admitted.
    Closed {
        /// Why.
        why: ClosedWhy,
    },
    /// The signed `until` has passed by this device's clock.
    Expired {
        /// The signed `until`, milliseconds since the Unix epoch.
        at: u64,
    },
    /// Open: a code of it may still be used.
    Open {
        /// The signed `until`, milliseconds since the Unix epoch.
        until: u64,
        /// The wrong tries left before the offer closes for everyone.
        tries_left: u32,
    },
}

/// One offer this device made.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OfferEntry {
    /// The offer's name, `<D>/32=intro/offer/<id>`: what [`Invites::close_offer`] takes.
    pub offer: String,
    /// The offer's id, lowercase hex.
    pub id: String,
    /// The space offered.
    pub space: String,
    /// The role it admits as.
    pub role: Role,
    /// The signed expiry, milliseconds since the Unix epoch.
    pub until: u64,
    /// The wrong tries of all askers together left before the offer closes
    /// ([`IntroPolicy::wrong_tries_max`](crate::IntroPolicy::wrong_tries_max) less those
    /// counted).
    pub tries_left: u32,
    /// Its state.
    #[serde(flatten)]
    pub state: OfferState,
}

/// This device's offers, in order: open first, then the newest `until`, then the id.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OfferListing {
    /// The offers.
    pub offers: Vec<OfferEntry>,
    /// The store keys of the offer notes that do not verify or read: skipped, not
    /// listed. Each is "an offer note on this device is damaged: `<key>`"; the offer it
    /// was, if any, admits no one (a note that does not read is judged closed).
    pub unreadable: Vec<String>,
}

impl Invites {
    /// This device's offers and their states (SHAPES-R4R5 §2.2), recomputed from the
    /// offers read back and their marks on every call.
    pub fn offers(&self) -> OfferListing {
        let inner = &self.inner;
        let (held, damaged): (Vec<(OfferId, OfferBody)>, _) = {
            let st = inner.state.lock();
            (
                st.offers
                    .iter()
                    .map(|(id, h)| (*id, h.body.clone()))
                    .collect(),
                st.damaged.clone(),
            )
        };
        let device = inner.node.name();
        let mut listing = OfferListing {
            offers: Vec::with_capacity(held.len()),
            unreadable: damaged.iter().map(ToString::to_string).collect(),
        };
        for (id, body) in held {
            match inner.offer_state(&id, &body) {
                Ok((state, tries_left)) => listing.offers.push(OfferEntry {
                    offer: offer_name(device, &id).to_string(),
                    id: id.iter().map(|b| format!("{b:02x}")).collect(),
                    space: body.space.to_string(),
                    role: body.role,
                    until: body.until.0,
                    tries_left,
                    state,
                }),
                Err(note) => listing.unreadable.push(note.to_string()),
            }
        }
        let open = |e: &OfferEntry| matches!(e.state, OfferState::Open { .. });
        listing.offers.sort_by(|a, b| {
            open(b)
                .cmp(&open(a))
                .then(b.until.cmp(&a.until))
                .then_with(|| a.id.cmp(&b.id))
        });
        listing
    }
}
