//! What a space has raised: the record behind [`Heap::alerts`](super::Heap::alerts).
//!
//! One list, oldest first, in three bounded kinds so that no kind can push out another: the
//! alerts that stay true (evidence of a rollback or of equivocation: the first
//! [`STANDING_MAX`] distinct ones are kept, and a later one is not listed, though a rollback is
//! always counted by [`Heap::rollbacks`](super::Heap::rollbacks)), the entries refused (the last
//! [`REFUSED_MAX`], once per packet), and the transient ones (the last [`RECENT_MAX`]). An alert
//! that is already listed is not listed again.

use std::collections::VecDeque;

use ndn_foundation_types::Name;

use crate::log::Alert;

/// The most standing alerts a space lists.
pub(super) const STANDING_MAX: usize = 32;

/// The most refused entries a space lists.
pub(super) const REFUSED_MAX: usize = 256;

/// The most transient alerts a space lists: an entry outside a cut, a gap signed, a counter no
/// entry backs, a store that failed, a channel's forgery or bad checkpoint.
pub(super) const RECENT_MAX: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Standing,
    Refused,
    Recent,
}

impl Kind {
    fn of(alert: &Alert) -> Kind {
        match alert {
            Alert::RolledBack { .. } | Alert::Equivocation { .. } => Kind::Standing,
            Alert::Refused { .. } => Kind::Refused,
            _ => Kind::Recent,
        }
    }

    fn max(self) -> usize {
        match self {
            Kind::Standing => STANDING_MAX,
            Kind::Refused => REFUSED_MAX,
            Kind::Recent => RECENT_MAX,
        }
    }
}

struct Told {
    alert: Alert,
    kind: Kind,
    /// The packet a refusal was told for (`Alert::Refused` of the judge's verdict): one alert
    /// per packet.
    packet: Option<Name>,
}

/// The alerts a space raised, as [`Heap::alerts`](super::Heap::alerts) lists them.
#[derive(Default)]
pub(super) struct Alerts {
    told: VecDeque<Told>,
}

impl Alerts {
    /// List `alert`, raised for `packet` when it is the refusal of one. Whether it is listed
    /// now: not when it is listed already, nor when the standing alerts are full.
    pub(super) fn record(&mut self, alert: Alert, packet: Option<Name>) -> bool {
        let kind = Kind::of(&alert);
        let same = |told: &Told| {
            told.alert == alert || (packet.is_some() && told.packet == packet && told.kind == kind)
        };
        if self.told.iter().any(same) {
            return false;
        }
        let of_kind = self.told.iter().filter(|told| told.kind == kind).count();
        if of_kind >= kind.max() {
            if kind == Kind::Standing {
                return false;
            }
            if let Some(oldest) = self.told.iter().position(|told| told.kind == kind) {
                self.told.remove(oldest);
            }
        }
        self.told.push_back(Told {
            alert,
            kind,
            packet,
        });
        true
    }

    /// The alerts listed, oldest first.
    pub(super) fn list(&self) -> Vec<Alert> {
        self.told.iter().map(|told| told.alert.clone()).collect()
    }

    /// Whether a rollback is listed.
    pub(super) fn rolled_back(&self) -> bool {
        self.told
            .iter()
            .any(|told| matches!(told.alert, Alert::RolledBack { .. }))
    }
}
