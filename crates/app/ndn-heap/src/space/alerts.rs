//! The alerts a space keeps for a state feed that begins later (`GetOptions::state` with
//! `StateNotices::ALERTS`, told after the state values, before any live alert).
//!
//! Two kinds are kept, each bounded so that neither pushes out the other: the alerts that stay
//! true (evidence of a rollback or of equivocation: the first [`STANDING_MAX`] distinct ones, and
//! a later one is not kept, though a rollback is always counted by
//! [`Heap::rollbacks`](super::Heap::rollbacks)) and the entries refused (the last
//! [`REFUSED_MAX`], once per packet). Every other alert is told to the feeds there are when it is
//! raised and kept for nobody.

use std::collections::VecDeque;

use ndn_foundation_types::Name;

use crate::log::Alert;

/// The most standing alerts a space keeps for feeds that begin later.
pub(super) const STANDING_MAX: usize = 32;

/// The most refused entries a space remembers having told.
pub(super) const REFUSED_MAX: usize = 256;

/// What a space has kept of its alerts.
#[derive(Default)]
pub(super) struct Alerts {
    /// `Equivocation` and `RolledBack`, in the order raised, distinct.
    standing: Vec<Alert>,
    /// The refusals told, each with the packet it was told for, oldest first.
    refused: VecDeque<(Option<Name>, Alert)>,
}

impl Alerts {
    /// Keep `alert` if it is of a kept kind (raised for `packet` when it is the refusal of one).
    /// `false` when it is a kept kind that was kept already (or, for a standing one, the list is
    /// full): a refusal is told once per packet. A transient alert is not kept and is `true`.
    pub(super) fn record(&mut self, alert: Alert, packet: Option<Name>) -> bool {
        match alert {
            Alert::RolledBack { .. } | Alert::Equivocation { .. } => {
                if self.standing.contains(&alert) || self.standing.len() >= STANDING_MAX {
                    return false;
                }
                self.standing.push(alert);
            }
            Alert::Refused { .. } => {
                let same = |(name, told): &(Option<Name>, Alert)| {
                    *told == alert || (packet.is_some() && *name == packet)
                };
                if self.refused.iter().any(same) {
                    return false;
                }
                if self.refused.len() >= REFUSED_MAX {
                    self.refused.pop_front();
                }
                self.refused.push_back((packet, alert));
            }
            _ => {}
        }
        true
    }

    /// What a feed that begins now is told: the standing alerts, then the refusals.
    pub(super) fn kept(&self) -> impl Iterator<Item = &Alert> {
        self.standing
            .iter()
            .chain(self.refused.iter().map(|(_, alert)| alert))
    }

    /// Whether a rollback is kept.
    pub(super) fn rolled_back(&self) -> bool {
        self.standing
            .iter()
            .any(|alert| matches!(alert, Alert::RolledBack { .. }))
    }
}
