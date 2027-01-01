//! Policy for **unsolicited Data** — Data that arrives without a matching PIT
//! entry (e.g. overheard on a broadcast/ad-hoc medium, or a producer pushing
//! ahead of demand).
//!
//! NDN drops unsolicited Data by default: it was not requested, so forwarding
//! it would be unsolicited traffic, and admitting arbitrary bytes to the
//! Content Store is a cache-poisoning surface. But on a shared medium,
//! opportunistically caching overheard Data lets a later Interest be served
//! from the local CS instead of traversing the network — the central win of a
//! broadcast bearer.
//!
//! This mirrors NFD's `fw::UnsolicitedDataPolicy`
//! (`daemon/fw/unsolicited-data-policy.hpp`): the same four variants, the same
//! `DropAll` default, and the same scope-keyed decision. Admitted unsolicited
//! Data is **cached only, never forwarded** — there is no pending Interest to
//! satisfy. ndn-rs additionally keeps the fail-secure invariant that only
//! *verified* Data enters the CS, so an admitted packet still passes through
//! validation (see `data_pipeline`).

use ndn_transport::{FaceScope, LinkType};

/// Decision for a piece of unsolicited Data, keyed by the scope and link type
/// of the face it arrived on. `DropAll` is the default and preserves
/// pre-existing behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnsolicitedDataPolicy {
    /// Never cache unsolicited Data (NFD `DropAllUnsolicitedDataPolicy`).
    #[default]
    DropAll,
    /// Cache only when it arrived on a local face (NFD `AdmitLocal`).
    AdmitLocal,
    /// Cache only when it arrived on an `AdHoc` broadcast radio face (such as
    /// `FaceKind::Ndr`, `NDR-MAC-018`) while keeping WAN/point-to-point faces
    /// closed against unsolicited cache churn.
    AdmitAdHoc,
    /// Cache on local faces or `AdHoc` broadcast radio faces.
    AdmitLocalAndAdHoc,
    /// Cache only when it arrived on a non-local (network) face
    /// (NFD `AdmitNetwork`).
    AdmitNetwork,
    /// Cache unconditionally (NFD `AdmitAll`).
    AdmitAll,
}

impl UnsolicitedDataPolicy {
    /// Whether unsolicited Data arriving on a face with `scope` should be
    /// admitted to the Content Store (assumes `LinkType::PointToPoint`).
    pub fn admits(&self, scope: FaceScope) -> bool {
        self.admits_face(scope, LinkType::PointToPoint)
    }

    /// Whether unsolicited Data arriving on a face with `(scope, link_type)`
    /// should be admitted to the Content Store.
    pub fn admits_face(&self, scope: FaceScope, link_type: LinkType) -> bool {
        match self {
            Self::DropAll => false,
            Self::AdmitLocal => scope == FaceScope::Local,
            Self::AdmitAdHoc => link_type == LinkType::AdHoc,
            Self::AdmitLocalAndAdHoc => scope == FaceScope::Local || link_type == LinkType::AdHoc,
            Self::AdmitNetwork => scope == FaceScope::NonLocal,
            Self::AdmitAll => true,
        }
    }

    /// Parse the config token (`drop-all`, `admit-local`, `admit-adhoc`,
    /// `admit-local-and-adhoc`, `admit-network`, `admit-all`). Returns `None`
    /// for an unknown token.
    pub fn from_token(s: &str) -> Option<Self> {
        match s {
            "drop-all" => Some(Self::DropAll),
            "admit-local" => Some(Self::AdmitLocal),
            "admit-adhoc" => Some(Self::AdmitAdHoc),
            "admit-local-and-adhoc" => Some(Self::AdmitLocalAndAdHoc),
            "admit-network" => Some(Self::AdmitNetwork),
            "admit-all" => Some(Self::AdmitAll),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_scope_matrix() {
        for (policy, local, non_local) in [
            (UnsolicitedDataPolicy::DropAll, false, false),
            (UnsolicitedDataPolicy::AdmitNetwork, false, true),
            (UnsolicitedDataPolicy::AdmitLocal, true, false),
            (UnsolicitedDataPolicy::AdmitAll, true, true),
        ] {
            assert_eq!(policy.admits(FaceScope::Local), local, "{policy:?} local");
            assert_eq!(
                policy.admits(FaceScope::NonLocal),
                non_local,
                "{policy:?} non-local"
            );
        }
    }

    #[test]
    fn from_token_roundtrip() {
        assert_eq!(
            UnsolicitedDataPolicy::from_token("drop-all"),
            Some(UnsolicitedDataPolicy::DropAll)
        );
        assert_eq!(
            UnsolicitedDataPolicy::from_token("admit-network"),
            Some(UnsolicitedDataPolicy::AdmitNetwork)
        );
        assert_eq!(UnsolicitedDataPolicy::from_token("bogus"), None);
        assert_eq!(
            UnsolicitedDataPolicy::from_token("admit-adhoc"),
            Some(UnsolicitedDataPolicy::AdmitAdHoc)
        );
        assert_eq!(
            UnsolicitedDataPolicy::from_token("admit-local-and-adhoc"),
            Some(UnsolicitedDataPolicy::AdmitLocalAndAdHoc)
        );
        assert_eq!(
            UnsolicitedDataPolicy::default(),
            UnsolicitedDataPolicy::DropAll
        );
    }

    #[test]
    fn adhoc_policies_admit_radio_without_opening_wan_faces() {
        assert!(
            UnsolicitedDataPolicy::AdmitAdHoc.admits_face(FaceScope::NonLocal, LinkType::AdHoc)
        );
        assert!(
            !UnsolicitedDataPolicy::AdmitAdHoc
                .admits_face(FaceScope::NonLocal, LinkType::PointToPoint)
        );
        assert!(
            !UnsolicitedDataPolicy::AdmitAdHoc
                .admits_face(FaceScope::Local, LinkType::PointToPoint)
        );
        assert!(
            UnsolicitedDataPolicy::AdmitLocalAndAdHoc
                .admits_face(FaceScope::Local, LinkType::PointToPoint)
        );
        assert!(
            UnsolicitedDataPolicy::AdmitLocalAndAdHoc
                .admits_face(FaceScope::NonLocal, LinkType::AdHoc)
        );
        assert!(
            !UnsolicitedDataPolicy::AdmitLocalAndAdHoc
                .admits_face(FaceScope::NonLocal, LinkType::PointToPoint)
        );
    }
}
