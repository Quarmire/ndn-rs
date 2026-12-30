//! Which recovery kits of a namespace count, for the one rule by which its
//! roots change (`docs/specs/trust-context.md` §5.2): a version that adds or ends
//! a root is signed by a kit that counts.
//!
//! A kit is an anchor, and a root adds it. So whoever has a stolen root could
//! add a kit of his own first and then "recover" with it. A kit counts by how
//! it came, which the versions a node held say; a context carries the answer
//! for its version, and nothing of it goes on the wire.

use std::collections::BTreeSet;

use super::{KeyRole, SignedTrustContext, public_key_digest};

/// Keys are told by their public key, whatever name they are listed under.
type Keys = BTreeSet<[u8; 32]>;

/// The kits that count at one version of a trust context.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kits {
    counting: Keys,
    /// A kit was listed at this version or at one before it.
    ever: bool,
    /// The history starts at this version.
    start: bool,
}

impl Kits {
    /// Where a node's history of the namespace starts: all it lists.
    fn first(ctx: &SignedTrustContext) -> Self {
        let ever = ctx
            .keys_with_role(KeyRole::RECOVERY_ANCHOR)
            .next()
            .is_some();
        Self {
            counting: ctx.kit_keys(),
            ever,
            start: true,
        }
    }

    /// At `to`, which came after `from`, at which these count. A kit that
    /// counts goes on to while it is listed and not revoked. One that `to`
    /// adds counts if a counting kit signed `to` (`signer`, a public key), or
    /// if there was none ever; if a version in between is missing, that one may
    /// have added it, and it doesn't. One that was listed and doesn't count
    /// goes on not to.
    fn after(
        &self,
        from: &SignedTrustContext,
        to: &SignedTrustContext,
        signer: Option<&[u8]>,
    ) -> Self {
        let next_one = to.version() == from.version().saturating_add(1);
        let new_ones_count = next_one && signer.is_some_and(|by| self.new_one_counts(by));
        let listed = from.kit_keys();
        let mut counting = to.kit_keys();
        counting
            .retain(|kit| self.counting.contains(kit) || (new_ones_count && !listed.contains(kit)));
        let ever = self.ever || Kits::first(to).ever;
        Self {
            counting,
            ever,
            start: false,
        }
    }

    /// Whether a kit counts that the next version adds, signed by the public key
    /// `signer`: that of a kit that counts, or anybody's if there was no kit ever.
    pub fn new_one_counts(&self, signer: &[u8]) -> bool {
        !self.ever || self.counts(signer)
    }

    /// Whether the kit with this public key counts.
    pub fn counts(&self, public_key: &[u8]) -> bool {
        self.counting.contains(&public_key_digest(public_key))
    }
}

impl SignedTrustContext {
    /// The kits listed and not revoked. A key that is a root too is a root.
    fn kit_keys(&self) -> Keys {
        let (roots, kits) = self.root_and_kit_keys();
        kits.difference(&roots).copied().collect()
    }

    fn root_and_kit_keys(&self) -> (Keys, Keys) {
        let (mut roots, mut kits, mut revoked) = (Keys::new(), Keys::new(), Keys::new());
        for anchor in self.anchors().iter() {
            let cert = anchor.value();
            let key = public_key_digest(&cert.public_key);
            if self.is_revoked(&cert.name) {
                revoked.insert(key);
            }
            match self.has_key_role(&cert.key_name(), KeyRole::RECOVERY_ANCHOR) {
                true => kits.insert(key),
                false => roots.insert(key),
            };
        }
        for key in &revoked {
            roots.remove(key);
            kits.remove(key);
        }
        (roots, kits)
    }

    /// The kits that count at this version: as its history says, or all it
    /// lists where that starts here.
    pub fn kits(&self) -> Kits {
        (self.kits.get().cloned()).unwrap_or_else(|| Kits::first(self))
    }

    /// Say which kits count here. Once: what was said first stays.
    pub fn set_kits(&self, kits: Kits) {
        let _ = self.kits.set(kits);
    }

    /// The history starts here, whatever older versions are kept: this one is
    /// adopted without one held, or the person's own hand brought it.
    pub fn start_history(&self) {
        self.set_kits(Kits::first(self));
    }

    /// Every kit listed here counts, for how the first came isn't known
    /// (`ndn_cert::first_kits_after_a_gap`). Unlike
    /// [`start_history`](Self::start_history) this isn't the person's own hand.
    pub fn count_all_kits(&self) {
        self.set_kits(Kits {
            start: false,
            ..Kits::first(self)
        });
    }

    /// How many kits are listed and not revoked.
    pub fn kits_listed(&self) -> usize {
        self.kit_keys().len()
    }

    /// Whether the history was said to start here.
    pub fn starts_history(&self) -> bool {
        self.kits.get().is_some_and(|kits| kits.start)
    }

    /// The kits that count at `next`, a later version than this one, signed by
    /// the public key `signer`, an anchor of this one; `None`: by whom isn't
    /// known, and no new one counts.
    pub fn kits_after(&self, next: &SignedTrustContext, signer: Option<&[u8]>) -> Kits {
        self.kits().after(self, next, signer)
    }

    /// Whether `next` lists another set of roots (every anchor that is no
    /// recovery kit, and not revoked) than this version.
    pub fn changes_roots(&self, next: &SignedTrustContext) -> bool {
        self.root_and_kit_keys().0 != next.root_and_kit_keys().0
    }

    /// Whether the kit with this public key is listed and not revoked.
    pub fn lists_kit(&self, public_key: &[u8]) -> bool {
        self.kit_keys().contains(&public_key_digest(public_key))
    }

    /// Whether `next` lists a kit that this version doesn't.
    pub fn adds_kit(&self, next: &SignedTrustContext) -> bool {
        !next.kit_keys().is_subset(&self.kit_keys())
    }
}
