//! The state of every device key of a namespace, from what the CA issued
//! and the held trust context: the devices list ([`states`]).
//!
//! An entry is one key (`/<ns>/<role>/<device>/KEY/<id>`): renewals add
//! certificates to the same key, and a replaced device has two keys, the old
//! one listed until it is ended. Each state is decided by a signed record
//! and the clock only places `now` against the signed instant the state
//! carries (a NotAfter, a NotBefore), so a surface says "lapsed at 3 Jan by
//! this device's clock". Only a version's revocation ends a key's authority
//! over Data; the CA's own record of a revocation does not (validators never
//! read it). The first rule that matches decides:
//!
//! 1. **revoked**: the held version revokes the key or its newest
//!    certificate, or a key on its issuer chain ([`RevokedBy`]);
//! 2. **revoked at the CA only**: the CA's record revokes the certificate
//!    or the key ([`RevokedHere::CaRecord`]): the CA no longer serves or
//!    renews it, but its Data stays accepted until the root revokes it;
//! 3. **replaced**: the CA certified a newer key of the same device whose
//!    first NotBefore has come;
//! 4. **key to end**: the newest certificate's NotAfter passed and the held
//!    version lists the key's role in `DataRequiresCut`;
//! 5. **lapsed**: the newest certificate's NotAfter passed, the role is not
//!    listed (its Data stays accepted; the device enrols again);
//! 6. **renewing**: the role is renewable at the CA ([`RolePolicy`]) and the
//!    newest certificate is current and in the last third of its validity
//!    ("renewal due": a fixed rule, it claims no activity by the device);
//! 7. **valid**: none of the above.
//!
//! A key both replaced and lapsed is in whichever state began first.
//! [`crate::ending_keys`] is the filter of these states to revoked at the
//! CA only, key to end and replaced, given the same `revoked_here`: a
//! surface that lists both from the same inputs cannot show them disagree.

use ndn_packet::Name;
use ndn_security::{Certificate, SignedTrustContext};

use crate::context_update::key_name_of;
use crate::policy::RolePolicy;
use crate::roles::parse_device_key;

const NS_PER_MS: u64 = 1_000_000;

/// What revokes a key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum RevokedBy {
    /// A Revocation entry of the held trust-context version `version`
    /// (signed by an anchor): of the key, its newest certificate, or a key
    /// on that certificate's issuer chain. `lost_at`: when the owner said
    /// the key was lost (ms since the Unix epoch), as the version's cut of
    /// the key records it ([`RevocationCut::lost_at`](ndn_security::RevocationCut::lost_at));
    /// display data only.
    Version {
        version: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lost_at: Option<u64>,
    },
}

impl RevokedBy {
    /// `ctx` revoking `key` (directly or through its issuer chain), with
    /// the loss time of its cut of `key` when a Revocation entry of `ctx`
    /// names `key` (an orphan cut, which no entry names, says nothing).
    pub fn version(ctx: &SignedTrustContext, key: &Name) -> Self {
        RevokedBy::Version {
            version: ctx.version(),
            lost_at: ctx
                .revocation_cut(key)
                .filter(|_| ctx.revocations().contains(key))
                .and_then(|c| c.lost_at()),
        }
    }
}

/// What revokes a key's newest certificate besides the held version's
/// entries for the key or the certificate: what a `revoked_here` of
/// [`states`] and [`crate::ending_keys`] says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokedHere {
    /// The held version revokes a key on the certificate's issuer chain.
    IssuerChain,
    /// The CA's own record revokes the certificate or its key (NDNCERT
    /// `REVOKE`, signed by the holder or the CA key, or the CA's operator).
    CaRecord,
}

/// What revokes `cert` besides the held version's entries for its key or
/// itself: a key of `issuer_chain` (the issuers above it) `ctx` revokes,
/// else the CA's record (`ca_record`: it revokes the certificate or its
/// key). One rule for every surface that derives the states.
pub fn revoked_here(
    ctx: &SignedTrustContext,
    issuer_chain: &[Name],
    ca_record: bool,
) -> Option<RevokedHere> {
    if issuer_chain.iter().any(|issuer| ctx.is_revoked(issuer)) {
        Some(RevokedHere::IssuerChain)
    } else if ca_record {
        Some(RevokedHere::CaRecord)
    } else {
        None
    }
}

/// The state of one key, carrying the signed instant (ms since the Unix
/// epoch) it was decided against.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum DeviceState {
    /// Its newest certificate is valid until its NotAfter `until`.
    Valid { until: u64 },
    /// Its newest certificate, valid until `until`, is in the last third of
    /// its validity, of a role the CA renews. For this device,
    /// `last_failure` is the code of a renewal failure since the newest
    /// certificate was issued.
    Renewing {
        until: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_failure: Option<String>,
    },
    /// Its newest certificate's NotAfter `at` passed; its role is not in
    /// `DataRequiresCut`, so its Data stays accepted and nothing is ended.
    Lapsed { at: u64 },
    /// Its newest certificate's NotAfter `lapsed_at` passed and its role is
    /// in `DataRequiresCut`: its Data fails closed until the root revokes it
    /// with a cut bounded at `held_before`.
    KeyToEnd { lapsed_at: u64, held_before: u64 },
    /// The CA's record revokes it (the CA no longer serves or renews its
    /// certificate), but no version does: its Data stays accepted until the
    /// root revokes it with a cut bounded at `held_before`. The record
    /// carries no instant, so `held_before` is the key's first NotBefore:
    /// the cut re-admits nothing it signed.
    CaRevoked { held_before: u64 },
    /// The CA certified the key `by` for the same device, first valid from
    /// `enrolled`; the root revokes this one with a cut bounded at
    /// `held_before`.
    Replaced {
        #[serde(with = "name_text")]
        by: Name,
        enrolled: u64,
        held_before: u64,
    },
    /// Revoked, by `by`.
    Revoked { by: RevokedBy },
}

impl DeviceState {
    /// Its place in the listing order: valid, renewing, key to end,
    /// revoked at the CA only, replaced, lapsed, revoked.
    fn rank(&self) -> u8 {
        match self {
            DeviceState::Valid { .. } => 0,
            DeviceState::Renewing { .. } => 1,
            DeviceState::KeyToEnd { .. } => 2,
            DeviceState::CaRevoked { .. } => 3,
            DeviceState::Replaced { .. } => 4,
            DeviceState::Lapsed { .. } => 5,
            DeviceState::Revoked { .. } => 6,
        }
    }
}

/// What the CA certified for one key: its newest certificate (latest
/// NotAfter) and the span of all its certificates, in ms since the Unix
/// epoch.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Certified {
    /// The newest certificate's name.
    #[serde(with = "name_text")]
    pub certificate: Name,
    /// The first NotBefore of any of its certificates.
    pub first_not_before: u64,
    /// The newest certificate's NotAfter.
    pub not_after: u64,
}

/// One key of the namespace and its state.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeviceEntry {
    #[serde(with = "name_text")]
    pub key: Name,
    /// The device name, when the key follows `/<ns>/<role>/<device>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// The role, under the same layout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Its certificates; `None` for a key known only from the held
    /// version's revocation (a device that holds not the CA's issued
    /// certificates lists the keys its context revokes by name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certified: Option<Certified>,
    pub state: DeviceState,
}

impl DeviceEntry {
    /// An entry for `key`, known only from `ctx` revoking it.
    pub fn revoked_by_context(ctx: &SignedTrustContext, key: Name) -> Self {
        let device = parse_device_key(ctx.namespace(), &key);
        DeviceEntry {
            role: device.as_ref().map(|d| d.role.as_str().to_owned()),
            device: device.map(|d| d.device),
            state: DeviceState::Revoked {
                by: RevokedBy::version(ctx, &key),
            },
            key,
            certified: None,
        }
    }
}

/// The keys of a namespace in their order, and when the next would change.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeviceStates {
    /// In listing order ([`sort`]).
    pub entries: Vec<DeviceEntry>,
    /// The earliest signed instant after `now` (ms since the Unix epoch) at
    /// which some entry's state changes: a viewer reads again then. A
    /// display hint only: every read decides from the data again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_change: Option<u64>,
}

/// Put `entries` in listing order: state (valid, renewing, key to end,
/// revoked at the CA only, replaced, lapsed, revoked), then device name,
/// then the newest first NotBefore first, then key name (a total order).
pub fn sort(entries: &mut [DeviceEntry]) {
    entries.sort_by(|a, b| {
        a.state
            .rank()
            .cmp(&b.state.rank())
            .then_with(|| a.device.cmp(&b.device))
            .then_with(|| {
                let from = |e: &DeviceEntry| e.certified.as_ref().map(|c| c.first_not_before);
                from(b).cmp(&from(a))
            })
            .then_with(|| a.key.cmp(&b.key))
    });
}

/// One key of `ctx`'s namespace among certificates `issued`: its first
/// NotBefore and newest certificate (latest NotAfter), in ms.
pub(crate) struct KeySpan<'a> {
    pub key: Name,
    pub first: u64,
    pub last: u64,
    pub newest: &'a Certificate,
}

impl KeySpan<'_> {
    fn newest_from(&self) -> u64 {
        self.newest.valid_from / NS_PER_MS
    }
}

/// Per key of `ctx`'s namespace among `issued`, its span. Never an anchor's
/// key or a key under `<ns>/CA`.
pub(crate) fn key_spans<'a>(
    ctx: &SignedTrustContext,
    issued: &'a [Certificate],
) -> Vec<KeySpan<'a>> {
    let namespace = ctx.namespace();
    let ca = namespace.clone().append("CA");
    let mut keys: Vec<KeySpan<'a>> = Vec::new();
    for cert in issued {
        let Some(key) = key_name_of(&cert.name) else {
            continue;
        };
        if !key.has_prefix(namespace)
            || key.has_prefix(&ca)
            || ctx.anchors().iter().any(|a| a.key().has_prefix(&key))
        {
            continue;
        }
        let (from, until) = (cert.valid_from / NS_PER_MS, cert.valid_until / NS_PER_MS);
        match keys.iter_mut().find(|s| s.key == key) {
            Some(span) => {
                span.first = span.first.min(from);
                let newer = (cert.valid_until, cert.valid_from, &*cert.name)
                    > (
                        span.newest.valid_until,
                        span.newest.valid_from,
                        &*span.newest.name,
                    );
                if newer {
                    span.newest = cert;
                    span.last = until;
                }
            }
            None => keys.push(KeySpan {
                key,
                first: from,
                last: until,
                newest: cert,
            }),
        }
    }
    keys
}

/// The identity of a key: its name without `KEY/<id>`.
fn identity(key: &Name) -> Name {
    let comps = key.components();
    Name::from_components(comps[..comps.len().saturating_sub(2)].iter().cloned())
}

/// What decides the states besides the spans.
struct Judge<'a> {
    ctx: &'a SignedTrustContext,
    revoked_here: &'a dyn Fn(&Certificate) -> Option<RevokedHere>,
    roles: &'a RolePolicy,
}

impl Judge<'_> {
    /// The state of `span` at `now`, among `spans` (the namespace's keys).
    fn decide(&self, span: &KeySpan<'_>, spans: &[KeySpan<'_>], now: u64) -> DeviceState {
        if self.ctx.is_revoked(&span.key) || self.ctx.is_revoked(&span.newest.name) {
            return DeviceState::Revoked {
                by: RevokedBy::version(self.ctx, &span.key),
            };
        }
        match (self.revoked_here)(span.newest) {
            Some(RevokedHere::IssuerChain) => {
                return DeviceState::Revoked {
                    by: RevokedBy::version(self.ctx, &span.key),
                };
            }
            Some(RevokedHere::CaRecord) => {
                return DeviceState::CaRevoked {
                    held_before: span.first,
                };
            }
            None => {}
        }
        // The next key of the same identity the CA certified after this
        // one, once valid; a key the held version revokes replaces nothing.
        let replaced = spans
            .iter()
            .filter(|o| {
                o.key != span.key
                    && identity(&o.key) == identity(&span.key)
                    && o.first > span.first
                    && o.first <= now
                    && !self.ctx.is_revoked(&o.key)
            })
            .min_by_key(|o| (o.first, o.key.clone()));
        let lapsed = span.last < now;
        let to_end = lapsed && self.ctx.requires_cut_for(&span.key);
        match replaced {
            // Replaced and lapsed: whichever ended its authority first.
            Some(by) if !to_end || by.first < span.last => {
                return DeviceState::Replaced {
                    by: by.key.clone(),
                    enrolled: by.first,
                    held_before: by.first,
                };
            }
            _ => {}
        }
        if lapsed {
            return if to_end {
                DeviceState::KeyToEnd {
                    lapsed_at: span.last,
                    held_before: span.last,
                }
            } else {
                DeviceState::Lapsed { at: span.last }
            };
        }
        if span.newest_from() <= now
            && self.renewable(&span.key)
            && now >= window_start(span.newest_from(), span.last)
        {
            return DeviceState::Renewing {
                until: span.last,
                last_failure: None,
            };
        }
        DeviceState::Valid { until: span.last }
    }

    fn renewable(&self, key: &Name) -> bool {
        parse_device_key(self.ctx.namespace(), key)
            .is_some_and(|d| self.roles.terms(d.role).renewable)
    }

    /// The signed instants after `now` at which `span`'s state may change:
    /// a later key's first NotBefore, the first ms past its NotAfter, the
    /// start of its renewal window.
    fn instants(&self, span: &KeySpan<'_>, spans: &[KeySpan<'_>], now: u64) -> Vec<u64> {
        let mut at: Vec<u64> = spans
            .iter()
            .filter(|o| o.key != span.key && identity(&o.key) == identity(&span.key))
            .map(|o| o.first)
            .collect();
        at.push(span.last.saturating_add(1));
        at.push(span.newest_from());
        at.push(window_start(span.newest_from(), span.last));
        at.retain(|t| *t > now);
        at.sort_unstable();
        at.dedup();
        at
    }
}

/// Where a certificate valid from `from` until `until` (ms) enters the last
/// third of its validity.
fn window_start(from: u64, until: u64) -> u64 {
    until - until.saturating_sub(from) / 3
}

/// The state of every key of `ctx`'s namespace the certificates `issued`
/// certify, at `now` (ms since the Unix epoch), in listing order ([`sort`]),
/// with the next instant one changes.
///
/// `revoked_here` says what else revokes a key's newest certificate besides
/// the held version's entries for the key or the certificate (checked
/// first): a revoked issuer on its chain, or the CA's record (built with
/// [`revoked_here`]). `roles` says which roles the CA renews. Never an
/// anchor's key or a key under `<ns>/CA`.
pub fn states(
    ctx: &SignedTrustContext,
    issued: &[Certificate],
    revoked_here: &dyn Fn(&Certificate) -> Option<RevokedHere>,
    roles: &RolePolicy,
    now: u64,
) -> DeviceStates {
    let spans = key_spans(ctx, issued);
    let judge = Judge {
        ctx,
        revoked_here,
        roles,
    };
    let namespace = ctx.namespace();
    let mut next_change: Option<u64> = None;
    let mut entries: Vec<DeviceEntry> = spans
        .iter()
        .map(|span| {
            let state = judge.decide(span, &spans, now);
            if let Some(t) = judge
                .instants(span, &spans, now)
                .into_iter()
                .find(|t| judge.decide(span, &spans, *t) != state)
            {
                next_change = Some(next_change.map_or(t, |n| n.min(t)));
            }
            let device = parse_device_key(namespace, &span.key);
            DeviceEntry {
                key: span.key.clone(),
                role: device.as_ref().map(|d| d.role.as_str().to_owned()),
                device: device.map(|d| d.device),
                certified: Some(Certified {
                    certificate: (*span.newest.name).clone(),
                    first_not_before: span.first,
                    not_after: span.last,
                }),
                state,
            }
        })
        .collect();
    sort(&mut entries);
    DeviceStates {
        entries,
        next_change,
    }
}

/// A [`Name`] as its URI text in JSON (`#[serde(with = "name_text")]`).
pub mod name_text {
    use ndn_packet::Name;

    pub fn serialize<S: serde::Serializer>(name: &Name, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(name)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Name, D::Error> {
        let text = <String as serde::Deserialize>::deserialize(d)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::ending::{Ending, EndingKey, ending_keys};

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    /// Certificate `v` of `key` valid from `from` until `until` (ms).
    fn cert_v(key: &str, v: u8, from: u64, until: u64) -> Certificate {
        Certificate {
            name: Arc::new(n(&format!("{key}/NDNCERT/%0{v}"))),
            public_key: bytes::Bytes::new(),
            valid_from: from * NS_PER_MS,
            valid_until: until * NS_PER_MS,
            issuer: Some(Arc::new(n("/home/bob/CA/KEY/ca"))),
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        }
    }

    fn cert(key: &str, from: u64, until: u64) -> Certificate {
        cert_v(key, 1, from, until)
    }

    /// `/home/bob` listing guest in DataRequiresCut.
    fn ctx() -> SignedTrustContext {
        SignedTrustContext::hierarchical(n("/home/bob")).with_data_requires_cut("guest")
    }

    /// Every role but guest renewable.
    fn roles() -> RolePolicy {
        RolePolicy::new(n("/home/bob"))
    }

    fn none(_: &Certificate) -> Option<RevokedHere> {
        None
    }

    fn state_of<'a>(states: &'a DeviceStates, key: &str) -> &'a DeviceState {
        &states
            .entries
            .iter()
            .find(|e| e.key == n(key))
            .unwrap_or_else(|| panic!("{key} listed"))
            .state
    }

    #[test]
    fn each_state_is_decided_by_its_named_record() {
        let now = 1_000;
        let lost = cert("/home/bob/member/lost/KEY/l", 100, 5_000);
        let issued = [
            cert("/home/bob/member/tv/KEY/t", 100, 5_000),
            cert("/home/bob/member/phone/KEY/p", 100, 1_300),
            cert("/home/bob/guest/ann/KEY/a", 100, 500),
            cert("/home/bob/member/old/KEY/o", 100, 500),
            cert("/home/bob/node/vps/KEY/a", 100, 5_000),
            cert("/home/bob/node/vps/KEY/b", 300, 5_000),
            cert("/home/bob/admin/desk/KEY/d", 100, 5_000),
            lost.clone(),
        ];
        let held = ctx()
            .with_version(3)
            .with_revocation(n("/home/bob/admin/desk/KEY/d"));
        let ca_record = |c: &Certificate| (c.name == lost.name).then_some(RevokedHere::CaRecord);
        let got = states(&held, &issued, &ca_record, &roles(), now);
        let table: [(&str, DeviceState); 8] = [
            // The newest certificate's NotAfter, now inside it.
            (
                "/home/bob/member/tv/KEY/t",
                DeviceState::Valid { until: 5_000 },
            ),
            // The last third of its validity, a renewable role.
            (
                "/home/bob/member/phone/KEY/p",
                DeviceState::Renewing {
                    until: 1_300,
                    last_failure: None,
                },
            ),
            // NotAfter passed, role in DataRequiresCut.
            (
                "/home/bob/guest/ann/KEY/a",
                DeviceState::KeyToEnd {
                    lapsed_at: 500,
                    held_before: 500,
                },
            ),
            // NotAfter passed, role not listed.
            (
                "/home/bob/member/old/KEY/o",
                DeviceState::Lapsed { at: 500 },
            ),
            // A newer key of the same device, its NotBefore come.
            (
                "/home/bob/node/vps/KEY/a",
                DeviceState::Replaced {
                    by: n("/home/bob/node/vps/KEY/b"),
                    enrolled: 300,
                    held_before: 300,
                },
            ),
            (
                "/home/bob/node/vps/KEY/b",
                DeviceState::Valid { until: 5_000 },
            ),
            // The held version's Revocation entry.
            (
                "/home/bob/admin/desk/KEY/d",
                DeviceState::Revoked {
                    by: RevokedBy::Version {
                        version: 3,
                        lost_at: None,
                    },
                },
            ),
            // The CA's record alone: its Data is still accepted, so it is
            // to end, its cut bounded at its first NotBefore.
            (
                "/home/bob/member/lost/KEY/l",
                DeviceState::CaRevoked { held_before: 100 },
            ),
        ];
        assert_eq!(got.entries.len(), table.len());
        for (key, want) in &table {
            assert_eq!(state_of(&got, key), want, "{key}");
        }
        let json = serde_json::to_value(state_of(&got, "/home/bob/guest/ann/KEY/a")).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"state": "key-to-end", "lapsed_at": 500, "held_before": 500})
        );
        let back: DeviceStates =
            serde_json::from_str(&serde_json::to_string(&got).unwrap()).unwrap();
        assert_eq!(back, got);
    }

    #[test]
    fn revoked_wins_over_lapsed_and_replaced() {
        let issued = [
            cert("/home/bob/guest/ann/KEY/a", 100, 500),
            cert("/home/bob/guest/ann/KEY/b", 300, 5_000),
        ];
        let held = ctx()
            .with_version(2)
            .with_revocation(n("/home/bob/guest/ann/KEY/a"));
        let got = states(&held, &issued, &none, &roles(), 1_000);
        assert_eq!(
            state_of(&got, "/home/bob/guest/ann/KEY/a"),
            &DeviceState::Revoked {
                by: RevokedBy::Version {
                    version: 2,
                    lost_at: None,
                }
            }
        );
        // The CA's record wins over lapsed and replaced; an issuer revoked
        // by the version over the CA's record.
        let ca = |_: &Certificate| Some(RevokedHere::CaRecord);
        let got = states(&ctx(), &issued, &ca, &roles(), 1_000);
        assert_eq!(
            state_of(&got, "/home/bob/guest/ann/KEY/a"),
            &DeviceState::CaRevoked { held_before: 100 }
        );
        assert_eq!(
            revoked_here(&held, &[n("/home/bob/guest/ann/KEY/a")], true),
            Some(RevokedHere::IssuerChain)
        );
        assert_eq!(
            revoked_here(&held, &[n("/home/bob/CA/KEY/ca")], true),
            Some(RevokedHere::CaRecord)
        );
        assert_eq!(
            revoked_here(&held, &[n("/home/bob/CA/KEY/ca")], false),
            None
        );
    }

    /// A key the CA's record alone revokes is not shown as removed while
    /// its Data is accepted: the devices list and `ending_keys` both list
    /// it to end, whatever else its certificates say.
    #[test]
    fn a_ca_record_alone_is_to_end_in_both_lists() {
        let lost = "/home/bob/member/lost/KEY/l";
        for (from, until, now) in [(100, 5_000, 1_000), (100, 500, 1_000)] {
            let issued = [cert(lost, from, until)];
            let ca = |_: &Certificate| Some(RevokedHere::CaRecord);
            let got = states(&ctx(), &issued, &ca, &roles(), now);
            assert_eq!(
                state_of(&got, lost),
                &DeviceState::CaRevoked { held_before: from }
            );
            assert_eq!(
                ending_keys(&ctx(), &issued, &ca, now),
                [EndingKey {
                    key: n(lost),
                    why: Ending::CaRevoked,
                    held_before: from,
                }]
            );
        }
    }

    #[test]
    fn a_renewal_keeps_one_entry_per_key() {
        let key = "/home/bob/member/phone/KEY/p";
        let issued = [cert_v(key, 1, 100, 1_300), cert_v(key, 2, 900, 3_000)];
        let got = states(&ctx(), &issued, &none, &roles(), 1_000);
        assert_eq!(got.entries.len(), 1);
        let entry = &got.entries[0];
        assert_eq!(
            entry.certified,
            Some(Certified {
                certificate: (*issued[1].name).clone(),
                first_not_before: 100,
                not_after: 3_000,
            })
        );
        assert_eq!(entry.state, DeviceState::Valid { until: 3_000 });
        assert_eq!(entry.device.as_deref(), Some("phone"));
        assert_eq!(entry.role.as_deref(), Some("member"));
    }

    #[test]
    fn a_replacement_dated_later_is_not_yet_replaced() {
        let issued = [
            cert("/home/bob/member/tv/KEY/a", 100, 9_000),
            cert("/home/bob/member/tv/KEY/b", 2_000, 9_000),
        ];
        let before = states(&ctx(), &issued, &none, &roles(), 1_000);
        assert_eq!(
            state_of(&before, "/home/bob/member/tv/KEY/a"),
            &DeviceState::Valid { until: 9_000 }
        );
        assert_eq!(before.next_change, Some(2_000));
        let after = states(&ctx(), &issued, &none, &roles(), 2_000);
        assert_eq!(
            state_of(&after, "/home/bob/member/tv/KEY/a"),
            &DeviceState::Replaced {
                by: n("/home/bob/member/tv/KEY/b"),
                enrolled: 2_000,
                held_before: 2_000,
            }
        );
    }

    #[test]
    fn lapsed_with_role_unlisted_is_lapsed_not_key_to_end() {
        let issued = [cert("/home/bob/member/tv/KEY/t", 100, 500)];
        let got = states(&ctx(), &issued, &none, &roles(), 1_000);
        assert_eq!(got.entries[0].state, DeviceState::Lapsed { at: 500 });
        assert_eq!(got.next_change, None);
        assert!(ending_keys(&ctx(), &issued, &none, 1_000).is_empty());
    }

    /// `ending_keys` as it was before the states, plus the CA's record:
    /// the reference the filter must equal.
    fn reference_ending_keys(
        ctx: &SignedTrustContext,
        issued: &[Certificate],
        revoked_here: &dyn Fn(&Certificate) -> Option<RevokedHere>,
        now: u64,
    ) -> Vec<EndingKey> {
        let spans: Vec<KeySpan<'_>> = key_spans(ctx, issued)
            .into_iter()
            .filter(|s| !ctx.is_revoked(&s.key) && !ctx.is_revoked(&s.newest.name))
            .collect();
        let keys: Vec<(Name, u64, u64)> = spans
            .iter()
            .map(|s| (s.key.clone(), s.first, s.last))
            .collect();
        let mut ending = Vec::new();
        for (span, (key, first, last)) in spans.iter().zip(&keys) {
            match revoked_here(span.newest) {
                Some(RevokedHere::IssuerChain) => continue,
                Some(RevokedHere::CaRecord) => {
                    ending.push(EndingKey {
                        key: key.clone(),
                        why: Ending::CaRevoked,
                        held_before: *first,
                    });
                    continue;
                }
                None => {}
            }
            let lapsed = (ctx.requires_cut_for(key) && *last < now)
                .then_some(Ending::Lapsed { not_after: *last });
            let replaced = keys
                .iter()
                .filter(|(o, from, _)| {
                    o != key && identity(o) == identity(key) && from > first && *from <= now
                })
                .min_by_key(|(o, from, _)| (*from, o.clone()))
                .map(|(by, from, _)| Ending::Replaced {
                    by: by.clone(),
                    enrolled: *from,
                });
            let at = |e: &Ending| match e {
                Ending::Lapsed { not_after } => *not_after,
                Ending::Replaced { enrolled, .. } => *enrolled,
                Ending::CaRevoked => *first,
            };
            let why = match (lapsed, replaced) {
                (Some(l), Some(r)) => Some(if at(&r) < at(&l) { r } else { l }),
                (l, r) => l.or(r),
            };
            if let Some(why) = why {
                ending.push(EndingKey {
                    key: key.clone(),
                    held_before: at(&why),
                    why,
                });
            }
        }
        ending.sort_by(|a, b| a.key.cmp(&b.key));
        ending
    }

    /// A small deterministic generator (no dependency).
    struct Lcg(u64);

    impl Lcg {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % n
        }
    }

    #[test]
    fn ending_keys_equals_the_states_filter() {
        let mut rng = Lcg(7);
        let roles_ = ["admin", "member", "node", "guest"];
        for _ in 0..500 {
            let mut held = SignedTrustContext::hierarchical(n("/home/bob"));
            for role in roles_ {
                if rng.below(2) == 0 {
                    held = held.with_data_requires_cut(role);
                }
            }
            let mut issued = Vec::new();
            let mut keys = Vec::new();
            for _ in 0..rng.below(8) {
                let key = format!(
                    "/home/bob/{}/d{}/KEY/k{}",
                    roles_[rng.below(4) as usize],
                    rng.below(3),
                    rng.below(3)
                );
                let from = rng.below(2_000);
                let until = from + 1 + rng.below(2_000);
                issued.push(cert_v(&key, rng.below(9) as u8, from, until));
                keys.push(key);
            }
            for key in &keys {
                if rng.below(6) == 0 {
                    held = held.with_revocation(n(key));
                }
            }
            // The CA's record and revoked issuers, per certificate.
            let mut ca_record = Vec::new();
            let mut chain = Vec::new();
            for cert in &issued {
                match rng.below(8) {
                    0 => ca_record.push(cert.name.clone()),
                    1 => chain.push(cert.name.clone()),
                    _ => {}
                }
            }
            let revoked_here = |c: &Certificate| {
                if chain.contains(&c.name) {
                    Some(RevokedHere::IssuerChain)
                } else if ca_record.contains(&c.name) {
                    Some(RevokedHere::CaRecord)
                } else {
                    None
                }
            };
            let now = rng.below(4_000);
            let filtered: Vec<EndingKey> = {
                let mut f: Vec<EndingKey> = states(&held, &issued, &revoked_here, &roles(), now)
                    .entries
                    .into_iter()
                    .filter_map(|e| match e.state {
                        DeviceState::CaRevoked { held_before } => Some(EndingKey {
                            key: e.key,
                            why: Ending::CaRevoked,
                            held_before,
                        }),
                        DeviceState::KeyToEnd {
                            lapsed_at,
                            held_before,
                        } => Some(EndingKey {
                            key: e.key,
                            why: Ending::Lapsed {
                                not_after: lapsed_at,
                            },
                            held_before,
                        }),
                        DeviceState::Replaced {
                            by,
                            enrolled,
                            held_before,
                        } => Some(EndingKey {
                            key: e.key,
                            why: Ending::Replaced { by, enrolled },
                            held_before,
                        }),
                        _ => None,
                    })
                    .collect();
                f.sort_by(|a, b| a.key.cmp(&b.key));
                f
            };
            let ending = ending_keys(&held, &issued, &revoked_here, now);
            assert_eq!(ending, filtered, "issued {issued:?} at {now}");
            assert_eq!(
                ending,
                reference_ending_keys(&held, &issued, &revoked_here, now)
            );
        }
    }

    #[test]
    fn next_change_is_the_earliest_signed_instant_after_now() {
        let issued = [
            // Renewal window from 3367, lapses (unlisted role) past 5000.
            cert("/home/bob/member/tv/KEY/t", 100, 5_000),
            // Replaced at 2000 by b, whose window starts at 6667, lapses past 9000.
            cert("/home/bob/member/phone/KEY/a", 100, 9_000),
            cert("/home/bob/member/phone/KEY/b", 2_000, 9_000),
            // Not renewable, key to end past 1500.
            cert("/home/bob/guest/ann/KEY/a", 100, 1_500),
        ];
        let mut now = 1_000;
        let mut seen = Vec::new();
        while let Some(next) = states(&ctx(), &issued, &none, &roles(), now).next_change {
            assert!(next > now);
            seen.push(next);
            now = next;
        }
        assert_eq!(seen, [1_501, 2_000, 3_367, 5_001, 6_667, 9_001]);
        // Each is where a state changes: one ms earlier the states are those of `now`.
        let at = |t| states(&ctx(), &issued, &none, &roles(), t).entries;
        for t in seen {
            assert_ne!(at(t - 1), at(t), "{t}");
        }
        // Revoked keys change no more.
        let all = issued
            .iter()
            .fold(ctx(), |c, i| c.with_revocation(i.key_name()));
        assert_eq!(
            states(&all, &issued, &none, &roles(), 1_000).next_change,
            None
        );
    }

    #[test]
    fn order_is_total_and_stable() {
        let issued = vec![
            cert("/home/bob/admin/zed/KEY/z", 100, 5_000),
            cert("/home/bob/member/amy/KEY/a", 100, 5_000),
            // Same device name, other role: the newer first NotBefore first.
            cert("/home/bob/node/amy/KEY/n", 200, 5_000),
            cert("/home/bob/member/old/KEY/o", 100, 500),
            cert("/home/bob/guest/ann/KEY/a", 100, 500),
            cert("/home/bob/member/ph/KEY/a", 100, 5_000),
            cert("/home/bob/member/ph/KEY/b", 300, 5_000),
            cert("/home/bob/member/rv/KEY/r", 100, 5_000),
            cert("/home/bob/member/due/KEY/d", 100, 1_100),
        ];
        let held = ctx().with_revocation(n("/home/bob/member/rv/KEY/r"));
        let want: Vec<Name> = [
            "/home/bob/node/amy/KEY/n",
            "/home/bob/member/amy/KEY/a",
            "/home/bob/member/ph/KEY/b",
            "/home/bob/admin/zed/KEY/z",
            "/home/bob/member/due/KEY/d",
            "/home/bob/guest/ann/KEY/a",
            "/home/bob/member/ph/KEY/a",
            "/home/bob/member/old/KEY/o",
            "/home/bob/member/rv/KEY/r",
        ]
        .into_iter()
        .map(n)
        .collect();
        let mut rng = Lcg(11);
        let mut shuffled = issued.clone();
        for _ in 0..50 {
            for i in (1..shuffled.len()).rev() {
                shuffled.swap(i, rng.below(i as u64 + 1) as usize);
            }
            let got = states(&held, &shuffled, &none, &roles(), 1_000);
            let keys: Vec<Name> = got.entries.iter().map(|e| e.key.clone()).collect();
            assert_eq!(keys, want);
            assert_eq!(got, states(&held, &issued, &none, &roles(), 1_000));
        }
    }
}
