use std::sync::Arc;

use tracing::{debug, trace};

use crate::observability::targets as t;
use crate::pipeline::{Action, DecodedPacket, PacketContext};
use crate::revocation_purge;
use ndn_packet::CachePolicyType;
use ndn_security::Validator;
use ndn_store::{CsAdmissionPolicy, CsMeta, ErasedContentStore, deadline_after_ms};

use crate::stages::decode::{LpCachePolicy, PrivateAnswerTag, ReadOnlyTag};

pub struct CsLookupStage {
    pub cs: Arc<dyn ErasedContentStore>,
    /// The validator whose keyring's revocations apply to cached Data: an
    /// entry stamped with an older revocation epoch than the keyring's is
    /// re-checked before it is served. `None`: no validator, so no entry
    /// carries a stamp.
    pub validator: Option<Arc<Validator>>,
}

impl CsLookupStage {
    pub async fn process(&self, mut ctx: PacketContext) -> Action {
        let interest = match &ctx.packet {
            DecodedPacket::Interest(i) => i,
            _ => return Action::Continue(ctx),
        };

        // The Serve gate lives inside the CS (`get` returns None when disabled),
        // mirroring NFD's Cs::findImpl. Freshness is judged at the Interest's
        // arrival — the runtime clock `CsInsertStage` stamps `stale_at` on — so
        // FreshnessPeriod expires in virtual time under a simulated runtime.
        if let Some(entry) = self.cs.get_erased(interest, ctx.arrival).await {
            // Data judged before the latest revoking trust-context update or
            // suspect mark or lift ([`Validator::trust_epoch`]) is checked
            // against the revocations and marks held now. One atomic load
            // while the epoch has not moved since the entry was stamped.
            if let (Some(v), Some(stamped)) = (&self.validator, entry.revocation_epoch) {
                let epoch = v.trust_epoch();
                if stamped != epoch && !revocation_purge::recheck(&*self.cs, v, &entry, epoch).await
                {
                    debug!(target: t::SECURITY, name=%entry.name, "cs lookup: cached Data's key is revoked, evicted");
                    return Action::Continue(ctx);
                }
            }
            trace!(target: t::FWD_CS, face=%ctx.face_id, name=?ctx.name, hit=true, "cs lookup");
            ctx.cs_hit = true;
            ctx.out_faces.push(ctx.face_id);
            ctx.tags.insert(entry);
            Action::Satisfy(ctx)
        } else {
            trace!(target: t::FWD_CS, face=%ctx.face_id, name=?ctx.name, hit=false, "cs lookup");
            Action::Continue(ctx)
        }
    }
}

/// Whether a CS hit for the Interest in `ctx` answers it. A hit happens with
/// a PIT entry already installed, holding this Interest's in-record: the hit
/// takes that in-record ([`ndn_store::Pit::take_in_record`]), and the entry
/// with it if no other downstream waits, or later Interests for this name
/// would aggregate onto an entry nothing will ever satisfy. When the
/// in-record is gone, a PIT match answered this Interest between the PIT
/// check and this lookup (and put the Data in the CS): the hit answers
/// nothing, and the entry at the key (another Interest's by now) is left.
pub(crate) fn take_hit_in_record(pit: &ndn_store::Pit, ctx: &PacketContext) -> bool {
    let Some(token) = ctx.pit_token else {
        return true;
    };
    match &ctx.packet {
        DecodedPacket::Interest(i) => i
            .nonce()
            .is_some_and(|nonce| pit.take_in_record(&token, ctx.face_id.0, nonce)),
        _ => false,
    }
}

pub struct CsInsertStage {
    pub cs: Arc<dyn ErasedContentStore>,
    pub admission: Arc<dyn CsAdmissionPolicy>,
    /// Admit Data that was never SUBJECT to validation (no validator
    /// configured). Default `false`, which keeps the documented fail-secure
    /// invariant: with no validator, nothing network-sourced is cached, and
    /// ndn-rs is deliberately stricter than NFD (ARCHITECTURE.md, D.12).
    ///
    /// Opting in trades that strictness for a working cache. It is the right
    /// trade only where trust is enforced above the forwarder — the miniMUAS
    /// fleet runs `[security] profile = "disabled"` precisely because NDNSF
    /// and NAC-ABE validate at the application layer — and there the coupling
    /// costs real capacity: measured 0.17% CS hit rate with 37 retained
    /// entries, against NFD's 7.33% and 12033 on the identical workload.
    ///
    /// This never admits Data a validator RAN and REJECTED, at any setting.
    pub admit_unverified: bool,
}

impl CsInsertStage {
    pub async fn process(&self, ctx: PacketContext) -> Action {
        if let DecodedPacket::Data(ref data) = ctx.packet {
            // The Admit gate lives inside the CS (`insert` is a no-op when
            // disabled), mirroring NFD's Cs::insert.
            // Only verified Data enters the CS; unverified bytes could poison
            // downstream consumers. `ctx.verified` is set by ValidationStage
            // or by the local-face trusted-bypass in the pipeline.
            // Admit when the signature was checked and passed, or when
            // nothing was ever checked AND the operator has opted in. Data
            // that a validator ran and rejected is never admitted.
            let unvalidated_ok = ctx.validation_not_configured && self.admit_unverified;
            if !ctx.verified && !unvalidated_ok {
                trace!(target: t::FWD_CS, name=%data.name, "cs-insert: not admitted (unverified)");
                return Action::Satisfy(ctx);
            }

            // A private answer is for its asker only: never cached, with or
            // without NoCache, whatever the admission policy.
            if ctx.tags.get::<PrivateAnswerTag>().is_some() {
                trace!(target: t::FWD_CS, name=%data.name, "cs-insert: private answer, skipping");
                return Action::Satisfy(ctx);
            }
            if ctx.tags.get::<ReadOnlyTag>().is_some() {
                trace!(target: t::FWD_CS, name=%data.name, "cs-insert: a trust context nobody but a reading expected, skipping");
                return Action::Satisfy(ctx);
            }
            if ctx
                .tags
                .get::<LpCachePolicy>()
                .is_some_and(|p| matches!(p.0, CachePolicyType::NoCache))
            {
                trace!(target: t::FWD_CS, name=%data.name, "cs-insert: NoCache LP policy, skipping");
                return Action::Satisfy(ctx);
            }

            if !self.admission.should_admit(data) {
                trace!(target: t::FWD_CS, name=%data.name, "cs-insert: rejected by admission policy");
                return Action::Satisfy(ctx);
            }

            // The Data's freshness window starts at its arrival (deterministic under a
            // virtual runtime), not a fresh wall-clock read. (ndn-lab slice 0b.)
            let now_ns = ctx.arrival;

            let freshness_ms = data
                .meta_info()
                .and_then(|m| m.freshness_period)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            // No FreshnessPeriod, or a zero one, is stale at once (NFD): never fresh, which
            // is `stale_at` 0, not the instant of arrival, that a clock stepped back would
            // make fresh again until it caught up.
            let stale_at = match freshness_ms {
                0 => 0,
                ms => deadline_after_ms(now_ns, ms),
            };

            // Stamped with the revocation epoch read before validation, so
            // `CsLookupStage` re-checks it once a revoking update has moved
            // the epoch, however that update interleaved with this insert.
            let meta = CsMeta {
                stale_at,
                revocation_epoch: ctx.revocation_epoch,
            };

            self.cs
                .insert_erased(ctx.raw_bytes.clone(), data.name.clone(), meta)
                .await;
            trace!(target: t::FWD_CS, name=%data.name, freshness_ms, "cs-insert: cached");
        }
        Action::Satisfy(ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use bytes::Bytes;
    use ndn_packet::encode::{DataBuilder, InterestBuilder};
    use ndn_packet::{Data, Interest, Name, SignatureType};
    use ndn_security::{Certificate, Ed25519Signer, Signer, TrustSchema, Validator};
    use ndn_store::{AdmitAllPolicy, LruCs};
    use ndn_transport::FaceId;

    use crate::pipeline::DecodedPacket;
    use crate::stages::validation::{PendingQueueConfig, ValidationStage};

    /// Lookup time; the direct CS lookups here do not ask for MustBeFresh.
    const NOW: u64 = 1_000_000_000;

    fn make_ctx_with_freshness(name: &str, verified: bool) -> PacketContext {
        let n: Name = name.parse().unwrap();
        let wire = DataBuilder::new(n.clone(), b"x")
            .freshness(std::time::Duration::from_secs(60))
            .sign_sync(SignatureType::DigestSha256, None, |_| {
                Bytes::from_static(&[0u8; 32])
            });
        let data = Data::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, FaceId(0), 0);
        ctx.name = Some(Arc::new(n));
        ctx.packet = DecodedPacket::Data(Box::new(data));
        ctx.verified = verified;
        ctx
    }

    fn make_insert_stage() -> (CsInsertStage, Arc<LruCs>) {
        let cs = Arc::new(LruCs::new(1024 * 1024));
        let stage = CsInsertStage {
            cs: Arc::clone(&cs) as Arc<dyn ndn_store::ErasedContentStore>,
            admission: Arc::new(AdmitAllPolicy),
            admit_unverified: false,
        };
        (stage, cs)
    }

    fn interest_ctx(wire: Bytes) -> PacketContext {
        let interest = Interest::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, FaceId(7), 0);
        ctx.name = Some(Arc::clone(&interest.name));
        ctx.packet = DecodedPacket::Interest(Box::new(interest));
        ctx
    }

    #[tokio::test]
    async fn d04_cs_lookup_must_be_fresh_misses_stale_cached_data() {
        let cs = Arc::new(LruCs::new(1024 * 1024));
        let name: Arc<Name> = Arc::new("/test/d04/stale".parse().unwrap());
        cs.insert_erased(
            Bytes::from_static(b"stale-data-wire"),
            Arc::clone(&name),
            CsMeta {
                stale_at: 0,
                revocation_epoch: None,
            },
        )
        .await;

        let stage = CsLookupStage {
            cs: Arc::clone(&cs) as Arc<dyn ndn_store::ErasedContentStore>,
            validator: None,
        };
        let wire = InterestBuilder::new((*name).clone())
            .must_be_fresh()
            .build();

        let action = stage.process(interest_ctx(wire)).await;
        assert!(
            matches!(action, Action::Continue(_)),
            "stale cached Data must not satisfy MustBeFresh Interests"
        );
    }

    #[tokio::test]
    async fn d04_cs_lookup_without_must_be_fresh_hits_stale_cached_data() {
        let cs = Arc::new(LruCs::new(1024 * 1024));
        let name: Arc<Name> = Arc::new("/test/d04/stale-ok".parse().unwrap());
        cs.insert_erased(
            Bytes::from_static(b"stale-data-wire"),
            Arc::clone(&name),
            CsMeta {
                stale_at: 0,
                revocation_epoch: None,
            },
        )
        .await;

        let stage = CsLookupStage {
            cs: Arc::clone(&cs) as Arc<dyn ndn_store::ErasedContentStore>,
            validator: None,
        };
        let wire = InterestBuilder::new((*name).clone()).build();

        let action = stage.process(interest_ctx(wire)).await;
        assert!(
            matches!(action, Action::Satisfy(_)),
            "non-MustBeFresh Interests may be satisfied by stale cached Data"
        );
    }

    /// End to end through both CS stages: a Data with FreshnessPeriod 1 s that
    /// arrives at runtime time T satisfies a MustBeFresh Interest arriving at
    /// T + 999 ms and not one at T + 1 s. Both stamps are `ctx.arrival` (the
    /// runtime clock), so under a virtual runtime the cache ages in virtual
    /// time — T here is a virtual-epoch instant nowhere near the wall clock.
    #[tokio::test]
    async fn cached_data_ages_on_the_runtime_clock() {
        const T: u64 = 5_000_000_000;
        let name = ndn_packet::name!("/test/fresh/virtual");
        let wire = DataBuilder::new(name.clone(), b"x")
            .freshness(std::time::Duration::from_secs(1))
            .sign_sync(SignatureType::DigestSha256, None, |_| {
                Bytes::from_static(&[0u8; 32])
            });
        let data = Data::decode(wire.clone()).unwrap();
        let mut data_ctx = PacketContext::new(wire, FaceId(0), T);
        data_ctx.name = Some(Arc::clone(&data.name));
        data_ctx.packet = DecodedPacket::Data(Box::new(data));
        data_ctx.verified = true;

        let (insert, cs) = make_insert_stage();
        insert.process(data_ctx).await;
        let lookup = CsLookupStage {
            cs: cs as Arc<dyn ndn_store::ErasedContentStore>,
            validator: None,
        };
        let fresh_interest_at = |arrival: u64| {
            let wire = InterestBuilder::new(name.clone()).must_be_fresh().build();
            let mut ctx = interest_ctx(wire);
            ctx.arrival = arrival;
            ctx
        };

        assert!(
            matches!(
                lookup.process(fresh_interest_at(T + 999_000_000)).await,
                Action::Satisfy(_)
            ),
            "still fresh 999 ms after arrival"
        );
        assert!(
            matches!(
                lookup.process(fresh_interest_at(T + 1_000_000_000)).await,
                Action::Continue(_)
            ),
            "stale once FreshnessPeriod has elapsed on the runtime clock"
        );
    }

    /// A Data with no FreshnessPeriod, or a zero one (NFD: stale at once), satisfies no
    /// MustBeFresh Interest, whatever the clock reads when it asks: a clock stepped back
    /// after the Data arrived (a day, here) must not make it fresh again, which would
    /// have a forwarder answer for its application with a packet the application has
    /// since replaced (a summary root the data layer signs with a zero freshness so
    /// that discovery always reaches its writer).
    #[tokio::test]
    async fn data_with_no_freshness_is_never_fresh_even_if_the_clock_steps_back() {
        const T: u64 = 200_000_000_000_000;
        const DAY: u64 = 86_400_000_000_000;
        for (label, zero) in [("no FreshnessPeriod", None), ("zero", Some(0))] {
            let name = ndn_packet::name!("/test/fresh/never");
            let builder = DataBuilder::new(name.clone(), b"x");
            let builder = match zero {
                Some(ms) => builder.freshness(std::time::Duration::from_millis(ms)),
                None => builder,
            };
            let wire = builder.sign_sync(SignatureType::DigestSha256, None, |_| {
                Bytes::from_static(&[0u8; 32])
            });
            let data = Data::decode(wire.clone()).unwrap();
            let mut data_ctx = PacketContext::new(wire, FaceId(0), T);
            data_ctx.name = Some(Arc::clone(&data.name));
            data_ctx.packet = DecodedPacket::Data(Box::new(data));
            data_ctx.verified = true;
            let (insert, cs) = make_insert_stage();
            insert.process(data_ctx).await;
            let lookup = CsLookupStage {
                cs: cs as Arc<dyn ndn_store::ErasedContentStore>,
                validator: None,
            };
            for (when, arrival) in [("later", T + 1), ("after a day's step back", T - DAY)] {
                let wire = InterestBuilder::new(name.clone()).must_be_fresh().build();
                let mut ctx = interest_ctx(wire);
                ctx.arrival = arrival;
                assert!(
                    matches!(lookup.process(ctx).await, Action::Continue(_)),
                    "Data with {label} satisfies no MustBeFresh Interest, asked {when}"
                );
            }
        }
    }

    /// A validator RAN and rejected this Data, so it must not be cached.
    /// `validation_not_configured` stays false, which is what separates this
    /// from the "no validator at all" case below.
    #[tokio::test]
    async fn d12_cs_rejects_unverified_ctx() {
        let (stage, cs) = make_insert_stage();
        let ctx = make_ctx_with_freshness("/test/d12/unverified", false);
        stage.process(ctx).await;

        let name: Name = "/test/d12/unverified".parse().unwrap();
        assert!(
            cs.get_erased(&Interest::new(name), NOW).await.is_none(),
            "CS must not admit Data a validator rejected (D.12)"
        );
    }

    /// With NO validator configured the Data was never subject to validation,
    /// and the CS must still admit it -- NFD caches network Data regardless,
    /// and the consumer validates for itself.
    ///
    /// Regression guard for a measured outage: `[security] profile =
    /// "disabled"` meant no validator, which left `verified = false`, which
    /// made this stage refuse every network packet. The Content Store was
    /// silently dead -- 0.17% hit rate and 37 retained entries, against NFD's
    /// 7.33% and 12033 on the identical workload.
    #[tokio::test]
    async fn cs_still_refuses_unvalidated_data_by_default() {
        let (stage, cs) = make_insert_stage();
        let mut ctx = make_ctx_with_freshness("/test/cs/unvalidated-default", false);
        ctx.validation_not_configured = true;
        stage.process(ctx).await;

        let name: Name = "/test/cs/unvalidated-default".parse().unwrap();
        assert!(
            cs.get_erased(&Interest::new(name), NOW).await.is_none(),
            "fail-secure is the DEFAULT: no opt-in, no caching of unvalidated Data"
        );
    }

    #[tokio::test]
    async fn cs_admits_unvalidated_data_when_opted_in() {
        let (mut stage, cs) = make_insert_stage();
        stage.admit_unverified = true;
        let mut ctx = make_ctx_with_freshness("/test/cs/unvalidated-optin", false);
        ctx.validation_not_configured = true;
        stage.process(ctx).await;

        let name: Name = "/test/cs/unvalidated-optin".parse().unwrap();
        assert!(
            cs.get_erased(&Interest::new(name), NOW).await.is_some(),
            "with admit_unverified the CS caches Data no validator ever checked"
        );
    }

    /// The opt-in must NOT extend to Data a validator ran and rejected.
    #[tokio::test]
    async fn opt_in_never_admits_validator_rejected_data() {
        let (mut stage, cs) = make_insert_stage();
        stage.admit_unverified = true;
        let ctx = make_ctx_with_freshness("/test/cs/rejected", false);
        // validation_not_configured stays false: a validator ran and said no.
        stage.process(ctx).await;

        let name: Name = "/test/cs/rejected".parse().unwrap();
        assert!(
            cs.get_erased(&Interest::new(name), NOW).await.is_none(),
            "admit_unverified must never cache Data a validator rejected"
        );
    }

    #[tokio::test]
    async fn d12_cs_admits_verified_ctx() {
        let (stage, cs) = make_insert_stage();
        let ctx = make_ctx_with_freshness("/test/d12/verified", true);
        stage.process(ctx).await;

        let name: Name = "/test/d12/verified".parse().unwrap();
        assert!(
            cs.get_erased(&Interest::new(name), NOW).await.is_some(),
            "CS must admit Data with ctx.verified=true"
        );
    }

    #[tokio::test]
    async fn d12_validation_sets_verified_on_valid() {
        let seed = [0xABu8; 32];
        let key_name: Name = "/test/KEY".parse().unwrap();
        let signer = Ed25519Signer::from_seed(&seed, key_name.clone());
        let pub_key = signer.public_key_bytes();

        let validator = {
            let v = Validator::new(TrustSchema::accept_all());
            v.add_trust_anchor(Certificate {
                name: Arc::new(key_name.clone()),
                public_key: Bytes::copy_from_slice(&pub_key),
                valid_from: 0,
                valid_until: u64::MAX,
                issuer: None,
                signed_region: None,
                sig_value: None,
                sig_type: SignatureType::SignatureEd25519,
            });
            Arc::new(v)
        };
        let validation = ValidationStage::new(
            Some(validator),
            PendingQueueConfig::default(),
            ndn_runtime::default_runtime(),
        );

        let wire = DataBuilder::new(ndn_packet::name!("/test/d12/signed"), b"content")
            .freshness(std::time::Duration::from_secs(60))
            .sign_sync(SignatureType::SignatureEd25519, Some(&key_name), |region| {
                signer.sign_sync(region).unwrap()
            });
        let data = Data::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, FaceId(0), 0);
        ctx.name = Some(Arc::clone(&data.name));
        ctx.packet = DecodedPacket::Data(Box::new(data));

        let action = validation.process(ctx).await;
        let ctx = match action {
            Action::Satisfy(c) => c,
            _ => panic!("expected Satisfy, got non-Satisfy action"),
        };
        assert!(
            ctx.verified,
            "ValidationStage must set ctx.verified=true on valid sig"
        );
    }

    #[tokio::test]
    async fn d12_validation_drops_bogus_sig() {
        let seed = [0xABu8; 32];
        let key_name: Name = "/test/KEY".parse().unwrap();
        let signer = Ed25519Signer::from_seed(&seed, key_name.clone());
        let pub_key = signer.public_key_bytes();

        let validator = {
            let v = Validator::new(TrustSchema::accept_all());
            v.add_trust_anchor(Certificate {
                name: Arc::new(key_name.clone()),
                public_key: Bytes::copy_from_slice(&pub_key),
                valid_from: 0,
                valid_until: u64::MAX,
                issuer: None,
                signed_region: None,
                sig_value: None,
                sig_type: SignatureType::SignatureEd25519,
            });
            Arc::new(v)
        };
        let validation = ValidationStage::new(
            Some(validator),
            PendingQueueConfig::default(),
            ndn_runtime::default_runtime(),
        );

        let wire = DataBuilder::new(ndn_packet::name!("/test/d12/bogus"), b"content").sign_sync(
            SignatureType::SignatureEd25519,
            Some(&key_name),
            |_| Bytes::from(vec![0u8; 64]),
        );
        let data = Data::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, FaceId(0), 0);
        ctx.name = Some(Arc::clone(&data.name));
        ctx.packet = DecodedPacket::Data(Box::new(data));

        let action = validation.process(ctx).await;
        assert!(
            matches!(action, Action::Refuse(_, ndn_packet::Refusal::BadSignature)),
            "ValidationStage must refuse Data with bogus signature"
        );
    }

    /// What only a reading let in, whoever signed it, goes to who asked and no further: the
    /// content store hands it to nobody. What an adoption expects is kept.
    #[tokio::test]
    async fn what_only_a_reading_let_in_is_not_cached() {
        let ns: Name = "/home/bob".parse().unwrap();
        let root = Ed25519Signer::from_seed(&[7; 32], "/home/bob/KEY/root".parse().unwrap());
        let name: Name = "/home/bob/KEY/root/self/v=1".parse().unwrap();
        let public = root.public_key_bytes();
        let anchor =
            ndn_security::manager::encode_cert_data(&name, &public, &root, 0, u64::MAX).await;
        let anchor = Certificate::decode(&Data::decode(anchor.unwrap()).unwrap()).unwrap();
        let expected = ndn_security::anchor_fingerprint(&anchor);
        let context = ndn_security::SignedTrustContext::hierarchical(ns.clone()).with_version(1);
        assert!(context.add_anchor(anchor));
        let wire = context.sign_into_data(&root).unwrap().raw().clone();

        let validator = Arc::new(Validator::new(TrustSchema::new()));
        let validation = ValidationStage::new(
            Some(Arc::clone(&validator)),
            PendingQueueConfig::default(),
            ndn_runtime::default_runtime(),
        );
        let ttl = std::time::Duration::from_secs(30);
        let _reading = validator.expect_any_context(ns.clone(), ttl);
        for kept in [false, true] {
            let _adoption = kept.then(|| validator.expect_context(ns.clone(), expected, ttl));
            let data = Data::decode(wire.clone()).unwrap();
            let mut ctx = PacketContext::new(wire.clone(), FaceId(0), 0);
            let name = Arc::clone(&data.name);
            ctx.name = Some(Arc::clone(&name));
            ctx.packet = DecodedPacket::Data(Box::new(data));
            let Action::Satisfy(ctx) = validation.process(ctx).await else {
                panic!("the reading lets it in");
            };
            let (stage, cs) = make_insert_stage();
            assert!(matches!(stage.process(ctx).await, Action::Satisfy(_)));
            let asked = Interest::new((*name).clone());
            assert_eq!(cs.get_erased(&asked, NOW).await.is_some(), kept);
        }
    }

    /// Default-deny: with no Validator wired, `ValidationStage` must leave
    /// `ctx.verified = false` so `CsInsertStage` refuses admission. The
    /// pipeline's local-face bypass handles trusted Data separately.
    #[tokio::test]
    async fn d12_disabled_validator_does_not_verify_network_data() {
        let validation = ValidationStage::disabled();
        let (stage, cs) = make_insert_stage();

        let wire = DataBuilder::new(ndn_packet::name!("/test/d12/network-novalidator"), b"x")
            .freshness(std::time::Duration::from_secs(60))
            .sign_sync(SignatureType::DigestSha256, None, |_| {
                Bytes::from_static(&[0u8; 32])
            });
        let data = Data::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, FaceId(0), 0);
        ctx.name = Some(Arc::clone(&data.name));
        ctx.packet = DecodedPacket::Data(Box::new(data));

        let action = validation.process(ctx).await;
        let ctx = match action {
            Action::Satisfy(c) => c,
            _ => panic!("disabled validator should Satisfy"),
        };
        assert!(
            !ctx.verified,
            "no-validator + non-local face must leave ctx.verified=false (D.12)"
        );

        let action = stage.process(ctx).await;
        assert!(matches!(action, Action::Satisfy(_)));

        let name: Name = "/test/d12/network-novalidator".parse().unwrap();
        assert!(
            cs.get_erased(&Interest::new(name), NOW).await.is_none(),
            "unverified Data must NOT enter the CS (D.12 fail-secure)"
        );
    }

    /// FreshnessPeriod is the sender's: an enormous one (here `u64::MAX` ms)
    /// must not overflow the nanosecond deadline (a panic in debug, a wrapped
    /// deadline in release that made the Data stale at once). It saturates:
    /// the Data stays fresh as long as the clock can say.
    #[tokio::test]
    async fn an_enormous_freshness_period_saturates_instead_of_overflowing() {
        const T: u64 = 5_000_000_000;
        let name = ndn_packet::name!("/test/fresh/enormous");
        let wire = DataBuilder::new(name.clone(), b"x")
            .freshness(std::time::Duration::from_millis(u64::MAX))
            .sign_sync(SignatureType::DigestSha256, None, |_| {
                Bytes::from_static(&[0u8; 32])
            });
        let data = Data::decode(wire.clone()).unwrap();
        let mut data_ctx = PacketContext::new(wire, FaceId(0), T);
        data_ctx.name = Some(Arc::clone(&data.name));
        data_ctx.packet = DecodedPacket::Data(Box::new(data));
        data_ctx.verified = true;

        let (insert, cs) = make_insert_stage();
        insert.process(data_ctx).await;
        let lookup = CsLookupStage {
            cs: cs as Arc<dyn ndn_store::ErasedContentStore>,
            validator: None,
        };
        let wire = InterestBuilder::new(name).must_be_fresh().build();
        let mut ctx = interest_ctx(wire);
        ctx.arrival = T + 1_000_000_000;
        assert!(
            matches!(lookup.process(ctx).await, Action::Satisfy(_)),
            "a Data whose FreshnessPeriod exceeds the clock's range stays fresh"
        );
    }
}
