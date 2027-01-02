use smallvec::SmallVec;
use std::sync::Arc;
use tracing::trace;

use crate::observability::targets as t;
use crate::pipeline::{Action, DecodedPacket, DownstreamInterest, DropReason, PacketContext};
use crate::stages::decode::PrivateAnswerTag;
use ndn_store::{
    DeadNonceList, InRecord, NameHashes, NonceFingerprint, PersistentState, Pit, PitEntry,
    PitKeyDiscriminator, PitToken, deadline_after_ms,
};
use ndn_transport::FaceId;
use tracing::{debug, warn};

#[cfg(not(target_arch = "wasm32"))]
use ndn_security::{InterestValidationOutcome, Validator};
use ndn_security::{ReplayCheck, ReplayGuard};

/// Upper bound on `max_lifetime_secs` from a `SubscriptionRequest`. 1 hour
/// matches the typical NDN FreshnessPeriod default and ndn-cxx's PIT reaper.
pub const MAX_PERSISTENT_LIFETIME_SECS: u32 = ndn_packet::MAX_PERSISTENT_LIFETIME_SECS;

/// The longest InterestLifetime this forwarder honours: a longer one (up to
/// what the TLV can carry) is clamped to it, so one Interest can hold a PIT
/// entry — and keep the match stage hashing Data for a full name — for an
/// hour at most.
pub const MAX_INTEREST_LIFETIME: std::time::Duration = std::time::Duration::from_secs(3600);

/// Tag on an Interest from a new local downstream of an entry already asked
/// of faces that answer their own Interests (`AskAnswerers`): it does not
/// join that pending Interest at those faces. The strategy sends it to
/// `answerers` (and any such face it chooses), each with its own answer
/// token, even where the face holds an out-record of the entry. Within the
/// entry's retransmission-suppression window (`retransmission` false) that
/// is all it sends: every other upstream's pending Interest serves it, as
/// aggregation does. Past the window it is also forwarded as the entry's
/// retransmission.
pub struct OwnAskTag {
    pub answerers: SmallVec<[FaceId; 4]>,
    pub retransmission: bool,
}

/// Tag on an Interest from a new local downstream of an entry nothing was
/// sent upstream for yet (another Interest's strategy pass may be running).
/// The strategy forwards it as with [`OwnAskTag`] when a nexthop answers its
/// own Interests: whatever the other pass sends there brings that Interest's
/// private answer, not this one's.
pub struct NewLocalDownstreamTag;

/// Tag on a fresh-nonce Interest whose decremented `HopLimit` strictly exceeds
/// `PitEntry::last_relayed_hop_limit` (`NDR-MAC-011`).
#[derive(Clone, Copy, Debug)]
pub struct HopLimitEscalatedTag;

/// Tag on an Interest that asks what others have
/// ([`ForwarderEngine::set_asks_past`](crate::ForwarderEngine::set_asks_past)): not the Content
/// Store, nor the face named.
#[derive(Clone, Copy)]
pub(crate) struct AsksPastTag(pub(crate) Option<FaceId>);

/// The face the Interest `tags` belong to is asked past.
pub(crate) fn asked_past(tags: &ndn_transport::AnyMap) -> Option<FaceId> {
    tags.get::<AsksPastTag>().and_then(|t| t.0)
}

/// Checks the PIT for a pending Interest:
/// - duplicate nonce → `Drop(LoopDetected)`
/// - same-name entry → aggregate as new in-record, `Drop(Suppressed)`
/// - valid `SubscriptionRequest` sub-TLV → install `PersistentState`
/// - else → create a new entry, set `ctx.pit_token`, continue
pub struct PitCheckStage {
    pub pit: Arc<Pit>,
    /// Needed to read the ingress face's link type: a duplicate nonce means
    /// something different on a point-to-point link than on a multi-access one.
    pub face_table: Arc<ndn_transport::FaceTable>,
    pub dead_nonce_list: Option<Arc<DeadNonceList>>,
    #[cfg(not(target_arch = "wasm32"))]
    pub validator: Option<Arc<Validator>>,
    /// Pre-PIT replay guard. Rejects signed Interests whose `SignatureInfo`
    /// aliases a recently admitted record under the same signer key. This is
    /// the integrity floor for universal strip-at-insert: without it two
    /// replayed signed Interests would silently coalesce into one PIT entry.
    /// Wasm engines forward signed Interests too (NDNCERT, ndn-mgmt) and
    /// need the same floor.
    pub replay_guard: Option<Arc<ReplayGuard>>,
}

impl PitCheckStage {
    pub async fn process(&self, mut ctx: PacketContext) -> Action {
        let DecodedPacket::Interest(_) = &ctx.packet else {
            return Action::Continue(ctx);
        };

        if let Some(guard) = self.replay_guard.as_ref() {
            let interest = match &ctx.packet {
                DecodedPacket::Interest(i) => i.as_ref(),
                _ => unreachable!(),
            };
            if let Some(si) = interest.sig_info() {
                match guard.check(si) {
                    ReplayCheck::Replay => {
                        trace!(
                            target: t::FWD_PIT,
                            face=%ctx.face_id,
                            name=%interest.name,
                            action="replay-rejected",
                            "pit op"
                        );
                        return Action::Drop(DropReason::LoopDetected);
                    }
                    ReplayCheck::Fresh | ReplayCheck::NoAntiReplayFields => {}
                }
            }
        }

        let persistent = match self.check_persistent(&ctx).await {
            Ok(ps) => ps,
            Err(action) => return action,
        };

        let interest = match &ctx.packet {
            DecodedPacket::Interest(i) => i,
            _ => unreachable!(),
        };

        // The PIT deadline is anchored to the packet's arrival (already virtual under a
        // simulation runtime, explicit via inject_packet), not a fresh wall-clock read —
        // so expiry is deterministic. (ndn-lab slice 0b.)
        let now_ns = ctx.arrival;
        let lifetime_ms = interest
            .lifetime()
            .map(|d| d.min(MAX_INTEREST_LIFETIME).as_millis() as u64)
            .unwrap_or(4_000);

        let nonce = interest.nonce().unwrap_or(0);

        // Strip a trailing digest component (PSDC 0x02 / implicit 0x01) from the
        // PIT key ONLY for subscription-flavored Interests — those carrying a
        // `SubscriptionRequest`, whether installed persistent or degraded to
        // classical on failed validation. Their pushed Data is named at the
        // logical name and must match a params-bearing standing Interest.
        //
        // Everything else keys on the FULL name, as the NDN spec and real NFD do:
        // parameterized Interests that differ only in their PSDC — e.g. SVS sync
        // Interests `/<group>/v=2/<psdc(SV)>`, one distinct wire Interest per
        // state vector — must occupy distinct PIT entries, not multiplex into one
        // and aggregate-suppress each other (which silently breaks SVS the moment
        // a node both publishes and subscribes). The replay guard above is the
        // integrity floor for the stripped case.
        let subscription_flavored = interest
            .app_parameters()
            .and_then(ndn_packet::SubscriptionRequest::find_in)
            .is_some();
        let key_name: ndn_packet::Name = if subscription_flavored {
            strip_digest_components(&interest.name)
        } else {
            (*interest.name).clone()
        };
        let name_hash = NameHashes::full_name_hash(&key_name);
        // An Interest by full name (`<N>/sha256digest=<d>`, exact retrieval of
        // one Data) is matched by the Data's computed full name: let the
        // match stage of this engine know such an entry may be live
        // ([`Pit::note_full_name_interest`]).
        if !subscription_flavored && ends_in_implicit_digest(&key_name) {
            self.pit
                .note_full_name_interest(deadline_after_ms(now_ns, lifetime_ms));
        }
        // Persistent (SubscriptionRequest) Interests occupy a distinct PIT
        // entry from classical Interests at the same logical name.
        let past = asked_past(&ctx.tags);
        let discriminator = if persistent.is_some() {
            PitKeyDiscriminator::PersistentAttach
        } else if let Some(own) = past {
            // Joined with another's Interest at the name it would get that one's answer, and
            // the other would wait for this one's.
            self.pit
                .note_past(own.0, now_ns, deadline_after_ms(now_ns, lifetime_ms));
            PitKeyDiscriminator::Past(own.0)
        } else {
            PitKeyDiscriminator::Classical
        };
        let token =
            PitToken::from_name_hash_keyed(name_hash, interest.forwarding_hint(), discriminator);
        ctx.pit_token = Some(token);
        let in_selector = interest.selectors().clone();
        // Kept per in-record for the Interest a Nack to this downstream
        // encloses (see `InRecord::parameters`).
        let parameters = interest
            .app_parameters()
            .is_some()
            .then(|| interest.parameters_portion())
            .flatten();
        let forwarding = interest.forwarding_fields();

        if let Some(dnl) = self.dead_nonce_list.as_ref() {
            let fp = NonceFingerprint::new(name_hash, nonce);
            if dnl.contains(fp, now_ns) {
                trace!(
                    target: t::FWD_PIT,
                    face=%ctx.face_id,
                    name=%interest.name,
                    nonce,
                    action="dead-nonce-loop",
                    "pit op"
                );
                return Action::Drop(DropReason::LoopDetected);
            }
        }

        // One this node asked past a face of its own, come back by a loop: that face would
        // answer it after all.
        let came_back = |own: u64| {
            let token =
                PitToken::from_name_hash_keyed(name_hash, None, PitKeyDiscriminator::Past(own));
            let asked = self
                .pit
                .with_entry(&token, |e| e.nonces_seen.contains(&nonce));
            asked == Some(true)
        };
        if past.is_none() && self.pit.past(now_ns).into_iter().any(came_back) {
            trace!(target: t::FWD_PIT, face=%ctx.face_id, name=%interest.name, nonce, action="loop", "pit op");
            return Action::Drop(DropReason::LoopDetected);
        }

        let (is_point_to_point, ingress_local, is_adhoc_or_ndr) = self
            .face_table
            .get(ctx.face_id)
            .map(|f| {
                (
                    f.link_type() == ndn_transport::LinkType::PointToPoint,
                    f.scope() == ndn_transport::FaceScope::Local,
                    f.link_type() == ndn_transport::LinkType::AdHoc
                        || f.kind() == ndn_transport::FaceKind::Ndr,
                )
            })
            .unwrap_or((false, false, false));

        let pinned = (ctx.tags)
            .get::<crate::stages::decode::NextHopFaceId>()
            .is_some();

        enum CheckResult {
            Loop,
            Aggregated,
            Inserted,
            /// A persistent subscription re-expressed into an entry whose
            /// upstream out-record was torn down with its face (F15 B2): it must
            /// re-forward to re-establish the upstream leg, not aggregate-suppress.
            ReForward,
            /// A new local downstream of an entry already asked of the
            /// faces `answerers`, which answer their own Interests: it does
            /// not join the pending Interest there (the answer is that
            /// asker's alone). See [`OwnAskTag`].
            AskAnswerers {
                answerers: SmallVec<[FaceId; 4]>,
                retransmission: bool,
            },
            /// A new downstream on a local face while nothing went upstream
            /// yet: re-forwarded as `ReForward`, tagged so the strategy asks a
            /// token-receiving nexthop on its own (`NewLocalDownstreamTag`).
            NewLocalDownstream,
            /// Fresh-nonce Interest whose decremented `HopLimit` exceeds
            /// `entry.last_relayed_hop_limit` (`NDR-MAC-011`).
            HopLimitEscalated,
        }
        // An entry past its deadline is no entry to join.
        self.pit.lapse(&token, now_ns);
        // Atomic check-and-insert: holding the per-shard write lock across
        // lookup and insert prevents two concurrent same-name Interests on
        // the parallel pipeline path from both falling through to insert.
        let result = self.pit.with_entry_or_insert(
            token,
            |entry| {
                if entry.nonces_seen.contains(&nonce) {
                    // NFD parity (`onIncomingInterest` + `findDuplicateNonce`):
                    // on a POINT-TO-POINT link a duplicate nonce arriving from
                    // the SAME face is a RETRANSMISSION, not a loop — NFD masks
                    // off `DUPLICATE_NONCE_IN_SAME` for that link type and lets
                    // the Interest reach the strategy, which is the whole reason
                    // `RetxSuppressionExponential::decidePerUpstream` exists.
                    // A loop needs a distinct path, so it shows up as the same
                    // nonce from a DIFFERENT face; on a multi-access bearer the
                    // face is shared by many peers, so that inference does not
                    // hold and any duplicate stays a loop.
                    //
                    // Treating a retransmission as a loop is not merely a missed
                    // forward: it also sets `forward_cancelled`, tearing down a
                    // pending scheduled forward for an Interest that is still
                    // outstanding. Paired with the link layer now suppressing
                    // duplicate frames, this is belt-and-braces — a retransmitted
                    // frame should no longer reach here at all.
                    let same_face_retx = is_point_to_point
                        && entry
                            .in_records
                            .iter()
                            .any(|r| r.face_id == ctx.face_id.0 && r.nonce == nonce);
                    if !same_face_retx {
                        // Overhear-cancel (CCLF): a duplicate nonce means a neighbor
                        // is forwarding this very Interest instance. If we have a
                        // scheduled forward pending (timer election), cancel it —
                        // a peer already won. Inert for immediate-forward strategies.
                        entry.forward_cancelled = true;
                        return CheckResult::Loop;
                    }
                }
                // Before its in-record is added: whether this face is a new
                // downstream of the entry (see the no-out-record rule below).
                let new_downstream = !entry.in_records.iter().any(|r| r.face_id == ctx.face_id.0);
                let expires_at = deadline_after_ms(now_ns, lifetime_ms);
                // NS-11 (with the always-re-forward below): a persistent re-express
                // from a face REPLACES that face's prior standing in-record rather
                // than accumulating a second one — so the subscriber's credit pool
                // RESETS to the fresh budget in lockstep with the freshly-inserted
                // upstream hop. Without this, the survivor keeps its depleted pool
                // while the reaped hop re-inserts at full budget, so the pools stay
                // desynced and the flow dies at the *second* boundary (~2× budget)
                // even though the re-express re-forwarded. Same-face only — a
                // distinct subscriber (other face) keeps its own pool.
                if persistent.is_some() {
                    entry.in_records.retain(|r| r.face_id != ctx.face_id.0);
                }
                // Each aggregated persistent subscriber owns its own
                // `PersistentState` (own credit, own deadline). Mixing
                // regimes inside one entry is prevented by the discriminator.
                let record = entry.add_in_record_with_persistent(
                    ctx.face_id.0,
                    nonce,
                    expires_at,
                    ctx.lp_pit_token.clone(),
                    in_selector.clone(),
                    persistent.clone(),
                    parameters.clone(),
                );
                record.forwarding = forwarding.clone();
                record.pinned = pinned;
                // Extend entry deadline to cover the longest live in-record.
                if let Some(ref ps) = persistent
                    && ps.reap_at > entry.expires_at
                {
                    entry.expires_at = ps.reap_at;
                }
                // NS-11: a persistent (subscription-flavored) re-express is an
                // idempotent STANDING request — it must reach EVERY hop, so it
                // ALWAYS re-forwards; it must never aggregate-suppress at a
                // surviving upstream. Per-hop `data_count_remaining` pools desync
                // on a single lost Data (the hop behind the loss exhausts and reaps
                // its entry while the hop in front keeps leftover credit). The old
                // rule only re-forwarded on `upstream_lost` (face teardown, F15),
                // so a re-express AGGREGATED at the survivor — refreshing its credit
                // while the reaped hop behind stayed unreachable — and the flow died
                // permanently at ~2× the SubscriptionRequest budget. Always
                // re-forwarding both revives the reaped hop AND renews every hop's
                // budget in lockstep from the re-express's fresh `PersistentState`,
                // re-syncing the pools (which detection-based recovery cannot do).
                // Data is not amplified: a re-forward refreshes the shared
                // out-record and per-subscriber budgets; one stream still multicasts
                // down the shared PIT. Gated on the subscription flavor only —
                // classical Interests keep NFD aggregation / retx-suppression below.
                // `upstream_lost` (face teardown) is subsumed and cleared.
                // The faces a new local downstream is asked of on its own
                // (`AskAnswerers`): the entry's upstreams that answer their own
                // Interests. Local askers only: an answer is private to a local
                // face; a network downstream aggregates as in NFD, so a remote
                // sender cannot multiply an in-process producer's work by
                // varying its face.
                let answerers: SmallVec<[FaceId; 4]> = if new_downstream && ingress_local {
                    entry
                        .out_records
                        .iter()
                        .map(|o| FaceId(o.face_id))
                        .filter(|&f| {
                            self.face_table
                                .get(f)
                                .is_some_and(|face| face.receives_answer_tokens())
                        })
                        .collect()
                } else {
                    SmallVec::new()
                };
                let hop_limit_escalated = is_adhoc_or_ndr
                    && entry.hop_limit_escalations < 6
                    && interest
                        .hop_limit()
                        .zip(entry.last_relayed_hop_limit)
                        .is_some_and(|(hl, prev)| {
                            hl <= crate::stages::strategy::NdrOriginRings::HMAX && hl > prev
                        });
                if persistent.is_some() {
                    entry.upstream_lost = None;
                    CheckResult::ReForward
                } else if hop_limit_escalated {
                    entry.hop_limit_escalations += 1;
                    CheckResult::HopLimitEscalated
                } else if should_retx_reforward(entry, now_ns) {
                    // Retransmission suppression (NFD RetxSuppression, D.09):
                    // classical only — the persistent path keeps its own F15
                    // re-forward semantics (`upstream_lost`) above. A fresh-nonce
                    // classical Interest at a name already forwarded upstream is
                    // a retransmission: within the suppression window it
                    // aggregates (true duplicate); once that window since our
                    // last upstream send elapses, let it re-forward so the
                    // strategy can move to an untried upstream — driving failover
                    // past a silently-lost upstream that never Nacks. A new
                    // local downstream is also asked of the answering faces.
                    if answerers.is_empty() {
                        CheckResult::ReForward
                    } else {
                        CheckResult::AskAnswerers {
                            answerers,
                            retransmission: true,
                        }
                    }
                } else if !answerers.is_empty() {
                    // Within the window: asked of the answering faces only;
                    // every other upstream's pending Interest serves it, as
                    // aggregation does.
                    CheckResult::AskAnswerers {
                        answerers,
                        retransmission: false,
                    }
                } else if new_downstream && entry.out_records.is_empty() && !entry.forward_scheduled
                {
                    // Nothing was sent upstream yet: the Interest that made the
                    // entry is still in its strategy pass, which excludes the
                    // face IT came in on, and may end in a Nack (only nexthop
                    // = its own in-face) that releases the entry. Aggregated
                    // here, an Interest from another face would then never be
                    // forwarded, though the face the first one excluded may be
                    // its route (seen in ndn-fwd/testbed/e2e `lifecycle-push`:
                    // a relay's fetch reached a device just before the device
                    // fetched the same name through that relay; the device's
                    // fetch was lost). It gets its own strategy pass, as NFD
                    // dispatches every Interest to the strategy; the
                    // strategy's retransmission suppression sees the first's
                    // out-records once they exist. A same-face duplicate still
                    // aggregates.
                    //
                    // A local one is tagged: another pass may be sending to a
                    // face that answers its own Interests, whose answer would
                    // not be this downstream's.
                    if ingress_local {
                        CheckResult::NewLocalDownstream
                    } else {
                        CheckResult::ReForward
                    }
                } else {
                    CheckResult::Aggregated
                }
            },
            || {
                let mut entry = PitEntry::new(interest.name.clone(), now_ns, lifetime_ms);
                if let Some(ref ps) = persistent {
                    entry.expires_at = ps.reap_at;
                    // Entry-level state preserved for back-compat with callers
                    // reading `PitEntry::persistent`; per-InRecord state is
                    // authoritative.
                    entry.persistent = Some(ps.clone());
                }
                let record = entry.add_in_record_with_persistent(
                    ctx.face_id.0,
                    nonce,
                    deadline_after_ms(now_ns, lifetime_ms),
                    ctx.lp_pit_token.clone(),
                    in_selector.clone(),
                    persistent.clone(),
                    parameters.clone(),
                );
                record.forwarding = forwarding.clone();
                record.pinned = pinned;
                (entry, CheckResult::Inserted)
            },
        );

        match result {
            CheckResult::Loop => {
                trace!(target: t::FWD_PIT, face=%ctx.face_id, name=%interest.name, nonce, action="loop", "pit op");
                Action::Drop(DropReason::LoopDetected)
            }
            CheckResult::Aggregated => {
                trace!(target: t::FWD_PIT, face=%ctx.face_id, name=%interest.name, nonce, action="aggregate", "pit op");
                Action::Drop(DropReason::Suppressed)
            }
            CheckResult::Inserted => {
                trace!(target: t::FWD_PIT, face=%ctx.face_id, name=%interest.name, nonce, lifetime_ms, action="insert", "pit op");
                Action::Continue(ctx)
            }
            CheckResult::ReForward => {
                trace!(target: t::FWD_PIT, face=%ctx.face_id, name=%interest.name, nonce, action="subscription-reforward", "pit op");
                Action::Continue(ctx)
            }
            CheckResult::AskAnswerers {
                answerers,
                retransmission,
            } => {
                trace!(target: t::FWD_PIT, face=%ctx.face_id, name=%interest.name, nonce, out_faces=?answerers, retransmission, action="ask-answerers", "pit op");
                ctx.tags.insert(OwnAskTag {
                    answerers,
                    retransmission,
                });
                Action::Continue(ctx)
            }
            CheckResult::NewLocalDownstream => {
                trace!(target: t::FWD_PIT, face=%ctx.face_id, name=%interest.name, nonce, action="new-local-downstream", "pit op");
                ctx.tags.insert(NewLocalDownstreamTag);
                Action::Continue(ctx)
            }
            CheckResult::HopLimitEscalated => {
                trace!(target: t::FWD_PIT, face=%ctx.face_id, name=%interest.name, nonce, action="hop-limit-escalated", "pit op");
                ctx.tags.insert(HopLimitEscalatedTag);
                Action::Continue(ctx)
            }
        }
    }

    /// Detect and validate a `SubscriptionRequest` sub-TLV.
    /// `Ok(None)`: non-persistent fast path. `Ok(Some(ps))`: state to install.
    /// `Err(Action)`: bounds violation; caller drops with this action.
    #[cfg(not(target_arch = "wasm32"))]
    async fn check_persistent(
        &self,
        ctx: &PacketContext,
    ) -> Result<Option<PersistentState>, Action> {
        use ndn_packet::SubscriptionRequest;

        let interest = match &ctx.packet {
            DecodedPacket::Interest(i) => i.as_ref(),
            _ => return Ok(None),
        };

        let ap = match interest.app_parameters() {
            Some(ap) => ap,
            None => return Ok(None),
        };

        let sub_req = match SubscriptionRequest::find_in(ap) {
            Some(r) => r,
            None => return Ok(None),
        };

        if sub_req.version != 1
            || sub_req.max_data_count == 0
            || sub_req.max_lifetime_secs == 0
            || sub_req.max_lifetime_secs > MAX_PERSISTENT_LIFETIME_SECS
        {
            return Err(Action::Drop(DropReason::InvalidPersistentRequest));
        }

        let state = if let Some(v) = &self.validator {
            match subscription_validation(v, interest).await {
                InterestValidationOutcome::Valid => {
                    let now = ctx.arrival;
                    let reap_at = now.saturating_add(
                        (sub_req.max_lifetime_secs as u64).saturating_mul(1_000_000_000),
                    );
                    // Re-attach across face churn (F15): if this subscription
                    // carries a SubscriptionId and a budget was parked when its
                    // previous face was torn down, splice the *surviving* credit
                    // back instead of resetting to the full request.
                    let mut data_count_remaining = sub_req.max_data_count;
                    if let Some(id) = &sub_req.subscription_id
                        && let Some(orphan) = self.pit.take_orphan(id, now)
                    {
                        data_count_remaining = orphan.data_count_remaining;
                        trace!(
                            target: t::FWD_PIT,
                            action = "subscription-reattach",
                            remaining = data_count_remaining,
                            "pit op"
                        );
                    }
                    Some(PersistentState {
                        data_count_remaining,
                        reap_at,
                        subscription_id: sub_req.subscription_id.clone(),
                    })
                }
                // Invalid or Pending → degrade to classical (one-shot).
                InterestValidationOutcome::Invalid(_) | InterestValidationOutcome::Pending => None,
            }
        } else {
            None
        };

        Ok(state)
    }

    #[cfg(target_arch = "wasm32")]
    async fn check_persistent(
        &self,
        _ctx: &PacketContext,
    ) -> Result<Option<PersistentState>, Action> {
        Ok(None)
    }
}

/// The validation a persistent subscription needs: an intact request, not a
/// signer — a `DigestSha256` one (as `ndn-app` sends) is `Valid` on its digest,
/// which [`Validator::validate_interest`] never accepts (a digest names no
/// signer); any other must validate.
#[cfg(not(target_arch = "wasm32"))]
async fn subscription_validation(
    validator: &Validator,
    interest: &ndn_packet::Interest,
) -> InterestValidationOutcome {
    let digest = ndn_packet::SignatureType::DigestSha256;
    if interest.sig_info().map(|s| s.sig_type) != Some(digest) {
        return validator.validate_interest(interest).await;
    }
    let (Some(region), Some(sig_value)) = (interest.signed_region(), interest.sig_value()) else {
        return InterestValidationOutcome::Invalid(ndn_security::TrustError::InvalidSignature);
    };
    match ndn_security::verify_digest(digest, &region, sig_value) {
        Ok(ndn_security::VerifyOutcome::Valid) => InterestValidationOutcome::Valid,
        Ok(ndn_security::VerifyOutcome::Invalid) => {
            InterestValidationOutcome::Invalid(ndn_security::TrustError::InvalidSignature)
        }
        Err(e) => InterestValidationOutcome::Invalid(e),
    }
}

/// Tag on a Data that carries a `SideRoute` header and matched a PIT entry none of whose
/// out-records is the face the Data arrived on: no Interest of this forwarder went out of that
/// face, so the face is no source of a channel route (any station on a shared medium, any hop
/// that does not validate, can send a Data whose name is pending). The Data is forwarded as
/// ever; only the route is refused (`SideRefusal::NotAsked`).
#[derive(Clone, Copy, Debug)]
pub struct DataFromUnaskedFace;

/// Round-trip time (nanoseconds on the engine's runtime clock) observed from
/// the PIT out-record on the Data's arrival face, consumed by `data_pipeline`
/// after validation to update `MeasurementsTable`.
pub struct MeasuredRttTag(pub u64);

/// Whether the Interest of an entry the Data consumed went out of the face the Data came in on,
/// and the latest `sent_at` timestamp on that face for RTT measurement.
struct ArrivalAsked {
    face: u64,
    asked: bool,
    sent_at: Option<u64>,
}

impl ArrivalAsked {
    fn new(face: u64) -> Self {
        Self {
            face,
            asked: false,
            sent_at: None,
        }
    }

    fn note(&mut self, out_records: &[ndn_store::OutRecord]) {
        for r in out_records {
            if r.face_id == self.face {
                self.asked = true;
                self.sent_at = Some(self.sent_at.map_or(r.sent_at, |prev| prev.max(r.sent_at)));
            }
        }
    }

    /// Record that the Data arrived from an asked face without updating
    /// `sent_at`, so persistent subscriptions never poison RTT measurements.
    fn note_asked_only(&mut self, out_records: &[ndn_store::OutRecord]) {
        for r in out_records {
            if r.face_id == self.face {
                self.asked = true;
            }
        }
    }
}

enum PersistentMatchResult {
    /// Persistent entry: faces collected, per-subscriber counter decremented.
    Matched {
        faces: SmallVec<[FaceId; 4]>,
        lp_tokens: SmallVec<[Option<bytes::Bytes>; 4]>,
    },
    /// Entry exists but is not persistent — use classical remove-on-match.
    Classical,
}

/// Matches a Data packet against the PIT. Persistent entries decrement
/// `data_count_remaining` and survive until exhausted; classical entries
/// are removed on first match. Unsolicited Data is dropped.
pub struct PitMatchStage {
    pub pit: Arc<Pit>,
    pub dead_nonce_list: Option<Arc<DeadNonceList>>,
}

impl PitMatchStage {
    pub fn process(&self, mut ctx: PacketContext) -> Action {
        if !matches!(&ctx.packet, DecodedPacket::Data(_)) {
            return Action::Continue(ctx);
        }
        // Owned name handle so we don't hold an immutable borrow of
        // `ctx.packet` across the later mutation of `ctx.out_faces`.
        let data_name = match &ctx.packet {
            DecodedPacket::Data(d) => d.name.clone(),
            _ => unreachable!(),
        };

        // Materialize every name hash we need up front, then release the
        // borrow of `ctx.name_hashes` so the tail is free to mutate `ctx`.
        // `prefix_hashes` is the longest-first list of proper-prefix hashes
        // for the CanBePrefix walk.
        let (full_hash, prefix_hashes) = {
            let hashes = ctx
                .name_hashes
                .get_or_insert_with(|| NameHashes::compute(&data_name));
            let n = hashes.len();
            let prefixes: SmallVec<[u64; 8]> =
                (1..n).rev().map(|pl| hashes.prefix_hash(pl)).collect();
            (hashes.full_hash(), prefixes)
        };

        // PIT key is Name(+ForwardingHint); selectors live on each in-record.
        let token =
            PitToken::from_name_hash_keyed(full_hash, None, PitKeyDiscriminator::PersistentAttach);
        let token_classical =
            PitToken::from_name_hash_keyed(full_hash, None, PitKeyDiscriminator::Classical);

        // PitCheckStage strips a trailing PSDC/implicit-digest from the PIT
        // key. Data named WITH a trailing digest (NFD ControlResponse,
        // full-name Data) must still match; compute the stripped fallback.
        let stripped_token = {
            use ndn_packet::tlv_type::{IMPLICIT_SHA256, PARAMETERS_SHA256};
            let comps = data_name.components();
            let last_typ = comps.last().map(|c| c.typ);
            if (last_typ == Some(PARAMETERS_SHA256) || last_typ == Some(IMPLICIT_SHA256))
                && comps.len() > 1
            {
                let stripped =
                    ndn_packet::Name::from_components(comps[..comps.len() - 1].iter().cloned());
                let h = NameHashes::full_name_hash(&stripped);
                Some(PitToken::from_name_hash(h, None))
            } else {
                None
            }
        };

        // Interests asked past a face: any but that face's own Data answers them.
        let mut past = self.pit.past(ctx.arrival);
        past.retain(|own| *own != ctx.face_id.0);
        let past_token =
            |h, own| PitToken::from_name_hash_keyed(h, None, PitKeyDiscriminator::Past(own));

        // A private answer (answer token + marker from a token-receiving
        // face) goes to the one Interest its token names, never through the
        // lookups below (`docs/specs/answers-to-asker.md`).
        if let Some(&PrivateAnswerTag(answer)) = ctx.tags.get::<PrivateAnswerTag>() {
            let key = PitToken(answer.pit_key());
            let exact = key == token
                || key == token_classical
                || stripped_token == Some(key)
                || past.iter().any(|&own| past_token(full_hash, own) == key);
            let at_prefix = !exact
                && prefix_hashes.iter().any(|&h| {
                    [
                        PitKeyDiscriminator::PersistentAttach,
                        PitKeyDiscriminator::Classical,
                    ]
                    .into_iter()
                    .chain(past.iter().map(|&own| PitKeyDiscriminator::Past(own)))
                    .any(|d| PitToken::from_name_hash_keyed(h, None, d) == key)
                });
            let exact = exact
                || (!at_prefix
                    && match &ctx.packet {
                        DecodedPacket::Data(data) => {
                            let full = data_name
                                .as_ref()
                                .clone()
                                .append_implicit_digest(data.implicit_digest());
                            PitToken::from_name_hash_keyed(
                                NameHashes::full_name_hash(&full),
                                None,
                                PitKeyDiscriminator::Classical,
                            ) == key
                        }
                        _ => false,
                    });
            let name_match = if exact {
                Some(false)
            } else if at_prefix {
                Some(true)
            } else {
                None
            };
            return self.match_answer(ctx, key, answer.nonce(), name_match, &data_name);
        }

        // findAllDataMatches (NFD forwarder.cpp:315): one Data can satisfy
        // *several* PIT entries at once — the exact-name entry under either
        // discriminator, the PSDC/digest-stripped fallback, and any CanBePrefix
        // entry at a shorter prefix. Accumulate the union of their downstream
        // faces, deduped by face id, rather than returning on the first hit.
        let mut faces: SmallVec<[FaceId; 4]> = SmallVec::new();
        let mut tokens: SmallVec<[Option<bytes::Bytes>; 4]> = SmallVec::new();
        let mut seen: SmallVec<[u64; 8]> = SmallVec::new();
        let mut fan_out: Vec<(u64, Vec<ndn_packet::lp::TraceId>)> = Vec::new();
        let mut interests: SmallVec<[DownstreamInterest; 1]> = SmallVec::new();
        let record = ctx.record_downstream;
        // The Data's arrival is the time we stamp into the Dead-Nonce-List on consume
        // (deterministic under a virtual runtime). (ndn-lab slice 0b.)
        let arrival = ctx.arrival;
        // The face the Data arrived on, and whether an Interest was sent out of it: the source
        // of a channel route is a face that was asked.
        let mut asked = ArrivalAsked::new(ctx.face_id.0);

        // Exact-name entries: every in-record matches regardless of CanBePrefix.
        self.consume_entry(
            &token,
            false,
            &mut faces,
            &mut tokens,
            &mut seen,
            &mut fan_out,
            &mut asked,
            record.then_some(&mut interests),
            arrival,
        );
        self.consume_entry(
            &token_classical,
            false,
            &mut faces,
            &mut tokens,
            &mut seen,
            &mut fan_out,
            &mut asked,
            record.then_some(&mut interests),
            arrival,
        );
        let past_tokens = past.iter().map(|&own| past_token(full_hash, own));
        for other in stripped_token.into_iter().chain(past_tokens) {
            self.consume_entry(
                &other,
                false,
                &mut faces,
                &mut tokens,
                &mut seen,
                &mut fan_out,
                &mut asked,
                record.then_some(&mut interests),
                arrival,
            );
        }
        // Interests by full name: the Data's name plus its implicit digest
        // (SHA-256 of its wire), as NFD's findAllDataMatches matches them. The
        // digest is computed only while such an Interest may be pending.
        if self.pit.full_name_interests_may_be_pending(arrival)
            && let DecodedPacket::Data(data) = &ctx.packet
        {
            let full = data_name
                .as_ref()
                .clone()
                .append_implicit_digest(data.implicit_digest());
            let hash = NameHashes::full_name_hash(&full);
            let past_tokens = past.iter().map(|&own| past_token(hash, own));
            for full_token in
                std::iter::once(PitToken::from_name_hash(hash, None)).chain(past_tokens)
            {
                self.consume_entry(
                    &full_token,
                    false,
                    &mut faces,
                    &mut tokens,
                    &mut seen,
                    &mut fan_out,
                    &mut asked,
                    record.then_some(&mut interests),
                    arrival,
                );
            }
        }

        // CanBePrefix walk: at each shorter prefix only CanBePrefix in-records
        // participate.
        for prefix_hash in prefix_hashes {
            for disc in [
                PitKeyDiscriminator::PersistentAttach,
                PitKeyDiscriminator::Classical,
            ]
            .into_iter()
            .chain(past.iter().map(|&own| PitKeyDiscriminator::Past(own)))
            {
                let tok = PitToken::from_name_hash_keyed(prefix_hash, None, disc);
                self.consume_entry(
                    &tok,
                    true,
                    &mut faces,
                    &mut tokens,
                    &mut seen,
                    &mut fan_out,
                    &mut asked,
                    record.then_some(&mut interests),
                    arrival,
                );
            }
        }

        if !faces.is_empty() {
            if !fan_out.is_empty() {
                crate::observability::fan_out::emit_data_fan_out(fan_out, &data_name.to_string());
            }
            trace!(target: t::FWD_PIT, face=%ctx.face_id, name=%data_name, out_faces=?faces, action="satisfy", "pit op");
            if let Some(sent_at) = asked.sent_at {
                ctx.tags
                    .insert(MeasuredRttTag(arrival.saturating_sub(sent_at)));
            }
            if !asked.asked {
                ctx.tags.insert(DataFromUnaskedFace);
            }
            ctx.out_faces = faces;
            ctx.out_pit_tokens = tokens;
            ctx.out_interests = interests;
            return Action::Continue(ctx);
        }

        // No PIT entry matched. The Data is unsolicited: it is never forwarded
        // (`out_faces` stays empty). Carry it through with the `unsolicited`
        // flag set so the dispatcher can apply its `UnsolicitedDataPolicy`
        // (drop by default, or opportunistically cache on a broadcast bearer).
        trace!(target: t::FWD_PIT, face=%ctx.face_id, name=%data_name, "pit-match: unsolicited Data");
        ctx.unsolicited = true;
        Action::Continue(ctx)
    }

    /// Deliver a private answer to the in-record of entry `key` whose nonce
    /// is `nonce`, and to nothing else. `name_match` is `Some(false)` when
    /// the entry's key is the Data's own name (with or without its digest),
    /// `Some(true)` when it is a proper prefix of it (then only a CanBePrefix
    /// in-record qualifies), `None` when it is neither. Credit and reaping as
    /// in [`Self::consume_entry`]: a persistent in-record pays one credit,
    /// a classical one is consumed; the entry goes once no in-record is left.
    fn match_answer(
        &self,
        mut ctx: PacketContext,
        key: PitToken,
        nonce: u32,
        name_match: Option<bool>,
        data_name: &Arc<ndn_packet::Name>,
    ) -> Action {
        enum Outcome {
            Stale,
            NotIssued,
            Mismatch,
            Delivered(Box<InRecord>, Arc<ndn_packet::Name>),
        }
        let arrival_face = ctx.face_id.0;
        self.pit.lapse(&key, ctx.arrival);
        let (outcome, emptied) = self.pit.change_or_remove(&key, |e| {
            let Some(i) = e.in_records.iter().position(|r| r.nonce == nonce) else {
                return (Outcome::Stale, false);
            };
            if !e.out_records.iter().any(|o| o.face_id == arrival_face) {
                return (Outcome::NotIssued, false);
            }
            match name_match {
                None => return (Outcome::Mismatch, false),
                Some(true) if !e.in_records[i].selector.can_be_prefix => {
                    return (Outcome::Mismatch, false);
                }
                Some(_) => {}
            }
            let rec = match e.in_records[i].persistent.as_mut() {
                Some(ps) if ps.data_count_remaining > 1 => {
                    ps.data_count_remaining -= 1;
                    e.in_records[i].clone()
                }
                _ => e.in_records.swap_remove(i),
            };
            let delivered = Outcome::Delivered(Box::new(rec), Arc::clone(&e.name));
            (delivered, e.in_records.is_empty())
        });
        if let Some(entry) = emptied {
            insert_dead_nonces(&self.dead_nonce_list, &entry, ctx.arrival);
        }
        match outcome.unwrap_or(Outcome::Stale) {
            Outcome::Stale => {
                debug!(target: t::FWD_PIT, face=%ctx.face_id, name=%data_name, nonce,
                    "private answer dropped: the Interest its token names is no longer pending \
                     (expired, answered, or asked again with a new nonce); the asker must ask again");
                Action::Drop(DropReason::AnswerTokenStale)
            }
            Outcome::NotIssued => {
                warn!(target: t::FWD_PIT, face=%ctx.face_id, name=%data_name,
                    "Data from face {} names a PIT entry not asked of {}; a producer must echo \
                     only the PitToken of an Interest it received", ctx.face_id, ctx.face_id);
                Action::Drop(DropReason::AnswerTokenNotIssued)
            }
            Outcome::Mismatch => {
                warn!(target: t::FWD_PIT, face=%ctx.face_id, name=%data_name,
                    "private answer dropped: its Data name cannot satisfy the Interest its token \
                     names; a producer must answer an Interest with Data that matches it");
                Action::Drop(DropReason::AnswerTokenNameMismatch)
            }
            Outcome::Delivered(rec, entry_name) => {
                trace!(target: t::FWD_PIT, face=%ctx.face_id, name=%data_name, out_face=rec.face_id, action="satisfy-private", "pit op");
                crate::observability::fan_out::emit_data_fan_out(
                    [(rec.face_id, rec.trace_ids.iter().copied().collect())],
                    &data_name.to_string(),
                );
                if ctx.record_downstream {
                    record_downstream(&mut ctx.out_interests, &entry_name, &rec);
                }
                ctx.out_faces = smallvec::smallvec![FaceId(rec.face_id)];
                ctx.out_pit_tokens = smallvec::smallvec![rec.lp_pit_token];
                Action::Continue(ctx)
            }
        }
    }

    /// Consume a single PIT entry identified by `token`, appending its
    /// downstream faces + LP tokens to `faces`/`tokens` (deduped via `seen` by
    /// face id) and, when `interests` is given, each classical downstream's
    /// Interest to it. `cbp_only` restricts participation to CanBePrefix
    /// in-records — the prefix-walk case — so exact-match subscribers at a
    /// shorter prefix are left untouched. Handles per-subscriber
    /// persistent-credit decrement and entry reaping. A no-op when no entry
    /// exists at `token`.
    #[allow(clippy::too_many_arguments)]
    fn consume_entry(
        &self,
        token: &PitToken,
        cbp_only: bool,
        faces: &mut SmallVec<[FaceId; 4]>,
        tokens: &mut SmallVec<[Option<bytes::Bytes>; 4]>,
        seen: &mut SmallVec<[u64; 8]>,
        fan_out: &mut Vec<(u64, Vec<ndn_packet::lp::TraceId>)>,
        asked: &mut ArrivalAsked,
        mut interests: Option<&mut SmallVec<[DownstreamInterest; 1]>>,
        now_ns: u64,
    ) {
        // An Interest past its deadline is not answered.
        self.pit.lapse(token, now_ns);
        // Persistent-aware path: per-subscriber credit pools, survives until
        // exhausted (mirrors the classic persistent-Interest semantics).
        let (probe, exhausted) = self.pit.change_or_remove(token, |entry| {
            let any_per_record = entry
                .in_records
                .iter()
                .any(|r| r.persistent.is_some() && (!cbp_only || r.selector.can_be_prefix));
            if !any_per_record && entry.persistent.is_none() {
                return (PersistentMatchResult::Classical, false);
            }

            let mut f: SmallVec<[FaceId; 4]> = SmallVec::new();
            let mut t: SmallVec<[Option<bytes::Bytes>; 4]> = SmallVec::new();
            let mut exhausted: SmallVec<[usize; 4]> = SmallVec::new();

            for (i, r) in entry.in_records.iter_mut().enumerate() {
                if cbp_only && !r.selector.can_be_prefix {
                    continue;
                }
                if let Some(ps) = r.persistent.as_mut() {
                    if ps.data_count_remaining > 0 {
                        ps.data_count_remaining -= 1;
                        f.push(FaceId(r.face_id));
                        t.push(r.lp_pit_token.clone());
                        if ps.data_count_remaining == 0 {
                            exhausted.push(i);
                        }
                    }
                } else if entry.persistent.is_some() {
                    f.push(FaceId(r.face_id));
                    t.push(r.lp_pit_token.clone());
                }
            }

            if let Some(p) = entry.persistent.as_mut() {
                p.data_count_remaining = p.data_count_remaining.saturating_sub(1);
            }

            for &idx in exhausted.iter().rev() {
                entry.in_records.swap_remove(idx);
            }

            let no_persistent_left = !entry.in_records.iter().any(|r| r.persistent.is_some());
            let entry_level_exhausted = entry
                .persistent
                .as_ref()
                .is_some_and(|p| p.data_count_remaining == 0);
            let should_reap = if any_per_record {
                no_persistent_left
            } else {
                entry_level_exhausted
            };
            if !f.is_empty() {
                asked.note_asked_only(&entry.out_records);
            }
            let matched = PersistentMatchResult::Matched {
                faces: f,
                lp_tokens: t,
            };
            (matched, should_reap)
        });
        if let Some(entry) = exhausted {
            insert_dead_nonces(&self.dead_nonce_list, &entry, now_ns);
        }

        match probe {
            Some(PersistentMatchResult::Matched {
                faces: f,
                lp_tokens: t,
            }) => {
                for (fid, tok) in f.into_iter().zip(t) {
                    if seen.contains(&fid.0) {
                        continue;
                    }
                    seen.push(fid.0);
                    faces.push(fid);
                    tokens.push(tok);
                }
                return;
            }
            Some(PersistentMatchResult::Classical) | None => {}
        }

        // Classical remove-on-match.
        if cbp_only {
            // Prefix-walk: a Data at a longer name satisfies only the
            // CanBePrefix in-records at this prefix. Drain *those* and leave any
            // exact-match subscribers (who want Data named exactly at the
            // prefix) pending — removing the whole entry would silently starve
            // them. The entry goes with the last of them, in the same step.
            let (drained, emptied) = self.pit.change_or_remove(token, |entry| {
                let mut taken: SmallVec<[InRecord; 4]> = SmallVec::new();
                let mut i = 0;
                while i < entry.in_records.len() {
                    if entry.in_records[i].selector.can_be_prefix {
                        taken.push(entry.in_records.swap_remove(i));
                    } else {
                        i += 1;
                    }
                }
                if !taken.is_empty() {
                    asked.note(&entry.out_records);
                }
                let name = Arc::clone(&entry.name);
                ((taken, name), entry.in_records.is_empty())
            });
            if let Some(entry) = emptied {
                insert_dead_nonces(&self.dead_nonce_list, &entry, now_ns);
            }
            if let Some((taken, entry_name)) = drained {
                for r in taken {
                    if let Some(list) = interests.as_deref_mut() {
                        record_downstream(list, &entry_name, &r);
                    }
                    if seen.contains(&r.face_id) {
                        continue;
                    }
                    seen.push(r.face_id);
                    faces.push(FaceId(r.face_id));
                    tokens.push(r.lp_pit_token);
                    fan_out.push((r.face_id, r.trace_ids.into_iter().collect()));
                }
            }
            return;
        }
        // Exact match: every in-record is satisfied; remove the entry.
        if let Some((_, entry)) = self.pit.remove(token) {
            insert_dead_nonces(&self.dead_nonce_list, &entry, now_ns);
            if !entry.in_records.is_empty() {
                asked.note(&entry.out_records);
            }
            for r in entry.in_records.iter() {
                if let Some(list) = interests.as_deref_mut() {
                    record_downstream(list, &entry.name, r);
                }
                if seen.contains(&r.face_id) {
                    continue;
                }
                seen.push(r.face_id);
                faces.push(FaceId(r.face_id));
                tokens.push(r.lp_pit_token.clone());
                fan_out.push((r.face_id, r.trace_ids.iter().copied().collect()));
            }
        }
    }
}

/// Record the Interest of in-record `r` (of the entry named `name`) for a
/// refusal to its face. One Data goes once to each face, but a refusal
/// answers one pending Interest: a face whose exact and CanBePrefix
/// Interests the same Data consumed gets a refusal for each name (one per
/// face and name: a face's repeated Interest under one name needs one).
fn record_downstream(
    list: &mut SmallVec<[DownstreamInterest; 1]>,
    name: &Arc<ndn_packet::Name>,
    r: &InRecord,
) {
    let face = FaceId(r.face_id);
    if list.iter().any(|d| d.face == face && d.name == *name) {
        return;
    }
    list.push(DownstreamInterest {
        face,
        lp_pit_token: r.lp_pit_token.clone(),
        name: Arc::clone(name),
        selector: r.selector.clone(),
        nonce: r.nonce,
        parameters: r.parameters.clone(),
    });
}

pub(crate) fn insert_dead_nonces(dnl: &Option<Arc<DeadNonceList>>, entry: &PitEntry, now: u64) {
    let Some(dnl) = dnl.as_ref() else {
        return;
    };
    // Mirror the insert-key rule: persistent entries are keyed on the stripped
    // name, classical entries on the full name.
    let key_name = if entry.persistent.is_some() {
        strip_digest_components(&entry.name)
    } else {
        (*entry.name).clone()
    };
    let name_hash = NameHashes::full_name_hash(&key_name);
    for &nonce in &entry.nonces_seen {
        dnl.insert(NonceFingerprint::new(name_hash, nonce), now);
    }
}

/// Return `name` with a trailing PSDC (0x02) or implicit digest (0x01)
/// component removed. Stripping is symmetric on insert and match; ndn-rs
/// deliberately does not multiplex PIT entries by wire-level digest
/// components.
fn strip_digest_components(name: &ndn_packet::Name) -> ndn_packet::Name {
    use ndn_packet::tlv_type::{IMPLICIT_SHA256, PARAMETERS_SHA256};
    let comps = name.components();
    let last_typ = comps.last().map(|c| c.typ);
    if last_typ == Some(PARAMETERS_SHA256) || last_typ == Some(IMPLICIT_SHA256) {
        ndn_packet::Name::from_components(comps[..comps.len() - 1].iter().cloned())
    } else {
        name.clone()
    }
}

/// Whether `name` ends in an ImplicitSha256DigestComponent (0x01).
fn ends_in_implicit_digest(name: &ndn_packet::Name) -> bool {
    name.components()
        .last()
        .is_some_and(|c| c.typ == ndn_packet::tlv_type::IMPLICIT_SHA256)
}

/// Minimum gap between forwarding the same Interest upstream again on a
/// retransmission (NFD `RetxSuppressionExponential` initial interval, 10 ms).
/// A retransmission arriving sooner is a true duplicate and aggregates;
/// later, it is re-forwarded so the strategy can fail over to an untried
/// upstream. Consumer retransmit timers are far longer (≥ hundreds of ms),
/// so a genuine retransmission always clears this and a packet burst does not.
const RETX_SUPPRESS_NS: u64 = 10_000_000;

/// Whether a fresh-nonce Interest aggregating onto an existing entry should
/// be re-forwarded: if the entry was already forwarded upstream and the
/// suppression window since the most recent upstream send has elapsed, or if
/// every upstream it was forwarded to is gone with its face
/// (`PitEntry::upstream_lost`): nobody is left to answer the pending one, so
/// this one waits for nothing. The forwarder has asked whoever else there was
/// by itself then (`dispatcher::again`); this is for who came after. An entry
/// not forwarded yet aggregates.
fn should_retx_reforward(entry: &PitEntry, now_ns: u64) -> bool {
    let last_out = entry.out_records.iter().map(|r| r.sent_at).max();
    match last_out {
        Some(sent_at) => now_ns >= sent_at.saturating_add(RETX_SUPPRESS_NS),
        None => entry.upstream_lost.is_some(),
    }
}

#[cfg(test)]
#[path = "pit_tests.rs"]
mod pit_tests;

#[cfg(test)]
mod persistent_rtt_tests {
    use super::*;
    use ndn_packet::Name;
    use ndn_packet::encode::DataBuilder;
    use ndn_store::{Pit, PitEntry, PitKeyDiscriminator, PitToken};

    #[tokio::test]
    async fn persistent_subscription_data_does_not_record_measured_rtt() {
        let pit = Arc::new(Pit::new());
        let name: Arc<Name> = Arc::new("/sub/feed".parse().unwrap());
        let token = PitToken::from_name_hash_keyed(
            NameHashes::full_name_hash(&name),
            None,
            PitKeyDiscriminator::PersistentAttach,
        );
        let ps = PersistentState {
            data_count_remaining: 5,
            reap_at: 10_000_000_000,
            subscription_id: None,
        };
        let mut entry = PitEntry::new(Arc::clone(&name), 1_000, 5_000);
        entry.persistent = Some(ps.clone());
        entry.add_in_record_with_persistent(
            10,
            0x1234,
            10_000_000_000,
            None,
            ndn_packet::Selector::default(),
            Some(ps),
            None,
        );
        entry.add_out_record(20, 0x1234, 1_000);
        pit.insert(token, entry);

        let stage = PitMatchStage {
            pit: Arc::clone(&pit),
            dead_nonce_list: None,
        };
        let wire = DataBuilder::new((*name).clone(), b"push").build();
        let data = ndn_packet::Data::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, FaceId(20), 500_000_000);
        ctx.name = Some(name);
        ctx.packet = DecodedPacket::Data(Box::new(data));

        let Action::Continue(out) = stage.process(ctx) else {
            panic!("expected persistent Data match to continue");
        };
        assert_eq!(out.out_faces.as_slice(), &[FaceId(10)]);
        assert!(
            out.tags.get::<DataFromUnaskedFace>().is_none(),
            "asked face must still be recognized as asked"
        );
        assert!(
            out.tags.get::<MeasuredRttTag>().is_none(),
            "H4: persistent subscription Data must not record MeasuredRttTag"
        );
    }
}
