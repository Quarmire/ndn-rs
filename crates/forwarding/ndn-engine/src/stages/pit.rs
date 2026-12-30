use smallvec::SmallVec;
use std::sync::Arc;
use tracing::trace;

use crate::observability::targets as t;
use crate::pipeline::{Action, DecodedPacket, DownstreamInterest, DropReason, PacketContext};
use crate::stages::decode::{PrivateAnswerTag, SideRouteTag};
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

        let (is_point_to_point, ingress_local) = self
            .face_table
            .get(ctx.face_id)
            .map(|f| {
                (
                    f.link_type() == ndn_transport::LinkType::PointToPoint,
                    f.scope() == ndn_transport::FaceScope::Local,
                )
            })
            .unwrap_or((false, false));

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
                if persistent.is_some() {
                    entry.upstream_lost = None;
                    CheckResult::ReForward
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
                } else if new_downstream && entry.out_records.is_empty() {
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

/// Whether the Interest of an entry the Data consumed went out of the face the Data came in on.
struct ArrivalAsked {
    face: u64,
    asked: bool,
}

impl ArrivalAsked {
    fn new(face: u64) -> Self {
        Self { face, asked: false }
    }

    fn note(&mut self, out_records: &[ndn_store::OutRecord]) {
        self.asked |= out_records.iter().any(|r| r.face_id == self.face);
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
            if !asked.asked && ctx.tags.get::<SideRouteTag>().is_some() {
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
                asked.note(&entry.out_records);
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

#[cfg(test)]
fn now_ns() -> u64 {
    use web_time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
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
mod d07_tests {
    use super::*;
    use bytes::Bytes;
    use ndn_packet::Selector;
    use ndn_packet::encode::encode_data_unsigned;
    use ndn_packet::{Data, Name};
    use ndn_store::PitEntry;
    use std::str::FromStr;

    #[test]
    fn d07_pit_match_propagates_lp_token_to_out_tokens() {
        let pit = Arc::new(Pit::new());
        let name: Name = "/audit/d07".parse().unwrap();
        let name_arc = Arc::new(name.clone());

        let token = PitToken::from_interest(&name);
        let mut entry = PitEntry::new(Arc::clone(&name_arc), 0, 4000);
        let lp_token = Bytes::from_static(&[0x11, 0x22, 0x33, 0x44]);
        entry.add_in_record(7, 1, u64::MAX, Some(lp_token.clone()), Selector::default());
        pit.insert(token, entry);

        let stage = PitMatchStage {
            pit: Arc::clone(&pit),
            dead_nonce_list: None,
        };
        let data_wire = encode_data_unsigned(&name, b"payload");
        let data = Data::decode(data_wire.clone()).unwrap();
        let mut ctx = PacketContext::new(data_wire, FaceId(99), 0);
        ctx.name = Some(Arc::clone(&data.name));
        ctx.packet = DecodedPacket::Data(Box::new(data));

        let action = stage.process(ctx);
        let new_ctx = match action {
            Action::Continue(c) => c,
            _ => panic!("PitMatchStage must return Continue when an entry exists"),
        };
        assert_eq!(new_ctx.out_faces.as_slice(), &[FaceId(7)]);
        assert_eq!(new_ctx.out_pit_tokens.len(), 1);
        assert_eq!(
            new_ctx.out_pit_tokens[0].as_deref(),
            Some(lp_token.as_ref()),
        );
        let _ = Name::from_str("/").map(|_| ());
    }
}

#[cfg(test)]
mod multi_match_tests {
    use super::*;
    use ndn_packet::encode::encode_data_unsigned;
    use ndn_packet::{Data, Name, Selector};
    use ndn_store::PitEntry;

    fn run_match(stage: &PitMatchStage, data_wire: bytes::Bytes) -> Action {
        let data = Data::decode(data_wire.clone()).unwrap();
        let mut ctx = PacketContext::new(data_wire, FaceId(99), 0);
        ctx.packet = DecodedPacket::Data(Box::new(data));
        stage.process(ctx)
    }

    /// One Data satisfies BOTH an exact-name pending Interest and a CanBePrefix
    /// pending Interest at a shorter prefix (NFD findAllDataMatches). Both
    /// downstream faces must appear in `out_faces` — the pre-rewrite code
    /// returned on the first (exact) match and starved the CanBePrefix one.
    #[test]
    fn data_satisfies_exact_and_canbeprefix_entries() {
        let pit = Arc::new(Pit::new());

        let exact: Name = "/a/b/c".parse().unwrap();
        let mut e1 = PitEntry::new(Arc::new(exact.clone()), 0, 4000);
        e1.add_in_record(1, 11, u64::MAX, None, Selector::default());
        pit.insert(PitToken::from_interest(&exact), e1);

        let prefix: Name = "/a".parse().unwrap();
        let sel = Selector {
            can_be_prefix: true,
            ..Selector::default()
        };
        let mut e2 = PitEntry::new(Arc::new(prefix.clone()), 0, 4000);
        e2.add_in_record(2, 22, u64::MAX, None, sel);
        pit.insert(PitToken::from_interest(&prefix), e2);

        let stage = PitMatchStage {
            pit: Arc::clone(&pit),
            dead_nonce_list: None,
        };
        let action = run_match(&stage, encode_data_unsigned(&exact, b"x"));
        let ctx = match action {
            Action::Continue(c) => c,
            _ => panic!("Data must satisfy at least one entry"),
        };

        let mut got: Vec<u64> = ctx.out_faces.iter().map(|f| f.0).collect();
        got.sort_unstable();
        assert_eq!(
            got,
            vec![1, 2],
            "both exact and CanBePrefix downstreams must be satisfied by one Data"
        );
        assert!(!ctx.unsolicited);
        assert!(!pit.contains(&PitToken::from_interest(&exact)));
        assert!(!pit.contains(&PitToken::from_interest(&prefix)));
    }

    /// A single face that expressed both an exact and a prefix Interest gets
    /// exactly one Data copy (dedup by face id, like NFD's `pendingDownstreams`
    /// set).
    #[test]
    fn duplicate_downstream_face_deduped() {
        let pit = Arc::new(Pit::new());

        let exact: Name = "/x/y".parse().unwrap();
        let mut e1 = PitEntry::new(Arc::new(exact.clone()), 0, 4000);
        e1.add_in_record(5, 1, u64::MAX, None, Selector::default());
        pit.insert(PitToken::from_interest(&exact), e1);

        let prefix: Name = "/x".parse().unwrap();
        let sel = Selector {
            can_be_prefix: true,
            ..Selector::default()
        };
        let mut e2 = PitEntry::new(Arc::new(prefix.clone()), 0, 4000);
        e2.add_in_record(5, 2, u64::MAX, None, sel);
        pit.insert(PitToken::from_interest(&prefix), e2);

        let stage = PitMatchStage {
            pit: Arc::clone(&pit),
            dead_nonce_list: None,
        };
        let action = run_match(&stage, encode_data_unsigned(&exact, b"x"));
        let ctx = match action {
            Action::Continue(c) => c,
            _ => panic!("must satisfy"),
        };
        assert_eq!(
            ctx.out_faces.as_slice(),
            &[FaceId(5)],
            "a face that appears in two matched entries must receive one copy"
        );
    }

    /// A prefix entry holding ONLY an exact-match (non-CanBePrefix) subscriber
    /// must NOT be consumed by Data at a longer name — the prefix-walk only
    /// touches CanBePrefix in-records.
    #[test]
    fn prefix_entry_without_canbeprefix_untouched() {
        let pit = Arc::new(Pit::new());

        let prefix: Name = "/p".parse().unwrap();
        let mut e = PitEntry::new(Arc::new(prefix.clone()), 0, 4000);
        // can_be_prefix = false → wants Data named exactly /p.
        e.add_in_record(3, 1, u64::MAX, None, Selector::default());
        pit.insert(PitToken::from_interest(&prefix), e);

        let stage = PitMatchStage {
            pit: Arc::clone(&pit),
            dead_nonce_list: None,
        };
        let longer: Name = "/p/q".parse().unwrap();
        let action = run_match(&stage, encode_data_unsigned(&longer, b"x"));
        let ctx = match action {
            Action::Continue(c) => c,
            _ => panic!(),
        };
        assert!(
            ctx.unsolicited,
            "Data /p/q must not satisfy an exact-only /p subscriber"
        );
        assert!(
            pit.contains(&PitToken::from_interest(&prefix)),
            "the exact-only prefix entry must remain pending"
        );
    }

    /// An Interest that joins an entry just as Data answers it is answered with the
    /// others or waits on in an entry: it never goes with the one that was emptied. So
    /// it is with prefix Interests, with persistent ones whose credit ends with that
    /// Data, and with an answer for one asker alone (`token` at the entry of `/p`, the
    /// in-records' `persistent` state, and whether the Data names its asker).
    fn joins_as_data_comes(
        token: PitToken,
        persistent: Option<ndn_store::PersistentState>,
        private: bool,
    ) {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let add = |e: &mut PitEntry, face: u64| {
            let selector = Selector {
                can_be_prefix: true,
                ..Selector::default()
            };
            let (nonce, state) = (face as u32, persistent.clone());
            e.add_in_record_with_persistent(face, nonce, u64::MAX, None, selector, state, None);
        };
        let entry = |face| {
            let mut e = PitEntry::new(Arc::new("/p".parse().unwrap()), 0, 4000);
            e.persistent = persistent.clone();
            add(&mut e, face);
            e.add_out_record(99, face as u32, 0);
            e
        };
        let stage = PitMatchStage {
            pit: Arc::new(Pit::new()),
            dead_nonce_list: None,
        };
        let wire = encode_data_unsigned(&"/p/q".parse().unwrap(), b"x");
        let data = || {
            let data = Data::decode(wire.clone()).unwrap();
            let mut ctx = PacketContext::new(wire.clone(), FaceId(99), 0);
            ctx.packet = DecodedPacket::Data(Box::new(data));
            if private {
                let to = ndn_transport::AnswerToken::new(token.0, 1);
                ctx.tags.insert(crate::stages::decode::PrivateAnswerTag(to));
            }
            ctx
        };
        // Counts up as each round begins and as its Interest has joined, which comes a little
        // later from round to round, so that some meet the moment.
        let step = AtomicU64::new(0);
        let reached = |n: u64| {
            let mut spins = 0u32;
            while step.load(Ordering::Acquire) < n {
                spins += 1;
                // The other thread has no core: it needs this one.
                if spins.is_multiple_of(4096) {
                    std::thread::yield_now();
                }
                std::hint::spin_loop();
            }
        };
        // As many rounds as there is time for on a machine that is busy.
        const ROUNDS: u64 = 100_000;
        let began = std::time::Instant::now();
        let over = AtomicBool::new(false);
        std::thread::scope(|s| {
            let joins = s.spawn(|| {
                for round in 0.. {
                    reached(2 * round + 1);
                    if over.load(Ordering::Acquire) {
                        break;
                    }
                    for _ in 0..round % 512 {
                        std::hint::spin_loop();
                    }
                    stage
                        .pit
                        .with_entry_or_insert(token, |e| add(e, 2), || (entry(2), ()));
                    step.fetch_add(1, Ordering::Release);
                }
            });
            let mut lost = 0;
            for round in 0..ROUNDS {
                if began.elapsed().as_secs() >= 5 {
                    break;
                }
                stage.pit.insert(token, entry(1));
                step.fetch_add(1, Ordering::Release);
                let Action::Continue(ctx) = stage.process(data()) else {
                    panic!("the first Interest is answered");
                };
                assert!(ctx.out_faces.contains(&FaceId(1)));
                reached(2 * round + 2);
                let answered = ctx.out_faces.contains(&FaceId(2));
                let waits = stage.pit.remove(&token).is_some();
                lost += u32::from(!answered && !waits);
            }
            over.store(true, Ordering::Release);
            step.fetch_add(1, Ordering::Release);
            joins.join().unwrap();
            assert_eq!(lost, 0, "Interests lost");
        });
    }

    #[test]
    fn a_prefix_interest_that_joins_as_data_comes_is_not_lost() {
        joins_as_data_comes(PitToken::from_interest(&"/p".parse().unwrap()), None, false);
    }

    #[test]
    fn a_persistent_interest_that_joins_as_the_credit_ends_is_not_lost() {
        let token = PitToken::from_name_hash_keyed(
            NameHashes::full_name_hash(&"/p".parse().unwrap()),
            None,
            PitKeyDiscriminator::PersistentAttach,
        );
        let last = ndn_store::PersistentState {
            data_count_remaining: 1,
            reap_at: u64::MAX,
            subscription_id: None,
        };
        joins_as_data_comes(token, Some(last), false);
    }

    #[test]
    fn an_interest_that_joins_as_anothers_answer_comes_is_not_lost() {
        joins_as_data_comes(PitToken::from_interest(&"/p".parse().unwrap()), None, true);
    }

    /// A prefix entry holding BOTH a CanBePrefix subscriber and an exact-match
    /// subscriber: Data at a longer name satisfies only the CanBePrefix one;
    /// the exact-match in-record stays pending and the entry survives. Guards
    /// the latent "remove-whole-entry starves exact subscribers" bug.
    #[test]
    fn mixed_prefix_entry_drains_only_canbeprefix_records() {
        let pit = Arc::new(Pit::new());

        let prefix: Name = "/m".parse().unwrap();
        let mut e = PitEntry::new(Arc::new(prefix.clone()), 0, 4000);
        // Face 1: CanBePrefix (wants Data under /m). Face 2: exact (wants /m).
        let cbp = Selector {
            can_be_prefix: true,
            ..Selector::default()
        };
        e.add_in_record(1, 1, u64::MAX, None, cbp);
        e.add_in_record(2, 2, u64::MAX, None, Selector::default());
        pit.insert(PitToken::from_interest(&prefix), e);

        let stage = PitMatchStage {
            pit: Arc::clone(&pit),
            dead_nonce_list: None,
        };
        let longer: Name = "/m/seq=0".parse().unwrap();
        let action = run_match(&stage, encode_data_unsigned(&longer, b"x"));
        let ctx = match action {
            Action::Continue(c) => c,
            _ => panic!("CanBePrefix subscriber must be satisfied"),
        };

        assert_eq!(
            ctx.out_faces.as_slice(),
            &[FaceId(1)],
            "only the CanBePrefix in-record is satisfied by the longer-named Data"
        );
        // The entry survives, now holding just the exact-match subscriber.
        let remaining = pit
            .with_entry(&PitToken::from_interest(&prefix), |e| {
                e.in_records
                    .iter()
                    .map(|r| (r.face_id, r.selector.can_be_prefix))
                    .collect::<Vec<_>>()
            })
            .expect("entry must still exist for the exact-match subscriber");
        assert_eq!(
            remaining,
            vec![(2, false)],
            "the exact-match (non-CanBePrefix) subscriber must remain pending"
        );
    }
}

#[cfg(test)]
mod n06_dead_nonce_engine_tests {
    use super::*;
    use bytes::Bytes;
    use ndn_packet::encode::{InterestBuilder, encode_data_unsigned};
    use ndn_packet::{Data, Interest, Name};

    fn interest_ctx(wire: Bytes, face: FaceId) -> PacketContext {
        let interest = Interest::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, face, 0);
        ctx.packet = DecodedPacket::Interest(Box::new(interest));
        ctx
    }

    fn data_ctx(name: &Name) -> PacketContext {
        let wire = encode_data_unsigned(name, b"payload");
        let data = Data::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, FaceId(99), 0);
        ctx.packet = DecodedPacket::Data(Box::new(data));
        ctx
    }

    #[tokio::test]
    async fn n06_dnl_rejects_nonce_after_satisfied_pit_entry_is_erased() {
        let pit = Arc::new(Pit::new());
        let dnl = Arc::new(DeadNonceList::new());
        let check = PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: Some(Arc::clone(&dnl)),
            validator: None,
            replay_guard: None,
        };
        let match_stage = PitMatchStage {
            pit: Arc::clone(&pit),
            dead_nonce_list: Some(Arc::clone(&dnl)),
        };
        let name: Name = "/audit/n06/dead-nonce".parse().unwrap();
        let interest_wire = InterestBuilder::new(name.clone()).build();

        let first = check
            .process(interest_ctx(interest_wire.clone(), FaceId(1)))
            .await;
        assert!(matches!(first, Action::Continue(_)));

        let satisfied = match_stage.process(data_ctx(&name));
        assert!(matches!(satisfied, Action::Continue(_)));
        assert!(pit.is_empty(), "Data satisfaction must erase the PIT entry");
        assert_eq!(dnl.len(), 1, "erased PIT nonce must enter the DNL");

        let replay = check.process(interest_ctx(interest_wire, FaceId(2))).await;
        assert!(
            matches!(replay, Action::Drop(DropReason::LoopDetected)),
            "same name+nonce after PIT erasure must hit the DeadNonceList"
        );
    }

    /// An Interest by full name (`<N>/<implicit digest>`) is satisfied by the
    /// Data whose wire hashes to that digest, and only by it.
    #[tokio::test]
    async fn an_interest_by_full_name_is_satisfied_by_exactly_that_data() {
        let pit = Arc::new(Pit::new());
        let check = PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: None,
            replay_guard: None,
        };
        let match_stage = PitMatchStage {
            pit: Arc::clone(&pit),
            dead_nonce_list: None,
        };
        let name: Name = "/audit/full-name/seq=3".parse().unwrap();
        let wanted = encode_data_unsigned(&name, b"honest");
        let digest = Data::decode(wanted.clone()).unwrap().implicit_digest();
        let full = name.clone().append_implicit_digest(digest);
        let interest_wire = InterestBuilder::new(full).build();
        assert!(matches!(
            check.process(interest_ctx(interest_wire, FaceId(1))).await,
            Action::Continue(_)
        ));

        let other = match_stage.process(data_ctx_of(encode_data_unsigned(&name, b"other")));
        assert!(
            !matches!(&other, Action::Continue(c) if !c.out_faces.is_empty()),
            "other bytes at the same name do not satisfy it"
        );
        assert!(!pit.is_empty(), "the entry still waits");

        match match_stage.process(data_ctx_of(wanted)) {
            Action::Continue(ctx) => assert_eq!(ctx.out_faces.as_slice(), [FaceId(1)]),
            _ => panic!("the Data with that digest must satisfy the Interest"),
        }
        assert!(pit.is_empty(), "satisfaction erases the entry");
    }

    /// An Interest by full name with a huge InterestLifetime makes its own
    /// engine hash Data for its full name only up to the forwarder's
    /// maximum InterestLifetime, and never another engine.
    #[tokio::test]
    async fn a_full_name_interest_makes_only_its_engine_hash_data_and_not_for_long() {
        let pit = Arc::new(Pit::new());
        let other_engine = Arc::new(Pit::new());
        let check = PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: None,
            replay_guard: None,
        };
        let hashes = |pit: &Pit, at: u64| pit.full_name_interests_may_be_pending(at);
        let arrival: u64 = 1_000_000_000_000;
        let full = "/audit/huge/seq=1"
            .parse::<Name>()
            .unwrap()
            .append_implicit_digest([9; 32]);
        let ten_years = std::time::Duration::from_secs(10 * 365 * 24 * 3600);
        let wire = InterestBuilder::new(full).lifetime(ten_years).build();
        let interest = Interest::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, FaceId(1), arrival);
        ctx.name = Some(Arc::clone(&interest.name));
        ctx.packet = DecodedPacket::Interest(Box::new(interest));
        assert!(matches!(check.process(ctx).await, Action::Continue(_)));

        let second = 1_000_000_000;
        assert!(
            hashes(&pit, arrival + second),
            "while the entry may be live"
        );
        assert!(
            !hashes(&other_engine, arrival + second),
            "another engine's PIT holds no full-name entry"
        );
        let two_hours = 2 * 3600 * second;
        assert!(
            !hashes(&pit, arrival + two_hours),
            "past the forwarder's maximum InterestLifetime"
        );
    }

    /// InterestLifetime is the sender's: the forwarder caps it at
    /// `MAX_INTEREST_LIFETIME`, and the deadline it makes (arrival plus that
    /// lifetime, in nanoseconds) saturates instead of overflowing, however
    /// late the clock reads (a panic in debug, a deadline wrapped into the
    /// past in release).
    #[tokio::test]
    async fn an_interest_deadline_saturates_instead_of_overflowing() {
        let pit = Arc::new(Pit::new());
        let check = PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: None,
            replay_guard: None,
        };
        let arrival = u64::MAX - 1_000;
        let wire = InterestBuilder::new(ndn_packet::name!("/audit/overflow/lifetime"))
            .lifetime(std::time::Duration::from_millis(u64::MAX))
            .build();
        let interest = Interest::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, FaceId(1), arrival);
        ctx.name = Some(Arc::clone(&interest.name));
        ctx.packet = DecodedPacket::Interest(Box::new(interest));
        let Action::Continue(ctx) = check.process(ctx).await else {
            panic!("the Interest is admitted");
        };
        let token = ctx.pit_token.expect("the entry has a token");
        let (entry_deadline, in_record_deadline) = pit
            .with_entry(&token, |e| (e.expires_at, e.in_records[0].expires_at))
            .expect("the entry exists");
        assert_eq!(entry_deadline, u64::MAX, "the entry's deadline saturates");
        assert_eq!(
            in_record_deadline,
            u64::MAX,
            "the in-record's deadline saturates"
        );
    }

    fn data_ctx_of(wire: Bytes) -> PacketContext {
        let data = Data::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, FaceId(99), 0);
        ctx.packet = DecodedPacket::Data(Box::new(data));
        ctx
    }
}

#[cfg(test)]
mod d19_tests {
    use super::*;
    use ndn_packet::Name;
    use ndn_packet::encode::encode_interest;
    use std::sync::Barrier;

    fn run_concurrent_first_arrival(n: usize) {
        let pit = Arc::new(Pit::new());
        let stage = Arc::new(PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            #[cfg(not(target_arch = "wasm32"))]
            validator: None,
            replay_guard: None,
        });
        let barrier = Arc::new(Barrier::new(n));
        let name: Name = "/audit/d19/seq=0".parse().unwrap();

        let mut handles = Vec::with_capacity(n);
        for face_id in 0..n {
            let stage = Arc::clone(&stage);
            let barrier = Arc::clone(&barrier);
            let name = name.clone();
            handles.push(std::thread::spawn(move || {
                let wire = encode_interest(&name, None);
                let interest = ndn_packet::Interest::decode(wire.clone()).expect("interest decode");
                let mut ctx = PacketContext::new(wire, FaceId(face_id as u64), 0);
                ctx.packet = DecodedPacket::Interest(Box::new(interest));
                barrier.wait();
                // Drive the async future to completion using a single-threaded
                // runtime.  Since no await points are taken for non-persistent
                // Interests, this completes immediately.
                let rt = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap();
                let _ = rt.block_on(stage.process(ctx));
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(
            pit.len(),
            1,
            "expected one PIT entry for the shared name; race produced {}",
            pit.len()
        );

        let token = {
            let h = NameHashes::full_name_hash(&name);
            PitToken::from_name_hash(h, None)
        };
        let in_record_count = pit
            .with_entry(&token, |e| e.in_records.len())
            .expect("PIT entry must exist");
        assert_eq!(
            in_record_count,
            n,
            "expected {n} in-records; got {in_record_count} (race lost {} in-records)",
            n - in_record_count
        );
    }

    #[test]
    fn d19_concurrent_same_name_n2() {
        run_concurrent_first_arrival(2);
    }

    #[test]
    fn d19_concurrent_same_name_n10() {
        run_concurrent_first_arrival(10);
    }

    #[test]
    fn d19_concurrent_same_name_n100_multi_iter() {
        for _ in 0..5 {
            run_concurrent_first_arrival(100);
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod persistent_tests {
    use super::*;
    use bytes::Bytes;
    use ndn_packet::encode::{InterestBuilder, encode_data_unsigned};
    use ndn_packet::{Data, Name, Selector, SubscriptionRequest};
    use ndn_security::{TrustSchema, Validator};
    use ndn_store::{PitEntry, PitKeyDiscriminator};

    fn persistent_token(name: &Name) -> PitToken {
        let h = NameHashes::full_name_hash(name);
        PitToken::from_name_hash_keyed(h, None, PitKeyDiscriminator::PersistentAttach)
    }

    fn make_validator() -> Arc<Validator> {
        Arc::new(Validator::new(TrustSchema::accept_all()))
    }

    fn build_persistent_interest(name: &str, max_data: u32, max_lifetime: u32) -> Bytes {
        build_persistent_interest_with_id(name, max_data, max_lifetime, None)
    }

    fn build_persistent_interest_with_id(
        name: &str,
        max_data: u32,
        max_lifetime: u32,
        subscription_id: Option<Bytes>,
    ) -> Bytes {
        let sr = SubscriptionRequest {
            version: 1,
            max_data_count: max_data,
            max_lifetime_secs: max_lifetime,
            subscription_id,
        };
        let ap_bytes = sr.encode();
        InterestBuilder::new(name.parse::<ndn_packet::Name>().expect("valid NDN name"))
            .app_parameters(ap_bytes.to_vec())
            .sign_digest_sha256()
    }

    fn run_check(stage: &Arc<PitCheckStage>, interest_wire: Bytes) -> Action {
        let interest = ndn_packet::Interest::decode(interest_wire.clone()).unwrap();
        let mut ctx = PacketContext::new(interest_wire, FaceId(1), 0);
        ctx.packet = DecodedPacket::Interest(Box::new(interest));
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(stage.process(ctx))
    }

    fn run_match(stage: &PitMatchStage, data_wire: Bytes) -> Action {
        let data = Data::decode(data_wire.clone()).unwrap();
        let mut ctx = PacketContext::new(data_wire, FaceId(99), 0);
        ctx.packet = DecodedPacket::Data(Box::new(data));
        stage.process(ctx)
    }

    #[test]
    fn persistent_interest_survives_multiple_data_until_credit_exhausted() {
        let pit = Arc::new(Pit::new());
        let check = Arc::new(PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: Some(make_validator()),
            replay_guard: None,
        });
        let match_stage = PitMatchStage {
            pit: Arc::clone(&pit),
            dead_nonce_list: None,
        };

        let name: Name = "/persistent/test".parse().unwrap();
        let wire = build_persistent_interest("/persistent/test", 3, 60);
        let action = run_check(&check, wire);
        assert!(
            matches!(action, Action::Continue(_)),
            "valid persistent Interest must be inserted"
        );

        // Verify the PIT entry has persistent state with credit 3.
        let token = persistent_token(&name);
        pit.with_entry(&token, |e| {
            let ps = e
                .persistent
                .as_ref()
                .expect("persistent state must be present");
            assert_eq!(ps.data_count_remaining, 3);
        })
        .expect("entry must exist");

        // First Data: entry must survive, credit becomes 2.
        let data1 = encode_data_unsigned(&name, b"data1");
        let a1 = run_match(&match_stage, data1);
        assert!(matches!(a1, Action::Continue(_)), "first Data must satisfy");
        assert!(
            pit.contains(&token),
            "entry must still exist after 1st Data"
        );
        pit.with_entry(&token, |e| {
            assert_eq!(e.persistent.as_ref().unwrap().data_count_remaining, 2);
        })
        .unwrap();

        // Second Data: credit becomes 1.
        let data2 = encode_data_unsigned(&name, b"data2");
        let a2 = run_match(&match_stage, data2);
        assert!(matches!(a2, Action::Continue(_)));
        assert!(pit.contains(&token));
        pit.with_entry(&token, |e| {
            assert_eq!(e.persistent.as_ref().unwrap().data_count_remaining, 1);
        })
        .unwrap();

        // Third Data: credit hits 0 → entry reaped.
        let data3 = encode_data_unsigned(&name, b"data3");
        let a3 = run_match(&match_stage, data3);
        assert!(matches!(a3, Action::Continue(_)));
        assert!(
            !pit.contains(&token),
            "entry must be reaped after credit exhausted"
        );
    }

    /// F15: a subscription that survives a face flap reclaims its *remaining*
    /// budget on re-expression, instead of resetting to the full request.
    #[test]
    fn persistent_subscription_reattaches_after_face_churn() {
        let pit = Arc::new(Pit::new());
        let check = Arc::new(PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: Some(make_validator()),
            replay_guard: None,
        });
        let match_stage = PitMatchStage {
            pit: Arc::clone(&pit),
            dead_nonce_list: None,
        };

        let name: Name = "/persistent/churn".parse().unwrap();
        let id = Bytes::from_static(b"sub-xyz");
        let token = persistent_token(&name);

        // Subscribe with budget 5 (carrying a SubscriptionId), then consume 2
        // Data → remaining 3.
        let wire = build_persistent_interest_with_id("/persistent/churn", 5, 60, Some(id.clone()));
        assert!(matches!(run_check(&check, wire), Action::Continue(_)));
        for d in ["d1", "d2"] {
            run_match(&match_stage, encode_data_unsigned(&name, d.as_bytes()));
        }
        pit.with_entry(&token, |e| {
            assert_eq!(e.persistent.as_ref().unwrap().data_count_remaining, 3);
        })
        .unwrap();

        // The subscriber's (sole) face is torn down: entry removed, surviving
        // budget parked in the orphan index.
        pit.remove_face(1);
        assert!(
            !pit.contains(&token),
            "sole-consumer entry removed on face down"
        );
        assert_eq!(pit.orphan_count(), 1, "surviving budget parked");

        // Re-express the *same* subscription on the reconnected face: the
        // remaining 3 is spliced back, not reset to the full 5.
        let wire2 = build_persistent_interest_with_id("/persistent/churn", 5, 60, Some(id.clone()));
        assert!(matches!(run_check(&check, wire2), Action::Continue(_)));
        pit.with_entry(&token, |e| {
            assert_eq!(
                e.persistent.as_ref().unwrap().data_count_remaining,
                3,
                "re-attach splices surviving budget, not a fresh request"
            );
        })
        .unwrap();
        assert_eq!(pit.orphan_count(), 0, "orphan consumed by the re-attach");
    }

    /// F15 B2: when an intermediate forwarder's *upstream* face dies, the
    /// downstream subscription's PIT entry survives (downstream in-record is
    /// alive) but its stale out-record is pruned; a re-expressed persistent
    /// Interest then re-forwards to re-establish the upstream leg instead of
    /// aggregate-suppressing.
    #[test]
    fn persistent_reexpress_reforwards_after_upstream_face_down() {
        let pit = Arc::new(Pit::new());
        let check = Arc::new(PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: Some(make_validator()),
            replay_guard: None,
        });
        let name: Name = "/persistent/upstream".parse().unwrap();
        let token = persistent_token(&name);

        // Downstream subscriber installs the entry (in-record on face 1).
        let wire = build_persistent_interest("/persistent/upstream", 10, 60);
        assert!(matches!(run_check(&check, wire), Action::Continue(_)));

        // Simulate the forwarder having sent the Interest upstream out face 2.
        pit.with_entry_mut(&token, |e| e.add_out_record(2, 7, 0))
            .unwrap();

        // NS-11: a persistent re-express ALWAYS re-forwards — even with a live
        // upstream out-record — so a hop reaped by budget death behind a Data loss
        // is always revived (the old rule aggregated here, which was the bug).
        let wire_agg = build_persistent_interest("/persistent/upstream", 10, 60);
        let mut ctx = PacketContext::new(wire_agg.clone(), FaceId(1), 0);
        ctx.packet =
            DecodedPacket::Interest(Box::new(ndn_packet::Interest::decode(wire_agg).unwrap()));
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            matches!(rt.block_on(check.process(ctx)), Action::Continue(_)),
            "NS-11: a persistent re-express re-forwards even with a live upstream out-record"
        );

        // Upstream face 2 dies → its out-record is pruned (entry kept; the
        // downstream in-record on face 1 survives). Face-teardown pruning is
        // independent of the re-forward decision and still holds.
        pit.remove_face(2);
        pit.with_entry(&token, |e| {
            assert!(e.out_records.is_empty(), "stale upstream out-record pruned");
            assert!(
                e.in_records.iter().any(|r| r.face_id == 1),
                "downstream in-record survives"
            );
        })
        .expect("entry kept");

        // Now a re-express must RE-FORWARD (Continue), not suppress.
        let wire2 = build_persistent_interest("/persistent/upstream", 10, 60);
        let mut ctx2 = PacketContext::new(wire2.clone(), FaceId(1), 0);
        ctx2.packet =
            DecodedPacket::Interest(Box::new(ndn_packet::Interest::decode(wire2).unwrap()));
        assert!(
            matches!(rt.block_on(check.process(ctx2)), Action::Continue(_)),
            "re-express into an entry with no live upstream out-record must re-forward"
        );
    }

    /// F15: without a SubscriptionId, a flapped subscription cannot be
    /// correlated — nothing is parked and a re-express starts fresh.
    #[test]
    fn persistent_subscription_without_id_does_not_park() {
        let pit = Arc::new(Pit::new());
        let check = Arc::new(PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: Some(make_validator()),
            replay_guard: None,
        });
        let name: Name = "/persistent/noid".parse().unwrap();
        let wire = build_persistent_interest("/persistent/noid", 5, 60); // id = None
        assert!(matches!(run_check(&check, wire), Action::Continue(_)));
        pit.remove_face(1);
        assert!(!pit.contains(&persistent_token(&name)));
        assert_eq!(pit.orphan_count(), 0, "no id → no survival");
    }

    /// F15: an orphan whose deadline has passed is not reclaimed (and the
    /// reaper evicts it).
    #[test]
    fn expired_orphan_is_not_reclaimed() {
        let pit = Pit::new();
        let id = Bytes::from_static(b"old");
        pit.park_orphan(id.clone(), 7, /* reap_at */ 100);
        assert_eq!(pit.orphan_count(), 1);
        // now_ns past the deadline → take returns None.
        assert!(pit.take_orphan(&id, 200).is_none());
        // A fresh park + reaper sweep evicts the expired one.
        pit.park_orphan(id.clone(), 7, 100);
        assert_eq!(pit.reap_orphans(200), 1);
        assert_eq!(pit.orphan_count(), 0);
    }

    /// Invalid signature → entry installed non-persistently (classical
    /// match-and-remove on first Data).
    #[test]
    fn persistent_interest_invalid_sig_degrades_to_classical() {
        // Validator will reject because of a bad signature.
        // Build an Interest signed with DigestSha256 but then corrupt the
        // sig value.  Our Validator computes SHA256 of the signed region;
        // the forged sig won't match.
        let pit = Arc::new(Pit::new());
        // Use a validator that verifies the sig; a corrupted sig returns Invalid.
        let check = Arc::new(PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: Some(make_validator()),
            replay_guard: None,
        });
        let match_stage = PitMatchStage {
            pit: Arc::clone(&pit),
            dead_nonce_list: None,
        };

        // Build a correctly signed Interest and then corrupt the last byte.
        let name: Name = "/persistent/degrade".parse().unwrap();
        let mut wire = build_persistent_interest("/persistent/degrade", 5, 30).to_vec();
        if let Some(last) = wire.last_mut() {
            *last ^= 0xff;
        }
        let wire = Bytes::from(wire);

        let action = run_check(&check, wire);
        // Should still be inserted (classical); bad sig causes degradation not drop.
        assert!(
            matches!(action, Action::Continue(_)),
            "invalid-sig persistent Interest must degrade to classical insert"
        );

        let token = PitToken::from_interest(&name);
        pit.with_entry(&token, |e| {
            assert!(
                e.persistent.is_none(),
                "degraded entry must have no persistent state"
            );
        })
        .expect("entry must exist");

        // One Data removes the entry (classical semantics).
        let data = encode_data_unsigned(&name, b"payload");
        run_match(&match_stage, data);
        assert!(
            !pit.contains(&token),
            "classical entry reaped on first Data"
        );
    }

    /// Persistent Interest with `max_data_count = 0` → `InvalidPersistentRequest`.
    #[test]
    fn persistent_interest_zero_count_is_dropped() {
        let pit = Arc::new(Pit::new());
        let check = Arc::new(PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: Some(make_validator()),
            replay_guard: None,
        });

        let wire = build_persistent_interest("/persistent/bad", 0, 60);
        let action = run_check(&check, wire);
        assert!(
            matches!(action, Action::Drop(DropReason::InvalidPersistentRequest)),
            "max_data_count=0 must be rejected"
        );
    }

    /// Persistent Interest with `max_lifetime_secs = 0` → `InvalidPersistentRequest`.
    #[test]
    fn persistent_interest_zero_lifetime_is_dropped() {
        let pit = Arc::new(Pit::new());
        let check = Arc::new(PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: Some(make_validator()),
            replay_guard: None,
        });

        let wire = build_persistent_interest("/persistent/bad", 10, 0);
        let action = run_check(&check, wire);
        assert!(
            matches!(action, Action::Drop(DropReason::InvalidPersistentRequest)),
            "max_lifetime_secs=0 must be rejected"
        );
    }

    /// Persistent Interest exceeding `MAX_PERSISTENT_LIFETIME_SECS` → drop.
    #[test]
    fn persistent_interest_over_max_lifetime_is_dropped() {
        let pit = Arc::new(Pit::new());
        let check = Arc::new(PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: Some(make_validator()),
            replay_guard: None,
        });

        let wire =
            build_persistent_interest("/persistent/bad", 10, MAX_PERSISTENT_LIFETIME_SECS + 1);
        let action = run_check(&check, wire);
        assert!(
            matches!(action, Action::Drop(DropReason::InvalidPersistentRequest)),
            "max_lifetime_secs > MAX must be rejected"
        );
    }

    /// Persistent Interest with `version != 1` → drop.
    #[test]
    fn persistent_interest_wrong_version_is_dropped() {
        let pit = Arc::new(Pit::new());
        let check = Arc::new(PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: Some(make_validator()),
            replay_guard: None,
        });

        let sr = SubscriptionRequest {
            version: 2, // wrong
            max_data_count: 10,
            max_lifetime_secs: 60,
            subscription_id: None,
        };
        let ap_bytes = sr.encode();
        let wire = InterestBuilder::new(ndn_packet::name!("/persistent/v2"))
            .app_parameters(ap_bytes.to_vec())
            .sign_digest_sha256();

        let action = run_check(&check, wire);
        assert!(
            matches!(action, Action::Drop(DropReason::InvalidPersistentRequest)),
            "version != 1 must be rejected"
        );
    }

    /// Same-name marker-bearing re-issue → **re-forwards** (NS-11: a standing
    /// subscription must reach every hop, never aggregate-suppress) while each
    /// in-record keeps its own per-subscriber credit pool, and both subscribers
    /// still share one PIT entry (so the Data multicasts down one shared path).
    /// Marker-bearing and non-marker Interests at the same logical name occupy
    /// *distinct* entries by the PIT-key discriminator — see
    /// `persistent_and_classical_same_name_isolated`.
    #[test]
    fn persistent_reissue_reforwards_keeping_own_credit() {
        let pit = Arc::new(Pit::new());
        let check = Arc::new(PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: Some(make_validator()),
            replay_guard: None,
        });

        // First marker-bearing Interest installs the persistent entry.
        let wire1 = build_persistent_interest("/persistent/agg", 10, 60);
        let a1 = run_check(&check, wire1);
        assert!(matches!(a1, Action::Continue(_)));

        // Second marker-bearing Interest at the same logical name, different
        // face → aggregated.  Per-InRecord credit means each subscriber owns
        // its own credit (5 here vs 10 above).
        let wire2 = build_persistent_interest("/persistent/agg", 5, 60);
        let interest2b = ndn_packet::Interest::decode(wire2.clone()).unwrap();
        let mut ctx2 = PacketContext::new(wire2, FaceId(2), 0);
        ctx2.packet = DecodedPacket::Interest(Box::new(interest2b));

        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let a2 = rt.block_on(check.process(ctx2));
        assert!(
            matches!(a2, Action::Continue(_)),
            "NS-11: a subscription re-issue must RE-FORWARD (a standing request reaches every hop), \
             not aggregate-suppress. The Data still multicasts down the shared PIT to BOTH \
             in-records, so distinct subscribers are not amplified — only the redundant upstream \
             suppression (the bug) is removed."
        );

        let agg_name: Name = "/persistent/agg".parse().unwrap();
        let token = persistent_token(&agg_name);
        pit.with_entry(&token, |e| {
            assert_eq!(e.in_records.len(), 2, "both in-records must be present");
            let credits: Vec<u32> = e
                .in_records
                .iter()
                .map(|r| r.persistent.as_ref().unwrap().data_count_remaining)
                .collect();
            assert!(
                credits.contains(&10) && credits.contains(&5),
                "each subscriber must retain its own credit pool: {credits:?}"
            );
        })
        .expect("entry must exist");
    }

    /// Marker-bearing and non-marker Interests at the same logical name
    /// occupy distinct PIT entries — no semantic collision between regimes.
    /// Doctrine: the PIT-key discriminator keeps them keyed apart.
    #[test]
    fn persistent_and_classical_same_name_isolated() {
        let pit = Arc::new(Pit::new());
        let check = Arc::new(PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: Some(make_validator()),
            replay_guard: None,
        });

        // Marker-bearing Interest installs the PersistentAttach entry.
        let wire1 = build_persistent_interest("/iso/agg", 10, 60);
        let a1 = run_check(&check, wire1);
        assert!(matches!(a1, Action::Continue(_)));

        // Classical (non-marker) Interest at the same logical name on a
        // different face → inserts a *new* Classical entry, not aggregated.
        let agg_name: Name = "/iso/agg".parse().unwrap();
        let wire2 = ndn_packet::encode::encode_interest(&agg_name, None);
        let interest2 = ndn_packet::Interest::decode(wire2.clone()).unwrap();
        let mut ctx2 = PacketContext::new(wire2, FaceId(2), 0);
        ctx2.packet = DecodedPacket::Interest(Box::new(interest2));

        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let a2 = rt.block_on(check.process(ctx2));
        assert!(
            matches!(a2, Action::Continue(_)),
            "classical Interest at same logical name must insert a fresh entry"
        );

        let persistent_t = persistent_token(&agg_name);
        let classical_t = PitToken::from_interest(&agg_name);
        assert!(
            pit.contains(&persistent_t),
            "PersistentAttach entry must exist"
        );
        assert!(pit.contains(&classical_t), "Classical entry must exist");
        assert_eq!(pit.len(), 2, "two distinct entries, no aggregation");
    }

    /// No validator → persistent request degrades to classical (no persistent
    /// state installed).
    #[test]
    fn no_validator_degrades_to_classical() {
        let pit = Arc::new(Pit::new());
        let check = Arc::new(PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: None,
            replay_guard: None,
        });
        let match_stage = PitMatchStage {
            pit: Arc::clone(&pit),
            dead_nonce_list: None,
        };

        let wire = build_persistent_interest("/persistent/novalidator", 5, 60);
        let action = run_check(&check, wire);
        assert!(matches!(action, Action::Continue(_)));

        let name: Name = "/persistent/novalidator".parse().unwrap();
        let token = PitToken::from_interest(&name);
        pit.with_entry(&token, |e| {
            assert!(e.persistent.is_none(), "no validator → no persistent state");
        })
        .expect("entry must exist");

        // First Data removes the entry (classical).
        let data = encode_data_unsigned(&name, b"data");
        run_match(&match_stage, data);
        assert!(
            !pit.contains(&token),
            "classical entry reaped after one Data"
        );
    }

    /// Persistent Interest with CanBePrefix satisfies sequenced Data under
    /// the prefix; the entry survives until credit is exhausted.
    #[test]
    fn persistent_can_be_prefix_survives_until_credit_exhausted() {
        let pit = Arc::new(Pit::new());
        let check = Arc::new(PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: Some(make_validator()),
            replay_guard: None,
        });
        let match_stage = PitMatchStage {
            pit: Arc::clone(&pit),
            dead_nonce_list: None,
        };

        // Build a persistent Interest with CanBePrefix for /stream, credit 3.
        let sr = SubscriptionRequest {
            version: 1,
            max_data_count: 3,
            max_lifetime_secs: 60,
            subscription_id: None,
        };
        let ap_bytes = sr.encode();
        let wire = InterestBuilder::new(ndn_packet::name!("/stream"))
            .can_be_prefix()
            .app_parameters(ap_bytes.to_vec())
            .sign_digest_sha256();

        let action = run_check(&check, wire);
        assert!(
            matches!(action, Action::Continue(_)),
            "persistent CanBePrefix must insert"
        );

        // Marker-bearing entries are keyed under PersistentAttach at the
        // logical prefix /stream (PSDC stripped).
        let prefix_name: Name = "/stream".parse().unwrap();
        let token = persistent_token(&prefix_name);
        pit.with_entry(&token, |e| {
            let ps = e
                .persistent
                .as_ref()
                .expect("persistent state must be present");
            assert_eq!(ps.data_count_remaining, 3);
        })
        .expect("entry must be keyed at /stream, not /stream/<digest>");

        let seq_names: [&str; 3] = ["/stream/seq=0", "/stream/seq=1", "/stream/seq=2"];

        // First two Data: entry must survive.
        for (i, n) in seq_names[..2].iter().enumerate() {
            let seq_name: Name = n.parse().unwrap();
            let data_wire = encode_data_unsigned(&seq_name, b"payload");
            let a = run_match(&match_stage, data_wire);
            assert!(matches!(a, Action::Continue(_)), "Data {} must satisfy", i);
            assert!(pit.contains(&token), "entry must survive after Data {}", i);
        }
        pit.with_entry(&token, |e| {
            assert_eq!(e.persistent.as_ref().unwrap().data_count_remaining, 1);
        })
        .unwrap();

        // Third Data: credit exhausted → entry reaped.
        let seq_name: Name = seq_names[2].parse().unwrap();
        let data_wire = encode_data_unsigned(&seq_name, b"payload");
        let a = run_match(&match_stage, data_wire);
        assert!(matches!(a, Action::Continue(_)), "third Data must satisfy");
        assert!(
            !pit.contains(&token),
            "entry must be reaped after credit exhausted"
        );
    }

    /// Classical CanBePrefix Interest is still removed on first Data match
    /// (regression guard for the persistent-aware prefix-walk path).
    #[test]
    fn classical_can_be_prefix_removed_on_first_match() {
        let pit = Arc::new(Pit::new());
        let check = Arc::new(PitCheckStage {
            pit: Arc::clone(&pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: Some(make_validator()),
            replay_guard: None,
        });
        let match_stage = PitMatchStage {
            pit: Arc::clone(&pit),
            dead_nonce_list: None,
        };

        // Non-persistent Interest with CanBePrefix.
        let prefix_name: Name = "/classical/prefix".parse().unwrap();
        let wire = InterestBuilder::new(ndn_packet::name!("/classical/prefix"))
            .can_be_prefix()
            .build();
        let action = run_check(&check, wire);
        assert!(matches!(action, Action::Continue(_)));

        let token = PitToken::from_interest(&prefix_name);
        assert!(
            pit.contains(&token),
            "entry must be present before any Data"
        );

        // Data under the prefix satisfies and removes the entry.
        let child_name: Name = "/classical/prefix/seq=0".parse().unwrap();
        let data_wire = encode_data_unsigned(&child_name, b"payload");
        let a = run_match(&match_stage, data_wire);
        assert!(
            matches!(a, Action::Continue(_)),
            "classical CanBePrefix must satisfy"
        );
        assert!(
            !pit.contains(&token),
            "classical entry must be removed on first match"
        );

        // Second Data under the same prefix is unsolicited: PitMatchStage now
        // carries it through as Continue with `unsolicited` set (the dispatcher
        // applies the UnsolicitedDataPolicy), rather than dropping in-stage.
        let data2_wire = encode_data_unsigned(&child_name, b"payload2");
        let a2 = run_match(&match_stage, data2_wire);
        match a2 {
            Action::Continue(c) => {
                assert!(c.unsolicited, "unmatched Data must be flagged unsolicited");
                assert!(c.out_faces.is_empty(), "unsolicited Data forwards nowhere");
            }
            _ => panic!("unsolicited Data must Continue with the unsolicited flag"),
        }
    }

    /// Past-deadline persistent entry is reaped by `drain_expired`.
    #[test]
    fn persistent_entry_expired_by_drain() {
        let pit = Arc::new(Pit::new());

        let name: Name = "/persistent/expiry".parse().unwrap();
        let token = PitToken::from_interest(&name);

        // Manually insert a persistent entry with a deadline already in the past.
        let mut entry = PitEntry::new(Arc::new(name.clone()), 0, 4000);
        entry.persistent = Some(PersistentState {
            data_count_remaining: 99,
            reap_at: 1, // 1 ns since epoch — already expired
            subscription_id: None,
        });
        entry.expires_at = 1; // same value — drain_expired checks this field
        entry.add_in_record(1, 42, 1, None, Selector::default());
        pit.insert(token, entry);

        assert!(pit.contains(&token), "entry should exist before drain");
        let expired = pit.drain_expired(now_ns());
        assert!(!expired.is_empty(), "drain_expired must return the token");
        assert!(!pit.contains(&token), "entry must be gone after drain");
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod d09_retx_tests {
    use super::*;
    use ndn_packet::encode::InterestBuilder;
    use ndn_packet::{Interest, Name, Selector};
    use std::sync::Arc;

    fn interest_ctx(wire: bytes::Bytes, face: FaceId) -> PacketContext {
        let interest = Interest::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, face, 0);
        ctx.packet = DecodedPacket::Interest(Box::new(interest));
        ctx
    }

    /// Seed a PIT entry already forwarded upstream (out-record on face 2 at
    /// `out_sent_at`), with an in-record nonce deliberately != `retx_nonce`
    /// so the incoming retransmission is not flagged as a nonce loop.
    fn seed_forwarded_entry(pit: &Pit, name: &Name, retx_nonce: u32, out_sent_at: u64) {
        let token = PitToken::from_interest(name);
        let now = now_ns();
        let other = retx_nonce.wrapping_add(1);
        let mut entry = PitEntry::new(Arc::new(name.clone()), now, 4000);
        entry.add_in_record(1, other, now + 4_000_000_000, None, Selector::default());
        entry.add_out_record(2, other, out_sent_at);
        pit.insert(token, entry);
    }

    fn check_stage(pit: Arc<Pit>) -> PitCheckStage {
        PitCheckStage {
            pit,
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: None,
            replay_guard: None,
        }
    }

    #[tokio::test]
    async fn retransmission_reforwards_after_suppression_window() {
        let pit = Arc::new(Pit::new());
        let check = check_stage(Arc::clone(&pit));
        let name: Name = "/d09/retx/after".parse().unwrap();
        let wire = InterestBuilder::new(name.clone()).build();
        let nonce = Interest::decode(wire.clone()).unwrap().nonce().unwrap();
        // Virtual time: forwarded upstream at `base`; the retx arrives 20 ms later
        // (> the 10 ms window). Time is explicit via `ctx.arrival` (ndn-lab slice 0b),
        // so this is deterministic rather than relying on wall-clock elapsing.
        let base = 1_000_000_000;
        seed_forwarded_entry(&pit, &name, nonce, base);
        let mut ctx = interest_ctx(wire, FaceId(1));
        ctx.arrival = base + 20_000_000;

        let action = check.process(ctx).await;
        assert!(
            matches!(action, Action::Continue(_)),
            "a retransmission past the suppression window must re-forward (D.09)"
        );
    }

    #[tokio::test]
    async fn retransmission_aggregates_within_suppression_window() {
        let pit = Arc::new(Pit::new());
        let check = check_stage(Arc::clone(&pit));
        let name: Name = "/d09/retx/within".parse().unwrap();
        let wire = InterestBuilder::new(name.clone()).build();
        let nonce = Interest::decode(wire.clone()).unwrap().nonce().unwrap();
        // Virtual time: forwarded at `base`; the retx arrives 5 ms later (inside the
        // 10 ms window) → aggregate. Deterministic via explicit `ctx.arrival`.
        let base = 1_000_000_000;
        seed_forwarded_entry(&pit, &name, nonce, base);
        let mut ctx = interest_ctx(wire, FaceId(1));
        ctx.arrival = base + 5_000_000;

        let action = check.process(ctx).await;
        assert!(
            matches!(action, Action::Drop(DropReason::Suppressed)),
            "a retransmission inside the suppression window must aggregate"
        );
    }

    /// A fresh entry with no upstream out-record (never forwarded): a second
    /// arrival from the SAME face aggregates (the original is still in its
    /// strategy pass); one from ANOTHER face gets its own strategy pass, since
    /// the original's pass excludes the original's in-face and may end in a
    /// Nack that releases the entry.
    #[tokio::test]
    async fn second_arrival_before_any_forward_aggregates_only_from_the_same_face() {
        let pit = Arc::new(Pit::new());
        let check = check_stage(Arc::clone(&pit));
        let name: Name = "/d09/retx/inflight".parse().unwrap();
        let token = PitToken::from_interest(&name);
        let now = now_ns();
        let mut entry = PitEntry::new(Arc::new(name.clone()), now, 4000);
        entry.add_in_record(1, 7, now + 4_000_000_000, None, Selector::default());
        // No out-record: not yet forwarded.
        pit.insert(token, entry);

        let wire = InterestBuilder::new(name.clone()).build();
        let action = check.process(interest_ctx(wire, FaceId(1))).await;
        assert!(
            matches!(action, Action::Drop(DropReason::Suppressed)),
            "with no upstream out-record yet, a second arrival from the same face must aggregate"
        );

        let wire = InterestBuilder::new(name.clone()).build();
        let action = check.process(interest_ctx(wire, FaceId(2))).await;
        assert!(
            matches!(action, Action::Continue(_)),
            "with no upstream out-record yet, an arrival from another face must reach the strategy"
        );
    }
}

/// The token branch of the PIT match (`docs/specs/answers-to-asker.md`): a
/// Data whose decode found a kind-0x01 token and the `PrivateAnswer` marker
/// on a token-receiving face.
#[cfg(test)]
mod answer_tests {
    use super::*;
    use crate::stages::decode::PrivateAnswerTag;
    use ndn_packet::encode::encode_data_unsigned;
    use ndn_packet::{Data, Name, Selector};
    use ndn_transport::AnswerToken;

    const ANSWERER: u64 = 10;

    fn stage(pit: &Arc<Pit>) -> PitMatchStage {
        PitMatchStage {
            pit: Arc::clone(pit),
            dead_nonce_list: None,
        }
    }

    /// An entry at `name` with an in-record per `(face, nonce, can_be_prefix)`
    /// and an out-record to `asked`.
    fn seed(pit: &Pit, name: &str, ins: &[(u64, u32, bool)], asked: u64) -> PitToken {
        let name: Name = name.parse().unwrap();
        let token = PitToken::from_interest(&name);
        let now = now_ns();
        let mut entry = PitEntry::new(Arc::new(name), now, 4000);
        for &(face, nonce, cbp) in ins {
            let sel = Selector {
                can_be_prefix: cbp,
                ..Selector::default()
            };
            entry.add_in_record(face, nonce, now + 4_000_000_000, None, sel);
        }
        entry.add_out_record(asked, ins[0].1, now);
        pit.insert(token, entry);
        token
    }

    fn answer(stage: &PitMatchStage, name: &str, token: AnswerToken) -> Action {
        let wire = encode_data_unsigned(&name.parse().unwrap(), b"a");
        let mut ctx = PacketContext::new(wire.clone(), FaceId(ANSWERER), 0);
        ctx.packet = DecodedPacket::Data(Box::new(Data::decode(wire).unwrap()));
        ctx.tags.insert(PrivateAnswerTag(token));
        stage.process(ctx)
    }

    fn delivered(action: Action) -> Vec<FaceId> {
        match action {
            Action::Continue(ctx) => ctx.out_faces.to_vec(),
            Action::Drop(r) => panic!("dropped: {r:?}"),
            _ => panic!("neither delivered nor dropped"),
        }
    }

    #[test]
    fn only_the_in_record_with_the_tokens_nonce_gets_the_answer() {
        let pit = Arc::new(Pit::new());
        let key = seed(&pit, "/p/q", &[(1, 7, false), (2, 9, false)], ANSWERER);
        let sub = seed(&pit, "/p", &[(3, 5, true)], ANSWERER);
        let got = delivered(answer(&stage(&pit), "/p/q", AnswerToken::new(key.0, 7)));
        assert_eq!(got, vec![FaceId(1)]);
        assert!(
            pit.with_entry(&key, |e| e
                .in_records
                .iter()
                .map(|r| r.face_id)
                .collect::<Vec<_>>())
                == Some(vec![2]),
            "the other asker's in-record must stay pending"
        );
        assert!(pit.contains(&sub), "the CanBePrefix entry was consumed");
        let got = delivered(answer(&stage(&pit), "/p/q", AnswerToken::new(key.0, 9)));
        assert_eq!(got, vec![FaceId(2)]);
        assert!(
            !pit.contains(&key),
            "an entry with no in-record left must go"
        );
    }

    #[test]
    fn a_token_at_a_prefix_answers_only_a_can_be_prefix_in_record() {
        let pit = Arc::new(Pit::new());
        let key = seed(&pit, "/p", &[(1, 7, true), (2, 9, false)], ANSWERER);
        let got = delivered(answer(&stage(&pit), "/p/q", AnswerToken::new(key.0, 7)));
        assert_eq!(got, vec![FaceId(1)]);
        assert!(matches!(
            answer(&stage(&pit), "/p/q", AnswerToken::new(key.0, 9)),
            Action::Drop(DropReason::AnswerTokenNameMismatch)
        ));
    }

    #[test]
    fn a_token_naming_no_pending_interest_is_stale() {
        let pit = Arc::new(Pit::new());
        let gone = PitToken::from_interest(&"/p/gone".parse().unwrap());
        assert!(matches!(
            answer(&stage(&pit), "/p/gone", AnswerToken::new(gone.0, 7)),
            Action::Drop(DropReason::AnswerTokenStale)
        ));
        let key = seed(&pit, "/p/q", &[(1, 7, false)], ANSWERER);
        assert!(matches!(
            answer(&stage(&pit), "/p/q", AnswerToken::new(key.0, 8)),
            Action::Drop(DropReason::AnswerTokenStale)
        ));
        assert!(pit.contains(&key), "a stale answer consumed the entry");
    }

    #[test]
    fn a_token_for_an_entry_not_asked_of_the_face_is_not_issued() {
        let pit = Arc::new(Pit::new());
        let key = seed(&pit, "/p/q", &[(1, 7, false)], ANSWERER + 1);
        assert!(matches!(
            answer(&stage(&pit), "/p/q", AnswerToken::new(key.0, 7)),
            Action::Drop(DropReason::AnswerTokenNotIssued)
        ));
        assert!(pit.contains(&key));
    }

    #[test]
    fn a_token_whose_entry_cannot_match_the_name_is_a_mismatch() {
        let pit = Arc::new(Pit::new());
        let key = seed(&pit, "/a/b", &[(1, 7, true)], ANSWERER);
        assert!(matches!(
            answer(&stage(&pit), "/x/y", AnswerToken::new(key.0, 7)),
            Action::Drop(DropReason::AnswerTokenNameMismatch)
        ));
        assert!(pit.contains(&key));
    }
}

/// A CS hit takes only its own Interest's in-record
/// ([`crate::stages::cs::take_hit_in_record`]), with the stages called in the
/// order the parallel pipeline can interleave them.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod cs_hit_tests {
    use super::*;
    use crate::stages::cs::{CsInsertStage, CsLookupStage, take_hit_in_record};
    use ndn_packet::encode::{DataBuilder, InterestBuilder};
    use ndn_packet::{Data, Interest, Name, Selector};
    use ndn_store::{AdmitAllPolicy, LruCs, PersistentState};

    const A: u64 = 1;
    const C: u64 = 2;
    const UP: u64 = 9;

    fn check_stage(pit: &Arc<Pit>) -> PitCheckStage {
        PitCheckStage {
            pit: Arc::clone(pit),
            face_table: Arc::new(ndn_transport::FaceTable::new()),
            dead_nonce_list: None,
            validator: None,
            replay_guard: None,
        }
    }

    fn interest_ctx(name: &Name, face: u64) -> PacketContext {
        let wire = InterestBuilder::new(name.clone()).build();
        let interest = Interest::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, FaceId(face), 0);
        ctx.name = Some(Arc::clone(&interest.name));
        ctx.packet = DecodedPacket::Interest(Box::new(interest));
        ctx
    }

    async fn pit_check(check: &PitCheckStage, name: &Name, face: u64) -> PacketContext {
        match check.process(interest_ctx(name, face)).await {
            Action::Continue(ctx) => ctx,
            _ => panic!("the Interest from face {face} passes the PIT check"),
        }
    }

    /// The CS lookup and, on a hit, whether it answers: the faces it sends to.
    async fn cs_lookup(lookup: &CsLookupStage, pit: &Pit, ctx: PacketContext) -> Vec<FaceId> {
        match lookup.process(ctx).await {
            Action::Satisfy(ctx) if take_hit_in_record(pit, &ctx) => ctx.out_faces.to_vec(),
            Action::Satisfy(_) => Vec::new(),
            _ => panic!("the CS holds the Data"),
        }
    }

    /// A passes the PIT check; D matches A's entry and enters the CS; C
    /// passes the PIT check with a new entry; A's CS lookup hits, then C's.
    /// A gets D once (from the match), C once (from its hit).
    #[tokio::test]
    async fn a_late_hit_for_an_answered_interest_leaves_the_next_askers_entry() {
        let pit = Arc::new(Pit::new());
        let cs = Arc::new(LruCs::new(1024 * 1024));
        let check = check_stage(&pit);
        let matcher = PitMatchStage {
            pit: Arc::clone(&pit),
            dead_nonce_list: None,
        };
        let insert = CsInsertStage {
            cs: Arc::clone(&cs) as Arc<dyn ndn_store::ErasedContentStore>,
            admission: Arc::new(AdmitAllPolicy),
            admit_unverified: false,
        };
        let lookup = CsLookupStage {
            cs: Arc::clone(&cs) as Arc<dyn ndn_store::ErasedContentStore>,
            validator: None,
        };
        let name: Name = "/m1/race".parse().unwrap();

        let a = pit_check(&check, &name, A).await;

        let wire = DataBuilder::new(name.clone(), b"d")
            .freshness(std::time::Duration::from_secs(60))
            .build();
        let mut d = PacketContext::new(wire.clone(), FaceId(UP), 0);
        d.name = Some(Arc::new(name.clone()));
        d.packet = DecodedPacket::Data(Box::new(Data::decode(wire).unwrap()));
        let Action::Continue(mut d) = matcher.process(d) else {
            panic!("D matches A's entry");
        };
        assert_eq!(d.out_faces.to_vec(), vec![FaceId(A)], "the match answers A");
        d.verified = true;
        insert.process(d).await;

        let c = pit_check(&check, &name, C).await;

        assert!(
            cs_lookup(&lookup, &pit, a).await.is_empty(),
            "A's late hit answered A a second time"
        );
        assert_eq!(
            cs_lookup(&lookup, &pit, c).await,
            vec![FaceId(C)],
            "C's hit did not answer C"
        );
        assert!(
            !pit.contains(&PitToken::from_interest(&name)),
            "C's answered entry stayed"
        );
    }

    /// A hit answers its own asker only: another downstream waiting on the
    /// entry and a persistent subscriber keep their in-records.
    #[tokio::test]
    async fn a_hit_keeps_the_other_downstreams_in_records() {
        let pit = Arc::new(Pit::new());
        let name: Name = "/m1/keep".parse().unwrap();
        let token = PitToken::from_interest(&name);
        let mut asker = interest_ctx(&name, A);
        let DecodedPacket::Interest(i) = &asker.packet else {
            unreachable!()
        };
        let nonce = i.nonce().unwrap();
        let now = now_ns();
        let mut entry = PitEntry::new(Arc::new(name.clone()), now, 4000);
        entry.add_in_record(A, nonce, now + 4_000_000_000, None, Selector::default());
        entry.add_in_record(C, 77, now + 4_000_000_000, None, Selector::default());
        entry.add_in_record_with_persistent(
            3,
            88,
            now + 4_000_000_000,
            None,
            Selector::default(),
            Some(PersistentState {
                data_count_remaining: 4,
                reap_at: now + 60_000_000_000,
                subscription_id: None,
            }),
            None,
        );
        pit.insert(token, entry);
        asker.pit_token = Some(token);

        assert!(take_hit_in_record(&pit, &asker), "the hit answers A");
        let left: Vec<u64> = pit
            .with_entry(&token, |e| e.in_records.iter().map(|r| r.face_id).collect())
            .expect("the hit removed the entry other downstreams wait on");
        assert_eq!(left, vec![C, 3]);
    }
}
