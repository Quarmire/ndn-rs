//! The receiver's half of the setup: asking a sender for a channel and judging its answer
//! (docs/specs/channel.md, Judging the sender).
//!
//! The ask is a signed Interest `<sender>/32=chan/<digest>` ([`NodeInner::sign_ask`]); the answer
//! is judged in this order, each step before the next is spent:
//!
//! 1. the Data's name is the Interest's name;
//! 2. the Data verifies as the sender's by the durable rule, from the certificates held and the
//!    at most four the session carries, fetching nothing ([`Judge::validate_asker_packet`]);
//! 3. the key that signed it is a **writer** of the space now, not revoked, not suspected
//!    ([`standing`] with `Who::Writer`): a Data from a reader is [`ChanError::SenderNotWriter`];
//! 4. a refusal is told as it is (it is signed, so it is the sender's word); a session is for the
//!    sender, space, mode **and author slot** that were asked: a slot asked and another answered
//!    is a [`ChanError::BadAnswer`] (an ask that names none takes whatever slot is answered);
//! 5. a sealed space's session names the epoch the sender judged this device by, and it equals the
//!    epoch in force here: an older one is a sender that has not caught up (`StaleEpoch`, ask
//!    again soon), a newer one waits for the record (`NotReady`);
//! 6. the wrapped key opens under this device's recipient secret with the Data's name as the AAD
//!    and is the key the session names (`S_KEY_ID`);
//! 7. the session is installed: new, or the renewal of the channel already held. The answer lists
//!    the sender's live slots (at most [`SLOTS_MAX`], one session each here, channel.md §6): a
//!    session held of a slot it no longer lists ends first, and a session for a slot not held is
//!    refused when the sender already has [`SLOTS_MAX`] live ones.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ndn_app::{AppError, Consumer};
use ndn_foundation_types::Name;
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Data, Interest, NackReason};
use ndn_security::PairKeys;
use ndn_security::confidentiality::Sealed;
use zeroize::{Zeroize, Zeroizing};

use super::channels::LIFETIME_DEFAULT;
use super::error::ChanError;
use super::key::ChannelKey;
use super::pair::{AskPair, pair_context};
use super::sessions::{Asking, EndReason, NotInstalled, RecvSession, Signing};
use super::standing::{Who, gate, standing};
use super::wire::{Answer, ChanAsk, ChannelMode, SLOTS_MAX, SessionRecord};
use crate::error::HeapError;
use crate::node::NodeInner;
use crate::rt::Instant;
use crate::trust::Judged;
use crate::wire::{chan_prefix, is_device_name, parse_space_name};

/// How long an ask waits for its answer: the Interest's lifetime and half a second.
const ASK_WAIT: Duration = Duration::from_millis(4500);

/// The lifetime of an ask's Interest.
const ASK_LIFETIME: Duration = Duration::from_secs(4);

/// The octets the ephemeral key takes at the head of a wrapped key.
const EPHEMERAL: usize = 32;

fn not_ready(space: &Name, why: impl Into<String>) -> ChanError {
    ChanError::NotReady {
        space: space.clone(),
        why: why.into(),
    }
}

fn bad_answer(sender: &Name, why: impl Into<String>) -> ChanError {
    ChanError::BadAnswer {
        sender: sender.clone(),
        why: why.into(),
    }
}

/// Whether `device` lies under a reserved prefix, `/localhost` or `/localhop`: no device of the
/// network is named so, and a command signed under such a name is what a forwarder takes from its
/// own host or its neighbour.
pub(crate) fn is_reserved(device: &Name) -> bool {
    device
        .components()
        .first()
        .is_some_and(|c| matches!(c.value.as_ref(), b"localhost" | b"localhop"))
}

impl NodeInner {
    /// Sign the ask `<device>/32=chan/<digest>` whose ApplicationParameters are `params`: an
    /// InterestSignatureInfo with this device's key as the KeyLocator, a SignatureNonce and a
    /// SignatureTime, MustBeFresh, an InterestLifetime of 4 s. The name is the only one this
    /// signs: a signed Interest of this device's key is a command anywhere that trusts the key,
    /// so `params` must decode as a `CHAN_ASK` and `device` must be no reserved prefix
    /// (`/localhost`, `/localhop`): whatever else a caller hands in is refused, never signed.
    pub(crate) fn sign_ask(&self, device: &Name, params: &[u8]) -> Result<Bytes, HeapError> {
        if is_reserved(device) {
            return Err(HeapError::BadRequest {
                why: format!(
                    "{device} lies under a reserved prefix (/localhost, /localhop): this node \
                     signs an ask only for a device of the network"
                ),
            });
        }
        if let Err(e) = ChanAsk::decode(Bytes::copy_from_slice(params)) {
            return Err(HeapError::BadRequest {
                why: format!(
                    "the {} octets given are no CHAN_ASK ({e}): this node signs the ask of a \
                     channel and nothing else, since a signed Interest of the device's key is a \
                     command wherever the key is trusted",
                    params.len()
                ),
            });
        }
        let key = self.signer.key_name();
        let mut failed = None;
        let wire = InterestBuilder::new(chan_prefix(device))
            .must_be_fresh()
            .lifetime(ASK_LIFETIME)
            .app_parameters(params.to_vec())
            .signature_time(self.now())
            .sign_sync(self.signer.sig_type(), Some(key), |region| {
                self.signer.sign_sync(region).unwrap_or_else(|e| {
                    failed = Some(e);
                    Bytes::new()
                })
            });
        if let Some(e) = failed {
            return Err(HeapError::local(format!(
                "the device key {key} did not sign the ask ({e}); the layer needs a key that \
                 signs synchronously"
            )));
        }
        self.signatures.fetch_add(1, Ordering::Relaxed);
        Ok(wire)
    }

    /// Ask the device `sender` for its channel of `mode` over `space` **without naming a slot**
    /// (the sender answers with its lowest live slot), and install the session it answers with,
    /// or renew the one held (the same channel id, a new key and lifetime).
    pub(crate) async fn chan_ask(
        &self,
        space: &Name,
        sender: &Name,
        mode: ChannelMode,
    ) -> Result<Arc<RecvSession>, ChanError> {
        self.chan_ask_slot(space, sender, mode, None).await
    }

    /// [`Self::chan_ask`] for the author `slot` the ask names (`ASK_SLOT`, also when it is 0), or
    /// for any with `None`.
    pub(crate) async fn chan_ask_slot(
        &self,
        space: &Name,
        sender: &Name,
        mode: ChannelMode,
        slot: Option<u16>,
    ) -> Result<Arc<RecvSession>, ChanError> {
        self.chan_ask_since(space, sender, mode, slot, None).await
    }

    /// [`Self::chan_ask_slot`] of a `Window` channel that names the first sequence still needed
    /// (`ASK_SINCE`): the sender replays what its window holds from there. `None` asks for no
    /// replay.
    pub(crate) async fn chan_ask_since(
        &self,
        space: &Name,
        sender: &Name,
        mode: ChannelMode,
        slot: Option<u16>,
        since: Option<u64>,
    ) -> Result<Arc<RecvSession>, ChanError> {
        // The asks of one `Ask` channel to one server are made one at a time: each gives a new
        // pair and replaces the one the server holds, so two in flight could leave this device
        // with the pair the server has already replaced.
        let _one_at_a_time = if mode == ChannelMode::Ask {
            Some(self.chan.ask_lock(space, sender).lock_owned().await)
        } else {
            None
        };
        self.chan_ask_unlocked(space, sender, mode, slot, since)
            .await
    }

    async fn chan_ask_unlocked(
        &self,
        space: &Name,
        sender: &Name,
        mode: ChannelMode,
        slot: Option<u16>,
        since: Option<u64>,
    ) -> Result<Arc<RecvSession>, ChanError> {
        if parse_space_name(space).is_none() {
            return Err(ChanError::BadName {
                name: space.clone(),
                why: "it is no space name".into(),
            });
        }
        if !is_device_name(sender) {
            return Err(ChanError::BadName {
                name: sender.clone(),
                why: "it is no device name: no keyword or digest component".into(),
            });
        }
        if is_reserved(sender) {
            return Err(ChanError::BadName {
                name: sender.clone(),
                why: "it lies under a reserved prefix (/localhost, /localhop): no device of the \
                      network is named so"
                    .into(),
            });
        }
        if *sender == self.device {
            return Err(ChanError::NotAllowed {
                space: space.clone(),
                why: "a device does not ask itself for a channel".into(),
            });
        }
        let held = self
            .space_of(space)
            .filter(|s| !s.follower)
            .ok_or_else(|| {
                not_ready(
                    space,
                    "it is not open here as a member; open it (Node::open) so its owner's entries arrive",
                )
            })?;
        let epoch = {
            let log = held.log.lock();
            gate(&log, &self.judge, Who::Listed, "channels").map_err(|e| match e {
                HeapError::NotReady { why, .. } => not_ready(space, why),
                HeapError::NotAllowed { why, .. } => ChanError::NotAllowed {
                    space: space.clone(),
                    why,
                },
                other => ChanError::Local {
                    reason: other.to_string(),
                },
            })?;
            log.sealed().then(|| log.fold.in_force()).flatten()
        };
        // The ask is in flight from here: the channel being let go after this point makes its
        // answer stale (see `Asking`).
        let asking = self.chan.sessions.asking(space, mode);
        // A session held is renewed; with none (a first ask, or the last `Items` let it go) the
        // sender must treat this device as new whatever it remembers of it: its `HELLO`, its
        // names, its replay. That is judged per author slot: holding one slot of the sender says
        // nothing of another's welcome. An ask that names no slot is answered with the sender's
        // lowest live slot, which this device knows from the slots its held sessions list.
        let new = match slot {
            Some(slot) => self
                .chan
                .sessions
                .find_slot(space, sender, mode, slot)
                .is_none_or(|s| s.ended().is_some()),
            None => !self.chan.sessions.holds_lowest(space, sender, mode),
        };
        asking.made_new(new);
        let ask = ChanAsk {
            space: space.clone(),
            prefix: Name::root(),
            mode,
            recipient: self.recipient().public(),
            carriers: self
                .chan
                .rings
                .ask_carriers(!self.chan_reads_only(space, mode)),
            lifetime: LIFETIME_DEFAULT,
            epoch,
            since,
            slot,
            new,
            chain: self.signer_chain(),
        };
        let params = ask.encode().map_err(|e| ChanError::Local {
            reason: format!("the ask cannot be written: {e}"),
        })?;
        let wire = self
            .sign_ask(sender, &params)
            .map_err(|e| ChanError::Local {
                reason: e.to_string(),
            })?;
        let interest = Interest::decode(wire.clone()).map_err(|e| ChanError::Local {
            reason: format!("the signed ask does not decode: {e}"),
        })?;
        let name = (*interest.name).clone();
        // What the judges say now is what a verdict about the answer stands for.
        let generation = self.judge.generation();
        self.chan.stats.asked.bump();
        let data = Consumer::new(Arc::clone(&self.conn))
            .fetch_wire(wire, ASK_WAIT)
            .await
            .map_err(|e| match e {
                AppError::Nacked {
                    reason: Some(NackReason::NoRoute),
                } => ChanError::NotAnswered {
                    sender: sender.clone(),
                },
                AppError::Nacked {
                    reason:
                        Some(NackReason::NotYet | NackReason::Congestion | NackReason::Duplicate),
                } => ChanError::Busy {
                    sender: sender.clone(),
                },
                AppError::Timeout | AppError::Nacked { .. } | AppError::Closed => {
                    ChanError::Unreachable {
                        sender: sender.clone(),
                    }
                }
                other => bad_answer(sender, other.to_string()),
            })?;
        self.chan_take_answer(space, sender, mode, slot, &name, data, generation, &asking)
            .await
    }

    /// Judge the answer `data` to the ask named `name`, and install what it gives (the module docs
    /// list the steps). `generation` is what [`Judge::generation`] read before the ask went out;
    /// `asking` is the ask's ticket ([`Asking`]): an answer to an ask that began before the
    /// channel was let go installs no session ([`ChanError::Superseded`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn chan_take_answer(
        &self,
        space: &Name,
        sender: &Name,
        mode: ChannelMode,
        slot: Option<u16>,
        name: &Name,
        data: Data,
        generation: u64,
        asking: &Asking<'_>,
    ) -> Result<Arc<RecvSession>, ChanError> {
        // 1. The name.
        if *data.name != *name {
            return Err(bad_answer(
                sender,
                format!("it is named {}, not the ask's {name}", data.name),
            ));
        }
        let content = data
            .content()
            .cloned()
            .ok_or_else(|| bad_answer(sender, "it has no content"))?;
        let answer = Answer::decode(content).map_err(|e| bad_answer(sender, e.to_string()))?;
        // 2. The signature: the sender's, from the certificates held and carried.
        let carried = match &answer {
            Answer::Session(s) => s.certs.clone(),
            Answer::Refusal(_) => Vec::new(),
        };
        let (key, key_digest) = match self
            .judge
            .validate_asker_packet(&data, sender, space, &carried)
            .await
        {
            Judged::Valid(v) => (v.key, v.key_digest),
            Judged::Refused(why) => {
                return Err(bad_answer(
                    sender,
                    format!("its signature is refused ({why}): it is not the sender's"),
                ));
            }
            Judged::Pending(waiting) => {
                return Err(bad_answer(
                    sender,
                    format!(
                        "it cannot be verified from the certificates held and carried ({waiting}); \
                         nothing is fetched for a channel"
                    ),
                ));
            }
        };
        // The key checkpoints of this channel are verified under: the public key of the
        // certificate that vouched for the key the answer was signed with.
        let signer_public = self.judge.ed25519_key_of(&data.name, space, &key_digest);
        let held = self
            .space_of(space)
            .filter(|s| !s.follower)
            .ok_or_else(|| not_ready(space, "the space is no longer open here as a member"))?;
        let (session, replay, ended, ring_offer) = {
            let log = held.log.lock();
            // 3. The sender is a writer now.
            if let Err(why) = standing(&log, &self.judge, &key, Who::Writer) {
                return Err(ChanError::SenderNotWriter {
                    sender: sender.clone(),
                    space: space.clone(),
                    why: format!("{why:?}"),
                });
            }
            // 4. A refusal is the sender's word.
            let record = match answer {
                Answer::Refusal(r) => {
                    return Err(ChanError::Refused {
                        sender: sender.clone(),
                        code: r.code,
                        text: r.text,
                        retry_ms: r.retry_ms,
                    });
                }
                Answer::Session(record) => *record,
            };
            if record.sender != *sender || record.space != *space || record.mode != mode {
                return Err(bad_answer(
                    sender,
                    "the session is not for the sender, space and mode that were asked",
                ));
            }
            if let Some(asked) = slot
                && record.slot != asked
            {
                return Err(bad_answer(
                    sender,
                    if asked != 0 && record.slot == 0 {
                        "the sender predates author slots (its session names no slot): ask without \
                         a slot"
                            .to_string()
                    } else {
                        format!(
                            "the session is for author slot {}, not the slot {asked} that was \
                             asked: ask again for the slot, or without one",
                            record.slot
                        )
                    },
                ));
            }
            // 5. The epoch.
            if log.sealed() {
                let in_force = log.fold.in_force();
                if record.audience_epoch != in_force {
                    let known = record
                        .audience_epoch
                        .as_ref()
                        .is_some_and(|e| log.fold.epoch_body(e).is_some());
                    return Err(ChanError::Refused {
                        sender: sender.clone(),
                        code: if known {
                            super::wire::RefusalCode::StaleEpoch
                        } else {
                            super::wire::RefusalCode::NotReady
                        },
                        text: if known {
                            "the sender judged this device by an epoch that is no longer in force \
                         here: it has not caught up with the record; ask again in a moment"
                                .into()
                        } else {
                            "the sender judged this device by an epoch this device does not hold \
                         yet: wait for the record that carries it, then ask again"
                                .into()
                        },
                        retry_ms: if known { 1000 } else { 2000 },
                    });
                }
            }
            // 6. The key (and, for an `Ask` channel, the pair of the same agreement).
            let (channel_key, pair, ring) = if mode == ChannelMode::Ask {
                if record.ring().is_some() {
                    return Err(bad_answer(
                        sender,
                        "an `Ask` channel carries no frame, so it offers no ring (kind 5)",
                    ));
                }
                let (key, keys) = unwrap_session_pair(self, &record, name, sender)
                    .map_err(|why| bad_answer(sender, why))?;
                (key, Some(keys), None)
            } else {
                let (key, ring) = unwrap_session_key(self, &record, name)
                    .map_err(|why| bad_answer(sender, why))?;
                (key, None, ring)
            };
            // The ring's secret is held in a zeroing box from here, and the copy it came from is
            // zeroed.
            let mut ring = ring;
            let ring_offer = record.ring().zip(ring.map(Zeroizing::new));
            ring.zeroize();
            let (record_id, record_epoch, record_aead) = (record.id, record.key_epoch, record.aead);
            // 7. Installed.
            let judged_at = (generation, log.fold.version().load(Ordering::SeqCst));
            let now = Instant::now();
            // The answer is the sender's signed word on the slots it has live (at most eight,
            // this session's among them): a session of its slots this device holds that it does
            // not list is over at the sender, so it ends here. What is held for a sender is
            // always within its newest list, never more than eight sessions whatever the sender
            // lists (a refusal below leaves the ended ones to the next maintenance pass to tell).
            let ended = self
                .chan
                .sessions
                .end_unlisted(space, sender, mode, &record.slots, asking);
            let existing = self.chan.sessions.get(record.id).filter(|s| {
                s.ended().is_none()
                    && s.space() == space
                    && s.sender() == sender
                    && s.mode() == mode
                    && s.slot() == record.slot
            });
            let signing = Signing {
                key,
                public: signer_public,
            };
            let (session, replay) = match existing {
                Some(session) => {
                    // One step: the sender's key and its checkpoint key change with the renewal,
                    // so a checkpoint that arrives meanwhile is judged under a consistent session.
                    session.renewed(&record, channel_key, signing, judged_at, now);
                    (session, None)
                }
                None => {
                    let session = Arc::new(RecvSession::new(
                        &record,
                        channel_key,
                        signing,
                        Arc::clone(&self.judge),
                        log.fold.version(),
                        judged_at,
                        now,
                    ));
                    // Frames of this channel that reached this device before its session did are
                    // held; from here they are taken in first, in the order they arrived, and a frame
                    // that arrives meanwhile queues behind them.
                    let replay = self.chan.rx.begin_replay(record.id);
                    match self
                        .chan
                        .sessions
                        .insert_asked(Arc::clone(&session), asking)
                    {
                        Ok(()) => {}
                        Err(NotInstalled::Stale) => {
                            return Err(self.chan_route_abandon(record.id, sender, asking));
                        }
                        Err(NotInstalled::IdHeld(held)) => {
                            return Err(bad_answer(
                                sender,
                                format!(
                                    "its session names the channel id {:016x}, which this device \
                                     holds for {}'s {:?} channel over {} at author slot {}: an id \
                                     belongs to one channel, so nothing was installed",
                                    record.id, held.sender, held.mode, held.space, held.slot
                                ),
                            ));
                        }
                        Err(NotInstalled::Full) => {
                            return Err(bad_answer(
                                sender,
                                format!(
                                    "this device already holds {SLOTS_MAX} sessions of its \
                                     channels of this space and mode (the most a sender may \
                                     have, one for each author slot), none of slot {}: nothing \
                                     was installed; ask again for a slot it lists, or after one \
                                     of these sessions has ended",
                                    record.slot
                                ),
                            ));
                        }
                    }
                    (session, Some(replay))
                }
            };
            if let Some(keys) = pair {
                self.chan.ask_pairs.set(
                    session.id(),
                    AskPair::new(&keys, record_aead, record_id, record_epoch, Instant::now()),
                );
            }
            self.chan.stats.installed.bump();
            (session, replay, ended, ring_offer)
        };
        // The `Items` that took a session the answer ended are told, as for an `END`: the
        // author's slot is over while the sender's others go on.
        for old in &ended {
            self.chan
                .rx
                .end_channel(&self.chan.sessions, old.id(), &EndReason::Closed);
        }
        // The route this session came over is kept from now: the first `Keep` goes out at once,
        // and one for every ask made as new, which the sender welcomed and waits a `Keep` for.
        // A session that offers a ring this node can attach to is carried by it: the route is
        // given up with one `Unsub` and no `Keep` follows. Any other is kept as before.
        // A session held for attached readers alone is carried by the route: the node reads no
        // frame of it, so it attaches to no ring (its ask listed none).
        let carried = match ring_offer {
            Some((params, secret)) if !self.chan_reads_only(space, mode) => {
                self.chan_ring_attach(&session, params, secret).await
            }
            _ => false,
        };
        if !carried {
            self.chan_route_installed(&session, asking.was_new());
        }
        let is_new = replay.is_some();
        if let Some(replay) = replay {
            self.chan_replay_held(session.id(), replay).await;
        }
        if is_new {
            self.chan_session_installed(&session);
        }
        Ok(session)
    }

    /// Ask, in the background and once each, every slot of `slots` of `sender`'s channel of `mode`
    /// over `space` that this device holds no usable session of: the siblings a session's answer
    /// listed (`S_SLOTS`). One ask for each slot, one after the other, so a sender with eight
    /// slots is asked eight times, within the burst of its per-asker bucket. An ask that fails is
    /// logged and not repeated here: the next answer that lists the slot (a renewal) asks again.
    pub(crate) fn chan_ask_siblings(
        &self,
        space: &Name,
        sender: &Name,
        mode: ChannelMode,
        slots: &[u16],
    ) {
        let now = Instant::now();
        let missing: Vec<u16> = slots
            .iter()
            .copied()
            .filter(|slot| {
                !self
                    .chan
                    .sessions
                    .find_slot(space, sender, mode, *slot)
                    .is_some_and(|s| s.usable(now))
            })
            .collect();
        if missing.is_empty() {
            return;
        }
        let (space, sender) = (space.clone(), sender.clone());
        let node = self.arc();
        self.tasks.spawn(async move {
            for slot in missing {
                if let Err(why) = node
                    .chan_ask_slot(&space, &sender, mode, Some(slot))
                    .await
                {
                    tracing::debug!(%space, %sender, ?mode, slot, "asking a sibling slot failed: {why}");
                }
            }
        });
    }
}

/// The key `record` wraps to this device, opened under its recipient secret with `name` as the AAD
/// and checked against the key id the session names; and the secret of the ring it offers. A
/// session that offers a ring (kind 5) wraps 64 octets, `K || ring secret`, and one that offers
/// none wraps 32: the other combinations are malformed, whoever signed them.
pub(crate) fn unwrap_session_key(
    node: &NodeInner,
    record: &SessionRecord,
    name: &Name,
) -> Result<(ChannelKey, Option<[u8; 32]>), String> {
    let (opened, ring) = open_wrap(node.recipient(), &record.wrap, name)?;
    let key = ChannelKey::from_bytes(opened);
    if key.id() != record.key_id {
        return Err("the key it wraps is not the key it names (S_KEY_ID)".into());
    }
    let offers = record
        .carriers
        .iter()
        .any(|c| c.kind == super::wire::carrier::RING);
    match (offers, ring) {
        (true, None) => Err(
            "the session offers a ring (kind 5) and its wrap holds the 32 octets of a key and \
             no ring secret: a ring session wraps 64 octets, the key and the ring's secret"
                .into(),
        ),
        (false, Some(_)) => Err(
            "the session offers no ring (no kind 5) and its wrap holds 64 octets, a key and a \
             ring's secret: only a ring session wraps a secret beside the key"
                .into(),
        ),
        (_, ring) => Ok((key, ring)),
    }
}

/// [`unwrap_session_key`] for an `Ask` channel, and the pair keys of the same agreement, bound to
/// the space, the channel, the key epoch, this device and `server`.
pub(crate) fn unwrap_session_pair(
    node: &NodeInner,
    record: &SessionRecord,
    name: &Name,
    server: &Name,
) -> Result<(ChannelKey, PairKeys), String> {
    let wrap = &record.wrap;
    if wrap.len() <= EPHEMERAL {
        return Err("the wrapped key is too short".into());
    }
    let ephemeral = <[u8; 32]>::try_from(&wrap[..EPHEMERAL]).expect("32 octets");
    let sealed = Sealed::from_bytes(&wrap[EPHEMERAL..])
        .map_err(|e| format!("the wrapped key is malformed ({e})"))?;
    let context = pair_context(
        &record.space,
        record.id,
        record.key_epoch,
        &node.device,
        server,
    );
    let (opened, keys) = node
        .recipient()
        .unwrap_ck_pair(&ephemeral, &sealed, &name.encode_to_tlv(), &context)
        .map_err(|_| {
            "the key does not open under this device's recipient secret with the Data's name \
             as its AAD: it was wrapped to another device, or to another name"
                .to_string()
        })?;
    let key = ChannelKey::from_bytes(*opened.expose());
    if key.id() != record.key_id {
        return Err("the key it wraps is not the key it names (S_KEY_ID)".into());
    }
    Ok((key, keys))
}

/// The key `wrap` (the ephemeral key, then the sealed plaintext) hides, opened with `recipient`
/// and `name` as the AAD, and the secret of the ring beside it: the plaintext is the 32 octets of
/// the key, or `K || ring secret`, 64 octets, when the session offers a ring (SHAPES-RING §4.2).
/// Any other length is refused here; whether the length is the one the session's carriers call
/// for is [`unwrap_session_key`]'s to say.
pub(crate) fn open_wrap(
    recipient: &ndn_security::confidentiality::RecipientKey,
    wrap: &[u8],
    name: &Name,
) -> Result<([u8; 32], Option<[u8; 32]>), String> {
    if wrap.len() <= EPHEMERAL {
        return Err("the wrapped key is too short".into());
    }
    let ephemeral = <[u8; 32]>::try_from(&wrap[..EPHEMERAL]).expect("32 octets");
    let sealed = Sealed::from_bytes(&wrap[EPHEMERAL..])
        .map_err(|e| format!("the wrapped key is malformed ({e})"))?;
    let opened = recipient
        .unwrap_secret(&ephemeral, &sealed, &name.encode_to_tlv())
        .map_err(|_| {
            "the key does not open under this device's recipient secret with the Data's name \
             as its AAD: it was wrapped to another device, or to another name"
                .to_string()
        })?;
    let mut key = [0u8; 32];
    match opened.len() {
        32 => {
            key.copy_from_slice(&opened);
            Ok((key, None))
        }
        64 => {
            let mut ring = [0u8; 32];
            key.copy_from_slice(&opened[..32]);
            ring.copy_from_slice(&opened[32..]);
            Ok((key, Some(ring)))
        }
        other => Err(format!(
            "the wrapped secret holds {other} octets: 32 (the key) or 64 (the key and a ring's \
             secret) are the only wraps a session has"
        )),
    }
}
