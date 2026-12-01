//! The sender's half of the setup: judging an ask `<this device>/32=chan/<digest>` and answering
//! it with a signed session or a signed refusal (docs/specs/channel.md, Judging the asker).
//!
//! The steps run cheapest first, so a stranger costs nothing and a member costs one signature
//! verification. Each step that refuses without a word answers a Nack, and nothing is signed for
//! it:
//!
//! 1. the name is `<this device>/32=chan/<digest>`, the ApplicationParameters are at most 8 KiB
//!    and hash to the digest, the ask parses;
//! 2. the KeyLocator names a device key and the space is open here as a member;
//! 3. the lookup budget (per ingress face and for the node: [`super::gates`]), then the key
//!    **stands** ([`standing`], `Who::Listed`: a person the space lists, owner-capable, not
//!    revoked, not suspected) by the entries held now: else `NoRoute`; over the budget,
//!    `Congestion`;
//! 4. the ask's `SignatureTime` is within 120 s of this device's clock (the one wall-clock
//!    reading of the setup): else `NoRoute`;
//! 5. the budget of signature verifications (per ingress face, under a ceiling of the node's),
//!    charged one unit **for every signature walk** step 6 makes, the first included: over it,
//!    `Congestion`;
//! 6. the signature verifies from the certificates held and the at most four carried, fetching
//!    nothing ([`Judge::validate_interest_within`]): `Pending` is `NotYet`, a refusal `NoRoute`;
//! 7. the ask is no replay (the replay guard of the signed Interest): `Duplicate`;
//! 8. the asker key's token bucket (4 a second, burst 8), charged only now that the key is the
//!    asker's: else `Congestion`.
//!
//! Then the asker is a verified member and may be answered with a **signed** record:
//! standing again (the entries may have moved while the signature was checked), this device a
//! writer of the space, a sealed space's audience of the epoch in force, the carriers (the stream
//! is dropped from what an ask lists when the first hop toward the asker has none, and a mode
//! that needs one is then refused `NoStream`), the caps;
//! a refusal here is a signed `CHAN_REFUSAL` that says why and what to do. Otherwise the sender's
//! welcome is queued on the stream (an `ASK_NEW` claim by a listed device only if the channel's
//! replay limiter admits it, else `Busy` with the time to wait), the key is wrapped to the ask's
//! recipient and the session is signed, `FreshnessPeriod` 0.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Interest, NackReason};
use ndn_security::PairKeys;
use ndn_security::ReplayCheck;
use ndn_security::Signer;
use ndn_security::cert_name::key_name_of;
use ndn_security::confidentiality::{ContentKey, wrap_ck_to_pair, wrap_secret_to};
use ndn_transport::FaceId;
use sha2::{Digest, Sha256};

use super::aead::Aead;

use super::channels::{Admitted, Asker, Cap, receivers_cap};
use super::delegate::{Remote, StateFailed, Welcome};
use super::key::ChannelKey;
use super::pair::{PAIR_LIFETIME_MAX, PairOwner, ServerPair, pair_context};
use super::standing::{Who, chain_lasts, gate, standing};
use super::tx::{ClaimRefused, Terms};
use super::wire::{
    ASK_MAX, CarrierOffer, ChanAsk, ChannelMode, RefusalCode, RefusalRecord, RingParams,
    SessionRecord, Window, carrier,
};
use crate::error::HeapError;
use crate::node::NodeInner;
use crate::rt::Instant;
use crate::seal;
use crate::trust::InterestJudged;
use crate::wire::{device_of, parse_chan_name, parse_space_name};

/// The largest frame a session names for a datagram carrier: what one QUIC datagram carries at
/// the smallest path MTU.
pub(crate) const FRAME_MAX: u64 = 1200;

/// How far (milliseconds) an ask's `SignatureTime` may be from this device's clock: 120 s. An ask
/// is therefore good for 240 s in all, which the replay guard remembers
/// ([`REPLAY_PER_KEY`](super::hub::REPLAY_PER_KEY)).
pub(crate) const ASK_CLOCK_WINDOW_MS: u64 = 120_000;

/// What a `Window` channel replays when the asker asked for no more: 256 messages, 1 MiB, 10 s.
pub(crate) const WINDOW: Window = Window {
    messages: 256,
    bytes: 1024 * 1024,
    ms: 10_000,
};

/// The octets of a wrapped key: the ephemeral key, the nonce, the tag and the key.
const WRAP_LEN: usize = 32 + 12 + 16 + 32;

/// What the sender answers an ask with.
#[derive(Debug)]
pub(crate) enum ChanAnswer {
    /// A signed Data that sets up no route: a refusal. Sent with `NoCache` and no route label
    /// ([`setup_headers`](super::route::setup_headers)).
    Data(Bytes),
    /// The signed session of channel `id`: sent with `NoCache` and the route label
    /// `SideRoute { id, ttl: SIDE_TTL }`, so each forwarder on its reverse path installs a route
    /// for the frames that follow.
    Session {
        /// The signed Data.
        wire: Bytes,
        /// The channel id the label names.
        id: u64,
    },
    /// A Nack and nothing else.
    Nack(NackReason),
}

/// A signed Data `name` with `content`, `FreshnessPeriod` 0, by `signer`.
fn signed(signer: &dyn Signer, name: &Name, content: &[u8]) -> Result<Bytes, HeapError> {
    let builder = DataBuilder::new(name.clone(), content).freshness(Duration::ZERO);
    seal::sign(builder, signer).map_err(HeapError::local)
}

/// The signed session Data `name` for the receiver whose recipient key is `recipient`: `record`
/// with its key wrapped to that key, the Name TLV of the Data as the AAD, so the key opens only
/// under that name and only with that recipient's secret. With `ring` (a session that offers
/// kind 5) what is wrapped is `K || ring secret`, 64 octets, under the same KEK and AAD; the
/// ring's secret is nowhere else in the session.
pub(crate) fn session_data(
    signer: &dyn Signer,
    name: &Name,
    mut record: SessionRecord,
    key: &ChannelKey,
    recipient: &[u8; 32],
    ring: Option<&[u8; 32]>,
) -> Result<Bytes, HeapError> {
    let mut secret = zeroize::Zeroizing::new(key.expose().to_vec());
    if let Some(ring) = ring {
        secret.extend_from_slice(ring);
    }
    let (ephemeral, sealed) = wrap_secret_to(recipient, &secret, &name.encode_to_tlv())
        .map_err(|e| HeapError::local(format!("the key cannot be wrapped to the asker: {e}")))?;
    let mut wrap = ephemeral.to_vec();
    wrap.extend_from_slice(&sealed.to_bytes());
    record.wrap = Bytes::from(wrap);
    record.key_id = key.id();
    let content = record
        .encode()
        .map_err(|e| HeapError::local(format!("the session cannot be written: {e}")))?;
    signed(signer, name, &content)
}

/// [`session_data`] for an `Ask` channel: the key is wrapped to the asker's recipient key as
/// before, and from the **same** agreement the pair keys of the channel path are derived, bound
/// to `context` ([`super::pair::pair_context`]). The session record is the one every mode gets;
/// the pair is what only this server and this asker device hold.
pub(crate) fn session_data_pair(
    signer: &dyn Signer,
    name: &Name,
    mut record: SessionRecord,
    key: &ChannelKey,
    recipient: &[u8; 32],
    context: &[u8],
) -> Result<(Bytes, PairKeys), HeapError> {
    let content = ContentKey::from_bytes(*key.expose());
    let (ephemeral, sealed, pair) =
        wrap_ck_to_pair(recipient, &content, &name.encode_to_tlv(), context).map_err(|e| {
            HeapError::local(format!("the key cannot be wrapped to the asker: {e}"))
        })?;
    let mut wrap = ephemeral.to_vec();
    wrap.extend_from_slice(&sealed.to_bytes());
    record.wrap = Bytes::from(wrap);
    record.key_id = key.id();
    let content = record
        .encode()
        .map_err(|e| HeapError::local(format!("the session cannot be written: {e}")))?;
    Ok((signed(signer, name, &content)?, pair))
}

/// The signed refusal Data `name`.
pub(crate) fn refusal_data(
    signer: &dyn Signer,
    name: &Name,
    refusal: &RefusalRecord,
) -> Result<Bytes, HeapError> {
    signed(signer, name, &refusal.encode())
}

/// How a verdict that is not an answer ends.
enum Verdict {
    /// Nack, nothing signed.
    Nack(NackReason),
    /// A signed refusal.
    Refuse(RefusalRecord),
    /// The asker is admitted: sign the session.
    Admit(Box<Admitted>, ChanAsk, Box<AskerFacts>),
}

/// What the judgement found of the asker, for the pair an `Ask` channel gives it.
struct AskerFacts {
    /// The asker's device.
    device: Name,
    /// Its person.
    person: Name,
    /// The key that signed the ask.
    key: Name,
    /// `(trust generation, fold version)` it was judged by.
    judged_at: (u64, u64),
    /// The space's fold version itself, which the pair keeps: with the trust generation it says
    /// at each query whether the asker's standing may have moved.
    fold: Arc<AtomicU64>,
    /// When the ask was admitted: the instant its receiver was made at.
    at: Instant,
    /// How long the certificates of the asker's chain last, if any of them ends
    /// ([`chain_lasts`]): the pair ends with the first.
    lapse: Option<Duration>,
    /// The ask was let through a first hop with no stream because it lists the ring.
    ring_hop: bool,
}

fn refuse(code: RefusalCode, text: impl Into<String>, retry_ms: u64) -> Verdict {
    Verdict::Refuse(RefusalRecord {
        code,
        text: text.into(),
        retry_ms,
    })
}

/// What a refused `ASK_NEW` claim is told: why and what to do (the refusal is `Busy`).
fn claim_refused_text(claim: ClaimRefused) -> String {
    let why = if claim.soon {
        "this channel was replayed to a receiver in the last second"
    } else {
        "this channel's stream queue has no room for what a new receiver is sent"
    };
    format!(
        "your ask says you hold no session, and the sender welcomes one such ask a second for \
         a channel (HELLO, names, standing values, replay): {why}; ask again after {} ms, with \
         the same ask",
        claim.retry_ms
    )
}

impl NodeInner {
    /// Answer one ask (see the module docs for the order of the judgement).
    pub(crate) async fn chan_answer(
        &self,
        interest: &Interest,
        ingress: Option<FaceId>,
    ) -> ChanAnswer {
        let name = (*interest.name).clone();
        match self.chan_judge(interest, ingress).await {
            Verdict::Nack(reason) => ChanAnswer::Nack(reason),
            Verdict::Refuse(refusal) => self.chan_refusal(&name, &refusal),
            Verdict::Admit(admitted, ask, who) => {
                if let Some(remote) = admitted.remote.clone() {
                    return self
                        .chan_answer_remote(&name, *admitted, ask, *who, remote)
                        .await;
                }
                // The channel's ring, offered once by the host, before anything is queued: its
                // carrier takes the channel's frames, and the welcome waits for the receiver's
                // attach in it.
                let ring = self.chan_ring(&ask, &admitted).await;
                if ring.is_none() && who.ring_hop {
                    // The ask was let through a hop with no stream for the ring's sake, and the
                    // host offered none: the hop is judged after all, and the place the ask took
                    // is given back.
                    self.chan.channels.unadmit(
                        &ask.space,
                        ask.mode,
                        admitted.slot,
                        &who.device,
                        who.at,
                        admitted.fresh,
                    );
                    return self.chan_refusal(
                        &name,
                        &RefusalRecord {
                            code: RefusalCode::NoStream,
                            text: "the path from this sender to you has no ordered stream (a hop \
                                   carries datagrams only, as an Ethernet segment does), and \
                                   this sender's host offered no ring to carry the channel \
                                   instead: ask with Latest, or put the value instead"
                                .into(),
                            retry_ms: 0,
                        },
                    );
                }
                // What the session says of this sender, and the frames queued on the stream
                // after it. A claim the limiter refuses queues nothing and is told so. An `Ask`
                // channel sends no frame of its own: nothing is welcomed, nothing queued.
                let terms = if ask.mode == ChannelMode::Ask {
                    Terms {
                        table: Vec::new(),
                        window: None,
                        frame_max: FRAME_MAX,
                        seq: admitted.seq,
                        ckpt_ms: 0,
                    }
                } else {
                    match self.chan_tx_welcome(&ask, &admitted, ring.as_ref()) {
                        Ok(terms) => terms,
                        Err(claim) => {
                            return self.chan_refusal(
                                &name,
                                &RefusalRecord {
                                    code: RefusalCode::Busy,
                                    text: claim_refused_text(claim),
                                    retry_ms: claim.retry_ms,
                                },
                            );
                        }
                    }
                };
                let offered = ring.as_deref().map(|ring| (&ring.params, ring.secret()));
                match self.chan_session(&name, &admitted, &ask, &who, terms, offered) {
                    Ok((wire, pair)) => {
                        // The pair is held before the session leaves: the asker may query the
                        // moment it has the Data.
                        if let Some((keys, aead)) = pair {
                            let owner = PairOwner {
                                space: ask.space.clone(),
                                channel: admitted.id,
                                key_epoch: admitted.key_epoch,
                                device: who.device.clone(),
                                person: who.person.clone(),
                                key: who.key.clone(),
                                stream: ask.carriers.contains(&carrier::STREAM),
                            };
                            let now = Instant::now();
                            // The pair lives its session's lifetime and the grace, and not
                            // past the asker's certificates: after one lapses the signed path
                            // refuses her ask and her query, so the channel does not answer her.
                            let full = Duration::from_secs(admitted.lifetime)
                                + super::channels::LEASE_GRACE;
                            let lease = now + who.lapse.map_or(full, |lapse| lapse.min(full));
                            let pair = ServerPair::new(
                                &keys,
                                aead,
                                owner,
                                who.judged_at,
                                Arc::clone(&who.fold),
                                lease,
                            );
                            if self.chan.pairs.install(pair, now).is_err() {
                                // A setup refused holds nothing: not the place it took in the
                                // channel, nor in the table of its person's devices.
                                self.chan.channels.unadmit(
                                    &ask.space,
                                    ask.mode,
                                    admitted.slot,
                                    &who.device,
                                    who.at,
                                    admitted.fresh,
                                );
                                return self.chan_refusal(
                                    &name,
                                    &RefusalRecord {
                                        code: RefusalCode::TooMany,
                                        text: "this device holds as many query pairs as it may \
                                               (16,384): ask again later, or ask a device that \
                                               serves fewer askers"
                                            .into(),
                                        retry_ms: 30_000,
                                    },
                                );
                            }
                        }
                        self.signatures
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        self.chan.stats.answered.bump();
                        ChanAnswer::Session {
                            wire,
                            id: admitted.id,
                        }
                    }
                    Err(e) => {
                        tracing::warn!("a channel session cannot be signed: {e}");
                        ChanAnswer::Nack(NackReason::NoRoute)
                    }
                }
            }
        }
    }

    /// Answer an ask admitted to a channel whose frames an attached app seals (R9, SHAPES-RING
    /// §6.1, §6.2 item 4): the judgement and the admission were the same as for any channel, and
    /// only the three inputs of a session that are the app's are fetched now, from the app, within
    /// the holder's bound ([`Remote::state`]): past it no session is signed, the asker is told
    /// `Busy` with the time to wait, and the place the ask took is given back. The session is the
    /// one every channel gets, with the app's origin ring (kind 5, its audience secret in the
    /// wrap), `S_AUTHOR`, the slot and its siblings; the app is then told the receiver it is to
    /// welcome.
    async fn chan_answer_remote(
        &self,
        name: &Name,
        admitted: Admitted,
        ask: ChanAsk,
        who: AskerFacts,
        remote: Arc<dyn Remote>,
    ) -> ChanAnswer {
        let unadmit = || {
            self.chan.channels.unadmit(
                &ask.space,
                ask.mode,
                admitted.slot,
                &who.device,
                who.at,
                admitted.fresh,
            );
        };
        // An ask let through a hop with no stream for the ring's sake finds no ring here: the hop
        // is judged after all (a delegated channel's frames reach a receiver by the route, whose
        // first hop is that one), and the place the ask took is given back.
        if who.ring_hop {
            unadmit();
            return self.chan_refusal(
                name,
                &RefusalRecord {
                    code: RefusalCode::NoStream,
                    text: "the path from this sender to you has no ordered stream (a hop carries \
                           datagrams only, as an Ethernet segment does), and the channel for \
                           this space is written by an app of this device, whose frames reach a \
                           receiver by the route and not by a ring: put the value instead, or \
                           ask from a link that carries streams"
                        .into(),
                    retry_ms: 0,
                },
            );
        }
        let state = match remote.state().await {
            Ok(state) => state,
            Err(StateFailed::Gone) => {
                unadmit();
                return ChanAnswer::Nack(NackReason::NoRoute);
            }
            Err(StateFailed::Silent) => {
                unadmit();
                return self.chan_refusal(
                    name,
                    &RefusalRecord {
                        code: RefusalCode::Busy,
                        text: "the program that writes this channel did not answer this device \
                               within 250 ms, so no session was made: ask again after the \
                               time given, with the same ask"
                            .into(),
                        retry_ms: 250,
                    },
                );
            }
        };
        if ask.mode == ChannelMode::Window && state.window.is_none() {
            unadmit();
            tracing::warn!(
                channel = admitted.id,
                "an attached app gave no window for its Window channel"
            );
            return self.chan_refusal(
                name,
                &RefusalRecord {
                    code: RefusalCode::NotReady,
                    text: "the program that writes this Window channel did not say what it \
                           replays: ask again in a moment"
                        .into(),
                    retry_ms: 1000,
                },
            );
        }
        let stream = ask.carriers.contains(&carrier::STREAM);
        let terms = Terms {
            table: state.table,
            window: state.window.filter(|_| ask.mode == ChannelMode::Window),
            frame_max: state.frame_max,
            seq: state.seq,
            // A receiver behind a hop with no stream is given no checkpoints, as for a channel
            // this node seals itself.
            ckpt_ms: if stream { state.ckpt_ms } else { 0 },
        };
        // Kind 5 is not offered: the app named its ring before the holder made the channel's id,
        // so a receiver cannot derive its name from the session (it would find `NotHere` and
        // fall back on the route a second late). The ring is reached by the app's siblings
        // through `READ_OPENED`'s explicit address and by the forwarder through `attach_relay`;
        // a stock receiver, on this host or another, reads the route.
        let wire = match self.chan_session(name, &admitted, &ask, &who, terms, None) {
            Ok((wire, _)) => wire,
            Err(e) => {
                unadmit();
                tracing::warn!("a delegated channel's session cannot be signed: {e}");
                return ChanAnswer::Nack(NackReason::NoRoute);
            }
        };
        // The app queues the welcome before the receiver can attach.
        let welcome = if admitted.fresh {
            Some(Welcome::Fresh)
        } else if admitted.claim {
            Some(Welcome::Claim)
        } else {
            ask.since
                .filter(|_| ask.mode == ChannelMode::Window)
                .map(Welcome::Since)
        };
        if let Some(welcome) = welcome {
            remote.receiver_added(welcome);
        }
        self.signatures
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.chan.stats.answered.bump();
        ChanAnswer::Session {
            wire,
            id: admitted.id,
        }
    }

    /// The signed refusal `refusal` as the answer to the ask named `name`.
    fn chan_refusal(&self, name: &Name, refusal: &RefusalRecord) -> ChanAnswer {
        self.chan.stats.refused.bump();
        match refusal_data(&*self.signer, name, refusal) {
            Ok(wire) => {
                self.signatures
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                ChanAnswer::Data(wire)
            }
            Err(e) => {
                tracing::warn!("a channel refusal cannot be signed: {e}");
                ChanAnswer::Nack(NackReason::NoRoute)
            }
        }
    }

    /// The signed session for `ask`, as `admitted` gives it, saying `terms` of this sender. For
    /// an `Ask` channel the key is wrapped with the pair the asker device `who` will hold, which
    /// is returned with the AEAD the session names.
    #[allow(clippy::type_complexity)]
    fn chan_session(
        &self,
        name: &Name,
        admitted: &Admitted,
        ask: &ChanAsk,
        who: &AskerFacts,
        terms: Terms,
        ring: Option<(&RingParams, &[u8; 32])>,
    ) -> Result<(Bytes, Option<(PairKeys, Aead)>), HeapError> {
        let mut carriers: Vec<CarrierOffer> = [carrier::DATAGRAM, carrier::STREAM]
            .into_iter()
            .filter(|kind| ask.carriers.contains(kind))
            .map(|kind| CarrierOffer {
                kind,
                params: Bytes::new(),
            })
            .collect();
        // Kind 5 is offered to an ask that lists it, on a channel that has a ring: the ring's
        // secret then goes in the wrap, `K || secret`, and nowhere else.
        let ring = ring.filter(|_| ask.carriers.contains(&carrier::RING));
        if let Some((params, _)) = ring {
            carriers.push(CarrierOffer::ring(params));
        }
        let mut session = SessionRecord {
            id: admitted.id,
            sender: self.device.clone(),
            space: ask.space.clone(),
            mode: ask.mode,
            key_epoch: admitted.key_epoch,
            key_id: [0; 8],
            wrap: Bytes::new(),
            aead: Aead::preferred(),
            carriers,
            table: terms.table,
            ckpt_ms: terms.ckpt_ms,
            window: terms.window,
            lifetime: admitted.lifetime,
            audience_epoch: admitted.audience.clone(),
            frame_max: terms.frame_max,
            seq: terms.seq,
            slot: admitted.slot,
            slots: admitted.slots.clone(),
            author: admitted.remote.as_ref().map(|remote| remote.author()),
            certs: self.judge.chain_of(self.signer.key_name()),
        };
        // A session over its limit (counted with the wrapped key it will carry) gives up the
        // certificates first: the receiver then judges the sender from the certificates it
        // holds, and says so if it cannot.
        let sized = SessionRecord {
            wrap: Bytes::from(vec![0; WRAP_LEN + if ring.is_some() { 32 } else { 0 }]),
            ..session.clone()
        };
        if sized.encode().is_err() {
            session.certs.clear();
        }
        if ask.mode == ChannelMode::Ask {
            let aead = session.aead;
            let context = pair_context(
                &ask.space,
                admitted.id,
                admitted.key_epoch,
                &who.device,
                &self.device,
            );
            let (wire, keys) = session_data_pair(
                &*self.signer,
                name,
                session,
                &admitted.key,
                &ask.recipient,
                &context,
            )?;
            return Ok((wire, Some((keys, aead))));
        }
        session_data(
            &*self.signer,
            name,
            session,
            &admitted.key,
            &ask.recipient,
            ring.map(|(_, secret)| secret),
        )
        .map(|wire| (wire, None))
    }

    async fn chan_judge(&self, interest: &Interest, ingress: Option<FaceId>) -> Verdict {
        let stats = &self.chan.stats;
        stats.asks.bump();
        let nack = |reason| Verdict::Nack(reason);

        // 1. The name, the size, the digest, the ask.
        let Some((device, digest)) = parse_chan_name(&interest.name) else {
            stats.malformed.bump();
            return nack(NackReason::NoRoute);
        };
        let Some(params) = interest.app_parameters().cloned() else {
            stats.malformed.bump();
            return nack(NackReason::NoRoute);
        };
        if device != self.device {
            return nack(NackReason::NoRoute);
        }
        if params.len() > ASK_MAX {
            stats.oversize.bump();
            return nack(NackReason::NoRoute);
        }
        let digest_holds = interest
            .parameters_portion()
            .is_some_and(|portion| Sha256::digest(&portion).as_slice() == digest);
        if !digest_holds {
            stats.malformed.bump();
            return nack(NackReason::NoRoute);
        }
        let Ok(mut ask) = ChanAsk::decode(params) else {
            stats.malformed.bump();
            return nack(NackReason::NoRoute);
        };
        let Some(sig_info) = interest.sig_info() else {
            stats.malformed.bump();
            return nack(NackReason::NoRoute);
        };

        // 2. The key, the space.
        let Some(locator) = sig_info.key_locator_name() else {
            stats.malformed.bump();
            return nack(NackReason::NoRoute);
        };
        let key = key_name_of(&locator);
        let Some(asker_device) = device_of(&key) else {
            stats.malformed.bump();
            return nack(NackReason::NoRoute);
        };
        if parse_space_name(&ask.space).is_none() {
            stats.malformed.bump();
            return nack(NackReason::NoRoute);
        }
        // The lookup budget (per ingress face and for the node) stands before the record is
        // read: the lookup takes the space's lock, which no flood at wire rate may hold against
        // the space's other work.
        let now = Instant::now();
        if !self.chan.gates.lookup(ingress, now) {
            stats.shed.bump();
            return nack(NackReason::Congestion);
        }
        let Some(held) = self.space_of(&ask.space).filter(|s| !s.follower) else {
            stats.strangers.bump();
            return nack(NackReason::NoRoute);
        };

        // 3. Standing, offline, by the entries held now.
        if standing(&held.log.lock(), &self.judge, &key, Who::Listed).is_err() {
            stats.strangers.bump();
            return nack(NackReason::NoRoute);
        }

        // 4. The clock: the one wall-clock reading of the setup. An ask signed more than 120 s
        // from this device's clock is not one an honest asker has just made (it is a copy of an
        // old one, or the asker's clock is off): refused before a signature is checked, so what
        // the replay guard must remember is bounded by the window, restart or not.
        let Some(signed_at) = sig_info.sig_time else {
            stats.malformed.bump();
            return nack(NackReason::NoRoute);
        };
        if self.now().abs_diff(signed_at) > ASK_CLOCK_WINDOW_MS {
            tracing::debug!(%key, signed_at, "ask signed more than 120 s from this device's clock");
            stats.stale.bump();
            return nack(NackReason::NoRoute);
        }

        // 5. A key that has used up its own bucket (by asks whose signature verified: nobody
        // else can drain it) is refused here, before a token of the face's budget is spent on
        // its next ask: a member flooding over a face she shares costs it one verification per
        // token of hers, and the others behind the face are still judged.
        if self.chan.channels.over_rate(&key, now) {
            stats.throttled.bump();
            return nack(NackReason::Congestion);
        }
        // 6. The signature: the one expensive step, metered by the budget of signature
        // verifications, per ingress face and for the node, one unit for every signature walk
        // (an ask that carries a chain is walked once for each certificate of it the node does
        // not hold: a unit per ask would let a forged chain cost several times the budget). The
        // key an unverified ask names is whatever its sender wrote, so no asker's bucket is
        // charged here: what a face has not used is every other face's, and the node's ceiling
        // bounds what verifying costs the CPU.
        let generation = self.judge.generation();
        let judged = self
            .judge
            .validate_interest_within(&ask.space, interest, &key, &ask.chain, || {
                self.chan.gates.verify(ingress, now)
            })
            .await;
        match judged {
            None => {
                stats.shed.bump();
                return nack(NackReason::Congestion);
            }
            Some(InterestJudged::Valid) => {}
            Some(InterestJudged::Pending(waiting)) => {
                tracing::debug!(%key, "ask not judged yet: {waiting}");
                stats.pending.bump();
                return nack(NackReason::NotYet);
            }
            Some(InterestJudged::Refused(why)) => {
                tracing::debug!(%key, "ask refused: {why}");
                stats.unverified.bump();
                return nack(NackReason::NoRoute);
            }
        }

        // 7. A replay. A copy of a verified ask costs the asker nothing: it is no new ask of its
        // key's bucket.
        match self.chan.replay.check(sig_info) {
            ReplayCheck::Fresh => {}
            ReplayCheck::Replay => {
                stats.replays.bump();
                return nack(NackReason::Duplicate);
            }
            ReplayCheck::NoAntiReplayFields => {
                stats.malformed.bump();
                return nack(NackReason::NoRoute);
            }
        }

        // 8. The asker's bucket, now that the key is the asker's: the asker is known to be a
        // member, so the Nack says "slower".
        if !self.chan.channels.throttle(&key, now) {
            stats.throttled.bump();
            return nack(NackReason::Congestion);
        }

        // The asker is a verified member: what follows is answered with a signed record. The
        // entries are read again, under one lock, as the key that signed the ask: they may have
        // moved while the signature was checked.
        let log = held.log.lock();
        let Ok(person) = standing(&log, &self.judge, &key, Who::Listed) else {
            stats.strangers.bump();
            return nack(NackReason::NoRoute);
        };
        if gate(&log, &self.judge, Who::Writer, "channels").is_err() {
            // This device is no writer: it has no channel to give.
            self.chan.wake();
            return nack(NackReason::NoRoute);
        }
        let audience = if log.sealed() {
            let Some(in_force) = log.fold.in_force() else {
                return refuse(
                    RefusalCode::NotReady,
                    "this sender holds no epoch of the sealed space in force yet: ask again in a \
                     moment, when the owner's epoch entry has reached it",
                    2000,
                );
            };
            if let Some(asked) = &ask.epoch
                && *asked != in_force
            {
                return if log.fold.epoch_body(asked).is_none() {
                    refuse(
                        RefusalCode::StaleEpoch,
                        "this sender has not seen the epoch you hold yet: ask again in a moment",
                        1000,
                    )
                } else {
                    refuse(
                        RefusalCode::NotReady,
                        "this sender is on a newer epoch than the one you hold: wait for the \
                         record that carries it, then ask again",
                        2000,
                    )
                };
            }
            if !log.fold.audience(&in_force).contains(&person) {
                return refuse(
                    RefusalCode::NotAudience,
                    "your person is not in the audience of the sealed space's epoch in force: \
                     ask the owner to add you as a reader, or to write an epoch that lists you",
                    0,
                );
            }
            Some(in_force)
        } else {
            None
        };
        // The first hop toward the asker is the one face this device's forwarder routes the
        // channel's frames to for it. A hop with no stream (an Ethernet segment) takes the
        // datagram class only: the receiver is told so by a session that offers no stream, and
        // a mode that needs one is refused, instead of an answer whose stream frames the hop
        // would drop (and a `NoPath` two seconds on).
        // A hop with no stream does not refuse an ask that lists the ring, on a node that has a
        // host and a channel that has one: the ring has a stream, which reaches the receivers on
        // the host whatever the first hop toward a forwarder carries (SHAPES-RING §4.2). If the
        // host then offers no ring, the hop is judged as it would have been.
        let ring_listed = ask.mode != ChannelMode::Ask
            && ask.carriers.contains(&carrier::RING)
            && self.chan.rings.host().is_some();
        let mut ring_hop = false;
        if ask.carriers.contains(&carrier::STREAM)
            && ingress.is_some_and(|face| !self.chan.route.path_carries_stream(face))
        {
            if ring_listed {
                ring_hop = true;
            } else {
                if ask.mode.needs_stream() {
                    return refuse(
                        RefusalCode::NoStream,
                        "the path from this sender to you has no ordered stream (a hop carries \
                         datagrams only, as an Ethernet segment does), and a Reliable or Window \
                         channel needs one: ask with Latest, or put the value instead",
                        0,
                    );
                }
                ask.carriers.retain(|kind| *kind != carrier::STREAM);
            }
        }
        if ask.mode.needs_stream() && !ask.carriers.contains(&carrier::STREAM) {
            return refuse(
                RefusalCode::NoStream,
                "a Reliable or Window channel needs a stream carrier and the ask lists none: ask \
                 with Latest, or ask from a link that carries streams (or put the value instead)",
                0,
            );
        }
        let fold = log.fold.version();
        let judged_at = (generation, fold.load(std::sync::atomic::Ordering::SeqCst));
        let lapse = (ask.mode == ChannelMode::Ask)
            .then(|| chain_lasts(&log, &self.judge, &key))
            .flatten();
        let asker = Asker {
            device: &asker_device,
            person: &person,
            key: &key,
            // An `Ask` channel's pair is held for what the asker asked, and at most
            // [`PAIR_LIFETIME_MAX`]; the session says the lifetime it was given.
            wanted: if ask.mode == ChannelMode::Ask {
                ask.lifetime.min(PAIR_LIFETIME_MAX)
            } else {
                ask.lifetime
            },
            new: ask.new,
            stream: ask.carriers.contains(&carrier::STREAM),
            slot: ask.slot,
        };
        match self
            .chan
            .channels
            .admit(&ask.space, ask.mode, &asker, audience, judged_at, now)
        {
            Ok(admitted) => {
                if admitted.rekeyed {
                    self.chan.stats.rekeys.bump();
                }
                drop(log);
                Verdict::Admit(
                    Box::new(admitted),
                    ask,
                    Box::new(AskerFacts {
                        device: asker_device,
                        person,
                        key,
                        judged_at,
                        fold,
                        at: now,
                        lapse,
                        ring_hop,
                    }),
                )
            }
            Err(Cap::Channels) => refuse(
                RefusalCode::TooMany,
                "this sender keeps as many channels as it may (64): ask again later, or ask a \
                 device that sends less",
                30_000,
            ),
            Err(Cap::Receivers) => refuse(
                RefusalCode::TooMany,
                format!(
                    "this channel has as many receivers as it may ({}): ask again later, when \
                     a receiver has gone",
                    receivers_cap(ask.mode)
                ),
                30_000,
            ),
            Err(Cap::Person) => refuse(
                RefusalCode::TooMany,
                "this channel already has as many receivers of your person as it may (32 \
                 devices): ask from a device that already receives it, or ask again when the \
                 session of one of your other devices has lapsed (at most its lifetime)",
                30_000,
            ),
            // A sender that ended its channels as its node closes makes no other.
            Err(Cap::Closed) => refuse(
                RefusalCode::NotReady,
                "this sender is closing and has ended its channels: ask again when it is back",
                2000,
            ),
            // Only an ask that names a slot reaches the next, and only after it was judged in: a
            // stranger learns nothing of the slots a sender has.
            Err(Cap::NoSuchSlot) => refuse(
                RefusalCode::NoSuchSlot,
                format!(
                    "this device has no author slot {} for this space in this mode now: ask \
                     again after its announce, or ask without a slot",
                    ask.slot.unwrap_or(0)
                ),
                1000,
            ),
            // A slot is opened by the device's own holder, never by an ask: no ask reaches these.
            Err(Cap::Slots | Cap::Delegated | Cap::SlotsExhausted) => refuse(
                RefusalCode::TooMany,
                "this sender keeps as many author slots as it may: ask again later",
                30_000,
            ),
        }
    }
}
