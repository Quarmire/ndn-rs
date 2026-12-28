//! The sender's half of the setup: judging an ask and answering it with a signed session or a signed
//! refusal (docs/specs/channel.md, Judging the asker).
//!
//! The steps run cheapest first, so a stranger costs a lookup and a listener one signature check.
//! Until the asker is known to be a listener he gets a Nack, and nothing is signed for him:
//!
//! 1. the name is this program's, the parameters are within their size and hash to the digest, the
//!    ask reads;
//! 2. the lookup budget of the face it came over ([`super::gates`]): else `Congestion`;
//! 3. a person who may listen has the device the key is of: else `NoRoute`, as for a stranger, also
//!    while nobody's right is known;
//! 4. the ask was signed within 120 s of now: else `NoRoute`;
//! 5. the key's own budget is not spent: else `Congestion`;
//! 6. the face's budget of signature checks, one for the ask and one for each certificate it
//!    carries: else `Congestion`;
//! 7. the signature: else `NoRoute`;
//! 8. it is no copy: else `Duplicate`;
//! 9. the key's budget is charged, now that the key is known to be the asker's: else `Congestion`;
//! 10. fewer than [`SIGNING_MAX`] answers are being made: else `Congestion`.
//!
//! Then both are judged again, for somebody may have been removed while the signature was checked,
//! and the asker is given the key only if nothing moved since (`Channels::admit`). What is refused
//! from here on is a signed refusal that says why and what to do.

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_packet::encode::DataBuilder;
use ndn_packet::lp::{LpHeaders, SideRoute, encode_lp_nack};
use ndn_packet::{CachePolicyType, Interest, NackReason, Name};
use ndn_policy::{PolicyId, Signer};
use ndn_security::ReplayCheck;
use ndn_security::confidentiality::wrap_secret_to;
use ndn_transport::{FaceId, SideClass};
use tokio::sync::SemaphorePermit;

use super::channels::{Admitted, Asker, CHANNELS_PER_SENDER, NotAdmitted, Opening};
use super::channels::{RECEIVERS_PER_CHANNEL, RECEIVERS_PER_PERSON};
use super::core::Parties;
use super::names;
use super::task::{Hub, UNDECIDED_EVERY};
use super::tx::{ClaimRefused, Terms, TxChannel};
use super::wire::{
    ASK_MAX, ChanAsk, LIFETIME_MIN, RefusalCode, RefusalRecord, SessionRecord, carrier,
};
use crate::rt::{self, Instant};

/// How far (ms) an ask's `SignatureTime` may be from this device's clock.
const CLOCK_WINDOW_MS: u64 = 120_000;

/// The most answers made at once: the signer may be an agent that takes so many calls of one
/// program.
pub(crate) const SIGNING_MAX: usize = 64;

/// How often an asker is judged again because something moved meanwhile.
const JUDGED_AGAIN: usize = 8;

/// How long (s) a forwarder keeps the route a session sets up without a `Keep`.
const ROUTE_TTL_S: u16 = 30;

/// How long (ms) an asker past a cap is told to wait.
const FULL_RETRY_MS: u64 = 30_000;

/// The octets of a wrapped key: the ephemeral key, the nonce, the tag and the key.
const WRAP_LEN: usize = 32 + 12 + 16 + 32;

/// An ask that reads.
struct Asked {
    interest: Interest,
    ingress: Option<FaceId>,
    claims: Claims,
}

/// What an ask claims.
struct Claims {
    ask: ChanAsk,
    policy: PolicyId,
    /// The key it names and the device that key is of.
    key: Name,
    device: Name,
    signed_at: u64,
}

/// What an ask is answered with instead of a session.
enum Declined {
    /// Nothing is signed for it.
    Nack(NackReason),
    Refusal(RefusalRecord),
}

impl From<NackReason> for Declined {
    fn from(why: NackReason) -> Declined {
        Declined::Nack(why)
    }
}

fn refuse(code: RefusalCode, text: impl Into<String>, retry_ms: u64) -> Declined {
    Declined::Refusal(RefusalRecord {
        code,
        text: text.into(),
        retry_ms,
    })
}

fn claim_refused(claim: ClaimRefused) -> Declined {
    let why = if claim.soon {
        "it began anew for another listener within the last second"
    } else {
        "its queue has no room for what a new listener is sent"
    };
    let text = format!(
        "this sender cannot begin anew for you now: {why}; ask again in {} ms",
        claim.retry_ms
    );
    refuse(RefusalCode::Busy, text, claim.retry_ms)
}

/// The LP headers of an answer: no cache keeps it, and with `route` every forwarder on its way back
/// sends the frames of that channel the way it went.
fn headers(route: Option<u64>) -> LpHeaders {
    LpHeaders {
        cache_policy: Some(CachePolicyType::NoCache),
        side_route: route.map(|id| SideRoute {
            id,
            ttl_secs: ROUTE_TTL_S,
        }),
        ..LpHeaders::default()
    }
}

impl Hub {
    /// Answer the ask `interest`, which came over the forwarder's face `ingress`.
    pub(crate) async fn asked(self: &Arc<Self>, interest: Interest, ingress: Option<FaceId>) {
        // What costs nearly nothing is refused here; the rest runs in a task of its own.
        match self.read_ask(&interest, ingress) {
            Ok(claims) => {
                let hub = Arc::clone(self);
                let asked = Asked {
                    interest,
                    ingress,
                    claims,
                };
                self.tasks.spawn(async move { hub.answer(asked).await });
            }
            Err(why) => self.nack(&interest, why).await,
        }
    }

    async fn nack(&self, interest: &Interest, why: NackReason) {
        let _ = self.conn.send(encode_lp_nack(why, interest.raw())).await;
    }

    fn read_ask(&self, interest: &Interest, ingress: Option<FaceId>) -> Result<Claims, NackReason> {
        let read = || {
            if interest.name.len() != self.me.len() + 1 {
                return None;
            }
            let params = interest.app_parameters()?;
            if params.len() > ASK_MAX || !names::digest_holds(interest) {
                return None;
            }
            let ask = ChanAsk::decode(params.clone()).ok()?;
            let policy = names::policy_of(&ask.policy)?;
            let signature = interest.sig_info()?;
            let (key, device) = names::key_of(&*signature.key_locator_name()?)?;
            Some(Claims {
                ask,
                policy,
                key,
                device,
                signed_at: signature.sig_time?,
            })
        };
        let claims = read().ok_or(NackReason::NoRoute)?;
        if !self.gates.lookup(ingress, Instant::now()) {
            return Err(NackReason::Congestion);
        }
        Ok(claims)
    }

    async fn answer(self: &Arc<Self>, asked: Asked) {
        let name = (*asked.interest.name).clone();
        // His place among the answers being made, once he has one: kept until this one is sent.
        let mut place = None;
        let (content, route) = match self.judge_asker(&asked, &mut place).await {
            Ok((content, channel)) => (content, Some(channel)),
            Err(Declined::Nack(why)) => return self.nack(&asked.interest, why).await,
            Err(Declined::Refusal(refusal)) => (refusal.encode(), None),
        };
        let data = DataBuilder::new(name, &content).freshness(Duration::ZERO);
        match self.signer.sign(data).await {
            Ok(wire) => {
                let _ = self.conn.send_with(wire, headers(route)).await;
            }
            Err(why) => {
                tracing::warn!("the answer to an ask could not be signed: {}", why.why);
                self.nack(&asked.interest, NackReason::NoRoute).await;
            }
        }
    }

    /// The session `asked` is given: its octets and the channel it is of.
    async fn judge_asker<'a>(
        self: &'a Arc<Self>,
        asked: &Asked,
        place: &mut Option<SemaphorePermit<'a>>,
    ) -> Result<(Bytes, u64), Declined> {
        let Asked {
            interest,
            ingress,
            claims,
        } = asked;
        let Claims {
            ask,
            policy,
            key,
            device,
            signed_at,
        } = claims;
        let stranger = NackReason::NoRoute;
        let parties = self.core.parties(policy).await.map_err(|_| stranger)?.0;
        if !parties
            .writers
            .union(&parties.readers)
            .any(|person| device.has_prefix(person))
        {
            return Err(stranger.into());
        }
        if (self.clock)().abs_diff(*signed_at) > CLOCK_WINDOW_MS {
            return Err(stranger.into());
        }
        let now = Instant::now();
        if self.channels.over_rate(key, now) {
            return Err(NackReason::Congestion.into());
        }
        let checks = 1 + ask.chain.len();
        if !(0..checks).all(|_| self.gates.verify(*ingress, now)) {
            return Err(NackReason::Congestion.into());
        }
        let signer = self.core.authenticate(interest.raw(), &ask.chain).await;
        let signer = signer.map_err(|_| stranger)?;
        let fresh = interest.sig_info().map(|s| self.replays.check(s));
        match fresh {
            Some(ReplayCheck::Fresh) => {}
            Some(ReplayCheck::Replay) => return Err(NackReason::Duplicate.into()),
            _ => return Err(stranger.into()),
        }
        if !self.channels.throttle(&signer.key, now) {
            return Err(NackReason::Congestion.into());
        }
        *place = Some(
            self.answers
                .try_acquire()
                .map_err(|_| NackReason::Congestion)?,
        );
        let (admitted, tx) = self.admit(asked, &signer).await?;
        // The sender's frames follow the session on the stream.
        let terms = tx
            .welcome(admitted.fresh, admitted.claim, ask.since, Instant::now())
            .map_err(claim_refused)?;
        let record = self.session(asked, &admitted, &tx, terms);
        let content = record.map_err(|why| {
            tracing::warn!("a session cannot be written: {why}");
            Declined::Nack(stranger)
        })?;
        Ok((content, admitted.send.id))
    }

    /// Judge this device and `signer` and enter him as a listener of the channel he asks for.
    async fn admit(
        self: &Arc<Self>,
        asked: &Asked,
        signer: &Signer,
    ) -> Result<(Admitted, Arc<TxChannel>), Declined> {
        let Claims { ask, policy, .. } = &asked.claims;
        let stranger = NackReason::NoRoute;
        for _ in 0..JUDGED_AGAIN {
            // Before the parties are read: a judgement that ends meanwhile is not missed.
            let mut judged = pin!(self.judged.notified());
            judged.as_mut().enable();
            let (parties, epoch) = self.core.parties(policy).await.map_err(|_| stranger)?;
            let now = Instant::now();
            let (me, mine) = self.may_send(&parties, now).map_err(|_| stranger)?;
            let until = self.may_listen(&parties, signer, now).ok_or(stranger)?;
            // The first hop toward him is the face his ask came over.
            let streams = |face| self.conn.side_carries(face, SideClass::Stream);
            if !asked.ingress.is_none_or(streams) {
                return Err(refuse(
                    RefusalCode::NoStream,
                    "the network between you and this sender carries single packets only; connect \
                     by a link, or have the value put",
                    0,
                ));
            }
            self.joins(policy).await.map_err(|_| stranger)?;
            let asker = Asker {
                signer,
                until,
                wanted: Duration::from_secs(ask.lifetime),
                new: ask.new,
            };
            let opening = Opening {
                epoch: self.core.epoch_of(policy),
                task: Arc::clone(&self.wake),
                judged: epoch,
                until: mine,
            };
            match self.channels.admit(policy, ask.mode, &asker, opening, now) {
                Ok(admitted) => {
                    self.opened(policy, parties);
                    let tx = self.tx_for(policy, ask.mode, &admitted.send, me);
                    return Ok((admitted, tx));
                }
                Err(NotAdmitted::Moved) => {
                    let _ = rt::timeout(UNDECIDED_EVERY, judged).await;
                }
                Err(NotAdmitted::Closed) => return Err(stranger.into()),
                Err(NotAdmitted::Channels) => {
                    return Err(full(format_args!(
                        "this sender keeps {CHANNELS_PER_SENDER} channels, as many as it may"
                    )));
                }
                Err(NotAdmitted::Receivers) => {
                    return Err(full(format_args!(
                        "this channel has {RECEIVERS_PER_CHANNEL} listeners, as many as it may"
                    )));
                }
                Err(NotAdmitted::Person) => {
                    return Err(full(format_args!(
                        "{RECEIVERS_PER_PERSON} of your devices listen to this channel, as many \
                         as may"
                    )));
                }
            }
        }
        Err(stranger.into())
    }

    /// The session `admitted` gives the asker, its key wrapped to him under the answer's name.
    fn session(
        &self,
        asked: &Asked,
        admitted: &Admitted,
        tx: &TxChannel,
        terms: Terms,
    ) -> Result<Bytes, String> {
        let ask = &asked.claims.ask;
        let aad = asked.interest.name.encode_to_tlv();
        let (ephemeral, sealed) = wrap_secret_to(&ask.recipient, admitted.key.expose(), &aad)
            .map_err(|e| format!("its key is not wrapped: {e}"))?;
        let mut wrap = Vec::with_capacity(WRAP_LEN);
        wrap.extend_from_slice(&ephemeral);
        wrap.extend_from_slice(&sealed.to_bytes());
        let mut record = SessionRecord {
            id: admitted.send.id,
            sender: self.me.clone(),
            policy: ask.policy.clone(),
            mode: ask.mode,
            key_epoch: admitted.send.key_epoch,
            key_id: admitted.key.id(),
            wrap: wrap.into(),
            aead: tx.aead(),
            ckpt_key: terms.ckpt_key,
            carriers: vec![carrier::DATAGRAM, carrier::STREAM],
            table: terms.table,
            ckpt_ms: terms.ckpt_ms,
            window: terms.window,
            // The listener judges the signature's key again when its certificate ends, so a lease
            // that ends sooner than one may be written says nothing false.
            lifetime: admitted.lifetime.as_secs().max(LIFETIME_MIN),
            frame_max: terms.frame_max,
            seq: terms.seq,
            certs: self.core.chain(),
        };
        if let Ok(content) = record.encode() {
            return Ok(content);
        }
        // Too large: the listener judges this device by the certificates it holds.
        record.certs.clear();
        record.encode().map_err(|e| e.to_string())
    }

    /// This device begins to send in `policy`, of which `parties` were just read.
    pub(crate) fn opened(&self, policy: &PolicyId, parties: Parties) {
        self.told_of.lock().entry(policy.clone()).or_insert(parties);
        // The new channel is announced, and its times are kept.
        self.wake.notify_one();
    }
}

fn full(what: std::fmt::Arguments<'_>) -> Declined {
    let text = format!("{what}; ask again when a session has ended");
    refuse(RefusalCode::TooMany, text, FULL_RETRY_MS)
}
