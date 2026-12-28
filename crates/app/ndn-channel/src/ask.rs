//! The listener's half of the setup: asking a sender for its channel and judging the answer
//! (docs/specs/channel.md, Judging the sender).
//!
//! The answer to an ask is the Data of the ask's own name. In this order: the device that was asked
//! signed it, by the certificates held and carried; its person is a writer now and its key stands; a
//! refusal is its word; a session is of the sender, the collection and the mode that were asked for;
//! its key opens under this process's recipient key with the Data's name, and is the one it names;
//! and somebody still listens. Then it is installed.
//!
//! One ask of a channel waits at a time. A sender that is busy is asked again after the time it says,
//! [`AGAIN_MAX`] times; one that does not answer, or does not know this device, at its next
//! announce, and a few times before that if a session of it was just lost
//! ([`Hearing::lost`](super::announce::Hearing::lost)).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Data, Interest, NackReason, Name};
use ndn_refusal::{NextStep, Refused};
use ndn_security::confidentiality::Sealed;

use super::announce::Wanted;
use super::key::ChannelKey;
use super::names;
use super::net::Reply;
use super::refusal;
use super::sessions::{Answered, EndReason, RecvSession};
use super::task::Hub;
use super::wire::{Answer, ChanAsk, LIFETIME_MAX, RefusalCode, SessionRecord, WireError, carrier};
use crate::rt::{self, Instant};

/// The lifetime of an ask, and how long its answer is waited for.
const ASK_LIFETIME: Duration = Duration::from_secs(4);
const ASK_WAIT: Duration = Duration::from_millis(4_500);

/// How long after a sender said it is busy it is asked again, unless it says.
const AGAIN_AFTER: Duration = Duration::from_secs(1);

/// The longest a busy sender is waited for.
const AGAIN_AFTER_MAX: Duration = Duration::from_secs(60);

/// How often a busy sender is asked again.
const AGAIN_MAX: usize = 5;

/// The octets of the ephemeral key at the head of a wrapped key.
const EPHEMERAL: usize = 32;

/// Why an ask gave no session.
enum Unheard {
    /// The sender is busy: ask again after this.
    Busy(Duration),
    /// The sender itself said nothing that this process can tell: nobody answered, or somebody who is
    /// not the sender did, or this process cannot judge now. The next announce is a new reason to ask.
    Nobody(Refused),
    /// The sender refused, or gave something of no use: as `Nobody`, and it is not asked again for
    /// having been lost.
    Failed(Refused),
    /// As `Failed`, and time does not mend it: the readers are told.
    Told(Refused),
}

impl From<Refused> for Unheard {
    fn from(why: Refused) -> Unheard {
        Unheard::Failed(why)
    }
}

/// An ask that runs: the next of its channel may begin when this is dropped.
struct Asking {
    hub: Arc<Hub>,
    wanted: Wanted,
}

impl Drop for Asking {
    fn drop(&mut self) {
        self.hub.hearing.lock().done(&self.wanted);
        // What was wanted meanwhile is asked for now.
        self.hub.wake.notify_one();
    }
}

impl RecvSession {
    /// Whether this is a session of `wanted`.
    pub(crate) fn is_of(&self, wanted: &Wanted) -> bool {
        self.mode() == wanted.mode
            && self.sender() == &wanted.sender
            && self.policy() == &wanted.policy
    }

    pub(crate) fn wanted(&self) -> Wanted {
        Wanted {
            policy: self.policy().clone(),
            sender: self.sender().clone(),
            mode: self.mode(),
        }
    }
}

impl Hub {
    /// Ask for `wanted` in a task of its own, unless an ask of it waits; `since` and `anew` as in
    /// [`super::rx::AskAgain`].
    pub(crate) fn ask(self: &Arc<Self>, wanted: Wanted, since: Option<u64>, anew: bool) {
        if !self.hearing.lock().begin(&wanted) {
            return;
        }
        let asking = Asking {
            hub: Arc::clone(self),
            wanted,
        };
        self.tasks.spawn(async move {
            let Asking { hub, wanted } = &asking;
            for again in 0..=AGAIN_MAX {
                let after = match hub.ask_once(wanted, since, anew).await {
                    Ok(()) => return,
                    Err(Unheard::Busy(after)) => after,
                    Err(Unheard::Nobody(why)) => {
                        tracing::debug!(sender = %wanted.sender, "not heard: {}", why.why);
                        let mut hearing = hub.hearing.lock();
                        hearing.nobody_there(wanted, Instant::now());
                        return;
                    }
                    Err(Unheard::Failed(why)) => {
                        tracing::debug!(sender = %wanted.sender, "not heard: {}", why.why);
                        hub.hearing.lock().refused(wanted);
                        return;
                    }
                    Err(Unheard::Told(why)) => {
                        hub.hearing.lock().refused(wanted);
                        hub.cannot_hear(wanted, &why);
                        return;
                    }
                };
                if again < AGAIN_MAX {
                    rt::sleep(after).await;
                }
            }
            tracing::debug!(sender = %wanted.sender, "not heard: it stayed busy");
        });
    }

    /// Tell the readers, once, that `wanted.sender` cannot be heard.
    fn cannot_hear(&self, wanted: &Wanted, why: &Refused) {
        let Some(device) = names::device_of(&wanted.sender) else {
            return;
        };
        if self.hearing.lock().tell(wanted, why.reason) {
            self.rx.cannot_hear(&wanted.policy, &device, why);
        }
    }

    async fn ask_once(
        self: &Arc<Self>,
        wanted: &Wanted,
        since: Option<u64>,
        anew: bool,
    ) -> Result<(), Unheard> {
        let begun = Instant::now();
        let sessions = self.sessions.all();
        let held = sessions
            .into_iter()
            .find(|s| s.usable(begun) && s.is_of(wanted));
        // Without a session the sender must begin anew, whatever it remembers of this device.
        let new = anew || held.is_none();
        let ask = ChanAsk {
            policy: wanted.policy.prefix(),
            mode: wanted.mode,
            recipient: self.recipient.public(),
            carriers: vec![carrier::DATAGRAM, carrier::STREAM],
            lifetime: LIFETIME_MAX,
            since,
            new,
            chain: self.core.chain(),
        };
        let params = ask.encode().map_err(|e| refusal::own_ask(&e))?;
        let interest = InterestBuilder::new(wanted.sender.clone())
            .must_be_fresh()
            .lifetime(ASK_LIFETIME)
            .app_parameters(params)
            .signature_time((self.clock)());
        let wire = self.signer.sign_interest(interest).await?;
        let name = Interest::decode(wire.clone()).map(|i| (*i.name).clone());
        let name = name.map_err(|e| refusal::own_ask(&e))?;
        let sender = &wanted.sender;
        match self.waiting.ask(&*self.conn, wire, &name, ASK_WAIT).await {
            Some(Reply::Data(wire, data)) => {
                self.judge_answer(wanted, held, new, wire, *data).await
            }
            Some(Reply::Nack(Some(NackReason::Congestion))) => Err(Unheard::Busy(AGAIN_AFTER)),
            Some(Reply::Nack(_)) => Err(Unheard::Nobody(refusal::unknown_device(format_args!(
                "{sender} is not there, or does not know that this device may listen"
            )))),
            None => Err(Unheard::Nobody(refusal::unknown_device(format_args!(
                "{sender} did not answer"
            )))),
        }
    }

    /// Judge `data`, the answer to an ask for `wanted`, and hold the session it gives. `held`: the
    /// session the ask was to renew; `new`: the ask said that there is none.
    async fn judge_answer(
        self: &Arc<Self>,
        wanted: &Wanted,
        held: Option<Arc<RecvSession>>,
        new: bool,
        wire: Bytes,
        data: Data,
    ) -> Result<(), Unheard> {
        let content = data.content().cloned().unwrap_or_default();
        let answer = Answer::decode(content);
        let carried = match &answer {
            Ok(Answer::Session(session)) => &session.certs[..],
            _ => &[],
        };
        let signer = self.core.authenticate(&wire, carried).await;
        let signer = signer.map_err(Unheard::Nobody)?;
        if Some(&signer.device) != names::device_of(&wanted.sender).as_ref() {
            return Err(Unheard::Nobody(refusal::senseless(format_args!(
                "{} signed the answer of {}",
                signer.key, wanted.sender
            ))));
        }
        let parties = self.core.parties(&wanted.policy).await;
        let (parties, judged) = parties.map_err(Unheard::Nobody)?;
        if !parties.writers.contains(&signer.person) {
            return Err(refusal::sender_lost(format_args!(
                "{} is no writer of the collection",
                signer.person
            ))
            .into());
        }
        let now = Instant::now();
        let until = self.stands(&signer, now)?;
        // Known to be the sender's word from here on.
        let record = match answer {
            Ok(Answer::Session(session)) => *session,
            Ok(Answer::Refusal(refused)) => {
                return Err(match refused.code {
                    RefusalCode::Busy if refused.retry_ms > 0 => {
                        Unheard::Busy(Duration::from_millis(refused.retry_ms).min(AGAIN_AFTER_MAX))
                    }
                    RefusalCode::Busy => Unheard::Busy(AGAIN_AFTER),
                    RefusalCode::NoStream => Unheard::Told(refusal::no_stream(&signer.device)),
                    RefusalCode::TooMany => Unheard::Failed(refusal::unknown_device(format_args!(
                        "{} gives no session now: {}",
                        signer.device, refused.text
                    ))),
                });
            }
            Err(error) => {
                let why = refusal::unreadable(&error);
                return Err(if why.next() == NextStep::Upgrade {
                    Unheard::Told(why)
                } else {
                    Unheard::Failed(why)
                });
            }
        };
        if record.sender != wanted.sender
            || record.mode != wanted.mode
            || names::policy_of(&record.policy).as_ref() != Some(&wanted.policy)
        {
            return Err(refusal::senseless("it is of another channel than was asked for").into());
        }
        let key = self
            .unwrap_key(&record, &data.name)
            .map_err(refusal::senseless)?;
        if !self.rx.wanted(&wanted.policy) {
            return Ok(());
        }
        // The sender begins nothing anew for a renewal: with its session gone, this answer brings no
        // name and no `HELLO`.
        if !new && held.is_some_and(|s| s.id() == record.id && s.ended().is_some()) {
            return Err(Unheard::Nobody(refusal::senseless(
                "the session it renews has ended",
            )));
        }
        let answered = Answered {
            record,
            policy: wanted.policy.clone(),
            key,
            signer,
            until,
            epoch: self.core.epoch_of(&wanted.policy),
            judged,
        };
        let session = self.install(answered, new, now).await?;
        if self.rx.wanted(&wanted.policy) {
            self.hearing.lock().answered(wanted, now);
        } else {
            // The last reader left while it was installed: nobody else ends it.
            self.rx_node().end_session(&session, &EndReason::Left);
            self.wake.notify_one();
        }
        Ok(())
    }

    /// The key `record` wraps to this process in the Data `name`.
    fn unwrap_key(&self, record: &SessionRecord, name: &Name) -> Result<ChannelKey, String> {
        let Some((ephemeral, sealed)) = record.wrap.split_first_chunk::<EPHEMERAL>() else {
            return Err(WireError::Malformed("its wrapped key is too short").to_string());
        };
        let sealed = Sealed::from_bytes(sealed).map_err(|e| e.to_string())?;
        let opened = self
            .recipient
            .unwrap_secret(ephemeral, &sealed, &name.encode_to_tlv())
            .map_err(|_| "its key was wrapped to another ask".to_string())?;
        let octets = <[u8; 32]>::try_from(&opened[..]).map_err(|_| "its key is not 32 octets")?;
        let key = ChannelKey::from_bytes(octets);
        if key.id() != record.key_id {
            return Err("the key it wraps is not the one it names".into());
        }
        Ok(key)
    }
}
