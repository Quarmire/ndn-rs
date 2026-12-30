//! What a program calls: open the channels of a device, send in a collection, listen in it.

use std::sync::Arc;

use bytes::Bytes;
use ndn_app::Connection;
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::Refused;
use ndn_signer::PacketSigner;

use super::core::Core;
use super::items::Items;
use super::task::Hub;
use super::tx::{Attempt, Refused as NotTaken, SenderCache};
use super::wire::ChannelMode;
use crate::rt::Instant;

/// How the messages of an emission reach the listeners.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    /// The newest message of each path; one that was not sent yet is replaced. Never waits for
    /// room.
    Latest,
    /// Every message, in order. Waits while the queue is full.
    Reliable,
    /// As `Reliable`, and a listener that joins is given the last ones first: at most this many
    /// (1 to 4,096), 1 MiB and 10 s.
    Window(u32),
}

impl Mode {
    pub(crate) fn channel(self) -> ChannelMode {
        match self {
            Mode::Latest => ChannelMode::Latest,
            Mode::Reliable => ChannelMode::Reliable,
            Mode::Window(_) => ChannelMode::Window,
        }
    }
}

/// What a listener wants of a collection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Select {
    /// This path exactly.
    Path(Name),
    /// This path and everything below it (the empty name: everything).
    Prefix(Name),
}

impl Select {
    /// Whether what is at `path` is wanted.
    pub fn matches(&self, path: &Name) -> bool {
        match self {
            Select::Path(want) => path == want,
            Select::Prefix(prefix) => path.has_prefix(prefix),
        }
    }
}

/// What a stream gives. Whoever hands it on names every kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Got {
    /// What stands at a path now.
    Kept(Kept),
    /// A message somebody emitted.
    Live(Message),
}

/// What stands at a path: the newest there is here when it is given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    /// Where in the collection. **Empty: something stands in it, and where it lies can't be read
    /// here yet**, so it may be what was asked for. Then `version` is one such, without a value,
    /// and once there is none any more, the empty path is told as one where nothing stands. It is
    /// never a value; the streams of `ndn-data-client` give notices instead.
    pub path: Name,
    /// The value, empty when somebody removed it. `None`, with no `version`: nothing stands here
    /// any more.
    pub value: Option<Bytes>,
    /// The version whose value it is; `None` with no value.
    pub version: Option<VersionName>,
    /// The person who wrote it; the empty name with no value.
    pub by: Name,
    /// The device it was written on; the empty name with no value.
    pub device: Name,
    /// The device that said it again, when `version` is not `by`'s own: something it had been
    /// written over was revoked, and without this older values would show beside it.
    pub said_again_by: Option<Name>,
    /// Every version nobody has written over, `version` first: more than one when several were
    /// written at the same time. Whoever writes here names them as what it replaces.
    pub heads: Vec<VersionName>,
    /// How many more there are.
    pub omitted: u32,
}

/// A message somebody emitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Where in the collection it belongs.
    pub path: Name,
    /// What it says.
    pub bytes: Bytes,
    /// The person whose device sent it.
    pub by: Name,
    /// The device that sent it.
    pub device: Name,
    /// With `seq`, the message's identity: the same on every device.
    pub channel: u64,
    /// See `channel`.
    pub seq: u64,
}

/// What a stream says about what it gives. Whoever hands it on names every kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// This many messages were not given.
    Lagged {
        /// How many.
        missed: u64,
    },
    /// The messages of these sequences were given and are **not proven** to be the device's: they
    /// are not to be shown as its. (Its own last messages are taken back too when it stops before it
    /// could prove them.)
    Retracted {
        /// The device they were said to be from.
        device: Name,
        /// The channel they came in.
        channel: u64,
        /// The first of them.
        from: u64,
        /// The last of them.
        to: u64,
    },
    /// Nothing more comes of this channel of the device.
    SenderEnded {
        /// The device.
        device: Name,
        /// Why, and what to do.
        why: Refused,
    },
    /// This person may no longer read here (`AskOwner` 129), or the connection ended (`RetryLater`
    /// 134: open it and the channels again, then read again). The stream ends after it.
    KeptEnded {
        /// Why, and what to do.
        why: Refused,
    },
}

/// The live channels of one process of a device.
pub struct Channels {
    pub(crate) hub: Arc<Hub>,
}

impl Channels {
    /// The channels of `device` over `conn`: one per process and device. `core` says who may take
    /// part, `signer` signs what is asked and answered, `clock` is the time in milliseconds since
    /// 1970. `conn` is the channels' alone: nothing else may read its packets.
    ///
    /// # Errors
    ///
    /// `FixLocal` 128 when `conn` carries no channel frames, or no ordered stream of them.
    pub async fn open(
        core: Arc<dyn Core>,
        signer: Arc<dyn PacketSigner>,
        conn: Arc<dyn Connection>,
        device: Name,
        clock: fn() -> u64,
    ) -> Result<Arc<Channels>, Refused> {
        let hub = Hub::open(core, signer, conn, device, clock)?;
        Ok(Arc::new(Channels { hub }))
    }

    /// The live data of the collection `p`. Cheap; it keeps the senders it used, so keep it while
    /// sending.
    pub fn at(self: &Arc<Self>, p: &PolicyId) -> Live {
        Live {
            hub: Arc::clone(&self.hub),
            policy: p.clone(),
            senders: Arc::default(),
        }
    }

    /// End every channel: each tells its listeners, after what was emitted before. Waits for that at
    /// most 500 ms. Nothing is sent or heard after it.
    pub async fn close(&self) {
        self.hub.close().await;
    }
}

/// The live data of one collection.
#[derive(Clone)]
pub struct Live {
    hub: Arc<Hub>,
    policy: PolicyId,
    senders: Arc<SenderCache>,
}

impl Live {
    /// Send `bytes` as the message of `path` to everyone who listens now. Returns when it is
    /// queued; nobody listening is no error. Nothing is kept.
    ///
    /// **Your own streams are given it too,** and a `Reliable` or `Window` emission waits
    /// for each of them that has no room for it. A task that holds a stream and awaits `emit`
    /// waits for itself: read the stream in another task.
    ///
    /// # Errors
    ///
    /// Each says why and what to do: `AskOwner` 128 (this device may not write here), `RetryLater`
    /// 128 (nobody's right is known now), `RetryLater` 129 (as much waits as may), `FixRequest` 128
    /// (too large: the message or its path; an owner whose name means only this host), `FixLocal`
    /// 128 (the channels are closed, or the forwarder does not register their names), `RetryLater`
    /// 134 (the connection ended: open it and the channels again).
    pub async fn emit(&self, path: &Name, bytes: Bytes, mode: Mode) -> Result<(), Refused> {
        let mut bytes = bytes;
        if let Some(done) = self.emit_kept(path, &mut bytes, mode) {
            return done;
        }
        let now = Instant::now();
        loop {
            let sender = self.hub.sender(&self.policy, mode.channel()).await;
            let (kept_at, sender) = sender.map_err(|why| self.hub.why(why))?;
            self.senders.keep(kept_at, mode.channel(), &sender);
            match sender.emit_taking(path, &mut bytes, mode, now).await {
                Ok(()) => return Ok(()),
                Err(NotTaken::Error(e)) => return Err(e),
                // The channel ended (this device was judged, its sequence): the next is made if it
                // may be.
                Err(NotTaken::Gone) => {}
            }
        }
    }

    /// The emission on the sender this handle keeps, with no reference counted on it and nothing
    /// awaited. `None`: there is no such
    /// sender, the message must wait, or the channel ended; the general path decides.
    fn emit_kept(&self, path: &Name, bytes: &mut Bytes, mode: Mode) -> Option<Result<(), Refused>> {
        let tried = self
            .senders
            .with(&self.hub.tx, mode.channel(), |held| {
                // The stamp of the emission (`TxChannel::stamp`): the coarse clock where every use
                // of it is liveness or cost, the precise one for the rest.
                let stamp = held.stamp(bytes.len());
                match held.attempt(path, bytes, mode, stamp) {
                    Ok(Attempt::Done { kick, carrier }) => {
                        // The writer runs after the cache is released: it calls the carrier.
                        let runner = kick.any().then(|| Arc::clone(held));
                        Some(Ok((runner, kick, carrier, stamp.now)))
                    }
                    Ok(Attempt::Wait(_) | Attempt::WaitLocal(..)) | Err(NotTaken::Gone) => None,
                    Err(NotTaken::Error(e)) => Some(Err(e)),
                }
            })
            .flatten()?;
        let (runner, kick, carrier, now) = match tried {
            Ok(done) => done,
            Err(e) => return Some(Err(e)),
        };
        if let Some(runner) = runner {
            runner.run(kick, carrier.as_ref(), now);
        }
        Some(Ok(()))
    }

    /// The value of `version`, one a stream named among the `heads` of a path; it is fetched if it is
    /// not here.
    ///
    /// # Errors
    ///
    /// Those of [`get`](Self::get) for who may not read here and for channels that are over;
    /// `RetryLater` when nobody gave it.
    pub async fn value(&self, version: &VersionName) -> Result<Bytes, Refused> {
        self.hub.runs()?;
        self.hub.core.may_read(&self.policy).await?;
        self.hub.core.value(&self.policy, version, true).await
    }

    /// What stands under `what`, then every change of it and everything that is emitted there from
    /// now on, by this process and by every other sender of the collection. It is registered before
    /// this returns, so nothing after the call is lost.
    ///
    /// What is kept in a collection without a list of readers anybody may read; live data is given
    /// to its writers alone.
    ///
    /// # Errors
    ///
    /// `RetryLater` 128 when it is not known yet whether this person may read here; `AskOwner` 129
    /// when they may not; `FixLocal` 128 when the channels are closed or the forwarder does not register the
    /// collection's group; `FixRequest` 128 when its owner's name means only this host; `RetryLater`
    /// 134 when the connection ended: open it and the channels again.
    pub async fn get(&self, what: Select) -> Result<Items, Refused> {
        self.hub.runs()?;
        self.hub.core.may_read(&self.policy).await?;
        let joined = self.hub.joins(&self.policy).await;
        joined.map_err(|why| self.hub.why(why))?;
        let begins = !self.hub.rx.wanted(&self.policy);
        let items = Items::open(&self.hub, &self.policy, what).await;
        // Looked at once the stream is known: whoever closes from here on ends it.
        self.hub.runs()?;
        self.hub.hearing.lock().listens(&self.policy);
        if begins {
            self.hub.who_sends(&self.policy);
        }
        Ok(items)
    }
}
