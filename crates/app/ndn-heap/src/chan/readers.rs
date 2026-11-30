//! The **session-only receiver**: sessions this node holds, judges and renews for the readers of
//! the holder's attached apps (SHAPES-RING §6.6, SHAPES-ATTACH §4.4.1), and whose frames it never
//! runs through its pipeline.
//!
//! An attached app reads a remote sender's frames itself, from a relay ring (`attach/holder/
//! read.rs`); what it cannot do is be a member of the person's trust: it never asks a sender, never
//! judges an answer, never walks a certificate chain. The holder's node does all of that, with the
//! code every receiver has (`ask.rs`: the ask, the judgement of the answer, the generation guard,
//! the renewal at 75 % of the lifetime, `S_SLOTS`), and gives the app the verdict. So the node
//! **holds sessions that no `Items` of its own takes**: a [`ReadHold`] says "attached readers want
//! the channels of this space in these modes". While one is held and no `Items` of the node takes
//! the same space and mode ([`NodeInner::chan_reads_only`]):
//!
//! * an ask lists no ring (kind 5): the node would otherwise attach to the sender's ring and read
//!   every frame, which is what the reader's own process does;
//! * a frame of the session that reaches the node (the forwarder fans the channel to every sink of
//!   its route, and the node's `Keep`, which holds the route upstream, makes it one) is dropped at
//!   the head of [`NodeInner::chan_deliver`], before any key, replay window or verification, and
//!   counted ([`Readers::dropped`]);
//! * the session is **kept**, not let go, when the last `Items` that took it is dropped
//!   ([`NodeInner::chan_kept`]), and a node with no forwarder holds it until the hold ends.
//!
//! An `Items` that takes the space and mode while a hold stands makes the node a full receiver of
//! it again (the frames flow into its pipeline) and nothing else changes.

// What is here is used by the attach holder (feature `attach`).
#![cfg_attr(not(feature = "attach"), allow(dead_code))]

use std::collections::HashMap;
use std::sync::Arc;

use ndn_foundation_types::Name;
use parking_lot::{Mutex, RwLock};
use zeroize::Zeroizing;

use super::hub::{Counter, Listen};
use super::sessions::RecvSession;
use super::tx::Terms;
use super::wire::ChannelMode;
use crate::node::NodeInner;
use crate::rt::Instant;
use crate::wire::ring_name;

/// Told when this node installs a new session (a first ask's answer, whoever asked): the holder's
/// reading half decides whether an attached reader wants it. Called from the asking task, with no
/// lock of the node held; it must not wait.
pub(crate) trait SessionEvents: Send + Sync {
    /// `session` was installed, new.
    fn installed(&self, session: &Arc<RecvSession>);
}

/// The node's own channel as a local reader is given it ([`NodeInner::chan_own_slot`]).
pub(crate) struct OwnSlot {
    pub(crate) id: u64,
    /// The origin ring's name and audience secret.
    pub(crate) ring: Name,
    pub(crate) ring_secret: Zeroizing<[u8; 32]>,
    /// What a session says of the channel: sequence, names, window, frame limit, checkpoint period.
    pub(crate) terms: Terms,
    /// The live slots of the space and mode.
    pub(crate) slots: Vec<u16>,
}

/// What the node keeps for the readers of the holder's apps.
#[derive(Default)]
pub(crate) struct Readers {
    /// How many reads want `(space, mode)`.
    holds: Mutex<HashMap<(Name, ChannelMode), usize>>,
    events: RwLock<Option<Arc<dyn SessionEvents>>>,
    /// Frames dropped at the head of the pipeline because only attached readers want their
    /// session.
    pub(crate) dropped: Counter,
}

/// Attached readers want the channels of a space in some modes, until this is dropped. With
/// `listen` it also holds the interest of announces over the space (the `chan_listen` an `Items`
/// takes), so that an announce of a sender makes this node ask it.
pub(crate) struct ReadHold {
    node: Arc<NodeInner>,
    space: Name,
    modes: Vec<ChannelMode>,
    _listen: Option<Listen>,
}

impl Drop for ReadHold {
    fn drop(&mut self) {
        let mut holds = self.node.chan.readers.holds.lock();
        for mode in &self.modes {
            let key = (self.space.clone(), *mode);
            if let Some(n) = holds.get_mut(&key) {
                *n -= 1;
                if *n == 0 {
                    holds.remove(&key);
                }
            }
        }
    }
}

impl NodeInner {
    /// Hold the channels of `space` in `modes` for attached readers (see the module docs); with
    /// `listen`, announces of senders over `space` make this node ask them.
    pub(crate) fn chan_read_hold(
        &self,
        space: &Name,
        modes: &[ChannelMode],
        listen: bool,
    ) -> ReadHold {
        {
            let mut holds = self.chan.readers.holds.lock();
            for mode in modes {
                *holds.entry((space.clone(), *mode)).or_default() += 1;
            }
        }
        ReadHold {
            node: self.arc(),
            space: space.clone(),
            modes: modes.to_vec(),
            _listen: listen.then(|| self.chan_listen(space)),
        }
    }

    /// Whether attached readers hold `(space, mode)`.
    fn chan_read_held(&self, space: &Name, mode: ChannelMode) -> bool {
        self.chan
            .readers
            .holds
            .lock()
            .get(&(space.clone(), mode))
            .is_some_and(|n| *n > 0)
    }

    /// Whether the channels of `space` in `mode` are wanted by attached readers and by no `Items`
    /// of this node: its sessions are held and renewed, and no frame of them is taken.
    pub(crate) fn chan_reads_only(&self, space: &Name, mode: ChannelMode) -> bool {
        self.chan_read_held(space, mode) && !self.chan.rx.wanted(space, mode)
    }

    /// Whether anything wants the sessions of `space` in `mode` kept: an `Items` of this node, or
    /// attached readers.
    pub(crate) fn chan_kept(&self, space: &Name, mode: ChannelMode) -> bool {
        self.chan.rx.wanted(space, mode) || self.chan_read_held(space, mode)
    }

    /// Be told of every session this node installs new. A second call replaces the first.
    pub(crate) fn chan_watch_sessions(&self, events: Arc<dyn SessionEvents>) {
        *self.chan.readers.events.write() = Some(events);
    }

    /// A session was installed new: tell the readers' half.
    pub(crate) fn chan_session_installed(&self, session: &Arc<RecvSession>) {
        let events = self.chan.readers.events.read().clone();
        if let Some(events) = events {
            events.installed(session);
        }
    }

    /// The readers of `session` are gone: let it go unless something else wants it kept. Its
    /// route is given up with an `Unsub` at the next pass, as for an `Items` dropped.
    pub(crate) fn chan_release_read(&self, session: &RecvSession) {
        if self.chan_kept(session.space(), session.mode()) {
            return;
        }
        self.chan_let_go(session);
        self.chan_route_tick(Instant::now());
    }

    /// The public key (32 octets) this device's checkpoints verify under: the sender key of a
    /// local reader's session. `None`: the device key is not an Ed25519 key.
    pub(crate) fn chan_sender_key(&self) -> Option<[u8; 32]> {
        let key = self.signer.public_key()?;
        <[u8; 32]>::try_from(key.as_ref()).ok()
    }

    /// What a local reader needs of the node's **own** channel of `(space, mode)` (author slot 0,
    /// SHAPES-RING §6.6 "the holder's own"): its id and key, the origin ring (offered by the host
    /// now if no receiver has asked yet) and what a session says of it (`seq`, names, window),
    /// taken as a fresh receiver's welcome is, so the channel queues the frames that welcome a
    /// reader (`HELLO`, binds, standing values, a window's replay). `Ok(None)`: no such channel
    /// (any more). `Err(words)`: the host offered no ring for it.
    pub(crate) async fn chan_own_slot(
        &self,
        space: &Name,
        mode: ChannelMode,
    ) -> Result<Option<OwnSlot>, String> {
        let Some(view) = self.chan.channels.own_view(space, mode) else {
            return Ok(None);
        };
        let Some(ring) = self.chan_ring_for(view.id, 0, &view.ring).await else {
            return Err(
                "this device's ring host offered no ring for its own channel, so a local \
                        reader has no ring to attach to: start the holder with a ring host"
                    .into(),
            );
        };
        let (Some(held), Some(key)) = (
            self.space_of(space),
            self.chan.channels.current(space, mode, 0),
        ) else {
            return Ok(None);
        };
        let version = held.log.lock().fold.version();
        let tx = self.chan_tx_for(space, mode, 0, &key, version);
        tx.use_ring(Arc::clone(&ring.carrier));
        let terms = tx
            .welcome(true, false, None, true, Instant::now())
            .map_err(|_| "the channel's welcome was refused: read again later".to_owned())?;
        self.chan.channels.note_seq(space, mode, 0, terms.seq);
        let slots = self
            .chan
            .channels
            .modes(space)
            .into_iter()
            .find(|(m, _)| *m == mode)
            .map(|(_, slots)| slots)
            .unwrap_or_default();
        Ok(Some(OwnSlot {
            id: view.id,
            ring: ring_name(&self.device, view.id, &[0; 8]),
            ring_secret: Zeroizing::new(*ring.secret()),
            terms,
            slots,
        }))
    }
}
