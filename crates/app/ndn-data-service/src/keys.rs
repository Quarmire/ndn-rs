//! What the agent answered about keys, kept so that not every value read or written asks it
//! twice. Whether a key counts is decided before it is asked for, each time, so nobody's right
//! outlives a removal here.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::Arc;
use std::time::Duration;

use ndn_access::PersonOpen;
use ndn_access::wire::WRAPPED_LEN;
use ndn_packet::Name;
use ndn_refusal::Refused;
use ndn_security::{ContentKey, Keyring};
use ndn_signer::OpenFuture;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::agent::Agent;

/// The most answers kept of each kind; the oldest goes first.
const KEPT: usize = 64;

/// How long the tags for a list are kept that nothing was opened with: a device that was just
/// paired gets its person's key later, and nobody says when.
const UNPROVED: Duration = Duration::from_secs(2);

struct Answers<K, V> {
    of: HashMap<K, V>,
    order: VecDeque<K>,
}

impl<K, V> Default for Answers<K, V> {
    fn default() -> Self {
        Answers {
            of: HashMap::new(),
            order: VecDeque::new(),
        }
    }
}

impl<K: Copy + Eq + Hash, V> Answers<K, V> {
    fn keep(&mut self, k: K, v: V) {
        if self.of.insert(k, v).is_some() {
            return;
        }
        self.order.push_back(k);
        if self.order.len() > KEPT
            && let Some(oldest) = self.order.pop_front()
        {
            self.of.remove(&oldest);
        }
    }
}

struct Tags {
    of: Vec<[u8; 16]>,
    /// Until when they are kept; `None`: with one of them the list was opened.
    until: Option<Instant>,
}

#[derive(Default)]
struct Held {
    /// The version of the person's trust context these are answers under.
    version: Option<u64>,
    tags: Answers<[u8; 32], Tags>,
    /// Wiped when they go.
    keys: Answers<[u8; 32], ContentKey>,
}

/// Opens lists with the keys the agent holds.
pub(crate) struct AgentKeys {
    agent: Arc<dyn Agent>,
    keyring: Arc<Keyring>,
    held: Mutex<Held>,
}

impl AgentKeys {
    pub(crate) fn new(agent: Arc<dyn Agent>, keyring: Arc<Keyring>) -> AgentKeys {
        AgentKeys {
            agent,
            keyring,
            held: Mutex::default(),
        }
    }

    fn version(&self) -> Option<u64> {
        let own = self.keyring.held(&self.agent.me().person);
        own.map(|c| c.version())
    }

    /// `kept`, if the person's trust context is the one it was answered under.
    fn known<V>(&self, kept: impl FnOnce(&Held) -> Option<V>) -> Option<V> {
        let version = self.version();
        let mut held = self.held.lock();
        if held.version != version {
            *held = Held {
                version,
                ..Held::default()
            };
        }
        kept(&held)
    }

    /// Keep an answer asked for under `version`, if that is the one still.
    fn keep(&self, version: Option<u64>, keep: impl FnOnce(&mut Held)) {
        let now = self.version();
        let mut held = self.held.lock();
        if now == version && held.version == version {
            keep(&mut held);
        }
    }
}

impl PersonOpen for AgentKeys {
    fn unwrap<'a>(
        &'a self,
        t_pub: &'a [u8; 32],
        name: &'a Name,
        wrapped: &'a [u8; WRAPPED_LEN],
    ) -> OpenFuture<'a, Result<ContentKey, Refused>> {
        Box::pin(async move {
            let mut packet = Sha256::new();
            packet.update(t_pub);
            packet.update(wrapped);
            packet.update(name.encode_to_tlv());
            let packet: [u8; 32] = packet.finalize().into();
            let version = self.version();
            let key = match self.known(|h| h.keys.of.get(&packet).cloned()) {
                Some(key) => key,
                None => self.agent.unwrap(t_pub, name, wrapped).await?,
            };
            self.keep(version, |h| {
                h.keys.keep(packet, key.clone());
                if let Some(tags) = h.tags.of.get_mut(t_pub) {
                    tags.until = None;
                }
            });
            Ok(key)
        })
    }

    fn tags<'a>(&'a self, t_pub: &'a [u8; 32]) -> OpenFuture<'a, Result<Vec<[u8; 16]>, Refused>> {
        Box::pin(async move {
            let now = Instant::now();
            let fresh = |tags: &&Tags| tags.until.is_none_or(|at| now < at);
            if let Some(tags) =
                self.known(|h| h.tags.of.get(t_pub).filter(fresh).map(|t| t.of.clone()))
            {
                return Ok(tags);
            }
            let version = self.version();
            let tags = self.agent.tags(t_pub).await?;
            let kept = Tags {
                of: tags.clone(),
                until: Some(now + UNPROVED),
            };
            self.keep(version, |h| h.tags.keep(*t_pub, kept));
            Ok(tags)
        })
    }
}
