//! Serve and fetch by exact name over an [`ndn_app::Node`] (`docs/specs/object.md`, Net).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_app::{Node, Reply};
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Data, Interest, Name, NameComponent, tlv_type};
use ndn_refusal::Refused;
use tokio_util::sync::CancellationToken;

use crate::held::{answers, copy_ask};
use crate::refusal;
use crate::store::{Store, admissible, is_local};
use crate::wire::sha256;

/// The largest reply `fetch` accepts, in octets.
pub const REPLY_MAX: usize = 8800;

/// Serves a [`Store`] and fetches by exact name.
pub struct Net {
    node: Arc<Node>,
    lifetime: Duration,
    /// Devices asked in turn for their held copy when the name itself brings nothing.
    holders: Vec<Name>,
}

impl std::fmt::Debug for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Net")
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

/// What `serve` answers an Interest with: the store's copy by rule 4, nothing for what it
/// does not hold, forgot, or keeps under `/localhost`; nor for a notice (`/<D>/32=ntc/…`), which
/// only `ndn-notice` gives, once it is synced.
pub(crate) fn answer(store: &Store, interest: &Interest) -> Option<Bytes> {
    let notice = |c: &NameComponent| c.typ == tlv_type::KEYWORD && c.value.as_ref() == b"ntc";
    if is_local(&interest.name) || interest.name.components().iter().any(notice) {
        return None;
    }
    store.fetch(&interest.name).ok().flatten()
}

/// Refuse to ask for a name of this host (`/localhost`, `/localhop`): names
/// reach [`Net`] from versions and lists others wrote, and this host's
/// management would take such an Interest for a command.
fn of_the_network(name: &Name) -> Result<(), Refused> {
    if name.is_host_scoped() {
        return Err(refusal::localhost(name));
    }
    Ok(())
}

/// `name`, with `digest` as its implicit digest when given.
fn with_digest(name: &Name, digest: Option<[u8; 32]>) -> Name {
    match digest {
        Some(d) => name.clone().append_implicit_digest(d),
        None => name.clone(),
    }
}

impl Net {
    /// Fetches with Interests of `lifetime`.
    pub fn new(node: Node, lifetime: Duration) -> Self {
        Net {
            node: Arc::new(node),
            lifetime,
            holders: Vec::new(),
        }
    }

    /// The node it asks over, for what else is to be answered on the same connection: a name
    /// answered for on another one would be asked of that, and never of the network.
    pub fn node(&self) -> &Arc<Node> {
        &self.node
    }

    /// This `Net` with `holders` (device names) as further sources: `fetch`, and so
    /// `Objects::fetch` and `Objects::value`, asks the name itself, then each holder for its
    /// held copy, one after another until one brings it.
    pub fn with_sources(&self, holders: Vec<Name>) -> Net {
        Net {
            node: Arc::clone(&self.node),
            lifetime: self.lifetime,
            holders,
        }
    }

    /// Answer Interests under `prefix` from `store` until `cancel`. A `CanBePrefix` Interest
    /// is answered only by a copy at exactly its name. A version of this writer's own is given
    /// once it is durable: nobody holds what a power loss here would take back.
    pub async fn serve(
        &self,
        store: Store,
        prefix: &Name,
        cancel: CancellationToken,
    ) -> Result<(), Refused> {
        let guard = self
            .node
            .serve(prefix.clone(), move |interest, responder| {
                let reply = answer(&store, &interest);
                let early = (reply.is_some() && store.is_unsynced(&interest.name))
                    .then(|| store.clone());
                async move {
                    if let Some(store) = early
                        && let Err(e) = store.barrier().await
                    {
                        tracing::warn!(why = %e.why, "not durable, so not given");
                        return;
                    }
                    if let Some(wire) = reply {
                        let _ = responder.respond_bytes(wire).await;
                    }
                }
            })
            .await
            .map_err(|e| {
                refusal::local(format_args!(
                    "the forwarder did not take the prefix {prefix} ({e}); check the node's connection"
                ))
            })?;
        cancel.cancelled().await;
        drop(guard);
        Ok(())
    }

    /// One exact-name Interest (with the implicit digest when given). A reply is taken only
    /// if its Name is `name`, its implicit digest is `digest` when given, and it is at most
    /// [`REPLY_MAX`] octets; otherwise the wait goes on until the lifetime ends or a Nack
    /// says there is no way there (`RetryLater` 2). Then [`with_sources`](Self::with_sources)'
    /// holders are asked. Nothing is stored.
    pub async fn fetch(&self, name: &Name, digest: Option<[u8; 32]>) -> Result<Bytes, Refused> {
        self.fetch_where(name, digest, |_| true).await
    }

    /// [`fetch`](Self::fetch), taking only a reply `accept` also takes: a reply it rejects is
    /// passed over and the wait goes on, so a faster wrong answer does not hide a right one.
    pub async fn fetch_where(
        &self,
        name: &Name,
        digest: Option<[u8; 32]>,
        accept: impl Fn(&Bytes) -> bool,
    ) -> Result<Bytes, Refused> {
        of_the_network(name)?;
        let mut last = self
            .ask(&with_digest(name, digest), |d| {
                let raw = d.raw();
                (*d.name == *name && digest.is_none_or(|x| sha256(raw) == x) && accept(raw))
                    .then(|| raw.clone())
            })
            .await;
        for h in &self.holders {
            if last.is_ok() {
                break;
            }
            last = self.held_where(h, name, digest, &accept).await;
        }
        last
    }

    /// `holder`'s held copy of `name`: the packet carried by its answer to
    /// `/<holder>/32=held/<nonce>/<name>`, under a nonce no cache has seen. The answer counts
    /// only if the packet in it has the wanted name (and `digest`, when given); a key's Name
    /// (`…/KEY/<id>`) and `<ns>/32=trust-context` stand for the newest certificate and
    /// context version the holder has. The answer proves nothing else: check the packet as
    /// any copy. `RetryLater` 2 when nothing right came.
    pub async fn fetch_held(
        &self,
        holder: &Name,
        name: &Name,
        digest: Option<[u8; 32]>,
    ) -> Result<Bytes, Refused> {
        self.held_where(holder, name, digest, &|_: &Bytes| true)
            .await
    }

    async fn held_where(
        &self,
        holder: &Name,
        name: &Name,
        digest: Option<[u8; 32]>,
        accept: &impl Fn(&Bytes) -> bool,
    ) -> Result<Bytes, Refused> {
        of_the_network(holder)?;
        of_the_network(name)?;
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| refusal::local(format_args!("the system random source failed ({e})")))?;
        let asked = copy_ask(holder, nonce, &with_digest(name, digest));
        self.ask(&asked, |d| {
            let packet = d.content().filter(|_| *d.name == asked)?;
            let inner = admissible(packet).ok()?;
            (answers(name, &inner.name)
                && digest.is_none_or(|x| sha256(packet) == x)
                && accept(packet))
            .then(|| packet.clone())
        })
        .await
    }

    /// One Interest for exactly `asked`, and what `take` takes of the replies.
    async fn ask(
        &self,
        asked: &Name,
        take: impl Fn(&Data) -> Option<Bytes>,
    ) -> Result<Bytes, Refused> {
        let wire = InterestBuilder::new(asked.clone())
            .lifetime(self.lifetime)
            .build();
        let interest = Interest::decode(wire.clone()).map_err(|e| {
            refusal::local(format_args!("an Interest for {asked} did not encode ({e})"))
        })?;
        self.send(wire, &interest, self.lifetime, take).await
    }

    /// Send `interest` (an encoded Interest, signed or not) as it is and take the first
    /// reply whose Name is the Interest's whole Name, or lies under it when the Interest says
    /// `CanBePrefix`, and that is at most [`REPLY_MAX`]
    /// octets, waiting at most the Interest's lifetime (else, or on a Nack, `RetryLater` 2).
    /// Nothing is stored.
    pub async fn express(&self, interest: Bytes) -> Result<Bytes, Refused> {
        let i = Interest::decode(interest.clone()).map_err(|e| {
            refusal::local(format_args!("an Interest to express did not decode ({e})"))
        })?;
        let name = (*i.name).clone();
        of_the_network(&name)?;
        let wait = i.lifetime().unwrap_or(self.lifetime);
        let longer = i.selectors().can_be_prefix;
        self.send(interest, &i, wait, |d| {
            (*d.name == name || (longer && d.name.has_prefix(&name))).then(|| d.raw().clone())
        })
        .await
    }

    /// Send `wire` (`interest` decoded) and wait up to `wait` for a reply of at most
    /// [`REPLY_MAX`] octets `take` takes something of. A Nack ends the wait.
    async fn send(
        &self,
        wire: Bytes,
        interest: &Interest,
        wait: Duration,
        take: impl Fn(&Data) -> Option<Bytes>,
    ) -> Result<Bytes, Refused> {
        let name = &*interest.name;
        let conn = self.node.connection();
        let Some(mut replies) = conn.replies() else {
            return Err(refusal::local(
                "the node's connection does not pair replies",
            ));
        };
        replies.expect(interest);
        conn.send(wire)
            .await
            .map_err(|_| refusal::timed_out(name))?;
        let listen = async {
            while let Some(reply) = replies.recv().await {
                let Reply::Data(data, _) = reply else {
                    return None;
                };
                if data.raw().len() <= REPLY_MAX
                    && let Some(got) = take(&data)
                {
                    return Some(got);
                }
                // Not the answer: keep listening for one until the lifetime ends.
                replies.expect(interest);
            }
            None
        };
        match ndn_app::rt::timeout(wait, listen).await {
            Ok(Some(wire)) => Ok(wire),
            _ => Err(refusal::timed_out(name)),
        }
    }
}
