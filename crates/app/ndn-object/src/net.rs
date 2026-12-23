//! Serve and fetch by exact name over an [`ndn_app::Node`] (`docs/specs/object.md`, Net).

use std::time::Duration;

use bytes::Bytes;
use ndn_app::{Node, Reply};
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Interest, Name};
use ndn_refusal::Refused;
use tokio_util::sync::CancellationToken;

use crate::refusal;
use crate::store::{Store, is_local};
use crate::wire::sha256;

/// The largest reply `fetch` accepts, in octets.
pub const REPLY_MAX: usize = 8800;

/// Serves a [`Store`] and fetches by exact name.
pub struct Net {
    node: Node,
    lifetime: Duration,
}

impl std::fmt::Debug for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Net")
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

/// What `serve` answers an Interest with: the store's copy by rule 4, nothing for what it
/// does not hold, forgot, or keeps under `/localhost`.
fn answer(store: &Store, interest: &Interest) -> Option<Bytes> {
    if is_local(&interest.name) {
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

impl Net {
    /// Fetches with Interests of `lifetime`.
    pub fn new(node: Node, lifetime: Duration) -> Self {
        Net { node, lifetime }
    }

    /// Answer Interests under `prefix` from `store` until `cancel`. A `CanBePrefix` Interest
    /// is answered only by a copy at exactly its name.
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
                async move {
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
    /// [`REPLY_MAX`] octets; otherwise the wait goes on until the lifetime ends (`RetryLater`
    /// 2). Nothing is stored.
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
        let asked = match digest {
            Some(d) => name.clone().append_implicit_digest(d),
            None => name.clone(),
        };
        let wire = InterestBuilder::new(asked).lifetime(self.lifetime).build();
        let interest = Interest::decode(wire.clone()).map_err(|e| {
            refusal::local(format_args!("an Interest for {name} did not encode ({e})"))
        })?;
        self.send(name, wire, &interest, self.lifetime, |raw| {
            digest.is_none_or(|d| sha256(raw) == d) && accept(raw)
        })
        .await
    }

    /// Send `interest` (an encoded Interest, signed or not) as it is and take the first
    /// reply whose Name is the Interest's whole Name and that is at most [`REPLY_MAX`]
    /// octets, waiting at most the Interest's lifetime (else `RetryLater` 2). Nothing is
    /// stored.
    pub async fn express(&self, interest: Bytes) -> Result<Bytes, Refused> {
        let i = Interest::decode(interest.clone()).map_err(|e| {
            refusal::local(format_args!("an Interest to express did not decode ({e})"))
        })?;
        let name = (*i.name).clone();
        of_the_network(&name)?;
        let wait = i.lifetime().unwrap_or(self.lifetime);
        self.send(&name, interest, &i, wait, |_| true).await
    }

    /// Send `wire` (`interest` decoded) and wait up to `wait` for a reply named `name` that
    /// `accept` takes.
    async fn send(
        &self,
        name: &Name,
        wire: Bytes,
        interest: &Interest,
        wait: Duration,
        accept: impl Fn(&Bytes) -> bool,
    ) -> Result<Bytes, Refused> {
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
                if let Reply::Data(data, _) = reply {
                    let raw = data.raw();
                    if *data.name == *name && raw.len() <= REPLY_MAX && accept(raw) {
                        return Some(raw.clone());
                    }
                    // Not the answer: keep listening for one until the lifetime ends.
                    replies.expect(interest);
                }
            }
            None
        };
        match ndn_app::rt::timeout(wait, listen).await {
            Ok(Some(wire)) => Ok(wire),
            _ => Err(refusal::timed_out(name)),
        }
    }
}
