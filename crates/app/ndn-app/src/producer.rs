use std::future::Future;
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;

#[cfg(not(target_arch = "wasm32"))]
use ndn_face::local::InProcHandle;
#[cfg(target_arch = "wasm32")]
use ndn_face_local::InProcHandle;
#[cfg(not(target_arch = "wasm32"))]
use ndn_ipc::{ChunkedProducer, ForwarderClient};
#[cfg(not(target_arch = "wasm32"))]
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Interest, Name};
use ndn_security::{SecurityManager, Signer};

use crate::AppError;
#[cfg(not(target_arch = "wasm32"))]
use crate::connection::IpcConnection;
use crate::connection::{Connection, InProcConnection};
use crate::demux::inbound_interest;
use crate::responder::Responder;
use crate::signing::DataSigner;

/// Default RDR segment size when the caller passes `chunk_size == 0`. Mirrors
/// `ndn_ipc::NDN_DEFAULT_SEGMENT_SIZE`; redefined here so the wasm build (which
/// can't link ndn-ipc) shares the same value.
const DEFAULT_SEGMENT_SIZE: usize = 8192;

/// `Aggregation::Auto` switches to a FLIC manifest at or above this segment
/// count — below it, per-segment signing is lower-latency (one round trip, no
/// separate manifest fetch) and the N→1 signature saving is marginal.
const MANIFEST_AUTO_MIN_SEGMENTS: u64 = 8;
/// Upper bound for a *flat* (single-packet) manifest: `N` SHA-256 hashes must
/// fit one metadata Data (`32·N` bytes ≈ 8 KiB at N=256). Above this, `Auto`
/// falls back to per-segment signing (nested-manifest DAGs are a follow-up) and
/// logs it — no silent truncation. An explicit `Manifest` request above the cap
/// still builds (a larger metadata Data), but see the note on packet size.
const MANIFEST_FLAT_MAX_SEGMENTS: u64 = 256;

/// How a multi-segment object's segments are authenticated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Aggregation {
    /// Pick by object shape: a FLIC manifest for objects of
    /// `MANIFEST_AUTO_MIN_SEGMENTS`..=`MANIFEST_FLAT_MAX_SEGMENTS` segments,
    /// per-segment signing otherwise. The default — transparent to the consumer.
    #[default]
    Auto,
    /// Always sign each segment individually (classic RDR).
    PerSegment,
    /// Always emit a FLIC aggregated-signing manifest: the metadata Data lists
    /// the per-segment SHA-256 hashes and is the single signed root; segments
    /// are served plain and verified by hash-match. Best for large objects,
    /// repos/bundles, and low-power producers (one signature, not N), and the
    /// manifest doubles as a listing.
    Manifest,
}

/// Options for [`Producer::publish_object_with`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PublishOptions {
    /// Segment size in bytes (`0` ⇒ `DEFAULT_SEGMENT_SIZE`).
    pub chunk_size: usize,
    /// Segment authentication strategy.
    pub aggregation: Aggregation,
}

/// Register a prefix and serve `Data`. Most apps use [`Node`](crate::Node)
/// (`node.serve` / `node.serve_object`); reach for `Producer` for signed
/// serving or the lower-level serve loop.
pub struct Producer {
    conn: Arc<dyn Connection>,
    prefix: Name,
    signer: Option<DataSigner>,
}

impl Producer {
    /// Use the `connect` / `from_handle` shortcuts when the connection
    /// shape is fixed.
    pub fn new(conn: Arc<dyn Connection>, prefix: Name) -> Self {
        Self {
            conn,
            prefix,
            signer: None,
        }
    }

    /// Sign every reply with `signer` — the symmetric safe path. Configure a
    /// signer once (e.g. `keychain.signer()?`) and
    /// [`Responder::respond`](crate::Responder::respond) and
    /// [`publish_object`](Self::publish_object) emit **signed** Data instead of a
    /// bare `DigestSha256`. Without it the producer is unsigned-by-default
    /// (integrity only) — fine for forwarding tests, not for authentic content.
    pub fn with_signer(mut self, signer: Arc<dyn Signer>) -> Self {
        self.signer = Some(DataSigner::Fixed(signer));
        self
    }

    /// Sign each reply with the key `identities` chooses by the Data's name
    /// ([`SecurityManager::signer_for`]): a device taking part in several
    /// trusted prefixes signs each prefix's Data with its key in that prefix.
    /// A Data no key of the device may sign (a prefix the device only
    /// follows, a name no identity covers) is not sent:
    /// [`Responder::respond`](crate::Responder::respond) and the object
    /// publishers answer [`AppError::Signing`] with why and what to do.
    pub fn with_signers(mut self, identities: Arc<SecurityManager>) -> Self {
        self.signer = Some(DataSigner::ByName(identities));
        self
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect(
        socket: impl AsRef<Path>,
        prefix: impl Into<Name>,
    ) -> Result<Self, AppError> {
        let prefix = prefix.into();
        let client = ForwarderClient::connect(socket)
            .await
            .map_err(AppError::Connection)?;
        client
            .register_prefix(&prefix)
            .await
            .map_err(AppError::Connection)?;
        Ok(Self {
            conn: Arc::new(IpcConnection::new(client)),
            prefix,
            signer: None,
        })
    }

    /// In-process handle for an embedded engine.
    pub fn from_handle(handle: InProcHandle, prefix: Name) -> Self {
        Self {
            conn: Arc::new(InProcConnection::new(handle)),
            prefix,
            signer: None,
        }
    }

    /// Handler must call [`Responder::respond`], [`Responder::respond_bytes`],
    /// [`Responder::answer`], [`Responder::answer_bytes`], or
    /// [`Responder::nack`]. Dropping the `Responder` silently discards the
    /// Interest. Each Interest is read with [`Connection::recv_with_meta`], so
    /// the `Responder` knows the face it arrived over and the answer token the
    /// forwarder issued for it (an LP-framed Interest is unwrapped).
    pub async fn serve<F, Fut>(&self, handler: F) -> Result<(), AppError>
    where
        F: Fn(Interest, Responder) -> Fut + Send + Sync,
        Fut: Future<Output = ()> + Send,
    {
        while let Some((raw, lp)) = self.conn.recv_with_meta().await {
            let Some((interest, wire)) = inbound_interest(&raw) else {
                continue;
            };
            let responder =
                Responder::new(Arc::clone(&self.conn), wire, self.signer.clone()).arriving(lp);
            handler(interest, responder).await;
        }
        Ok(())
    }

    pub fn prefix(&self) -> &Name {
        &self.prefix
    }

    /// Start a [`Router`] that dispatches Interests under this producer's
    /// prefix to per-suffix handlers — the ndn-cxx `setInterestFilter`
    /// affordance. Instead of one `serve` closure hand-matching sub-paths:
    ///
    /// ```ignore
    /// producer
    ///     .route("/config", |i, r| async move { /* serve config */ })
    ///     .route("/data",   |i, r| async move { /* serve data */ })
    ///     .serve()
    ///     .await?;
    /// ```
    ///
    /// Each `suffix` is matched as a name prefix relative to the producer
    /// prefix; the longest (most specific) match wins. Suffixes are plain
    /// component prefixes for now (NDN regex filters are a separate gap).
    pub fn router(self) -> Router {
        Router::new(self.conn, self.prefix, self.signer)
    }

    /// Shorthand for `self.router().route(suffix, handler)` so a producer can
    /// be turned into a [`Router`] in one chained call.
    pub fn route<F, Fut>(self, suffix: impl Into<Name>, handler: F) -> Router
    where
        F: Fn(Interest, Responder) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.router().route(suffix, handler)
    }

    /// Send a pre-built Data wire without an Interest round-trip. Pairs with a
    /// consumer's persistent Interest ([`Consumer::subscribe`](crate::Consumer::subscribe)):
    /// the forwarder matches each pushed Data to the live persistent PIT entry
    /// and streams it downstream. The caller owns naming and sequencing.
    pub async fn publish(&self, data_wire: Bytes) -> Result<(), AppError> {
        self.conn.send(data_wire).await
    }

    /// RDR-style whole-object publish. Slices `content` into
    /// `chunk_size`-byte segments under `<name>/v=<unix-millis>` and
    /// runs a serve loop answering both `<name>/32=metadata`
    /// (CanBePrefix + MustBeFresh) and `<name>/v=<ver>/seg=<n>`.
    /// Mirrors ndnd `std/object/client_produce.go:118`; pair with
    /// [`Consumer::fetch_object`](crate::Consumer::fetch_object).
    pub async fn publish_object(
        &self,
        name: Name,
        content: Bytes,
        chunk_size: usize,
    ) -> Result<(), AppError> {
        self.publish_object_with(
            name,
            content,
            PublishOptions {
                chunk_size,
                aggregation: Aggregation::Auto,
            },
        )
        .await
    }

    /// RDR whole-object publish with an explicit [`Aggregation`] choice —
    /// `PerSegment` (classic), `Manifest` (FLIC aggregated signing), or `Auto`
    /// (manifest by object shape). The consumer fetch path handles either
    /// transparently — a manifest object is just discovered as such from its
    /// metadata.
    pub async fn publish_object_with(
        &self,
        name: Name,
        content: Bytes,
        opts: PublishOptions,
    ) -> Result<(), AppError> {
        let seg = self.seg_size(opts.chunk_size);
        let count = if content.is_empty() {
            1
        } else {
            (content.len() as u64).div_ceil(seg as u64)
        };
        let aggregate = match opts.aggregation {
            Aggregation::PerSegment => false,
            Aggregation::Manifest => true,
            Aggregation::Auto => {
                if count > MANIFEST_FLAT_MAX_SEGMENTS {
                    tracing::debug!(
                        segments = count,
                        cap = MANIFEST_FLAT_MAX_SEGMENTS,
                        "object exceeds flat-manifest cap; using per-segment signing \
                         (nested-manifest DAG not yet implemented)"
                    );
                    false
                } else {
                    count >= MANIFEST_AUTO_MIN_SEGMENTS
                }
            }
        };
        let prepared = if aggregate {
            crate::rdr::PreparedObject::build_aggregated(name, content, seg)
        } else {
            crate::rdr::PreparedObject::build(name, content, seg)
        };
        self.serve_object(prepared).await
    }

    /// File-backed RDR publish: like [`publish_object`](Self::publish_object)
    /// but segments are read from `file` on demand (positioned reads), so an
    /// arbitrarily large file is served without ever loading it into memory.
    /// `size` is the file's length in bytes. Unix-only.
    #[cfg(unix)]
    pub async fn publish_object_from_file(
        &self,
        name: Name,
        file: std::fs::File,
        size: u64,
        chunk_size: usize,
    ) -> Result<(), AppError> {
        let prepared = crate::rdr::PreparedObject::build_from_file(
            name,
            file,
            size,
            self.seg_size(chunk_size),
        );
        self.serve_object(prepared).await
    }

    fn seg_size(&self, chunk_size: usize) -> usize {
        if chunk_size == 0 {
            DEFAULT_SEGMENT_SIZE
        } else {
            chunk_size
        }
    }

    /// Serve loop shared by the in-memory and file-backed object publishers:
    /// answer each `<name>/32=metadata` / `<name>/v=<ver>/seg=<n>` Interest from
    /// `prepared` until the connection closes. The metadata + segment
    /// matching/build/sign lives in [`PreparedObject::answer_interest`], so this
    /// and the demultiplexed serve path stay in lockstep.
    async fn serve_object(&self, prepared: crate::rdr::PreparedObject) -> Result<(), AppError> {
        // One signer for the whole object: its metadata and segments share
        // the object name's prefix, so the name chooses it once.
        let signer = match &self.signer {
            Some(signing) => Some(signing.signer_for(&prepared.object_name)?),
            None => None,
        };
        let signer = signer.as_deref();
        loop {
            let raw = match self.conn.recv().await {
                Some(b) => b,
                None => return Ok(()),
            };
            let interest = match Interest::decode(raw) {
                Ok(i) => i,
                Err(_) => continue,
            };
            if let Some(data) = prepared.answer_interest(&interest.name, signer).await? {
                self.conn.send(data).await?;
            }
        }
    }

    /// One-shot segmented publish without the RDR metadata round trip;
    /// pair with [`Consumer::fetch_segmented`](crate::Consumer::fetch_segmented).
    ///
    /// Native-only: the legacy segmentation helper (`ndn_ipc::ChunkedProducer`)
    /// lives in the native-only `ndn-ipc` crate. In the browser, use
    /// [`publish_object`](Self::publish_object) (the RDR path).
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn publish_large(
        &self,
        prefix: &Name,
        content: Bytes,
        chunk_size: usize,
    ) -> Result<(), AppError> {
        let seg_size = if chunk_size == 0 {
            DEFAULT_SEGMENT_SIZE
        } else {
            chunk_size
        };
        let chunked = ChunkedProducer::new(prefix.clone(), content, seg_size);
        let last_seg = chunked.segment_count().saturating_sub(1);

        for seg_idx in 0..=last_seg {
            let payload = chunked.segment(seg_idx).cloned().unwrap_or_default();
            let seg_name = prefix.clone().append(seg_idx.to_string());

            let _raw = self.conn.recv().await.ok_or(AppError::Closed)?;

            let data = if seg_idx == last_seg {
                DataBuilder::new(seg_name, &payload)
                    .final_block_id_seg(last_seg)
                    .build()
            } else {
                DataBuilder::new(seg_name, &payload).build()
            };
            self.conn.send(data).await?;
        }
        Ok(())
    }
}

type RouteFut = Pin<Box<dyn Future<Output = ()> + Send>>;
type RouteHandler = Arc<dyn Fn(Interest, Responder) -> RouteFut + Send + Sync>;

/// Dispatches Interests under a producer prefix to per-suffix handlers
/// (ndn-cxx `setInterestFilter`). Build via [`Producer::router`] /
/// [`Producer::route`], chain [`route`](Self::route), then [`serve`](Self::serve).
pub struct Router {
    conn: Arc<dyn Connection>,
    prefix: Name,
    signer: Option<DataSigner>,
    /// `(full route name = prefix + suffix, handler)`.
    routes: Vec<(Name, RouteHandler)>,
    fallback: Option<RouteHandler>,
}

impl Router {
    fn new(conn: Arc<dyn Connection>, prefix: Name, signer: Option<DataSigner>) -> Self {
        Self {
            conn,
            prefix,
            signer,
            routes: Vec::new(),
            fallback: None,
        }
    }

    /// Register `handler` for Interests whose name has `prefix + suffix` as a
    /// prefix. The longest matching suffix wins, so `/data/v2` is preferred
    /// over `/data` for `/app/data/v2/...`.
    pub fn route<F, Fut>(mut self, suffix: impl Into<Name>, handler: F) -> Self
    where
        F: Fn(Interest, Responder) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let full = append_components(&self.prefix, &suffix.into());
        self.routes.push((
            full,
            Arc::new(move |i, r| Box::pin(handler(i, r)) as RouteFut),
        ));
        self
    }

    /// Handler for Interests under the producer prefix that no `route`
    /// matched. Without one, unmatched Interests are dropped.
    pub fn fallback<F, Fut>(mut self, handler: F) -> Self
    where
        F: Fn(Interest, Responder) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.fallback = Some(Arc::new(move |i, r| Box::pin(handler(i, r)) as RouteFut));
        self
    }

    /// The most-specific matching handler for `name`, else the fallback.
    fn match_handler(&self, name: &Name) -> Option<&RouteHandler> {
        self.routes
            .iter()
            .filter(|(full, _)| name.has_prefix(full))
            .max_by_key(|(full, _)| full.components().len())
            .map(|(_, h)| h)
            .or(self.fallback.as_ref())
    }

    /// Serve until the connection closes, dispatching each Interest to its
    /// matched handler. The handler must answer via the [`Responder`]
    /// (dropping it discards the Interest), which carries the Interest's
    /// answer token as in [`Producer::serve`].
    pub async fn serve(self) -> Result<(), AppError> {
        while let Some((raw, lp)) = self.conn.recv_with_meta().await {
            let Some((interest, wire)) = inbound_interest(&raw) else {
                continue;
            };
            if let Some(handler) = self.match_handler(&interest.name) {
                let responder =
                    Responder::new(Arc::clone(&self.conn), wire, self.signer.clone()).arriving(lp);
                handler(interest, responder).await;
            }
        }
        Ok(())
    }
}

/// `prefix` followed by every component of `suffix` (the suffix is treated
/// as a relative component sequence, leading `/` ignored).
fn append_components(prefix: &Name, suffix: &Name) -> Name {
    let mut out = prefix.clone();
    for c in suffix.components() {
        out = out.append_component(c.clone());
    }
    out
}

#[cfg(test)]
mod router_tests {
    use super::*;
    use ndn_packet::encode::InterestBuilder;
    use parking_lot::Mutex;
    use std::collections::VecDeque;

    /// A connection that replays a fixed Interest queue then closes, and
    /// records nothing on send (handlers record via their own state).
    struct QueueConn {
        q: Mutex<VecDeque<Bytes>>,
    }

    #[async_trait::async_trait]
    impl Connection for QueueConn {
        async fn send(&self, _wire: Bytes) -> Result<(), AppError> {
            Ok(())
        }
        async fn recv(&self) -> Option<Bytes> {
            self.q.lock().pop_front()
        }
        async fn register_prefix(&self, _prefix: &Name) -> Result<(), AppError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn router_dispatches_by_longest_suffix_match() {
        let prefix: Name = "/app".parse().unwrap();
        let interests = VecDeque::from(vec![
            InterestBuilder::new("/app/config".parse::<Name>().unwrap()).build(),
            InterestBuilder::new("/app/data/v2/seg=0".parse::<Name>().unwrap()).build(),
            InterestBuilder::new("/app/data/v1".parse::<Name>().unwrap()).build(),
            InterestBuilder::new("/app/unmatched".parse::<Name>().unwrap()).build(),
        ]);
        let conn = Arc::new(QueueConn {
            q: Mutex::new(interests),
        });

        let hits: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let tag = |label: &'static str, hits: Arc<Mutex<Vec<String>>>| {
            move |i: Interest, _r: Responder| {
                let hits = Arc::clone(&hits);
                async move {
                    hits.lock().push(format!("{label}:{}", i.name));
                }
            }
        };

        Producer::new(conn, prefix)
            .route(
                ndn_packet::name!("/config"),
                tag("config", Arc::clone(&hits)),
            )
            // `/data` and the more specific `/data/v2` both registered: the
            // longest match must win for `/app/data/v2/...`.
            .route(ndn_packet::name!("/data"), tag("data", Arc::clone(&hits)))
            .route(
                ndn_packet::name!("/data/v2"),
                tag("data-v2", Arc::clone(&hits)),
            )
            .fallback(tag("fallback", Arc::clone(&hits)))
            .serve()
            .await
            .unwrap();

        let hits = hits.lock().clone();
        assert_eq!(
            hits,
            vec![
                "config:/app/config".to_string(),
                "data-v2:/app/data/v2/seg=0".to_string(),
                "data:/app/data/v1".to_string(),
                "fallback:/app/unmatched".to_string(),
            ]
        );
    }

    /// A connection that replays an Interest queue and records every wire
    /// sent.
    struct RecordingConn {
        q: Mutex<VecDeque<Bytes>>,
        sent: Mutex<Vec<Bytes>>,
    }

    #[async_trait::async_trait]
    impl Connection for RecordingConn {
        async fn send(&self, wire: Bytes) -> Result<(), AppError> {
            self.sent.lock().push(wire);
            Ok(())
        }
        async fn recv(&self) -> Option<Bytes> {
            self.q.lock().pop_front()
        }
        async fn register_prefix(&self, _prefix: &Name) -> Result<(), AppError> {
            Ok(())
        }
    }

    /// A producer signing by name signs /a's Data with the /a key and /c's
    /// with the /c key, and sends nothing for /b, a prefix the device only
    /// follows — the refusal says so.
    #[tokio::test]
    async fn producer_signs_each_prefix_with_its_own_key() {
        let n = |s: &str| -> Name { s.parse().unwrap() };
        let mgr = Arc::new(SecurityManager::new());
        let a_key = n("/a/member/x/KEY/k1");
        let c_key = n("/c/member/x/KEY/k2");
        mgr.generate_ed25519(a_key.clone()).unwrap();
        mgr.generate_ed25519(c_key.clone()).unwrap();
        mgr.keyring()
            .adopt(Arc::new(
                ndn_security::SignedTrustContext::hierarchical(n("/b")).with_version(1),
            ))
            .unwrap();
        let conn = Arc::new(RecordingConn {
            q: Mutex::new(VecDeque::from(vec![
                InterestBuilder::new(n("/a/member/x/d")).build(),
                InterestBuilder::new(n("/c/member/x/d")).build(),
                InterestBuilder::new(n("/b/x/d")).build(),
            ])),
            sent: Mutex::new(Vec::new()),
        });
        let refusals: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&refusals);
        Producer::new(conn.clone(), n("/"))
            .with_signers(mgr)
            .serve(move |i: Interest, r: Responder| {
                let seen = Arc::clone(&seen);
                async move {
                    if let Err(e) = r.respond((*i.name).clone(), "x").await {
                        assert!(matches!(e, AppError::Signing(_)), "{e}");
                        seen.lock().push(e.to_string());
                    }
                }
            })
            .await
            .unwrap();

        let locators: Vec<Name> = conn
            .sent
            .lock()
            .iter()
            .map(|w| {
                let data = ndn_packet::Data::decode(w.clone()).unwrap();
                (*data.sig_info().unwrap().key_locator_name().unwrap()).clone()
            })
            .collect();
        assert_eq!(locators, vec![a_key, c_key]);
        let refusals = refusals.lock().clone();
        assert_eq!(refusals.len(), 1);
        assert!(refusals[0].contains("follows /b"), "{}", refusals[0]);
    }

    /// An Interest LP-framed with a PitToken, as a stream face with
    /// `ANSWER_TOKENS` delivers it.
    fn framed_interest(name: &str, token: ndn_transport::AnswerToken) -> Bytes {
        ndn_packet::lp::encode_lp_with_headers(
            &InterestBuilder::new(name.parse::<Name>().unwrap()).build(),
            &ndn_packet::lp::LpHeaders {
                pit_token: Some(Bytes::copy_from_slice(token.as_bytes())),
                ..Default::default()
            },
        )
    }

    fn recording(q: Vec<Bytes>) -> Arc<RecordingConn> {
        Arc::new(RecordingConn {
            q: Mutex::new(VecDeque::from(q)),
            sent: Mutex::new(Vec::new()),
        })
    }

    /// The answer is the Data LP-framed with exactly `token`'s answer frame.
    fn assert_answered(sent: &Bytes, token: ndn_transport::AnswerToken, name: &str) {
        let lp = ndn_packet::lp::LpPacket::decode(sent.clone()).expect("an LP frame");
        assert_eq!(lp.pit_token.as_deref(), Some(token.as_bytes()));
        assert!(lp.private_answer, "no PrivateAnswer marker");
        let data = ndn_packet::Data::decode(lp.fragment.clone().unwrap()).unwrap();
        assert_eq!(data.name.to_string(), name);
        assert_eq!(*sent, token.frame_answer(lp.fragment.as_ref().unwrap()));
    }

    /// `Producer::serve` unwraps an LP-framed Interest and `answer` echoes its
    /// token with the marker; `answer_bytes` sends a pre-built Data the same way.
    #[tokio::test]
    async fn producer_answer_echoes_the_token_with_the_marker() {
        let t1 = ndn_transport::AnswerToken::new(1, 11);
        let t2 = ndn_transport::AnswerToken::new(2, 22);
        let conn = recording(vec![
            framed_interest("/p/a", t1),
            framed_interest("/p/b", t2),
        ]);
        Producer::new(conn.clone(), "/p".parse().unwrap())
            .serve(|i: Interest, r: Responder| async move {
                let name = (*i.name).clone();
                if name.to_string() == "/p/a" {
                    r.answer(name, "x").await.unwrap();
                } else {
                    let wire = ndn_packet::encode::DataBuilder::new(name, b"y").build();
                    r.answer_bytes(wire).await.unwrap();
                }
            })
            .await
            .unwrap();
        let sent = conn.sent.lock().clone();
        assert_eq!(sent.len(), 2);
        assert_answered(&sent[0], t1, "/p/a");
        assert_answered(&sent[1], t2, "/p/b");
    }

    /// A `Router` serve carries the token to its handler's `Responder`.
    #[tokio::test]
    async fn router_answer_echoes_the_token() {
        let t = ndn_transport::AnswerToken::new(3, 33);
        let conn = recording(vec![framed_interest("/app/x", t)]);
        Producer::new(conn.clone(), "/app".parse().unwrap())
            .route(
                ndn_packet::name!("/x"),
                |i: Interest, r: Responder| async move {
                    r.answer((*i.name).clone(), "x").await.unwrap();
                },
            )
            .serve()
            .await
            .unwrap();
        let sent = conn.sent.lock().clone();
        assert_eq!(sent.len(), 1);
        assert_answered(&sent[0], t, "/app/x");
    }

    /// Without a token `answer` and `answer_bytes` send nothing and say why
    /// and what to do; never a public reply instead.
    #[tokio::test]
    async fn answer_without_a_token_refuses() {
        let conn = recording(vec![
            InterestBuilder::new("/p/a".parse::<Name>().unwrap()).build(),
            InterestBuilder::new("/p/b".parse::<Name>().unwrap()).build(),
        ]);
        let errors: Arc<Mutex<Vec<AppError>>> = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&errors);
        Producer::new(conn.clone(), "/p".parse().unwrap())
            .serve(move |i: Interest, r: Responder| {
                let seen = Arc::clone(&seen);
                async move {
                    assert_eq!(r.answer_token(), None);
                    let name = (*i.name).clone();
                    let res = if name.to_string() == "/p/a" {
                        r.answer(name, "x").await
                    } else {
                        let wire = ndn_packet::encode::DataBuilder::new(name, b"y").build();
                        r.answer_bytes(wire).await
                    };
                    seen.lock().push(res.unwrap_err());
                }
            })
            .await
            .unwrap();
        assert!(conn.sent.lock().is_empty(), "something was sent");
        let errors = std::mem::take(&mut *errors.lock());
        assert_eq!(errors.len(), 2);
        for e in errors {
            assert!(matches!(e, AppError::NoAnswerToken), "{e}");
            let msg = e.to_string();
            assert!(msg.contains("ANSWER_TOKENS"), "{msg}");
            assert!(msg.contains("in-process"), "{msg}");
        }
    }

    /// `respond` stays a plain public reply even when the Interest carries a token.
    #[tokio::test]
    async fn respond_ignores_the_token() {
        let t = ndn_transport::AnswerToken::new(4, 44);
        let conn = recording(vec![framed_interest("/p/a", t)]);
        Producer::new(conn.clone(), "/p".parse().unwrap())
            .serve(|i: Interest, r: Responder| async move {
                assert_eq!(r.answer_token(), Some(t));
                r.respond((*i.name).clone(), "x").await.unwrap();
            })
            .await
            .unwrap();
        let sent = conn.sent.lock().clone();
        assert_eq!(sent.len(), 1);
        assert!(
            !ndn_packet::lp::is_lp_packet(&sent[0]),
            "respond LP-framed its reply"
        );
        ndn_packet::Data::decode(sent[0].clone()).expect("a bare Data");
    }
}
