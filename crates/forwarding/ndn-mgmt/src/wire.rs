//! Control-response and status-dataset wire helpers.
//!
//! - [`Reply`] — where an answer goes: the management face and the answer
//!   token of the Interest it answers; every answer is sent through it.
//! - `send_response` / `build_mgmt_response_wire` — encode a
//!   `ControlResponse`, signing it when a host signer is wired.
//! - `build_segmented_dataset` + `send_dataset` — segment a status
//!   dataset per ndn-cxx `mgmt/status-dataset-context.cpp`.
//! - `HeldDatasets` — the segments of a multi-segment dataset, served by
//!   exact name, to the face the first segment answered only, after the
//!   first answers the dataset Interest (ndn-cxx `mgmt/dispatcher.cpp` keeps
//!   them in an in-memory storage the same way).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use ndn_face_local::InProcHandle;
use ndn_packet::{
    Name, NameComponent,
    encode::{DataBuilder, encode_data_unsigned},
    meta_info::ContentType,
};
use ndn_transport::{AnswerToken, FaceId};

use ndn_mgmt_wire::{ControlResponse, control_response::status};

/// Where a management answer goes: the management face, and the answer token
/// the forwarder issued on the Interest it answers.
///
/// Every answer is sent with its token through [`InProcHandle::answer`]
/// (PitToken, the private-answer marker, `CachePolicy = NoCache`), so the
/// forwarder hands it to that Interest alone and never keeps it in a Content
/// Store. An answer can carry a secret only its asker may see (`ca/pair-make`
/// answers the pairing code, `ca/invite-create` the invite token); without
/// the token it would reach every face whose pending Interest its name
/// matches — a CanBePrefix subscriber under `/localhost/nfd`, another face
/// that sent the same Interest. A `Reply` without a token is therefore not
/// sent at all.
#[derive(Clone)]
pub(crate) struct Reply {
    pub(crate) handle: Arc<InProcHandle>,
    pub(crate) token: Option<AnswerToken>,
}

impl Reply {
    /// Send `data`, the answer at `name`, to the asking Interest only.
    pub(crate) async fn send(&self, name: &Name, data: Bytes) {
        let Some(token) = self.token else {
            tracing::warn!(
                target: "mgmt",
                name = %name,
                "no answer token for {name}: the engine issues one on every Interest to \
                 management; not answering"
            );
            return;
        };
        if let Err(e) = self.handle.answer(data, token).await {
            tracing::warn!(target: "mgmt", name = %name, error = %e, "nfd-mgmt: failed to send an answer; the management face is closed or full, the asker will time out and may ask again");
        }
    }
}

pub(crate) async fn send_response(
    reply: &Reply,
    name: &Name,
    resp: &ControlResponse,
    signer: Option<&dyn ndn_security::Signer>,
) {
    let content = resp.encode();
    let data = build_mgmt_response_wire(name, &content, signer);
    tracing::debug!(target: "mgmt", name = %name, status = resp.status_code, bytes = data.len(), "nfd-mgmt: sending Control Data response");
    reply.send(name, data).await;
}

/// Encode a management control-response Data packet, signing with
/// `signer` when wired and falling back to `DigestSha256` otherwise.
/// NFD's `ControlCommandResponseDispatcher` signs every response with
/// the daemon's identity key; ndn-cxx clients configured against an NFD
/// trust schema reject the bare-digest variant.
pub(crate) fn build_mgmt_response_wire(
    name: &Name,
    content: &[u8],
    signer: Option<&dyn ndn_security::Signer>,
) -> bytes::Bytes {
    match signer {
        Some(s) => {
            // FreshnessPeriod=0: a cached response is stale at once, so it
            // never answers the MustBeFresh Interests management clients send.
            let key_name = s
                .cert_name()
                .cloned()
                .or_else(|| Some(s.key_name().clone()));
            DataBuilder::new(name.clone(), content)
                .freshness(std::time::Duration::ZERO)
                .sign_sync(s.sig_type(), key_name.as_ref(), |region| {
                    s.sign_sync(region).unwrap_or_default()
                })
        }
        None => encode_data_unsigned(name, content),
    }
}

/// Per-Data payload budget for status datasets (matches ndn-cxx
/// `mgmt/status-dataset-context.cpp` — `MAX_NDN_PACKET_SIZE - 800`).
pub(crate) const MAX_DATASET_PAYLOAD_LEN: usize = 8000;

/// Segment a status dataset into Data wires named
/// `<interest>/v=<version>/seg=<n>`. The last segment carries
/// `FinalBlockId = seg=<last>`. Mirrors ndn-cxx
/// `mgmt/dispatcher.cpp` + `mgmt/status-dataset-context.cpp`.
fn build_segmented_dataset(
    base_name: &Name,
    version: u64,
    content: &[u8],
    signer: Option<&dyn ndn_security::Signer>,
) -> Vec<Bytes> {
    let total = content.len();
    let last_seg = if total == 0 {
        0
    } else {
        (total - 1) / MAX_DATASET_PAYLOAD_LEN
    };

    (0..=last_seg)
        .map(|seg| {
            let start = seg * MAX_DATASET_PAYLOAD_LEN;
            let end = ((seg + 1) * MAX_DATASET_PAYLOAD_LEN).min(total);
            let chunk = &content[start..end];

            let seg_name = base_name
                .clone()
                .append_version(version)
                .append_segment(seg as u64);

            let mut builder =
                DataBuilder::new(seg_name, chunk).freshness(std::time::Duration::ZERO);
            if seg == last_seg {
                builder = builder.final_block_id_typed_seg(last_seg as u64);
            }
            sign_segment(builder, signer)
        })
        .collect()
}

/// Audit M-1: sign a dataset Data with the daemon signer when wired (NFD
/// signs datasets with the daemon identity; schema-validating ndn-cxx
/// clients reject the bare-digest variant). Fall back to DigestSha256 only
/// when no signer is configured.
fn sign_segment(builder: DataBuilder, signer: Option<&dyn ndn_security::Signer>) -> Bytes {
    match signer {
        Some(s) => {
            let key_name = s
                .cert_name()
                .cloned()
                .or_else(|| Some(s.key_name().clone()));
            builder.sign_sync(s.sig_type(), key_name.as_ref(), |region| {
                s.sign_sync(region).unwrap_or_default()
            })
        }
        None => builder.sign_digest_sha256(),
    }
}

/// How long the segments of a multi-segment dataset stay fetchable by exact
/// name after the dataset is answered. A local reader fetches them within
/// milliseconds; the margin covers a slow or busy one.
const HELD_DATASET_LIFETIME: Duration = Duration::from_secs(10);

/// At most this many bytes of segments are held; past it the oldest datasets
/// are dropped first (the newest is always held).
const HELD_DATASET_MAX_BYTES: usize = 64 << 20;

/// The segments of recently answered datasets, by versioned name. The
/// dataset Interest is answered with segment 0; a reader fetches the rest by
/// exact name (`<dataset>/v=<version>/seg=<k>`), and [`answer`](Self::answer)
/// serves them from here — the dataset is not computed again, so every
/// segment of a version belongs to the same snapshot.
///
/// A held dataset is bound to the face its first segment answered: only that
/// face is served the rest. Whether a face may read a dataset is decided on
/// the dataset Interest (a trust-admin dataset such as `ca/list-approvals`
/// only for a local operator); a later segment is the same answer, so it goes
/// to the same face. A segment Interest names no verb to authorize, and the
/// version is the daemon's clock in milliseconds, which any face can guess.
#[derive(Default)]
pub(crate) struct HeldDatasets {
    inner: Mutex<HeldInner>,
}

#[derive(Default)]
struct HeldInner {
    datasets: VecDeque<HeldDataset>,
    bytes: usize,
    last_version: u64,
}

struct HeldDataset {
    /// `<dataset>/v=<version>`.
    versioned: Name,
    /// The face the first segment answered: the only one served the rest.
    asker: FaceId,
    segments: Vec<Bytes>,
    bytes: usize,
    held_until: web_time::Instant,
}

impl HeldInner {
    /// Drop expired datasets, then the oldest while over the byte budget —
    /// never the newest. Lifetimes are equal, so the expired are in front.
    fn expire(&mut self, now: web_time::Instant) {
        while let Some(front) = self.datasets.front() {
            let expired = front.held_until <= now;
            let over_budget = self.bytes > HELD_DATASET_MAX_BYTES && self.datasets.len() > 1;
            if !expired && !over_budget {
                break;
            }
            self.bytes -= front.bytes;
            self.datasets.pop_front();
        }
    }
}

impl HeldDatasets {
    /// A version for the next dataset: the wall clock in milliseconds (NFD's
    /// choice), but above every version this daemon gave before, so two
    /// answers within one millisecond never share a name.
    fn next_version(&self) -> u64 {
        // `web_time` proxies to `Date.now()` in the browser; `std::time` on
        // native. `std::time::SystemTime::now()` panics on wasm32.
        let now_ms = web_time::SystemTime::now()
            .duration_since(web_time::SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let version = now_ms.max(inner.last_version.saturating_add(1));
        inner.last_version = version;
        version
    }

    fn hold(&self, versioned: Name, asker: FaceId, segments: Vec<Bytes>) {
        let now = web_time::Instant::now();
        let bytes = segments.iter().map(Bytes::len).sum();
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.bytes += bytes;
        inner.datasets.push_back(HeldDataset {
            versioned,
            asker,
            segments,
            bytes,
            held_until: now + HELD_DATASET_LIFETIME,
        });
        inner.expire(now);
    }

    /// The answer to an Interest from face `from` for one segment of a
    /// dataset version — a name ending in a version and a segment component,
    /// which no command name does: the held segment when `from` is the face
    /// the dataset was answered to; a Data of ContentType Nack at that name
    /// carrying a 403 `ControlResponse` when it is another face (or none is
    /// known); or, once the version is gone (expired, or never this
    /// daemon's), a Nack Data carrying a 404 `ControlResponse`, so the reader
    /// fails at once instead of waiting out its Interest. `None` for any
    /// other name.
    pub(crate) fn answer(
        &self,
        name: &Name,
        from: Option<FaceId>,
        signer: Option<&dyn ndn_security::Signer>,
    ) -> Option<Bytes> {
        let (seg, versioned) = segment_of(name)?;
        let held = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.expire(web_time::Instant::now());
            inner
                .datasets
                .iter()
                .find(|d| d.versioned.components() == versioned)
                .map(|d| {
                    (Some(d.asker) == from).then(|| {
                        usize::try_from(seg)
                            .ok()
                            .and_then(|i| d.segments.get(i))
                            .cloned()
                    })
                })
        };
        let refusal = match held {
            Some(Some(Some(segment))) => return Some(segment),
            Some(None) => {
                tracing::warn!(target: "mgmt.security", name = %name, from = ?from, "nfd-mgmt: a held dataset segment asked for by a face it was not answered to; refused");
                ControlResponse::error(
                    status::UNAUTHORIZED,
                    "this dataset version was answered to another face: read the dataset \
                     yourself, by its name, and fetch its segments on the same face",
                )
            }
            Some(Some(None)) | None => ControlResponse::error(
                status::NOT_FOUND,
                "this dataset version is no longer held: read the dataset again",
            ),
        };
        let builder = DataBuilder::new(name.clone(), &refusal.encode())
            .content_type(ContentType::Nack)
            .freshness(Duration::ZERO);
        Some(sign_segment(builder, signer))
    }
}

/// The segment number and the versioned name (`…/v=<n>`) of a dataset
/// segment name `…/v=<n>/seg=<k>`; `None` for any other name.
fn segment_of(name: &Name) -> Option<(u64, &[NameComponent])> {
    let (last, versioned) = name.components().split_last()?;
    let seg = last.as_segment()?;
    versioned.last()?.as_version()?;
    Some((seg, versioned))
}

#[cfg(test)]
/// NDN NonNegativeInteger: 1, 2, 4, or 8 bytes big-endian (shortest form).
fn seg_to_nni(v: u64) -> Vec<u8> {
    let be = v.to_be_bytes();
    if v <= 0xFF {
        vec![be[7]]
    } else if v <= 0xFFFF {
        vec![be[6], be[7]]
    } else if v <= 0xFFFF_FFFF {
        vec![be[4], be[5], be[6], be[7]]
    } else {
        be.to_vec()
    }
}

/// Answer a dataset Interest named `name` from face `asker`: segment 0 goes
/// out now; when the dataset spans more, every segment is held in `held` for
/// exact-name fetch by `asker` alone. With no asker face known, the rest is
/// not held (it could not be bound to anyone): the reader's segment-1
/// Interest is answered "no longer held".
pub(crate) async fn send_dataset(
    reply: &Reply,
    name: &Name,
    asker: Option<FaceId>,
    content: Bytes,
    signer: Option<&dyn ndn_security::Signer>,
    held: &HeldDatasets,
) {
    let version = held.next_version();
    let segments = build_segmented_dataset(name, version, &content, signer);
    let first = segments[0].clone();
    if segments.len() > 1 {
        match asker {
            Some(face) => held.hold(name.clone().append_version(version), face, segments),
            None => tracing::warn!(
                target: "mgmt",
                name = %name,
                "nfd-mgmt: no source face known for this dataset Interest, so its later \
                 segments cannot be bound to the asker; not holding them (the reader gets \
                 \"no longer held\"): the engine records the source face of every Interest \
                 to management"
            ),
        }
    }
    reply.send(name, first).await;
}

#[cfg(test)]
mod e04_tests {
    use super::*;
    use ndn_packet::Data;

    /// A single-segment payload still gets `<base>/v=<v>/seg=0` naming
    /// and `FinalBlockId = seg=0`, per ndn-cxx
    /// `mgmt/dispatcher.cpp:282-297`.
    #[test]
    fn e04_single_segment_response_carries_version_segment_and_final_block_id() {
        let base: Name = "/localhost/nfd/faces/list".parse().unwrap();
        let content = vec![0x42u8; 100];
        let segments = build_segmented_dataset(&base, 17, &content, None);

        assert_eq!(segments.len(), 1, "small dataset must produce 1 segment");

        let data = Data::decode(segments[0].clone()).expect("segment must parse");
        let comps = data.name.components();
        let n = comps.len();

        assert_eq!(comps[n - 2].typ, ndn_packet::tlv_type::VERSION);
        assert_eq!(comps[n - 1].typ, ndn_packet::tlv_type::SEGMENT);
        assert_eq!(comps[n - 1].as_segment(), Some(0));

        let mi = data.meta_info().expect("must carry MetaInfo");
        let fb = mi.final_block_id.as_ref().expect("FinalBlockId required");
        // SegmentNameComponent TLV: type=0x32 len=0x01 value=0x00.
        assert_eq!(fb.as_ref(), &[0x32u8, 0x01, 0x00]);
    }

    /// Payloads larger than `MAX_DATASET_PAYLOAD_LEN` produce multiple
    /// segments; only the last carries `FinalBlockId`.
    #[test]
    fn e04_multi_segment_response_marks_only_last_segment_as_final() {
        let base: Name = "/localhost/nfd/rib/list".parse().unwrap();
        let content = vec![0xABu8; MAX_DATASET_PAYLOAD_LEN * 2 + 100];
        let segments = build_segmented_dataset(&base, 42, &content, None);

        assert_eq!(segments.len(), 3, "expected 3 segments for 2.x payload");

        for (i, wire) in segments.iter().enumerate() {
            let data = Data::decode(wire.clone()).expect("segment must parse");
            let comps = data.name.components();
            assert_eq!(
                comps[comps.len() - 1].as_segment(),
                Some(i as u64),
                "segment {i} must be named seg={i}"
            );
            let fb = data.meta_info().and_then(|mi| mi.final_block_id.clone());
            if i == segments.len() - 1 {
                let fb = fb.expect("last segment must carry FinalBlockId");
                // SegmentNameComponent TLV: type=0x32, len, NNI value.
                let last_nni = seg_to_nni((segments.len() - 1) as u64);
                let mut expected = vec![0x32u8, last_nni.len() as u8];
                expected.extend_from_slice(&last_nni);
                assert_eq!(
                    fb.as_ref(),
                    expected.as_slice(),
                    "FinalBlockId must be a SegmentNameComponent TLV for the last segment"
                );
            } else {
                assert!(
                    fb.is_none(),
                    "non-final segment must not carry FinalBlockId"
                );
            }
        }
    }

    /// Every segment of a held version is served by exact name, byte for
    /// byte, to the face it was answered to; another face (or an unknown
    /// one) is refused with a 403 Nack Data; a version no longer held is
    /// answered at once with a 404 Nack Data; any other name is not a
    /// segment fetch.
    #[test]
    fn held_segments_answer_exact_names_to_the_asker_only() {
        let asker = Some(FaceId(3));
        let held = HeldDatasets::default();
        let base: Name = "/localhost/nfd/rib/list".parse().unwrap();
        let version = held.next_version();
        assert!(held.next_version() > version, "versions never repeat");
        let segments = build_segmented_dataset(
            &base,
            version,
            &vec![0xABu8; MAX_DATASET_PAYLOAD_LEN * 2 + 1],
            None,
        );
        let versioned = base.clone().append_version(version);
        held.hold(versioned.clone(), FaceId(3), segments.clone());

        for (k, wire) in segments.iter().enumerate() {
            let name = versioned.clone().append_segment(k as u64);
            assert_eq!(
                held.answer(&name, asker, None).as_ref(),
                Some(wire),
                "seg={k}"
            );
        }

        let nack_status = |wire: Bytes, name: &Name| {
            let data = Data::decode(wire).unwrap();
            assert_eq!(*data.name, *name);
            assert_eq!(
                data.meta_info().map(|m| m.content_type),
                Some(ContentType::Nack)
            );
            ControlResponse::decode(data.content().unwrap().clone())
                .unwrap()
                .status_code
        };
        let seg1 = versioned.clone().append_segment(1);
        for other in [Some(FaceId(4)), None] {
            let wire = held
                .answer(&seg1, other, None)
                .expect("a segment name is answered");
            assert_eq!(nack_status(wire, &seg1), status::UNAUTHORIZED, "{other:?}");
        }

        for gone in [
            versioned.clone().append_segment(3),
            base.clone().append_version(version + 7).append_segment(1),
        ] {
            let wire = held
                .answer(&gone, asker, None)
                .expect("a segment name is answered");
            assert_eq!(nack_status(wire, &gone), status::NOT_FOUND);
        }

        assert!(
            held.answer(&base, asker, None).is_none(),
            "the dataset name itself"
        );
        let unversioned = base.clone().append_segment(1);
        assert!(held.answer(&unversioned, asker, None).is_none());
    }
}
