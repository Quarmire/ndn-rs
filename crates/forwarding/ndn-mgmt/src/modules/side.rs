//! `/localhost/nfd/side/{list,quarantine,ring-attach,ring-detach}` — the forwarder's fan-out
//! table for
//! side (channel) frames (ndn-rs extension, not an NFD module). See
//! [`ndn_engine::side`].
//!
//! Verbs:
//! - `list` — read-only status text: the counters (routes, sinks, frames and
//!   octets in and out, every drop by reason, the side PIT's `query:` line:
//!   breadcrumbs held and every refusal of a `QUERY` or an `ANSWER`, every refused install by
//!   reason), one line per route (id in hex, source face, each sink with the
//!   time left before it lapses, frames, octets, age), and the faces barred
//!   now. Changes nothing.
//! - `quarantine` — bar a face: `FaceId` (required; this command does not
//!   default to the requesting face) and an optional `ExpirationPeriod` in
//!   **milliseconds** (the NFD field). Without it the bar is the face's next
//!   one by its history (60 s, doubling for each repeat up to 1 h, back to 60 s
//!   after an hour clean; a call while a bar is live changes nothing and names
//!   what is left of it); with a value, that long, at most 1 h; `0` lifts the
//!   bar. A barred face has the side frames it sends dropped (`quarantined`)
//!   and no route installed from it; its own sinks' `Keep`s and `Unsub`s still
//!   count, and the NDN traffic over it goes on. The response names the length
//!   applied in `ExpirationPeriod`.
//!
//! Local operators only: a command for this module over `/localhop` is refused
//! (that path is for a neighbour's `rib/register` and `rib/unregister`).
//!
//! - `ring-attach` — the forwarder reads a **ring pair** (a lossy datagram lane and a reliable
//!   stream lane, written by another process: SHAPES-RING §5) as a face, and the route a session
//!   Data labelled `RouteId` installs is fed by that face. Parameters: `RingName` (the ring's
//!   Name in NDN TLV form, 1 to 255 octets), `Secret` (32 octets), `RelaySecret` (32), `RouteId` (8 octets,
//!   big-endian), `MaxBytesPerSec` (optional, at least 1: what the ring may send in). The
//!   answer is the new face's id in `FaceId`. **The registrant is the face the command
//!   arrived on**: the only face whose Data labelled `RouteId` installs the route
//!   ([`SideRefusal::NotAsked`](ndn_engine::side::SideRefusal) for any other), and the only
//!   one that may `ring-detach` it. Send the parameters in ApplicationParameters, not in the
//!   name: `Secret` and `RelaySecret` are transport capabilities and are in no Interest name,
//!   no log and no PIT that way. The face is made by the forwarder's [`RingAttacher`]; a
//!   forwarder without one (this module registered with [`SideModule::default`], or a target
//!   with no rings: they are Linux-only) answers `501`.
//! - `ring-detach` — `RouteId`: end the binding the registrant made, with its route, and remove
//!   the ring's face (the ring's reader leaves the ring, its relay slot is free again).
//!
//! # Who may send `ring-attach` and `ring-detach`
//!
//! The signer set is the module's own, `mgmt-trust.md`'s command rule, **and nothing is added
//! to it here**: `side` is an extended module, so a command is accepted (a) from a **local
//! operator** on the local management socket without a signature, by the kernel's peer
//! credentials (the daemon's user, root, and members of `[security] trust_admin_groups`: a
//! program face of the daemon's own user is one), or (b) from any other face or user only if
//! it is signed by a key a command trust anchor (`[security.mgmt] trust_anchor_pib`) vouches
//! for. A command over `/localhop` is refused `403` before it reaches this module, whoever
//! signed it. The two narrowing rules below never replace the signature: the **registrant
//! rule** (a route is installed only from the face that sent the command, and only that face
//! may detach it) limits what a signed command can divert, and the **ring secret** (the
//! attacher proves it to the ring's owner, who proves the relay secret back) limits which
//! rings it can reach; neither authorises a command that is not accepted above.
//!
//! # Refusals
//!
//! Each answer names the field or limit and what to change: `400` a field missing or the wrong
//! length (or the command arrived on no face); `403` the ring's owner did not accept the secrets
//! or the user, or `/localhop`; `404` no such ring on this host, or (`ring-detach`) no ring is
//! bound to the `RouteId`; `409` the `RouteId` or the ring is bound already, to another
//! registrant or not, the ring's relay slot is taken by another forwarder, or (`ring-detach`)
//! the binding is another registrant's; `429` the forwarder reads its most rings
//! (`SideLimits::rings`, `rings_per_registrant`); `500` another failure; `501` no rings here.
//!
//! Being an ndn-rs-only module, every verb requires a signed command Interest
//! (the dispatcher enforces this for non-NFD-canonical modules).

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ndn_engine::ForwarderEngine;
use ndn_engine::side::{RING_NAME_MAX, SideId, SideRate, SideRefusal};
use ndn_mgmt_wire::{
    ControlParameters, ControlResponse,
    control_response::status,
    nfd_command::{module, verb},
};

use crate::MgmtResponse;
use crate::module::{MgmtContext, MgmtModule};

use zeroize::Zeroizing;

/// What `ring-attach` hands the forwarder's [`RingAttacher`]: the ring and the two capabilities
/// for it. Checked by the verb already (lengths); the secrets are the ring owner's to judge.
pub struct RingAttach<'a> {
    /// The ring's name, opaque octets (1 to 255).
    pub ring: &'a [u8],
    /// The ring's secret (zeroed when dropped).
    pub secret: Zeroizing<[u8; 32]>,
    /// The ring's relay secret: the proof that this is the one forwarder of the ring (zeroed
    /// when dropped).
    pub relay_secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for RingAttach<'_> {
    /// Never the secrets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingAttach")
            .field("ring", &self.ring)
            .field("secret", &"<redacted>")
            .field("relay_secret", &"<redacted>")
            .finish()
    }
}

/// The longest owner-supplied sentence logged or answered, in characters.
const OWNER_TEXT_MAX: usize = 200;

/// A sentence a ring's owner supplied, made safe to log and to answer: control characters (a
/// newline forges a log line) are removed and the length is bounded.
fn sanitise(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(OWNER_TEXT_MAX)
        .collect()
}

/// Why a [`RingAttacher`] did not attach: each carries a sentence that says what to change, and
/// is answered with the status of its variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RingAttachRefused {
    /// A field the attacher could not read (the `RingName` is no Name): `400`.
    Malformed(String),
    /// No ring of that name is served on this host (`404`).
    NotHere(String),
    /// The ring's owner did not accept the secrets, or this user (`403`).
    Declined(String),
    /// The ring's relay slot is taken by another forwarder (`409`).
    SlotTaken(String),
    /// This forwarder cannot read rings on this target (`501`).
    Unsupported(String),
    /// Anything else: the sentence says what (`500`).
    Failed(String),
    /// The forwarder cannot hold another ring (its descriptors are short): `429`.
    Full(String),
}

impl RingAttachRefused {
    /// The status and the sentence, the sentence made safe ([`sanitise`]): what an owner wrote
    /// is never logged or answered as it came.
    fn status_and_text(&self) -> (u64, String) {
        let (code, text) = match self {
            Self::NotHere(t) => (status::NOT_FOUND, t),
            Self::Declined(t) => (status::UNAUTHORIZED, t),
            Self::Malformed(t) => (status::BAD_PARAMS, t),
            Self::SlotTaken(t) => (status::CONFLICT, t),
            Self::Unsupported(t) => (status::NOT_IMPLEMENTED, t),
            Self::Failed(t) => (status::SERVER_ERROR, t),
            Self::Full(t) => (status::TOO_MANY, t),
        };
        (code, sanitise(text))
    }

    fn answer(&self) -> ControlResponse {
        let (code, text) = self.status_and_text();
        ControlResponse::error(code, text)
    }
}

/// What the forwarder makes a ring face with (`ndn-mgmt` links no face crate; the forwarder
/// implements this over its ring face, `RingFace::attach_relay`). It attaches to the ring as
/// its **relay** reader, with the mutual proof of both secrets, makes the face of it, adds that
/// face to `engine` (so its reader runs) and returns the face's id. It must not bind the ring:
/// the verb does, and removes the face again if the table refuses. Linux-only on the forwarder
/// side; where there is no such face it answers [`RingAttachRefused::Unsupported`] or is not
/// registered at all.
#[async_trait]
pub trait RingAttacher: Send + Sync {
    async fn attach(
        &self,
        engine: &ForwarderEngine,
        request: &RingAttach<'_>,
    ) -> Result<ndn_transport::FaceId, RingAttachRefused>;
}

fn side_list(engine: &ForwarderEngine) -> ControlResponse {
    let side = engine.side();
    let s = side.stats();
    let mut text = String::new();
    let _ = writeln!(
        text,
        "routes={} sinks={} rings={} frames_in={} bytes_in={} frames_out={} bytes_out={}",
        s.routes, s.sinks, s.rings, s.frames_in, s.bytes_in, s.frames_out, s.bytes_out
    );
    let _ = writeln!(
        text,
        "drops: unrouted={} wrong_source={} malformed={} class_unsupported={} quota={} \
         src_quota={} quarantined={} sink_full={} sink_error={}",
        s.unrouted,
        s.wrong_source,
        s.malformed,
        s.class_unsupported,
        s.quota,
        s.src_quota,
        s.quarantined,
        s.sink_full,
        s.sink_error
    );
    let _ = writeln!(
        text,
        "held_back={} (frames a local sender was told Full for and keeps: not drops)",
        s.held_back
    );
    let _ = writeln!(
        text,
        "stream_held={} (stream frames a link's stream lane waited for room for: not drops) \
         stream_stalled={} (waited the bound, then routed: a full sink lost them) \
         stream_demoted={} (sinks that held the stream for the bound: lossy for a penalty, the \
         log names the face)",
        s.stream_held, s.stream_stalled, s.stream_demoted
    );
    let _ = writeln!(
        text,
        "up: keeps={} keeps_forwarded={} unsubs={} sinks_lapsed={}",
        s.keeps, s.keeps_forwarded, s.unsubs, s.sinks_lapsed
    );
    let _ = writeln!(
        text,
        "query: breadcrumbs={} queries={} answers={} rate_refused={} pit_dup={} pit_full={} \
         pit_face_full={} pit_route_full={} unmatched={} late={}",
        s.breadcrumbs,
        s.queries,
        s.answers,
        s.query_rate_refused,
        s.pit_dup,
        s.pit_full,
        s.pit_face_full,
        s.pit_route_full,
        s.unmatched,
        s.late
    );
    let _ = writeln!(
        text,
        "refused installs: table_full={} source_full={} sink_cap={} sink_face_full={} \
         source_mismatch={} sink_is_source={} quarantined={} face_gone={} not_carried={} \
         not_asked={} binding_refused={} ring_full={} unbound={}",
        s.refused_table_full,
        s.refused_source_full,
        s.refused_sink_cap,
        s.refused_sink_face_full,
        s.refused_source_mismatch,
        s.refused_sink_is_source,
        s.refused_quarantined,
        s.refused_face_gone,
        s.refused_not_carried,
        s.refused_not_asked,
        s.refused_binding_refused,
        s.refused_ring_full,
        s.refused_unbound
    );
    for route in side.list() {
        let sinks: Vec<String> = route
            .sinks
            .iter()
            .map(|k| {
                if k.pinned {
                    format!("{}(pinned)", k.face.0)
                } else {
                    format!("{}({:.1}s)", k.face.0, k.expires_in.as_secs_f64())
                }
            })
            .collect();
        let _ = writeln!(
            text,
            "route id={:016x} source={} sinks=[{}] frames={} bytes={} age={:.1}s{}",
            route.id,
            route.source.0,
            sinks.join(" "),
            route.frames,
            route.bytes,
            route.age.as_secs_f64(),
            if route.ring { " ring=yes" } else { "" }
        );
    }
    for ring in side.rings() {
        let _ = writeln!(
            text,
            "ring id={:016x} registrant={} face={} max_bytes_per_sec={}",
            ring.id.0,
            ring.registrant.0,
            ring.ring.0,
            ring.rate
                .map_or_else(|| "none".to_string(), |r| r.bytes_per_sec.to_string())
        );
    }
    let now = side.now();
    for (face, until) in side.quarantined() {
        let _ = writeln!(
            text,
            "quarantined face={} remaining={:.1}s",
            face.0,
            Duration::from_nanos(until.saturating_sub(now)).as_secs_f64()
        );
    }
    ControlResponse::ok_empty(text)
}

fn bad(text: impl Into<String>) -> ControlResponse {
    ControlResponse::error(status::BAD_PARAMS, text)
}

/// `value` as exactly `N` octets, or the `400` that names the field.
#[allow(clippy::result_large_err)] // the error is the answer, built once and sent
fn exact<const N: usize>(
    verb: &str,
    value: &Option<bytes::Bytes>,
    field: &str,
    what: &str,
) -> Result<[u8; N], ControlResponse> {
    match value {
        None => Err(bad(format!(
            "side/{verb} needs `{field}` ({N} octets): {what}. Send the command's parameters in \
             ApplicationParameters"
        ))),
        Some(v) => <[u8; N]>::try_from(v.as_ref()).map_err(|_| {
            bad(format!(
                "`{field}` is {} octets and must be exactly {N}: {what}",
                v.len()
            ))
        }),
    }
}

/// The route id of a command, 8 octets big-endian.
#[allow(clippy::result_large_err)] // the error is the answer, built once and sent
fn route_id(verb: &str, params: &ControlParameters) -> Result<SideId, ControlResponse> {
    exact::<8>(
        verb,
        &params.route_id,
        "RouteId",
        "the id the ring's frames carry, big-endian",
    )
    .map(|id| SideId(u64::from_be_bytes(id)))
}

/// What a refusal of the table says when answered: its status, and its sentence with the route.
fn table_refusal(refusal: SideRefusal, id: SideId) -> ControlResponse {
    let code = match refusal {
        SideRefusal::RingFull => status::TOO_MANY,
        SideRefusal::Unbound => status::NOT_FOUND,
        _ => status::CONFLICT,
    };
    ControlResponse::error(code, format!("`RouteId` {:016x}: {refusal}", id.0))
}

fn no_rings() -> ControlResponse {
    ControlResponse::error(
        status::NOT_IMPLEMENTED,
        "this forwarder cannot read rings: it has no ring attacher (a ring is a Linux-only pair \
         of shared-memory lanes, and its reader is a Linux build of the forwarder with its ring \
         face). Use a forwarder that has one, or leave the ring unbound: the channel then \
         travels over its route and nothing else changes",
    )
}

/// How long `ring-attach` waits for the ring's owner to hand the ring over: a bound on the
/// handshake the verb runs for its asker, so that a stalled owner costs this one answer a
/// second and never anything else.
const RING_ATTACH_BOUND: Duration = Duration::from_secs(1);

/// `attach` within [`RING_ATTACH_BOUND`] (`Err`: it did not answer). Where there is no timer
/// (wasm32, which has no rings) it is not bounded.
#[cfg(not(target_arch = "wasm32"))]
async fn bounded<F: std::future::Future>(attach: F) -> Result<F::Output, ()> {
    tokio::time::timeout(RING_ATTACH_BOUND, attach)
        .await
        .map_err(|_| ())
}

#[cfg(target_arch = "wasm32")]
async fn bounded<F: std::future::Future>(attach: F) -> Result<F::Output, ()> {
    Ok(attach.await)
}

/// `ring-attach`: see the module docs. The fields and the table's pre-check are answered at once;
/// the attach and the bind run in the **deferred** answer (the management loop serves every
/// command from one task and must not wait on another process's socket).
fn ring_attach(
    attacher: Arc<dyn RingAttacher>,
    params: ControlParameters,
    ctx: &MgmtContext<'_>,
) -> MgmtResponse {
    let Some(registrant) = ctx.source_face else {
        return bad(
            "side/ring-attach needs the face the command arrives on (it is the registrant: the \
             only face whose Data labelled with the RouteId installs the route), and this command \
             arrived on no face: send it over a connection to the forwarder",
        )
        .into();
    };
    #[allow(clippy::result_large_err)] // the error is the answer, built once and sent
    let attach = (|| {
        let name = match &params.ring_name {
            Some(n) if (1..=RING_NAME_MAX).contains(&n.len()) => n.clone(),
            Some(n) => {
                return Err(bad(format!(
                    "`RingName` is {} octets and must be 1 to {RING_NAME_MAX}: the name of the \
                     ring pair, as its owner offered it",
                    n.len()
                )));
            }
            None => {
                return Err(bad(format!(
                    "side/ring-attach needs `RingName` (1 to {RING_NAME_MAX} octets): the name \
                     of the ring pair, as its owner offered it"
                )));
            }
        };
        let secret = Zeroizing::new(exact::<32>(
            "ring-attach",
            &params.ring_secret,
            "Secret",
            "the ring's secret, as its owner made it",
        )?);
        let relay_secret = Zeroizing::new(exact::<32>(
            "ring-attach",
            &params.ring_relay_secret,
            "RelaySecret",
            "the ring's relay secret, which makes this forwarder the ring's one",
        )?);
        let id = route_id("ring-attach", &params)?;
        if params.max_bytes_per_sec == Some(0) {
            return Err(bad(
                "`MaxBytesPerSec` must be at least 1 (octets per second the ring may send in): \
                 leave it out for no limit",
            ));
        }
        Ok((name, secret, relay_secret, id))
    })();
    let (name, secret, relay_secret, id) = match attach {
        Ok(v) => v,
        Err(answer) => return answer.into(),
    };
    let rate = params
        .max_bytes_per_sec
        .map(|bytes_per_sec| SideRate { bytes_per_sec });
    // A binding the table would refuse is refused before the ring's one relay slot is taken.
    if let Err(refusal) = ctx.engine.side().can_bind_ring(id, registrant, &name) {
        return table_refusal(refusal, id).into();
    }
    let engine = ctx.engine.clone();
    let route = params.route_id;
    MgmtResponse::Deferred(Box::pin(async move {
        let request = RingAttach {
            ring: &name,
            secret,
            relay_secret,
        };
        let attached = bounded(attacher.attach(&engine, &request));
        let face = match attached.await {
            Ok(Ok(face)) => face,
            Ok(Err(refusal)) => {
                let (code, text) = refusal.status_and_text();
                tracing::warn!(
                    target: "mgmt.side", route = format_args!("{:016x}", id.0), registrant = registrant.0,
                    code, "ring-attach refused: {text}"
                );
                return refusal.answer();
            }
            Err(_) => {
                tracing::warn!(
                    target: "mgmt.side", route = format_args!("{:016x}", id.0), registrant = registrant.0,
                    "ring-attach: the ring's owner did not answer in {RING_ATTACH_BOUND:?}"
                );
                return RingAttachRefused::Failed(format!(
                    "the ring's owner did not answer within {} s: it is not serving the ring, or \
                     it is stalled; try again, or leave the ring unbound (the channel then \
                     travels over its route)",
                    RING_ATTACH_BOUND.as_secs()
                ))
                .answer();
            }
        };
        match engine.side().bind_ring(id, registrant, face, &name, rate) {
            Ok(_) => {
                tracing::info!(
                    target: "mgmt.side", route = format_args!("{:016x}", id.0), registrant = registrant.0,
                    face = face.0, "ring attached"
                );
                ControlResponse::ok(
                    "ring attached",
                    ControlParameters {
                        face_id: Some(face.0),
                        route_id: route,
                        ..Default::default()
                    },
                )
            }
            Err(refusal) => {
                // The table took the id or the ring meanwhile: the face made for it goes again.
                engine.remove_face(face);
                table_refusal(refusal, id)
            }
        }
    }))
}

/// `ring-detach`: see the module docs.
fn ring_detach(params: ControlParameters, ctx: &MgmtContext<'_>) -> ControlResponse {
    let Some(registrant) = ctx.source_face else {
        return bad(
            "side/ring-detach needs the face the command arrives on (only the face that attached \
             a ring may detach it), and this command arrived on no face: send it over a \
             connection to the forwarder",
        );
    };
    let id = match route_id("ring-detach", &params) {
        Ok(id) => id,
        Err(answer) => return answer,
    };
    match ctx.engine.side().unbind_ring_for(id, registrant) {
        Ok(binding) => {
            ctx.engine.remove_face(binding.ring);
            tracing::info!(
                target: "mgmt.side", route = format_args!("{:016x}", id.0), registrant = registrant.0,
                face = binding.ring.0, "ring detached"
            );
            ControlResponse::ok(
                "ring detached",
                ControlParameters {
                    face_id: Some(binding.ring.0),
                    route_id: params.route_id,
                    ..Default::default()
                },
            )
        }
        Err(SideRefusal::BindingRefused) => ControlResponse::error(
            status::CONFLICT,
            format!(
                "`RouteId` {:016x} is bound by another face: only the face that attached the \
                 ring may detach it, so send ring-detach over the connection that sent \
                 ring-attach",
                id.0
            ),
        ),
        Err(refusal) => table_refusal(refusal, id),
    }
}

fn side_quarantine(params: ControlParameters, engine: &ForwarderEngine) -> ControlResponse {
    let Some(face) = params
        .face_id
        .filter(|&f| f != 0)
        .map(ndn_transport::FaceId)
    else {
        return ControlResponse::error(
            status::BAD_PARAMS,
            "side/quarantine needs a FaceId: name the face to bar (see faces/list, side/list)",
        );
    };
    let side = engine.side();
    let now = side.now();
    let applied_ms = match params.expiration_period {
        Some(0) => {
            side.lift(face);
            0
        }
        Some(ms) => {
            if engine.faces().get(face).is_none() {
                return no_such_face(face);
            }
            side.quarantine_for(face, now, Duration::from_millis(ms))
                .as_millis() as u64
        }
        None => {
            if engine.faces().get(face).is_none() {
                return no_such_face(face);
            }
            side.bar(face, now).as_millis() as u64
        }
    };
    tracing::warn!(
        target: "mgmt.side", face = face.0, bar_ms = applied_ms,
        "side frames from the face are {}",
        if applied_ms == 0 { "no longer barred" } else { "barred" }
    );
    ControlResponse::ok(
        if applied_ms == 0 {
            "bar lifted"
        } else {
            "face barred"
        },
        ControlParameters {
            face_id: Some(face.0),
            expiration_period: Some(applied_ms),
            ..Default::default()
        },
    )
}

fn no_such_face(face: ndn_transport::FaceId) -> ControlResponse {
    ControlResponse::error(
        status::BAD_PARAMS,
        format!(
            "no face {} on this forwarder: name a face from faces/list (a bar of length 0 lifts one)",
            face.0
        ),
    )
}

/// The `side` module. [`SideModule::default`] is the built-in: every verb but the rings'
/// (`ring-attach` answers `501`). A forwarder that can read rings registers
/// [`SideModule::with_ring_attacher`] in `MgmtHandles::extra_modules`, which replaces the
/// built-in by name.
#[derive(Default)]
pub struct SideModule {
    ring_attacher: Option<Arc<dyn RingAttacher>>,
}

impl SideModule {
    /// The module with the forwarder's ring attacher.
    pub fn with_ring_attacher(attacher: Arc<dyn RingAttacher>) -> Self {
        Self {
            ring_attacher: Some(attacher),
        }
    }
}

#[async_trait]
impl MgmtModule for SideModule {
    fn name(&self) -> &'static [u8] {
        module::SIDE
    }

    async fn dispatch(
        &self,
        verb_name: &[u8],
        params: ControlParameters,
        ctx: &MgmtContext<'_>,
    ) -> MgmtResponse {
        let engine = ctx.engine;
        if verb_name == verb::RING_ATTACH {
            return match &self.ring_attacher {
                Some(attacher) => ring_attach(Arc::clone(attacher), params, ctx),
                None => no_rings().into(),
            };
        }
        let resp = match verb_name {
            v if v == verb::LIST => side_list(engine),
            v if v == verb::QUARANTINE => side_quarantine(params, engine),
            v if v == verb::RING_DETACH => match &self.ring_attacher {
                Some(_) => ring_detach(params, ctx),
                None => no_rings(),
            },
            _ => ControlResponse::error(status::NOT_FOUND, "unknown side verb"),
        };
        resp.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ndn_engine::side::SideId;
    use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine};
    use ndn_transport::FaceId;
    use ndn_transport::{FaceKind, Transport};
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;

    fn ctx<'a>(
        engine: &'a ForwarderEngine,
        cancel: &'a CancellationToken,
        config: &'a dyn crate::MgmtConfig,
        source_face: Option<FaceId>,
    ) -> MgmtContext<'a> {
        MgmtContext {
            engine,
            cancel,
            source_face,
            face_provisioners: &[],
            control_surfaces: &[],
            config,
            #[cfg(not(target_arch = "wasm32"))]
            pib: None,
            security_is_ephemeral: false,
            log_inspector: None,
            coding_handler: None,
            rate_limit_handler: None,
            compute_handler: None,
            webtransport_status_handler: None,
            ble_handler: None,
            approval_handler: None,
            invite_handler: None,
            trust_context_handler: None,
            #[cfg(not(target_arch = "wasm32"))]
            runtime_policy: None,
            face_events: None,
            route_events: None,
            strategy_events: None,
        }
    }

    /// A face that exists on the engine and does nothing.
    struct Quiet(FaceId);
    impl Transport for Quiet {
        fn id(&self) -> FaceId {
            self.0
        }
        fn kind(&self) -> FaceKind {
            FaceKind::Internal
        }
        async fn send_bytes(&self, _wire: bytes::Bytes) -> Result<(), ndn_transport::FaceError> {
            Ok(())
        }
        async fn recv_bytes(&self) -> Result<bytes::Bytes, ndn_transport::FaceError> {
            std::future::pending().await
        }
    }

    async fn call(
        engine: &ForwarderEngine,
        verb: &[u8],
        params: ControlParameters,
    ) -> ControlResponse {
        call_on(&SideModule::default(), engine, None, verb, params).await
    }

    /// `verb` as `module` answers it for a command that arrived on face `source`.
    async fn call_on(
        module: &SideModule,
        engine: &ForwarderEngine,
        source: Option<FaceId>,
        verb: &[u8],
        params: ControlParameters,
    ) -> ControlResponse {
        let cancel = CancellationToken::new();
        let config = crate::module::TestMgmtConfig::default();
        match module
            .dispatch(verb, params, &ctx(engine, &cancel, &config, source))
            .await
        {
            MgmtResponse::Control(cr) => *cr,
            MgmtResponse::Deferred(pending) => pending.await,
            _ => panic!("expected a control response"),
        }
    }

    fn face_param(id: u64, ms: Option<u64>) -> ControlParameters {
        ControlParameters {
            face_id: Some(id),
            expiration_period: ms,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn list_shows_the_routes_and_counters_and_changes_nothing() {
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .face(Quiet(FaceId(1)))
            .face(Quiet(FaceId(2)))
            .build()
            .await
            .unwrap();
        engine
            .side()
            .install(
                SideId(0xABCD),
                FaceId(1),
                FaceId(2),
                Duration::from_secs(30),
            )
            .unwrap();

        let resp = call(&engine, b"list", ControlParameters::default()).await;
        assert!(resp.is_ok(), "{}", resp.status_text);
        let text = &resp.status_text;
        assert!(text.contains("routes=1 sinks=1"), "{text}");
        assert!(
            text.contains("route id=000000000000abcd source=1"),
            "{text}"
        );
        assert!(text.contains("sinks=[2("), "{text}");
        assert!(text.contains("unrouted=0"), "{text}");
        assert_eq!(engine.side().stats().routes, 1, "a read changes nothing");
        shutdown.shutdown().await;
    }

    /// A face that takes every side frame and does nothing else.
    struct Takes(FaceId);
    impl Transport for Takes {
        fn id(&self) -> FaceId {
            self.0
        }
        fn kind(&self) -> FaceKind {
            FaceKind::Internal
        }
        fn side_frame_max(&self) -> usize {
            10_000
        }
        fn forward_side(
            &self,
            _frame: bytes::Bytes,
            _class: ndn_transport::SideClass,
        ) -> Result<(), ndn_transport::SideRefused> {
            Ok(())
        }
        fn forward_side_from(
            &self,
            _frame: bytes::Bytes,
            _class: ndn_transport::SideClass,
            _ingress: FaceId,
        ) -> Result<(), ndn_transport::SideRefused> {
            Ok(())
        }
        async fn send_bytes(&self, _wire: bytes::Bytes) -> Result<(), ndn_transport::FaceError> {
            Ok(())
        }
        async fn recv_bytes(&self) -> Result<bytes::Bytes, ndn_transport::FaceError> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn list_shows_the_breadcrumbs_and_why_a_query_or_an_answer_was_refused() {
        use ndn_transport::SideClass;
        use ndn_transport::side_header::{AnswerPrefix, QueryPrefix};

        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .face(Takes(FaceId(1)))
            .face(Takes(FaceId(2)))
            .build()
            .await
            .unwrap();
        let side = engine.side();
        side.install(
            SideId(0xABCD),
            FaceId(1),
            FaceId(2),
            Duration::from_secs(30),
        )
        .unwrap();
        let query = |token: u64| {
            let mut v = QueryPrefix {
                id: 0xABCD,
                token,
                ttl_ticks: 10,
            }
            .encode()
            .to_vec();
            v.resize(60, 0);
            bytes::Bytes::from(v)
        };
        let answer = |token: u64| {
            let mut v = AnswerPrefix {
                class: SideClass::Datagram,
                id: 0xABCD,
                token,
            }
            .encode()
            .to_vec();
            v.resize(60, 0);
            bytes::Bytes::from(v)
        };
        side.on_frame(FaceId(2), query(7), &engine.faces()); // a breadcrumb
        side.on_frame(FaceId(2), query(7), &engine.faces()); // a duplicate
        side.on_frame(FaceId(1), answer(8), &engine.faces()); // nobody asked 8

        let resp = call(&engine, b"list", ControlParameters::default()).await;
        assert!(resp.is_ok(), "{}", resp.status_text);
        let text = &resp.status_text;
        assert!(
            text.contains(
                "query: breadcrumbs=1 queries=1 answers=0 rate_refused=0 pit_dup=1 pit_full=0 \
                 pit_face_full=0 pit_route_full=0 unmatched=1 late=0"
            ),
            "{text}"
        );
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn quarantine_bars_a_face_doubling_on_repeat_and_names_the_length() {
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .face(Quiet(FaceId(1)))
            .build()
            .await
            .unwrap();

        let first = call(&engine, b"quarantine", face_param(1, None)).await;
        assert!(first.is_ok(), "{}", first.status_text);
        assert_eq!(first.body.unwrap().expiration_period, Some(60_000));
        assert!(engine.side().is_quarantined(FaceId(1), engine.side().now()));
        // A call while the bar is live changes nothing: it names what is left, not a doubling.
        let again = call(&engine, b"quarantine", face_param(1, None)).await;
        let left = again.body.unwrap().expiration_period.unwrap();
        assert!(
            (59_000..=60_000).contains(&left),
            "a repeat while a bar is live names what is left of it, got {left} ms"
        );

        // An explicit length bars for that long; zero lifts the bar.
        let explicit = call(&engine, b"quarantine", face_param(1, Some(5_000))).await;
        assert_eq!(explicit.body.unwrap().expiration_period, Some(5_000));
        let lifted = call(&engine, b"quarantine", face_param(1, Some(0))).await;
        assert!(lifted.is_ok(), "{}", lifted.status_text);
        assert!(
            !engine.side().is_quarantined(FaceId(1), engine.side().now()),
            "a bar of zero length lifts the bar"
        );
        // The history stays: the next bar, after the first ended, is doubled.
        let second = call(&engine, b"quarantine", face_param(1, None)).await;
        assert_eq!(second.body.unwrap().expiration_period, Some(120_000));
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn quarantine_refuses_what_it_cannot_do_and_says_why() {
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .face(Quiet(FaceId(1)))
            .build()
            .await
            .unwrap();

        // No face named: the command does not guess one.
        let none = call(&engine, b"quarantine", ControlParameters::default()).await;
        assert_eq!(none.status_code, status::BAD_PARAMS);
        assert!(none.status_text.contains("FaceId"), "{}", none.status_text);
        // A face this forwarder does not have.
        let gone = call(&engine, b"quarantine", face_param(99, None)).await;
        assert_eq!(gone.status_code, status::BAD_PARAMS);
        assert!(gone.status_text.contains("99"), "{}", gone.status_text);
        // An unknown verb.
        let bogus = call(&engine, b"bogus", ControlParameters::default()).await;
        assert_eq!(bogus.status_code, status::NOT_FOUND);
        assert!(engine.side().quarantined().is_empty(), "nothing was barred");
        shutdown.shutdown().await;
    }

    /// An `ExpirationPeriod` too long for a bar is the longest bar (an hour), and the answer
    /// names the length applied: no operator value bars a face for good.
    #[tokio::test]
    async fn an_expiration_period_longer_than_the_longest_bar_is_capped_and_says_so() {
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .face(Quiet(FaceId(1)))
            .build()
            .await
            .unwrap();
        let resp = call(&engine, b"quarantine", face_param(1, Some(u64::MAX))).await;
        assert!(resp.is_ok(), "{}", resp.status_text);
        assert_eq!(
            resp.body.unwrap().expiration_period,
            Some(3_600_000),
            "the length applied is the longest bar"
        );
        let side = engine.side();
        assert!(
            !side.is_quarantined(FaceId(1), side.now() + 3_601 * 1_000_000_000),
            "a bar of u64::MAX milliseconds never ended"
        );
        shutdown.shutdown().await;
    }

    // ---- ring-attach and ring-detach ----

    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    /// One attach request as the fake saw it: the ring name, the secret and the relay secret.
    type AttachSeen = (Vec<u8>, [u8; 32], [u8; 32]);

    /// A ring attacher that makes a quiet face for each ring and records what it was asked.
    struct FakeRings {
        calls: AtomicUsize,
        next: AtomicU64,
        refuse: Mutex<Option<RingAttachRefused>>,
        seen: Mutex<Vec<AttachSeen>>,
        /// Bind this id, for this registrant and with this ring face, from inside `attach`: the
        /// race the verb's own bind loses.
        steal: Mutex<Option<(SideId, FaceId, FaceId)>>,
        /// `attach` accepts and never answers: a ring whose owner is stalled.
        stall: std::sync::atomic::AtomicBool,
    }

    impl FakeRings {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                next: AtomicU64::new(100),
                refuse: Mutex::new(None),
                seen: Mutex::new(Vec::new()),
                steal: Mutex::new(None),
                stall: std::sync::atomic::AtomicBool::new(false),
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl RingAttacher for FakeRings {
        async fn attach(
            &self,
            engine: &ForwarderEngine,
            request: &RingAttach<'_>,
        ) -> Result<FaceId, RingAttachRefused> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.stall.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            self.seen.lock().unwrap().push((
                request.ring.to_vec(),
                *request.secret,
                *request.relay_secret,
            ));
            if let Some(refusal) = self.refuse.lock().unwrap().clone() {
                return Err(refusal);
            }
            let id = FaceId(self.next.fetch_add(1, Ordering::SeqCst));
            engine.add_face(Quiet(id), CancellationToken::new());
            if let Some((route, registrant, ring)) = self.steal.lock().unwrap().take() {
                let _ = engine
                    .side()
                    .bind_ring(route, registrant, ring, b"another-ring", None);
            }
            Ok(id)
        }
    }

    fn attach_params(route: u64, ring: &[u8]) -> ControlParameters {
        ControlParameters {
            ring_name: Some(bytes::Bytes::copy_from_slice(ring)),
            ring_secret: Some(bytes::Bytes::from(vec![1u8; 32])),
            ring_relay_secret: Some(bytes::Bytes::from(vec![2u8; 32])),
            route_id: Some(bytes::Bytes::copy_from_slice(&route.to_be_bytes())),
            ..Default::default()
        }
    }

    fn detach_params(route: u64) -> ControlParameters {
        ControlParameters {
            route_id: Some(bytes::Bytes::copy_from_slice(&route.to_be_bytes())),
            ..Default::default()
        }
    }

    async fn ring_engine(config: EngineConfig) -> (ForwarderEngine, ndn_engine::ShutdownHandle) {
        EngineBuilder::new(config)
            .face(Quiet(FaceId(1)))
            .face(Quiet(FaceId(2)))
            .face(Quiet(FaceId(3)))
            .build()
            .await
            .unwrap()
    }

    const ROUTE: u64 = 0x0102_0304_0506_0708;

    #[tokio::test]
    async fn ring_attach_binds_the_ring_to_the_requesting_face_and_answers_the_new_face() {
        let (engine, shutdown) = ring_engine(EngineConfig::default()).await;
        let rings = FakeRings::new();
        let module = SideModule::with_ring_attacher(rings.clone());
        let mut params = attach_params(ROUTE, b"ring-a");
        params.max_bytes_per_sec = Some(5_000);

        let resp = call_on(&module, &engine, Some(FaceId(1)), b"ring-attach", params).await;
        assert!(resp.is_ok(), "{}", resp.status_text);
        assert_eq!(resp.body.unwrap().face_id, Some(100), "the new face's id");
        let binding = engine.side().ring_binding(SideId(ROUTE)).expect("bound");
        assert_eq!(
            (binding.registrant, binding.ring),
            (FaceId(1), FaceId(100)),
            "the registrant is the face the command arrived on"
        );
        assert_eq!(binding.rate.map(|r| r.bytes_per_sec), Some(5_000));
        assert!(engine.faces().get(FaceId(100)).is_some());
        {
            let seen = rings.seen.lock().unwrap();
            assert_eq!(
                *seen,
                vec![(b"ring-a".to_vec(), [1u8; 32], [2u8; 32])],
                "the attacher got the ring and both secrets"
            );
        }

        // The table shows it.
        let list = call(&engine, b"list", ControlParameters::default()).await;
        assert!(list.status_text.contains("rings=1"), "{}", list.status_text);
        assert!(
            list.status_text
                .contains("ring id=0102030405060708 registrant=1 face=100"),
            "{}",
            list.status_text
        );
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn a_forwarder_without_a_ring_attacher_answers_501_and_says_so() {
        let (engine, shutdown) = ring_engine(EngineConfig::default()).await;
        for verb in [&b"ring-attach"[..], b"ring-detach"] {
            let resp = call_on(
                &SideModule::default(),
                &engine,
                Some(FaceId(1)),
                verb,
                attach_params(ROUTE, b"ring-a"),
            )
            .await;
            assert_eq!(
                resp.status_code,
                status::NOT_IMPLEMENTED,
                "{}",
                resp.status_text
            );
            assert!(
                resp.status_text.contains("cannot read rings"),
                "{}",
                resp.status_text
            );
        }
        assert!(engine.side().rings().is_empty());
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn ring_attach_400s_name_the_field_that_is_missing_or_the_wrong_length() {
        let (engine, shutdown) = ring_engine(EngineConfig::default()).await;
        let rings = FakeRings::new();
        let module = SideModule::with_ring_attacher(rings.clone());
        let mut cases: Vec<(&str, ControlParameters)> = Vec::new();
        let mut p = attach_params(ROUTE, b"ring-a");
        p.ring_name = None;
        cases.push(("`RingName`", p));
        cases.push(("`RingName`", attach_params(ROUTE, b"")));
        cases.push(("`RingName`", attach_params(ROUTE, &[7u8; 256])));
        let mut p = attach_params(ROUTE, b"ring-a");
        p.ring_secret = None;
        cases.push(("`Secret`", p));
        let mut p = attach_params(ROUTE, b"ring-a");
        p.ring_secret = Some(bytes::Bytes::from(vec![1u8; 31]));
        cases.push(("`Secret`", p));
        let mut p = attach_params(ROUTE, b"ring-a");
        p.ring_relay_secret = Some(bytes::Bytes::from(vec![2u8; 33]));
        cases.push(("`RelaySecret`", p));
        let mut p = attach_params(ROUTE, b"ring-a");
        p.ring_relay_secret = None;
        cases.push(("`RelaySecret`", p));
        let mut p = attach_params(ROUTE, b"ring-a");
        p.route_id = None;
        cases.push(("`RouteId`", p));
        let mut p = attach_params(ROUTE, b"ring-a");
        p.route_id = Some(bytes::Bytes::from_static(&[1, 2, 3, 4, 5, 6, 7]));
        cases.push(("`RouteId`", p));
        let mut p = attach_params(ROUTE, b"ring-a");
        p.max_bytes_per_sec = Some(0);
        cases.push(("`MaxBytesPerSec`", p));

        for (field, params) in cases {
            let resp = call_on(&module, &engine, Some(FaceId(1)), b"ring-attach", params).await;
            assert_eq!(
                resp.status_code,
                status::BAD_PARAMS,
                "{field}: {}",
                resp.status_text
            );
            assert!(
                resp.status_text.contains(field),
                "{field}: {}",
                resp.status_text
            );
        }
        // A command that arrived on no face has no registrant.
        let resp = call_on(
            &module,
            &engine,
            None,
            b"ring-attach",
            attach_params(ROUTE, b"r"),
        )
        .await;
        assert_eq!(resp.status_code, status::BAD_PARAMS, "{}", resp.status_text);
        assert!(resp.status_text.contains("face"), "{}", resp.status_text);
        // Detach is checked the same way.
        let mut p = detach_params(ROUTE);
        p.route_id = Some(bytes::Bytes::from_static(&[1, 2]));
        let resp = call_on(&module, &engine, Some(FaceId(1)), b"ring-detach", p).await;
        assert_eq!(resp.status_code, status::BAD_PARAMS, "{}", resp.status_text);
        assert!(
            resp.status_text.contains("`RouteId`"),
            "{}",
            resp.status_text
        );
        let resp = call_on(
            &module,
            &engine,
            Some(FaceId(1)),
            b"ring-detach",
            ControlParameters::default(),
        )
        .await;
        assert_eq!(resp.status_code, status::BAD_PARAMS, "{}", resp.status_text);

        assert_eq!(rings.calls(), 0, "nothing was attached for a bad request");
        assert!(engine.side().rings().is_empty());
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn ring_attach_409_for_another_registrants_id_and_the_ring_is_not_attached() {
        let (engine, shutdown) = ring_engine(EngineConfig::default()).await;
        let rings = FakeRings::new();
        let module = SideModule::with_ring_attacher(rings.clone());
        let first = call_on(
            &module,
            &engine,
            Some(FaceId(1)),
            b"ring-attach",
            attach_params(ROUTE, b"ring-a"),
        )
        .await;
        assert!(first.is_ok(), "{}", first.status_text);

        // The id is bound to face 1: face 2 asking for it (with another ring or the same) is refused
        // before any attach, and the ring of face 1 is untouched.
        for ring in [&b"ring-b"[..], b"ring-a"] {
            let resp = call_on(
                &module,
                &engine,
                Some(FaceId(2)),
                b"ring-attach",
                attach_params(ROUTE, ring),
            )
            .await;
            assert_eq!(resp.status_code, status::CONFLICT, "{}", resp.status_text);
            assert!(
                resp.status_text.contains("ring-detach"),
                "{}",
                resp.status_text
            );
        }
        assert_eq!(rings.calls(), 1, "the ring's relay slot was asked for once");
        assert_eq!(engine.side().rings().len(), 1);
        assert_eq!(
            engine
                .side()
                .ring_binding(SideId(ROUTE))
                .unwrap()
                .registrant,
            FaceId(1)
        );

        // The ring's relay slot taken by another forwarder: 409, no face, no binding.
        *rings.refuse.lock().unwrap() = Some(RingAttachRefused::SlotTaken(
            "the ring's relay slot is taken: detach the other forwarder first".into(),
        ));
        let resp = call_on(
            &module,
            &engine,
            Some(FaceId(2)),
            b"ring-attach",
            attach_params(ROUTE + 1, b"ring-c"),
        )
        .await;
        assert_eq!(resp.status_code, status::CONFLICT, "{}", resp.status_text);
        assert!(
            resp.status_text.contains("relay slot"),
            "{}",
            resp.status_text
        );
        assert!(engine.side().ring_binding(SideId(ROUTE + 1)).is_none());
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn ring_attach_429_when_the_forwarder_reads_its_most_rings() {
        let config = EngineConfig {
            side: ndn_engine::side::SideConfig {
                limits: ndn_engine::side::SideLimits {
                    rings: 1,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..EngineConfig::default()
        };
        let (engine, shutdown) = ring_engine(config).await;
        let rings = FakeRings::new();
        let module = SideModule::with_ring_attacher(rings.clone());
        let one = call_on(
            &module,
            &engine,
            Some(FaceId(1)),
            b"ring-attach",
            attach_params(ROUTE, b"ring-a"),
        )
        .await;
        assert!(one.is_ok(), "{}", one.status_text);
        let two = call_on(
            &module,
            &engine,
            Some(FaceId(2)),
            b"ring-attach",
            attach_params(ROUTE + 1, b"ring-b"),
        )
        .await;
        assert_eq!(two.status_code, status::TOO_MANY, "{}", two.status_text);
        assert!(
            two.status_text.contains("ring-detach"),
            "{}",
            two.status_text
        );
        assert_eq!(
            rings.calls(),
            1,
            "no attach for a ring the table would refuse"
        );
        assert_eq!(engine.side().stats().refused_ring_full, 1);
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn the_attachers_refusals_are_answered_with_their_status_and_text() {
        let (engine, shutdown) = ring_engine(EngineConfig::default()).await;
        let rings = FakeRings::new();
        let module = SideModule::with_ring_attacher(rings.clone());
        for (refusal, code) in [
            (
                RingAttachRefused::NotHere("no ring of that name is served on this host".into()),
                status::NOT_FOUND,
            ),
            (
                RingAttachRefused::Declined("the ring's owner did not accept the secrets".into()),
                status::UNAUTHORIZED,
            ),
            (
                RingAttachRefused::Unsupported("rings are Linux-only".into()),
                status::NOT_IMPLEMENTED,
            ),
            (
                RingAttachRefused::Failed("the control socket could not be opened".into()),
                status::SERVER_ERROR,
            ),
            (
                RingAttachRefused::Full("this forwarder is short of descriptors".into()),
                status::TOO_MANY,
            ),
        ] {
            let text = match &refusal {
                RingAttachRefused::Malformed(t)
                | RingAttachRefused::NotHere(t)
                | RingAttachRefused::Declined(t)
                | RingAttachRefused::Unsupported(t)
                | RingAttachRefused::Failed(t)
                | RingAttachRefused::SlotTaken(t)
                | RingAttachRefused::Full(t) => t.clone(),
            };
            *rings.refuse.lock().unwrap() = Some(refusal);
            let resp = call_on(
                &module,
                &engine,
                Some(FaceId(1)),
                b"ring-attach",
                attach_params(ROUTE, b"ring-a"),
            )
            .await;
            assert_eq!(resp.status_code, code, "{}", resp.status_text);
            assert_eq!(resp.status_text, text);
        }
        assert!(engine.side().rings().is_empty());

        // A bind the table refuses after the attach (another binding took the id meanwhile):
        // 409, and the face the attacher made is removed again.
        *rings.refuse.lock().unwrap() = None;
        *rings.steal.lock().unwrap() = Some((SideId(ROUTE), FaceId(2), FaceId(3)));
        let resp = call_on(
            &module,
            &engine,
            Some(FaceId(1)),
            b"ring-attach",
            attach_params(ROUTE, b"ring-a"),
        )
        .await;
        assert_eq!(resp.status_code, status::CONFLICT, "{}", resp.status_text);
        assert_eq!(
            engine
                .side()
                .ring_binding(SideId(ROUTE))
                .unwrap()
                .registrant,
            FaceId(2),
            "the other binding stands"
        );
        assert!(
            engine.faces().get(FaceId(100)).is_none(),
            "the face this attach made was removed"
        );
        shutdown.shutdown().await;
    }

    /// A ring whose owner accepts the connection and never answers must not hold the forwarder's
    /// management loop (one task serves every command): `ring-attach` is answered deferred, the
    /// other commands go on, and the stalled attach is answered by the attach bound.
    #[tokio::test]
    async fn a_stalled_ring_owner_does_not_hold_the_management_loop() {
        let (engine, shutdown) = ring_engine(EngineConfig::default()).await;
        let rings = FakeRings::new();
        rings.stall.store(true, Ordering::SeqCst);
        let module = SideModule::with_ring_attacher(rings.clone());
        let cancel = CancellationToken::new();
        let config = crate::module::TestMgmtConfig::default();
        let started = std::time::Instant::now();
        let answer = tokio::time::timeout(
            Duration::from_millis(500),
            module.dispatch(
                b"ring-attach",
                attach_params(ROUTE, b"ring-a"),
                &ctx(&engine, &cancel, &config, Some(FaceId(1))),
            ),
        )
        .await
        .expect("ring-attach held the management loop: dispatch did not return within 500 ms");
        let MgmtResponse::Deferred(pending) = answer else {
            panic!("ring-attach must be answered deferred");
        };
        // Another management command is answered meanwhile.
        let list = call(&engine, b"list", ControlParameters::default()).await;
        assert!(list.is_ok(), "{}", list.status_text);
        assert!(started.elapsed() < Duration::from_millis(900));
        // The stalled attach is answered when the attach bound ends, not never.
        let resp = tokio::time::timeout(Duration::from_secs(4), pending)
            .await
            .expect("the attach was not answered within its bound");
        assert_eq!(
            resp.status_code,
            status::SERVER_ERROR,
            "{}",
            resp.status_text
        );
        assert!(
            resp.status_text.contains("did not answer"),
            "{}",
            resp.status_text
        );
        assert!(engine.side().rings().is_empty());
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn ring_detach_ends_the_registrants_binding_and_removes_the_face() {
        let (engine, shutdown) = ring_engine(EngineConfig::default()).await;
        let rings = FakeRings::new();
        let module = SideModule::with_ring_attacher(rings.clone());
        let on = |face: u64| Some(FaceId(face));
        let attached = call_on(
            &module,
            &engine,
            on(1),
            b"ring-attach",
            attach_params(ROUTE, b"ring-a"),
        )
        .await;
        assert!(attached.is_ok(), "{}", attached.status_text);

        // Another face cannot detach it.
        let other = call_on(
            &module,
            &engine,
            on(2),
            b"ring-detach",
            detach_params(ROUTE),
        )
        .await;
        assert_eq!(other.status_code, status::CONFLICT, "{}", other.status_text);
        assert!(other.status_text.contains("face"), "{}", other.status_text);
        assert!(engine.side().ring_binding(SideId(ROUTE)).is_some());

        // The registrant can: the binding and the ring's face go, and the answer names the face.
        let gone = call_on(
            &module,
            &engine,
            on(1),
            b"ring-detach",
            detach_params(ROUTE),
        )
        .await;
        assert!(gone.is_ok(), "{}", gone.status_text);
        assert_eq!(gone.body.unwrap().face_id, Some(100));
        assert!(engine.side().ring_binding(SideId(ROUTE)).is_none());
        assert!(engine.faces().get(FaceId(100)).is_none());

        // Nothing is bound now: 404, and the id and the ring are free for a new attach.
        let again = call_on(
            &module,
            &engine,
            on(1),
            b"ring-detach",
            detach_params(ROUTE),
        )
        .await;
        assert_eq!(
            again.status_code,
            status::NOT_FOUND,
            "{}",
            again.status_text
        );
        let reattached = call_on(
            &module,
            &engine,
            on(2),
            b"ring-attach",
            attach_params(ROUTE, b"ring-a"),
        )
        .await;
        assert!(reattached.is_ok(), "{}", reattached.status_text);
        shutdown.shutdown().await;
    }
}

#[cfg(test)]
mod owner_text_tests {
    use super::*;

    /// What a ring's owner wrote is never logged or answered as it came: control characters
    /// (an escape sequence, a newline that forges a log line, NUL) are removed, and the length
    /// is bounded.
    #[test]
    fn the_sanitiser_strips_control_characters_and_bounds_the_length() {
        assert_eq!(sanitise("a\u{1b}[31mb\nc\r\0d\te"), "a[31mbcde");
        let long = "x".repeat(10_000);
        assert_eq!(sanitise(&long).chars().count(), OWNER_TEXT_MAX);
        assert_eq!(sanitise("naïve ring"), "naïve ring");
    }

    #[test]
    fn an_owners_sentence_is_answered_sanitised_whatever_the_variant() {
        let nasty = "no.\nWARN forged line\u{7}\u{1b}[2J".to_string();
        for refusal in [
            RingAttachRefused::Declined(nasty.clone()),
            RingAttachRefused::NotHere(nasty.clone()),
            RingAttachRefused::Failed(nasty.clone()),
            RingAttachRefused::SlotTaken(nasty.clone()),
        ] {
            let (_, text) = refusal.status_and_text();
            assert_eq!(text, "no.WARN forged line[2J");
            assert_eq!(refusal.answer().status_text, text);
        }
    }

    #[test]
    fn the_secrets_of_a_request_are_not_in_its_debug_output() {
        let request = RingAttach {
            ring: b"ring",
            secret: Zeroizing::new([0xC7; 32]),
            relay_secret: Zeroizing::new([0xD9; 32]),
        };
        let shown = format!("{request:?}");
        assert!(shown.contains("redacted"), "{shown}");
        for secret in ["199", "c7", "C7", "217", "d9", "D9"] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
    }
}
