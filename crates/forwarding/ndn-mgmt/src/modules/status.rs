//! `/localhost/nfd/status/*` — NFD ForwarderStatus dataset, unified "Why?"
//! per-name diagnostics (`status/explain`), node-wide headless diagnostics
//! (`status/diagnostics`), and shutdown.

use std::sync::Arc;

use async_trait::async_trait;
use ndn_engine::ForwarderEngine;
use ndn_mgmt_wire::GeneralStatus;
use ndn_mgmt_wire::control_parameters::{origin, route_flags};
use ndn_mgmt_wire::{
    ControlParameters, ControlResponse,
    control_response::status,
    nfd_command::{module, verb},
};
use ndn_packet::Name;
use ndn_transport::{FaceId, FaceKind, FaceScope, LinkType};
use serde::Serialize;

use crate::MgmtResponse;
use crate::module::{MgmtContext, MgmtModule};

/// Build the spec NFD ForwarderStatus (GeneralStatus) dataset from live engine
/// state. Table counts are real; forwarder-wide packet counters are not yet
/// aggregated and are reported as 0 (the wire format is now spec-correct
/// regardless — see `ndn-mgmt-wire`).
fn general_status_dataset(engine: &ForwarderEngine) -> bytes::Bytes {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let status = GeneralStatus {
        nfd_version: format!("ndn-rs {}", env!("CARGO_PKG_VERSION")),
        start_timestamp_ms: engine.start_timestamp_ms(),
        current_timestamp_ms: now_ms,
        n_fib_entries: engine.fib().dump().len() as u64,
        n_pit_entries: engine.pit().len() as u64,
        n_cs_entries: engine.cs().len() as u64,
        n_cs_hits: engine.cs().stats().hits,
        n_cs_misses: engine.cs().stats().misses,
        ..Default::default()
    };
    status.encode()
}

pub(crate) struct StatusModule;

#[async_trait]
impl MgmtModule for StatusModule {
    fn name(&self) -> &'static [u8] {
        module::STATUS
    }

    async fn dispatch(
        &self,
        v: &[u8],
        params: ControlParameters,
        ctx: &MgmtContext<'_>,
    ) -> MgmtResponse {
        match v {
            b"general" => MgmtResponse::Dataset(general_status_dataset(ctx.engine)),
            x if x == verb::EXPLAIN => status_explain(params, ctx.engine),
            x if x == verb::DIAGNOSTICS => status_diagnostics(ctx.engine),
            b"shutdown" => {
                tracing::info!(target: "engine", "status/shutdown requested");
                ctx.cancel.cancel();
                ControlResponse::ok_empty("OK").into()
            }
            _ => ControlResponse::error(status::NOT_FOUND, "unknown status verb").into(),
        }
    }
}

#[derive(Serialize)]
struct ExplainNexthop {
    face_id: u64,
    cost: u32,
    kind: String,
    scope: &'static str,
    link_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_uri: Option<String>,
    origins: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_in_secs: Option<u64>,
}

#[derive(Serialize)]
struct ExplainFib {
    #[serde(skip_serializing_if = "Option::is_none")]
    matched_prefix: Option<String>,
    matched_root: bool,
    fanout: bool,
    nexthops: Vec<ExplainNexthop>,
}

#[derive(Serialize)]
struct ExplainStrategy {
    name: String,
    explicit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_choice: Option<String>,
}

#[derive(Serialize)]
struct ExplainContextSummary {
    namespace: String,
    version: u64,
    anchor_fingerprints: Vec<String>,
    revocations_count: usize,
}

#[derive(Serialize)]
struct ExplainTrust {
    validator_enabled: bool,
    in_transit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    held_context: Option<ExplainContextSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_note: Option<String>,
}

#[derive(Serialize)]
struct ExplainLocalPa {
    announced_prefix: String,
    expiration_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    validity_not_before_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    validity_not_after_secs: Option<u64>,
}

#[derive(Serialize)]
struct ExplainLearnedPa {
    prefix: String,
    face_id: u64,
    cost: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_in_secs: Option<u64>,
}

#[derive(Serialize)]
struct ExplainPrefixAnnouncements {
    #[serde(skip_serializing_if = "Option::is_none")]
    local_matching: Option<ExplainLocalPa>,
    learned_routes: Vec<ExplainLearnedPa>,
}

#[derive(Serialize)]
struct ExplainReport {
    name: String,
    scope: &'static str,
    verdict: &'static str,
    reasons: Vec<String>,
    suggestions: Vec<String>,
    fib: ExplainFib,
    strategy: ExplainStrategy,
    trust: ExplainTrust,
    prefix_announcements: ExplainPrefixAnnouncements,
}

#[derive(Serialize)]
struct DiagnosticsSnapshot {
    held_contexts: Vec<ExplainContextSummary>,
    local_prefix_announcements: Vec<ExplainLocalPa>,
    learned_prefix_announcements: Vec<ExplainLearnedPa>,
}

fn origin_label(code: u64) -> &'static str {
    match code {
        origin::APP => "app",
        origin::AUTOREG => "autoreg",
        origin::CLIENT => "client",
        origin::AUTOCONF => "autoconf",
        origin::DVR => "dv",
        origin::NLSR => "nlsr",
        origin::PREFIX_ANN => "prefix-ann",
        origin::STATIC => "static",
        _ => "other",
    }
}

fn scope_label(scope: FaceScope) -> &'static str {
    match scope {
        FaceScope::Local => "local",
        FaceScope::NonLocal => "non-local",
    }
}

fn link_type_label(lt: LinkType) -> &'static str {
    match lt {
        LinkType::PointToPoint => "point-to-point",
        LinkType::MultiAccess => "multi-access",
        LinkType::AdHoc => "ad-hoc",
    }
}

fn hex_digest(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn context_summary(ctx: &ndn_security::SignedTrustContext) -> ExplainContextSummary {
    let mut fps: Vec<String> = ctx
        .anchors()
        .iter()
        .map(|entry| hex_digest(&ndn_security::public_key_digest(&entry.value().public_key)))
        .collect();
    fps.sort();
    fps.dedup();
    ExplainContextSummary {
        namespace: ctx.namespace().to_string(),
        version: ctx.version(),
        anchor_fingerprints: fps,
        revocations_count: ctx.revocations().len(),
    }
}

fn now_unix_secs() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn pa_is_live(pa: &ndn_engine::PrefixAnnouncementInfo, now_secs: u64) -> bool {
    pa.validity.is_none_or(|(_, na)| na > now_secs)
}

fn local_pa_summary(pa: &ndn_engine::PrefixAnnouncementInfo) -> ExplainLocalPa {
    ExplainLocalPa {
        announced_prefix: pa.announced_prefix.to_string(),
        expiration_secs: pa.expiration_secs,
        validity_not_before_secs: pa.validity.map(|(nb, _)| nb),
        validity_not_after_secs: pa.validity.map(|(_, na)| na),
    }
}

fn is_link_local(name: &Name) -> bool {
    let comps = name.components();
    comps.first().is_some_and(|c| c.value.as_ref() == b"ndn")
        && comps.get(1).is_some_and(|c| c.value.as_ref() == b"local")
}

/// Effective live RIB routes covering `prefix`, walking ancestors nearest to
/// farthest and honoring `CAPTURE` stop and `CHILD_INHERIT` (mirroring
/// `Rib::effective_nexthops`).
fn effective_rib_routes(
    engine: &ForwarderEngine,
    prefix: &Name,
    now: web_time::Instant,
) -> Vec<ndn_engine::RibRoute> {
    let rib = engine.rib();
    let comps = prefix.components();
    let mut out = Vec::new();
    let mut own_captures = false;
    for r in rib.routes_at(prefix) {
        if r.expires_at.is_some_and(|e| e <= now) {
            continue;
        }
        own_captures |= r.flags & route_flags::CAPTURE != 0;
        out.push(r);
    }
    if own_captures {
        return out;
    }
    for n in (0..comps.len()).rev() {
        let anc = Name::from_components(comps[..n].iter().cloned());
        let routes = rib.routes_at(&anc);
        if routes.is_empty() {
            continue;
        }
        let mut anc_captures = false;
        for r in routes {
            if r.expires_at.is_some_and(|e| e <= now) {
                continue;
            }
            anc_captures |= r.flags & route_flags::CAPTURE != 0;
            if r.flags & route_flags::CHILD_INHERIT != 0 {
                out.push(r);
            }
        }
        if anc_captures {
            break;
        }
    }
    out
}

/// `status/diagnostics`: node-wide diagnostic snapshot of held trust
/// contexts (with anchor fingerprints) and active local/learned PAs.
fn status_diagnostics(engine: &ForwarderEngine) -> MgmtResponse {
    let mut held_contexts: Vec<ExplainContextSummary> = engine
        .keyring()
        .map(|kr| {
            kr.contexts()
                .into_iter()
                .filter(|c| !c.namespace().is_empty())
                .map(|c| context_summary(&c))
                .collect()
        })
        .unwrap_or_default();
    held_contexts.sort_by(|a, b| a.namespace.cmp(&b.namespace));

    let now_secs = now_unix_secs();
    let local_prefix_announcements: Vec<ExplainLocalPa> = engine
        .prefix_announcements_detailed()
        .iter()
        .filter(|pa| pa_is_live(pa, now_secs))
        .map(local_pa_summary)
        .collect();

    let now = engine.runtime().now();
    let mut learned_prefix_announcements: Vec<ExplainLearnedPa> = Vec::new();
    for (prefix, routes) in engine.rib().dump() {
        for r in routes {
            if r.origin == origin::PREFIX_ANN && r.expires_at.is_none_or(|exp| exp > now) {
                let expires_in_secs = r
                    .expires_at
                    .map(|exp| exp.saturating_duration_since(now).as_secs());
                learned_prefix_announcements.push(ExplainLearnedPa {
                    prefix: prefix.to_string(),
                    face_id: r.face_id.0,
                    cost: r.cost,
                    expires_in_secs,
                });
            }
        }
    }
    learned_prefix_announcements
        .sort_by(|a, b| (&a.prefix, a.face_id).cmp(&(&b.prefix, b.face_id)));

    let snap = DiagnosticsSnapshot {
        held_contexts,
        local_prefix_announcements,
        learned_prefix_announcements,
    };
    match serde_json::to_string(&snap) {
        Ok(json) => MgmtResponse::Dataset(bytes::Bytes::from(json)),
        Err(e) => ControlResponse::error(500, format!("encode diagnostics: {e}")).into(),
    }
}

/// `status/explain`: unified "Why?" diagnostic report for `ControlParameters.name`.
fn status_explain(params: ControlParameters, engine: &ForwarderEngine) -> MgmtResponse {
    let Some(name) = params.name else {
        return ControlResponse::error(status::BAD_PARAMS, "Name is required for status/explain")
            .into();
    };

    let scope = match name.components().first().map(|c| c.value.as_ref()) {
        Some(b"localhost") => "localhost",
        Some(b"localhop") => "localhop",
        _ if is_link_local(&name) => "link-local",
        _ => "global",
    };

    let now = engine.runtime().now();
    let now_secs = now_unix_secs();
    let faces = engine.faces();

    // 1. FIB longest-prefix match & nexthop details (O(depth) RIB ancestor walk).
    let fib_lookup = engine.fib().lpm_with_depth(&name);
    let (matched_prefix_name, matched_root, fanout, fib_entry_opt) = match fib_lookup {
        Some((depth, entry)) => {
            let prefix = Name::from_components(name.components().iter().take(depth).cloned());
            (Some(prefix), depth == 0, entry.fanout, Some(entry))
        }
        None => (None, false, false, None),
    };
    let effective_routes = matched_prefix_name
        .as_ref()
        .map(|mp| effective_rib_routes(engine, mp, now))
        .unwrap_or_default();

    let mut nexthops = Vec::new();
    let mut app_nexthops = 0usize;
    let mut non_local_nexthops = 0usize;
    if let Some(ref entry) = fib_entry_opt {
        for nh in &entry.nexthops {
            let face = faces.get(nh.face_id);
            let kind = face
                .as_ref()
                .map_or_else(|| "unknown".to_owned(), |f| format!("{:?}", f.kind()));
            let fscope = face.as_ref().map_or(FaceScope::NonLocal, |f| f.scope());
            let lt = face
                .as_ref()
                .map_or(LinkType::PointToPoint, |f| f.link_type());
            let remote_uri = face.as_ref().and_then(|f| f.remote_uri());
            if face.as_ref().is_some_and(|f| {
                f.scope() == FaceScope::Local
                    && matches!(f.kind(), FaceKind::App | FaceKind::Unix | FaceKind::Shm)
            }) {
                app_nexthops += 1;
            }
            if fscope == FaceScope::NonLocal {
                non_local_nexthops += 1;
            }

            // Collect effective live RIB origins and soonest expiry for this face.
            let mut origins: Vec<&'static str> = Vec::new();
            let mut soonest_exp: Option<u64> = None;
            for r in &effective_routes {
                if r.face_id == nh.face_id {
                    let lbl = origin_label(r.origin);
                    if !origins.contains(&lbl) {
                        origins.push(lbl);
                    }
                    if let Some(exp) = r.expires_at {
                        let secs = exp.saturating_duration_since(now).as_secs();
                        soonest_exp = Some(soonest_exp.map_or(secs, |p| p.min(secs)));
                    }
                }
            }

            nexthops.push(ExplainNexthop {
                face_id: nh.face_id.0,
                cost: nh.cost,
                kind,
                scope: scope_label(fscope),
                link_type: link_type_label(lt),
                remote_uri,
                origins,
                expires_in_secs: soonest_exp,
            });
        }
    }

    // 2. Strategy resolution & AutoStrategy classification.
    let auto_name = ndn_strategy::AutoStrategy::strategy_name();
    let default_strategy_name = engine
        .strategy_table()
        .lpm(&Name::root())
        .map(|s| s.name().clone())
        .unwrap_or_else(|| auto_name.clone());
    let (strat_name, explicit) = match engine.strategy_table().lpm_with_depth(&name) {
        Some((depth, s)) => {
            let sname = s.name().clone();
            let explicit = depth > 0 || sname != default_strategy_name;
            (sname, explicit)
        }
        None => (default_strategy_name, false),
    };
    let is_auto = strat_name == auto_name;
    let ndr_face = faces.ndr_face();
    let auto_choice = if is_auto {
        let strat_fib = fib_entry_opt.as_ref().map(|e| ndn_strategy::FibEntry {
            fanout: e.fanout,
            nexthops: e
                .nexthops
                .iter()
                .map(|n| ndn_strategy::FibNexthop {
                    face_id: n.face_id,
                    cost: n.cost,
                })
                .collect(),
        });
        let name_arc = Arc::new(name.clone());
        let measurements = engine.measurements();
        let signals = engine.signals();
        let ext = ndn_transport::AnyMap::new();
        let rt = engine.runtime();
        let sctx = ndn_strategy::StrategyContext {
            name: &name_arc,
            in_face: FaceId::INVALID,
            in_face_link_type: LinkType::PointToPoint,
            ndr_face,
            fib_entry: strat_fib.as_ref(),
            matched_root,
            hinted: false,
            pit_token: None,
            tried_faces: &[],
            suppressed_faces: &[],
            entry_retx_suppressed: false,
            measurements: measurements.as_ref(),
            signals: signals.as_ref(),
            extensions: &ext,
            runtime: &rt,
        };
        Some(
            ndn_strategy::AutoStrategy::classify(&sctx)
                .as_str()
                .to_owned(),
        )
    } else {
        None
    };

    // 3. Trust context, effective transit, and local signing identity.
    let validator_enabled = engine.validator().is_some();
    let raw_in_transit = engine.transit().covers(&name);
    let held_ctx_arc = engine.keyring().and_then(|kr| kr.held_for(&name));
    let held_context = held_ctx_arc.as_deref().map(context_summary);
    let in_transit = raw_in_transit && held_context.is_none();
    #[cfg(not(target_arch = "wasm32"))]
    let (has_security, signing_identity, signing_note) = match engine.security() {
        Some(sec) => match sec.signing_identity_for(&name) {
            Ok(si) => (true, Some(si.identity.to_string()), None),
            Err(e) => (true, None, Some(e.to_string())),
        },
        None => (false, None, None),
    };
    #[cfg(target_arch = "wasm32")]
    let (has_security, signing_identity, signing_note): (bool, Option<String>, Option<String>) =
        (false, None, None);

    // 4. Matching live local PA and learned `PREFIX_ANN` RIB routes (O(depth)).
    let local_matching = engine
        .prefix_announcements_detailed()
        .into_iter()
        .filter(|pa| pa_is_live(pa, now_secs) && name.has_prefix(&pa.announced_prefix))
        .max_by_key(|pa| pa.announced_prefix.len())
        .map(|pa| local_pa_summary(&pa));

    let mut learned_routes: Vec<ExplainLearnedPa> = Vec::new();
    let rib = engine.rib();
    let name_comps = name.components();
    for n in (0..=name_comps.len()).rev() {
        let anc = Name::from_components(name_comps[..n].iter().cloned());
        for r in rib.routes_at(&anc) {
            if r.origin == origin::PREFIX_ANN && r.expires_at.is_none_or(|exp| exp > now) {
                learned_routes.push(ExplainLearnedPa {
                    prefix: anc.to_string(),
                    face_id: r.face_id.0,
                    cost: r.cost,
                    expires_in_secs: r
                        .expires_at
                        .map(|exp| exp.saturating_duration_since(now).as_secs()),
                });
            }
        }
    }

    // 5. Plain-language verdict, reasons, and actionable suggestions.
    let mut reasons = Vec::new();
    let mut suggestions = Vec::new();
    let mut verdict = "ok";

    if nexthops.is_empty() {
        if scope == "global"
            && auto_choice.as_deref() == Some("auto:ndr-route-free")
            && let Some(fid) = ndr_face
        {
            reasons.push(format!(
                "Route-free NDR forwarding via face {} — no explicit FIB route required.",
                fid.0
            ));
        } else {
            verdict = "no_route";
            reasons.push(format!(
                "No FIB route covers {name} — Interests will fail with NoRoute."
            ));
            suggestions.push(
                "Add a route (`ndn-ctl route add <prefix> --face <id>`) or check peer/radio connectivity."
                    .to_owned(),
            );
        }
    } else {
        if (scope == "localhost" || scope == "link-local") && non_local_nexthops == nexthops.len() {
            let prefix_label = if scope == "localhost" {
                "/localhost"
            } else {
                "/ndn/local"
            };
            verdict = "warning";
            reasons.push(format!(
                "{name} is {prefix_label}-scoped, but all matching nexthops are non-local faces and will be blocked."
            ));
            suggestions.push(format!(
                "Register a local face for {prefix_label} prefixes."
            ));
        }
        if matched_root
            && is_auto
            && let Some(fid) = ndr_face
        {
            reasons.push(format!(
                "Hybrid-gateway mode: catch-all `/` match also includes NDR face {} via AutoStrategy.",
                fid.0
            ));
        }
        if matched_root && ndn_strategy::is_sync_keyword_name(&name) && is_auto {
            verdict = "warning";
            reasons.push(format!(
                "{name} carries a sync keyword but only matched catch-all `/` — AutoStrategy will NOT multicast on `/` (anti-amplification guard)."
            ));
            suggestions.push(
                "Install a specific non-root route for the namespace so AutoStrategy fans sync Interests out."
                    .to_owned(),
            );
        }
        let is_multicast = strat_name
            .components()
            .iter()
            .any(|c| c.value.as_ref() == b"multicast" || c.value.as_ref() == b"broadcast")
            || auto_choice
                .as_deref()
                .is_some_and(|c| c.starts_with("auto:multicast"));
        if app_nexthops >= 2 && !is_multicast {
            verdict = "warning";
            reasons.push(format!(
                "{app_nexthops} local app faces are registered under {} but active strategy ({}) is unicast — only the cheapest face receives Interests.",
                matched_prefix_name
                    .as_ref()
                    .map_or_else(|| "/".to_owned(), Name::to_string),
                auto_choice
                    .as_deref()
                    .unwrap_or(&strat_name.to_string())
            ));
            suggestions.push(
                "Use a `32=sync` prefix, register with `route_flags::FANOUT`, or set `multicast` strategy if fan-out is intended."
                    .to_owned(),
            );
        }
    }

    if validator_enabled
        && (scope == "global" || non_local_nexthops > 0)
        && held_context.is_none()
        && !in_transit
    {
        if verdict == "ok" {
            verdict = "warning";
        }
        reasons.push(format!(
            "Validator is active, but no held Trust Context covers {name} (and it is not in transit) — remote Data will fail validation."
        ));
        suggestions.push(
            "Adopt the namespace's trust context (`ndn-fwd adopt <anchor-link>`) or enable transit if this node only relays it."
                .to_owned(),
        );
    } else if let Some(ref hc) = held_context
        && signing_identity.is_none()
        && has_security
    {
        reasons.push(format!(
            "Holding {} v{} as verify-only (no enrolled signing identity under it): can fetch & validate Data, cannot publish or auto-sign 32=PA.",
            hc.namespace, hc.version
        ));
    }

    if reasons.is_empty() {
        let strat_desc = auto_choice
            .as_deref()
            .map_or_else(|| strat_name.to_string(), str::to_owned);
        let trust_desc = match &held_context {
            Some(hc) => format!("validated under {} v{}", hc.namespace, hc.version),
            None if in_transit => "carried in transit".to_owned(),
            None if !validator_enabled => "validator disabled".to_owned(),
            None => "host-scoped".to_owned(),
        };
        reasons.push(format!(
            "Ready: matches {} ({} nexthop(s)) via {strat_desc}; {trust_desc}.",
            matched_prefix_name
                .as_ref()
                .map_or_else(|| "/".to_owned(), Name::to_string),
            nexthops.len()
        ));
    }

    let report = ExplainReport {
        name: name.to_string(),
        scope,
        verdict,
        reasons,
        suggestions,
        fib: ExplainFib {
            matched_prefix: matched_prefix_name.map(|n| n.to_string()),
            matched_root,
            fanout,
            nexthops,
        },
        strategy: ExplainStrategy {
            name: strat_name.to_string(),
            explicit,
            auto_choice,
        },
        trust: ExplainTrust {
            validator_enabled,
            in_transit,
            held_context,
            signing_identity,
            signing_note,
        },
        prefix_announcements: ExplainPrefixAnnouncements {
            local_matching,
            learned_routes,
        },
    };

    match serde_json::to_string(&report) {
        Ok(json) => MgmtResponse::Dataset(bytes::Bytes::from(json)),
        Err(e) => ControlResponse::error(500, format!("encode explain: {e}")).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use ndn_engine::{EngineBuilder, EngineConfig, RibRoute};
    use ndn_face_local::InProcFace;
    use ndn_packet::{PrefixAnnouncement, SignatureType};
    use ndn_security::{Certificate, Ed25519Signer, SignWith, SignedTrustContext};
    use std::time::Duration;

    fn dataset_json(resp: MgmtResponse) -> serde_json::Value {
        match resp {
            MgmtResponse::Dataset(bytes) => serde_json::from_slice(&bytes).unwrap(),
            MgmtResponse::Control(cr) => panic!("expected Dataset, got Control {cr:?}"),
            _ => panic!("expected Dataset response"),
        }
    }

    #[tokio::test]
    async fn status_explain_reports_no_route_and_missing_trust_context() {
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .build()
            .await
            .unwrap();
        // Missing name stays a BAD_PARAMS ControlResponse.
        match status_explain(ControlParameters::default(), &engine) {
            MgmtResponse::Control(cr) => assert_eq!(cr.status_code, status::BAD_PARAMS),
            _ => panic!("expected ControlResponse BAD_PARAMS"),
        }
        let params = ControlParameters {
            name: Some("/alice/notes/v=1".parse().unwrap()),
            ..Default::default()
        };
        let v = dataset_json(status_explain(params, &engine));
        assert_eq!(v["verdict"], "no_route");
        assert!(v["fib"]["matched_prefix"].is_null());
        assert_eq!(v["strategy"]["auto_choice"], "auto:measured");
        assert_eq!(v["strategy"]["explicit"], false);
        assert_eq!(v["trust"]["validator_enabled"], true);
        assert!(v["trust"]["held_context"].is_null());
        assert!(
            v["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r.as_str().unwrap().contains("No FIB route"))
        );
        assert!(
            v["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r.as_str().unwrap().contains("no held Trust Context"))
        );
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn status_explain_detects_root_sync_guard_and_auto_multicast() {
        let (f1, _h1) = InProcFace::new_kind(FaceId(10), 16, FaceKind::Udp);
        let (f2, _h2) = InProcFace::new_kind(FaceId(11), 16, FaceKind::Udp);
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .face(f1)
            .face(f2)
            .build()
            .await
            .unwrap();

        // Catch-all `/` route: sync name must trigger root anti-amplification warning.
        engine.fib().add_nexthop(&Name::root(), FaceId(10), 5);
        engine.fib().add_nexthop(&Name::root(), FaceId(11), 10);
        let vr = dataset_json(status_explain(
            ControlParameters {
                name: Some("/alice/32=sync/state".parse().unwrap()),
                ..Default::default()
            },
            &engine,
        ));
        assert_eq!(vr["verdict"], "warning");
        assert_eq!(vr["fib"]["matched_root"], true);
        assert_eq!(vr["strategy"]["auto_choice"], "auto:measured");
        assert!(
            vr["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r.as_str().unwrap().contains("catch-all `/`"))
        );

        // Specific route `/alice`: AutoStrategy switches to `auto:multicast(sync)`.
        let alice: Name = "/alice".parse().unwrap();
        engine.fib().add_nexthop(&alice, FaceId(10), 5);
        engine.fib().add_nexthop(&alice, FaceId(11), 10);
        let vs = dataset_json(status_explain(
            ControlParameters {
                name: Some("/alice/32=sync/state".parse().unwrap()),
                ..Default::default()
            },
            &engine,
        ));
        assert_eq!(vs["fib"]["matched_prefix"], "/alice");
        assert_eq!(vs["strategy"]["auto_choice"], "auto:multicast(sync)");
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn status_explain_ndr_route_free_capture_and_link_local() {
        let (f_ndr, _h_ndr) = InProcFace::new_kind(FaceId(30), 16, FaceKind::Ndr);
        let (f_udp, _h_udp) = InProcFace::new_kind(FaceId(31), 16, FaceKind::Udp);
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .face(f_ndr)
            .face(f_udp)
            .build()
            .await
            .unwrap();

        // Adopt /mesh so global trust warning doesn't mask route-free ok verdict.
        let ns: Name = "/mesh".parse().unwrap();
        let signer = Ed25519Signer::from_seed(&[7; 32], "/mesh/KEY/root".parse().unwrap());
        let ctx = SignedTrustContext::hierarchical(ns.clone());
        assert!(ctx.add_anchor(Certificate {
            name: Arc::new("/mesh/KEY/root/self/v=1".parse().unwrap()),
            public_key: Bytes::copy_from_slice(&signer.public_key_bytes()),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: SignatureType::SignatureEd25519,
        }));
        engine.keyring().unwrap().adopt(Arc::new(ctx)).unwrap();
        // Transit mark under a held context must report effective `in_transit: false`.
        engine.transit().add(&ns, || {});

        let v_ndr = dataset_json(status_explain(
            ControlParameters {
                name: Some("/mesh/sensor/temp".parse().unwrap()),
                ..Default::default()
            },
            &engine,
        ));
        assert_eq!(v_ndr["verdict"], "ok");
        assert_eq!(v_ndr["strategy"]["auto_choice"], "auto:ndr-route-free");
        assert_eq!(v_ndr["trust"]["in_transit"], false);
        assert!(v_ndr["reasons"].as_array().unwrap().iter().any(|r| {
            r.as_str()
                .unwrap()
                .contains("Route-free NDR forwarding via face 30")
        }));

        // `/ndn/local/*` with only non-local UDP nexthop is blocked.
        let ll: Name = "/ndn/local/sd".parse().unwrap();
        engine.fib().add_nexthop(&ll, FaceId(31), 10);
        let v_ll = dataset_json(status_explain(
            ControlParameters {
                name: Some("/ndn/local/sd/services".parse().unwrap()),
                ..Default::default()
            },
            &engine,
        ));
        assert_eq!(v_ll["scope"], "link-local");
        assert_eq!(v_ll["verdict"], "warning");
        assert!(v_ll["reasons"].as_array().unwrap().iter().any(|r| {
            r.as_str()
                .unwrap()
                .contains("non-local faces and will be blocked")
        }));

        // `/localhop/*` with non-local nexthop warns about missing trust context.
        let lh: Name = "/localhop/ctrl".parse().unwrap();
        engine.fib().add_nexthop(&lh, FaceId(31), 10);
        let v_lh = dataset_json(status_explain(
            ControlParameters {
                name: Some("/localhop/ctrl/x".parse().unwrap()),
                ..Default::default()
            },
            &engine,
        ));
        assert_eq!(v_lh["scope"], "localhop");
        assert_eq!(v_lh["verdict"], "warning");
        assert!(
            v_lh["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r.as_str().unwrap().contains("no held Trust Context"))
        );

        // CAPTURE blocks ancestor CHILD_INHERIT origins on the same face.
        let now = engine.runtime().now();
        engine.rib().add(
            &ns,
            RibRoute {
                face_id: FaceId(31),
                origin: origin::NLSR,
                cost: 5,
                flags: route_flags::CHILD_INHERIT,
                expires_at: None,
            },
        );
        let cap_pfx: Name = "/mesh/private".parse().unwrap();
        engine.rib().add(
            &cap_pfx,
            RibRoute {
                face_id: FaceId(31),
                origin: origin::STATIC,
                cost: 10,
                flags: route_flags::CAPTURE,
                expires_at: Some(now + Duration::from_secs(60)),
            },
        );
        engine.rib().add(
            &cap_pfx,
            RibRoute {
                face_id: FaceId(31),
                origin: origin::DVR,
                cost: 1,
                flags: 0,
                expires_at: Some(now),
            },
        );
        engine.rib().apply_to_fib(&cap_pfx, &engine.fib());
        let v_cap = dataset_json(status_explain(
            ControlParameters {
                name: Some("/mesh/private/data".parse().unwrap()),
                ..Default::default()
            },
            &engine,
        ));
        let origins: Vec<&str> = v_cap["fib"]["nexthops"][0]["origins"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        assert_eq!(
            origins,
            vec!["static"],
            "CAPTURE and expiry must filter origins"
        );
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn status_diagnostics_lists_held_contexts_and_local_and_learned_pas() {
        let (f_up, _h_up) = InProcFace::new_kind(FaceId(20), 16, FaceKind::Udp);
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .face(f_up)
            .build()
            .await
            .unwrap();

        let ns: Name = "/home/lab".parse().unwrap();
        let signer = Ed25519Signer::from_seed(&[9; 32], "/home/lab/KEY/root".parse().unwrap());
        let expected_fp = hex_digest(&ndn_security::public_key_digest(&signer.public_key_bytes()));
        let ctx = SignedTrustContext::hierarchical(ns.clone());
        assert!(ctx.add_anchor(Certificate {
            name: Arc::new("/home/lab/KEY/root/self/v=1".parse().unwrap()),
            public_key: Bytes::copy_from_slice(&signer.public_key_bytes()),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: SignatureType::SignatureEd25519,
        }));
        engine.keyring().unwrap().adopt(Arc::new(ctx)).unwrap();

        // Install a live local PA and an expired local PA (must be filtered out).
        let now_secs = now_unix_secs();
        let pa_wire = PrefixAnnouncement::data_builder_with_validity(
            &ns,
            1,
            Duration::from_secs(3600),
            now_secs.saturating_sub(60),
            now_secs + 3600,
        )
        .sign_with_sync(&signer)
        .unwrap();
        engine.set_prefix_announcement(pa_wire).unwrap();
        let expired_ns: Name = "/home/expired".parse().unwrap();
        let expired_pa = PrefixAnnouncement::data_builder_with_validity(
            &expired_ns,
            1,
            Duration::from_secs(60),
            1_700_000_000,
            1_700_000_060,
        )
        .sign_with_sync(&signer)
        .unwrap();
        engine.set_prefix_announcement(expired_pa).unwrap();

        let learned_pfx: Name = "/home/lab/sensor1".parse().unwrap();
        engine.rib().add(
            &learned_pfx,
            RibRoute {
                face_id: FaceId(20),
                origin: origin::PREFIX_ANN,
                cost: 2048,
                flags: 0,
                expires_at: Some(engine.runtime().now() + Duration::from_secs(600)),
            },
        );
        engine.rib().apply_to_fib(&learned_pfx, &engine.fib());

        let d = dataset_json(status_diagnostics(&engine));
        assert_eq!(d["held_contexts"][0]["namespace"], "/home/lab");
        assert_eq!(d["held_contexts"][0]["anchor_fingerprints"][0], expected_fp);
        let local_pas = d["local_prefix_announcements"].as_array().unwrap();
        assert_eq!(local_pas.len(), 1, "expired local PA must be filtered out");
        assert_eq!(local_pas[0]["announced_prefix"], "/home/lab");
        assert_eq!(local_pas[0]["expiration_secs"], 3600);
        assert_eq!(
            d["learned_prefix_announcements"][0]["prefix"],
            "/home/lab/sensor1"
        );
        assert_eq!(d["learned_prefix_announcements"][0]["face_id"], 20);
        assert_eq!(d["learned_prefix_announcements"][0]["cost"], 2048);

        // And `status/explain` for `/home/lab/sensor1/temp` brings it all together as `ok`.
        let ev = dataset_json(status_explain(
            ControlParameters {
                name: Some("/home/lab/sensor1/temp".parse().unwrap()),
                ..Default::default()
            },
            &engine,
        ));
        assert_eq!(ev["verdict"], "ok");
        assert_eq!(ev["trust"]["held_context"]["namespace"], "/home/lab");
        assert_eq!(
            ev["prefix_announcements"]["local_matching"]["announced_prefix"],
            "/home/lab"
        );
        assert_eq!(
            ev["prefix_announcements"]["learned_routes"][0]["prefix"],
            "/home/lab/sensor1"
        );
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn status_diagnostics_large_payload_returns_dataset() {
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .build()
            .await
            .unwrap();
        for i in 0..150u64 {
            let pfx: Name = format!("/org/dept/site-{i}/sensor-cluster-{i}")
                .parse()
                .unwrap();
            engine.rib().add(
                &pfx,
                RibRoute {
                    face_id: FaceId(100 + i),
                    origin: origin::PREFIX_ANN,
                    cost: 10,
                    flags: 0,
                    expires_at: None,
                },
            );
        }
        match status_diagnostics(&engine) {
            MgmtResponse::Dataset(bytes) => {
                assert!(
                    bytes.len() > 8192,
                    "expected >8 KiB diagnostics dataset, got {}",
                    bytes.len()
                );
            }
            _ => panic!("expected MgmtResponse::Dataset"),
        }
        shutdown.shutdown().await;
    }
}
