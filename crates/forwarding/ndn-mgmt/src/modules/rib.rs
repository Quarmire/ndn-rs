//! `/localhost/nfd/rib/{register, unregister, list}` — application
//! route registration onto the engine RIB. Publishes `RibEvent`s on
//! `/localhost/nfd/rib/notifications` for the registrations made here; the
//! routes that come up from any source are published by
//! [`crate::forward_route_ups`].

use std::time::Duration;

use async_trait::async_trait;
use web_time::Instant;

use ndn_engine::{ForwarderEngine, RibRoute};
use ndn_mgmt_wire::{
    ControlParameters, ControlResponse,
    control_parameters::{origin, route_flags},
    control_response::status,
    events::RibEvent,
    nfd_command::{module, verb},
    nfd_dataset,
};
use ndn_transport::{FaceId, FaceScope};

use super::common::{
    is_management_face, is_reserved_name, refuse_reflexive_namespace, resolve_face_id,
};
use crate::MgmtResponse;
use crate::module::{MgmtContext, MgmtModule};

fn handle_rib(
    verb_name: &[u8],
    params: ControlParameters,
    source_face: Option<FaceId>,
    engine: &ForwarderEngine,
) -> MgmtResponse {
    match verb_name {
        v if v == verb::REGISTER => rib_register(params, source_face, engine).into(),
        v if v == verb::UNREGISTER => rib_unregister(params, source_face, engine).into(),
        v if v == verb::LIST => MgmtResponse::Dataset(rib_list_dataset(engine)),
        _ => ControlResponse::error(status::NOT_FOUND, "unknown rib verb").into(),
    }
}

fn rib_register(
    params: ControlParameters,
    source_face: Option<FaceId>,
    engine: &ForwarderEngine,
) -> ControlResponse {
    let name = match &params.name {
        Some(n) => n.clone(),
        None => return ControlResponse::error(status::BAD_PARAMS, "Name is required"),
    };

    if let Some(refusal) = refuse_reflexive_namespace(&name) {
        return refusal;
    }
    if is_reserved_name(&name) && !is_management_face(source_face, engine) {
        return ControlResponse::error(
            status::UNAUTHORIZED,
            format!("prefix {name} is reserved for operator use"),
        );
    }

    let face_id = match resolve_face_id(&params, source_face) {
        Ok(id) => id,
        Err(resp) => return *resp,
    };
    let cost = params.cost.unwrap_or(0) as u32;
    let orig = params.origin.unwrap_or(origin::APP);
    let mut flags = params.flags.unwrap_or(route_flags::CHILD_INHERIT);
    if let Some(fid) = source_face {
        let untrusted_for_fanout = match engine.faces().get(fid) {
            Some(face) => {
                face.scope() == FaceScope::NonLocal || face.rights().is_some_and(|r| !r.manage)
            }
            None => true,
        };
        if untrusted_for_fanout {
            flags &= !route_flags::FANOUT;
        }
    }
    // Monotonic deadline via the engine's runtime clock (deterministic under a virtual
    // runtime; matches the RIB drain clock). (ndn-lab slice 0c.)
    let expires_at = params
        .expiration_period
        .map(|ms| engine.runtime().now() + Duration::from_millis(ms));

    // A restricted face's rights are asked again here, with no prune of
    // routes beyond rights between this check and the addition.
    let added = engine.rib().add_checked(
        &name,
        RibRoute {
            face_id,
            origin: orig,
            cost,
            flags,
            expires_at,
        },
        &engine.fib(),
        |n| engine.command_may_route(face_id, n, source_face),
    );
    if !added {
        return crate::refusal_response(
            &ndn_cert::report::TrustRefusal::new(
                ndn_cert::report::code::FACE_NOT_ALLOWED,
                format!(
                    "refused: face {} was opened for another program, and its rights do not \
                     allow a route at {name} now (they never did, or its grant was just \
                     withdrawn). Register a name its rights allow, or have the person grant \
                     that prefix first.",
                    face_id.0
                ),
            )
            .with("operation", "rib/register")
            .with("name", name.to_string()),
        );
    }
    // Readvertise locally-originated registrations into the routing plane so
    // remote nodes can reach this prefix (NFD rib/readvertise; no-op unless
    // `orig` is a local origin). The RIB withdraws it once its last local
    // route goes, however it goes.
    engine.rib().readvertise_announce(&name, orig);

    tracing::info!(target: "mgmt.rib", prefix = %name, face = face_id.0, cost, origin = orig, "rib/register");

    let echo = ControlParameters {
        name: Some(name),
        face_id: Some(face_id.0),
        origin: Some(orig),
        cost: Some(cost as u64),
        flags: Some(flags),
        expiration_period: params.expiration_period,
        ..Default::default()
    };
    ControlResponse::ok("OK", echo)
}

fn rib_unregister(
    params: ControlParameters,
    source_face: Option<FaceId>,
    engine: &ForwarderEngine,
) -> ControlResponse {
    let name = match &params.name {
        Some(n) => n.clone(),
        None => return ControlResponse::error(status::BAD_PARAMS, "Name is required"),
    };

    let face_id = match resolve_face_id(&params, source_face) {
        Ok(id) => id,
        Err(resp) => return *resp,
    };

    let orig = params.origin;
    if let Some(o) = orig {
        engine.rib().remove(&name, face_id, o);
    } else {
        engine.rib().remove_nexthop(&name, face_id);
    }
    engine.rib().apply_to_fib(&name, &engine.fib());

    tracing::info!(target: "mgmt.rib", prefix = %name, face = face_id.0, "rib/unregister");

    let echo = ControlParameters {
        name: Some(name),
        face_id: Some(face_id.0),
        origin: Some(orig.unwrap_or(origin::APP)),
        ..Default::default()
    };
    ControlResponse::ok("OK", echo)
}

fn rib_list_dataset(engine: &ForwarderEngine) -> bytes::Bytes {
    let entries = engine.rib().dump();
    let mut buf = bytes::BytesMut::new();
    for (name, routes) in &entries {
        let rib_entry = nfd_dataset::RibEntry {
            name: name.clone(),
            routes: routes
                .iter()
                .map(|r| {
                    let expiration_period = r.expires_at.map(|exp| {
                        exp.saturating_duration_since(Instant::now()).as_millis() as u64
                    });
                    nfd_dataset::Route {
                        face_id: r.face_id.0,
                        origin: r.origin,
                        cost: r.cost as u64,
                        flags: r.flags,
                        expiration_period,
                    }
                })
                .collect(),
        };
        buf.extend_from_slice(&rib_entry.encode());
    }
    buf.freeze()
}

pub(crate) struct RibModule;

#[async_trait]
impl MgmtModule for RibModule {
    fn name(&self) -> &'static [u8] {
        module::RIB
    }

    async fn dispatch(
        &self,
        verb: &[u8],
        params: ControlParameters,
        ctx: &MgmtContext<'_>,
    ) -> MgmtResponse {
        let resp = handle_rib(verb, params, ctx.source_face, ctx.engine);
        if let (Some(stream), MgmtResponse::Control(cr)) = (ctx.route_events, &resp)
            && cr.status_code == status::OK
            && let Some(body) = cr.body.as_ref()
            && let (Some(prefix), Some(face_id)) = (body.name.clone(), body.face_id)
        {
            let (name, origin) = (prefix.to_string(), body.origin.unwrap_or(origin::APP));
            if verb == verb::REGISTER {
                stream.publish(RibEvent::Register {
                    face_id,
                    origin,
                    name,
                });
            } else if verb == verb::UNREGISTER {
                stream.publish(RibEvent::Unregister {
                    face_id,
                    origin,
                    name,
                });
            }
        }
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ndn_engine::{EngineBuilder, EngineConfig};
    use ndn_face_local::InProcFace;
    use ndn_packet::Name;
    use ndn_transport::{Face, FaceKind, FaceRegister, FaceRights};

    struct AllowAll;
    impl FaceRegister for AllowAll {
        fn allows(&self, _name: &Name) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn rib_register_strips_fanout_for_nonlocal_restricted_and_missing_faces() {
        let (local_face, _lh) = InProcFace::new(FaceId(10), 16);
        let (nonlocal_face, _nh) = InProcFace::new_kind(FaceId(11), 16, FaceKind::Udp);
        let (restricted_raw, _rh) = InProcFace::new(FaceId(12), 16);
        let restricted_face = Face::from_transport(restricted_raw)
            .restricted(FaceRights::app(std::sync::Arc::new(AllowAll), None));

        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .face(local_face)
            .face(nonlocal_face)
            .build()
            .await
            .unwrap();
        engine.faces().insert_face(restricted_face);

        let flags_in = Some(route_flags::CHILD_INHERIT | route_flags::FANOUT);

        // Trusted local face preserves FANOUT.
        let p_local: Name = "/g/local".parse().unwrap();
        let cr = rib_register(
            ControlParameters {
                name: Some(p_local.clone()),
                face_id: Some(10),
                flags: flags_in,
                ..Default::default()
            },
            Some(FaceId(10)),
            &engine,
        );
        assert_eq!(cr.status_code, status::OK);
        assert_ne!(cr.body.unwrap().flags.unwrap() & route_flags::FANOUT, 0);
        assert!(engine.fib().get(&p_local).unwrap().fanout);

        // NonLocal source face strips FANOUT.
        let p_nonlocal: Name = "/g/nonlocal".parse().unwrap();
        let cr = rib_register(
            ControlParameters {
                name: Some(p_nonlocal.clone()),
                face_id: Some(11),
                flags: flags_in,
                ..Default::default()
            },
            Some(FaceId(11)),
            &engine,
        );
        assert_eq!(cr.status_code, status::OK);
        assert_eq!(cr.body.unwrap().flags.unwrap() & route_flags::FANOUT, 0);
        assert!(!engine.fib().get(&p_nonlocal).unwrap().fanout);

        // Restricted source face (manage=false) strips FANOUT.
        let p_restricted: Name = "/g/restricted".parse().unwrap();
        let cr = rib_register(
            ControlParameters {
                name: Some(p_restricted.clone()),
                face_id: Some(12),
                flags: flags_in,
                ..Default::default()
            },
            Some(FaceId(12)),
            &engine,
        );
        assert_eq!(cr.status_code, status::OK);
        assert_eq!(cr.body.unwrap().flags.unwrap() & route_flags::FANOUT, 0);
        assert!(!engine.fib().get(&p_restricted).unwrap().fanout);

        // Vanished source face fails closed (strips FANOUT).
        let p_missing: Name = "/g/missing".parse().unwrap();
        let cr = rib_register(
            ControlParameters {
                name: Some(p_missing.clone()),
                face_id: Some(10),
                flags: flags_in,
                ..Default::default()
            },
            Some(FaceId(999)),
            &engine,
        );
        assert_eq!(cr.status_code, status::OK);
        assert_eq!(cr.body.unwrap().flags.unwrap() & route_flags::FANOUT, 0);
        assert!(!engine.fib().get(&p_missing).unwrap().fanout);

        shutdown.shutdown().await;
    }
}
