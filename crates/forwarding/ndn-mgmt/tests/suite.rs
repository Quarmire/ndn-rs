//! Single consolidated integration-test binary (P1 compile-cost work).
//!
//! `autotests = false` in Cargo.toml routes every `tests/*.rs` file through
//! this one `[[test]]` target, so the crate links ONE test binary instead of
//! thirteen. The per-topic files stay in place as modules; add a new
//! `#[path]` line here when adding a test file.
//!
//! Platform gating is unchanged: `ipc_seam` carries a `#![cfg(unix)]` inner
//! attribute, which empties that module on non-unix targets.

#[path = "caller_bound_listener.rs"]
mod caller_bound_listener;
#[path = "cert_fetch_deputy.rs"]
mod cert_fetch_deputy;
#[path = "cs_erase.rs"]
mod cs_erase;
#[path = "cs_list.rs"]
mod cs_list;
#[path = "event_streams.rs"]
mod event_streams;
#[path = "extra_modules.rs"]
mod extra_modules;
#[path = "face_lifecycle_sink_publishes.rs"]
mod face_lifecycle_sink_publishes;
#[path = "face_notification_semantic_events.rs"]
mod face_notification_semantic_events;
#[path = "face_rights.rs"]
mod face_rights;
#[path = "faces_create_idempotent.rs"]
mod faces_create_idempotent;
#[path = "faces_update_tier2.rs"]
mod faces_update_tier2;
#[path = "heap_over_ipc.rs"]
mod heap_over_ipc;
#[path = "identify_peer.rs"]
mod identify_peer;
#[path = "ipc_seam.rs"]
mod ipc_seam;
#[path = "local_operator_commands.rs"]
mod local_operator_commands;
#[path = "localhop_modules.rs"]
mod localhop_modules;
#[path = "mgmt_answers_to_asker.rs"]
mod mgmt_answers_to_asker;
#[path = "mgmt_responses_uncached.rs"]
mod mgmt_responses_uncached;
#[path = "ndnsd_adapter.rs"]
mod ndnsd_adapter;
#[path = "notifications.rs"]
mod notifications;
#[path = "rib_route_stream.rs"]
mod rib_route_stream;
#[path = "security_safebag_import.rs"]
mod security_safebag_import;
#[path = "security_v1_verbs.rs"]
mod security_v1_verbs;
#[path = "status_bridge.rs"]
mod status_bridge;
#[path = "support.rs"]
mod support;
#[path = "trust_admin_localhop_refused.rs"]
mod trust_admin_localhop_refused;
#[path = "trust_admin_transit.rs"]
mod trust_admin_transit;
#[path = "web_wire_e2e.rs"]
mod web_wire_e2e;
