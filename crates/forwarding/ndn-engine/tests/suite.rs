//! Single consolidated integration-test binary (P1 compile-cost work).
//!
//! `autotests = false` in Cargo.toml routes every `tests/*.rs` file through
//! this one `[[test]]` target, so the crate links ONE test binary instead of
//! seventeen. The per-topic files stay in place as modules; add a new
//! `#[path]` line here when adding a test file.

#[path = "answers_to_asker.rs"]
mod answers_to_asker;
#[path = "asks_past.rs"]
mod asks_past;
#[path = "broadcast_data_parity.rs"]
mod broadcast_data_parity;
#[path = "closed_app_face.rs"]
mod closed_app_face;
#[path = "congestion_feedback.rs"]
mod congestion_feedback;
#[path = "consumer_validates.rs"]
mod consumer_validates;
#[path = "default_profile_without_manager.rs"]
mod default_profile_without_manager;
#[path = "egress_scheduler.rs"]
mod egress_scheduler;
#[path = "face_factory.rs"]
mod face_factory;
#[path = "face_local_namespace.rs"]
mod face_local_namespace;
#[path = "face_trust.rs"]
mod face_trust;
#[path = "fib_shadow_diagnostic.rs"]
mod fib_shadow_diagnostic;
#[path = "forwarding_conformance.rs"]
mod forwarding_conformance;
#[path = "forwarding_hint.rs"]
mod forwarding_hint;
#[path = "full_face.rs"]
mod full_face;
#[path = "idle.rs"]
mod idle;
#[path = "incoming_face_id_local_fields.rs"]
mod incoming_face_id_local_fields;
#[path = "local_data_validation.rs"]
mod local_data_validation;
#[path = "local_refusal.rs"]
mod local_refusal;
#[path = "lost_upstream.rs"]
mod lost_upstream;
#[path = "nack_counters.rs"]
mod nack_counters;
#[path = "nack_multicast.rs"]
mod nack_multicast;
#[path = "nack_origin.rs"]
mod nack_origin;
#[path = "ndr_forwarding.rs"]
mod ndr_forwarding;
#[path = "next_hop_face_id_local_fields.rs"]
mod next_hop_face_id_local_fields;
#[path = "path_control.rs"]
mod path_control;
#[path = "personal_namespace_not_held.rs"]
mod personal_namespace_not_held;
#[path = "pit_fan_out_witness.rs"]
mod pit_fan_out_witness;
#[path = "rejected_interest_pit.rs"]
mod rejected_interest_pit;
#[path = "reliable_face_nack.rs"]
mod reliable_face_nack;
#[path = "self_learning.rs"]
mod self_learning;
#[path = "sender_cancel.rs"]
mod sender_cancel;
#[path = "side_fanout.rs"]
mod side_fanout;
#[path = "side_frames.rs"]
mod side_frames;
#[path = "side_hold.rs"]
mod side_hold;
#[path = "side_pit.rs"]
mod side_pit;
#[path = "side_support.rs"]
mod side_support;
#[path = "side_table.rs"]
mod side_table;
#[path = "simultaneous_interests.rs"]
mod simultaneous_interests;
#[path = "traceroute_responder.rs"]
mod traceroute_responder;
#[path = "worker_panic.rs"]
mod worker_panic;
