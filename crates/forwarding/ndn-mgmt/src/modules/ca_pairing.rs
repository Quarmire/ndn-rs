//! `/localhost/nfd/ca/pair-make` — make a pairing code at one of this node's
//! namespace CAs (`ndn-rs/docs/specs/pairing.md`), through its
//! [`crate::TrustAdminMgmtBackend`] (the forwarder runs the CAs through
//! `ndn_namespace::ca_host`, whose `Pairing` makes the codes).
//!
//! The verb is a trust change (`auth::TRUST_ADMIN_VERBS`): it reaches this
//! module only from a local operator on the management socket, never over
//! `/localhop`. The operator the kernel attests is recorded as the code's
//! maker.
//!
//! `ControlParameters.name` names the CA by its namespace or prefix (absent:
//! the node's only CA). `pair-make` takes an optional JSON
//! [`ndn_cert::PairCodeRequest`] in `Uri` and answers the JSON
//! [`ndn_cert::MadePairCode`] (the only time the code is shown). A pairing
//! code is a CA invite with `pairing` set: `ca/invite-list` lists it and
//! `ca/invite-withdraw` withdraws it (`super::ca_invites`). A refusal is a
//! [`crate::TrustRefusal`] as JSON ([`crate::refusal_response`]).

use std::sync::Arc;

use ndn_cert::report::code;
use ndn_mgmt_wire::{
    ControlParameters, ControlResponse, control_response::status, nfd_command::verb,
};

use crate::{MgmtResponse, TrustAdminMgmtBackend, TrustRefusal, refusal_response};

/// Whether `verb_name` is this module's verb.
pub(crate) fn is_pairing_verb(verb_name: &[u8]) -> bool {
    verb_name == verb::PAIR_MAKE
}

pub(crate) fn handle_pairing(
    verb_name: &[u8],
    params: ControlParameters,
    handler: Option<&Arc<dyn TrustAdminMgmtBackend>>,
    operator: String,
) -> MgmtResponse {
    let operation = String::from_utf8_lossy(verb_name).into_owned();
    let Some(handler) = handler else {
        return refusal_response(&crate::not_at_runtime(
            &operation,
            "this node makes no pairing codes",
        ))
        .into();
    };
    let ca = params.name;
    let uri = params
        .uri
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let request: ndn_cert::PairCodeRequest = match uri.as_deref().map(serde_json::from_str) {
        None => ndn_cert::PairCodeRequest::default(),
        Some(Ok(request)) => request,
        Some(Err(e)) => {
            return refusal_response(
                &TrustRefusal::new(
                    code::INVITE_REQUEST_INVALID,
                    format!("the pairing code request is not readable: {e}"),
                )
                .with("error", e),
            )
            .into();
        }
    };
    let handler = Arc::clone(handler);
    MgmtResponse::Deferred(Box::pin(async move {
        answer(handler.pair_make(ca, request, operator).await)
    }))
}

/// The outcome as JSON in the status text, or the refusal.
fn answer<T: serde::Serialize>(result: Result<T, TrustRefusal>) -> ControlResponse {
    match result.map(|value| serde_json::to_string(&value)) {
        Ok(Ok(text)) => ControlResponse::ok_empty(text),
        Ok(Err(e)) => ControlResponse::error(status::SERVER_ERROR, format!("encode: {e}")),
        Err(refusal) => refusal_response(&refusal),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ndn_cert::report::code;
    use ndn_mgmt_wire::nfd_command::verb;
    use ndn_packet::Name;
    use parking_lot::Mutex;

    /// Records what reached the backend; makes one code.
    #[derive(Default)]
    struct Recording {
        made: Mutex<Vec<(Option<Name>, ndn_cert::PairCodeRequest, String)>>,
    }

    #[async_trait::async_trait]
    impl crate::TrustAdminMgmtBackend for Recording {
        async fn adopt(
            &self,
            _: String,
            _: Option<Vec<bytes::Bytes>>,
        ) -> Result<crate::AdoptedContextInfo, TrustRefusal> {
            panic!("not a pairing verb");
        }
        async fn pair_make(
            &self,
            ca: Option<Name>,
            request: ndn_cert::PairCodeRequest,
            operator: String,
        ) -> Result<ndn_cert::MadePairCode, TrustRefusal> {
            self.made.lock().push((ca, request, operator));
            Ok(ndn_cert::MadePairCode {
                id: "c1".into(),
                ca: "/home/CA".into(),
                namespace: "/home".into(),
                code: "/home/CA 192.0.2.1:6367 abandon ability".into(),
                contact: "192.0.2.1:6367".into(),
                until_secs: 300,
                role: "member".into(),
                mode: "token-then-approval".into(),
                warnings: Vec::new(),
            })
        }
    }

    fn call(
        verb_name: &[u8],
        ca: Option<&str>,
        uri: Option<&str>,
        handler: Option<&Arc<dyn crate::TrustAdminMgmtBackend>>,
    ) -> ControlResponse {
        let params = ControlParameters {
            name: ca.map(|c| c.parse().unwrap()),
            uri: uri.map(str::to_owned),
            ..Default::default()
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        match handle_pairing(verb_name, params, handler, "uid 1000 (alice)".into()) {
            MgmtResponse::Control(resp) => *resp,
            MgmtResponse::Deferred(fut) => rt.block_on(fut),
            _ => panic!("pairing verbs answer a control response"),
        }
    }

    fn refusal_code(resp: &ControlResponse) -> String {
        let refusal: TrustRefusal = serde_json::from_str(&resp.status_text).unwrap();
        assert_eq!(resp.status_code, refusal.status_code);
        refusal.code
    }

    /// `pair-make` hands the request, the CA named and the operator to the
    /// backend and answers the made code as JSON.
    #[test]
    fn pairing_verbs_reach_the_backend_with_the_operator() {
        let recording = Arc::new(Recording::default());
        let backend: Arc<dyn crate::TrustAdminMgmtBackend> = recording.clone();
        let made = call(
            verb::PAIR_MAKE,
            Some("/home"),
            Some(r#"{"role":"member","device":"phone","ttl_secs":60}"#),
            Some(&backend),
        );
        assert!(made.is_ok(), "{}", made.status_text);
        let made: ndn_cert::MadePairCode = serde_json::from_str(&made.status_text).unwrap();
        assert_eq!(made.id, "c1");
        let (ca, request, operator) = recording.made.lock()[0].clone();
        assert_eq!(ca, Some("/home".parse().unwrap()));
        assert_eq!(request.device.as_deref(), Some("phone"));
        assert_eq!(request.ttl_secs, Some(60));
        assert_eq!(operator, "uid 1000 (alice)");

        // No request at all: the CA's defaults (member, the policy's ttl).
        let made = call(verb::PAIR_MAKE, None, None, Some(&backend));
        assert!(made.is_ok(), "{}", made.status_text);
        assert_eq!(
            recording.made.lock()[1].1,
            ndn_cert::PairCodeRequest::default()
        );
    }

    /// A request that does not read, and a node with no trust-admin backend,
    /// are refused without reaching a backend.
    #[test]
    fn unreadable_or_missing_parameters_are_refused() {
        let recording = Arc::new(Recording::default());
        let backend: Arc<dyn crate::TrustAdminMgmtBackend> = recording.clone();
        let bad = call(verb::PAIR_MAKE, None, Some("{role"), Some(&backend));
        assert_eq!(refusal_code(&bad), code::INVITE_REQUEST_INVALID.code);
        assert!(recording.made.lock().is_empty());
        let none = call(verb::PAIR_MAKE, None, Some("c1"), None);
        assert_eq!(refusal_code(&none), code::NOT_AT_RUNTIME.code);
    }
}
