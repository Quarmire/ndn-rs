//! `impl MgmtConfig for ForwarderConfig`.
//!
//! Gated behind the `mgmt` feature. `ndn-mgmt` (spec, the NFD management
//! protocol) defines the [`MgmtConfig`] read surface its command handlers need;
//! this crate (extension, the forwarder TOML) implements it for
//! [`ForwarderConfig`]. The dependency edge therefore runs extension → spec,
//! and consumers that only parse config (without mounting management) never
//! pull the management stack.

use crate::config::ForwarderConfig;
use ndn_mgmt::{CaInfo, MgmtConfig};

impl MgmtConfig for ForwarderConfig {
    fn redacted_toml(&self) -> Result<String, String> {
        self.to_redacted_toml_string().map_err(|e| e.to_string())
    }

    fn security_identity(&self) -> Option<&str> {
        self.security.identity.as_deref()
    }

    fn pib_path(&self) -> Option<&str> {
        self.security.pib_path.as_deref()
    }

    fn require_signed_commands(&self) -> bool {
        self.security.mgmt.require_signed_commands
    }

    fn mgmt_trust_anchor_pib(&self) -> Option<&str> {
        self.security.mgmt.trust_anchor_pib.as_deref()
    }

    fn localhop_trust_anchor_pib(&self) -> Option<&str> {
        self.security.mgmt.localhop_trust_anchor_pib.as_deref()
    }

    fn trust_admin_groups(&self) -> &[String] {
        &self.security.trust_admin_groups
    }

    fn transit_groups(&self) -> &[String] {
        &self.security.transit_groups
    }

    fn ca_info(&self) -> Option<CaInfo<'_>> {
        let sec = &self.security;
        sec.ca_prefix.as_deref().map(|prefix| CaInfo {
            prefix,
            info: &sec.ca_info,
            max_validity_days: sec.ca_max_validity_days,
            challenges: &sec.ca_challenges,
        })
    }
}

#[cfg(test)]
mod cfg1_tests {
    use crate::config::redact_secrets;

    #[test]
    fn redacts_secret_keys_recursively() {
        let mut v: toml::Value = toml::from_str(
            r#"
listen = "/run/x.sock"
[ca.challenge]
pin = "1234"
[smtp]
username = "u@example.com"
password = "hunter2"
[[turn]]
username = "turnuser"
credential = "turnsecret"
"#,
        )
        .unwrap();
        redact_secrets(&mut v);
        let out = toml::to_string_pretty(&v).unwrap();
        for leaked in ["hunter2", "1234", "turnsecret", "turnuser"] {
            assert!(!out.contains(leaked), "secret leaked: {leaked}\n{out}");
        }
        assert!(out.contains("<redacted>"), "expected redaction placeholder");
        assert!(out.contains("/run/x.sock"), "non-secret field must survive");
    }
}
