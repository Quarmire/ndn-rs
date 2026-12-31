//! A `[ca]` / `[[ca]]` entry as the [`CaHostConfig`] a host runs its CA from
//! ([`ndn_namespace::ca_host`]): names parsed, days as lifetimes, role names
//! as roles, the challenge list as [`ChallengeSpec`]s. A value the CA could
//! not run with is refused here with its `ca-*` code, in the words of the
//! TOML keys.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ndn_cert::EmailSender;
use ndn_cert::report::{TrustRefusal, code};
use ndn_cert::roles::Role;
use ndn_namespace::ca_host::{
    CaHostConfig, CaKey, ChallengeSpec, RequireAttestation, RoleLifetimes,
};
use ndn_namespace::pair::ca::PairingPolicy;
use ndn_packet::Name;

use crate::config::{CaTomlConfig, CertValidityDays, ChallengeConfig, SmtpConfig};

/// The INFO text of a CA configured by a `[ca]` entry.
const INFO: &str = "ndn-fwd NDNCERT CA";

/// A day as a `Duration`.
fn days(n: u32) -> Duration {
    Duration::from_secs(u64::from(n) * 86_400)
}

fn invalid(key: &str, reason: String) -> TrustRefusal {
    TrustRefusal::new(code::CA_CONFIG_INVALID, reason.clone())
        .with("key", key)
        .with("error", reason)
}

fn name(key: &str, what: &str, raw: &str) -> Result<Name, TrustRefusal> {
    raw.parse()
        .map_err(|_| invalid(key, format!("[ca] invalid {what} '{raw}'")))
}

impl CaTomlConfig {
    /// This entry as the [`CaHostConfig`] its CA runs from. `pib_root` is
    /// the node's PIB (`[security] pib_path`), where a CA that is not
    /// `ephemeral` finds its key and keeps its state; `email` gives the
    /// `email` challenge its sender from the entry's `smtp` table (the
    /// transport is the host's). A `token` entry is only stated (every CA
    /// redeems its invites); a `device-approval` entry places that challenge
    /// in the offer order, and a CA that cannot offer it refuses to start
    /// (`ca-config-invalid`, `why`).
    ///
    /// Refusals: `ca-config-invalid` (a name, role, challenge, relay or
    /// `[ca.pairing]` bound that cannot be used), `ca-lifetime-zero` (0 days).
    pub fn host_config(
        &self,
        pib_root: &Path,
        email: &dyn Fn(Option<&SmtpConfig>) -> Arc<dyn EmailSender>,
    ) -> Result<CaHostConfig, TrustRefusal> {
        let prefix = name("prefix", "prefix", &self.prefix)?;
        let identity = name("identity", "identity", &self.identity)?;
        let lifetimes = lifetimes(&self.cert_validity_days)?;
        if self.approval_request_ttl_days == 0 {
            return Err(TrustRefusal::new(
                code::CA_LIFETIME_ZERO,
                format!(
                    "[ca] approval_request_ttl_days = 0 would expire every request for an admin's \
                     approval at once; set how many days a request waits for a decision (default \
                     {})",
                    Self::DEFAULT_APPROVAL_REQUEST_TTL_DAYS
                ),
            )
            .with("what", "approval-request-ttl"));
        }
        let renewable = self
            .renewable_roles
            .iter()
            .map(|r| {
                r.parse::<Role>()
                    .map_err(|e| invalid("renewable_roles", format!("[ca] renewable_roles: {e}")))
            })
            .collect::<Result<Vec<Role>, _>>()?;
        let challenges = self
            .challenges
            .iter()
            .filter_map(|c| challenge(c, email).transpose())
            .collect::<Result<Vec<_>, _>>()?;
        let require_attestation = self
            .require_attestation
            .as_ref()
            .map(|ra| {
                Ok::<_, TrustRefusal>(RequireAttestation {
                    prefix: name(
                        "require_attestation",
                        "require_attestation prefix",
                        &ra.prefix,
                    )?,
                    kind: ra.kind.clone(),
                    require_signed: ra.require_signed,
                    accept_local_operator: ra.accept_local_operator,
                })
            })
            .transpose()?;
        let approval = self
            .policy_input()
            .map_err(|e| invalid("relay", e.to_string()))?;
        let defaults = PairingPolicy::default();
        let p = &self.pairing;
        let pairing = PairingPolicy {
            ttl: p
                .ttl_minutes
                .map_or(defaults.ttl, |m| Duration::from_secs(m.saturating_mul(60))),
            open_max: p.open_max.unwrap_or(defaults.open_max),
            new_per_minute: p.new_per_minute.unwrap_or(defaults.new_per_minute),
            sessions_per_code: p.sessions_per_code.unwrap_or(defaults.sessions_per_code),
            short_width: defaults.short_width,
            approval_life: p
                .approval_minutes
                .map(|m| Duration::from_secs(m.saturating_mul(60))),
        };
        pairing.check()?;
        Ok(CaHostConfig {
            identity,
            prefix,
            key: if self.ephemeral {
                CaKey::Ephemeral
            } else {
                CaKey::Pib {
                    pib_root: pib_root.to_path_buf(),
                }
            },
            lifetimes,
            renewable,
            approval,
            approval_request_ttl: days(self.approval_request_ttl_days),
            challenges,
            require_attestation,
            emit_attestations: self.emit_attestations,
            pairing,
            info: INFO.to_owned(),
        })
    }
}

/// `[ca.cert_validity_days]` as lifetimes; 0 days refused.
fn lifetimes(table: &CertValidityDays) -> Result<RoleLifetimes, TrustRefusal> {
    let zero = |role: Option<&str>| {
        let refusal = TrustRefusal::new(
            code::CA_LIFETIME_ZERO,
            format!(
                "[ca] cert_validity_days: 0 days would issue certificates that are already \
                 expired; set the lifetime of issued certificates in days (default {})",
                CaTomlConfig::DEFAULT_CERT_VALIDITY_DAYS
            ),
        )
        .with("what", "cert-validity");
        match role {
            Some(r) => refusal.with("role", r),
            None => refusal,
        }
    };
    if table.default == 0 {
        return Err(zero(None));
    }
    if let Some(role) = CertValidityDays::ROLES
        .iter()
        .find(|r| table.for_role(r) == 0)
    {
        return Err(zero(Some(role)));
    }
    let role = |r: &str| Some(days(table.for_role(r)));
    Ok(RoleLifetimes {
        default: days(table.default),
        admin: role("admin"),
        member: role("member"),
        node: role("node"),
        guest: role("guest"),
        service: None,
    })
}

/// One `[[ca.challenge]]` entry; `None` for `token`, which every CA offers
/// itself.
fn challenge(
    c: &ChallengeConfig,
    email: &dyn Fn(Option<&SmtpConfig>) -> Arc<dyn EmailSender>,
) -> Result<Option<ChallengeSpec>, TrustRefusal> {
    Ok(Some(match c.kind.as_str() {
        "token" => return Ok(None),
        "device-approval" => ChallengeSpec::DeviceApproval,
        "nop" => ChallengeSpec::Nop,
        "pin" => ChallengeSpec::Pin {
            pin: c
                .pin
                .clone()
                .ok_or_else(|| invalid("challenge", "[ca] pin challenge requires `pin`".into()))?,
            max_tries: c.max_tries,
        },
        "email" => ChallengeSpec::Email {
            sender: email(c.smtp.as_ref()),
            ttl_secs: c.ttl_secs,
            max_tries: c.max_tries,
        },
        other => {
            return Err(invalid(
                "challenge",
                format!(
                    "[ca] unsupported challenge kind '{other}' \
                     (nop|token|pin|email|device-approval; possession/yubikey are wired in code)"
                ),
            ));
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn logging(_: Option<&SmtpConfig>) -> Arc<dyn EmailSender> {
        struct Nowhere;
        impl EmailSender for Nowhere {
            fn send<'a>(
                &'a self,
                _: &'a str,
                _: &'a str,
            ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>
            {
                Box::pin(async { Ok(()) })
            }
        }
        Arc::new(Nowhere)
    }

    fn entry() -> CaTomlConfig {
        CaTomlConfig {
            enabled: true,
            prefix: "/home/bob".into(),
            identity: "/home/bob/CA".into(),
            ..CaTomlConfig::default()
        }
    }

    fn kind(k: &str) -> ChallengeConfig {
        ChallengeConfig {
            kind: k.into(),
            pin: Some("1234".into()),
            max_tries: None,
            ttl_secs: None,
            smtp: None,
        }
    }

    #[test]
    fn an_entry_maps_to_its_host_config() {
        let mut cfg = entry();
        cfg.cert_validity_days.member = Some(30);
        cfg.challenges = vec![
            kind("token"),
            kind("pin"),
            kind("device-approval"),
            kind("email"),
        ];
        let host = cfg.host_config(Path::new("/pib"), &logging).unwrap();
        assert_eq!(host.prefix.to_string(), "/home/bob");
        assert_eq!(
            host.key,
            CaKey::Pib {
                pib_root: "/pib".into()
            }
        );
        assert_eq!(host.lifetimes.for_role(Role::Member), days(30));
        assert_eq!(host.lifetimes.for_role(Role::Admin), days(90));
        assert_eq!(host.renewable, [Role::Admin, Role::Member, Role::Node]);
        assert_eq!(host.approval_request_ttl, days(7));
        let kinds: Vec<_> = host.challenges.iter().map(ChallengeSpec::kind).collect();
        assert_eq!(
            kinds,
            ["pin", "device-approval", "email"],
            "token is every CA's own; a listed device-approval is kept, for the CA to offer \
             there or refuse"
        );
        cfg.ephemeral = true;
        assert_eq!(
            cfg.host_config(Path::new("/pib"), &logging).unwrap().key,
            CaKey::Ephemeral
        );
    }

    #[test]
    fn what_the_ca_could_not_run_with_is_refused_with_its_code() {
        let mut cfg = entry();
        cfg.cert_validity_days.guest = Some(0);
        let err = cfg.host_config(Path::new("/pib"), &logging).err().unwrap();
        assert!(err.is(code::CA_LIFETIME_ZERO), "{err:?}");
        assert!(err.reason.contains("0 days would issue"), "{err}");

        let mut cfg = entry();
        cfg.approval_request_ttl_days = 0;
        let err = cfg.host_config(Path::new("/pib"), &logging).err().unwrap();
        assert!(err.is(code::CA_LIFETIME_ZERO), "{err:?}");

        let mut cfg = entry();
        cfg.pairing.approval_minutes = Some(10);
        let host = cfg.host_config(Path::new("/pib"), &logging).unwrap();
        let ten = Duration::from_secs(600);
        assert_eq!(host.pairing.approval_life, Some(ten));
        cfg.pairing.approval_minutes = Some(0);
        let err = cfg.host_config(Path::new("/pib"), &logging).err().unwrap();
        assert!(err.is(code::CA_CONFIG_INVALID), "{err:?}");

        let mut cfg = entry();
        cfg.renewable_roles = vec!["emperor".into()];
        let err = cfg.host_config(Path::new("/pib"), &logging).err().unwrap();
        assert!(err.is(code::CA_CONFIG_INVALID), "{err:?}");

        let mut cfg = entry();
        cfg.challenges = vec![ChallengeConfig {
            pin: None,
            ..kind("pin")
        }];
        let err = cfg.host_config(Path::new("/pib"), &logging).err().unwrap();
        assert!(err.reason.contains("requires `pin`"), "{err}");

        let mut cfg = entry();
        cfg.challenges = vec![kind("carrier-pigeon")];
        let err = cfg.host_config(Path::new("/pib"), &logging).err().unwrap();
        assert!(err.reason.contains("unsupported challenge kind"), "{err}");
    }

    #[test]
    fn ca_pairing_keys_are_optional_and_bounded() {
        let host = entry().host_config(Path::new("/pib"), &logging).unwrap();
        assert_eq!(host.pairing, PairingPolicy::default());

        let cfg: crate::config::CaTomlConfig = toml::from_str(
            "prefix = \"/home/bob\"\nidentity = \"/home/bob/CA\"\n[pairing]\nttl_minutes = 10\nopen_max = 2\n",
        )
        .unwrap();
        let host = cfg.host_config(Path::new("/pib"), &logging).unwrap();
        assert_eq!(host.pairing.ttl, Duration::from_secs(600));
        assert_eq!(host.pairing.open_max, 2);
        assert_eq!(host.pairing.new_per_minute, 30);

        let mut cfg = entry();
        cfg.pairing.ttl_minutes = Some(61);
        let err = cfg.host_config(Path::new("/pib"), &logging).err().unwrap();
        assert!(err.is(code::CA_CONFIG_INVALID), "{err:?}");
        assert_eq!(
            err.params.get("key").map(String::as_str),
            Some("pairing.ttl")
        );
    }
}
