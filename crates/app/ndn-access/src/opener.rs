//! [`LocalOpener`]: the in-process [`KeyOpener`] (U0–U6, the first failure decides).

use std::sync::Arc;

use bytes::Bytes;
use ndn_object::{KIND_KEY, Objects, VersionName, envelope};
use ndn_policy::{Policy, PolicyId, Verdict};
use ndn_refusal::Refused;
use ndn_security::{EncHistory, EncKeys, Validator};
use ndn_signer::{KeyOpener, OpenFuture, OpenedKey, Unwrapped};

use crate::wire::{KeyName, decode_wrapped};
use crate::{Got, envelope_of, list_value, refusal, unforgotten};

/// The core's [`KeyOpener`]: over this device's [`Policy`], its person keys ([`EncKeys`]) and
/// the newest context the validator holds for its own person. U7 (a CAP's `read`) is the
/// stage-7 agent's; the in-process core has none.
pub struct LocalOpener {
    access: AccessView,
    keys: Arc<EncKeys>,
    validator: Arc<Validator>,
    device_key: Name,
}

use ndn_packet::Name;

/// What the opener reads: the policy and the store (no signer, no lists).
struct AccessView {
    policy: Arc<Policy>,
    objects: Arc<Objects>,
}

impl std::fmt::Debug for LocalOpener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalOpener")
            .field("device_key", &self.device_key)
            .finish_non_exhaustive()
    }
}

impl LocalOpener {
    /// `device_key` is this device's key Name (its role and revocation decide U4's wait).
    pub fn new(
        policy: Arc<Policy>,
        objects: Arc<Objects>,
        keys: Arc<EncKeys>,
        validator: Arc<Validator>,
        device_key: Name,
    ) -> Self {
        LocalOpener {
            access: AccessView { policy, objects },
            keys,
            validator,
            device_key,
        }
    }

    /// The newest held own context and its code-3 history.
    fn own(&self) -> Result<(Arc<ndn_security::SignedTrustContext>, EncHistory), Refused> {
        let me = self.access.objects.writer();
        let ctx = self.validator.keyring().held(me).ok_or_else(|| {
            refusal::local(format_args!(
                "this device holds no trust context of its own person {me}"
            ))
        })?;
        let history = EncHistory::from_contexts(std::slice::from_ref(&*ctx));
        Ok((ctx, history))
    }

    async fn unwrap_in(&self, wire: &Bytes) -> Result<Unwrapped, Refused> {
        // U0 shape.
        let env = envelope(wire).map_err(|e| refusal::not_key_packet(e.why))?;
        let k = KeyName::parse(env.name.name())?;
        if env.kind != KIND_KEY {
            return Err(refusal::not_key_packet(format_args!(
                "{} is not a key packet (O_KIND {})",
                env.name.name(),
                env.kind
            )));
        }
        let inline = env
            .inline
            .as_ref()
            .ok_or_else(|| refusal::not_key_packet("its value is not one inline WRAPPED"))?;
        let wrapped = decode_wrapped(inline).map_err(|e| refusal::not_key_packet(e.why))?;
        let kp_policy = env
            .policy
            .clone()
            .map(VersionName::parse)
            .transpose()?
            .map(|v| PolicyId::of(&v))
            .ok_or_else(|| refusal::not_key_packet("it names no policy"))?;
        // U1 admit (authentication before storage). A revoked key's packet was forgotten
        // here (policy.md A4): it is admitted again, so U2 says why it does not open.
        if unforgotten(&self.access.objects, env.name.name())?.is_none() {
            self.access.policy.admit(wire.clone()).await?;
        }
        // U2 in force.
        match self.access.policy.judge(&env.name).await {
            Verdict::Valid => {}
            Verdict::Unproven { want, .. } => return Ok(Unwrapped::Unproven { want }),
            Verdict::Refused(e) => return Err(e),
        }
        // U3 the list version, authenticated as O, held whole, of the same policy.
        let acl = match list_value(&self.access.policy, &self.access.objects, &k.list).await? {
            Got::Yes(a) => a,
            Got::Want(want) => return Ok(Unwrapped::Unproven { want }),
        };
        let a_env = envelope_of(&self.access.objects, &k.list.name())?
            .ok_or_else(|| refusal::list_mismatch(format_args!("{} is not held", k.list.name())))?;
        let a_policy = a_env
            .policy
            .map(VersionName::parse)
            .transpose()?
            .map(|v| PolicyId::of(&v));
        if a_policy.as_ref() != Some(&kp_policy) || kp_policy.owner != k.list.owner {
            return Err(refusal::list_mismatch(format_args!(
                "the key packet {} and its list version are of different owners or policies",
                env.name.name()
            )));
        }
        // U4–U6.
        let (ctx, history) = self.own()?;
        let (_, ck) = self.keys.unwrap(
            &history,
            &ctx,
            &self.device_key,
            env.name.name(),
            &acl.tag_key,
            &wrapped,
        )?;
        Ok(Unwrapped::Key(OpenedKey::new(ck)))
    }
}

impl KeyOpener for LocalOpener {
    fn unwrap<'a>(&'a self, key_packet: &'a Bytes) -> OpenFuture<'a, Result<Unwrapped, Refused>> {
        Box::pin(self.unwrap_in(key_packet))
    }

    fn tags<'a>(&'a self, t_pub: &'a [u8; 32]) -> OpenFuture<'a, Result<Vec<[u8; 16]>, Refused>> {
        Box::pin(async move {
            let (_, history) = self.own()?;
            self.keys.reader_tags(&history, t_pub)
        })
    }
}
