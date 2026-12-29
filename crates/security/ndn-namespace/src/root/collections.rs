//! What a root operation asks the data layer before it revokes a device key of the person: the
//! shared collections they own rest on what that key signed, so the program that keeps them makes
//! ready first, between the new encryption key and the root's signature
//! ([`RunningDevice::collections`]).

use ndn_cert::report::code;
use ndn_packet::{Data, Name};
use ndn_security::{Certificate, RevocationCut, SignedTrustContext};

use super::device::RunningDevice;
use super::{RootError, enc};
use crate::admin::{HandedOver, NotTaken};

/// A device key the version about to be signed revokes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LostKey {
    pub key: Name,
    /// SHA-256 of its public key, when a certificate of it is held here.
    pub digest: Option<[u8; 32]>,
    /// Since when nothing it signed is trusted (ms since the Unix epoch), as the version says it.
    pub lost_at: u64,
}

/// The key of another device of the person's, known to the program that keeps their shared
/// collections ([`RunningDevice::other_devices`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtherDevice {
    pub key: Name,
    /// SHA-256 of its public key.
    pub digest: [u8; 32],
    /// Since when nothing it signed is trusted (ms since the Unix epoch), when that is sooner
    /// than the moment [`RunningDevice::collections`] returned: it was first seen after the old
    /// root was lost, so whoever has that may have certified it.
    pub lost_at: Option<u64>,
}

/// What stays readable of a [`LostKey`]'s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptOfKey {
    pub key: Name,
    /// SHA-256 of the public key that signed it.
    pub digest: [u8; 32],
    /// The full names its cut lists ([`RevocationCut::exact`]).
    pub exact: Vec<Name>,
}

/// The collections were told that keys are about to be revoked, and hear exactly once whether
/// they were: also when the operation is refused or given up.
pub(super) struct Told<'a> {
    device: Option<&'a dyn RunningDevice>,
}

impl<'a> Told<'a> {
    /// Tell `device` of the device keys among `revoking` that a version after `ctx` newly revokes,
    /// each with its cut in `cuts`, and of the encryption key the version lists instead
    /// (`new_enc`, its certificate). What it answers is added to the cuts. Nobody is told of a
    /// version that revokes no device key.
    pub(super) async fn tell(
        device: &'a dyn RunningDevice,
        ctx: &SignedTrustContext,
        revoking: &[Name],
        cuts: &mut [RevocationCut],
        new_enc: Option<&Data>,
    ) -> Result<Told<'a>, RootError> {
        let lost: Vec<LostKey> = (cuts.iter())
            .filter(|c| revoking.contains(c.key()) && !ctx.is_revoked(c.key()))
            .filter(|c| ndn_cert::roles::parse_device_key(ctx.namespace(), c.key()).is_some())
            .filter_map(|c| {
                Some(LostKey {
                    key: c.key().clone(),
                    digest: c.key_digest().copied(),
                    lost_at: c.lost_at()?,
                })
            })
            .collect();
        if lost.is_empty() {
            return Ok(Told { device: None });
        }
        let new_enc = new_enc
            .map(Certificate::decode)
            .transpose()
            .map_err(|e| enc::local("the new encryption key's certificate", e))?;
        let told = Told {
            device: Some(device),
        };
        for kept in device.collections(&lost, new_enc.as_ref()).await? {
            keep(&lost, cuts, kept)?;
        }
        let adding: Vec<Name> = (revoking.iter().filter(|k| !ctx.is_revoked(k)))
            .cloned()
            .collect();
        ndn_cert::check_cuts(ctx, &adding, cuts).map_err(RootError::from)?;
        Ok(told)
    }

    /// What became of the version: signed, unless the running device refused it.
    pub(super) fn handed(self, handed: &Result<HandedOver, NotTaken<RootError>>) {
        self.end(!matches!(handed, Err(NotTaken::Refused(_))));
    }

    fn end(mut self, signed: bool) {
        if let Some(device) = self.device.take() {
            device.collections_done(signed);
        }
    }
}

impl Drop for Told<'_> {
    fn drop(&mut self) {
        if let Some(device) = self.device.take() {
            device.collections_done(false);
        }
    }
}

/// Add `kept` to its key's cut.
fn keep(lost: &[LostKey], cuts: &mut [RevocationCut], kept: KeptOfKey) -> Result<(), RootError> {
    let refused = |why: &str| {
        RootError::new(
            code::CUT_REFUSED,
            format!(
                "what the program that keeps the shared collections would keep of a lost device \
                 cannot be signed ({why}); nothing was signed: restart it, then try again"
            ),
        )
        .with("key", &kept.key)
    };
    if !lost.iter().any(|l| l.key == kept.key) {
        return Err(refused("the key is not among those revoked"));
    }
    let cut = (cuts.iter_mut().find(|c| *c.key() == kept.key))
        .ok_or_else(|| refused("the key has no cut"))?;
    match cut.key_digest() {
        None => cut.set_key_digest(kept.digest),
        Some(d) if *d == kept.digest => {}
        Some(_) => return Err(refused("the key it knows has another public key")),
    }
    for name in &kept.exact {
        cut.readmit(name.clone())
            .map_err(|e| refused(&e.to_string()))?;
    }
    Ok(())
}
