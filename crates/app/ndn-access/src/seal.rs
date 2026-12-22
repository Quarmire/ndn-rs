//! Sealing and opening values (V1–V3).

use bytes::Bytes;
use ndn_object::{ObjectRoot, Value, VersionName};
use ndn_packet::{Name, NameComponent};
use ndn_policy::{PolicyId, Verdict};
use ndn_refusal::Refused;

use crate::keys::context_want;
use crate::wire::ListName;
use crate::{Access, Got, refusal};

/// What `seal` came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sealed {
    /// `Value::Sealed { acl: A, ct }` for a `Draft` naming the policy version.
    Value(Value),
    /// First contact: fetch these contexts once, then seal again (Q16).
    Unproven { want: Vec<Name> },
}

/// What `open_value` came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Opened {
    Value(Bytes),
    /// Fetch these (the version's proof, the list version, this person's key packet prefix).
    Unproven {
        want: Vec<Name>,
    },
}

/// The sealed value's AAD: `/<W>/32=obj/<root>` TLV ‖ `A` TLV (D4.4).
pub(crate) fn value_aad(writer: &Name, root: &ObjectRoot, acl: &Name) -> Vec<u8> {
    let prefix = writer
        .clone()
        .append_component(NameComponent::keyword(Bytes::from_static(b"obj")))
        .append_component(NameComponent::generic(Bytes::copy_from_slice(&root.0)));
    let mut aad = prefix.encode_to_tlv().to_vec();
    aad.extend_from_slice(&acl.encode_to_tlv());
    aad
}

impl Access {
    /// V1: seal `plaintext` for a version of this device's person under policy version `pv`
    /// at `root` (a `reserve_sealed_root` root, or the parents' root of a continuation).
    pub async fn seal(
        &self,
        pv: &VersionName,
        root: ObjectRoot,
        plaintext: &[u8],
    ) -> Result<Sealed, Refused> {
        let p = PolicyId::of(pv);
        match self.policy.judge(pv).await {
            Verdict::Valid => {}
            Verdict::Unproven { want, .. } => return Ok(Sealed::Unproven { want }),
            Verdict::Refused(e) => return Err(e),
        }
        let heads = self.heads(&p).await?;
        let own_acl = self.policy.body(pv).await?.acl;
        let acls = Access::acls(&heads);
        let a = match (acls.as_slice(), &own_acl) {
            ([Some(a)], Some(o)) if a == o => a.clone(),
            ([None], None) | ([], None) => {
                return Err(refusal::no_list(format_args!(
                    "{} names no P_ACL",
                    pv.name()
                )));
            }
            _ => {
                return Err(refusal::lists_disagree(format_args!(
                    "the in-force heads of {} and {} do not all name one list",
                    p.pid,
                    pv.name()
                )));
            }
        };
        let list = ListName::parse(&a)?;
        let (ck, _, rl) = match self
            .open_list(&list, |_| {
                refusal::seal_not_a_reader(format_args!(
                    "no key packet of this person is held under {a}"
                ))
            })
            .await
        {
            Ok(Got::Yes(x)) => x,
            Ok(Got::Want(want)) => return Ok(Sealed::Unproven { want }),
            Err(e) if crate::is(&e, ndn_refusal::NextStep::AskOwner, 8) => {
                return Err(refusal::seal_not_a_reader(e.why));
            }
            Err(e) => return Err(e),
        };
        // First contact: O and every reader recorded with a key Name must be held (once).
        let mut want = Vec::new();
        let listed = std::iter::once(&list.owner).chain(
            rl.readers
                .iter()
                .filter(|e| !e.key.is_empty())
                .map(|e| &e.person),
        );
        for person in listed {
            if person != self.person() && self.keys.held(person).is_none() {
                want.extend(context_want(person));
            }
        }
        if !want.is_empty() {
            return Ok(Sealed::Unproven { want });
        }
        // L7: never seal under a stale list.
        let signer_revoked = matches!(
            self.policy.judge(&VersionName::parse(a.clone())?).await,
            Verdict::Refused(e) if crate::is(&e, ndn_refusal::NextStep::AskOwner, 38)
        );
        if signer_revoked || self.stale_names(&list.owner, &rl) {
            return Err(refusal::stale(format_args!("{a} is stale")));
        }
        drop(rl);
        let ct = ck.seal(plaintext, &value_aad(self.person(), &root, &a));
        Ok(Sealed::Value(Value::Sealed { acl: a, ct }))
    }

    /// V2: open the sealed value of `v` with this person's key packet under its `ACL_REF`.
    pub async fn open_value(&self, v: &VersionName) -> Result<Opened, Refused> {
        match self.policy.judge(v).await {
            Verdict::Valid => {}
            Verdict::Unproven { want, .. } => return Ok(Opened::Unproven { want }),
            Verdict::Refused(e) => return Err(e),
        }
        let (acl, ct) = match self.objects.value(v, None).await {
            Ok(Value::Plain(b)) => return Ok(Opened::Value(b)),
            Ok(Value::Sealed { acl, ct }) => (acl, ct),
            Err(e) if e.reason.next() == ndn_refusal::NextStep::RetryLater => {
                return Ok(Opened::Unproven {
                    want: vec![v.name().clone()],
                });
            }
            Err(e) => return Err(e),
        };
        let list = ListName::parse(&acl)?;
        let value = match self.list_value(&list).await? {
            Got::Yes(x) => x,
            Got::Want(want) => return Ok(Opened::Unproven { want }),
        };
        let ck = match self.open_own(&list, &value).await? {
            (Some(Got::Yes(ck)), _) => ck,
            (Some(Got::Want(want)), _) => return Ok(Opened::Unproven { want }),
            (None, tags) => {
                return Ok(Opened::Unproven {
                    want: tags.iter().map(|t| list.key_prefix(t)).collect(),
                });
            }
        };
        let plain = ck
            .open(&ct, &value_aad(&v.writer(), &v.root(), &acl))
            .map_err(|e| refusal::seal_tampered(e.why))?;
        Ok(Opened::Value(Bytes::from(plain)))
    }
}
