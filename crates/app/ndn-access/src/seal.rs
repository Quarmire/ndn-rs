//! Sealing and opening values (V1–V3).

use std::collections::HashMap;

use bytes::Bytes;
use ndn_object::{ObjectRoot, Value, VersionName};
use ndn_packet::{Name, NameComponent};
use ndn_policy::{PolicyId, Verdict};
use ndn_refusal::Refused;
use ndn_signer::OpenedKey;

use crate::keys::context_want;
use crate::wire::ListName;
use crate::{Access, Got, refusal};

/// A list version's content key, open for the length of one call.
enum Key {
    Open(OpenedKey),
    /// Fetch these first.
    Want(Vec<Name>),
}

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

/// Where a version lies, as `open_path` found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Placed {
    At(Name),
    /// It carries no `O_PATH`: it is plain, or was sealed without one.
    Nowhere,
    /// Fetch these (as [`Opened::Unproven`]).
    Unproven {
        want: Vec<Name>,
    },
}

/// What a sealed path is padded to a multiple of, and the most octets it has then.
const PATH_STEP: usize = 32;
const PATH_MAX: usize = 288;

/// A path and what fills it up to a multiple of [`PATH_STEP`].
fn pad_path(path: &Name) -> Result<Vec<u8>, Refused> {
    let mut plain = path.encode_to_tlv().to_vec();
    plain.resize(plain.len().next_multiple_of(PATH_STEP), 0);
    if path.is_empty() || plain.len() > PATH_MAX {
        return Err(refusal::malformed(format_args!(
            "a sealed version's path has 1 to {PATH_MAX} octets as a Name TLV, and {path} has {}",
            path.encode_to_tlv().len()
        )));
    }
    Ok(plain)
}

/// The path `plain` begins with; nothing but zeros may follow it.
fn unpad_path(plain: Vec<u8>) -> Result<Name, Refused> {
    let bad = || refusal::malformed("a sealed path is not one Name filled up with zeros");
    let mut r = ndn_tlv::TlvReader::new(Bytes::from(plain));
    let (typ, value) = r.read_tlv().map_err(|_| bad())?;
    let path = Name::decode(value).map_err(|_| bad())?;
    if typ != ndn_packet::tlv_type::NAME || path.is_empty() {
        return Err(bad());
    }
    let rest = r.remaining();
    let zeros = r.read_bytes(rest).map_err(|_| bad())?;
    if zeros.iter().any(|b| *b != 0) || zeros.len() >= PATH_STEP {
        return Err(bad());
    }
    Ok(path)
}

/// The sealed path's AAD: the value's, then one octet 1, so neither opens as the other.
fn path_aad(writer: &Name, root: &ObjectRoot, acl: &Name) -> Vec<u8> {
    let mut aad = value_aad(writer, root, acl);
    aad.push(1);
    aad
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
                return Err(refusal::lists_disagree(
                    format_args!(
                        "the in-force heads of {} and {} do not all name one list",
                        p.pid,
                        pv.name()
                    ),
                    p.owner == *self.person(),
                ));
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
        if signer_revoked || self.stale_names(&list.owner, &rl).next().is_some() {
            return Err(refusal::stale(format_args!("{a} is stale")));
        }
        drop(rl);
        let ct = ck.seal(plaintext, &value_aad(self.person(), &root, &a));
        Ok(Sealed::Value(Value::Sealed { acl: a, ct }))
    }

    /// The `O_PATH` (`Draft::path`) of the version that will carry `value`, as [`Self::seal`]
    /// made it for `root`: `path` sealed under the same list version. Every sealed version has
    /// one, a removal too, or its readers can't tell where it lies.
    pub async fn seal_path(
        &self,
        value: &Value,
        root: ObjectRoot,
        path: &Name,
    ) -> Result<Bytes, Refused> {
        let Value::Sealed { acl, .. } = value else {
            return Err(refusal::malformed(
                "a plain version's path is its name; only a sealed one carries it apart",
            ));
        };
        let plain = pad_path(path)?;
        let list = ListName::parse(acl)?;
        let none = |_: &[[u8; 16]]| {
            refusal::seal_not_a_reader(format_args!(
                "no key packet of this person is held under {acl}"
            ))
        };
        match self.open_list(&list, none).await? {
            Got::Yes((ck, _, _)) => Ok(ck.seal(&plain, &path_aad(self.person(), &root, acl))),
            Got::Want(want) => Err(refusal::not_held(&want)),
        }
    }

    /// Where each of the valid versions `of` lies, in their order. Each list version is opened
    /// once for all of them.
    pub async fn open_path(&self, of: &[VersionName]) -> Vec<Result<Placed, Refused>> {
        let mut keys: HashMap<Name, Result<Key, Refused>> = HashMap::new();
        let mut out = Vec::with_capacity(of.len());
        for v in of {
            out.push(self.path_in(v, &mut keys).await);
        }
        out
    }

    async fn path_in(
        &self,
        v: &VersionName,
        keys: &mut HashMap<Name, Result<Key, Refused>>,
    ) -> Result<Placed, Refused> {
        match self.policy.judge(v).await {
            Verdict::Valid => {}
            Verdict::Unproven { want, .. } => return Ok(Placed::Unproven { want }),
            Verdict::Refused(e) => return Err(e),
        }
        let Some(env) = self.envelope_of(v.name())? else {
            let want = vec![v.name().clone()];
            return Ok(Placed::Unproven { want });
        };
        let (Some(acl), Some(sealed)) = (env.acl, env.path) else {
            return Ok(Placed::Nowhere);
        };
        if !keys.contains_key(&acl) {
            let key = self.key_under(&acl).await;
            keys.insert(acl.clone(), key);
        }
        match &keys[&acl] {
            Err(e) => Err(e.clone()),
            Ok(Key::Want(want)) => Ok(Placed::Unproven { want: want.clone() }),
            Ok(Key::Open(ck)) => ck
                .open(&sealed, &path_aad(&v.writer(), &v.root(), &acl))
                .map_err(|e| refusal::seal_tampered(e.why))
                .and_then(unpad_path)
                .map(Placed::At),
        }
    }

    /// The content key of the list version `acl`, or what to fetch for it.
    async fn key_under(&self, acl: &Name) -> Result<Key, Refused> {
        let list = ListName::parse(acl)?;
        let value = match self.list_value(&list).await? {
            Got::Yes(x) => x,
            Got::Want(want) => return Ok(Key::Want(want)),
        };
        Ok(match self.open_own(&list, &value).await? {
            (Some(Got::Yes(ck)), _) => Key::Open(ck),
            (Some(Got::Want(want)), _) => Key::Want(want),
            (None, tags) => Key::Want(tags.iter().map(|t| list.key_prefix(t)).collect()),
        })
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
        let ck = match self.key_under(&acl).await? {
            Key::Open(ck) => ck,
            Key::Want(want) => return Ok(Opened::Unproven { want }),
        };
        let plain = ck
            .open(&ct, &value_aad(&v.writer(), &v.root(), &acl))
            .map_err(|e| refusal::seal_tampered(e.why))?;
        Ok(Opened::Value(Bytes::from(plain)))
    }
}
