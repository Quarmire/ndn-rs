//! What this device gives others (`docs/specs/notice.md`, Serving): its own notices once
//! announced, and held copies of the collections it has announced in. For anything else it is
//! silent, so asking a device that only reads tells nothing.

use std::collections::HashSet;

use bytes::Bytes;
use ndn_object::{HeldAsk, VersionName, held_answer, held_ask};
use ndn_packet::{Interest, Name, NameComponent, tlv_type};
use ndn_policy::PolicyId;
use ndn_refusal::Refused;
use ndn_security::Certificate;
use ndn_security::cert_name::{is_cert_name, is_key_name, key_name_of};
use ndn_security::trust_context::TRUST_CONTEXT_KEYWORD;

use crate::wire::Notice;
use crate::{Inner, Notices};

/// `name` without the implicit digest it may end in.
fn bare(name: &Name) -> Name {
    match name.components().split_last() {
        Some((last, rest)) if last.typ == tlv_type::IMPLICIT_SHA256 => {
            Name::from_components(rest.iter().cloned())
        }
        _ => name.clone(),
    }
}

fn keyword(c: &NameComponent, word: &[u8]) -> bool {
    c.typ == tlv_type::KEYWORD && c.value.as_ref() == word
}

impl Notices {
    /// The answer to an Interest under this device's `32=ntc` or `32=held`, if it gives one:
    /// an own notice announced already, or a held copy. A hold proof's ask shares the second
    /// prefix (`ndn_object::held_ask` tells them apart) and is `ndn-access`'s.
    pub fn answer(&self, ask: &Interest) -> Option<Bytes> {
        let i = &self.inner;
        if let Some(HeldAsk::Copy { name, .. }) = held_ask(&i.device, ask) {
            return (i.gives(&name)).then(|| held_answer(i.objects.store(), ask))?;
        }
        if !i.gives_own(&bare(&ask.name)) {
            return None;
        }
        i.objects.store().fetch(&ask.name).ok().flatten()
    }
}

impl Inner {
    /// Whether `name` is an own notice announced already.
    fn gives_own(&self, name: &Name) -> bool {
        let Ok((device, gid, seq)) = Notice::parse_name(name) else {
            return false;
        };
        let st = self.st.lock();
        device == self.device
            && (st.groups.values()).any(|g| g.gid == gid && seq <= g.publish.announced)
    }

    /// Whether a held copy of `asked` is given: a notice, a version, a piece of one, or a
    /// signer's certificate or trust context, of a collection this device has announced in.
    fn gives(&self, asked: &Name) -> bool {
        let name = bare(asked);
        let told: Vec<PolicyId> = {
            let st = self.st.lock();
            if let Ok((device, gid, seq)) = Notice::parse_name(&name) {
                return (st.groups.values()).any(|g| {
                    g.gid == gid
                        && g.publish.announced > 0
                        && (device != self.device || seq <= g.publish.announced)
                });
            }
            (st.groups.values())
                .filter(|g| g.publish.announced > 0)
                .map(|g| g.p.clone())
                .collect()
        };
        let c = name.components();
        // `<object prefix>/32=piece/…`.
        if let Some(at) = c.iter().position(|x| keyword(x, b"piece")) {
            let prefix = Name::from_components(c[..at].iter().cloned());
            let Some(kw) = c[..at].iter().position(|x| x.typ == tlv_type::KEYWORD) else {
                return false;
            };
            let oid = Name::from_components(c[kw + 1..at].iter().cloned());
            return told.iter().any(|p| {
                (self.policy.versions(p, Some(&oid)).iter())
                    .any(|(v, _)| v.object_prefix() == prefix)
            });
        }
        if let Ok(v) = VersionName::parse(name.clone()) {
            return told
                .iter()
                .any(|p| (self.policy.versions(p, Some(&v.pid())).iter()).any(|(x, _)| *x == v));
        }
        let context = c.iter().position(|x| keyword(x, TRUST_CONTEXT_KEYWORD));
        if context.is_none() && !is_key_name(&name) && !is_cert_name(&name) {
            return false;
        }
        told.iter().any(|p| {
            self.signers(p)
                .iter()
                .any(|w| name.has_prefix(w) && context.is_none_or(|at| at == w.len()))
        })
    }

    /// The persons who signed a version of `p` held here, removed ones included.
    fn signers(&self, p: &PolicyId) -> HashSet<Name> {
        let now = *self.objects.store().admissions().borrow();
        if let Some(g) = self.st.lock().groups.get(p)
            && let Some((at, s)) = &g.signers
            && *at == now
        {
            return s.clone();
        }
        let of: HashSet<Name> = (self.policy.versions(p, None).into_iter())
            .map(|(_, s)| s.person)
            .collect();
        if let Some(g) = self.st.lock().groups.get_mut(p) {
            g.signers = Some((now, of.clone()));
        }
        of
    }

    /// Keep for others what they need to check what `key` signed: its genuine certificates held
    /// here, however they came, their issuers' and the person's trust context.
    pub(crate) fn keep_signer(&self, key: &Name) {
        let cache = self.validator.cert_cache();
        let mut next = cache.all(&key_name_of(key));
        while let Some(c) = next.pop() {
            if self.kept.lock().contains(&*c.name) || !self.validator.is_genuine(&c) {
                continue;
            }
            self.keep_for_others(&c);
            if let Some(i) = &c.issuer {
                next.extend(cache.all(&key_name_of(i)));
            }
        }
    }

    /// Keep the genuine certificate `c` and its person's trust context for others. Whether it is
    /// new here.
    pub(crate) fn keep_for_others(&self, c: &Certificate) -> bool {
        if !self.kept.lock().insert((*c.name).clone()) {
            return false;
        }
        if let Err(e) = self.keep(c) {
            tracing::warn!(name = %c.name, why = %e.why, "not kept for others");
        }
        if let Some(x) = self.validator.keyring().held_for(&c.name) {
            self.keep_context(x.namespace());
        }
        true
    }

    /// Keep the versions of `person`'s trust context held for others.
    fn keep_context(&self, person: &Name) {
        for w in self.contexts.held(person) {
            if let Err(e) = self.objects.store().insert(w) {
                tracing::warn!(%person, why = %e.why, "a trust context is not kept for others");
            }
        }
    }

    /// Trust contexts moved: keep the new versions of those given to others.
    pub(crate) fn keep_contexts(&self) {
        let of: HashSet<Name> = (self.kept.lock().iter())
            .filter_map(|c| self.validator.keyring().held_for(c))
            .map(|x| x.namespace().clone())
            .collect();
        for person in of {
            self.keep_context(&person);
        }
    }

    /// Put `cert` where held copies are given from.
    pub(crate) fn keep(&self, cert: &Certificate) -> Result<(), Refused> {
        if let Some(w) = cert.data_wire() {
            self.objects.store().insert(w)?;
        }
        Ok(())
    }

    /// Keep this device's certificates and their issuers', for others to have from it.
    pub(crate) fn keep_own_certificates(&self) -> Result<(), Refused> {
        let cache = self.validator.cert_cache();
        let mut next = cache.all(&self.me.key);
        let mut seen: HashSet<Name> = HashSet::new();
        while let Some(c) = next.pop() {
            if seen.insert((*c.name).clone()) {
                self.keep(&c)?;
                if let Some(i) = &c.issuer {
                    next.extend(cache.all(i));
                }
            }
        }
        Ok(())
    }

    /// Give the validator the certificates kept here of whoever signed a held version, and
    /// their issuers': unverified, as any copy.
    pub(crate) fn load_certificates(&self) -> Result<(), Refused> {
        let mut next: Vec<Name> = (self.policy.policies().iter())
            .flat_map(|p| self.policy.versions(p, None))
            .map(|(_, s)| s.key)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let mut seen: HashSet<Name> = next.iter().cloned().collect();
        let store = self.objects.store();
        while let Some(key) = next.pop() {
            for full in store.held(&key) {
                let Some(wire) = store.fetch(&full)? else {
                    continue;
                };
                let Some(c) = (ndn_packet::Data::decode(wire).ok())
                    .and_then(|d| Certificate::decode(&d).ok())
                else {
                    continue;
                };
                if let Some(i) = &c.issuer
                    && seen.insert((**i).clone())
                {
                    next.push((**i).clone());
                }
                self.validator.cert_cache().insert_unverified(c);
            }
        }
        Ok(())
    }
}
