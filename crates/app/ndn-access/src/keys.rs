//! A reader person's current KeyRole-3 key ([`PersonKeys`]) and the one implementation over
//! the validator's held contexts ([`ValidatorPersonKeys`]).

use std::sync::Arc;

use bytes::Bytes;
use ndn_object::Objects;
use ndn_packet::{Data, Name, NameComponent};
use ndn_refusal::Refused;
use ndn_security::trust_context::TRUST_CONTEXT_KEYWORD;
use ndn_security::{PersonEncKey, SignedTrustContext, Validator};
use ndn_signer::BoxFuture;

use crate::wire::From;

/// A reader of a list: a person namespace and what the owner offers them (`A_FROM`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Reader {
    pub person: Name,
    pub from: From,
}

/// What [`PersonKeys::current`] came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyAnswer {
    Key(PersonEncKey),
    /// Fetch these (the person's context, or the listed key's certificate) and ask again.
    Unproven(Vec<Name>),
    Refused(Refused),
}

/// A person's current KeyRole-3 key, and the newest context held for them.
pub trait PersonKeys: Send + Sync {
    /// The key the newest held context of `person` lists, resolved (`ndn_security::resolve`).
    fn current<'a>(&'a self, person: &'a Name) -> BoxFuture<'a, KeyAnswer>;
    /// The newest context held for `person`, used as held (no refresh): staleness (L7) is a
    /// Name comparison against its revocations; `None` is first contact (V1 waits once).
    fn held(&self, person: &Name) -> Option<Arc<SignedTrustContext>>;
}

/// The Names that adopt `ns`'s trust context by name: its genesis and the metadata naming its
/// newest version (as `Policy::judge` wants a writer's).
pub(crate) fn context_want(ns: &Name) -> Vec<Name> {
    let kw = |k: &'static [u8]| NameComponent::keyword(Bytes::from_static(k));
    let ctx = ns.clone().append_component(kw(TRUST_CONTEXT_KEYWORD));
    vec![
        ctx.clone().append_component(NameComponent::version(1)),
        ctx.append_component(kw(b"metadata")),
    ]
}

/// [`PersonKeys`] over the newest context the validator holds for a person and the code-3
/// certificates held in the `Objects`' store; it never fetches (a missing context or
/// certificate is `Unproven`). A non-canonical or low-order key is `FixRequest` 14.
pub struct ValidatorPersonKeys {
    validator: Arc<Validator>,
    objects: Arc<Objects>,
    clock: fn() -> u64,
}

impl std::fmt::Debug for ValidatorPersonKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidatorPersonKeys")
            .finish_non_exhaustive()
    }
}

impl ValidatorPersonKeys {
    /// `clock` gives ms since the Unix epoch.
    pub fn new(validator: Arc<Validator>, objects: Arc<Objects>, clock: fn() -> u64) -> Self {
        ValidatorPersonKeys {
            validator,
            objects,
            clock,
        }
    }

    fn context(&self, person: &Name) -> Option<Arc<SignedTrustContext>> {
        self.validator.keyring().held(person)
    }

    /// The held certificates `<key>/NDNCERT/v=<N>` of `key`, newest first.
    fn certs(&self, key: &Name) -> Vec<Data> {
        let store = self.objects.store();
        let mut names: Vec<Name> = store
            .held(key)
            .into_iter()
            .filter(|n| n.len() == key.len() + 2 || n.len() == key.len() + 3)
            .collect();
        names.sort_unstable_by(|a, b| b.cmp(a));
        names
            .into_iter()
            .filter_map(|n| Data::decode(store.fetch(&n).ok()??).ok())
            .collect()
    }
}

impl PersonKeys for ValidatorPersonKeys {
    fn current<'a>(&'a self, person: &'a Name) -> BoxFuture<'a, KeyAnswer> {
        Box::pin(async move {
            let Some(ctx) = self.context(person) else {
                return KeyAnswer::Unproven(context_want(person));
            };
            let listing = match ctx.person_enc_listing() {
                Ok(l) => l,
                Err(e) => return KeyAnswer::Refused(e),
            };
            // Newest first, the first `resolve` accepts: a planted newer copy that fails
            // does not hide the real certificate.
            let mut first_err = None;
            for cert in self.certs(&listing.key) {
                match ndn_security::resolve(&ctx, &cert, &self.validator, (self.clock)()).await {
                    // `reader_tag_for` refuses a non-canonical or low-order key (FixRequest
                    // 14), the one point test every tag and wrap passes through.
                    Ok(k) => {
                        return match ndn_security::reader_tag_for(&[1; 32], &k.public) {
                            Ok(_) => KeyAnswer::Key(k),
                            Err(e) => KeyAnswer::Refused(e),
                        };
                    }
                    Err(e) => {
                        first_err.get_or_insert(e);
                    }
                }
            }
            match first_err {
                Some(e) => KeyAnswer::Refused(e),
                None => KeyAnswer::Unproven(vec![listing.key]),
            }
        })
    }

    fn held(&self, person: &Name) -> Option<Arc<SignedTrustContext>> {
        self.context(person)
    }
}
