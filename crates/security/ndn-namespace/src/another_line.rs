//! A person known here who shows another root key, by a code the person at this
//! device typed (`docs/specs/trust-context.md` §5.2): what that device's link alone
//! has of their trust contexts ([`look`]), and taking it in the place of what is
//! known here once the person said so ([`take`]). Never for a link nobody typed a
//! code for: strangers could nag.

use std::sync::Arc;

use bytes::Bytes;
use ndn_cert::report::{AdoptedContextInfo, ContextChange, MembershipRelation, TrustRefusal, code};
use ndn_cert::{AdoptError, AnchorLink, ContextRefresh};
use ndn_packet::{Data, Name};
use ndn_security::self_certifying::self_certifying_digest;
use ndn_security::{Keyring, SignedTrustContext, anchor_fingerprint, context_namespace_of};
use ndn_transport::FaceId;

use crate::Participant;
use crate::keep::{
    Dropped, adopt_introduced_alone, adopt_refusal, clear_marks, clear_marks_of, drop_namespace,
    keep_update,
};

/// What a link has as the last trust context of a namespace held here.
#[derive(Debug)]
pub enum Look {
    /// It is the one held now: it was, or it followed and was taken.
    Held { version: u64, anchor: [u8; 32] },
    /// One this device had before the one held: the other is behind.
    Older { version: u64, anchor: [u8; 32] },
    /// It follows from the one held, and wasn't taken: only [`shown`] says so.
    Follows { version: u64, anchor: [u8; 32] },
    /// It doesn't follow; nothing was taken.
    Another(Box<AnotherLine>),
}

/// A line of a namespace's trust contexts that doesn't follow from the one held.
#[derive(Debug)]
pub struct AnotherLine {
    pub namespace: Name,
    /// The fingerprint of the key that signed the version held here.
    pub known: [u8; 32],
    /// The same of the last version of this line.
    pub offered: [u8; 32],
    pub version: u64,
    /// By the signatures alone it follows from a version kept here. Else nothing ties
    /// the two together: another person of that name, or, if
    /// [`names_its_key`](Self::names_its_key), a copy somebody else made.
    pub tied: bool,
    /// The name proves the first key.
    pub names_its_key: bool,
    held: u64,
    newest: Data,
    lineage: Vec<Bytes>,
}

fn signed_by(data: &Data) -> Option<[u8; 32]> {
    let (_, signer) = ndn_cert::open_signed_context(data).ok()?;
    Some(anchor_fingerprint(&signer))
}

/// Ask the link `link` alone for `namespace`, held here: what follows is taken and kept
/// as a refresh does, and what doesn't is told. Refused when the link gives none.
pub async fn look(p: &Participant, namespace: &Name, link: FaceId) -> Result<Look, TrustRefusal> {
    let _first = p.turns.first().await;
    let own = p.publisher().map(|publisher| publisher.face());
    let (engine, keyring) = (p.engine(), p.keyring());
    let (mut held, mut kept) = here(p, namespace)?;
    let line = ndn_identity::read_line_over_link(engine, own, link, &held, &kept);
    let line = line.await.map_err(|e| no_line(namespace, e))?;
    if line.follows {
        let asked =
            ndn_identity::refresh_context_over_link(engine, keyring, namespace, own, link).await;
        match asked {
            Ok(ContextRefresh::Updated(update)) => {
                keep_update(p, &update, ContextChange::Refresh)?;
            }
            Ok(_) => {}
            // A witness knows better, or the link ended.
            Err(e) => {
                tracing::debug!(target: "security", %namespace, error = %e, "what a code's link has isn't taken")
            }
        }
        (held, kept) = here(p, namespace)?;
    }
    judge(&held, &kept, line)
}

/// [`look`] at a line that came another way, as in the record of a pairing code: its
/// `newest` version and `lineage`, the ones before it, oldest first. Asks nobody and takes
/// nothing.
pub async fn shown(p: &Participant, newest: Data, lineage: &[Bytes]) -> Result<Look, TrustRefusal> {
    let namespace = context_namespace_of(&newest.name).ok_or_else(|| {
        TrustRefusal::new(
            code::UPDATE_INVALID,
            format!("{} is no trust context", newest.name),
        )
    })?;
    let (held, kept) = here(p, &namespace)?;
    let again = Data::decode(newest.raw().clone()).expect("decoded before");
    let given = lineage.iter().filter_map(|w| Data::decode(w.clone()).ok());
    let mut given = Given(
        given
            .chain([again])
            .filter_map(|d| Some((d.name.components().last()?.as_version()?, d)))
            .collect(),
    );
    let line = ndn_cert::judge_line(&held, &kept, newest, &mut given).await;
    let line = line.map_err(|e| no_line(&namespace, e))?;
    if line.follows {
        return Ok(Look::Follows {
            version: line.newest.context.version(),
            anchor: anchor_fingerprint(&line.newest.signer),
        });
    }
    judge(&held, &kept, line)
}

/// The versions somebody gave at once.
struct Given(std::collections::BTreeMap<u64, Data>);

impl ndn_cert::VersionSource for Given {
    async fn fetch(
        &mut self,
        at: u64,
        _: &SignedTrustContext,
    ) -> Result<Data, ndn_cert::Unfetched> {
        match self.0.range(at..).next() {
            Some((v, data)) if *v == at => {
                Ok(Data::decode(data.raw().clone()).expect("decoded before"))
            }
            next => Err(ndn_cert::Unfetched::MissingUntil {
                next: next.map_or(u64::MAX, |(v, _)| *v),
                reason: "it wasn't given".into(),
            }),
        }
    }
}

fn no_line(namespace: &Name, e: ndn_cert::FetchContextError) -> TrustRefusal {
    TrustRefusal::new(code::CONTEXT_UNREACHABLE, e.to_string())
        .with("namespace", namespace)
        .with("error", e)
}

/// What is held of `namespace`, and the versions kept up to that one, oldest first.
type Here = (Arc<SignedTrustContext>, Vec<(SignedTrustContext, Data)>);

fn here(p: &Participant, namespace: &Name) -> Result<Here, TrustRefusal> {
    let not_held = || {
        TrustRefusal::new(
            code::CONTEXT_NOT_HELD,
            format!("{namespace} is not held here"),
        )
        .with("namespace", namespace)
    };
    let held = p.keyring().held(namespace).ok_or_else(not_held)?;
    let stored = p.store().stored_versions(namespace).unwrap_or_default();
    let mut kept: Vec<_> = (stored.into_iter())
        .filter_map(|stored| stored.read.ok())
        .filter(|(ctx, _)| ctx.version() <= held.version())
        .collect();
    kept.sort_by_key(|(ctx, _)| ctx.version());
    Ok((held, kept))
}

fn judge(
    held: &Arc<SignedTrustContext>,
    kept: &[(SignedTrustContext, Data)],
    line: ndn_cert::OfferedLine,
) -> Result<Look, TrustRefusal> {
    let namespace = held.namespace();
    let (version, anchor) = (
        line.newest.context.version(),
        anchor_fingerprint(&line.newest.signer),
    );
    let same = |(_, data): &&(_, Data)| data.raw() == line.newest.data.raw();
    if line.newest.context.encode_content() == held.encode_content() && version == held.version() {
        return Ok(Look::Held { version, anchor });
    }
    if kept.iter().any(|k| same(&k)) {
        return Ok(Look::Older { version, anchor });
    }
    let known = (kept.iter().rev())
        .find(|(ctx, _)| ctx.version() == held.version())
        .and_then(|(_, data)| signed_by(data))
        .or_else(|| {
            let anchor = held.anchors().iter().next()?;
            Some(anchor_fingerprint(anchor.value()))
        })
        .ok_or_else(|| {
            TrustRefusal::new(
                code::CONTEXT_NOT_HELD,
                format!("what is held of {namespace} has no root"),
            )
        })?;
    Ok(Look::Another(Box::new(AnotherLine {
        namespace: namespace.clone(),
        known,
        offered: anchor,
        version,
        tied: line.tied,
        names_its_key: matches!(self_certifying_digest(namespace), Ok(Some(_))),
        held: held.version(),
        newest: line.newest.data,
        lineage: line.lineage,
    })))
}

/// The person typed a code of a device of the namespace of `link`, which what is held here
/// certifies. If it shows exactly what is held, that is the line they mean: that somebody
/// served another ([`ndn_cert::OfflineMark::contested`]) is over, and one served from now on
/// is told anew.
pub async fn settle(p: &Participant, link: &AnchorLink) {
    let _one_change = p.context_change.lock().await;
    let namespace = &link.namespace;
    let shown = (link.context_data.as_ref()).and_then(|d| ndn_cert::open_signed_context(d).ok());
    let same = |held: Arc<SignedTrustContext>| {
        shown.is_some_and(|(ctx, _)| {
            ctx.version() == held.version() && ctx.encode_content() == held.encode_content()
        })
    };
    if p.held_context(namespace).is_some_and(same) {
        clear_marks(p, namespace, |mark| mark.contested);
        p.lines.forgotten(namespace);
    }
}

/// The versions that lead to the newest of `line`. More than an introduction may carry: only those that must be there
/// ([`ndn_cert::shortest_lineage`]).
fn within_bounds(line: &AnotherLine) -> Result<Vec<Bytes>, TrustRefusal> {
    use ndn_security::self_certifying::{LINEAGE_OCTETS_MAX, LINEAGE_VERSIONS_MAX};
    let octets: usize = line.lineage.iter().map(Bytes::len).sum();
    if line.lineage.len() <= LINEAGE_VERSIONS_MAX && octets <= LINEAGE_OCTETS_MAX {
        return Ok(line.lineage.clone());
    }
    let all = line.lineage.iter().chain([line.newest.raw()]);
    let all = all
        .map(|w| Data::decode(w.clone()))
        .collect::<Result<Vec<_>, _>>();
    let all = all.map_err(|e| adopt_refusal(&AdoptError::BadData(e.to_string())))?;
    let short = ndn_cert::shortest_lineage(&all);
    Ok(short.iter().map(|d| d.raw().clone()).collect())
}

/// The person said that `line` is theirs who is known here: take exactly this line in the
/// place of what is held and of every version kept. Its history starts there. Refused,
/// changing nothing, if this device came to hold another version since it was looked at,
/// or holds the root key, or can't keep it. Whatever interrupts it, one of the two lines is
/// there at the next start: without its own person's a device can't open its identity, and
/// without another's the next line of that name would be taken with no question.
pub async fn take(p: &Participant, line: AnotherLine) -> Result<AdoptedContextInfo, TrustRefusal> {
    let _first = p.turns.first().await;
    let _one_change = p.context_change.lock().await;
    let namespace = &line.namespace;
    let lineage = within_bounds(&line)?;
    debug_assert_eq!(
        context_namespace_of(&line.newest.name).as_ref(),
        Some(namespace)
    );
    let link = AnchorLink {
        namespace: namespace.clone(),
        expected_fingerprint: line.offered,
        min_version: Some(line.version),
        context_data: Some(line.newest),
    };
    if let Some(held) = p.held_context(namespace) {
        if held.version() != line.held {
            return Err(TrustRefusal::new(
                code::CONTEXT_CHANGED_MEANWHILE,
                format!(
                    "{namespace} moved on here from v{} to v{} while the question stood; nothing \
                     was changed. Use the code again",
                    line.held,
                    held.version()
                ),
            )
            .with("namespace", namespace));
        }
        if crate::membership::relation_now(p, &held) == MembershipRelation::Owner {
            return Err(TrustRefusal::new(
                code::FORGET_OWN_NAMESPACE,
                format!("this device holds the root key of {namespace}; nothing was changed"),
            )
            .with("namespace", namespace));
        }
        // Before anything goes.
        let given = lineage.iter().map(|w| Data::decode(w.clone()));
        let mut given = given
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| adopt_refusal(&AdoptError::BadData(e.to_string())))?;
        let alone = Keyring::new();
        ndn_cert::adopt_introduced(&alone, &link, &given, |_| Ok(()))
            .await
            .map_err(|e| adopt_refusal(&e))?;
        given.extend(
            (link.context_data.iter())
                .map(|d| Data::decode(d.raw().clone()).expect("decoded before")),
        );
        let left = p.store().replace(namespace, &given).map_err(|e| {
            TrustRefusal::new(
                code::CONTEXT_NOT_STORED,
                format!(
                    "the trust context of {namespace} can't be kept ({e}); nothing was changed"
                ),
            )
            .with("namespace", namespace)
            .with("error", e)
            .with("location", p.store().location())
        })?;
        if let Some(left) = left {
            tracing::error!(target: "security", %namespace, error = %left, "another line is kept, and is put in its place at the next start");
        }
        drop_namespace(p, namespace, Dropped::Replaced)?;
        // It is on the disk, and was checked: this run goes by it too.
        if let Some(ctx) = alone.held(namespace) {
            p.keyring().hold(ctx);
        }
    }
    let taken = adopt_introduced_alone(p, &link, &lineage).await;
    // The person said which line it is: that isn't asked of the network once more, where
    // somebody may serve the other one.
    clear_marks_of(p, namespace);
    taken
}
