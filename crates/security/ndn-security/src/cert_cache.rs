use crate::TrustError;
use crate::validator::now_ns;
use bytes::Bytes;
use dashmap::{DashMap, DashSet};
use ndn_packet::meta_info::ContentType;
use ndn_packet::tlv_type;
use ndn_packet::{Data, Name, SignatureType};
use ndn_tlv::TlvReader;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct Certificate {
    pub name: Arc<Name>,
    pub public_key: Bytes,
    pub valid_from: u64,
    pub valid_until: u64,
    pub issuer: Option<Arc<Name>>,
    pub signed_region: Option<Bytes>,
    pub sig_value: Option<Bytes>,
    /// Signature algorithm used by the issuer; the chain validator uses
    /// this to dispatch the right [`Verifier`](crate::Verifier) at the
    /// next chain level.
    pub sig_type: SignatureType,
}

impl Certificate {
    /// Decode a certificate from a Data packet per NDN Certificate Format v2.
    ///
    /// Only Data of ContentType KEY is a certificate
    /// ([`TrustError::NotACertificate`]), as for ndn-cxx, ndnd and NDNts: a
    /// key that signs ordinary Data for others must not certify by it,
    /// whatever its name and Content.
    ///
    /// `Content` body is the DER SubjectPublicKeyInfo; for Ed25519 we unwrap
    /// the 32-byte key, other algorithms get SPKI bytes through unchanged.
    /// `ValidityPeriod` lives inside `SignatureInfo` and carries 15-byte
    /// ASCII `YYYYMMDDTHHMMSS` `NotBefore` / `NotAfter` strings.
    pub fn decode(data: &Data) -> Result<Self, TrustError> {
        let content_type = data
            .meta_info()
            .map_or(ContentType::Blob, |m| m.content_type);
        if content_type != ContentType::Key {
            return Err(TrustError::NotACertificate {
                name: data.name.to_string(),
                content_type: content_type.code(),
            });
        }
        let content = data.content().ok_or(TrustError::InvalidKey)?;

        let public_key: Bytes = match crate::spki::unwrap_ed25519(content) {
            Some(key) => Bytes::copy_from_slice(&key),
            None if !content.is_empty() => content.clone(),
            None => return Err(TrustError::InvalidKey),
        };

        let (valid_from, valid_until) = decode_validity_period(data.signed_region());

        let issuer = data.sig_info().and_then(|si| si.key_locator_name());
        let sig_type = data
            .sig_info()
            .map(|si| si.sig_type)
            .unwrap_or(SignatureType::SignatureEd25519);

        let signed_region = Some(Bytes::copy_from_slice(data.signed_region()));
        let sig_value = Some(Bytes::copy_from_slice(data.sig_value()));

        Ok(Certificate {
            name: Arc::clone(&data.name),
            public_key,
            valid_from,
            valid_until,
            issuer,
            signed_region,
            sig_value,
            sig_type,
        })
    }

    pub fn is_valid_at(&self, now_ns: u64) -> bool {
        now_ns >= self.valid_from && now_ns <= self.valid_until
    }

    pub fn is_valid_now(&self) -> bool {
        self.is_valid_at(now_ns())
    }

    /// The key this certificate certifies: its name without the
    /// `<issuer-id>/<version>` tail ([`crate::cert_name::key_name_of`]); a
    /// legacy key-named certificate is its own key name.
    pub fn key_name(&self) -> Name {
        crate::cert_name::key_name_of(&self.name)
    }

    /// The certificate as its signed Data wire, rebuilt from the retained
    /// signed region and signature value. `None` for a certificate that
    /// carries neither (an unsigned test fixture).
    pub fn data_wire(&self) -> Option<Bytes> {
        let (signed_region, sig_value) = (self.signed_region.as_ref()?, self.sig_value.as_ref()?);
        let mut w = ndn_tlv::TlvWriter::new();
        w.write_nested(tlv_type::DATA, |w| {
            w.write_raw(signed_region);
            w.write_tlv(tlv_type::SIGNATURE_VALUE, sig_value);
        });
        Some(w.finish())
    }

    /// Whether `self` should be preferred over `other` among certificates of
    /// one key: issued later (`valid_from`), then the greater name (the
    /// later version).
    fn is_newer_than(&self, other: &Certificate) -> bool {
        (self.valid_from, self.name.as_ref()) > (other.valid_from, other.name.as_ref())
    }

    /// `self` with an Ed25519 key given as SPKI unwrapped to its raw 32
    /// octets, as [`decode`](Self::decode) takes it: one key, one
    /// [`public_key_digest`](crate::public_key_digest), however it came.
    pub(crate) fn normalised(mut self) -> Self {
        if let Some(raw) = crate::spki::unwrap_ed25519(&self.public_key) {
            self.public_key = Bytes::copy_from_slice(&raw);
        }
        self
    }
}

/// How many unverified certificates of one key are held at once: what a
/// walk that finds several of a key has to look at, besides those vouched
/// for, which an issuer in force signed.
pub const UNVERIFIED_PER_KEY: usize = 8;

/// The newest of `certs` valid at `now`, else the newest of all.
fn pick_newest(certs: impl IntoIterator<Item = Certificate>, now: u64) -> Option<Certificate> {
    let mut valid: Option<Certificate> = None;
    let mut any: Option<Certificate> = None;
    for c in certs {
        if c.is_valid_at(now) && valid.as_ref().is_none_or(|v| c.is_newer_than(v)) {
            valid = Some(c.clone());
        }
        if any.as_ref().is_none_or(|a| c.is_newer_than(a)) {
            any = Some(c);
        }
    }
    valid.or(any)
}

/// [`pick_newest`] among `certs` vouched for, else among the unverified
/// ones, with whether the pick is vouched for.
fn newest_by_kind(
    certs: impl Iterator<Item = (Certificate, bool)>,
    now: u64,
) -> Option<(Certificate, bool)> {
    let (vouched, unverified): (Vec<_>, Vec<_>) = certs.partition(|(_, vouched)| *vouched);
    pick_newest(vouched.into_iter().map(|(c, _)| c), now)
        .map(|c| (c, true))
        .or_else(|| pick_newest(unverified.into_iter().map(|(c, _)| c), now).map(|c| (c, false)))
}

/// Parse `(valid_from_ns, valid_until_ns)` from the cert's `ValidityPeriod`
/// sub-TLV. Falls back to `(0, u64::MAX)` when absent or malformed.
fn decode_validity_period(signed_region: &[u8]) -> (u64, u64) {
    let mut reader = TlvReader::new(Bytes::copy_from_slice(signed_region));
    while !reader.is_empty() {
        let Ok((typ, val)) = reader.read_tlv() else {
            break;
        };
        if typ != tlv_type::SIGNATURE_INFO {
            continue;
        }
        let mut si = TlvReader::new(val);
        while !si.is_empty() {
            let Ok((stype, sval)) = si.read_tlv() else {
                break;
            };
            if stype != tlv_type::VALIDITY_PERIOD {
                continue;
            }
            let mut vp = TlvReader::new(sval);
            let mut not_before = 0u64;
            let mut not_after = u64::MAX;
            while !vp.is_empty() {
                let Ok((vtype, vval)) = vp.read_tlv() else {
                    break;
                };
                match vtype {
                    t if t == tlv_type::NOT_BEFORE => {
                        if let Some(ns) = crate::iso8601::parse_iso_basic(&vval) {
                            not_before = ns;
                        }
                    }
                    t if t == tlv_type::NOT_AFTER => {
                        if let Some(ns) = crate::iso8601::parse_iso_basic(&vval) {
                            not_after = ns;
                        }
                    }
                    _ => {}
                }
            }
            return (not_before, not_after);
        }
    }
    (0, u64::MAX)
}

/// In-memory certificate cache, indexed by certificate name, by key name and
/// by SHA-256 of the public key.
///
/// A key may hold several certificates at once (NDN Certificate Format v2:
/// `<key>/<issuer-id>/<version>`, e.g. the certificate a renewal replaced and
/// its successor), so lookups take a *prefix*: [`get`](Self::get) with a key
/// name resolves to that key's newest currently valid certificate, with a
/// full certificate name to that certificate. Legacy key-named certificates
/// (named exactly after their key) are found the same way. A lookup only ever
/// returns certificates of the key `name` names, never another key's
/// certificate that merely lies under `name`.
///
/// Certificates are held in two kinds (trust-context.md §6.5):
///
/// - **vouched for**: inserted by their holder ([`insert`](Self::insert):
///   its own certificates, its anchors, what it provisioned), or admitted
///   by a validator's walk that reached a trust anchor through them;
/// - **unverified**: fetched over the network
///   ([`insert_unverified`](Self::insert_unverified), the
///   [`CertFetcher`](crate::CertFetcher)), which no walk has vouched for
///   yet. A walk takes one when no certificate vouched for answers, and a
///   walk that cannot vouch for it drops it, so a forged copy never outlives
///   the walk that met it. It never displaces a certificate vouched for
///   under its name, and never answers a KeyDigest lookup.
///
/// Neither kind vouches for a packet by itself: every walk ends at the
/// anchors of the context judging the packet.
pub struct CertCache {
    /// Certificates vouched for, by name.
    local: DashMap<Arc<Name>, Certificate>,
    /// Those of them a walk vouched for, not their holder.
    walked: DashSet<Arc<Name>>,
    /// Fetched certificates no walk has vouched for yet, by name.
    unverified: DashMap<Arc<Name>, Certificate>,
    /// Key name → names of its cached certificates, of either kind.
    by_key: DashMap<Name, Vec<Arc<Name>>>,
    /// SHA-256 of a public key → the key names certificates vouched for
    /// certify it under, the last inserted last.
    by_digest: DashMap<[u8; 32], Vec<Name>>,
    /// Cut-manifest packets, by full name: resolved and fetched like
    /// certificates by a durable walk ([`crate::cut_manifest`]).
    manifests: crate::cut_manifest::CutManifests,
    /// The packets of the lists of what stood before ([`crate::stood`]).
    stood: Arc<crate::stood::StoodLists>,
    /// Bumped each time a certificate is vouched for under a name none was
    /// vouched for under before ([`vouched_changes`](Self::vouched_changes)).
    vouched: tokio::sync::watch::Sender<u64>,
    /// Per [`public_key_digest`](crate::public_key_digest): how many times
    /// a certificate of that public key was vouched for, or a vouched one
    /// dropped ([`key_generation`](Self::key_generation)).
    generations: DashMap<[u8; 32], u64>,
    /// How many times any certificate vouched for was dropped, or displaced
    /// under its name by another copy ([`dropped`](Self::dropped)).
    dropped: std::sync::atomic::AtomicU64,
}

impl CertCache {
    pub fn new() -> Self {
        Self {
            local: DashMap::new(),
            walked: DashSet::new(),
            unverified: DashMap::new(),
            by_key: DashMap::new(),
            by_digest: DashMap::new(),
            manifests: crate::cut_manifest::CutManifests::default(),
            stood: Arc::default(),
            vouched: tokio::sync::watch::channel(0).0,
            generations: DashMap::new(),
            dropped: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The cut-manifest packets held beside the certificates (taken by the
    /// [`CertFetcher`](crate::CertFetcher) when a durable walk named one
    /// missing, or inserted by whoever holds them).
    pub fn cut_manifests(&self) -> &crate::cut_manifest::CutManifests {
        &self.manifests
    }

    /// The packets held of the lists of what stood before ([`crate::stood`]).
    pub fn stood(&self) -> &crate::stood::StoodLists {
        &self.stood
    }

    /// An empty cache that shares `other`'s list packets
    /// ([`stood`](Self::stood)), which count under their digests alone, and
    /// how many of them may still be fetched.
    pub fn sharing_stood(other: &CertCache) -> Self {
        Self {
            stood: Arc::clone(&other.stood),
            ..Self::new()
        }
    }

    /// A receiver told each time a certificate is vouched for under a name
    /// none was vouched for under before (a counter): a holder that keeps a
    /// record of the certificates it met reads [`vouched_under`](Self::vouched_under)
    /// again on each change, never on a timer.
    pub fn vouched_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.vouched.subscribe()
    }

    /// The certificate `name` resolves to: among cached certificates of the
    /// key `name` names (a key name, a full certificate name, or a
    /// certificate name without its version) that start with `name`, the
    /// newest one valid now, one vouched for before an unverified one; when
    /// none is valid, the newest one regardless, so a caller can tell an
    /// expired certificate from a missing one. See
    /// [`get_valid`](Self::get_valid) for valid certificates only.
    pub fn get(&self, name: &Arc<Name>) -> Option<Certificate> {
        self.get_any(name).map(|(cert, _)| cert)
    }

    /// As [`get`](Self::get), but only a certificate valid now: `None` when
    /// every cached certificate under `name` has expired (or is not yet
    /// valid), so the caller fetches a current one — e.g. the certificate a
    /// renewal issued in place of an expired one it still caches.
    pub fn get_valid(&self, name: &Name) -> Option<Certificate> {
        self.resolve(name).map(|(cert, _)| cert)
    }

    /// [`get_valid`](Self::get_valid), and whether that certificate is
    /// vouched for (else it is unverified): the newest valid one vouched
    /// for, else the newest valid unverified one.
    pub(crate) fn resolve(&self, name: &Name) -> Option<(Certificate, bool)> {
        let now = now_ns();
        newest_by_kind(self.matching(name).filter(|(c, _)| c.is_valid_at(now)), now)
    }

    /// [`get`](Self::get), and whether that certificate is vouched for.
    pub(crate) fn get_any(&self, name: &Name) -> Option<(Certificate, bool)> {
        self.resolve(name)
            .or_else(|| newest_by_kind(self.matching(name), now_ns()))
    }

    /// Every cached certificate under `name` (see [`get`](Self::get)), of
    /// either kind, in no particular order.
    pub fn all(&self, name: &Name) -> Vec<Certificate> {
        self.matching(name).map(|(c, _)| c).collect()
    }

    /// [`all`](Self::all), split into those vouched for and those unverified.
    pub(crate) fn all_by_kind(&self, name: &Name) -> (Vec<Certificate>, Vec<Certificate>) {
        let (vouched, unverified): (Vec<_>, Vec<_>) =
            self.matching(name).partition(|(_, vouched)| *vouched);
        (
            vouched.into_iter().map(|(c, _)| c).collect(),
            unverified.into_iter().map(|(c, _)| c).collect(),
        )
    }

    /// [`all`](Self::all), each with whether it is vouched for.
    pub(crate) fn all_with_kind(&self, name: &Name) -> Vec<(Certificate, bool)> {
        self.matching(name).collect()
    }

    /// Whether a certificate vouched for is cached under `name` (see [`get`](Self::get)),
    /// whatever its validity period: a lookup in what is held, never a fetch, and never
    /// true for an unverified certificate, which anyone who is asked may have served.
    pub fn holds_vouched(&self, name: &Name) -> bool {
        self.matching(name).any(|(_, vouched)| vouched)
    }

    /// Every certificate vouched for whose name is under `prefix` (a
    /// namespace, an identity), in no particular order: a lookup in what is
    /// held, never a fetch. For a caller that enumerates the keys a
    /// namespace's held certificates name (a recovered root device finding
    /// the devices of the earlier CA).
    pub fn vouched_under(&self, prefix: &Name) -> Vec<Certificate> {
        self.local
            .iter()
            .filter(|e| e.key().has_prefix(prefix))
            .map(|e| e.value().clone())
            .collect()
    }

    /// [`vouched_under`](Self::vouched_under), and those unverified: for a caller to whom it is a
    /// reason for doubt that somebody serves one.
    pub fn all_under(&self, prefix: &Name) -> Vec<Certificate> {
        let mut all = self.vouched_under(prefix);
        let unverified = self.unverified.iter();
        let under = unverified.filter(|e| e.key().has_prefix(prefix));
        all.extend(under.map(|e| e.value().clone()));
        all
    }

    /// The newest certificate vouched for under `name` (see [`get`](Self::get)), one valid now
    /// before an expired one; never an unverified one, which anyone who is asked may have
    /// served: a lookup in what is held, never a fetch. For a caller that reads a certificate's
    /// fields (its issuer) to decide something about a key and has no walk of its own.
    pub fn get_vouched(&self, name: &Name) -> Option<Certificate> {
        pick_newest(
            self.matching(name)
                .filter(|(_, vouched)| *vouched)
                .map(|(c, _)| c),
            now_ns(),
        )
    }

    /// Every certificate vouched for under `name` (see [`get`](Self::get)), valid now or not, in
    /// no particular order: a lookup in what is held, never a fetch. For a caller that follows
    /// a key's issuers by a clock of its own.
    pub fn vouched(&self, name: &Name) -> Vec<Certificate> {
        self.all_by_kind(name).0
    }

    /// The certificates `name` resolves to, each with whether it is vouched
    /// for.
    fn matching(&self, name: &Name) -> impl Iterator<Item = (Certificate, bool)> + '_ {
        let names: Vec<Arc<Name>> = crate::cert_name::key_candidates(name)
            .into_iter()
            .find_map(|key| self.by_key.get(&key).map(|r| r.value().clone()))
            .unwrap_or_default();
        let name = name.clone();
        names
            .into_iter()
            .filter(move |cn| resolves_to(&name, cn))
            .filter_map(|cn| match self.local.get(&cn) {
                Some(r) => Some((r.value().clone(), true)),
                None => self.unverified.get(&cn).map(|r| (r.value().clone(), false)),
            })
    }

    /// Look up a certificate by the SHA-256 of its public key: the newest
    /// valid certificate vouched for of the key holding that public key.
    /// Only matches certs already in the cache — `KeyDigest` cannot drive a
    /// network fetch because the cert's name is not known to the caller —
    /// and never an unverified one, whose public key anyone could have
    /// written under any key name. A public key certified under several key
    /// names (in two namespaces) answers for the last one inserted: a caller
    /// that decides something about the key itself asks for all of them
    /// ([`certificates_of_key`](Self::certificates_of_key)).
    pub fn get_by_key_digest(&self, digest: &[u8]) -> Option<Certificate> {
        let digest: &[u8; 32] = digest.try_into().ok()?;
        let names = self.by_digest.get(digest)?.value().clone();
        let now = now_ns();
        names
            .iter()
            .rev()
            .find_map(|key_name| pick_newest(self.vouched_of(key_name, digest), now))
    }

    /// Every certificate vouched for of the public key whose SHA-256 is
    /// `digest`, under every key name it is certified under, valid now or
    /// not, in no particular order: a lookup in what is held, never a fetch.
    /// For a caller that admits or refuses by the key alone: any one of them
    /// may be the revoked one, which a newer certificate in another namespace
    /// must not hide.
    pub fn certificates_of_key(&self, digest: &[u8; 32]) -> Vec<Certificate> {
        let names = self
            .by_digest
            .get(digest)
            .map(|n| n.value().clone())
            .unwrap_or_default();
        names
            .iter()
            .flat_map(|key_name| self.vouched_of(key_name, digest))
            .collect()
    }

    /// The certificates vouched for of the key `key_name` whose public key has
    /// `digest`: a key name may (rarely) be certified for other public keys
    /// too.
    fn vouched_of<'a>(
        &'a self,
        key_name: &Name,
        digest: &'a [u8; 32],
    ) -> impl Iterator<Item = Certificate> + 'a {
        self.matching(key_name)
            .filter(|(c, vouched)| *vouched && crate::public_key_digest(&c.public_key) == *digest)
            .map(|(c, _)| c)
    }

    /// Hold `cert` as vouched for: its holder inserts it (its own
    /// certificate, an anchor, one it provisioned or checked itself). It
    /// replaces any certificate cached under its name. An Ed25519 key given
    /// as SPKI is held raw ([`Certificate::decode`]'s form).
    pub fn insert(&self, cert: Certificate) {
        use sha2::{Digest, Sha256};
        let cert = cert.normalised();
        let digest: [u8; 32] = Sha256::digest(&cert.public_key).into();
        {
            let key_name = cert.key_name();
            let mut names = self.by_digest.entry(digest).or_default();
            names.retain(|k| *k != key_name);
            names.push(key_name);
        }
        self.index(&cert);
        self.unverified.remove(&cert.name);
        self.walked.remove(&cert.name);
        let local = self.local.insert(Arc::clone(&cert.name), cert.clone());
        let new = local.is_none();
        if let Some(old) = &local {
            self.displaced(old, &cert);
        }
        self.cached(&cert, &digest);
        if new {
            self.vouched.send_modify(|n| *n = n.wrapping_add(1));
        }
    }

    /// Hold `cert`, fetched over the network, as unverified: a walk takes
    /// it while no certificate vouched for answers, admits it once it
    /// reaches a trust anchor through it, and drops it when it cannot vouch
    /// for it. Not taken (`false`) while a certificate vouched for is held
    /// under its name, which a fetched copy never displaces; it replaces an
    /// unverified one. An Ed25519 key given as SPKI is held raw. It moves no
    /// generation ([`key_generation`](Self::key_generation)): anyone who is
    /// asked can serve one, so whoever put it here judges what waits for it.
    /// For the same reason a key has at most [`UNVERIFIED_PER_KEY`] of them:
    /// the one held longest goes.
    pub fn insert_unverified(&self, cert: Certificate) -> bool {
        if self.local.contains_key(&cert.name) {
            return false;
        }
        let cert = cert.normalised();
        self.index(&cert);
        let key = cert.key_name();
        self.unverified.insert(Arc::clone(&cert.name), cert);
        let of_key = self.by_key.get(&key).map(|names| names.clone());
        let mut held = of_key.unwrap_or_default();
        held.retain(|name| self.unverified.contains_key(name));
        for name in &held[..held.len().saturating_sub(UNVERIFIED_PER_KEY)] {
            if let Some((_, oldest)) = self.unverified.remove(name) {
                self.unindex(&oldest, false);
            }
        }
        true
    }

    /// How many times a certificate whose public key has
    /// [`public_key_digest`](crate::public_key_digest) `digest` was vouched
    /// for, or a vouched one dropped, or a certificate on a held issuer chain
    /// above one of that public key was vouched for (it may move which of the
    /// key's certificates a durable walk takes): it never moves for a
    /// certificate of another key that issues nothing held, nor for an
    /// unverified one, whether it comes, is replaced or is dropped.
    pub fn key_generation(&self, digest: &[u8; 32]) -> u64 {
        self.generations.get(digest).map_or(0, |g| *g.value())
    }

    /// After `cert`, whose public key has `digest`, was vouched for: its key
    /// moves, and so does every held certificate's that `cert`'s key issues,
    /// directly or through held certificates, within
    /// [`MAX_CHAIN`](crate::cert_set::MAX_CHAIN) hops — a durable walk ranks
    /// a key's certificates by where their issuer chains lead.
    fn cached(&self, cert: &Certificate, digest: &[u8; 32]) {
        self.moved(digest);
        let mut issuers = vec![cert.key_name()];
        let mut seen = issuers.clone();
        for _ in 0..crate::cert_set::MAX_CHAIN {
            if issuers.is_empty() {
                break;
            }
            let mut subjects = Vec::new();
            for held in self
                .local
                .iter()
                .map(|e| e.value().clone())
                .chain(self.unverified.iter().map(|e| e.value().clone()))
            {
                let issued = held.issuer.as_ref().is_some_and(|i| {
                    let by = crate::cert_name::key_name_of(i);
                    by != held.key_name() && issuers.contains(&by)
                });
                if issued {
                    self.moved(&crate::public_key_digest(&held.public_key));
                    let key = held.key_name();
                    if !seen.contains(&key) {
                        seen.push(key.clone());
                        subjects.push(key);
                    }
                }
            }
            issuers = subjects;
        }
    }

    /// How many times any certificate vouched for was dropped from this cache,
    /// or displaced under its name by another copy: what a chain walked through
    /// it (as an issuer of any key) may rest on. Only ever moves up.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// After a certificate of `digest` was vouched for, or a vouched one
    /// dropped.
    fn moved(&self, digest: &[u8; 32]) {
        *self.generations.entry(*digest).or_default() += 1;
    }

    /// `old`, held under `new`'s name, was replaced by `new`: unless it is the
    /// same copy, it is dropped.
    fn displaced(&self, old: &Certificate, new: &Certificate) {
        if !same_copy(old, new) {
            self.moved(&crate::public_key_digest(&old.public_key));
            self.dropped
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Vouch for `cert`, which a walk just verified up to a trust anchor:
    /// held from now on as vouched for, in place of any unverified copy
    /// under its name. A certificate vouched for under its name already
    /// stays as it is. Unlike one its holder [`insert`](Self::insert)s, it
    /// is unverified again once a context of its namespace is adopted.
    ///
    /// Only for code that has just walked this very certificate to an anchor
    /// under the context governing its name: nothing is checked here. If a
    /// context of its namespace is adopted between that walk and this call,
    /// the certificate stays vouched for, as the adoption found nothing to
    /// take back; so walk it again afterwards, and [`remove`](Self::remove)
    /// it if it fails, or keep adoptions out meanwhile.
    pub fn admit(&self, cert: &Certificate) {
        if self.local.contains_key(&cert.name) {
            return;
        }
        self.insert(cert.clone());
        self.walked.insert(Arc::clone(&cert.name));
    }

    /// The context of `namespace` was just adopted: what walks vouched for
    /// under it before, by the anchors a node holds for names no context
    /// governs, is unverified from now on. What its holder inserted stays.
    pub(crate) fn unvouch_walked(&self, namespace: &Name) {
        let of: Vec<Arc<Name>> = (self.walked.iter())
            .filter(|n| n.has_prefix(namespace))
            .map(|n| Arc::clone(&n))
            .collect();
        for name in of {
            if self.walked.remove(&name).is_some()
                && let Some((_, cert)) = self.local.remove(&name)
            {
                self.unindex(&cert, true);
                self.insert_unverified(cert);
            }
        }
    }

    /// Drop `cert` if a walk vouched for it ([`admit`](Self::admit)) and it is
    /// held as exactly this copy; one its holder inserted stays. Returns
    /// whether it was dropped.
    pub(crate) fn drop_walked(&self, cert: &Certificate) -> bool {
        self.walked.contains(&cert.name) && self.evict(cert)
    }

    /// Drop `cert` if it is held unverified as exactly this copy (the same
    /// signed bytes and signature value): a walk could not vouch for it, or a
    /// caller that handed it over for one judging takes it back (a vouched
    /// certificate is never dropped). Returns whether it was dropped.
    pub fn drop_unverified(&self, cert: &Certificate) -> bool {
        let Some((_, dropped)) = self
            .unverified
            .remove_if(&cert.name, |_, held| same_copy(held, cert))
        else {
            return false;
        };
        self.unindex(&dropped, false);
        true
    }

    /// Evict every certificate under `name` (e.g. once its key is revoked):
    /// with a key name, all certificates of that key; with a certificate
    /// name, that certificate. Returns the newest evicted, if any.
    pub fn remove(&self, name: &Name) -> Option<Certificate> {
        let removed: Vec<Certificate> = self
            .matching(name)
            .filter_map(|(cert, vouched)| {
                let held = if vouched {
                    &self.local
                } else {
                    &self.unverified
                };
                let (_, c) = held.remove(&cert.name)?;
                self.unindex(&c, vouched);
                Some(c)
            })
            .collect();
        pick_newest(removed, now_ns())
    }

    /// Evict `cert` if the cache holds exactly that copy under its name (the
    /// same signed bytes and signature value), of either kind: a copy a
    /// chain walk refused — its signature does not verify under its
    /// issuer's key — is not kept to answer for its key again, while an
    /// honest copy cached under that name since is left alone. Returns
    /// whether it was evicted.
    pub fn evict(&self, cert: &Certificate) -> bool {
        if let Some((_, evicted)) = self
            .local
            .remove_if(&cert.name, |_, held| same_copy(held, cert))
        {
            self.unindex(&evicted, true);
            return true;
        }
        self.drop_unverified(cert)
    }

    /// Index `cert`'s name under its key.
    fn index(&self, cert: &Certificate) {
        let mut names = self.by_key.entry(cert.key_name()).or_default();
        if !names.contains(&cert.name) {
            names.push(Arc::clone(&cert.name));
        }
    }

    /// Drop the indices of `cert`, just removed from `local` (`vouched`) or
    /// from `unverified`.
    fn unindex(&self, cert: &Certificate, vouched: bool) {
        use sha2::{Digest, Sha256};
        let key_name = cert.key_name();
        if !self.local.contains_key(&cert.name) && !self.unverified.contains_key(&cert.name) {
            if let Some(mut names) = self.by_key.get_mut(&key_name) {
                names.retain(|cn| *cn != cert.name);
            }
            self.by_key
                .remove_if(&key_name, |_, names| names.is_empty());
        }
        let digest: [u8; 32] = Sha256::digest(&cert.public_key).into();
        if vouched && self.vouched_of(&key_name, &digest).next().is_none() {
            if let Some(mut names) = self.by_digest.get_mut(&digest) {
                names.retain(|k| *k != key_name);
            }
            self.by_digest
                .remove_if(&digest, |_, names| names.is_empty());
        }
        if vouched {
            self.walked.remove(&cert.name);
            self.moved(&digest);
            self.dropped
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Whether `a` and `b` are the same copy of a certificate: the same signed
/// bytes and signature value.
fn same_copy(a: &Certificate, b: &Certificate) -> bool {
    a.sig_value == b.sig_value && a.signed_region == b.signed_region
}

/// Whether the certificate named `cert` is one `locator` (a KeyLocator: a
/// key name, a certificate name, or one without its version) resolves to: a
/// certificate *of the locator's own key* under that name. A KeyLocator never
/// resolves to another key's certificate — e.g. `/home/bob` to Data someone
/// published under `/home/bob/eve` — so the key a signature is checked with
/// is always the key the hierarchy floor and the schema judged.
pub fn resolves_to(locator: &Name, cert: &Name) -> bool {
    cert.has_prefix(locator)
        && crate::cert_name::key_candidates(locator).contains(&crate::cert_name::key_name_of(cert))
}

impl Default for CertCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ndn_packet::NameComponent;
    use ndn_tlv::TlvWriter;

    fn make_cert_data(pk: &[u8], valid_from: u64, valid_until: u64) -> Bytes {
        let mut signed = TlvWriter::new();

        signed.write_nested(0x07, |w| {
            w.write_tlv(0x08, b"test");
            w.write_tlv(0x08, b"KEY");
            w.write_tlv(0x08, b"k1");
        });

        signed.write_nested(tlv_type::META_INFO, |w| {
            w.write_tlv(tlv_type::CONTENT_TYPE, &[2]); // KEY
        });
        signed.write_tlv(0x15, pk);

        let nb = crate::iso8601::format_iso_basic(valid_from);
        let na = crate::iso8601::format_iso_basic(valid_until);
        signed.write_nested(0x16, |w| {
            w.write_tlv(0x1b, &[5u8]); // SignatureType = Ed25519
            // Ed25519 requires a KeyLocator per NDN Packet Format v0.3;
            // self-locator is the simplest satisfying fixture.
            w.write_nested(tlv_type::KEY_LOCATOR, |w| {
                w.write_nested(0x07, |w| {
                    w.write_tlv(0x08, b"test");
                    w.write_tlv(0x08, b"KEY");
                    w.write_tlv(0x08, b"k1");
                });
            });
            w.write_nested(tlv_type::VALIDITY_PERIOD, |w| {
                w.write_tlv(tlv_type::NOT_BEFORE, &nb);
                w.write_tlv(tlv_type::NOT_AFTER, &na);
            });
        });

        let signed_region = signed.finish();

        // SignatureValue (dummy)
        let mut outer = TlvWriter::new();
        let sig_val = vec![0u8; 64];
        let mut inner = signed_region.to_vec();
        {
            let mut sw = TlvWriter::new();
            sw.write_tlv(0x17, &sig_val);
            inner.extend_from_slice(&sw.finish());
        }
        outer.write_tlv(0x06, &inner);
        outer.finish()
    }

    #[test]
    fn decode_certificate_from_data() {
        // Second-aligned timestamps so ISO-8601 second resolution
        // round-trips losslessly.
        let pk = vec![1u8; 32];
        let valid_from_ns = 1_700_000_000u64 * 1_000_000_000;
        let valid_until_ns = 1_800_000_000u64 * 1_000_000_000;
        let wire = make_cert_data(&pk, valid_from_ns, valid_until_ns);
        let data = Data::decode(wire).unwrap();
        let cert = Certificate::decode(&data).unwrap();

        assert_eq!(cert.public_key.as_ref(), &pk[..]);
        assert_eq!(cert.valid_from, valid_from_ns);
        assert_eq!(cert.valid_until, valid_until_ns);
        assert_eq!(cert.name.components().len(), 3);
    }

    /// A holder is told each time a certificate is vouched for under a name
    /// not vouched for before, never for an unverified one or the same
    /// certificate again.
    #[test]
    fn a_newly_vouched_certificate_is_told() {
        let cache = CertCache::new();
        let mut told = cache.vouched_changes();
        let cert = Certificate::decode(
            &Data::decode(make_cert_data(&[1u8; 32], 0, u64::MAX / 2)).unwrap(),
        )
        .unwrap();
        assert!(cache.insert_unverified(cert.clone()));
        assert!(!told.has_changed().unwrap(), "unverified: not told");
        cache.admit(&cert);
        assert!(told.has_changed().unwrap(), "vouched: told");
        told.mark_unchanged();
        cache.insert(cert);
        assert!(
            !told.has_changed().unwrap(),
            "the same name again: not told"
        );
    }

    #[test]
    fn decode_certificate_no_content_fails() {
        // Data with no Content TLV
        let mut signed = TlvWriter::new();
        signed.write_nested(0x07, |w| {
            w.write_tlv(0x08, b"test");
        });
        signed.write_nested(0x16, |w| {
            w.write_tlv(0x1b, &[5u8]);
            w.write_nested(tlv_type::KEY_LOCATOR, |w| {
                w.write_nested(0x07, |w| {
                    w.write_tlv(0x08, b"test");
                });
            });
        });
        let signed_region = signed.finish();
        let mut inner = signed_region.to_vec();
        {
            let mut sw = TlvWriter::new();
            sw.write_tlv(0x17, &[0u8; 64]);
            inner.extend_from_slice(&sw.finish());
        }
        let mut outer = TlvWriter::new();
        outer.write_tlv(0x06, &inner);
        let wire = outer.finish();

        let data = Data::decode(wire).unwrap();
        assert!(Certificate::decode(&data).is_err());
    }

    #[test]
    fn decode_certificate_empty_key_fails() {
        let wire = make_cert_data(&[], 0, u64::MAX);
        let data = Data::decode(wire).unwrap();
        assert!(Certificate::decode(&data).is_err());
    }

    #[test]
    fn get_by_key_digest_returns_inserted_cert() {
        let pk = vec![7u8; 32];
        let cache = CertCache::new();
        cache.insert(Certificate {
            name: Arc::new(Name::from_components([NameComponent::generic(
                Bytes::from_static(b"k1"),
            )])),
            public_key: Bytes::copy_from_slice(&pk),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        });

        // Digest is SHA-256 of the public key bytes.
        use sha2::{Digest, Sha256};
        let expected = Sha256::digest(&pk);
        let cert = cache
            .get_by_key_digest(expected.as_slice())
            .expect("digest lookup should hit");
        assert_eq!(cert.public_key.as_ref(), &pk[..]);
    }

    #[test]
    fn remove_evicts_both_indices() {
        let pk = vec![9u8; 32];
        let name = Arc::new(Name::from_components([NameComponent::generic(
            Bytes::from_static(b"k9"),
        )]));
        let cache = CertCache::new();
        cache.insert(Certificate {
            name: Arc::clone(&name),
            public_key: Bytes::copy_from_slice(&pk),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        });

        assert!(cache.remove(&name).is_some());
        assert!(cache.get(&name).is_none());
        use sha2::{Digest, Sha256};
        assert!(
            cache
                .get_by_key_digest(Sha256::digest(&pk).as_slice())
                .is_none()
        );
        assert!(cache.remove(&name).is_none(), "second remove finds nothing");
    }

    /// A public key certified in two namespaces: both certificates answer,
    /// whichever came last, and each leaves when it is dropped.
    #[test]
    fn certificates_of_key_answers_for_every_name_of_the_key() {
        let cache = CertCache::new();
        let named = |ns: &str, pk: u8| Certificate {
            name: Arc::new(format!("{ns}/KEY/k/NA/v{pk}").parse().unwrap()),
            public_key: Bytes::from(vec![pk; 32]),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: SignatureType::SignatureEd25519,
        };
        let digest = crate::public_key_digest(&[1; 32]);
        let held = || {
            let mut names: Vec<String> = cache
                .certificates_of_key(&digest)
                .iter()
                .map(|c| c.name.to_string())
                .collect();
            names.sort();
            names
        };
        let (home, work, other) = (named("/home", 1), named("/work", 1), named("/home", 2));
        cache.insert(home.clone());
        cache.insert(work.clone());
        cache.insert(other);
        assert!(cache.insert_unverified(named("/forged", 1)));
        assert_eq!(held(), ["/home/KEY/k/NA/v1", "/work/KEY/k/NA/v1"]);
        assert_eq!(cache.get_by_key_digest(&digest).unwrap().name, work.name);
        cache.insert(home.clone());
        assert_eq!(held(), ["/home/KEY/k/NA/v1", "/work/KEY/k/NA/v1"]);
        assert_eq!(cache.get_by_key_digest(&digest).unwrap().name, home.name);
        cache.remove(&home.name);
        assert_eq!(held(), ["/work/KEY/k/NA/v1"]);
        assert_eq!(cache.get_by_key_digest(&digest).unwrap().name, work.name);
        cache.remove(&work.name);
        assert!(held().is_empty());
        assert!(cache.get_by_key_digest(&digest).is_none());
    }

    #[test]
    fn get_by_key_digest_misses_for_unknown_digest() {
        let cache = CertCache::new();
        cache.insert(Certificate {
            name: Arc::new(Name::from_components([NameComponent::generic(
                Bytes::from_static(b"k1"),
            )])),
            public_key: Bytes::copy_from_slice(&[1u8; 32]),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        });
        let bogus = [0xFFu8; 32];
        assert!(cache.get_by_key_digest(&bogus).is_none());
    }

    #[test]
    fn get_by_key_digest_rejects_wrong_length() {
        let cache = CertCache::new();
        // 31-byte digest cannot be valid SHA-256.
        assert!(cache.get_by_key_digest(&[0u8; 31]).is_none());
        // 33-byte digest cannot be valid SHA-256.
        assert!(cache.get_by_key_digest(&[0u8; 33]).is_none());
    }

    #[test]
    fn is_valid_at_checks_time_range() {
        let cert = Certificate {
            name: Arc::new(Name::from_components([NameComponent::generic(
                Bytes::from_static(b"k"),
            )])),
            public_key: Bytes::from_static(&[1; 32]),
            valid_from: 1000,
            valid_until: 2000,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        };
        assert!(!cert.is_valid_at(999));
        assert!(cert.is_valid_at(1000));
        assert!(cert.is_valid_at(1500));
        assert!(cert.is_valid_at(2000));
        assert!(!cert.is_valid_at(2001));
    }

    fn cert(name: &str, valid_from: u64, valid_until: u64) -> Certificate {
        Certificate {
            name: Arc::new(name.parse().unwrap()),
            public_key: Bytes::from_static(&[4; 32]),
            valid_from,
            valid_until,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        }
    }

    /// A key name resolves to the key's newest valid certificate, a full
    /// certificate name to that certificate, and a legacy key-named
    /// certificate is found by its key name too.
    #[test]
    fn key_name_resolves_to_newest_valid_certificate() {
        let cache = CertCache::new();
        let key: Arc<Name> = Arc::new("/a/KEY/k".parse().unwrap());
        cache.insert(cert("/a/KEY/k", 1, u64::MAX)); // legacy key-named
        cache.insert(cert("/a/KEY/k/NDNCERT/v=2", 2, u64::MAX));
        cache.insert(cert("/a/KEY/k/NDNCERT/v=3", 3, u64::MAX));
        cache.insert(cert("/a/KEY/k/NDNCERT/v=4", 4, 5)); // expired
        cache.insert(cert("/a/KEY/other/NDNCERT/v=9", 9, u64::MAX));

        let got = cache.get(&key).unwrap();
        assert_eq!(got.name.to_string(), "/a/KEY/k/NDNCERT/v=3");
        assert_eq!(cache.get_valid(&key).unwrap().name, got.name);
        let exact: Arc<Name> = Arc::new("/a/KEY/k/NDNCERT/v=2".parse().unwrap());
        assert_eq!(cache.get(&exact).unwrap().name, exact);
        let issuer: Arc<Name> = Arc::new("/a/KEY/k/NDNCERT".parse().unwrap());
        assert_eq!(
            cache.get(&issuer).unwrap().name.to_string(),
            "/a/KEY/k/NDNCERT/v=3"
        );
        assert_eq!(cache.all(&key).len(), 4);

        // An expired certificate alone: `get` still reports it, `get_valid` does not.
        let expired: Arc<Name> = Arc::new("/a/KEY/k/NDNCERT/v=4".parse().unwrap());
        assert!(cache.get(&expired).is_some());
        assert!(cache.get_valid(&expired).is_none());

        // Removing the key evicts every certificate of it, and only those.
        assert!(cache.remove(&key).is_some());
        assert!(cache.get(&key).is_none());
        assert!(
            cache
                .get(&Arc::new("/a/KEY/other".parse().unwrap()))
                .is_some()
        );
    }

    /// A KeyLocator resolves only to certificates of its own key: never to
    /// another key's certificate, nor to other Data, that lies under it.
    #[test]
    fn locator_never_resolves_to_another_keys_certificate() {
        let cache = CertCache::new();
        cache.insert(cert("/home/bob/eve/p", 1, u64::MAX));
        cache.insert(cert("/home/bob/eve/KEY/e/NDNCERT/v=1", 1, u64::MAX));
        cache.insert(cert("/a/KEY/k/extra", 1, u64::MAX));

        for locator in ["/home/bob", "/home", "/home/bob/eve", "/a/KEY/k", "/a/KEY"] {
            let locator: Arc<Name> = Arc::new(locator.parse().unwrap());
            assert!(
                cache.get(&locator).is_none(),
                "{locator} resolved to a foreign certificate"
            );
            assert!(cache.all(&locator).is_empty());
            assert!(!resolves_to(&locator, &"/home/bob/eve/p".parse().unwrap()));
        }
        // Each still answers for its own key.
        let own: Arc<Name> = Arc::new("/home/bob/eve/p".parse().unwrap());
        assert!(cache.get(&own).is_some());
        let eve: Arc<Name> = Arc::new("/home/bob/eve/KEY/e".parse().unwrap());
        assert!(cache.get(&eve).is_some());
    }

    /// A fetched copy never displaces a certificate vouched for under its
    /// name, never answers a KeyDigest lookup, and answers for its key only
    /// while no certificate vouched for does (trust-context.md §6.5).
    #[test]
    fn a_fetched_copy_never_displaces_a_certificate_vouched_for() {
        use sha2::{Digest, Sha256};
        let cache = CertCache::new();
        let honest = cert("/a/KEY/k/self/v=1", 1, u64::MAX);
        cache.insert(honest.clone());
        let mut forged = cert("/a/KEY/k/self/v=1", 1, u64::MAX);
        forged.public_key = Bytes::from_static(&[9; 32]);
        assert!(!cache.insert_unverified(forged.clone()));
        let key: Arc<Name> = Arc::new("/a/KEY/k".parse().unwrap());
        assert_eq!(cache.get(&key).unwrap().public_key, honest.public_key);

        let mut newer = cert("/a/KEY/k/self/v=2", 2, u64::MAX);
        newer.public_key = Bytes::from_static(&[9; 32]);
        assert!(cache.insert_unverified(newer.clone()));
        assert_eq!(
            cache
                .resolve(&key)
                .map(|(c, vouched)| (c.public_key, vouched)),
            Some((honest.public_key.clone(), true)),
            "a newer fetched copy shadowed the certificate vouched for"
        );
        assert!(
            cache
                .get_by_key_digest(&Sha256::digest(&newer.public_key))
                .is_none()
        );
        cache.remove(&honest.name);
        assert_eq!(
            cache.resolve(&key).map(|(c, vouched)| (c.name, vouched)),
            Some((newer.name.clone(), false))
        );
        assert!(cache.drop_unverified(&newer));
        assert!(cache.get(&key).is_none() && cache.all(&key).is_empty());
    }

    /// `holds_vouched` is what the cache holds as vouched for, never a fetched copy.
    #[test]
    fn only_a_certificate_vouched_for_is_held_as_vouched() {
        let cache = CertCache::new();
        let key: Name = "/a/KEY/k".parse().unwrap();
        assert!(!cache.holds_vouched(&key));
        let fetched = cert("/a/KEY/k/self/v=1", 1, u64::MAX);
        assert!(cache.insert_unverified(fetched.clone()));
        assert!(cache.all(&key).len() == 1 && !cache.holds_vouched(&key));
        assert!(
            cache.get_vouched(&key).is_none(),
            "a fetched copy was read as vouched for"
        );
        cache.insert(cert("/a/KEY/k/self/v=2", 2, 5)); // vouched for, and long expired
        assert!(cache.holds_vouched(&key));
        assert!(!cache.holds_vouched(&"/a/KEY/other".parse().unwrap()));
        assert_eq!(
            cache.get_vouched(&key).unwrap().name.to_string(),
            "/a/KEY/k/self/v=2",
            "the newer fetched copy answered, or the expired certificate vouched for did not"
        );
    }
}
