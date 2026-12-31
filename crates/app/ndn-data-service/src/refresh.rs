//! Fetching a person's trust context anew: what merging another's list, wrapping to a key and
//! letting somebody in are waiting for.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt as _;
use ndn_access::KeyAnswer;
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Data, Name};
use ndn_refusal::Refused;
use ndn_security::{Certificate, KeyRole, is_enc_key_name};

use crate::refusal;
use crate::service::{ASK_FOR, Parts};

/// How long the version the agent fetched is waited for.
const ARRIVES_WITHIN: Duration = Duration::from_secs(5);
/// How many devices are asked for a certificate before the network is.
const HOLDERS_MAX: usize = 3;
/// How many people never met are asked for at once.
const MEETS_AT_ONCE: usize = 8;

impl Parts {
    /// Fetch `person`'s trust context anew and the certificate of the encryption key it lists,
    /// and tell the policies and the lists that it is fresh. Nothing this device or its agent
    /// holds already counts as an answer, but on the root device, where the versions are made.
    pub(crate) async fn refresh(&self, person: &Name) -> Result<(), Refused> {
        let (policy, access) = (self.policy.fetching(), self.policy.fetching());
        let version = if self.makes(person) {
            self.policy.refresh().await?;
            let held = self.validator.keyring().held(person);
            held.map_or(0, |c| c.version())
        } else if self.persons.of_agent(person) {
            let version = self.agent.refresh(person).await?;
            let arrived = self.persons.arrived(person, version);
            let arrived = tokio::time::timeout(ARRIVES_WITHIN, arrived).await;
            arrived.map_err(|_| {
                let why = format!("the agent fetched version {version} and does not give it");
                refusal::not_fresh(person, why)
            })?;
            version
        } else {
            self.persons.refresh(person).await?
        };
        self.fetch_key(person).await;
        self.policy.refresh().await?;
        if !self.policy.refreshed(person, &policy, version) {
            let why = format!("the network gives version {version}, and another is known here");
            return Err(refusal::not_fresh(person, why));
        }
        self.access.refreshed(person, &access, version);
        Ok(())
    }

    /// [`refresh`](Self::refresh), or take what those who are in a collection with `person` have,
    /// if nothing of theirs is here.
    pub(crate) async fn meet(&self, person: &Name) {
        let Err(e) = self.refresh(person).await else {
            return;
        };
        tracing::debug!(%person, why = %e.why, "not refreshed");
        if self.validator.keyring().held(person).is_none() {
            let holders = self.holders(person).await;
            self.persons.round(person, holders).await;
        }
    }

    /// Fetch the trust contexts of those among `persons`, who are in the collections, that were
    /// never here: who took a key back is known by them. Each once; the rounds ask again. Who
    /// only comes by a code isn't among them: the agent takes them in, or not.
    pub(crate) fn meet_new(self: &Arc<Self>, mut persons: BTreeSet<Name>) {
        let keyring = self.validator.keyring();
        {
            let mut met = self.met.lock();
            persons.retain(|x| keyring.held(x).is_none() && met.insert(x.clone()));
        }
        if persons.is_empty() {
            return;
        }
        let me = Arc::clone(self);
        self.run(async move {
            let all = futures::stream::iter(&persons);
            all.for_each_concurrent(MEETS_AT_ONCE, |x| me.meet(x)).await;
            me.tell_unknown_members(&me.own()).await;
        });
    }

    /// Whether this device makes the versions of `person`'s context.
    fn makes(&self, person: &Name) -> bool {
        let held = self.validator.keyring().held(person);
        *person == self.me.person
            && held.is_some_and(|c| c.has_key_role(&self.me.key, KeyRole::ROOT_DEVICE))
    }

    /// Have the certificate of the own person's key: of a new store it isn't here yet.
    pub(crate) async fn has_key_certificate(&self) {
        if self.access.own_current().await.is_err() {
            self.fetch_key(&self.me.person).await;
        }
    }

    /// Get the certificate of the encryption key `person` lists, if it isn't here: first from
    /// the devices of the collections they are in.
    pub(crate) async fn fetch_key(&self, person: &Name) {
        let KeyAnswer::Unproven(want) = self.keys.current(person).await else {
            return;
        };
        let holders = self.holders(person).await;
        for name in want {
            for holder in holders.iter().map(Some).chain([None]) {
                let got = match holder {
                    Some(d) => self.net.fetch_held(d, &name, None).await,
                    None => self.newest(&name).await,
                };
                let kept = got.and_then(|wire| self.keep_certificate(person, wire));
                if let Err(e) = kept {
                    tracing::debug!(%name, why = %e.why, "no certificate from there");
                } else if let KeyAnswer::Key(_) = self.keys.current(person).await {
                    return;
                }
            }
        }
    }

    /// Keep a certificate that was asked for: of `person`'s encryption key as it is, since that is
    /// judged each time; an issuer's only if it is genuine, or made-up ones would fill the store.
    pub(crate) fn keep_certificate(&self, person: &Name, wire: Bytes) -> Result<(), Refused> {
        let cert = Data::decode(wire.clone()).ok();
        let cert = cert.and_then(|d| Certificate::decode(&d).ok());
        if let Some(cert) = cert.filter(|c| !is_enc_key_name(person, &c.key_name())) {
            let known = self.validator.cert_cache();
            known.insert_unverified(cert.clone());
            if !self.validator.is_genuine(&cert) {
                known.drop_unverified(&cert);
                return Err(refusal::not_genuine(&cert.name));
            }
        }
        self.objects.store().insert(wire).map(|_| ())
    }

    /// Devices of the collections `person` is in, theirs first: they are the likeliest to have
    /// what is asked of them.
    async fn holders(&self, person: &Name) -> Vec<Name> {
        let mut holders: Vec<Name> = Vec::new();
        for p in self.followed() {
            if !self.people(&p).await.contains(person) {
                continue;
            }
            for d in self.notices.devices(&p) {
                if !holders.contains(&d) {
                    holders.push(d);
                }
            }
        }
        holders.sort_by_key(|d| !d.has_prefix(person));
        holders.truncate(HOLDERS_MAX);
        holders
    }

    /// The newest packet under `name` the network has.
    async fn newest(&self, name: &Name) -> Result<Bytes, Refused> {
        let ask = InterestBuilder::new(name.clone())
            .can_be_prefix()
            .lifetime(ASK_FOR);
        self.net.express(ask.build()).await
    }
}
