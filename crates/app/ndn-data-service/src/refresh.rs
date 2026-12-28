//! Fetching a person's trust context anew: what merging another's list, wrapping to a key and
//! letting somebody in are waiting for.

use std::time::Duration;

use bytes::Bytes;
use ndn_access::KeyAnswer;
use ndn_packet::Name;
use ndn_packet::encode::InterestBuilder;
use ndn_refusal::Refused;
use ndn_security::KeyRole;

use crate::refusal;
use crate::service::{ASK_FOR, Parts};

/// How long the version the agent fetched is waited for.
const ARRIVES_WITHIN: Duration = Duration::from_secs(5);
/// How many devices are asked for a certificate before the network is.
const HOLDERS_MAX: usize = 3;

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

    /// Whether this device makes the versions of `person`'s context.
    fn makes(&self, person: &Name) -> bool {
        let held = self.validator.keyring().held(person);
        *person == self.me.person
            && held.is_some_and(|c| c.has_key_role(&self.me.key, KeyRole::ROOT_DEVICE))
    }

    /// Get the certificate of the encryption key `person` lists, if it isn't here: first from
    /// the devices of the collections they are in.
    pub(crate) async fn fetch_key(&self, person: &Name) {
        let KeyAnswer::Unproven(want) = self.keys.current(person).await else {
            return;
        };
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
        // Their own devices are the likeliest.
        holders.sort_by_key(|d| !d.has_prefix(person));
        holders.truncate(HOLDERS_MAX);
        for name in want {
            for holder in holders.iter().map(Some).chain([None]) {
                let got = match holder {
                    Some(d) => self.net.fetch_held(d, &name, None).await,
                    None => self.newest(&name).await,
                };
                let kept = got.and_then(|wire| self.objects.store().insert(wire));
                if let Err(e) = kept {
                    tracing::debug!(%name, why = %e.why, "no certificate from there");
                } else if let KeyAnswer::Key(_) = self.keys.current(person).await {
                    return;
                }
            }
        }
    }

    /// The newest packet under `name` the network has.
    async fn newest(&self, name: &Name) -> Result<Bytes, Refused> {
        let ask = InterestBuilder::new(name.clone())
            .can_be_prefix()
            .lifetime(ASK_FOR);
        self.net.express(ask.build()).await
    }
}
