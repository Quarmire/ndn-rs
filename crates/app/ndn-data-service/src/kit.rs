//! For a simulated network whose cases look into a device (`ndn-data-conformance`): a service over
//! any store and clock, and what it is made of. Off in every shipped build.

use std::sync::Arc;

use ndn_access::Access;
use ndn_notice::Notices;
use ndn_object::{Net, Objects};
use ndn_packet::Name;
use ndn_policy::{Policy, PolicyId};
use ndn_refusal::Refused;
use ndn_security::Validator;
use ndn_signer::Claim;
use ndn_sync::{DataStore, SvsConfig};

use crate::agent::Agent;
use crate::service::{APP_ROOM, CROWD, ROOM, Service, Surroundings};
use crate::values::Disk;

/// What a [`Service`] is made of. Whatever a case does to these goes round the service.
pub struct Kit {
    pub policy: Arc<Policy>,
    pub access: Arc<Access>,
    pub objects: Arc<Objects>,
    pub notices: Arc<Notices>,
    pub validator: Arc<Validator>,
    /// What it asks the network over, which is the connection it answers on.
    pub net: Net,
}

impl Service {
    /// [`open`](Self::open) over the open store `ds`, on a disk that is never full, by `clock`
    /// (ms since the Unix epoch).
    pub async fn open_over(
        ds: Arc<dyn DataStore>,
        agent: Arc<dyn Agent>,
        clock: fn() -> u64,
        svs: SvsConfig,
    ) -> Result<Service, Refused> {
        let of = Surroundings {
            clock,
            svs,
            joins: ndn_join::Config::default(),
            disk: Disk {
                measure: Box::new(|| Ok((u64::MAX / 2, u64::MAX / 2))),
                keep_free: None,
            },
            room: ROOM,
            app_room: APP_ROOM,
            leaves_after: None,
            crowd: CROWD,
        };
        Self::over(ds, agent, of).await
    }

    pub fn kit(&self) -> Kit {
        let parts = self.parts();
        Kit {
            policy: Arc::clone(&parts.policy),
            access: Arc::clone(&parts.access),
            objects: Arc::clone(&parts.objects),
            notices: Arc::clone(&parts.notices),
            validator: Arc::clone(&parts.validator),
            net: parts.net.with_sources(Vec::new()),
        }
    }

    /// The claim this service signs the versions of `p` by.
    pub async fn claim(&self, p: &PolicyId) -> Result<Claim, Refused> {
        self.parts().claim(p).await
    }

    /// Fetch `person`'s trust context anew, as each round does.
    pub async fn refresh(&self, person: &Name) -> Result<(), Refused> {
        self.parts().refresh(person).await
    }
}
