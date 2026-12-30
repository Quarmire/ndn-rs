//! What an app in a sandbox may do here (`docs/specs/data-service.md`, Apps in a sandbox): the
//! agent says who it is and what the person allowed it; here that is kept to.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_data_client::Sharing;
use ndn_join::{Joined, Role};
use ndn_notice::group_of;
use ndn_object::ObjectRoot;
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::Refused;
use ndn_sync::DataStore;
use parking_lot::Mutex;
use tokio::sync::watch;

use crate::agent::{Allowed, Right};
use crate::index::is_index;
use crate::make::id_of;
use crate::refusal;
use crate::service::Parts;
use crate::store::record;

/// How much an app may store, unless the person says otherwise.
const STORES_MOST: u64 = 2_000_000_000;
/// What each of its writes counts beside the value.
const EACH: u64 = 1_000;
/// How long the agent may take to say that an app owns what it is about to make.
const TOLD_WITHIN: Duration = Duration::from_secs(5);
/// The collections of which one app's wish is passed on to the person in one run.
const WISHES_MAX: usize = 256;

/// For whom something is done.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Caller {
    /// This program, for the list of the person's collections alone.
    Service,
    /// The person: this program itself, or one that runs with their login.
    Person,
    /// An app in a sandbox, by its id.
    App(Arc<str>),
}

/// What the agent said of the apps in sandboxes.
pub(crate) struct Apps {
    of: Mutex<BTreeMap<String, Allowed>>,
    /// Ticks when that changed.
    moved: watch::Sender<u64>,
    /// What each asked for that the person was told of.
    wishes: Mutex<BTreeMap<String, BTreeSet<PolicyId>>>,
    /// The collections that came by a code in this run: each gives a right to one app at most.
    came: Mutex<BTreeSet<PolicyId>>,
    /// Held while what an app stored is counted.
    counting: Mutex<()>,
}

impl Apps {
    pub(crate) fn new(all: Vec<(String, Allowed)>) -> Apps {
        Apps {
            of: Mutex::new(all.into_iter().collect()),
            moved: watch::Sender::new(0),
            wishes: Mutex::default(),
            came: Mutex::default(),
            counting: Mutex::default(),
        }
    }

    /// `app` is allowed this from now on, and nothing else.
    pub(crate) fn told(&self, app: String, allowed: Allowed) {
        {
            let mut all = self.of.lock();
            match allowed == Allowed::default() {
                true => all.remove(&app),
                false => all.insert(app, allowed),
            };
        }
        self.moved.send_modify(|n| *n += 1);
    }

    pub(crate) fn moved(&self) -> watch::Receiver<u64> {
        self.moved.subscribe()
    }

    /// The right `app` has in `p`. An entry counts for the collection of exactly its name: what
    /// begins with it may be somebody else's.
    pub(crate) fn right(&self, app: &str, p: &PolicyId) -> Option<Right> {
        let name = p.prefix();
        let all = self.of.lock();
        let of = all.get(app)?.rights.iter();
        of.filter(|(_, n)| *n == name).map(|(r, _)| *r).max()
    }
}

/// `/localhost/ndn-data/used/<app>`: how many octets it has stored.
fn used_at(app: &str) -> Name {
    record("used").append(app)
}

fn used(ds: &Arc<dyn DataStore>, app: &str) -> Result<u64, Refused> {
    let at = used_at(app);
    let Some(kept) = ds.get(&at) else {
        return Ok(0);
    };
    let read = <[u8; 8]>::try_from(&kept[..]).map(u64::from_be_bytes);
    read.map_err(|_| refusal::store_failed("what an app stored cannot be read", "it is damaged"))
}

impl Parts {
    /// Whether `who` may do in `p` what `right` gives.
    pub(crate) fn may(&self, who: &Caller, p: &PolicyId, right: Right) -> Result<(), Refused> {
        match who {
            Caller::Service if self.index().as_ref() == Some(p) => Ok(()),
            Caller::Person if !is_index(p) => Ok(()),
            Caller::Service | Caller::Person => Err(refusal::not_a_collection()),
            Caller::App(app) => {
                if !is_index(p) && self.apps.right(app, p) >= Some(right) {
                    return Ok(());
                }
                self.wishes(app, p, right);
                // The same words whether it is there or not.
                Err(refusal::not_allowed())
            }
        }
    }

    /// The person is told, once in a run, that `app` would like to use `p`, if that is here.
    fn wishes(&self, app: &str, p: &PolicyId, right: Right) {
        if is_index(p) || !self.policy.policies().contains(p) {
            return;
        }
        {
            let mut all = self.apps.wishes.lock();
            let of = all.entry(app.to_owned()).or_default();
            if of.len() >= WISHES_MAX || !of.insert(p.clone()) {
                return;
            }
        }
        self.agent.asked(app, &p.prefix(), right);
    }

    /// `app` owns `p` once this returns, by the agent's word.
    async fn owns(&self, app: &str, p: &PolicyId) -> Result<(), Refused> {
        let mut moved = self.apps.moved();
        if self.apps.right(app, p) == Some(Right::Own) {
            return Ok(());
        }
        self.agent.made(app, &p.prefix()).await?;
        let told = async {
            loop {
                moved.borrow_and_update();
                if self.apps.right(app, p) == Some(Right::Own) {
                    return Ok(());
                }
                moved.changed().await.map_err(|_| refusal::ended())?;
            }
        };
        let told = tokio::time::timeout(TOLD_WITHIN, told).await;
        told.unwrap_or_else(|_| Err(refusal::right_not_told()))
    }

    /// [`create`](Self::create) for `who`: an app's collection has a root nobody else gets by any
    /// `root`, and is the app's before it is there.
    pub(crate) async fn create_for(
        &self,
        who: &Caller,
        root: [u8; 16],
        sharing: Sharing,
    ) -> Result<PolicyId, Refused> {
        let root = match who {
            Caller::Service | Caller::Person => root,
            Caller::App(app) => {
                let id = [&b"ndn-data/app/1\0"[..], app.as_bytes(), &[0], &root].concat();
                ObjectRoot::derived(&self.me.person, &id).0
            }
        };
        let p = id_of(&self.me.person, root, sharing);
        if is_index(&p) {
            return Err(refusal::kept_root());
        }
        if let Caller::App(app) = who {
            if self.policy.policies().contains(&p) {
                self.may(who, &p, Right::Own)?;
            } else {
                self.has_room(&group_of(&p)).await?;
                self.owns(app, &p).await?;
            }
        }
        self.create(root, sharing).await
    }

    /// Join by `code` for `who`. An app owns what the code brought here; what was here before, or
    /// came by another's code meanwhile, the person allows it or not.
    pub(crate) async fn join_for(&self, who: &Caller, code: &str) -> Result<Joined, Refused> {
        let joins = self.joins()?;
        // Which collection it is only the answer says; the groups of one owner are of one length.
        let one = PolicyId {
            owner: joins.inviter_of(code)?,
            pid: Name::root(),
        };
        self.has_room(&group_of(&one)).await?;
        self.has_key_certificate().await;
        let mut before: BTreeSet<PolicyId> = self.policy.policies().into_iter().collect();
        before.extend(joins.joined().into_iter().map(|j| j.joined.collection));
        let done = {
            let _joining = self.reasons.joins(&one.owner);
            let app = match who {
                Caller::App(app) => Some(&**app),
                Caller::Service | Caller::Person => None,
            };
            joins.join_for(code, app).await
        };
        // Let in and not usable yet: it is here all the same.
        let came = joins.joined_by(code)?;
        let new = came.filter(|p| !before.contains(p) && self.apps.came.lock().insert(p.clone()));
        let Caller::App(app) = who else {
            return done;
        };
        if let Some(p) = new {
            self.owns(app, &p).await?;
        }
        let joined = done?;
        let right = match joined.role {
            Role::Read => Right::Read,
            Role::Write => Right::Write,
        };
        self.may(who, &joined.collection, right)?;
        Ok(joined)
    }

    /// The collections `who` may use.
    pub(crate) fn collections_of(&self, who: &Caller) -> Vec<PolicyId> {
        let mut all = self.kept();
        all.retain(|p| match who {
            _ if is_index(p) => false,
            Caller::Service | Caller::Person => true,
            Caller::App(app) => self.apps.right(app, p).is_some(),
        });
        all
    }

    /// Whether `who` may store `octets` more, and the disk has room for them.
    pub(crate) fn may_store(&self, who: &Caller, octets: usize) -> Result<(), Refused> {
        let Caller::App(app) = who else {
            return Ok(());
        };
        self.fits(app, octets)?;
        let room = self.disk.room(octets as u64);
        room.map_err(refusal::disk_full)
    }

    /// What `app` will have stored with `octets` more.
    fn fits(&self, app: &str, octets: usize) -> Result<u64, Refused> {
        let most = self.apps.of.lock().get(app).and_then(|a| a.stores);
        let most = most.unwrap_or(STORES_MOST);
        let all = used(&self.ds, app)?.saturating_add(octets as u64 + EACH);
        match all <= most {
            true => Ok(all),
            false => Err(refusal::stored_enough(app, most)),
        }
    }

    /// `who` stores `octets` more. Kept before anything is signed: a program killed in between
    /// counts too much, never too little.
    pub(crate) fn count(&self, who: &Caller, octets: usize) -> Result<(), Refused> {
        let Caller::App(app) = who else {
            return Ok(());
        };
        let _one = self.apps.counting.lock();
        let all = self.fits(app, octets)?;
        let all = Bytes::copy_from_slice(&all.to_be_bytes());
        self.ds.insert(used_at(app), all);
        Ok(())
    }

    /// Nothing came of what was [`count`](Self::count)ed.
    pub(crate) fn uncount(&self, who: &Caller, octets: usize) {
        let Caller::App(app) = who else { return };
        let _one = self.apps.counting.lock();
        if let Ok(all) = used(&self.ds, app) {
            let all = all.saturating_sub(octets as u64 + EACH);
            let all = Bytes::copy_from_slice(&all.to_be_bytes());
            self.ds.insert(used_at(app), all);
        }
    }
}
