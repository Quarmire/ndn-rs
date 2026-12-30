//! What each request of a program is answered with (`docs/specs/data-service.md`, §7b and §7d),
//! once the session has seen that it may ask.

use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use ndn_channel::{Core as _, Items};
use ndn_data_client::Sharing;
use ndn_data_client::wire::{self, Ask, Load};
use ndn_object::{VALUE_MAX, VersionName};
use ndn_packet::Name;
use ndn_policy::{PolicyId, Signer};
use ndn_refusal::Refused;
use tokio::sync::{Notify, mpsc, oneshot};

use crate::apps::Caller;
use crate::budget::{LARGE_WITHIN, Program, Room};
use crate::feed::FeedCore;
use crate::index::is_index;
use crate::live::size_of;
use crate::out::Answer;
use crate::refusal;
use crate::service::Parts;

/// What a request with octets weighs beside them.
const ASKED: u64 = 4 << 10;

/// What came of a request.
pub(crate) enum Came {
    Answer(Answer),
    /// Whether they stand is read when it is told.
    Signer(Signer),
    /// A stream begins.
    Items(Items),
}

/// The octets of a request that come behind it.
pub(crate) struct Arriving {
    pub(crate) size: usize,
    pub(crate) got: BytesMut,
    pub(crate) tell: oneshot::Sender<Bytes>,
}

/// Who asks, and what is theirs in it.
#[derive(Clone)]
pub(crate) struct Asker {
    pub(crate) who: Caller,
    pub(crate) core: Arc<FeedCore>,
    pub(crate) program: Arc<Program>,
    /// Tells the session that there is room for what comes behind a request.
    pub(crate) comes: mpsc::UnboundedSender<(u32, Arriving)>,
    /// Tells the session that something large has had its time.
    pub(crate) late: Arc<Notify>,
}

fn short(octets: Bytes) -> Result<Came, Refused> {
    Ok(Came::Answer(Answer::short(octets)))
}

fn done() -> Result<Came, Refused> {
    short(Bytes::new())
}

impl Asker {
    async fn room(&self, parts: &Parts, octets: u64) -> Result<Room, Refused> {
        let mut room = parts.budgets.take(&self.program, octets).await?;
        room.hurry(octets, &self.late);
        Ok(room)
    }
    /// The octets of `load`, once there is room for them and they came.
    async fn comes(
        &self,
        parts: &Parts,
        request: u32,
        load: Load,
    ) -> Result<(Bytes, Room), Refused> {
        let size = load.len();
        if size > VALUE_MAX {
            return Err(refusal::too_large(
                usize::try_from(size).unwrap_or(usize::MAX),
            ));
        }
        let mut room = self.room(parts, size + ASKED).await?;
        let octets = match load {
            Load::Whole(octets) => octets,
            Load::InParts(_) => {
                let (tell, octets) = oneshot::channel();
                let size = size as usize;
                let got = BytesMut::with_capacity(size);
                let arriving = Arriving { size, got, tell };
                let _ = self.comes.send((request, arriving));
                octets.await.map_err(|_| refusal::ended())?
            }
        };
        room.has_come();
        Ok((octets, room))
    }

    /// Answer `ask`; what is long takes its room first.
    pub(crate) async fn answer(
        self,
        parts: Arc<Parts>,
        request: u32,
        ask: Ask,
    ) -> Result<Came, Refused> {
        let core = &self.core;
        let octets = match ask {
            Ask::Create { root, sharing } => {
                let made = parts.create_for(&self.who, root, sharing).await?;
                return short(wire::encode_collections(&[made]));
            }
            Ask::Join(code) => {
                let joined = parts.join_for(&self.who, &code.0).await?;
                let sharing = parts.sharing(&joined.collection).await?;
                let (p, role) = (&joined.collection, joined.role);
                return short(wire::encode_joined(p, role, sharing));
            }
            Ask::Collections => wire::encode_collections(&parts.collections_of(&self.who)),
            Ask::Open(p) => return short(wire::encode_sharing(parts.opens(&p).await?)),
            Ask::Put {
                of,
                path,
                id,
                again,
                value,
            } => {
                // Before anything is sent for nothing.
                let size = usize::try_from(value.len()).unwrap_or(usize::MAX);
                if !again {
                    parts.may_store(&self.who, size)?;
                }
                let (value, room) = self.comes(&parts, request, value).await?;
                let (who, of_all) = (self.who.clone(), Arc::clone(&parts));
                // What came whole is saved, whoever waits for it.
                let saving = parts.tasks.spawn(async move {
                    let place = of_all.places.of(&of);
                    let turn = place.turn.lock();
                    let turn = match room.is_large() {
                        false => turn.await,
                        // Others' large ones wait too, however many small ones are before it.
                        true => tokio::time::timeout(LARGE_WITHIN, turn)
                            .await
                            .map_err(|_| refusal::no_room())?,
                    };
                    let put = of_all.put_in(turn, &who, &of, &path, &value, &id, again);
                    let saved = put.await;
                    drop(room);
                    saved
                });
                let saved = saving.await.map_err(|_| refusal::ended())??;
                return short(wire::encode_saved(saved.as_ref()));
            }
            Ask::Read { of, path } => return self.read(&parts, &of, &path).await,
            Ask::Value { of, version, fetch } => {
                return self.value(&parts, &of, &version, fetch).await;
            }
            Ask::Members(p) => wire::encode_members(&parts.members(&p).await?),
            Ask::LetGo {
                of,
                person,
                seen,
                agreed,
            } => {
                let gone = parts.let_go(&of, &person, seen.as_ref(), agreed).await?;
                return short(wire::encode_let_go(&gone));
            }
            Ask::Invite { of, offer } => {
                return short(wire::encode_code(&parts.invite(&of, offer).await?));
            }
            Ask::Codes(p) => {
                let mut all = parts.joins()?.codes();
                all.retain(|c| c.collection == p);
                wire::encode_codes(&all)
            }
            Ask::CloseCode { of, id } => {
                let all = parts.joins()?.codes();
                if !all.iter().any(|c| c.id == id && c.collection == of) {
                    return Err(refusal::no_such_code());
                }
                parts.joins()?.close_code(&id).await?;
                return done();
            }
            Ask::Leave(p) => {
                parts.leave(&p).await?;
                return done();
            }
            Ask::Split(p) => wire::encode_split(parts.split(&p).await?.as_ref()),
            Ask::Settle { of, people } => {
                parts.settle(&of, &people).await?;
                return done();
            }
            Ask::KeepSyncing(set) => {
                if let Some(on) = set {
                    parts.set_syncing(on).await?;
                }
                return short(wire::encode_syncing(parts.syncing()));
            }
            Ask::Emit {
                of,
                path,
                mode,
                message,
            } => {
                let (bytes, _room) = self.comes(&parts, request, message).await?;
                let from = (&self.who, &*self.program);
                parts.emit(from, &of, &path, mode, bytes).await?;
                return done();
            }
            Ask::Get { of, what } => return parts.hear(&of, what).await.map(Came::Items),
            Ask::Authenticate { packet, carried } => {
                return core.authenticate(&packet, &carried).await.map(Came::Signer);
            }
            Ask::Parties(p) => {
                let (parties, epoch) = core.parties(&p).await?;
                wire::encode_parties(&parties, epoch)
            }
            Ask::MayRead(p) => {
                core.may_read(&p).await?;
                return done();
            }
            Ask::Objects { of, oids } => {
                let found = core.objects(&of, oids.as_deref()).await?;
                wire::encode_found(found.as_ref())
            }
            Ask::Together { of, oids } => {
                let stands = core.together(&of, &oids).await?;
                wire::encode_standing(stands.as_ref())
            }
        };
        let size = octets.len() as u64;
        let room = self.room(&parts, size).await?;
        Ok(Came::Answer(Answer {
            octets: [octets, Bytes::new()],
            room: Some(room),
        }))
    }

    async fn read(&self, parts: &Parts, p: &PolicyId, path: &Name) -> Result<Came, Refused> {
        let Some(stands) = parts.stands_at(p, path).await? else {
            return done();
        };
        let (value, room) = self.opened(parts, p, &stands.version, true).await?;
        let head = wire::encode_read(&stands, value.len());
        Ok(Came::Answer(Answer {
            octets: [head, value],
            room: Some(room),
        }))
    }

    async fn value(
        &self,
        parts: &Parts,
        p: &PolicyId,
        v: &VersionName,
        fetch: bool,
    ) -> Result<Came, Refused> {
        // The core opens whatever it is given.
        if v.keyword() != b"obj" || !parts.policy.is_of(p, v.name()) {
            return Err(refusal::not_in_it(v.name()));
        }
        let (value, room) = self.opened(parts, p, v, fetch).await?;
        Ok(Came::Answer(Answer {
            octets: [value, Bytes::new()],
            room: Some(room),
        }))
    }

    /// The value of `v`, for which there is room before it is read.
    async fn opened(
        &self,
        parts: &Parts,
        p: &PolicyId,
        v: &VersionName,
        fetch: bool,
    ) -> Result<(Bytes, Room), Refused> {
        // What isn't here comes first: it goes to the disk, however long that takes.
        if fetch {
            parts.objects.bring(v, &parts.notices.net(p)).await?;
        }
        let (size, sealed) = size_of(&parts.objects, v)?.unwrap_or_default();
        // Sealed and opened, both are there for a while.
        let most = size * (1 + u64::from(sealed));
        let mut room = self.room(parts, most).await?;
        let value = self.core.value(p, v, fetch);
        let value = match room.is_large() {
            false => value.await?,
            true => tokio::time::timeout(LARGE_WITHIN, value)
                .await
                .map_err(|_| refusal::no_room())??,
        };
        room.shrink(value.len() as u64);
        Ok((value, room))
    }
}

impl Parts {
    /// Who `p` is for, if it is kept here.
    pub(crate) async fn opens(&self, p: &PolicyId) -> Result<Sharing, Refused> {
        if is_index(p) {
            return Err(refusal::not_a_collection());
        }
        if !self.kept().contains(p) {
            return Err(self.unknown(p).await);
        }
        self.sharing(p).await
    }
}
