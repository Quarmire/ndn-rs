//! What the attached node's tests are made of: an `AttachedNode` on the app's end of a loopback
//! link, whose other end is either a real dispatcher over a real node (`link_node`) or a driver
//! the test speaks through (`fake_holder`), and the pieces to answer an `OPEN` by hand.

use std::sync::Arc;

use super::auth::Right;
use super::holder_kit::{App, Rig, peer_of};
use super::link::AttachLink;
use super::node::{AttachedConfig, AttachedNode};
use super::test_kit::pair_with;
use super::wire::{Record, SpaceIs, SpaceState, SpaceStateBody};
use crate::Heap;
use crate::fold::Readers;
use crate::log::Members;
use crate::test_kit::n;

/// An attached node and the task that serves its link at a real holder.
pub(crate) struct Linked {
    pub(crate) node: AttachedNode,
    /// The app's end of the link, to close it as a lost holder would.
    pub(crate) link: Arc<dyn AttachLink>,
}

/// A new link to `rig`'s dispatcher, served at once: the app's end, which `rebind` takes.
pub(crate) fn relink(rig: &Rig, app: &str) -> Arc<dyn AttachLink> {
    let (holder_end, app_end) = pair_with(peer_of(app), peer_of("the-holder"));
    let dispatcher = Arc::clone(&rig.dispatcher);
    let link: Arc<dyn AttachLink> = Arc::new(holder_end);
    tokio::spawn(async move { dispatcher.run(link, None).await });
    Arc::new(app_end)
}

/// An attached node of `app` on a new link to `rig`'s dispatcher, with `tune` applied to its
/// config.
pub(crate) fn link_node_with(
    rig: &Rig,
    app: &str,
    tune: impl FnOnce(&mut AttachedConfig),
) -> Linked {
    let (holder_end, app_end) = pair_with(peer_of(app), peer_of("the-holder"));
    let dispatcher = Arc::clone(&rig.dispatcher);
    let link: Arc<dyn AttachLink> = Arc::new(holder_end);
    tokio::spawn(async move { dispatcher.run(link, None).await });
    let mut config = AttachedConfig::new(app);
    tune(&mut config);
    let app_end: Arc<dyn AttachLink> = Arc::new(app_end);
    Linked {
        node: AttachedNode::new(Arc::clone(&app_end), config),
        link: app_end,
    }
}

/// [`link_node_with`] and the default config.
pub(crate) fn link_node(rig: &Rig, app: &str) -> Linked {
    link_node_with(rig, app, |_| {})
}

/// An attached node whose holder is a driver: the test reads what the node sends and says what
/// the holder would.
pub(crate) fn fake_holder(app: &str) -> (AttachedNode, App) {
    fake_holder_as(app, peer_of("the-holder"))
}

/// [`fake_holder`] where the link tells the node the holder is `holder` (what the hung-holder
/// text names).
pub(crate) fn fake_holder_as(app: &str, holder: super::link::Peer) -> (AttachedNode, App) {
    let (holder_end, app_end) = pair_with(peer_of(app), holder);
    let node = AttachedNode::new(Arc::new(app_end), AttachedConfig::new(app));
    (node, App::new(holder_end))
}

/// The state a space has at a holder, as a driver pushes it: owner `/alice`, a public space,
/// ready, the app holding `right`.
pub(crate) fn state_body(right: Right) -> SpaceStateBody {
    SpaceStateBody {
        members: Members {
            owner: n("/alice"),
            writers: vec![n("/alice")],
            readers: Readers::Anyone,
        },
        members_known: true,
        ready: true,
        holds_epoch_key: true,
        epoch: None,
        owner_device: Ok(()),
        started_unclean: false,
        rolled_back: false,
        rollbacks: 0,
        writer: true,
        right,
    }
}

/// The `SPACE_STATE` record of `body` for `space`.
pub(crate) fn state_record(space: &crate::Name, body: SpaceStateBody) -> Record {
    Record::SpaceState(SpaceState {
        space: space.clone(),
        state: body,
    })
}

/// Open `space` through `node` against the driver `holder`: it reads the `OPEN`, pushes `body`
/// and answers `SPACE_IS`, as a holder does.
pub(crate) async fn open_by_hand(
    node: &AttachedNode,
    holder: &App,
    space: &crate::Name,
    body: SpaceStateBody,
) -> Heap {
    let opening = {
        let node = node.clone();
        let space = space.clone();
        tokio::spawn(async move { node.open(&space).await })
    };
    let Record::Open(open) = holder.recv().await else {
        panic!("the node opens with OPEN");
    };
    assert_eq!(&open.space, space);
    holder.send(state_record(space, body)).await;
    holder
        .send(Record::SpaceIs(SpaceIs {
            req: open.req,
            space: space.clone(),
        }))
        .await;
    opening
        .await
        .expect("open does not panic")
        .expect("the holder says the space is open")
}

/// Two real nodes of the query rig: alice (`/alice/laptop`) holds the node, an attached app
/// connects to her dispatcher, and bob (`/bob/phone`) is a writer of the public space who asks
/// and serves as a held heap.
pub(crate) struct Duo {
    pub(crate) _nodes: crate::query::rig::Rig,
    pub(crate) holder: Rig,
    pub(crate) alice: Heap,
    pub(crate) bob: Heap,
}

/// [`Duo`] with the default limits.
pub(crate) async fn duo() -> Duo {
    let nodes = crate::query::rig::rig(&["/alice/laptop", "/bob/phone"]).await;
    let alice = crate::query::rig::public(&nodes, &["/bob"]).await;
    let holder = Rig::over(
        nodes.nodes[0].handle(),
        None,
        super::limits::DispatcherLimits::default(),
    );
    let bob = nodes.nodes[1]
        .space(&crate::node::tests::space())
        .expect("bob holds the space");
    Duo {
        _nodes: nodes,
        holder,
        alice,
        bob,
    }
}
