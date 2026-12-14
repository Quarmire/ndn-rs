//! `Conn::reply_bulk` itself: an answer the codec cannot carry is still answered (M-5), and a bulk
//! reply is dropped when the grant fell before it was queued (L-3). The cases build the input
//! directly, since the heap's own limits keep such input out of the public path.

use std::sync::Arc;

use bytes::Bytes;
use tokio::task::JoinHandle;

use super::conn::Conn;
use crate::attach::auth::Right;
use crate::attach::holder_kit::{App, Bed, grant_of, peer_of};
use crate::attach::holder_tests::refused;
use crate::attach::link::{AttachLink, LinkLost};
use crate::attach::test_kit::pair_with;
use crate::attach::wire::{KeptIs, Record, Value, WireItem};
use crate::node::tests::space;
use crate::register::EntryId;
use crate::test_kit::n;

struct Over {
    bed: Bed,
    conn: Arc<Conn>,
    app: App,
    _run: JoinHandle<LinkLost>,
}

async fn over() -> Over {
    let bed = Bed::new().await;
    let (holder_end, app_end) = pair_with(peer_of("app"), peer_of("holder"));
    let link: Arc<dyn AttachLink> = Arc::new(holder_end);
    let conn = Conn::new(Arc::clone(&bed.rig.dispatcher.shared), link, None);
    let running = Arc::clone(&conn);
    let _run = tokio::spawn(async move { running.serve_link().await });
    Over {
        bed,
        conn,
        app: App::new(app_end),
        _run,
    }
}

fn kept_is(req: u64, path: &str) -> Record {
    Record::KeptIs(KeptIs {
        req,
        items: vec![WireItem {
            path: n(path),
            value: Value::Inline(Bytes::from_static(b"v")),
            by: n("/alice"),
            writer: n("/alice/laptop"),
            id: EntryId {
                device: n("/alice/laptop"),
                seq: 1,
                digest: [1; 32],
            },
            winner: true,
            supersedes: vec![],
            heads: 1,
        }],
        more: false,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_the_codec_cannot_carry_is_refused_with_words_not_dropped() {
    let o = over().await;
    // A path over the wire's 255 octets: the record does not encode.
    let long = format!("/{}", "p".repeat(300));
    o.conn
        .reply_bulk(kept_is(5, &long), None, 0, None, None)
        .await;
    let r = refused(o.app.answer_of(5).await.record);
    assert_eq!(r.reason, 9, "a request that cannot be answered as asked");
    let text = r.text.unwrap();
    assert!(text.contains("too"), "it says what is too big: {text}");
    assert_ne!(r.next, crate::error::NextStep::None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bulk_reply_is_dropped_when_the_grant_fell_before_it_was_queued() {
    let o = over().await;
    let s = space();
    // The app may read: the reply goes.
    o.conn.st.lock().grant = Arc::new(grant_of("app", &[(s.clone(), Right::Read)], 5));
    o.conn
        .reply_bulk(kept_is(6, "/a"), None, 0, None, Some((&s, Right::Read)))
        .await;
    assert!(matches!(o.app.answer_of(6).await.record, Record::KeptIs(_)));
    // The grant fell while the reply waited: it is dropped and counted, never sent.
    o.conn.st.lock().grant = Arc::new(grant_of("app", &[], 6));
    let before = o.bed.rig.dispatcher.stats().answers_discarded;
    o.conn
        .reply_bulk(kept_is(7, "/a"), None, 0, None, Some((&s, Right::Read)))
        .await;
    assert!(o.app.pending().await.is_empty(), "nothing reaches the app");
    assert_eq!(o.bed.rig.dispatcher.stats().answers_discarded, before + 1);
}
