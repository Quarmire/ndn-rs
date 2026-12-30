//! The names under which what an app signed counts by a trust context's list
//! of what stood before (`docs/specs/trust-context.md` §3.3.15), beside a
//! person's own schema.

use bytes::Bytes;
use ndn_cert::roles::namespace_schema;
use ndn_packet::{Name, NameComponent};
use ndn_security::SignedTrustContext;
use ndn_security::stood::{is_app_name, name_allowed};

fn name(path: &str) -> Name {
    let mut name = Name::root();
    for c in path.split('/').filter(|c| !c.is_empty()) {
        name = match c.split_once('=') {
            Some(("32", word)) => {
                let word = Bytes::copy_from_slice(word.as_bytes());
                name.append_component(NameComponent::keyword(word))
            }
            Some(("seg", i)) => name.append_segment(i.parse().unwrap()),
            Some(("v", v)) => name.append_version(v.parse().unwrap()),
            _ => name.append(c),
        };
    }
    name
}

/// The shapes of the names file-ng, Crucible, Form and Inventory give what
/// they sign, and what stays out all the same.
#[test]
fn the_names_that_may_count() {
    let schema = namespace_schema(&name("/alice")).unwrap().blobs();
    let ctx = SignedTrustContext::hierarchical(name("/alice"))
        .with_ca_endpoint(name("/alice/CA"))
        .with_schema_blobs(schema)
        .unwrap()
        .schema_authoritative();
    // As it comes over the wire.
    let ctx = SignedTrustContext::decode_content(&ctx.encode_content(), 1).unwrap();
    let phone = name("/alice/member/phone/KEY/1");
    let hash = "07c9f6de7c835b6c8bcf8a35c17f33b9a55ef9c5649de0b77d4738ee424e4a7b";
    for may in [
        "/alice/shared/fng/k3f9t2m8q1zc/32=v",
        "/alice/shared/fng/32=alias/trip-plan/32=v",
        "/alice/shared/crucible/x5beqxhyhex3/32=v",
        "/alice/shared/crucible/vouched/0mxy7apb9hgjzt/desk/32=v",
        &format!("/alice/shared/crucible/media/{hash}/32=v"),
        &format!("/alice/shared/crucible/media/{hash}/seg=1/32=v"),
        &format!("/alice/shared/fng/32=media/{hash}/32=v"),
        "/alice/shared/form/note-1/32=v",
        "/alice/shared/bag/32=v",
        "/alice/shared/32=web/https:example.org/note/32=v",
        "/alice/member/phone/32=app/notes/1",
    ] {
        assert!(name_allowed(&ctx, &name(may)), "{may}");
        assert!(ctx.authorizes_hop(&name(may), &phone, None), "{may}");
    }
    for never in [
        "/alice/shared/fng/32=c",
        "/alice/shared/fng/k3f9t2m8q1zc/32=heads",
        "/alice/shared/fng/k3f9t2m8q1zc/32=bundle",
        "/alice/shared/fng/k3f9t2m8q1zc/32=sync/32=v",
        "/alice/shared/fng/32=notice/phone/alice/shared/fng/x/1",
        // The version's keyword stands last, once, and nothing but a version
        // has an alias or media in its name.
        "/alice/shared/fng/k3f9t2m8q1zc/32=v/v=1",
        "/alice/shared/fng/32=v/k3f9t2m8q1zc/32=v",
        "/alice/shared/fng/32=alias/trip-plan",
        "/alice/shared/fng/32=media",
        // It opens nothing of a person's own.
        "/alice/32=trust-context/32=v",
        "/alice/32=trust-context/v=2",
        "/alice/member/phone/32=log/notes/32=v",
        "/alice/32=enc/KEY/00/32=v",
        "/alice/member/phone/KEY/1/32=v",
        "/alice/CA/x/32=v",
        "/bob/shared/fng/k3f9t2m8q1zc/32=v",
        "/localhost/alice/32=v",
    ] {
        assert!(!name_allowed(&ctx, &name(never)), "{never}");
    }
    // Under another person's name the shape alone is asked, by who lists it.
    let hers = name("/bob/shared/fng/k3f9t2m8q1zc/32=v");
    assert!(is_app_name(&hers) && !is_app_name(&name("/bob/KEY/1/32=v")));
}
