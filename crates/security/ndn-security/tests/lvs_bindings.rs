//! Patterns shared between names of one signing decision: what the data name
//! binds, the key name must repeat.
//!
//! Three fixtures are models python-ndn's compiler made, taken from ndnd at
//! commit fcb26af (hex, 48 octets a line):
//!
//! - `lvs_ndnd_dv_schema.hex`: `dv/config/schema.tlv`, the schema ndnd's
//!   routers run (source beside it, `schema.trust`):
//!   ```text
//!   #network: net10 | net20/net21 | net30/net31/net32
//!   #router: #network/router
//!   #advertisement_data: /"localhop"/#router/"32=DV"/"32=ADV"/_ <= #router_cert
//!   #prefix_table_data: #network/"32=DV"/"32=PFS"/#router/_/_ <= #router_cert
//!   #network_cert: #network/#KEY
//!   #router_cert: #router/"32=DV"/#KEY <= #network_cert
//!   #KEY: "KEY"/_/_/_
//!   ```
//! - `lvs_ndnd_test_model_fn.hex`: `TEST_MODEL_FN` of `lvs_test.go`, the
//!   tutorial schema of python-ndn's `docs/src/lvs/lvs.rst`.
//! - `lvs_ndnd_test_model_complex.hex`: `TEST_MODEL_COMPLEX`, same file.
//!
//! The other models are written here by hand, octet by octet.

use std::sync::Arc;

use ndn_packet::{Name, NameComponent};
use ndn_security::lvs::{LVS_VERSION, type_number as tn};
use ndn_security::{LvsError, LvsModel, UserFnRegistry, compile_lvs};
use ndn_tlv::TlvWriter;

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn fixture(hex: &str) -> LvsModel {
    let digits: Vec<u8> = hex
        .chars()
        .filter_map(|c| c.to_digit(16).map(|d| d as u8))
        .collect();
    let wire: Vec<u8> = digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect();
    LvsModel::decode(&wire).expect("a reference compiler's model decodes")
}

fn dv_schema() -> LvsModel {
    fixture(include_str!("fixtures/lvs_ndnd_dv_schema.hex"))
}

fn tlv(typ: u64, value: &[u8]) -> Vec<u8> {
    let mut w = TlvWriter::new();
    w.write_tlv(typ, value);
    w.finish().to_vec()
}

fn num(typ: u64, value: u8) -> Vec<u8> {
    tlv(typ, &[value])
}

fn value(text: &str) -> Vec<u8> {
    tlv(tn::COMPONENT_VALUE, &tlv(0x08, text.as_bytes()))
}

/// A value edge to `dest`.
fn lit(dest: u8, text: &str) -> Vec<u8> {
    tlv(
        tn::VALUE_EDGE,
        &[num(tn::NODE_ID, dest), value(text)].concat(),
    )
}

/// A pattern edge to `dest`, constrained by `option` when not empty.
fn pat(dest: u8, tag: u8, option: &[u8]) -> Vec<u8> {
    let mut edge = [num(tn::NODE_ID, dest), num(tn::PATTERN_TAG, tag)].concat();
    if !option.is_empty() {
        edge.extend(tlv(tn::CONSTRAINT, &tlv(tn::CONS_OPTION, option)));
    }
    tlv(tn::PATTERN_EDGE, &edge)
}

/// The option `$<name>(<tag>)`.
fn call(name: &str, tag: u8) -> Vec<u8> {
    tlv(
        tn::USER_FN_CALL,
        &[
            tlv(tn::USER_FN_ID, name.as_bytes()),
            tlv(tn::FN_ARGS, &num(tn::PATTERN_TAG, tag)),
        ]
        .concat(),
    )
}

/// The model whose patterns numbered up to `named` are named, its nodes
/// given as their edges and signers.
fn wire(named: u8, nodes: &[Vec<u8>]) -> Vec<u8> {
    let mut out = [
        tlv(tn::VERSION, &(LVS_VERSION as u32).to_be_bytes()),
        num(tn::NODE_ID, 0),
        num(tn::NAMED_PATTERN_NUM, named),
    ]
    .concat();
    for (id, fields) in nodes.iter().enumerate() {
        out.extend(tlv(
            tn::NODE,
            &[num(tn::NODE_ID, id as u8), fields.clone()].concat(),
        ));
    }
    out
}

fn model(named: u8, nodes: &[Vec<u8>]) -> LvsModel {
    LvsModel::decode(&wire(named, nodes)).unwrap()
}

/// `/d/<data tag>` signed by `/k/<key tag>`, the key's pattern constrained
/// by `option`. Tag 1 is named, any other is temporary.
fn data_and_key(data_tag: u8, key_tag: u8, option: &[u8]) -> LvsModel {
    model(
        2,
        &[
            [lit(1, "d"), lit(3, "k")].concat(),
            pat(2, data_tag, &[]),
            num(tn::KEY_NODE_ID, 4),
            pat(4, key_tag, option),
            vec![],
        ],
    )
}

// ── What the reference compiler makes ──────────────────────────────────────

#[test]
fn a_router_signs_only_its_own_advertisement() {
    let dv = dv_schema();
    let advert = n("/localhop/net/r1/32=DV/32=ADV/v=1");
    assert!(dv.check(&advert, &n("/net/r1/32=DV/KEY/k/net/v=1")));
    assert!(!dv.check(&advert, &n("/net/r2/32=DV/KEY/k/net/v=1")));
    assert!(!dv.check(&advert, &n("/other/r1/32=DV/KEY/k/net/v=1")));

    // A network of three components, each shared.
    let advert = n("/localhop/a/b/c/r1/32=DV/32=ADV/v=1");
    assert!(dv.check(&advert, &n("/a/b/c/r1/32=DV/KEY/k/net/v=1")));
    assert!(!dv.check(&advert, &n("/a/x/c/r1/32=DV/KEY/k/net/v=1")));
    assert!(!dv.check(&advert, &n("/a/b/c/r2/32=DV/KEY/k/net/v=1")));
}

#[test]
fn a_router_certificate_is_signed_by_its_own_network() {
    let dv = dv_schema();
    let router = n("/net/r1/32=DV/KEY/k/net/v=1");
    assert!(dv.check(&router, &n("/net/KEY/root/self/v=1")));
    assert!(!dv.check(&router, &n("/other/KEY/root/self/v=1")));
}

/// `#prefix_table_data` names the network twice: once as the group's, once
/// as the router's.
#[test]
fn a_pattern_repeated_in_one_name_is_one_component() {
    let dv = dv_schema();
    let r1 = n("/net/r1/32=DV/KEY/k/net/v=1");
    assert!(dv.check(&n("/net/32=DV/32=PFS/net/r1/x/y"), &r1));
    assert!(!dv.check(&n("/net/32=DV/32=PFS/net/r2/x/y"), &r1));
    assert!(!dv.check(&n("/other/32=DV/32=PFS/net/r1/x/y"), &r1));
    assert!(!dv.check(
        &n("/net/32=DV/32=PFS/other/r1/x/y"),
        &n("/other/r1/32=DV/KEY/k/net/v=1")
    ));
}

/// The verdicts python-ndn's `lvs.rst` prints for the tutorial schema.
#[test]
fn the_tutorial_schema_gives_the_documented_verdicts() {
    let blog = fixture(include_str!("fixtures/lvs_ndnd_test_model_fn.hex"));
    let mut fns = UserFnRegistry::new();
    let of_len = |len: usize| {
        Arc::new(move |c: &NameComponent, _: &[NameComponent]| c.value.len() == len) as _
    };
    fns.register("$isValidID", of_len(6));
    fns.register("$isValidYear", of_len(4));
    let admin = "/ndn/blog/admin/000001/KEY/1/root/1";
    for (data, key, allowed) in [
        (admin, "/ndn/blog/KEY/1/self/1", true),
        (
            "/ndn/blog/admin/000001/key/1/root/1",
            "/ndn/blog/KEY/1/self/1",
            false,
        ),
        ("/ndn/blog/admin/000002/KEY/1/root/1", admin, false),
        ("/ndn/blog/author/100001/KEY/1/000001/1", admin, true),
        ("/ndn/blog/author/1000/KEY/1/000001/1", admin, false),
        ("/ndn/blog/reader/200001/KEY/1/000001/1", admin, true),
        (
            "/ndn/blog/100001/post/2022/1",
            "/ndn/blog/author/100001/KEY/1/000001/1",
            true,
        ),
        // "The author is wrong": the ID of the post is another one's.
        (
            "/ndn/blog/100001/post/2022/1",
            "/ndn/blog/author/100002/KEY/1/000001/1",
            false,
        ),
        (
            "/ndn/blog/100001/post/202/1",
            "/ndn/blog/author/100001/KEY/1/000001/1",
            false,
        ),
        (
            "/ndn/blog/200001/post/2022/1",
            "/ndn/blog/reader/200001/KEY/1/000001/1",
            false,
        ),
    ] {
        assert_eq!(
            blog.check_with(&n(data), &n(key), &fns),
            allowed,
            "{data} by {key}"
        );
    }
}

/// ndnd's `TestModelComplexCheck`: several endings of one name, constraints
/// on earlier patterns.
#[test]
fn the_complex_model_gives_ndnds_verdicts() {
    let complex = fixture(include_str!("fixtures/lvs_ndnd_test_model_complex.hex"));
    for (data, key, allowed) in [
        ("/a/b/c", "/xxx/yyy/zzz", true),
        ("/x/y/z", "/xxx/xxx/xxx", true),
        ("/x/x/x", "/xxx/yyy/zzz", true),
        ("/a/a/a", "/xxx/xxx/xxx", true),
        ("/a/b/c", "/xxx/pqr/rst", true),
        ("/xxx/yyy/zzz", "/xxx/yyy/xxx", false),
        ("/xxx/yyy/zzz", "/a/b/c", false),
        ("/a/b/c", "/pqr/pqr/xxx", false),
        ("/a/b/c", "/xxx/pqr", false),
        ("/a/b/c", "/xxx/pqr/rst/uvw", false),
    ] {
        assert_eq!(complex.check(&n(data), &n(key)), allowed, "{data} by {key}");
    }
}

// ── Named and temporary patterns, constraints ──────────────────────────────

/// The same number on both sides: named, it ties them; temporary (above the
/// named count), it does not.
#[test]
fn a_temporary_pattern_is_never_shared() {
    let named = data_and_key(1, 1, &[]);
    assert!(named.check(&n("/d/a"), &n("/k/a")));
    assert!(!named.check(&n("/d/a"), &n("/k/b")));
    let temporary = data_and_key(3, 3, &[]);
    assert!(temporary.check(&n("/d/a"), &n("/k/b")));
}

#[test]
fn a_constraint_reads_what_the_data_name_bound() {
    let eq = UserFnRegistry::with_builtins();
    for option in [call("$eq", 1), num(tn::PATTERN_TAG, 1)] {
        let m = data_and_key(1, 2, &option);
        assert!(m.check_with(&n("/d/a"), &n("/k/a"), &eq));
        assert!(!m.check_with(&n("/d/a"), &n("/k/b"), &eq));
        // Of a pattern nothing bound: no key, whatever the function says.
        let mut any = UserFnRegistry::new();
        any.register(
            "$eq",
            Arc::new(|_: &NameComponent, _: &[NameComponent]| true),
        );
        assert!(!data_and_key(3, 2, &option).check_with(&n("/d/a"), &n("/k/a"), &any));
    }
}

/// `/d/<role>` signed by `/k/<role>&{"admin"}`: being named by the data does
/// not make a key an admin's.
#[test]
fn a_bound_pattern_still_meets_its_constraints() {
    let m = data_and_key(1, 1, &value("admin"));
    assert!(m.check(&n("/d/admin"), &n("/k/admin")));
    assert!(!m.check(&n("/d/bob"), &n("/k/bob")));
}

/// Two ways to read the data name; only the second one's binding fits the
/// key. What the first bound is forgotten.
#[test]
fn every_reading_of_the_data_name_is_tried_with_its_own_bindings() {
    // /<1>/<3> and /<3>/<1>, both signed by /k/<1>.
    let m = model(
        1,
        &[
            [lit(5, "k"), pat(1, 1, &[]), pat(3, 3, &[])].concat(),
            pat(2, 4, &[]),
            num(tn::KEY_NODE_ID, 6),
            pat(4, 1, &[]),
            num(tn::KEY_NODE_ID, 6),
            pat(6, 1, &[]),
            vec![],
        ],
    );
    assert!(m.check(&n("/a/b"), &n("/k/a")));
    assert!(m.check(&n("/a/b"), &n("/k/b")));
    assert!(!m.check(&n("/a/b"), &n("/k/c")));
    assert_eq!(
        m.matching_pair(&n("/a/b"), &n("/k/b"), &UserFnRegistry::new()),
        Some((4, 6))
    );
}

/// The key name is walked again for each reading of the data name, all under
/// one budget: many readings do not multiply what a crafted pair costs.
#[test]
fn one_budget_covers_the_whole_check() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // A full binary tree of depth 6, every leaf both data and key, every
    // edge asking `$n`: 64 readings of the data, 64 of the key for each.
    let mut nodes = Vec::new();
    for id in 0..127u8 {
        nodes.push(if id < 63 {
            [
                pat(2 * id + 1, 200, &call_value("$n")),
                pat(2 * id + 2, 201, &call_value("$n")),
            ]
            .concat()
        } else {
            // Signed by the root of the tree, which no key of this length is.
            num(tn::KEY_NODE_ID, 0)
        });
    }
    let m = model(0, &nodes);
    let calls = Arc::new(AtomicUsize::new(0));
    let mut fns = UserFnRegistry::new();
    let seen = Arc::clone(&calls);
    fns.register(
        "$n",
        Arc::new(move |_: &NameComponent, _: &[NameComponent]| {
            seen.fetch_add(1, Ordering::Relaxed);
            true
        }),
    );
    let name = n("/a/b/c/d/e/f");
    assert!(!m.check_with(&name, &name, &fns));
    // 126 edges of the data tree, and 64 × 126 of the key's.
    assert_eq!(calls.load(Ordering::Relaxed), 126 + 64 * 126);

    // 625 readings of each name, 650 edges a walk: over 400,000 without it.
    let wide = wide_model();
    calls.store(0, Ordering::Relaxed);
    assert!(!wide.check_with(&n("/a/b"), &n("/a/b"), &fns));
    let calls = calls.load(Ordering::Relaxed);
    assert!(calls <= 110_000, "{calls} edges tried in one check");
}

/// `$name("x")`.
fn call_value(name: &str) -> Vec<u8> {
    tlv(
        tn::USER_FN_CALL,
        &[
            tlv(tn::USER_FN_ID, name.as_bytes()),
            tlv(tn::FN_ARGS, &value("x")),
        ]
        .concat(),
    )
}

/// 25 patterns at each of two steps: 625 readings of a name of two
/// components, each signed by the start node.
fn wide_model() -> LvsModel {
    count_warnings();
    let id = |i: usize| tlv(tn::NODE_ID, &(i as u16).to_be_bytes());
    let edge = |dest: usize| {
        let option = tlv(tn::CONSTRAINT, &tlv(tn::CONS_OPTION, &call_value("$n")));
        tlv(
            tn::PATTERN_EDGE,
            &[id(dest), num(tn::PATTERN_TAG, 9), option].concat(),
        )
    };
    let mut out = [
        tlv(tn::VERSION, &(LVS_VERSION as u32).to_be_bytes()),
        id(0),
        num(tn::NAMED_PATTERN_NUM, 0),
    ]
    .concat();
    for i in 0..1 + 25 + 625 {
        let mut fields = id(i);
        if i < 26 {
            (1..=25).for_each(|k| fields.extend(edge(25 * i + k)));
        } else {
            fields.extend(num(tn::KEY_NODE_ID, 0));
        }
        out.extend(tlv(tn::NODE, &fields));
    }
    LvsModel::decode(&out).unwrap()
}

thread_local! {
    /// The warnings of target `ndn_security::lvs` this test's thread gave.
    static WARNED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Install [`Warnings`] for every thread. [`wide_model`] does, so no test
/// runs a check out of budget before: the first warning given on a thread
/// without a subscriber would turn that warning off for all.
fn count_warnings() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| tracing::subscriber::set_global_default(Warnings).unwrap());
}

/// Counts the warnings of target `ndn_security::lvs` in [`WARNED`].
struct Warnings;

impl tracing::Subscriber for Warnings {
    fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
        *m.level() == tracing::Level::WARN && m.target() == "ndn_security::lvs"
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, _: &tracing::Event<'_>) {
        WARNED.set(WARNED.get() + 1);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// A refusal for want of budget is no verdict of the schema's: it is said,
/// once for a model, since crafted names could repeat it at will.
#[test]
fn an_exhausted_budget_is_warned_of_once() {
    let mut fns = UserFnRegistry::new();
    fns.register(
        "$n",
        Arc::new(|_: &NameComponent, _: &[NameComponent]| true),
    );
    let wide = wide_model();
    // With one test thread, another test's warnings may be counted already.
    let before = WARNED.get();
    assert!(!wide.check_with(&n("/a"), &n("/a"), &fns));
    assert_eq!(WARNED.get(), before, "a plain refusal");
    for _ in 0..3 {
        assert!(!wide.check_with(&n("/a/b"), &n("/a/b"), &fns));
    }
    assert_eq!(WARNED.get(), before + 1);
}

/// The binary format demands a tree (`binary-format.rst`, "Sanity Check").
#[test]
fn a_model_that_is_no_tree_is_refused() {
    for nodes in [
        // Two edges to one node.
        vec![[lit(1, "a"), lit(1, "b")].concat(), vec![]],
        // A loop.
        vec![pat(1, 1, &[]), pat(0, 2, &[])],
    ] {
        assert!(matches!(
            LvsModel::decode(&wire(2, &nodes)),
            Err(LvsError::NotATree { .. })
        ));
    }
}

// ── The in-tree compiler ───────────────────────────────────────────────────

#[test]
fn a_capture_ties_the_data_to_its_signer() {
    let m = compile_lvs(
        "#key: /\"net\"/<router>/\"KEY\"/_\n\
         #lsa: /\"net\"/<router>/\"LSA\"/_ <= #key",
    )
    .unwrap();
    assert!(m.check(&n("/net/r1/LSA/1"), &n("/net/r1/KEY/k")));
    assert!(!m.check(&n("/net/r1/LSA/1"), &n("/net/r2/KEY/k")));

    let twice = compile_lvs("#k: /\"k\"\n#d: /<x>/\"to\"/<x> <= #k").unwrap();
    assert!(twice.check(&n("/a/to/a"), &n("/k")));
    assert!(!twice.check(&n("/a/to/b"), &n("/k")));
}

/// `_` and `_x` are temporary, as in python-ndn, and tie nothing.
#[test]
fn an_underscore_name_is_temporary() {
    let m = compile_lvs(
        "#key: /\"net\"/_router/\"KEY\"/_\n\
         #lsa: /\"net\"/_/\"LSA\"/_number <= #key",
    )
    .unwrap();
    assert_eq!(m.named_pattern_cnt, 0);
    assert!(m.check(&n("/net/r1/LSA/1"), &n("/net/r2/KEY/k")));

    // A rule signed by itself walks the same edges twice.
    let own = compile_lvs("#root: /\"net\"/\"KEY\"/_/_ <= #root").unwrap();
    assert!(own.check(&n("/net/KEY/k2/v2"), &n("/net/KEY/k1/v1")));
    let same = compile_lvs("#root: /\"net\"/\"KEY\"/<k>/_ <= #root").unwrap();
    assert!(same.check(&n("/net/KEY/k1/v2"), &n("/net/KEY/k1/v1")));
    assert!(!same.check(&n("/net/KEY/k2/v2"), &n("/net/KEY/k1/v1")));
}

/// A `_x` repeated where a capture would tie reads as if it did.
#[test]
fn a_repeated_temporary_name_does_not_compile() {
    for source in [
        "#key: /\"net\"/_x/\"KEY\"/_\n#lsa: /\"net\"/_x/\"LSA\"/_ <= #key",
        "#key: /\"k\"\n#two: /_x/\"to\"/_x <= #key",
        "#root: /\"k\"/_x <= #root",
        "#a: /\"a\"\n#b: /\"b\"/_x\n#d: /\"d\"/_x <= #a, #b",
    ] {
        let err = compile_lvs(source).unwrap_err().to_string();
        assert!(err.contains("<x>") && err.contains("_x"), "{err}");
    }
    // Rules that do not sign one another may use one name.
    compile_lvs("#k: /\"k\"\n#a: /\"a\"/_x <= #k\n#b: /\"b\"/_x <= #k").unwrap();
}

/// A capture that ties nothing is a typo, and one would open the schema.
#[test]
fn a_loose_capture_does_not_compile() {
    for source in [
        "#key: /\"net\"/<ruoter>/\"KEY\"\n#lsa: /\"net\"/<router>/\"LSA\" <= #key",
        // Shared, but by rules that do not sign one another.
        "#k: /\"k\"\n#a: /\"a\"/<x> <= #k\n#b: /\"b\"/<x> <= #k",
        // Tied in other rules, not in `#adv`, whose signer has none.
        "#site: /\"s\"/<x>/\"KEY\"\n#doc: /\"s\"/<x>/\"doc\" <= #site\n\
         #key: /\"k\"\n#adv: /\"adv\"/<x> <= #key",
    ] {
        let err = compile_lvs(source).unwrap_err().to_string();
        assert!(err.contains("ties nothing"), "{err}");
    }
    // Enough: one signer of several, or a rule this one signs.
    compile_lvs(
        "#root: /\"r\"\n#admin: /\"admin\"/_ <= #root\n#user: /\"user\"/<u> <= #admin\n\
         #doc: /\"doc\"/<u> <= #user, #admin",
    )
    .unwrap();
    for bad in ["<>", "<_x>", "<**x>", "<!x>", "<x", "<a b>"] {
        assert!(
            compile_lvs(&format!("#a: /{bad}/{bad} <= #a")).is_err(),
            "{bad}"
        );
    }
}

/// The text of a model says what binds, and compiles to the same verdicts.
#[test]
fn to_text_keeps_the_bindings() {
    let dv = dv_schema();
    let text = dv.to_text();
    assert!(
        text.contains(
            "#advertisement_data: /\"localhop\"/<net10>/<router>/\"keyword=DV\"/\"keyword=ADV\"/_ <= "
        ),
        "{text}"
    );

    let source = "#key: /\"net\"/<router>/\"KEY\"/_\n\
                  #lsa: /\"net\"/<router>/\"LSA\"/<n>/<n> <= #key\n";
    let m = compile_lvs(source).unwrap();
    assert_eq!(m.to_text(), source);
    assert_eq!(compile_lvs(&m.to_text()).unwrap().to_text(), source);
}

/// Two tags with one identifier are two patterns, and are written so.
#[test]
fn to_text_never_merges_two_patterns() {
    let symbol = |tag: u8| {
        tlv(
            tn::TAG_SYMBOL,
            &[num(tn::PATTERN_TAG, tag), tlv(tn::IDENTIFIER, b"x")].concat(),
        )
    };
    // /<1>/<2> signed by /k/<1>/<2>
    let mut bytes = wire(
        2,
        &[
            [lit(3, "k"), pat(1, 1, &[])].concat(),
            pat(2, 2, &[]),
            num(tn::KEY_NODE_ID, 5),
            pat(4, 1, &[]),
            pat(5, 2, &[]),
            vec![],
        ],
    );
    bytes.extend(symbol(1));
    bytes.extend(symbol(2));
    let m = LvsModel::decode(&bytes).unwrap();
    assert!(m.check(&n("/a/b"), &n("/k/a/b")));
    assert_eq!(m.to_text(), "#n2: /<1>/<2> <= #n5\n#n5: /\"k\"/<1>/<2>\n");
    let again = compile_lvs(&m.to_text()).unwrap();
    assert!(again.check(&n("/a/b"), &n("/k/a/b")));
    assert!(!again.check(&n("/a/b"), &n("/k/a/a")));
}
