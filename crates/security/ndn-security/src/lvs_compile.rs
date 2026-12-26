//! Native textual **LightVerSec compiler** (G8 part 2): LVS source → the binary
//! [`LvsModel`], so a trust schema can be authored in-tree without python-ndn.
//!
//! The binary is for ndn-rs nodes. It is written in python-ndn's format but without the
//! nodes' parent ids, which ndnd and NDNts demand and python-ndn walks back by: they refuse
//! it. Compile with python-ndn for a schema that other stacks are to enforce.
//!
//! ## Grammar (the deployable core)
//!
//! ```text
//! // line comment
//! #rule_id: /comp/comp/...  [ <= #signer_id, #signer_id ]
//! ```
//!
//! A component is one of:
//!
//! - a quoted **literal** (`"KEY"`): one name component in NDN URI form, as in python-ndn —
//!   `"KEY"` is generic, `"32=trust-context"` a keyword component, `"v=1"` a version;
//! - a **capture** (`<router>`): any one component, the same one wherever the capture stands
//!   in a rule and in the rule that signs it. It is python-ndn's bare `router`, written as in
//!   the native rules ([`SchemaRule`](crate::SchemaRule)). In each rule it must stand twice, or
//!   stand in one of its signers or in a rule it signs too, else it ties nothing there, which is
//!   a **compile error**: it is a typo, and would leave the rule open;
//! - a **temporary pattern** (`_`, or `_name`, the name being for the reader only): any one
//!   component, tied to nothing, as in python-ndn. The same `_name` twice in a rule, or in a
//!   rule and its signer, reads as if it tied them and is a **compile error**.
//!
//! An unquoted bareword is a **compile error** (it would silently change the trust graph on
//! a typo). `<=` lists the rules whose keys may sign data matching this rule. Example, where
//! any admin signs a user's certificate and a user signs only his own documents:
//!
//! ```text
//! #root:  /"ndn"/"KEY"/_/_/_
//! #admin: /"ndn"/"admin"/_/"KEY"/_/_/_     <= #root
//! #user:  /"ndn"/"user"/<user>/"KEY"/_/_/_ <= #admin
//! #doc:   /"ndn"/"doc"/<user>/_title       <= #user
//! ```
//!
//! Each rule lowers to a chain of nodes from the shared start: rules share every step of
//! their common prefix — a literal is a value edge, a pattern a pattern edge, shared between
//! rules with the same literal, the same capture, or both a temporary pattern there — so the
//! binary is a trie and a rule costs only the steps no earlier rule took. A capture has one
//! tag throughout, numbered from 1; every temporary pattern edge has its own above them, and
//! no symbol: NDNts names patterns by their symbols, and would tie two of one name.
//! Signing relations become the data node's key-node
//! constraints, and each rule's terminal node carries the rule id as its rule name
//! (so [`LvsModel::to_text`] and `explain` can say which rule matched). The result
//! round-trips through [`LvsModel::decode`], so the evaluator and the user-function
//! dispatch seam (`$eq`, …) apply unchanged.
//!
//! **Deferred** (compile errors): inline constraints (`& {...}` / `$eq(...)` in source — the
//! *runtime* supports user functions, the compiler doesn't emit them yet) and `#id` pattern
//! references (inlining one rule's pattern into another).

use bytes::BytesMut;
use ndn_packet::{Name, NameComponent};
use ndn_tlv::TlvWriter;

use crate::lvs::{LVS_VERSION, LvsError, LvsModel, is_capture_name, type_number as tn};

/// Why an LVS source failed to compile.
#[derive(Debug, thiserror::Error)]
pub enum LvsCompileError {
    #[error("line {line}: {msg}")]
    Syntax { line: usize, msg: String },
    #[error("rule '{rule}' signs with unknown rule '{signer}'")]
    UnknownSigner { rule: String, signer: String },
    #[error("duplicate rule '{0}'")]
    DuplicateRule(String),
    #[error(
        "rule '{rule}': capture <{name}> ties nothing there: it stands once, and in no rule that \
         signs or is signed by this one (write _ for any component)"
    )]
    LooseCapture { rule: String, name: String },
    #[error(
        "rule '{rule}': _{name} stands more than once in it or its signers, and ties nothing \
         (write <{name}> for one same component, or _ for any)"
    )]
    RepeatedTemporary { rule: String, name: String },
    /// The emitted binary did not re-parse — an internal lowering bug.
    #[error("internal: emitted schema did not decode: {0}")]
    Lowering(#[from] LvsError),
}

/// One parsed component of a rule's name pattern.
#[derive(PartialEq)]
enum Comp {
    Literal(NameComponent),
    /// `<name>`: one component throughout a check.
    Capture(String),
    /// `_name`, or `_` with an empty name: any component.
    Any(String),
}

struct Rule {
    id: String,
    pattern: Vec<Comp>,
    signers: Vec<String>,
}

/// Compile LVS `source` to the binary trust-schema model.
pub fn compile(source: &str) -> Result<LvsModel, LvsCompileError> {
    Ok(build(source)?.1)
}

/// Compile LVS `source` to the binary TLV consumed by [`LvsModel::decode`] /
/// `TrustSchema::from_lvs_binary` (by ndn-rs only; see the module docs).
pub fn compile_to_binary(source: &str) -> Result<Vec<u8>, LvsCompileError> {
    Ok(build(source)?.0)
}

fn build(source: &str) -> Result<(Vec<u8>, LvsModel), LvsCompileError> {
    let rules = parse(source)?;
    let wire = lower(&rules)?;
    check_ties(&rules)?;
    let model = LvsModel::decode(&wire)?;
    Ok((wire, model))
}

/// Refuse a pattern whose name says other than what it does: a capture that
/// ties nothing in its rule, and a temporary name repeated where a capture
/// would tie.
fn check_ties(rules: &[Rule]) -> Result<(), LvsCompileError> {
    for rule in rules {
        let signs = |signer: &Rule, data: &Rule| data.signers.contains(&signer.id);
        for comp in &rule.pattern {
            let twice = rule.pattern.iter().filter(|c| *c == comp).count() > 1;
            let in_signer = || {
                let mut signers = rules.iter().filter(|other| signs(other, rule));
                signers.any(|s| s.pattern.contains(comp))
            };
            let in_signed = || {
                let mut signed = rules.iter().filter(|other| signs(rule, other));
                signed.any(|d| d.pattern.contains(comp))
            };
            match comp {
                Comp::Capture(name) if !twice && !in_signer() && !in_signed() => {
                    return Err(LvsCompileError::LooseCapture {
                        rule: rule.id.clone(),
                        name: name.clone(),
                    });
                }
                Comp::Any(name) if !name.is_empty() && (twice || in_signer()) => {
                    return Err(LvsCompileError::RepeatedTemporary {
                        rule: rule.id.clone(),
                        name: name.clone(),
                    });
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn parse(source: &str) -> Result<Vec<Rule>, LvsCompileError> {
    let mut rules: Vec<Rule> = Vec::new();
    for (i, raw) in source.lines().enumerate() {
        let line = i + 1;
        // Strip `//` comments and surrounding whitespace; skip blanks.
        let text = raw.split("//").next().unwrap_or("").trim();
        if text.is_empty() {
            continue;
        }
        let syntax = |msg: &str| LvsCompileError::Syntax {
            line,
            msg: msg.to_string(),
        };

        let id_rest = text
            .strip_prefix('#')
            .ok_or_else(|| syntax("rule must start with '#'"))?;
        let (id, rest) = id_rest
            .split_once(':')
            .ok_or_else(|| syntax("expected ':' after rule id"))?;
        let id = id.trim().to_string();
        if id.is_empty() {
            return Err(syntax("empty rule id"));
        }

        // Split off the optional `<= signers` tail.
        let (pattern_str, signers) = match rest.split_once("<=") {
            Some((p, s)) => {
                let signers = s
                    .split(',')
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(|t| t.strip_prefix('#').unwrap_or(t).to_string())
                    .collect();
                (p, signers)
            }
            None => (rest, Vec::new()),
        };

        let mut pattern = Vec::new();
        for seg in pattern_str
            .split('/')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            pattern.push(parse_comp(seg).ok_or_else(|| syntax("malformed component"))?);
        }
        if pattern.is_empty() {
            return Err(syntax("rule has no name components"));
        }
        if rules.iter().any(|r| r.id == id) {
            return Err(LvsCompileError::DuplicateRule(id));
        }
        rules.push(Rule {
            id,
            pattern,
            signers,
        });
    }
    Ok(rules)
}

fn parse_comp(seg: &str) -> Option<Comp> {
    if let Some(inner) = seg.strip_prefix('"') {
        let lit = inner.strip_suffix('"')?;
        // Exactly one component in NDN URI form (`"a/b"` cannot occur: patterns are split
        // on `/` first).
        let name: Name = format!("/{lit}").parse().ok()?;
        let [comp] = name.components() else {
            return None;
        };
        return Some(Comp::Literal(comp.clone()));
    }
    if let Some(name) = seg.strip_prefix('_') {
        return Some(Comp::Any(name.to_string()));
    }
    if let Some(name) = seg.strip_prefix('<') {
        let name = name.strip_suffix('>')?;
        return is_capture_name(name).then(|| Comp::Capture(name.to_string()));
    }
    // Reject barewords: a literal must be quoted (`"KEY"`), a capture bracketed (`<x>`) and a
    // temporary pattern underscore-led (`_x`). Silently treating an unquoted token as either
    // lets a typo change the trust graph without error — unacceptable for a security schema.
    None
}

/// One node under construction, indexed by node id (== array position, as the decoder
/// requires).
#[derive(Default)]
struct NodeB {
    rule_names: Vec<String>,
    value_edges: Vec<(NameComponent, u64)>, // (literal component, dest id)
    /// (a capture's tag, `None` for a temporary pattern; dest id).
    pattern_edges: Vec<(Option<u64>, u64)>,
    key_nodes: Vec<u64>, // sign constraints (signer terminal node ids)
}

fn lower(rules: &[Rule]) -> Result<Vec<u8>, LvsCompileError> {
    let mut nodes: Vec<NodeB> = vec![NodeB::default()]; // node 0 = start
    let mut terminal: std::collections::HashMap<&str, u64> = std::collections::HashMap::new();
    let mut captures: Vec<&str> = Vec::new(); // tag `i + 1` is `captures[i]`

    // Pass 1: one chain per rule from the shared start node, as a trie: a step
    // an earlier rule already took from the same node — the same literal, the
    // same capture, or a temporary pattern — is shared, so
    // `/"ns"/_/_/"KEY"/_/"approve"` and `…/"deny"` part only at their
    // last step. That keeps the binary small without changing what any name
    // reaches or binds.
    for rule in rules {
        let mut cur = 0u64;
        for comp in &rule.pattern {
            let new = nodes.len() as u64;
            let node = &mut nodes[cur as usize];
            cur = match comp {
                Comp::Literal(v) => shared_step(&mut node.value_edges, v, new),
                Comp::Any(_) => shared_step(&mut node.pattern_edges, &None, new),
                Comp::Capture(name) => {
                    let known = captures.iter().position(|c| c == name);
                    let at = known.unwrap_or_else(|| {
                        captures.push(name);
                        captures.len() - 1
                    });
                    shared_step(&mut node.pattern_edges, &Some(at as u64 + 1), new)
                }
            };
            if cur == new {
                nodes.push(NodeB::default());
            }
        }
        terminal.insert(rule.id.as_str(), cur);
        nodes[cur as usize].rule_names.push(rule.id.clone());
    }

    // Pass 2: resolve signing relations to the signer rules' terminal nodes.
    for rule in rules {
        let data_node = terminal[rule.id.as_str()];
        for signer in &rule.signers {
            let key_node =
                *terminal
                    .get(signer.as_str())
                    .ok_or_else(|| LvsCompileError::UnknownSigner {
                        rule: rule.id.clone(),
                        signer: signer.clone(),
                    })?;
            nodes[data_node as usize].key_nodes.push(key_node);
        }
    }

    Ok(emit(&nodes, &captures))
}

/// Where `step` leads among `edges`: where it already does, else to `new`.
fn shared_step<S: Clone + PartialEq>(edges: &mut Vec<(S, u64)>, step: &S, new: u64) -> u64 {
    if let Some((_, dest)) = edges.iter().find(|(s, _)| s == step) {
        return *dest;
    }
    edges.push((step.clone(), new));
    new
}

fn emit(nodes: &[NodeB], captures: &[&str]) -> Vec<u8> {
    let mut out = BytesMut::new();
    write_uint(&mut out, tn::VERSION, LVS_VERSION);
    write_uint(&mut out, tn::NODE_ID, 0); // start node
    write_uint(&mut out, tn::NAMED_PATTERN_NUM, captures.len() as u64);
    let mut temporary = captures.len() as u64;

    for (id, node) in nodes.iter().enumerate() {
        let mut nb = BytesMut::new();
        write_uint(&mut nb, tn::NODE_ID, id as u64);
        for rule in &node.rule_names {
            write_tlv(&mut nb, tn::IDENTIFIER, rule.as_bytes());
        }
        for (value, dest) in &node.value_edges {
            let mut ve = BytesMut::new();
            write_uint(&mut ve, tn::NODE_ID, *dest);
            write_component_value(&mut ve, value);
            write_tlv(&mut nb, tn::VALUE_EDGE, &ve);
        }
        for (tag, dest) in &node.pattern_edges {
            let tag = tag.unwrap_or_else(|| {
                temporary += 1;
                temporary
            });
            let mut pe = BytesMut::new();
            write_uint(&mut pe, tn::NODE_ID, *dest);
            write_uint(&mut pe, tn::PATTERN_TAG, tag);
            write_tlv(&mut nb, tn::PATTERN_EDGE, &pe);
        }
        for key in &node.key_nodes {
            write_uint(&mut nb, tn::KEY_NODE_ID, *key);
        }
        write_tlv(&mut out, tn::NODE, &nb);
    }

    // Tag symbols give the captures a readable identifier in the model.
    for (i, ident) in captures.iter().enumerate() {
        let mut ts = BytesMut::new();
        write_uint(&mut ts, tn::PATTERN_TAG, i as u64 + 1);
        write_tlv(&mut ts, tn::IDENTIFIER, ident.as_bytes());
        write_tlv(&mut out, tn::TAG_SYMBOL, &ts);
    }
    out.to_vec()
}

fn write_tlv(buf: &mut BytesMut, typ: u64, value: &[u8]) {
    let mut w = TlvWriter::new();
    w.write_tlv(typ, value);
    buf.extend_from_slice(&w.finish());
}

fn write_uint(buf: &mut BytesMut, typ: u64, value: u64) {
    let be: Vec<u8> = if value <= u8::MAX as u64 {
        vec![value as u8]
    } else if value <= u16::MAX as u64 {
        (value as u16).to_be_bytes().to_vec()
    } else if value <= u32::MAX as u64 {
        (value as u32).to_be_bytes().to_vec()
    } else {
        value.to_be_bytes().to_vec()
    };
    write_tlv(buf, typ, &be);
}

/// `COMPONENT_VALUE` wraps a full NameComponent TLV (`type len value`).
fn write_component_value(buf: &mut BytesMut, value: &NameComponent) {
    let mut nc = TlvWriter::new();
    nc.write_tlv(value.typ, &value.value);
    write_tlv(buf, tn::COMPONENT_VALUE, &nc.finish());
}

#[cfg(test)]
mod tests {
    use super::*;
    use ndn_packet::Name;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    #[test]
    fn compiles_a_hierarchical_schema_and_enforces_it() {
        // root signs admin; admin signs docs. `_x` is a wildcard.
        let src = r#"
            // a small hierarchy
            #root:  /"site"/"KEY"/_
            #admin: /"site"/"admin"/_/"KEY"/_keyid   <= #root
            #doc:   /"site"/_user/"doc"/_name        <= #admin
        "#;
        let model = compile(src).expect("compiles");

        // A doc is signed by an admin key.
        let doc = n("/site/alice/doc/readme");
        let admin_key = n("/site/admin/k7/KEY/x");
        assert!(model.check(&doc, &admin_key), "admin key may sign a doc");

        // An admin cert is signed by the root key.
        let root_key = n("/site/KEY/r1");
        assert!(
            model.check(&admin_key, &root_key),
            "root key may sign an admin cert"
        );

        // A doc may NOT be signed by the root key directly (no such signing edge).
        assert!(
            !model.check(&doc, &root_key),
            "root may not sign a doc directly"
        );
        // A name outside the schema is rejected.
        assert!(!model.check(&n("/other/thing"), &admin_key));
    }

    #[test]
    fn binary_is_decodable_and_unknown_signer_errors() {
        let bin = compile_to_binary(r#"#a: /"x"/_"#).expect("compiles");
        assert!(LvsModel::decode(&bin).is_ok(), "emits decodable binary");

        let err = compile(r#"#a: /"x" <= #ghost"#).unwrap_err();
        assert!(matches!(err, LvsCompileError::UnknownSigner { .. }));

        let dup = compile("#a: /\"x\"\n#a: /\"y\"").unwrap_err();
        assert!(matches!(dup, LvsCompileError::DuplicateRule(_)));

        let bad = compile("a: /\"x\"").unwrap_err();
        assert!(matches!(bad, LvsCompileError::Syntax { .. }));

        // A bareword component (unquoted, not `_`-led) is a compile error, not a literal.
        let bareword = compile("#a: /KEY/_").unwrap_err();
        assert!(
            matches!(bareword, LvsCompileError::Syntax { .. }),
            "bareword must error"
        );
    }

    #[test]
    fn literals_are_uri_components_and_rules_are_named() {
        let src = r#"
            #root: /"net"/"KEY"/_k
            #ctx:  /"net"/"32=trust-context"/_v <= #root
        "#;
        let model = compile(src).expect("compiles");
        let root = n("/net/KEY/r");
        // The keyword literal matches the typed RDR component, not a generic lookalike.
        let ctx = Name::from_components([
            NameComponent::generic(bytes::Bytes::from_static(b"net")),
            NameComponent::keyword(bytes::Bytes::from_static(b"trust-context")),
            NameComponent::version(1),
        ]);
        assert!(model.check(&ctx, &root));
        assert!(!model.check(&n("/net/trust-context/v=1"), &root));

        let (data_node, key_node) = model
            .matching_pair(&ctx, &root, &crate::lvs::UserFnRegistry::new())
            .unwrap();
        assert_eq!(model.node_label(data_node), "#ctx");
        assert_eq!(model.node_label(key_node), "#root");
        assert_eq!(
            model.node_pattern(data_node).as_deref(),
            Some("/\"net\"/\"keyword=trust-context\"/_")
        );

        // The rendered text is source the compiler accepts, with the same verdicts.
        let text = model.to_text();
        assert_eq!(
            text,
            "#root: /\"net\"/\"KEY\"/_\n#ctx: /\"net\"/\"keyword=trust-context\"/_ <= #root\n"
        );
        let again = compile(&text).expect("rendered text recompiles");
        assert!(again.check(&ctx, &root));
        assert!(!again.check(&root, &root));
    }

    #[test]
    fn walk_is_bounded_against_crafted_names() {
        // A schema with overlapping pattern edges + a long name must not blow up: the walk
        // budget caps it. (Compile a chain of unconstrained vars, then check a long name.)
        let src = "#a: /_/_/_/_/_/_/_/_";
        let model = compile(src).expect("compiles");
        let long: ndn_packet::Name = "/a/b/c/d/e/f/g/h/i/j/k/l".parse().unwrap();
        // Just must terminate quickly without panicking; result value is unimportant here.
        let _ = model.check(&long, &long);
    }

    /// Rules that part only at their last step share the steps before it —
    /// patterns included — and every verdict stays what each rule says.
    #[test]
    fn rules_share_their_common_steps_without_changing_verdicts() {
        let src = r#"
            #admin:   /"ns"/"admin"/_/"KEY"/_
            #approve: /"ns"/_/_device/"KEY"/_/"approve"/_ <= #admin
            #deny:    /"ns"/_/_device/"KEY"/_/"deny"/_ <= #admin
        "#;
        let model = compile(src).expect("compiles");
        // start, ns, admin chain (4), shared request-key chain (4), two tails (2 each).
        assert_eq!(model.nodes.len(), 1 + 1 + 4 + 4 + 2 + 2);
        let admin = n("/ns/admin/desk/KEY/k");
        for verb in ["approve", "deny"] {
            let decision = n(&format!("/ns/node/relay/KEY/r/{verb}/id"));
            assert!(model.check(&decision, &admin), "{verb}");
            assert!(
                !model.check(&decision, &n("/ns/member/x/KEY/k")),
                "{verb} by a member"
            );
        }
        assert!(!model.check(&n("/ns/node/relay/KEY/r/other/id"), &admin));
        assert_eq!(
            compile(&model.to_text()).expect("recompiles").nodes.len(),
            model.nodes.len()
        );
    }
}
