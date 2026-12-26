//! LightVerSec (LVS) binary trust-schema parser and evaluator.
//!
//! Imports the TLV binary format defined by python-ndn
//! (<https://python-ndn.readthedocs.io/en/latest/src/lvs/binary-format.html>)
//! and read by NDNts `@ndn/lvs` and ndnd: their models load here. What the
//! in-tree compiler makes does not load there (see
//! [`lvs_compile`](crate::lvs_compile)).
//!
//! Supports the full TLV parse, tree-walk evaluation of
//! `(data_name, key_name)` pairs, `ConstraintOption::Value` and
//! `ConstraintOption::Tag`, and `SignConstraint`. A named pattern (numbered
//! up to `NamedPatternCnt`) stands for one component throughout a check:
//! what the data name binds, the rest of it and the key name must repeat.
//! A temporary pattern matches any component and is shared with nothing.
//!
//! `ConstraintOption::UserFnCall` is not dispatched;
//! `TrustSchema::from_lvs_binary` returns
//! [`LvsError::UserFunctionsNotSupported`] when the decoded model uses any
//! user function so loading is fail-closed. Only LVS binary version
//! `0x00011000` is accepted; other versions yield
//! [`LvsError::UnsupportedVersion`]. Import-only — no round-trip to wire.
//!
//! `TrustSchema::from_lvs_binary`: crate::TrustSchema::from_lvs_binary

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use ndn_packet::{Name, NameComponent};

/// Most nodes one check visits, over the walk of the data name and every walk
/// of the key name (DoS guard: a schema with overlapping pattern edges
/// branches ~k^depth on a crafted name). Beyond it the pair is refused.
const MAX_WALK_STEPS: u32 = 100_000;

/// LVS binary format version supported by this parser.
///
/// Must match python-ndn's `binary.VERSION`. See the module docs for
/// version-compatibility rules.
pub const LVS_VERSION: u64 = 0x0001_1000;

/// LVS TLV type numbers (mirrors python-ndn's `TypeNumber`).
pub mod type_number {
    pub const COMPONENT_VALUE: u64 = 0x21;
    pub const PATTERN_TAG: u64 = 0x23;
    pub const NODE_ID: u64 = 0x25;
    pub const USER_FN_ID: u64 = 0x27;
    pub const IDENTIFIER: u64 = 0x29;
    pub const USER_FN_CALL: u64 = 0x31;
    pub const FN_ARGS: u64 = 0x33;
    pub const CONS_OPTION: u64 = 0x41;
    pub const CONSTRAINT: u64 = 0x43;
    pub const VALUE_EDGE: u64 = 0x51;
    pub const PATTERN_EDGE: u64 = 0x53;
    pub const KEY_NODE_ID: u64 = 0x55;
    pub const PARENT_ID: u64 = 0x57;
    pub const VERSION: u64 = 0x61;
    pub const NODE: u64 = 0x63;
    pub const TAG_SYMBOL: u64 = 0x67;
    pub const NAMED_PATTERN_NUM: u64 = 0x69;
}

/// Errors raised while parsing or checking an LVS binary model.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LvsError {
    #[error("truncated TLV: {0}")]
    Truncated(&'static str),
    #[error("TLV length mismatch at offset {offset}: claimed {claimed}, available {available}")]
    LengthMismatch {
        offset: usize,
        claimed: usize,
        available: usize,
    },
    #[error("unexpected TLV type 0x{actual:x}, expected 0x{expected:x}")]
    UnexpectedType { actual: u64, expected: u64 },
    #[error("unsupported LVS binary version 0x{actual:x} (expected 0x{expected:x})")]
    UnsupportedVersion { actual: u64, expected: u64 },
    #[error("node id {node_id} out of range (model has {n} nodes)")]
    NodeIdOutOfRange { node_id: u64, n: usize },
    #[error("node at index {idx} has id {id} (must equal its index)")]
    NodeIdMismatch { idx: usize, id: u64 },
    #[error("node {node_id} has more than one way in (the nodes must form a tree)")]
    NotATree { node_id: u64 },
    #[error("ConstraintOption must have exactly one of Value/Tag/UserFn")]
    MalformedConstraintOption,
    #[error("invalid UTF-8 in identifier")]
    BadIdentifier,
    /// The model uses `$eq`/`$regex` or other user functions that ndn-rs does
    /// not yet dispatch. Loading such a schema via `TrustSchema::from_lvs_binary`
    /// is rejected to prevent fail-open behaviour. Use [`LvsModel::decode`]
    /// directly if you need to inspect or test a schema that contains user
    /// functions.
    #[error(
        "LVS schema uses user functions ($eq, $regex, …) not supported in this version; use LvsModel::decode() to inspect without enforcing"
    )]
    UserFunctionsNotSupported,
}

/// A parsed LVS trust schema.
///
/// See the module docs for which LVS features are supported. Construct via
/// [`LvsModel::decode`] (typically via
/// [`crate::TrustSchema::from_lvs_binary`]).
#[derive(Debug, Clone)]
pub struct LvsModel {
    pub version: u64,
    pub start_id: u64,
    pub named_pattern_cnt: u64,
    pub nodes: Vec<LvsNode>,
    pub tag_symbols: Vec<LvsTagSymbol>,
    /// True if any `PatternEdge` constraint references a `UserFnCall`.
    /// Callers that require exact parity with python-ndn should refuse
    /// to load such schemas until user-function dispatch lands.
    uses_user_functions: bool,
    /// A check of this model has run out of budget, which was logged.
    ran_out: Arc<AtomicBool>,
}

#[derive(Debug, Clone)]
pub struct LvsNode {
    pub id: u64,
    pub parent: Option<u64>,
    pub rule_names: Vec<String>,
    pub value_edges: Vec<LvsValueEdge>,
    pub pattern_edges: Vec<LvsPatternEdge>,
    pub sign_constraints: Vec<u64>,
}

#[derive(Debug, Clone)]
pub struct LvsValueEdge {
    pub dest: u64,
    /// The exact `NameComponent` this edge matches, parsed from the
    /// pre-encoded `COMPONENT_VALUE` TLV field in the binary format. The
    /// wire layout is `COMPONENT_VALUE[length][NameComponentTLV]`, so the
    /// value bytes themselves are a full `t+l+v` NameComponent.
    pub value: NameComponent,
}

#[derive(Debug, Clone)]
pub struct LvsPatternEdge {
    pub dest: u64,
    pub tag: u64,
    pub constraints: Vec<LvsConstraint>,
}

/// A disjunction of options; the edge matches only if every constraint's
/// option-set is satisfied (CNF: AND of ORs).
#[derive(Debug, Clone)]
pub struct LvsConstraint {
    pub options: Vec<LvsConstraintOption>,
}

#[derive(Debug, Clone)]
pub enum LvsConstraintOption {
    /// Name component must equal this literal value. Parsed from the
    /// pre-encoded `COMPONENT_VALUE` TLV in the binary format — see the
    /// note on [`LvsValueEdge::value`].
    Value(NameComponent),
    /// Name component must equal the component previously bound to this
    /// pattern-edge tag id.
    Tag(u64),
    /// User function call — not supported in v0.1.0. Stored so the parser
    /// can accept the schema and flag `uses_user_functions`, but never
    /// matches anything at check time.
    UserFn(LvsUserFnCall),
}

#[derive(Debug, Clone)]
pub struct LvsUserFnCall {
    pub fn_id: String,
    pub args: Vec<LvsUserFnArg>,
}

#[derive(Debug, Clone)]
pub enum LvsUserFnArg {
    Value(NameComponent),
    Tag(u64),
}

#[derive(Debug, Clone)]
pub struct LvsTagSymbol {
    pub tag: u64,
    pub ident: String,
}

/// A user-function handler (G8): given the matched name `component` and the resolved
/// arguments (literal args + bound tag values, in declared order), decide whether the
/// constraint is satisfied. Registered in a [`UserFnRegistry`] and dispatched by
/// [`LvsModel::check_with`].
pub type LvsUserFn = Arc<dyn Fn(&NameComponent, &[NameComponent]) -> bool + Send + Sync>;

/// Maps LVS user-function ids (`$eq`, `$regex`, …) to handlers, turning a schema that
/// uses them from fail-closed-rejected into enforceable. Unregistered functions still
/// fail closed (never match), so an unknown `$fn` can't fail open. The default registry
/// carries the built-in `$eq`; supply `$regex` / custom predicates via `register`.
///
/// `register`: UserFnRegistry::register
#[derive(Clone, Default)]
pub struct UserFnRegistry {
    fns: HashMap<String, LvsUserFn>,
}

impl std::fmt::Debug for UserFnRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut ids: Vec<&str> = self.fns.keys().map(String::as_str).collect();
        ids.sort_unstable();
        f.debug_struct("UserFnRegistry").field("fns", &ids).finish()
    }
}

impl UserFnRegistry {
    /// An empty registry — every user function fails closed (the pre-G8 behaviour).
    pub fn new() -> Self {
        Self::default()
    }

    /// A registry with the dependency-free built-in `$eq` (the component equals the
    /// single argument). `$regex` and other predicates are caller-supplied via
    /// `register`(Self::register) so this core crate pulls no regex engine.
    pub fn with_builtins() -> Self {
        let mut r = Self::new();
        r.register(
            "$eq",
            Arc::new(|comp: &NameComponent, args: &[NameComponent]| {
                args.len() == 1 && &args[0] == comp
            }),
        );
        r
    }

    /// Register (or replace) the handler for `fn_id` (e.g. `"$regex"`).
    pub fn register(&mut self, fn_id: impl Into<String>, handler: LvsUserFn) -> &mut Self {
        self.fns.insert(fn_id.into(), handler);
        self
    }

    /// Whether `fn_id` has a handler.
    pub fn covers(&self, fn_id: &str) -> bool {
        self.fns.contains_key(fn_id)
    }

    fn get(&self, fn_id: &str) -> Option<&LvsUserFn> {
        self.fns.get(fn_id)
    }
}

impl LvsModel {
    /// Parse an LVS binary model from its TLV wire bytes.
    ///
    /// The top-level `LvsModel` has no outer TLV wrapper — the input
    /// buffer is a sequence of top-level TLV fields (Version, StartId,
    /// NamedPatternCnt, *Node, *TagSymbol).
    pub fn decode(input: &[u8]) -> Result<Self, LvsError> {
        let mut cursor = input;
        let mut version: Option<u64> = None;
        let mut start_id: Option<u64> = None;
        let mut named_pattern_cnt: Option<u64> = None;
        let mut nodes: Vec<LvsNode> = Vec::new();
        let mut tag_symbols: Vec<LvsTagSymbol> = Vec::new();
        let mut uses_user_functions = false;

        while !cursor.is_empty() {
            let (t, value, rest) = read_tlv(cursor)?;
            cursor = rest;
            match t {
                type_number::VERSION => {
                    version = Some(read_uint(value)?);
                }
                type_number::NODE_ID => {
                    start_id = Some(read_uint(value)?);
                }
                type_number::NAMED_PATTERN_NUM => {
                    named_pattern_cnt = Some(read_uint(value)?);
                }
                type_number::NODE => {
                    let (node, node_uses_fn) = LvsNode::decode(value)?;
                    uses_user_functions |= node_uses_fn;
                    nodes.push(node);
                }
                type_number::TAG_SYMBOL => {
                    tag_symbols.push(LvsTagSymbol::decode(value)?);
                }
                _ => {}
            }
        }

        let version = version.ok_or(LvsError::Truncated("missing Version"))?;
        if version != LVS_VERSION {
            return Err(LvsError::UnsupportedVersion {
                actual: version,
                expected: LVS_VERSION,
            });
        }
        let start_id = start_id.ok_or(LvsError::Truncated("missing StartId"))?;
        let mut named_pattern_cnt =
            named_pattern_cnt.ok_or(LvsError::Truncated("missing NamedPatternCnt"))?;

        // Sanity: every node's id equals its index.
        for (idx, n) in nodes.iter().enumerate() {
            if n.id as usize != idx {
                return Err(LvsError::NodeIdMismatch { idx, id: n.id });
            }
        }
        // Sanity: every edge and sign constraint refers to an existing node.
        let n_nodes = nodes.len();
        for node in &nodes {
            for e in &node.value_edges {
                if e.dest as usize >= n_nodes {
                    return Err(LvsError::NodeIdOutOfRange {
                        node_id: e.dest,
                        n: n_nodes,
                    });
                }
            }
            for e in &node.pattern_edges {
                if e.dest as usize >= n_nodes {
                    return Err(LvsError::NodeIdOutOfRange {
                        node_id: e.dest,
                        n: n_nodes,
                    });
                }
            }
            for &sc in &node.sign_constraints {
                if sc as usize >= n_nodes {
                    return Err(LvsError::NodeIdOutOfRange {
                        node_id: sc,
                        n: n_nodes,
                    });
                }
            }
        }
        if (start_id as usize) >= n_nodes && n_nodes > 0 {
            return Err(LvsError::NodeIdOutOfRange {
                node_id: start_id,
                n: n_nodes,
            });
        }
        // Sanity: the nodes form a tree, so no walk goes round.
        let mut entered = vec![false; n_nodes];
        if let Some(start) = entered.get_mut(start_id as usize) {
            *start = true;
        }
        for node in &nodes {
            let values = node.value_edges.iter().map(|e| e.dest);
            for dest in values.chain(node.pattern_edges.iter().map(|e| e.dest)) {
                if std::mem::replace(&mut entered[dest as usize], true) {
                    return Err(LvsError::NotATree { node_id: dest });
                }
            }
        }

        // Contexts signed until December 2026 carry the output of a compiler
        // that tied nothing and counted every pattern as named: read as
        // written, a rule would be tied to a signer it shares steps with.
        if is_untied_output(&nodes, named_pattern_cnt, &tag_symbols) {
            named_pattern_cnt = 0;
            let edges = nodes.iter_mut().flat_map(|n| &mut n.pattern_edges);
            edges.for_each(|e| e.tag += 1);
            tag_symbols.iter_mut().for_each(|s| s.tag += 1);
        }

        Ok(Self {
            version,
            start_id,
            named_pattern_cnt,
            nodes,
            tag_symbols,
            uses_user_functions,
            ran_out: Arc::default(),
        })
    }

    /// Returns `true` if the loaded schema references any user functions.
    ///
    /// Because v0.1.0 does not dispatch user functions, any rule that
    /// depends on one will never match a packet. Callers that need bit-exact
    /// parity with python-ndn's evaluation can inspect this flag and refuse
    /// to use the schema.
    pub fn uses_user_functions(&self) -> bool {
        self.uses_user_functions
    }

    /// The set of user-function ids this schema references (e.g. `{"$eq", "$regex"}`).
    /// A caller uses it to confirm a [`UserFnRegistry`] covers every function before
    /// enforcing the schema, rather than silently fail-closing an unhandled one.
    pub fn user_fn_ids(&self) -> HashSet<String> {
        let mut ids = HashSet::new();
        for node in &self.nodes {
            for pe in &node.pattern_edges {
                for cons in &pe.constraints {
                    for opt in &cons.options {
                        if let LvsConstraintOption::UserFn(call) = opt {
                            ids.insert(call.fn_id.clone());
                        }
                    }
                }
            }
        }
        ids
    }

    /// Check whether `data_name` is allowed to be signed by `key_name`
    /// under this LVS schema. Returns `true` if:
    ///
    /// 1. `data_name` reaches some node `D` in the graph, and
    /// 2. `D` has at least one `SignConstraint`, and
    /// 3. `key_name`, read with the named patterns `data_name` bound on its
    ///    way to `D`, reaches a node whose id is listed in
    ///    `D.sign_constraints`.
    pub fn check(&self, data_name: &Name, key_name: &Name) -> bool {
        // No registry ⇒ user functions fail closed (the conservative default).
        self.check_with(data_name, key_name, &UserFnRegistry::new())
    }

    /// As [`check`](Self::check), but dispatching the schema's user functions through
    /// `registry` (G8). A function with no handler still fails closed.
    pub fn check_with(&self, data_name: &Name, key_name: &Name, registry: &UserFnRegistry) -> bool {
        self.matching_pair(data_name, key_name, registry).is_some()
    }

    /// The `(data node, key node)` sign constraint [`check_with`](Self::check_with)
    /// accepts `(data_name, key_name)` on, or `None` when it rejects the pair. Same
    /// evaluation as `check_with`; inspection tools render the nodes with
    /// [`node_label`](Self::node_label) / [`node_pattern`](Self::node_pattern).
    pub fn matching_pair(
        &self,
        data_name: &Name,
        key_name: &Name,
        registry: &UserFnRegistry,
    ) -> Option<(u64, u64)> {
        let mut walk = Walk {
            model: self,
            registry,
            key: key_name.components(),
            budget: MAX_WALK_STEPS,
            ran_out: false,
            bound: Vec::new(),
        };
        let pair = walk.step(self.start_id, data_name.components(), None);
        // Once a model: crafted names could repeat it at will.
        if walk.ran_out && !self.ran_out.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                target: "ndn_security::lvs",
                data = %data_name,
                key = %key_name,
                visits = MAX_WALK_STEPS,
                "an LVS check ran out of budget, so the pair is refused whatever the schema says \
                 (its patterns overlap too much; said once for this schema)"
            );
        }
        pair
    }

    /// `#<rule name>` for node `id` when the binary names it (the in-tree compiler
    /// names every rule's terminal node), else `#n<id>`.
    pub fn node_label(&self, id: u64) -> String {
        match self
            .nodes
            .get(id as usize)
            .and_then(|n| n.rule_names.first())
        {
            Some(name) => format!("#{}", name.strip_prefix('#').unwrap_or(name)),
            None => format!("#n{id}"),
        }
    }

    /// The name pattern from the start node to node `id`, in the in-tree LVS source
    /// syntax (`/"KEY"/_tag`, `<tag>` for a pattern that ties components together;
    /// pattern-edge constraints as `&{…}`), or `None` when `id`
    /// is unreachable from the start node.
    pub fn node_pattern(&self, id: u64) -> Option<String> {
        self.patterns_from_start().remove(&id)
    }

    /// Render the whole model as LVS source text: one `#rule: pattern [<= #signer, …]`
    /// line per named, signed or signing node, in node order. For a model compiled
    /// in-tree, compiling the rendered text yields an equivalent model. A model of
    /// python-ndn's may name several nodes by one rule, and have constraints: its
    /// text is for reading.
    pub fn to_text(&self) -> String {
        let patterns = self.patterns_from_start();
        let signers: HashSet<u64> = self
            .nodes
            .iter()
            .flat_map(|n| n.sign_constraints.iter().copied())
            .collect();
        let mut out = String::new();
        for node in &self.nodes {
            if node.rule_names.is_empty()
                && node.sign_constraints.is_empty()
                && !signers.contains(&node.id)
            {
                continue;
            }
            let Some(pattern) = patterns.get(&node.id) else {
                continue;
            };
            out.push_str(&self.node_label(node.id));
            out.push_str(": ");
            out.push_str(pattern);
            if !node.sign_constraints.is_empty() {
                let keys: Vec<String> = node
                    .sign_constraints
                    .iter()
                    .map(|k| self.node_label(*k))
                    .collect();
                out.push_str(" <= ");
                out.push_str(&keys.join(", "));
            }
            out.push('\n');
        }
        out
    }

    /// Pattern text for every node reachable from the start node.
    fn patterns_from_start(&self) -> HashMap<u64, String> {
        let tags = self.tag_texts();
        let mut out: HashMap<u64, String> = HashMap::new();
        let mut stack = vec![(self.start_id, String::new())];
        while let Some((id, path)) = stack.pop() {
            let Some(node) = self.nodes.get(id as usize) else {
                continue;
            };
            for ve in &node.value_edges {
                stack.push((ve.dest, format!("{path}/\"{}\"", component_uri(&ve.value))));
            }
            for pe in &node.pattern_edges {
                let mut seg = format!("{path}/{}", tag_text(&tags, pe.tag));
                if !pe.constraints.is_empty() {
                    let cnf: Vec<String> = pe
                        .constraints
                        .iter()
                        .map(|c| {
                            c.options
                                .iter()
                                .map(|o| option_text(&tags, o))
                                .collect::<Vec<_>>()
                                .join("|")
                        })
                        .collect();
                    seg.push_str(&format!("&{{{}}}", cnf.join(", ")));
                }
                stack.push((pe.dest, seg));
            }
            out.insert(id, if path.is_empty() { "/".into() } else { path });
        }
        out
    }

    /// The named patterns that tie two components together: repeated within
    /// a name, shared by a name and its signer's, or read by a constraint.
    fn tying_tags(&self) -> HashSet<u64> {
        let mut ties = HashSet::new();
        let mut on_path: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut stack = vec![(self.start_id, Vec::new())];
        while let Some((id, tags)) = stack.pop() {
            let Some(node) = self.nodes.get(id as usize) else {
                continue;
            };
            for ve in &node.value_edges {
                stack.push((ve.dest, tags.clone()));
            }
            for pe in &node.pattern_edges {
                if tags.contains(&pe.tag) {
                    ties.insert(pe.tag);
                }
                for option in pe.constraints.iter().flat_map(|c| &c.options) {
                    match option {
                        LvsConstraintOption::Value(_) => {}
                        LvsConstraintOption::Tag(t) => {
                            ties.insert(*t);
                        }
                        LvsConstraintOption::UserFn(call) => {
                            ties.extend(call.args.iter().filter_map(|a| match a {
                                LvsUserFnArg::Tag(t) => Some(*t),
                                LvsUserFnArg::Value(_) => None,
                            }));
                        }
                    }
                }
                let mut tags = tags.clone();
                tags.push(pe.tag);
                stack.push((pe.dest, tags));
            }
            on_path.insert(id, tags);
        }
        for node in &self.nodes {
            for signer in &node.sign_constraints {
                if let (Some(data), Some(key)) = (on_path.get(&node.id), on_path.get(signer)) {
                    ties.extend(data.iter().filter(|t| key.contains(t)));
                }
            }
        }
        ties.retain(|t| *t <= self.named_pattern_cnt);
        ties
    }

    /// How the source syntax writes each tag. One that ties components is a
    /// capture, `<ident>` — `<number>` when the model names it by no
    /// identifier of its own, since captures of one name are one pattern.
    /// Any other is `_ident`, for the reader only, or `_` when another tag
    /// has that identifier: a repeated `_ident` reads as if it tied.
    fn tag_texts(&self) -> HashMap<u64, String> {
        let ties = self.tying_tags();
        let mut out: HashMap<u64, String> = ties.iter().map(|t| (*t, format!("<{t}>"))).collect();
        for symbol in &self.tag_symbols {
            let ident = symbol.ident.as_str();
            if self.tag_symbols.iter().filter(|s| s.ident == ident).count() > 1 {
                continue;
            }
            if !ties.contains(&symbol.tag) {
                let ident = ident.strip_prefix('_').unwrap_or(ident);
                out.insert(symbol.tag, format!("_{ident}"));
            } else if is_capture_name(ident) && !ident.starts_with(|c: char| c.is_ascii_digit()) {
                out.insert(symbol.tag, format!("<{ident}>"));
            }
        }
        out
    }
}

/// One check of a data name and a key name: the walk of the data name and,
/// from each of its endings, the walk of the key name with what the data
/// name bound.
struct Walk<'a> {
    model: &'a LvsModel,
    registry: &'a UserFnRegistry,
    key: &'a [NameComponent],
    /// Nodes that may still be visited, over both names.
    budget: u32,
    /// A visit was refused for want of budget.
    ran_out: bool,
    /// The named patterns bound on the way to the current node.
    bound: Vec<(u64, &'a NameComponent)>,
}

impl<'a> Walk<'a> {
    /// The first `(data node, key node)` pair the schema allows from node
    /// `id` with `rest` left to match: of the data name while `data` is
    /// `None`, then of the key name that is to sign the node `data`.
    ///
    /// Every edge that matches is tried, value edges first, as python-ndn
    /// and ndnd do by backtracking: a pair is allowed when any reading of
    /// the two names is.
    fn step(
        &mut self,
        id: u64,
        rest: &'a [NameComponent],
        data: Option<&'a LvsNode>,
    ) -> Option<(u64, u64)> {
        let Some(budget) = self.budget.checked_sub(1) else {
            self.ran_out = true;
            return None;
        };
        self.budget = budget;
        let node = self.model.nodes.get(id as usize)?;
        let Some((comp, rest)) = rest.split_first() else {
            return match data {
                None if node.sign_constraints.is_empty() => None,
                None => self.step(self.model.start_id, self.key, Some(node)),
                Some(data) => data.sign_constraints.contains(&id).then_some((data.id, id)),
            };
        };
        for edge in &node.value_edges {
            if edge.value == *comp
                && let Some(pair) = self.step(edge.dest, rest, data)
            {
                return Some(pair);
            }
        }
        for edge in &node.pattern_edges {
            let bound = self.bound_to(edge.tag);
            // The constraints hold for a bound pattern too. python-ndn and
            // ndnd skip them then, so a key rule's `role: "admin"` would
            // not be asked once the data name bound `role`; the format
            // (binary-format.rst, "Constraint") makes no such exception.
            if bound.is_some_and(|b| b != comp) || !self.satisfies(comp, &edge.constraints) {
                continue;
            }
            let before = self.bound.len();
            if bound.is_none() && edge.tag <= self.model.named_pattern_cnt {
                self.bound.push((edge.tag, comp));
            }
            let pair = self.step(edge.dest, rest, data);
            self.bound.truncate(before);
            if pair.is_some() {
                return pair;
            }
        }
        None
    }

    /// What the pattern `tag` is bound to. A temporary pattern (numbered
    /// above the named ones) never is.
    fn bound_to(&self, tag: u64) -> Option<&'a NameComponent> {
        self.bound.iter().find(|(t, _)| *t == tag).map(|(_, c)| *c)
    }

    /// Whether `comp` satisfies every constraint by one of its options.
    fn satisfies(&self, comp: &NameComponent, constraints: &[LvsConstraint]) -> bool {
        constraints
            .iter()
            .all(|c| c.options.iter().any(|o| self.option_matches(o, comp)))
    }

    fn option_matches(&self, opt: &LvsConstraintOption, comp: &NameComponent) -> bool {
        match opt {
            LvsConstraintOption::Value(v) => v == comp,
            LvsConstraintOption::Tag(t) => self.bound_to(*t) == Some(comp),
            // Dispatch through the registry (G8). Resolve each argument — a literal
            // value, or a tag's bound component — then call the handler. An unregistered
            // function, or a tag argument not yet bound, fails closed (never matches), so
            // user functions can't fail open.
            LvsConstraintOption::UserFn(call) => {
                let Some(handler) = self.registry.get(&call.fn_id) else {
                    return false;
                };
                let args: Option<Vec<NameComponent>> = call
                    .args
                    .iter()
                    .map(|a| match a {
                        LvsUserFnArg::Value(c) => Some(c.clone()),
                        LvsUserFnArg::Tag(t) => self.bound_to(*t).cloned(),
                    })
                    .collect();
                args.is_some_and(|args| handler(comp, &args))
            }
        }
    }
}

/// Whether a model is what the in-tree compiler made until December 2026:
/// every pattern edge numbered once, from 0, all counted as named, with no
/// parent ids and no constraints. The format numbers patterns from 1, and
/// its readers other than this one need the parent ids.
fn is_untied_output(nodes: &[LvsNode], named: u64, symbols: &[LvsTagSymbol]) -> bool {
    let edges = || nodes.iter().flat_map(|n| &n.pattern_edges);
    let mut tags: Vec<u64> = edges().map(|e| e.tag).collect();
    tags.sort_unstable();
    !tags.is_empty()
        && tags.into_iter().eq(0..named)
        && nodes.iter().all(|n| n.parent.is_none())
        && edges().all(|e| e.constraints.is_empty())
        && symbols.iter().all(|s| s.tag < named)
}

/// Whether the source syntax can write a capture `<name>`.
pub(crate) fn is_capture_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `tag` as `tags` ([`LvsModel::tag_texts`]) writes it, `_` when it has no
/// identifier.
fn tag_text(tags: &HashMap<u64, String>, tag: u64) -> &str {
    tags.get(&tag).map_or("_", String::as_str)
}

fn option_text(tags: &HashMap<u64, String>, opt: &LvsConstraintOption) -> String {
    match opt {
        LvsConstraintOption::Value(v) => format!("\"{}\"", component_uri(v)),
        LvsConstraintOption::Tag(t) => tag_text(tags, *t).to_string(),
        LvsConstraintOption::UserFn(call) => {
            let args: Vec<String> = call
                .args
                .iter()
                .map(|a| match a {
                    LvsUserFnArg::Value(v) => format!("\"{}\"", component_uri(v)),
                    LvsUserFnArg::Tag(t) => tag_text(tags, *t).to_string(),
                })
                .collect();
            format!("{}({})", call.fn_id, args.join(", "))
        }
    }
}

/// A component in NDN URI form (`KEY`, `v=3`, `32=trust-context`…), without the
/// leading `/`.
fn component_uri(c: &NameComponent) -> String {
    let uri = Name::from_components([c.clone()]).to_string();
    uri.strip_prefix('/').unwrap_or(&uri).to_string()
}

impl LvsNode {
    fn decode(input: &[u8]) -> Result<(Self, bool), LvsError> {
        let mut cursor = input;
        let mut id: Option<u64> = None;
        let mut parent: Option<u64> = None;
        let mut rule_names = Vec::new();
        let mut value_edges = Vec::new();
        let mut pattern_edges = Vec::new();
        let mut sign_constraints = Vec::new();
        let mut uses_user_functions = false;

        while !cursor.is_empty() {
            let (t, v, rest) = read_tlv(cursor)?;
            cursor = rest;
            match t {
                type_number::NODE_ID => id = Some(read_uint(v)?),
                type_number::PARENT_ID => parent = Some(read_uint(v)?),
                type_number::IDENTIFIER => rule_names.push(read_string(v)?),
                type_number::VALUE_EDGE => value_edges.push(LvsValueEdge::decode(v)?),
                type_number::PATTERN_EDGE => {
                    let (edge, uses_fn) = LvsPatternEdge::decode(v)?;
                    uses_user_functions |= uses_fn;
                    pattern_edges.push(edge);
                }
                type_number::KEY_NODE_ID => sign_constraints.push(read_uint(v)?),
                _ => {}
            }
        }

        let id = id.ok_or(LvsError::Truncated("Node missing NodeId"))?;
        Ok((
            Self {
                id,
                parent,
                rule_names,
                value_edges,
                pattern_edges,
                sign_constraints,
            },
            uses_user_functions,
        ))
    }
}

impl LvsValueEdge {
    fn decode(input: &[u8]) -> Result<Self, LvsError> {
        let mut cursor = input;
        let mut dest: Option<u64> = None;
        let mut value: Option<NameComponent> = None;
        while !cursor.is_empty() {
            let (t, v, rest) = read_tlv(cursor)?;
            cursor = rest;
            match t {
                type_number::NODE_ID => dest = Some(read_uint(v)?),
                type_number::COMPONENT_VALUE => value = Some(parse_name_component(v)?),
                _ => {}
            }
        }
        Ok(Self {
            dest: dest.ok_or(LvsError::Truncated("ValueEdge missing dest"))?,
            value: value.ok_or(LvsError::Truncated("ValueEdge missing value"))?,
        })
    }
}

impl LvsPatternEdge {
    fn decode(input: &[u8]) -> Result<(Self, bool), LvsError> {
        let mut cursor = input;
        let mut dest: Option<u64> = None;
        let mut tag: Option<u64> = None;
        let mut constraints = Vec::new();
        let mut uses_user_functions = false;
        while !cursor.is_empty() {
            let (t, v, rest) = read_tlv(cursor)?;
            cursor = rest;
            match t {
                type_number::NODE_ID => dest = Some(read_uint(v)?),
                type_number::PATTERN_TAG => tag = Some(read_uint(v)?),
                type_number::CONSTRAINT => {
                    let (c, uses_fn) = LvsConstraint::decode(v)?;
                    uses_user_functions |= uses_fn;
                    constraints.push(c);
                }
                _ => {}
            }
        }
        Ok((
            Self {
                dest: dest.ok_or(LvsError::Truncated("PatternEdge missing dest"))?,
                tag: tag.ok_or(LvsError::Truncated("PatternEdge missing tag"))?,
                constraints,
            },
            uses_user_functions,
        ))
    }
}

impl LvsConstraint {
    fn decode(input: &[u8]) -> Result<(Self, bool), LvsError> {
        let mut cursor = input;
        let mut options = Vec::new();
        let mut uses_user_functions = false;
        while !cursor.is_empty() {
            let (t, v, rest) = read_tlv(cursor)?;
            cursor = rest;
            if t == type_number::CONS_OPTION {
                let (opt, uses_fn) = LvsConstraintOption::decode(v)?;
                uses_user_functions |= uses_fn;
                options.push(opt);
            }
        }
        Ok((Self { options }, uses_user_functions))
    }
}

impl LvsConstraintOption {
    fn decode(input: &[u8]) -> Result<(Self, bool), LvsError> {
        let mut cursor = input;
        let mut value: Option<NameComponent> = None;
        let mut tag: Option<u64> = None;
        let mut fn_call: Option<LvsUserFnCall> = None;

        while !cursor.is_empty() {
            let (t, v, rest) = read_tlv(cursor)?;
            cursor = rest;
            match t {
                type_number::COMPONENT_VALUE => value = Some(parse_name_component(v)?),
                type_number::PATTERN_TAG => tag = Some(read_uint(v)?),
                type_number::USER_FN_CALL => fn_call = Some(LvsUserFnCall::decode(v)?),
                _ => {}
            }
        }

        let set_count = value.is_some() as u8 + tag.is_some() as u8 + fn_call.is_some() as u8;
        if set_count != 1 {
            return Err(LvsError::MalformedConstraintOption);
        }

        if let Some(v) = value {
            Ok((Self::Value(v), false))
        } else if let Some(t) = tag {
            Ok((Self::Tag(t), false))
        } else {
            Ok((Self::UserFn(fn_call.unwrap()), true))
        }
    }
}

impl LvsUserFnCall {
    fn decode(input: &[u8]) -> Result<Self, LvsError> {
        let mut cursor = input;
        let mut fn_id: Option<String> = None;
        let mut args: Vec<LvsUserFnArg> = Vec::new();
        while !cursor.is_empty() {
            let (t, v, rest) = read_tlv(cursor)?;
            cursor = rest;
            match t {
                type_number::USER_FN_ID => fn_id = Some(read_string(v)?),
                type_number::FN_ARGS => args.push(LvsUserFnArg::decode(v)?),
                _ => {}
            }
        }
        Ok(Self {
            fn_id: fn_id.ok_or(LvsError::Truncated("UserFnCall missing FnId"))?,
            args,
        })
    }
}

impl LvsUserFnArg {
    fn decode(input: &[u8]) -> Result<Self, LvsError> {
        let mut cursor = input;
        let mut value: Option<NameComponent> = None;
        let mut tag: Option<u64> = None;
        while !cursor.is_empty() {
            let (t, v, rest) = read_tlv(cursor)?;
            cursor = rest;
            match t {
                type_number::COMPONENT_VALUE => value = Some(parse_name_component(v)?),
                type_number::PATTERN_TAG => tag = Some(read_uint(v)?),
                _ => {}
            }
        }
        if let Some(v) = value {
            Ok(Self::Value(v))
        } else if let Some(t) = tag {
            Ok(Self::Tag(t))
        } else {
            Err(LvsError::Truncated("UserFnArg empty"))
        }
    }
}

impl LvsTagSymbol {
    fn decode(input: &[u8]) -> Result<Self, LvsError> {
        let mut cursor = input;
        let mut tag: Option<u64> = None;
        let mut ident: Option<String> = None;
        while !cursor.is_empty() {
            let (t, v, rest) = read_tlv(cursor)?;
            cursor = rest;
            match t {
                type_number::PATTERN_TAG => tag = Some(read_uint(v)?),
                type_number::IDENTIFIER => ident = Some(read_string(v)?),
                _ => {}
            }
        }
        Ok(Self {
            tag: tag.ok_or(LvsError::Truncated("TagSymbol missing tag"))?,
            ident: ident.ok_or(LvsError::Truncated("TagSymbol missing ident"))?,
        })
    }
}

/// Read a TLV from the start of `input`, returning (type, value_slice, rest).
fn read_tlv(input: &[u8]) -> Result<(u64, &[u8], &[u8]), LvsError> {
    let (t, tn) = ndn_tlv::read_varu64(input).map_err(|_| LvsError::Truncated("TLV type"))?;
    let (l, ln) =
        ndn_tlv::read_varu64(&input[tn..]).map_err(|_| LvsError::Truncated("TLV length"))?;
    let header_len = tn + ln;
    let total = header_len
        .checked_add(l as usize)
        .ok_or(LvsError::Truncated("TLV length overflow"))?;
    if total > input.len() {
        return Err(LvsError::LengthMismatch {
            offset: 0,
            claimed: total,
            available: input.len(),
        });
    }
    Ok((t, &input[header_len..total], &input[total..]))
}

/// Read a non-negative integer from a TLV value (1/2/4/8 bytes big-endian).
fn read_uint(v: &[u8]) -> Result<u64, LvsError> {
    match v.len() {
        1 => Ok(v[0] as u64),
        2 => Ok(u16::from_be_bytes(v.try_into().unwrap()) as u64),
        4 => Ok(u32::from_be_bytes(v.try_into().unwrap()) as u64),
        8 => Ok(u64::from_be_bytes(v.try_into().unwrap())),
        _ => Err(LvsError::Truncated("uint: unexpected length")),
    }
}

fn read_string(v: &[u8]) -> Result<String, LvsError> {
    std::str::from_utf8(v)
        .map(|s| s.to_owned())
        .map_err(|_| LvsError::BadIdentifier)
}

/// Parse a `COMPONENT_VALUE` field (which itself contains a full
/// NameComponent TLV, per the LVS binary format) into a `NameComponent`.
///
/// The LVS spec line `Value = COMPONENT-VALUE-TYPE TLV-LENGTH NameComponent`
/// is easy to misread as "the value is raw bytes" — python-ndn's
/// `BytesField` declaration is the source of that confusion. In reality the
/// bytes *are* a full NameComponent with its own type+length header, so
/// e.g. a Generic "KEY" literal is stored as `08 03 4b 45 59`, not `4b 45
/// 59`. We parse the inner TLV here so that matching compares the full
/// component (including type) against the walked Name's components.
fn parse_name_component(value: &[u8]) -> Result<NameComponent, LvsError> {
    let (t, tn) =
        ndn_tlv::read_varu64(value).map_err(|_| LvsError::Truncated("NameComponent type"))?;
    let (l, ln) = ndn_tlv::read_varu64(&value[tn..])
        .map_err(|_| LvsError::Truncated("NameComponent length"))?;
    let start = tn + ln;
    let end = start
        .checked_add(l as usize)
        .ok_or(LvsError::Truncated("NameComponent length overflow"))?;
    if end > value.len() {
        return Err(LvsError::LengthMismatch {
            offset: 0,
            claimed: end,
            available: value.len(),
        });
    }
    Ok(NameComponent::new(
        t,
        Bytes::copy_from_slice(&value[start..end]),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    fn write_tlv(buf: &mut BytesMut, t: u64, value: &[u8]) {
        use ndn_tlv::TlvWriter;
        let mut w = TlvWriter::new();
        w.write_tlv(t, value);
        buf.extend_from_slice(&w.finish());
    }

    fn encode_generic_nc(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + bytes.len());
        out.push(0x08);
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
        out
    }

    fn write_component_value_tlv(buf: &mut BytesMut, bytes: &[u8]) {
        let nc = encode_generic_nc(bytes);
        write_tlv(buf, type_number::COMPONENT_VALUE, &nc);
    }

    fn uint_be(value: u64) -> Vec<u8> {
        if value <= u8::MAX as u64 {
            vec![value as u8]
        } else if value <= u16::MAX as u64 {
            (value as u16).to_be_bytes().to_vec()
        } else if value <= u32::MAX as u64 {
            (value as u32).to_be_bytes().to_vec()
        } else {
            value.to_be_bytes().to_vec()
        }
    }

    fn write_uint_tlv(buf: &mut BytesMut, t: u64, value: u64) {
        let be = uint_be(value);
        write_tlv(buf, t, &be);
    }

    // Three nodes: root --"app"--> data (sign_cons=[2]) and --"key"--> key leaf.
    fn build_hierarchical_fixture() -> Vec<u8> {
        let mut out = BytesMut::new();
        // LvsModel envelope fields (flat, no outer wrapper).
        write_uint_tlv(&mut out, type_number::VERSION, LVS_VERSION);
        write_uint_tlv(&mut out, type_number::NODE_ID, 0); // start_id = 0
        write_uint_tlv(&mut out, type_number::NAMED_PATTERN_NUM, 0);

        // Node 0 (root).
        {
            let mut node = BytesMut::new();
            write_uint_tlv(&mut node, type_number::NODE_ID, 0);
            // ValueEdge → node 1 on "app"
            {
                let mut ve = BytesMut::new();
                write_uint_tlv(&mut ve, type_number::NODE_ID, 1);
                write_component_value_tlv(&mut ve, b"app");
                write_tlv(&mut node, type_number::VALUE_EDGE, &ve);
            }
            // ValueEdge → node 2 on "key"
            {
                let mut ve = BytesMut::new();
                write_uint_tlv(&mut ve, type_number::NODE_ID, 2);
                write_component_value_tlv(&mut ve, b"key");
                write_tlv(&mut node, type_number::VALUE_EDGE, &ve);
            }
            write_tlv(&mut out, type_number::NODE, &node);
        }

        // Node 1 (app data) — sign_cons = [2].
        {
            let mut node = BytesMut::new();
            write_uint_tlv(&mut node, type_number::NODE_ID, 1);
            write_uint_tlv(&mut node, type_number::PARENT_ID, 0);
            write_uint_tlv(&mut node, type_number::KEY_NODE_ID, 2);
            write_tlv(&mut out, type_number::NODE, &node);
        }

        // Node 2 (key, leaf, trust anchor).
        {
            let mut node = BytesMut::new();
            write_uint_tlv(&mut node, type_number::NODE_ID, 2);
            write_uint_tlv(&mut node, type_number::PARENT_ID, 0);
            write_tlv(&mut out, type_number::NODE, &node);
        }

        out.to_vec()
    }

    fn comp(s: &'static str) -> NameComponent {
        NameComponent::generic(Bytes::from_static(s.as_bytes()))
    }

    fn name(parts: &[&'static str]) -> Name {
        Name::from_components(parts.iter().map(|p| comp(p)))
    }

    #[test]
    fn decode_hierarchical_fixture() {
        let wire = build_hierarchical_fixture();
        let model = LvsModel::decode(&wire).expect("decode");
        assert_eq!(model.version, LVS_VERSION);
        assert_eq!(model.start_id, 0);
        assert_eq!(model.named_pattern_cnt, 0);
        assert_eq!(model.nodes.len(), 3);
        assert_eq!(model.nodes[0].value_edges.len(), 2);
        assert_eq!(model.nodes[1].sign_constraints, vec![2]);
        assert!(!model.uses_user_functions());
    }

    #[test]
    fn hierarchical_allows_app_signed_by_key() {
        let model = LvsModel::decode(&build_hierarchical_fixture()).unwrap();
        assert!(model.check(&name(&["app"]), &name(&["key"])));
    }

    #[test]
    fn hierarchical_rejects_wrong_key_name() {
        let model = LvsModel::decode(&build_hierarchical_fixture()).unwrap();
        assert!(!model.check(&name(&["app"]), &name(&["other"])));
    }

    #[test]
    fn hierarchical_rejects_unknown_data_name() {
        let model = LvsModel::decode(&build_hierarchical_fixture()).unwrap();
        assert!(!model.check(&name(&["stranger"]), &name(&["key"])));
    }

    // Models `/sensor/<node>` signed by `/sensor/<node>/KEY`.
    fn build_pattern_fixture() -> Vec<u8> {
        let mut out = BytesMut::new();
        write_uint_tlv(&mut out, type_number::VERSION, LVS_VERSION);
        write_uint_tlv(&mut out, type_number::NODE_ID, 0);
        write_uint_tlv(&mut out, type_number::NAMED_PATTERN_NUM, 1);

        // Node 0 (root) — ValueEdge "sensor" → 1.
        {
            let mut node = BytesMut::new();
            write_uint_tlv(&mut node, type_number::NODE_ID, 0);
            let mut ve = BytesMut::new();
            write_uint_tlv(&mut ve, type_number::NODE_ID, 1);
            write_component_value_tlv(&mut ve, b"sensor");
            write_tlv(&mut node, type_number::VALUE_EDGE, &ve);
            write_tlv(&mut out, type_number::NODE, &node);
        }

        // Node 1 — two PatternEdges (tag=1, no constraints).
        {
            let mut node = BytesMut::new();
            write_uint_tlv(&mut node, type_number::NODE_ID, 1);
            write_uint_tlv(&mut node, type_number::PARENT_ID, 0);

            // PatternEdge → 2
            {
                let mut pe = BytesMut::new();
                write_uint_tlv(&mut pe, type_number::NODE_ID, 2);
                write_uint_tlv(&mut pe, type_number::PATTERN_TAG, 1);
                write_tlv(&mut node, type_number::PATTERN_EDGE, &pe);
            }
            {
                let mut pe = BytesMut::new();
                write_uint_tlv(&mut pe, type_number::NODE_ID, 3);
                write_uint_tlv(&mut pe, type_number::PATTERN_TAG, 1);
                write_tlv(&mut node, type_number::PATTERN_EDGE, &pe);
            }
            write_tlv(&mut out, type_number::NODE, &node);
        }

        // Node 2 — data endpoint, sign_cons = [4].
        {
            let mut node = BytesMut::new();
            write_uint_tlv(&mut node, type_number::NODE_ID, 2);
            write_uint_tlv(&mut node, type_number::PARENT_ID, 1);
            write_uint_tlv(&mut node, type_number::KEY_NODE_ID, 4);
            write_tlv(&mut out, type_number::NODE, &node);
        }

        // Node 3 — intermediate on key path, ValueEdge "KEY" → 4.
        {
            let mut node = BytesMut::new();
            write_uint_tlv(&mut node, type_number::NODE_ID, 3);
            write_uint_tlv(&mut node, type_number::PARENT_ID, 1);
            let mut ve = BytesMut::new();
            write_uint_tlv(&mut ve, type_number::NODE_ID, 4);
            write_component_value_tlv(&mut ve, b"KEY");
            write_tlv(&mut node, type_number::VALUE_EDGE, &ve);
            write_tlv(&mut out, type_number::NODE, &node);
        }

        // Node 4 — key leaf.
        {
            let mut node = BytesMut::new();
            write_uint_tlv(&mut node, type_number::NODE_ID, 4);
            write_uint_tlv(&mut node, type_number::PARENT_ID, 3);
            write_tlv(&mut out, type_number::NODE, &node);
        }

        out.to_vec()
    }

    #[test]
    fn pattern_fixture_allows_data_signed_by_key() {
        let model = LvsModel::decode(&build_pattern_fixture()).unwrap();
        // /sensor/temp signed by /sensor/temp/KEY
        assert!(model.check(
            &name(&["sensor", "temp"]),
            &name(&["sensor", "temp", "KEY"])
        ));
    }

    #[test]
    fn pattern_fixture_rejects_shorter_key() {
        let model = LvsModel::decode(&build_pattern_fixture()).unwrap();
        assert!(!model.check(&name(&["sensor", "temp"]), &name(&["sensor", "temp"])));
    }

    #[test]
    fn pattern_fixture_rejects_wrong_root() {
        let model = LvsModel::decode(&build_pattern_fixture()).unwrap();
        assert!(!model.check(&name(&["other", "temp"]), &name(&["sensor", "temp", "KEY"])));
    }

    #[test]
    fn unsupported_version_errors() {
        let mut out = BytesMut::new();
        write_uint_tlv(&mut out, type_number::VERSION, 0xDEADBEEF);
        write_uint_tlv(&mut out, type_number::NODE_ID, 0);
        write_uint_tlv(&mut out, type_number::NAMED_PATTERN_NUM, 0);
        assert!(matches!(
            LvsModel::decode(&out),
            Err(LvsError::UnsupportedVersion { .. })
        ));
    }

    #[test]
    fn c16_user_function_schema_parses_flags_and_never_matches() {
        let mut out = BytesMut::new();
        write_uint_tlv(&mut out, type_number::VERSION, LVS_VERSION);
        write_uint_tlv(&mut out, type_number::NODE_ID, 0);
        write_uint_tlv(&mut out, type_number::NAMED_PATTERN_NUM, 1);

        // Node 0 with a PatternEdge → 1 whose constraint uses a user fn.
        {
            let mut node = BytesMut::new();
            write_uint_tlv(&mut node, type_number::NODE_ID, 0);
            let mut pe = BytesMut::new();
            write_uint_tlv(&mut pe, type_number::NODE_ID, 1);
            write_uint_tlv(&mut pe, type_number::PATTERN_TAG, 1);
            {
                let mut cons = BytesMut::new();
                {
                    let mut opt = BytesMut::new();
                    let mut call = BytesMut::new();
                    write_tlv(&mut call, type_number::USER_FN_ID, b"$regex");
                    {
                        let mut arg = BytesMut::new();
                        write_component_value_tlv(&mut arg, b"^[0-9]+$");
                        write_tlv(&mut call, type_number::FN_ARGS, &arg);
                    }
                    write_tlv(&mut opt, type_number::USER_FN_CALL, &call);
                    write_tlv(&mut cons, type_number::CONS_OPTION, &opt);
                }
                write_tlv(&mut pe, type_number::CONSTRAINT, &cons);
            }
            write_tlv(&mut node, type_number::PATTERN_EDGE, &pe);
            write_tlv(&mut out, type_number::NODE, &node);
        }
        // Node 1 leaf.
        {
            let mut node = BytesMut::new();
            write_uint_tlv(&mut node, type_number::NODE_ID, 1);
            write_uint_tlv(&mut node, type_number::PARENT_ID, 0);
            write_uint_tlv(&mut node, type_number::KEY_NODE_ID, 1);
            write_tlv(&mut out, type_number::NODE, &node);
        }

        let model = LvsModel::decode(&out).expect("decode");
        assert!(
            model.uses_user_functions(),
            "user-fn schema must flag uses_user_functions"
        );
        assert!(
            !model.check(&name(&["123"]), &name(&["123"])),
            "unsupported user functions must fail closed rather than matching as true"
        );
    }

    /// G8: a `$eq` user-function constraint is enforced when dispatched through a registry,
    /// and still fails closed without one.
    #[test]
    fn user_fn_dispatch_enforces_eq() {
        use type_number as tn;

        let mut out = BytesMut::new();
        write_uint_tlv(&mut out, tn::VERSION, LVS_VERSION);
        write_uint_tlv(&mut out, tn::NODE_ID, 0); // start node
        write_uint_tlv(&mut out, tn::NAMED_PATTERN_NUM, 2);

        // Node 0: a $eq("doc") pattern edge → node 1 (data terminal), plus an
        // unconstrained pattern edge → node 2 (the key terminal, matches anything).
        {
            let mut node = BytesMut::new();
            write_uint_tlv(&mut node, tn::NODE_ID, 0);
            {
                let mut pe = BytesMut::new();
                write_uint_tlv(&mut pe, tn::NODE_ID, 1);
                write_uint_tlv(&mut pe, tn::PATTERN_TAG, 1);
                let mut cons = BytesMut::new();
                let mut opt = BytesMut::new();
                let mut call = BytesMut::new();
                write_tlv(&mut call, tn::USER_FN_ID, b"$eq");
                let mut args = BytesMut::new();
                write_component_value_tlv(&mut args, b"doc");
                write_tlv(&mut call, tn::FN_ARGS, &args);
                write_tlv(&mut opt, tn::USER_FN_CALL, &call);
                write_tlv(&mut cons, tn::CONS_OPTION, &opt);
                write_tlv(&mut pe, tn::CONSTRAINT, &cons);
                write_tlv(&mut node, tn::PATTERN_EDGE, &pe);
            }
            {
                let mut pe = BytesMut::new();
                write_uint_tlv(&mut pe, tn::NODE_ID, 2);
                write_uint_tlv(&mut pe, tn::PATTERN_TAG, 2);
                write_tlv(&mut node, tn::PATTERN_EDGE, &pe);
            }
            write_tlv(&mut out, tn::NODE, &node);
        }
        // Node 1 (data terminal): may be signed by a key reaching node 2.
        {
            let mut node = BytesMut::new();
            write_uint_tlv(&mut node, tn::NODE_ID, 1);
            write_uint_tlv(&mut node, tn::KEY_NODE_ID, 2);
            write_tlv(&mut out, tn::NODE, &node);
        }
        // Node 2 (key terminal).
        {
            let mut node = BytesMut::new();
            write_uint_tlv(&mut node, tn::NODE_ID, 2);
            write_tlv(&mut out, tn::NODE, &node);
        }

        let model = LvsModel::decode(&out).expect("decodes");
        assert!(model.uses_user_functions());
        assert_eq!(
            model.user_fn_ids(),
            ["$eq".to_string()].into_iter().collect::<HashSet<_>>()
        );

        let doc = name(&["doc"]);
        let img = name(&["img"]);
        let key = name(&["k"]);
        let reg = UserFnRegistry::with_builtins();

        // Dispatched: $eq("doc") authorizes /doc (signed by /k) but rejects /img.
        assert!(
            model.check_with(&doc, &key, &reg),
            "$eq(doc) matches → authorized"
        );
        assert!(!model.check_with(&img, &key, &reg), "$eq(doc) rejects /img");
        // Fail-closed without a handler: default check, and an empty registry.
        assert!(
            !model.check(&doc, &key),
            "no registry ⇒ user fn fails closed"
        );
        assert!(!model.check_with(&doc, &key, &UserFnRegistry::new()));

        // A custom predicate registers the same way (the seam $regex would use).
        let mut custom = UserFnRegistry::new();
        custom.register(
            "$eq",
            Arc::new(|comp: &NameComponent, args: &[NameComponent]| {
                // case-insensitive "doc" — proves the handler, not the schema, decides.
                args.len() == 1 && comp.value.eq_ignore_ascii_case(b"doc")
            }),
        );
        assert!(
            model.check_with(&name(&["DOC"]), &key, &custom),
            "custom handler dispatched"
        );
    }
}
