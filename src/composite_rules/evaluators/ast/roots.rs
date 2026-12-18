//! Where a query's matches can start. A query runs on those nodes alone
//! instead of on every node of the tree.

use crate::composite_rules::context::AstNodesByKind;
use once_cell::sync::OnceCell;
use rustc_hash::{FxHashMap, FxHashSet};
use tree_sitter::{Language, Node, Query, Tree};

/// A source's tree with its comments masked out, and where each kind of node
/// is in it.
///
/// The original tree's indexes say nothing of this one. Without its own, each
/// comment-ignoring query visited every node to find the few it can start at:
/// 36,000 nodes for 18 functions in one 80 KB script.
#[derive(Debug)]
pub(crate) struct CommentFreeAst {
    pub(super) tree: Tree,
    positions: OnceCell<KindPositions>,
}

/// Pre-order positions of a tree's named nodes, by kind. The root is 0.
#[derive(Debug, Default)]
struct KindPositions(FxHashMap<u16, Vec<u32>>);

impl CommentFreeAst {
    pub(super) fn new(tree: Tree) -> Self {
        Self {
            tree,
            positions: OnceCell::new(),
        }
    }

    /// Visit the nodes of `kinds` in pre-order until `visit` returns `true`.
    /// Visits none when the tree lacks one of the `required` kinds, or when
    /// `stop` interrupts the indexing the first call does.
    pub(super) fn visit_kinds(
        &self,
        kinds: &[u16],
        required: &[u16],
        stop: impl Fn() -> bool,
        visit: impl FnMut(Node<'_>) -> bool,
    ) {
        let Ok(KindPositions(by_kind)) = self
            .positions
            .get_or_try_init(|| KindPositions::of(&self.tree, stop).ok_or(()))
        else {
            return;
        };
        if required.iter().any(|kind| !by_kind.contains_key(kind)) {
            return;
        }
        let mut positions: Vec<u32> = kinds
            .iter()
            .filter_map(|kind| by_kind.get(kind))
            .flatten()
            .copied()
            .collect();
        positions.sort_unstable();
        visit_positions(&self.tree, &positions, visit);
    }
}

impl KindPositions {
    /// Index `tree`, or `None` once `stop` says to give up.
    fn of(tree: &Tree, stop: impl Fn() -> bool) -> Option<Self> {
        let mut by_kind: FxHashMap<u16, Vec<u32>> = FxHashMap::default();
        let mut walk = tree.walk();
        let mut position = 0u32;
        loop {
            let node = walk.node();
            if node.is_named() {
                by_kind.entry(node.kind_id()).or_default().push(position);
            }
            position += 1;
            if position.is_multiple_of(4096) && stop() {
                return None;
            }
            if walk.goto_first_child() {
                continue;
            }
            while !walk.goto_next_sibling() {
                if !walk.goto_parent() {
                    return Some(Self(by_kind));
                }
            }
        }
    }
}

/// Visit the nodes at `positions`, which are sorted, until `visit` returns
/// `true`. Subtrees that hold none of them are stepped over.
fn visit_positions(tree: &Tree, positions: &[u32], mut visit: impl FnMut(Node<'_>) -> bool) {
    let mut walk = tree.walk();
    let mut position = 0usize;
    for wanted in positions.iter().map(|&wanted| wanted as usize) {
        while position != wanted {
            let end = position + walk.node().descendant_count();
            if wanted < end && walk.goto_first_child() {
                position += 1;
                continue;
            }
            position = end;
            while !walk.goto_next_sibling() {
                if !walk.goto_parent() {
                    return;
                }
            }
        }
        if visit(walk.node()) {
            return;
        }
    }
}

/// The most parents a sibling pattern is run under. Finding a node's parent
/// descends from the root, so past this the whole-tree walk is as good.
const MAX_SIBLING_PARENTS: usize = 64;

/// The nodes that can be the parent of a sibling pattern's match: those of
/// the rarest kind each pattern requires among its siblings. `None` when
/// there are too many to be worth finding.
pub(super) fn sibling_parents<'t>(
    nodes: &AstNodesByKind<'t>,
    patterns: &[Box<[u16]>],
) -> Option<Vec<Node<'t>>> {
    let mut seen = FxHashSet::default();
    let mut parents = Vec::new();
    for kinds in patterns {
        let rarest = kinds
            .iter()
            .map(|&kind| nodes.get(kind))
            .min_by_key(|nodes| nodes.len())?;
        if rarest.len() > MAX_SIBLING_PARENTS {
            return None;
        }
        parents.extend(
            rarest
                .iter()
                .filter_map(Node::parent)
                .filter(|parent| seen.insert(parent.id())),
        );
    }
    Some(parents)
}

/// The id of the nodes named `kind`. `None` for a supertype or an unknown
/// name: no node carries either.
fn kind_id(lang: &Language, kind: &str) -> Option<u16> {
    let id = lang.id_for_node_kind(kind, true);
    (id != 0 && !lang.node_kind_is_supertype(id)).then_some(id)
}

/// The node kinds `query` can be rooted at, as sorted grammar ids, when every
/// pattern is one named node (see `pattern_root_kinds`). Supertypes and
/// unknown kinds disqualify.
pub(super) fn per_root_kinds(lang: &Language, query: &Query, source: &str) -> Option<Box<[u16]>> {
    if (0..query.pattern_count()).any(|pattern| !query.is_pattern_rooted(pattern)) {
        return None;
    }
    let mut ids = super::super::ast_gate::pattern_root_kinds(source)?
        .into_iter()
        .map(|kind| kind_id(lang, kind))
        .collect::<Option<Vec<u16>>>()?;
    ids.sort_unstable();
    ids.dedup();
    Some(ids.into_boxed_slice())
}

/// For each pattern of a query made only of sibling patterns, the kinds that
/// every match has among its siblings (see `pattern_sibling_kinds`).
pub(super) fn per_sibling_kinds(lang: &Language, source: &str) -> Option<Box<[Box<[u16]>]>> {
    super::super::ast_gate::pattern_sibling_kinds(source)?
        .into_iter()
        .map(|kinds| {
            let ids: Box<[u16]> = kinds
                .iter()
                .filter_map(|kind| kind_id(lang, kind))
                .collect();
            (!ids.is_empty()).then_some(ids)
        })
        .collect()
}
