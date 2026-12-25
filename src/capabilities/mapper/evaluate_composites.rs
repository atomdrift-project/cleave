//! Composite rule evaluation against analysis reports.
//!
//! This module handles the evaluation of composite rules, which combine multiple
//! atomic traits using logical operators (all, any, none, unless). Features:
//! - Two-pass evaluation (positive rules, then negative rules)
//! - Fixed-point iteration for cascading dependencies
//! - Downgrade re-evaluation with complete finding context

use crate::capabilities::indexes::TraitBitSet;
use crate::composite_rules::PathQuery;
use crate::composite_rules::{
    Arch, EvaluationContext, FileType as RuleFileType, FindingScope, SectionMap, TypeMask,
};
use crate::types::{AnalysisReport, Criticality, Evidence, Finding, FindingKind};
use std::borrow::Cow;
use std::collections::HashMap;

// Parent re-evaluation changes only these fields. Keep the report borrowed as
// the original metadata snapshot, retaining only scalar edits between files.
struct FindingDowngrade {
    index: usize,
    crit: Criticality,
    downgraded: bool,
}

impl FindingDowngrade {
    fn apply(&self, findings: &mut [Finding]) {
        findings[self.index].crit = self.crit;
        findings[self.index].downgraded = self.downgraded;
    }
}

fn immediate_parent_path(path: &str) -> Option<&str> {
    match (path.rfind("!!"), path.rfind("##")) {
        (Some(archive), Some(encoding)) => Some(&path[..archive.max(encoding)]),
        (Some(archive), None) => Some(&path[..archive]),
        (None, Some(encoding)) => Some(&path[..encoding]),
        (None, None) => None,
    }
}

/// A container copy pooled from several members keeps its crit while each
/// member is downgraded one at a time, since another member might still carry
/// the finding undowngraded. Once every member edit is in, lower such a copy
/// to the strongest crit any descendant still holds for that id. Only rollup
/// copies are touched -- no `src`, and every located evidence item points into
/// the archive (`archive:<member>`) -- so a container's own detection with the
/// same id keeps its tier. Crits are only ever lowered here.
fn lower_pooled_rollups(report: &mut AnalysisReport, touched: &rustc_hash::FxHashSet<String>) {
    use crate::types::file_analysis::{ARCHIVE_DELIMITER, ENCODING_DELIMITER};
    // A member's own archive-root evidence (`archive:value:<path>`, e.g. a
    // nested layer's `archive_guard`) rolls up without naming the member. It
    // can only be the root container's own observation if the root's value
    // tree holds that path; otherwise it came from a descendant.
    let root_lacks_value = |path: &str| {
        let pointer = format!("/{}", path.replace('.', "/"));
        report
            .values_tree
            .as_deref()
            .is_none_or(|tree| tree.pointer(&pointer).is_none())
    };
    // Members named by a rollup's evidence (`archive:<rel>[:<inner>]`), with
    // `None` entries for descendant-root evidence; `None` overall when the
    // copy is not a pure rollup of member evidence.
    let named_members = |copy: &Finding, at_root: bool| -> Option<Vec<Option<String>>> {
        if copy.src.is_some() || !touched.contains(copy.id.as_str()) {
            return None;
        }
        let mut members = Vec::new();
        for location in copy.evidence.iter().filter_map(|e| e.location.as_deref()) {
            let rel = location.strip_prefix("archive:")?;
            if let Some(path) = rel.strip_prefix("value:") {
                if !at_root || !root_lacks_value(path) {
                    return None;
                }
                members.push(None);
                continue;
            }
            members.push(Some(rel.rsplit('!').next().unwrap_or(rel).to_owned()));
        }
        (!members.is_empty()).then_some(members)
    };
    // The strongest crit for `id` among descendants of `under` (all files for
    // the root), provided every named member is one of them and still carries
    // the finding. A member that was not retained may hold it undowngraded.
    let strongest = |id: &str, members: &[Option<String>], under: Option<&str>| {
        let descendants: Vec<(&str, Criticality)> = report
            .files
            .iter()
            .filter(|file| {
                under.is_none_or(|container| {
                    file.path.strip_prefix(container).is_some_and(|rest| {
                        rest.starts_with(ARCHIVE_DELIMITER) || rest.starts_with(ENCODING_DELIMITER)
                    })
                })
            })
            .flat_map(|file| {
                let leaf = crate::types::core::leaf_member(&file.path);
                file.findings
                    .iter()
                    .filter(move |finding| finding.id.as_str() == id)
                    .map(move |finding| (leaf, finding.crit))
            })
            .collect();
        // Evidence names a member relative to the archive that rolled it up,
        // optionally followed by `:<inner location>`; a file path may carry
        // more (or fewer) leading directories than that name.
        let same_member = |name: &str, leaf: &str| {
            name == leaf
                || leaf
                    .strip_suffix(name)
                    .is_some_and(|head| head.ends_with('/'))
                || name
                    .strip_suffix(leaf)
                    .is_some_and(|head| head.ends_with('/'))
        };
        let all_named = members.iter().all(|member| match member {
            Some(member) => {
                let name = member.split(':').next().unwrap_or(member);
                descendants.iter().any(|(leaf, _)| same_member(name, leaf))
            }
            None => !descendants.is_empty(),
        });
        all_named
            .then(|| descendants.iter().map(|(_, crit)| *crit).max())
            .flatten()
    };
    let mut edits: Vec<(Option<usize>, usize, Criticality)> = Vec::new();
    for (index, copy) in report.findings.iter().enumerate() {
        if let Some(members) = named_members(copy, true)
            && let Some(crit) = strongest(copy.id.as_str(), &members, None)
            && crit < copy.crit
        {
            edits.push((None, index, crit));
        }
    }
    for (file_idx, file) in report.files.iter().enumerate() {
        for (index, copy) in file.findings.iter().enumerate() {
            if let Some(members) = named_members(copy, false)
                && let Some(crit) = strongest(copy.id.as_str(), &members, Some(file.path.as_str()))
                && crit < copy.crit
            {
                edits.push((Some(file_idx), index, crit));
            }
        }
    }
    for (file_idx, index, crit) in edits {
        let copy = match file_idx {
            None => &mut report.findings[index],
            Some(file_idx) => &mut report.files[file_idx].findings[index],
        };
        copy.crit = crit;
        copy.downgraded = true;
    }
}

/// A composite with a required trait reference can only match after some
/// finding supplies that reference. Index one mandatory all-leg, or every
/// alternative when an any-clause consists entirely of references.
#[derive(Debug)]
pub(super) struct CompositeRefGate {
    by_reference: rustc_hash::FxHashMap<String, Vec<usize>>,
    unconditional: TraitBitSet,
}

/// The canonical table form of a [`CompositeRefGate`].
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct GateTable {
    pub(super) by_reference: Vec<(String, Vec<usize>)>,
    pub(super) unconditional: Vec<u64>,
}

impl CompositeRefGate {
    pub(super) fn to_table(&self) -> GateTable {
        let mut by_reference: Vec<(String, Vec<usize>)> = self
            .by_reference
            .iter()
            .map(|(id, rules)| (id.clone(), rules.clone()))
            .collect();
        by_reference.sort_unstable();
        GateTable {
            by_reference,
            unconditional: self.unconditional.words().to_vec(),
        }
    }

    pub(super) fn from_table(table: GateTable) -> Self {
        Self {
            by_reference: table.by_reference.into_iter().collect(),
            unconditional: TraitBitSet::from_words(table.unconditional),
        }
    }

    pub(super) fn build(rules: &[crate::composite_rules::CompositeTrait]) -> Self {
        use crate::composite_rules::Condition;
        let mut gate = Self {
            by_reference: Default::default(),
            unconditional: TraitBitSet::with_capacity(rules.len()),
        };
        for (idx, rule) in rules.iter().enumerate() {
            let mut register = |id: &str| {
                gate.by_reference
                    .entry(id.trim_end_matches('/').to_owned())
                    .or_default()
                    .push(idx);
            };
            if let Some(id) = rule.all.iter().flatten().find_map(|c| match c {
                Condition::Trait { id } => Some(id),
                _ => None,
            }) {
                register(id);
            } else if let Some(any) = &rule.any
                && !any.is_empty()
                && rule.needs.unwrap_or(1) > 0
                && any.iter().all(|c| matches!(c, Condition::Trait { .. }))
            {
                for c in any {
                    if let Condition::Trait { id } = c {
                        register(id);
                    }
                }
            } else {
                gate.unconditional.insert(idx);
            }
        }
        gate
    }

    fn add(&self, id: &str, candidates: &mut TraitBitSet) {
        let mut nominate = |reference: &str| {
            if let Some(rules) = self.by_reference.get(reference) {
                for &idx in rules {
                    candidates.insert(idx);
                }
            }
        };
        nominate(id);
        // eval_trait also accepts directory prefixes and bare leaf names.
        let mut leaf = 0;
        for i in memchr::memchr2_iter(b'/', b':', id.as_bytes()) {
            if id.as_bytes()[i] == b'/' {
                nominate(&id[..i]);
                leaf = i + 1;
            } else if id.as_bytes().get(i + 1) == Some(&b':') {
                nominate(&id[..i]);
                leaf = i + 2;
            }
        }
        if leaf != 0 {
            nominate(&id[leaf..]);
        }
    }
}

#[cfg(test)]
mod ref_gate_tests {
    use super::*;
    use crate::composite_rules::{CompositeTrait, Condition};

    #[test]
    fn nominates_exact_directory_and_leaf_references_and_ungated_rules() {
        let reference = |id: &str| Condition::Trait { id: id.to_owned() };
        let all = |id: &str| CompositeTrait {
            all: Some(vec![reference(id)]),
            ..Default::default()
        };
        let any = |needs| CompositeTrait {
            any: Some(vec![reference("a/b::other"), reference("secondary")]),
            needs: Some(needs),
            ..Default::default()
        };
        let gate = CompositeRefGate::build(&[
            all("a/b::leaf"),
            all("a/b/"),
            all("leaf"),
            all("a/b::missing"),
            any(1),
            any(0),
            CompositeTrait::default(),
        ]);
        let mut candidates = gate.unconditional.clone();
        gate.add("a/b::leaf", &mut candidates);
        assert_eq!(
            (0..7)
                .filter(|&i| candidates.contains(i))
                .collect::<Vec<_>>(),
            [0, 1, 2, 5, 6]
        );
        gate.add("other/path/secondary", &mut candidates);
        assert!(candidates.contains(4));
    }
}

/// Which part of an archive entry name a path trait matches.
#[derive(Clone, Copy, Debug)]
pub(crate) enum PathScope {
    Base,
    Dir,
    Full,
}

impl PathScope {
    fn of(self, entry_name: &str) -> &str {
        match self {
            Self::Base => crate::composite_rules::evaluators::misc::path_basename(entry_name),
            Self::Dir => crate::composite_rules::evaluators::misc::path_dirname(entry_name),
            Self::Full => entry_name,
        }
    }
}

/// One `type: path` trait with its per-trait constants hoisted out of the
/// entry loop (lowercased needles, resolved regex).
#[derive(Debug)]
pub(crate) struct PathTrait {
    trait_idx: usize,
    /// Lowercased when `case_insensitive`, matching the target's casing.
    exact: Option<String>,
    substr: Option<String>,
    regex: Option<std::sync::Arc<crate::composite_rules::condition::TraitRegex>>,
    case_insensitive: bool,
    scope: PathScope,
}

/// Every path trait of a mapper, plus an any-of atom gate for the regex-only
/// ones (`mandatory_atom_set`: every match contains one of the atoms). Built
/// once per mapper: `evaluate_path_traits_for_file` runs this pass for every
/// member file, and rebuilding the list (a regex lookup per trait) and running
/// every path regex on every path was a measured cost.
#[derive(Debug, Default)]
pub(crate) struct PathTraitIndex {
    traits: Vec<PathTrait>,
    /// `gated[i]`: trait `i` only runs on entries the atom sweep nominated.
    gated: Vec<bool>,
    /// `[case-sensitive, ASCII-case-insensitive]` atom automata.
    automata: [Option<aho_corasick::AhoCorasick>; 2],
    atom_to_traits: [Vec<Vec<u32>>; 2],
}

impl PathTraitIndex {
    fn build(rules: &super::store::RuleStore) -> Self {
        use crate::composite_rules::Condition;
        use rayon::prelude::*;
        // Across the build pool ([`crate::build_once`]), in rule order: each
        // path regex is compiled here, and one after another they were
        // 0.2 s during which every member of an archive waited for the index.
        let traits: Vec<PathTrait> = rules
            .par_loaded_traits()
            .filter_map(|(trait_idx, trait_def)| {
                // `basename` matches the final path component; `path` matches the
                // full entry path (or its dir/base when scoped). Archive members
                // carry their real entry path, so `path` traits detect member
                // layouts (`node_modules/X/package.json`, nested `*.jar!…`, …).
                let Condition::Path(PathQuery {
                    exact,
                    substr,
                    regex,
                    case_insensitive,
                    basename,
                    dirname,
                    ..
                }) = &trait_def.r#if
                else {
                    return None;
                };
                let case_insensitive = *case_insensitive;
                let lower = |s: &String| {
                    if case_insensitive {
                        s.to_lowercase()
                    } else {
                        s.clone()
                    }
                };
                Some(PathTrait {
                    trait_idx,
                    exact: exact.as_ref().map(lower),
                    substr: substr.as_ref().map(lower),
                    // Resolved via `lazy_regex` (applies `(?i)` when
                    // case-insensitive), as the per-entry path did.
                    regex: regex.as_deref().and_then(|r| {
                        crate::composite_rules::condition::lazy_regex(Some(r), case_insensitive)
                    }),
                    case_insensitive,
                    scope: if *basename {
                        PathScope::Base
                    } else if *dirname {
                        PathScope::Dir
                    } else {
                        PathScope::Full
                    },
                })
            })
            .collect();

        let mut gated = vec![false; traits.len()];
        let mut patterns: [Vec<String>; 2] = [Vec::new(), Vec::new()];
        let mut slots: [rustc_hash::FxHashMap<String, usize>; 2] = Default::default();
        let mut atom_to_traits: [Vec<Vec<u32>>; 2] = [Vec::new(), Vec::new()];
        for (ti, pt) in traits.iter().enumerate() {
            if pt.exact.is_some() || pt.substr.is_some() || pt.regex.is_none() {
                continue;
            }
            let Condition::Path(PathQuery {
                regex: Some(raw), ..
            }) = &rules.trait_def(pt.trait_idx).r#if
            else {
                continue;
            };
            // Atoms of the pattern `lazy_regex` actually compiled.
            let atoms = if pt.case_insensitive {
                crate::capabilities::derivation_memo::shared_atom_set(&format!("(?i){raw}"))
            } else {
                crate::capabilities::derivation_memo::shared_atom_set(raw)
            };
            let Some(atoms) = atoms else { continue };
            if atoms.is_empty() || atoms.iter().any(|(a, _)| a.is_empty()) {
                continue;
            }
            gated[ti] = true;
            for (atom, ci) in atoms.iter() {
                let k = usize::from(*ci);
                let key = if *ci {
                    atom.to_ascii_lowercase()
                } else {
                    atom.clone()
                };
                let slot = *slots[k].entry(key.clone()).or_insert_with(|| {
                    patterns[k].push(key);
                    atom_to_traits[k].push(Vec::new());
                    patterns[k].len() - 1
                });
                atom_to_traits[k][slot].push(ti as u32);
            }
        }
        let build = |pats: &[String], ci: bool| {
            if pats.is_empty() {
                return Ok(None);
            }
            aho_corasick::AhoCorasick::builder()
                .ascii_case_insensitive(ci)
                .build(pats)
                .map(Some)
        };
        match (build(&patterns[0], false), build(&patterns[1], true)) {
            (Ok(cs), Ok(ci)) => Self {
                traits,
                gated,
                automata: [cs, ci],
                atom_to_traits,
            },
            // A gate that failed to build must never hide a match.
            _ => Self {
                gated: vec![false; traits.len()],
                traits,
                automata: [None, None],
                atom_to_traits: [Vec::new(), Vec::new()],
            },
        }
    }
}

impl super::CapabilityMapper {
    /// Re-evaluate explicit parent-aware downgrades throughout the flat file
    /// tree. Root children use the root report; deeper children use only their
    /// immediate parent's findings. Process parents before children so a
    /// parent's own downgrade is reflected in the context seen below it.
    ///
    /// An anonymous leaf (`##`) is part of its parent file, so its file-scoped
    /// downgrades are decided here with the parent's findings in view too, as
    /// its file-scoped `unless:` are (see `recheck_anonymous_leaf_exclusions`):
    /// a test's quoted fixture is demoted by the test around it.
    pub(crate) fn reeval_parent_scope_in_file_tree(
        &self,
        report: &mut AnalysisReport,
        root_bytes: &[u8],
        root_type: RuleFileType,
    ) {
        if report.files.is_empty() {
            return;
        }
        self.recheck_anonymous_leaf_exclusions(report);

        // Most members have no explicit parent-aware downgrade at all. Avoid
        // evaluating every archive member just to discover there is nothing
        // to re-evaluate. Retain parent-before-child order
        // for the affected files so descendants see any parent downgrades.
        let mut order: Vec<usize> = report
            .files
            .iter()
            .enumerate()
            .filter(|(_, file)| {
                let anonymous = super::embedded_scope::is_anonymous_leaf(&file.path);
                file.depth > 0
                    && file
                        .findings
                        .iter()
                        .any(|f| self.parent_scope_of(f, anonymous).is_some())
            })
            .map(|(idx, _)| idx)
            .collect();
        if order.is_empty() {
            return;
        }
        order.sort_by_key(|&idx| (report.files[idx].depth, report.files[idx].id));
        let file_indices: HashMap<u32, usize> = report
            .files
            .iter()
            .enumerate()
            .map(|(idx, file)| (file.id, idx))
            .collect();
        let mut path_order: Vec<usize> = (0..report.files.len()).collect();
        path_order.sort_unstable_by(|&left, &right| {
            report.files[left].path.cmp(&report.files[right].path)
        });
        // Context metadata must see the initial report, while immediate-parent
        // findings must include earlier downgrades. Defer writes to the report
        // and overlay only those scalar edits on the immediate parent. This
        // avoids retaining two deep copies of the entire archive report.
        let mut updates: HashMap<usize, Vec<FindingDowngrade>> = HashMap::new();
        let section_map = SectionMap::default();

        for idx in order {
            let (parent_id, depth) = {
                let child = &report.files[idx];
                (child.parent_id, child.depth)
            };
            let (parent_findings, parent_bytes, parent_type) = if depth == 1 {
                (
                    Cow::Borrowed(report.findings.as_slice()),
                    root_bytes,
                    root_type,
                )
            } else {
                let parent_idx = parent_id
                    .and_then(|id| file_indices.get(&id).copied())
                    .or_else(|| {
                        let parent_path = immediate_parent_path(&report.files[idx].path)?;
                        path_order
                            .binary_search_by(|&candidate| {
                                report.files[candidate].path.as_str().cmp(parent_path)
                            })
                            .ok()
                            .map(|position| path_order[position])
                    });
                let Some(parent_idx) = parent_idx else {
                    continue;
                };
                let parent = &report.files[parent_idx];
                let mut parent_findings = Cow::Borrowed(parent.findings.as_slice());
                if let Some(edits) = updates.get(&parent_idx) {
                    for edit in edits {
                        edit.apply(parent_findings.to_mut());
                    }
                }
                (
                    parent_findings,
                    &[][..],
                    RuleFileType::from_str(&parent.file_type),
                )
            };
            // Root contexts retain their original own+extra finding order;
            // nested contexts exclude all more distant ancestor findings.
            let own_findings = if depth == 1 {
                report.findings.as_slice()
            } else {
                &[]
            };
            let parent_ctx = EvaluationContext::new_with_findings(
                report,
                parent_bytes,
                parent_type,
                &self.platforms,
                FindingScope::new(own_findings, Some(&parent_findings)),
                None,
            )
            .with_section_map(&section_map);
            let anonymous = super::embedded_scope::is_anonymous_leaf(&report.files[idx].path);
            let edits =
                self.parent_scope_downgrades(&report.files[idx].findings, &parent_ctx, anonymous);
            if !edits.is_empty() {
                updates.insert(idx, edits);
            }
        }
        // Where the copies of each downgraded finding are: `None` for the
        // root's own list, else the file. A downgrade lowers only copies of
        // its own id, so they are located once: walking every finding of every
        // file per downgrade was quadratic (4 s of a core on a 100 MiB package).
        let mut copies: rustc_hash::FxHashMap<String, Vec<(Option<usize>, usize)>> = updates
            .iter()
            .flat_map(|(&idx, edits)| {
                let findings = &report.files[idx].findings;
                edits
                    .iter()
                    .map(move |edit| (findings[edit.index].id.to_string(), Vec::new()))
            })
            .collect();
        let files = report.files.iter().enumerate();
        let lists = files.map(|(idx, file)| (Some(idx), &file.findings));
        for (file, findings) in std::iter::once((None, &report.findings)).chain(lists) {
            for (at, finding) in findings.iter().enumerate() {
                if let Some(found) = copies.get_mut(finding.id.as_str()) {
                    found.push((file, at));
                }
            }
        }
        let mut touched: rustc_hash::FxHashSet<String> = rustc_hash::FxHashSet::default();
        for (idx, edits) in updates {
            let child_id = report.files[idx].id;
            for edit in edits {
                edit.apply(&mut report.files[idx].findings);
                touched.insert(report.files[idx].findings[edit.index].id.to_string());
                // The member's finding was already rolled up into its
                // containers (root and nested archives) before this pass, so
                // lower the copies attributed to this child too, or the
                // container keeps reporting the pre-downgrade crit. Before
                // finalize a copy names its member only through evidence
                // located `archive:<member>[:<inner location>]`; one pooled
                // from several members keeps its crit, since another member
                // may still carry it undowngraded.
                let finding_id = report.files[idx].findings[edit.index].id.clone();
                let child_leaf =
                    crate::types::core::leaf_member(&report.files[idx].path).to_owned();
                let names_child = |location: &str| {
                    location.strip_prefix("archive:").is_some_and(|rel| {
                        let member = rel.rsplit('!').next().unwrap_or(rel);
                        member
                            .strip_prefix(child_leaf.as_str())
                            .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'))
                    })
                };
                let from_child = |copy: &Finding| {
                    if copy.src.is_some() {
                        return copy.src == Some(child_id);
                    }
                    let mut located = copy
                        .evidence
                        .iter()
                        .filter_map(|e| e.location.as_deref())
                        .filter(|l| l.starts_with("archive:"))
                        .peekable();
                    located.peek().is_some() && located.all(names_child)
                };
                let lower = |copy: &mut Finding| {
                    if copy.id == finding_id && copy.crit > edit.crit && from_child(copy) {
                        copy.crit = edit.crit;
                        copy.downgraded = edit.downgraded;
                    }
                };
                for &(file, at) in copies.get(finding_id.as_str()).into_iter().flatten() {
                    match file {
                        None => lower(&mut report.findings[at]),
                        Some(other) if other != idx => lower(&mut report.files[other].findings[at]),
                        Some(_) => {}
                    }
                }
            }
        }
        if !touched.is_empty() {
            lower_pooled_rollups(report, &touched);
        }
    }

    /// Evaluate composite rules against an analysis report.
    /// `inline_yara` supplies pre-scanned results from the combined YARA engine.
    ///
    /// `layer_findings` are the findings of the file's decoded layers (`##`
    /// records with an encoding chain: an escaped or encoded blob the file
    /// carries, analyzed as code). They are inputs only: a composite may take a leg from them, and
    /// one a layer already fired is not fired again, but none of them is
    /// returned. A decoded layer is part of its file, so a rule gated on the
    /// file's type has to see what was decoded out of it; the layer, analyzed
    /// on its own, is not of that type.
    ///
    /// `view_findings` are the findings of the file's other anonymous leaves,
    /// slices of its own bytes (`##` records with no encoding chain: a page's
    /// inline scripts, a PHP block in JavaScript, quoted code, a carved
    /// binary). They supply legs the same way, but a composite a view
    /// fired is still evaluated here: a view is the file's own text, so the
    /// file may hold closer or different evidence for the same rule (a
    /// password field in the page's markup, not only in its script), and a
    /// composite taking the view's copy as a leg would lose it.
    ///
    /// Platform filtering is controlled by the `platform` field set via `with_platform()`.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_composite_rules(
        &self,
        report: &AnalysisReport,
        binary_data: &[u8],
        cached_ast: Option<&tree_sitter::Tree>,
        inline_yara: Option<&HashMap<String, Vec<Evidence>>>,
        section_map: &SectionMap,
        arch_ranges: Option<&[(Arch, std::ops::Range<usize>)]>,
        suppressions: Option<&crate::types::SuppressionSink>,
        layer_findings: &[Finding],
        view_findings: &[Finding],
    ) -> Vec<Finding> {
        // Determine file type from report (platform comes from self.platform)
        let file_type = self.evaluation_file_type(report, binary_data.len());

        // A container report aggregates tens of thousands of members' strings,
        // kv, and evidence, and evaluating the rule set over that value pool is
        // the dominant single-threaded finalize cost on large package archives.
        // Rules within one
        // fixed-point iteration are independent (each sees the same immutable
        // ctx snapshot; new findings land only after the collect), so large
        // reports fan the rule loop across the pool. Small files stay
        // sequential: their per-rule work is microseconds and rayon's fan-out
        // overhead would dominate — which is the regime the old always-serial
        // loop was written for.
        let parallel_rules = report.files.len() >= 32 || report.strings.len() >= 20_000;
        // Bitset filter first: it excludes most rules on small files with one
        // dense-index probe. Rules travel with their position in
        // `composite_rules`, and "already produced" is a flag per position:
        // composite ids are unique (the loader keys them by id) and a
        // composite's finding carries its own id, so the flag is exactly the
        // former string-set membership without hashing a rule id per rule per
        // fixed-point round (a measured leaf on many-member archives).
        let eval_rules = |rules: &[u32],
                          seen_rules: &[bool],
                          candidates: &TraitBitSet,
                          matched_bits: &TraitBitSet,
                          ctx: &EvaluationContext<'_>|
         -> Vec<(usize, Finding)> {
            use rayon::prelude::*;
            let evaluate = |&i: &u32| {
                let pos = i as usize;
                let rule = self.rules.composite(pos);
                if !candidates.contains(pos)
                    || seen_rules[pos]
                    || !matched_bits.contains_all(&rule.required_trait_indices)
                {
                    return None;
                }
                rule.evaluate_pregated(ctx).map(|finding| (pos, finding))
            };
            if parallel_rules && crate::rayon_nest::inner_work_parallel() {
                rules.par_iter().filter_map(evaluate).collect()
            } else {
                rules.iter().filter_map(evaluate).collect()
            }
        };

        // The layer findings lead the accumulated set, so every context below
        // sees them alongside the composites found so far; they are split off
        // again before returning.
        let layer_count = layer_findings.len() + view_findings.len();
        let mut all_findings: Vec<Finding> = Vec::with_capacity(layer_count + 100);
        all_findings.extend_from_slice(layer_findings);
        all_findings.extend_from_slice(view_findings);

        // Track which composite IDs have already matched (including original findings)
        let gate = self
            .composite_ref_gate
            .get_or_init(|| CompositeRefGate::build(self.rules.all_composites()));
        let mut candidates = gate.unconditional.clone();
        let mut matched_bits = TraitBitSet::with_capacity(self.rules.trait_count());
        // Seeded from the findings already present (one probe per finding,
        // never a pass over the rule set: that pass, per archive member, cost
        // more than the string-set checks it replaced).
        let composite_by_id = self.composite_id_index();
        let mut seen_rules: Vec<bool> = vec![false; self.rules.composite_count()];
        for finding in report.findings.iter().chain(layer_findings) {
            if let Some(&pos) = composite_by_id.get(finding.id.as_str()) {
                seen_rules[pos] = true;
            }
            gate.add(finding.id.as_str(), &mut candidates);
            if let Some(&idx) = self.trait_id_map.get(finding.id.as_str()) {
                matched_bits.insert(idx);
            }
        }
        // A view's findings gate rules in, but do not mark them produced.
        for finding in view_findings {
            gate.add(finding.id.as_str(), &mut candidates);
            if let Some(&idx) = self.trait_id_map.get(finding.id.as_str()) {
                matched_bits.insert(idx);
            }
        }

        // One set of per-file lazy caches for every context this call builds
        // (fixed-point iterations re-create the context to refresh the finding
        // scope, but the file's bytes and strings never change).
        let file_caches = crate::composite_rules::context::FileEvalCaches::default();
        // Work lists prefiltered by the static gates (platform, file type,
        // positive/negative split) — memoized per file type on the mapper.
        // `CompositeTrait::evaluate` still runs its own gates for the dynamic
        // ones (arch, size); the static ones it re-checks are already known
        // to pass. Skip-reason debug info is unaffected: contexts built here
        // never carry a debug collector.
        let worklists = self.composite_worklists(file_type);
        // Pass 1: Iterative evaluation of positive rules to reach a stable fixed-point
        const MAX_ITERATIONS: usize = 10;
        for _ in 0..MAX_ITERATIONS {
            let mut ctx = EvaluationContext::new(
                report,
                binary_data,
                file_type,
                &self.platforms,
                if all_findings.is_empty() {
                    None
                } else {
                    Some(&all_findings)
                },
                cached_ast,
            )
            .with_suppressions(suppressions)
            .with_section_map(section_map)
            .with_file_caches(&file_caches);
            if let Some(results) = inline_yara {
                ctx = ctx.with_inline_yara(results);
            }
            if let Some(ranges) = arch_ranges {
                ctx = ctx.with_arch_ranges(ranges);
            }

            // Evaluate positive rules (parallel only for container-scale reports)
            let new_findings: Vec<(usize, Finding)> = eval_rules(
                &worklists.positive,
                &seen_rules,
                &candidates,
                &matched_bits,
                &ctx,
            );

            if new_findings.is_empty() {
                break;
            }

            // Add new findings to the accumulated set
            for (pos, finding) in new_findings {
                seen_rules[pos] = true;
                gate.add(finding.id.as_str(), &mut candidates);
                if let Some(&idx) = self.trait_id_map.get(finding.id.as_str()) {
                    matched_bits.insert(idx);
                }
                all_findings.push(finding);
            }
        }

        // Pass 2: Iteratively evaluate negative rules and re-run positive rules until fixed point.
        //
        // Negative rules (those with `unless:`) are deferred from Pass 1 so their exclusions see
        // the complete positive set. But once a negative rule fires, a downstream positive rule
        // may depend on it — so after each negative pass we re-run positive rules, and vice
        // versa, until no new findings appear.
        for _ in 0..MAX_ITERATIONS {
            let mut ctx = EvaluationContext::new(
                report,
                binary_data,
                file_type,
                &self.platforms,
                if all_findings.is_empty() {
                    None
                } else {
                    Some(&all_findings)
                },
                cached_ast,
            )
            .with_suppressions(suppressions)
            .with_section_map(section_map)
            .with_file_caches(&file_caches);
            if let Some(results) = inline_yara {
                ctx = ctx.with_inline_yara(results);
            }
            if let Some(ranges) = arch_ranges {
                ctx = ctx.with_arch_ranges(ranges);
            }

            let negative_findings: Vec<(usize, Finding)> = eval_rules(
                &worklists.negative,
                &seen_rules,
                &candidates,
                &matched_bits,
                &ctx,
            );

            if negative_findings.is_empty() {
                break;
            }
            drop(ctx);
            for (pos, finding) in negative_findings {
                seen_rules[pos] = true;
                gate.add(finding.id.as_str(), &mut candidates);
                if let Some(&idx) = self.trait_id_map.get(finding.id.as_str()) {
                    matched_bits.insert(idx);
                }
                all_findings.push(finding);
            }

            // Re-run positive rules to a fixed point against the enriched findings
            for _ in 0..MAX_ITERATIONS {
                let mut ctx = EvaluationContext::new(
                    report,
                    binary_data,
                    file_type,
                    &self.platforms,
                    Some(&all_findings),
                    cached_ast,
                )
                .with_suppressions(suppressions)
                .with_section_map(section_map)
                .with_file_caches(&file_caches);
                if let Some(results) = inline_yara {
                    ctx = ctx.with_inline_yara(results);
                }
                if let Some(ranges) = arch_ranges {
                    ctx = ctx.with_arch_ranges(ranges);
                }

                let new_findings: Vec<(usize, Finding)> = eval_rules(
                    &worklists.positive,
                    &seen_rules,
                    &candidates,
                    &matched_bits,
                    &ctx,
                );

                if new_findings.is_empty() {
                    break;
                }
                drop(ctx);
                for (pos, finding) in new_findings {
                    seen_rules[pos] = true;
                    gate.add(finding.id.as_str(), &mut candidates);
                    if let Some(&idx) = self.trait_id_map.get(finding.id.as_str()) {
                        matched_bits.insert(idx);
                    }
                    all_findings.push(finding);
                }
            }
        }

        // Pass 3: Re-evaluate downgrades for all findings now that the full context is available.
        // This handles cases where a finding's downgrade depends on another composite that
        // wasn't available when it was first evaluated.
        self.reeval_downgrades(
            &mut all_findings,
            layer_count,
            report,
            binary_data,
            cached_ast,
            file_type,
            section_map,
            suppressions,
        );
        // Excessive-line-length detection (>1MB single line) is emitted by YAML
        // traits, not here: the only input is the `text.max_line_length` metric.
        // JS/TS megabyte lines → line-shape::js-megabyte-single-line (notable);
        // other scripts/source → line-length::excessive-line-length (suspicious).
        // Both carry the binary-blob / minified-bundle carve-outs as `unless:`.

        all_findings.split_off(layer_count)
    }

    /// Re-evaluate downgrade conditions for all findings using the complete finding set.
    /// This handles ordering issues where a composite's downgrade depends on another composite.
    /// `findings[..first]` are context only (a file's decoded-layer findings):
    /// they can satisfy a downgrade condition but are not themselves re-evaluated.
    #[allow(clippy::too_many_arguments)]
    fn reeval_downgrades(
        &self,
        findings: &mut [Finding],
        first: usize,
        report: &AnalysisReport,
        binary_data: &[u8],
        cached_ast: Option<&tree_sitter::Tree>,
        file_type: RuleFileType,
        section_map: &SectionMap,
        suppressions: Option<&crate::types::SuppressionSink>,
    ) {
        // Shared lazy rule-ID index: this runs once per analyzed file, so a
        // per-call map build dominated small-member archive corpora.
        let composite_map = self.composite_id_index();
        let file_caches = crate::composite_rules::context::FileEvalCaches::default();

        // First pass: collect new criticalities (can't mutate while borrowing for context)
        let updates: Vec<(usize, Criticality)> = {
            // Create final context with all findings (immutable borrow)
            let ctx = EvaluationContext::new(
                report,
                binary_data,
                file_type,
                &self.platforms,
                Some(findings),
                cached_ast,
            )
            .with_suppressions(suppressions)
            .with_section_map(section_map)
            .with_file_caches(&file_caches);

            findings
                .iter()
                .enumerate()
                .skip(first)
                .filter_map(|(i, finding)| {
                    // Every downgrade, whatever its scope: this context holds
                    // only this file's findings, so a file-scoped downgrade
                    // cannot reach another member here. (The scope filter
                    // belongs to `reeval_downgrades_cross_scope`, whose context
                    // adds container findings.) Evaluated from the declared
                    // tier and applied only when lower, so a downgrade that
                    // already fired at match time is not applied twice.
                    let rule = composite_map
                        .get(finding.id.as_str())
                        .map(|&i| self.rules.composite(i))?;
                    let downgrade_rules = rule.downgrade.as_ref()?;
                    if downgrade_rules.scope == Some(crate::composite_rules::Scope::Parent) {
                        return None;
                    }
                    let new_crit = rule.evaluate_downgrade(downgrade_rules, &rule.crit, &ctx);
                    (new_crit < finding.crit).then_some((i, new_crit))
                })
                .collect()
        };

        // Second pass: apply updates
        for (idx, new_crit) in updates {
            // Mark the demotion so `strip_unmatched_traits` keeps the finding at
            // the tier the downgrade asked for instead of dropping it as an
            // unreferenced low-tier finding.
            findings[idx].downgraded = true;
            findings[idx].crit = new_crit;
        }
    }

    /// Re-evaluate downgrades on `target_findings` with `extra_findings` mixed
    /// into the evaluation context.
    ///
    /// Used after container-level composites have been added to the report:
    /// per-file findings get a second chance to apply downgrades that
    /// reference container-level traits (e.g. a per-file `cookies-get-all`
    /// trait whose downgrade clause references the container-level
    /// `metadata/format/browser-extension::mozilla-extension` composite).
    ///
    /// Idempotent: each finding's downgrade is re-evaluated starting from
    /// the trait/composite's *declared* criticality (looked up in
    /// `trait_definitions` / `composite_rules`), not from the finding's
    /// current crit. Calling this twice yields the same result as calling
    /// it once.
    pub(crate) fn reeval_downgrades_cross_scope(
        &self,
        target_findings: &mut [crate::types::Finding],
        extra_findings: &[crate::types::Finding],
        report: &AnalysisReport,
        binary_data: &[u8],
        file_type: RuleFileType,
        section_map: &SectionMap,
    ) {
        self.reeval_downgrades_cross_scope_at_path(
            target_findings,
            extra_findings,
            report,
            binary_data,
            file_type,
            section_map,
            None,
        );
    }

    /// Container findings may gate a downgrade, but inline path conditions
    /// still describe the member whose finding is being reconsidered.
    pub(crate) fn reeval_downgrades_cross_scope_at_path(
        &self,
        target_findings: &mut [crate::types::Finding],
        extra_findings: &[crate::types::Finding],
        report: &AnalysisReport,
        binary_data: &[u8],
        file_type: RuleFileType,
        section_map: &SectionMap,
        target_path: Option<&str>,
    ) {
        // Shared lazy rule-ID index: this runs once per archive member in the
        // container phase, so a per-call map build dominated small-member
        // corpora.
        let composite_by_id = self.composite_id_index();
        // Only a finding whose rule widened its downgrade to the container is
        // reconsidered. Most members carry none, and the context built below
        // indexes every container finding: built regardless, it cost an
        // archive its member count times its finding count.
        let pools_members = |finding: &crate::types::Finding| {
            let id = finding.id.as_str();
            let atomic = self
                .trait_id_map
                .get(id)
                .and_then(|&idx| self.rules.trait_def(idx).downgrade.as_ref());
            let composite = composite_by_id
                .get(id)
                .and_then(|&idx| self.rules.composite(idx).downgrade.as_ref());
            atomic.is_some_and(downgrade_spans_container)
                || composite.is_some_and(downgrade_spans_container)
        };
        if !target_findings.iter().any(pools_members) {
            return;
        }

        // The evaluator must see both the target's own findings (which
        // trait-reference conditions check against) and the container-level
        // extras. Only the target's few findings are cloned (they are mutated
        // below while the context still needs their pre-pass values); the
        // extras — invariant across the per-member fan-out — stay borrowed.
        // Scope order (report, target, extras) matches the old combined-slice
        // shape exactly.
        let target_snapshot: Vec<crate::types::Finding> = target_findings.to_vec();
        let file_caches = crate::composite_rules::context::FileEvalCaches::default();
        let mut ctx = EvaluationContext::new(
            report,
            binary_data,
            file_type,
            &self.platforms,
            Some(extra_findings),
            None,
        )
        .with_mid_findings(&target_snapshot)
        .with_section_map(section_map)
        .with_file_caches(&file_caches);
        ctx.target_path_override = target_path;

        for finding in target_findings.iter_mut() {
            // Atomic traits first: look up the TraitDefinition by id and
            // re-evaluate its downgrade clause if any.
            if let Some(&idx) = self.trait_id_map.get(finding.id.as_str()) {
                let trait_def = self.rules.trait_def(idx);
                if let Some(downgrade) = &trait_def.downgrade
                    && downgrade_spans_container(downgrade)
                {
                    let new_crit = trait_def.evaluate_downgrade(downgrade, &trait_def.crit, &ctx);
                    if new_crit != finding.crit {
                        finding.downgraded = true;
                        finding.crit = new_crit;
                    }
                    continue;
                }
            }

            // Composite rules: same dance, but against composite_rules.
            if let Some(rule) = composite_by_id
                .get(finding.id.as_str())
                .map(|&i| self.rules.composite(i))
                && let Some(downgrade) = &rule.downgrade
                && downgrade_spans_container(downgrade)
            {
                let new_crit = rule.evaluate_downgrade(downgrade, &rule.crit, &ctx);
                if new_crit != finding.crit {
                    finding.downgraded = true;
                    finding.crit = new_crit;
                }
            }
        }
    }

    /// Re-evaluate explicit parent-aware downgrades for an analyzed child.
    /// `scope: parent` sees only the immediate parent's findings;
    /// `scope: file-or-parent` sees both the child and its immediate parent.
    /// This is separate from archive pooling, so siblings and more distant
    /// ancestors are never admitted to either context.
    #[cfg(test)]
    pub(crate) fn reeval_downgrades_parent_scope(
        &self,
        target_findings: &mut [crate::types::Finding],
        parent_findings: &[crate::types::Finding],
        parent_report: &AnalysisReport,
        parent_bytes: &[u8],
        parent_type: RuleFileType,
        section_map: &SectionMap,
    ) {
        if target_findings.is_empty() {
            return;
        }

        let parent_ctx = EvaluationContext::new(
            parent_report,
            parent_bytes,
            parent_type,
            &self.platforms,
            Some(parent_findings),
            None,
        )
        .with_section_map(section_map);
        for edit in self.parent_scope_downgrades(target_findings, &parent_ctx, false) {
            edit.apply(target_findings);
        }
    }

    /// The context `finding`'s downgrade is re-decided in by
    /// [`Self::parent_scope_downgrades`], if any: `scope: parent` and
    /// `scope: file-or-parent` as written, and, on an anonymous leaf, a
    /// file-scoped downgrade as `file-or-parent`, since the leaf's file is
    /// its parent's.
    fn parent_scope_of(
        &self,
        finding: &Finding,
        anonymous: bool,
    ) -> Option<(
        crate::composite_rules::Scope,
        &crate::composite_rules::DowngradeConditions,
    )> {
        use crate::composite_rules::Scope;
        let downgrade = self
            .trait_id_map
            .get(finding.id.as_str())
            .and_then(|&idx| self.rules.trait_def(idx).downgrade.as_ref())
            .or_else(|| {
                self.composite_id_index()
                    .get(finding.id.as_str())
                    .and_then(|&idx| self.rules.composite(idx).downgrade.as_ref())
            })?;
        match downgrade.scope {
            Some(scope @ (Scope::Parent | Scope::FileOrParent)) => Some((scope, downgrade)),
            None | Some(Scope::File) if anonymous => Some((Scope::FileOrParent, downgrade)),
            _ => None,
        }
    }

    fn parent_scope_downgrades(
        &self,
        target_findings: &[Finding],
        parent_ctx: &EvaluationContext<'_>,
        anonymous: bool,
    ) -> Vec<FindingDowngrade> {
        let file_or_parent_ctx = parent_ctx.clone().with_mid_findings(target_findings);
        let mut edits = Vec::new();
        let composite_by_id = self.composite_id_index();

        for (index, finding) in target_findings.iter().enumerate() {
            if let Some((scope, downgrade)) = self.parent_scope_of(finding, anonymous) {
                let ctx = if scope == crate::composite_rules::Scope::Parent {
                    parent_ctx
                } else {
                    &file_or_parent_ctx
                };
                let new_crit = if let Some(&idx) = self.trait_id_map.get(finding.id.as_str()) {
                    let rule = self.rules.trait_def(idx);
                    rule.evaluate_downgrade(downgrade, &rule.crit, ctx)
                } else if let Some(rule) = composite_by_id
                    .get(finding.id.as_str())
                    .map(|&idx| self.rules.composite(idx))
                {
                    rule.evaluate_downgrade(downgrade, &rule.crit, ctx)
                } else {
                    finding.crit
                };
                if new_crit < finding.crit {
                    edits.push(FindingDowngrade {
                        index,
                        crit: new_crit,
                        downgraded: true,
                    });
                }
            }
        }
        edits
    }

    /// Evaluate composite rules at the container level using findings from all nested files.
    ///
    /// This enables cross-file composite rules that can detect patterns spanning multiple
    /// files within an archive. For example:
    /// - "npm package with suspicious DLL" (package.json in one file + .dll in another)
    /// - "Python package with compiled binary" (setup.py + .so/.pyd files)
    ///
    /// # Arguments
    /// * `container_report` - The container/archive report to add findings to
    /// * `nested_findings` - All findings from nested files within the container
    /// * `file_type` - File type of the container (e.g., "archive", "zip")
    ///
    /// # Returns
    /// New findings that should be added to the container report
    #[must_use]
    /// Evaluate `type: basename` traits against a list of archive entry names.
    ///
    /// Archive members are extracted to temp paths, so per-file analyzers see
    /// basenames like `.tmpXXXXX` instead of the original entry names. This
    /// method evaluates basename traits using the real entry names and returns
    /// component-level findings that container composites can then reference.
    pub(crate) fn evaluate_basename_traits_for_entries(
        &self,
        entry_names: &[String],
    ) -> Vec<Finding> {
        use rayon::prelude::*;

        let index = crate::build_once::get_or_build(&self.path_trait_index, || {
            PathTraitIndex::build(&self.rules)
        });

        // One atom sweep over the entry names nominates (trait, entry) pairs
        // for the gated regex traits. Scoped targets (basename / dirname) are
        // substrings of the full name, so a sweep of the full name sees every
        // atom a scoped match needs.
        let mut nominated: Vec<(u32, u32)> = Vec::new();
        if index.automata.iter().any(Option::is_some) {
            let mut seen: rustc_hash::FxHashSet<u32> = rustc_hash::FxHashSet::default();
            for (ei, name) in entry_names.iter().enumerate() {
                seen.clear();
                for (k, ac) in index.automata.iter().enumerate() {
                    let Some(ac) = ac else { continue };
                    for mat in ac.find_overlapping_iter(name.as_str()) {
                        for &ti in &index.atom_to_traits[k][mat.pattern().as_usize()] {
                            if seen.insert(ti) {
                                nominated.push((ti, ei as u32));
                            }
                        }
                    }
                }
            }
            // Stable: each trait's entries stay in entry order, so the first
            // nominated entry that matches is the first matching entry.
            nominated.sort_by_key(|&(ti, _)| ti);
        }

        // Each trait yields at most one finding (first matching entry), so the
        // collected order — and therefore the output — stays trait-definition
        // order exactly as the serial loop produced it.
        let evaluate = |(ti, pt): (usize, &PathTrait)| {
            let regex_only = pt.exact.is_none() && pt.substr.is_none();
            let matched_entry = if let (true, Some(re)) = (regex_only, &pt.regex) {
                if index.gated[ti] {
                    let start = nominated.partition_point(|&(t, _)| (t as usize) < ti);
                    let end = nominated.partition_point(|&(t, _)| (t as usize) <= ti);
                    let slice = &nominated[start..end];
                    if slice.is_empty() {
                        None
                    } else {
                        // A regex-only trait leases its scratch cache once for all
                        // nominated entries; checking emptiness first avoids taking
                        // a shard lock for the ~99% of gated traits with no hits.
                        re.with_scratch(|cache| {
                            slice.iter().map(|&(_, ei)| &entry_names[ei as usize]).find(
                                |entry_name| {
                                    let target = pt.scope.of(entry_name);
                                    !target.is_empty() && re.is_match_cached(target, cache)
                                },
                            )
                        })
                    }
                } else {
                    // A regex-only trait leases its scratch cache once for all
                    // entries; a checkout per entry was ~31 s of a benign run.
                    re.with_scratch(|cache| {
                        entry_names.iter().find(|entry_name| {
                            let target = pt.scope.of(entry_name);
                            !target.is_empty() && re.is_match_cached(target, cache)
                        })
                    })
                }
            } else {
                entry_names.iter().find(|entry_name| {
                    let target: &str = pt.scope.of(entry_name);
                    if target.is_empty() {
                        return false;
                    }
                    if pt.exact.is_some() || pt.substr.is_some() {
                        let cmp_target = if pt.case_insensitive {
                            std::borrow::Cow::Owned(target.to_lowercase())
                        } else {
                            std::borrow::Cow::Borrowed(target)
                        };
                        if let Some(e) = &pt.exact {
                            cmp_target.as_ref() == e
                        } else {
                            // substr is Some by the branch condition above.
                            pt.substr.as_deref().is_some_and(|s| cmp_target.contains(s))
                        }
                    } else {
                        false
                    }
                })
            }?;
            let trait_def = self.rules.trait_def(pt.trait_idx);
            Some(Finding {
                precomputed_spans: None,
                src: None,
                id: trait_def.shared_id(),
                kind: FindingKind::Indicator,
                desc: trait_def.shared_desc(),
                conf: trait_def.conf,
                crit: trait_def.crit,
                mbc: trait_def.mbc.as_deref().map(Into::into),
                attack: trait_def.attack.as_deref().map(Into::into),
                trait_refs: vec![],
                evidence: vec![Evidence {
                    method: "basename".to_string(),
                    source: "archive-entry".to_string(),
                    value: matched_entry.clone(),
                    // Archive-entry name match describes the whole entry.
                    location: Some("0x0".to_string()),
                    ..Default::default()
                }],
                match_count: 0,
                source_file: None,
                downgraded: false,
            })
        };
        if crate::rayon_nest::inner_work_parallel() {
            index
                .traits
                .par_iter()
                .enumerate()
                .filter_map(evaluate)
                .collect()
        } else {
            index
                .traits
                .iter()
                .enumerate()
                .filter_map(evaluate)
                .collect()
        }
    }

    /// Evaluate full-path and basename traits for one decoded file after an
    /// archive analyzer has rebased its virtual path to the real member path.
    /// Member analyzers may run against temporary extraction paths, so path
    /// traits need this final pass to see the provenance-bearing `!!` / `##`
    /// path. Unlike archive-inventory matching, a file-type gate is available
    /// here and is applied before returning findings.
    ///
    /// A decoded file has no name of its own: the path names its host, whose
    /// type is `host_file_type` when known. A trait must then admit the host
    /// as well as the decoded file, so a shell layer inside an ELF does not
    /// let a `for: [shell]` path rule match the ELF's location.
    pub(crate) fn evaluate_path_traits_for_file(
        &self,
        path: &str,
        file_type: &str,
        host_file_type: Option<&str>,
    ) -> Vec<Finding> {
        let mut findings = self.evaluate_basename_traits_for_entries(&[path.to_string()]);
        let rule_file_types: Vec<_> = std::iter::once(file_type)
            .chain(host_file_type)
            .map(|ft| self.detect_file_type(ft))
            .collect();
        findings.retain(|finding| {
            self.trait_id_map
                .get(finding.id.as_str())
                .and_then(|&idx| self.rules.get_trait(idx))
                .is_some_and(|definition| {
                    rule_file_types.iter().all(|&ft| {
                        crate::composite_rules::FileType::rule_applies_to(&definition.r#for, ft)
                    })
                })
        });
        findings
    }

    /// `finding_origins` maps a finding id to the OR of the `type_bit`s of the
    /// files it was found in, and drives the `for:` filter (see
    /// `EvaluationContext::origin_allows`). `None` disables the filter for this
    /// container -- the honest option for a call site that cannot say where its
    /// findings came from, since the alternative is every composite here
    /// silently losing its legs.
    #[cfg(test)]
    pub(crate) fn evaluate_container_composites<'a>(
        &self,
        container_report: &'a AnalysisReport,
        container_bytes: &[u8],
        nested_findings: impl IntoIterator<Item = &'a Finding>,
        file_type: &str,
        finding_origins: Option<&rustc_hash::FxHashMap<String, TypeMask>>,
    ) -> Vec<Finding> {
        self.evaluate_container_composites_inner(
            container_report,
            container_bytes,
            nested_findings,
            file_type,
            finding_origins,
            None,
            false,
        )
    }

    /// Like [`Self::evaluate_container_composites`], when the caller already
    /// evaluated the container's own atomic traits on `container_bytes`.
    pub(crate) fn evaluate_container_composites_after_own_traits<'a>(
        &self,
        container_report: &'a AnalysisReport,
        container_bytes: &[u8],
        nested_findings: impl IntoIterator<Item = &'a Finding>,
        file_type: &str,
        finding_origins: Option<&rustc_hash::FxHashMap<String, TypeMask>>,
    ) -> Vec<Finding> {
        self.evaluate_container_composites_inner(
            container_report,
            container_bytes,
            nested_findings,
            file_type,
            finding_origins,
            None,
            true,
        )
    }

    /// Evaluate a synthetic container over borrowed immediate members. Their
    /// complete nodes remain available to sibling-value rules without making
    /// report-sized copies for every declaring member in the fetch phase.
    ///
    /// `container_bytes` are the container's own bytes, for rules that read
    /// headers or member names; they come from the caller, which already
    /// holds them, never from re-reading `target.path`.
    pub(crate) fn evaluate_container_composites_with_members<'a>(
        &self,
        container_report: &'a AnalysisReport,
        container_bytes: &[u8],
        nested_findings: impl IntoIterator<Item = &'a Finding>,
        file_type: &str,
        finding_origins: Option<&rustc_hash::FxHashMap<String, TypeMask>>,
        member_files: Option<&'a [&'a crate::types::FileAnalysis]>,
    ) -> Vec<Finding> {
        self.evaluate_container_composites_inner(
            container_report,
            container_bytes,
            nested_findings,
            file_type,
            finding_origins,
            member_files,
            false,
        )
    }

    /// Like [`Self::evaluate_container_composites_with_members`], when the
    /// caller already evaluated the container's own atomic traits on
    /// `container_bytes`. Only atomic traits that can newly fire from pooled
    /// member findings or sibling value comparisons need to run here.
    pub(crate) fn evaluate_container_composites_with_members_after_own_traits<'a>(
        &self,
        container_report: &'a AnalysisReport,
        container_bytes: &[u8],
        nested_findings: impl IntoIterator<Item = &'a Finding>,
        file_type: &str,
        finding_origins: Option<&rustc_hash::FxHashMap<String, TypeMask>>,
        member_files: Option<&'a [&'a crate::types::FileAnalysis]>,
    ) -> Vec<Finding> {
        self.evaluate_container_composites_inner(
            container_report,
            container_bytes,
            nested_findings,
            file_type,
            finding_origins,
            member_files,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_container_composites_inner<'a>(
        &self,
        container_report: &'a AnalysisReport,
        container_bytes: &[u8],
        nested_findings: impl IntoIterator<Item = &'a Finding>,
        file_type: &str,
        finding_origins: Option<&rustc_hash::FxHashMap<String, TypeMask>>,
        member_files: Option<&'a [&'a crate::types::FileAnalysis]>,
        own_atomics_evaluated: bool,
    ) -> Vec<Finding> {
        let nested_findings: Vec<&Finding> = nested_findings.into_iter().collect();
        // Anonymous embedded leaves are this file for `scope: file`; see
        // `embedded_scope` for how their findings are located.
        let (decoded, views) = super::embedded_scope::anonymous_leaf_findings(
            &container_report.target.path,
            member_files.unwrap_or_default(),
        );
        let embedded: Vec<&Finding> = decoded.iter().chain(&views).collect();
        // Detect file type for the container
        let rule_file_type = self.detect_file_type(file_type);

        // Track which composite IDs have already matched
        let mut seen_ids: rustc_hash::FxHashSet<String> = rustc_hash::FxHashSet::default();
        let composite_by_id = self.composite_id_index();
        let mut seen_rules = vec![false; self.rules.composite_count()];
        for finding in &container_report.findings {
            seen_ids.insert(finding.id.to_string());
            if let Some(&pos) = composite_by_id.get(finding.id.as_str()) {
                seen_rules[pos] = true;
            }
        }

        // Evaluate parent/container atomic traits against the container bytes first.
        // This allows archive-focused atomics (raw, yara, basename-derived, etc.)
        // to seed findings for later container-level composites.
        let mut parent_trait_ctx = EvaluationContext::new(
            container_report,
            container_bytes,
            rule_file_type,
            &self.platforms,
            None,
            None, // No AST for container
        );
        parent_trait_ctx.findings = crate::composite_rules::FindingScope::with_pooled(
            &container_report.findings,
            &nested_findings,
            &[],
        );
        parent_trait_ctx.member_files = member_files;
        // The index already encodes the same file-type and platform gates as
        // evaluate(). Reuse its cached bitset instead of walking every loaded
        // trait for each archive; retain index order and the dynamic gates.
        let indexes = self.match_indexes();
        let (raw_hits, pending): (_, Vec<usize>) = if own_atomics_evaluated {
            // The parent's own independent atomic traits already ran against
            // `(container_report, container_bytes)`. Only traits whose positive
            // condition reads pooled findings (`Condition::Trait`) or sibling
            // members (`Condition::Kv` with `eq`/`ne`) can newly match here.
            let has_members = member_files.is_some() || !container_report.files.is_empty();
            let pending = indexes
                .trait_index
                .applicable(&rule_file_type)
                .into_indices_static()
                .filter(|&idx| {
                    let trait_def = self.rules.trait_def(idx);
                    if seen_ids.contains(trait_def.id.as_str()) {
                        return false;
                    }
                    match &trait_def.r#if {
                        crate::composite_rules::Condition::Trait { .. } => true,
                        crate::composite_rules::Condition::Kv(kv) => {
                            has_members && (kv.eq.is_some() || kv.ne.is_some())
                        }
                        _ => false,
                    }
                })
                .collect();
            (None, pending)
        } else {
            let raw_text = rule_file_type.uses_raw_text_search_in(container_report);
            let text = self.text_indexes(rule_file_type);
            let absent = text.string_match_index.absent_container_atoms(
                raw_text.then_some(container_bytes),
                &container_report.strings,
            );
            let raw_hits =
                self.precompute_raw_regex_matches(container_bytes, &rule_file_type, raw_text);
            let hex_hits = (!text.hex_match_index.is_empty())
                .then(|| text.hex_match_index.find_matches(container_bytes));
            let no_decoded_strings = container_report
                .strings
                .iter()
                .all(|s| s.encoding_chain.is_empty());
            let pending = indexes
                .trait_index
                .applicable(&rule_file_type)
                .into_indices_static()
                .filter(|&idx| {
                    if absent.contains(idx)
                        || seen_ids.contains(self.rules.trait_def(idx).id.as_str())
                    {
                        return false;
                    }
                    if let Some(hex) = &hex_hits
                        && text.hex_match_index.is_indexed_trait(idx)
                        && !hex.contains(&idx)
                    {
                        return false;
                    }
                    if let Some(hits) = &raw_hits
                        && indexes.raw_content_regex_index.is_indexed_trait(idx)
                        && ((raw_text && no_decoded_strings)
                            || matches!(
                                self.rules.trait_def(idx).r#if,
                                crate::composite_rules::Condition::Raw(_)
                            ))
                        && !hits.traits.contains(&idx)
                    {
                        return false;
                    }
                    true
                })
                .collect();
            (raw_hits, pending)
        };
        parent_trait_ctx = parent_trait_ctx
            .with_raw_atom_offsets(raw_hits.as_ref().map(|hits| &hits.atom_offsets));
        // Every rule here reads the same scope and none reads another's
        // result, so chunks run on whichever workers are free. A file holding
        // one decoded child reaches this pass with its own bytes as the
        // container: on a 1.5 MB one-line bundle the serial walk was half the
        // file's analysis, on one thread, after the rest of its archive had
        // finished. Findings collect in rule order either way.
        let eval_chunk = |chunk: &[usize]| -> Vec<Finding> {
            let mut ctx = parent_trait_ctx.clone();
            chunk
                .iter()
                .filter_map(|&idx| {
                    ctx.current_trait_idx = Some(idx);
                    self.rules.trait_def(idx).evaluate_pregated(&ctx)
                })
                .collect()
        };
        let mut container_findings: Vec<Finding> = if crate::rayon_nest::inner_work_parallel() {
            use rayon::prelude::*;
            pending
                .par_chunks(super::evaluate_traits::PARALLEL_TRAIT_CHUNK)
                .flat_map_iter(eval_chunk)
                .collect()
        } else {
            eval_chunk(&pending)
        };

        for finding in &container_findings {
            seen_ids.insert(finding.id.to_string());
        }

        // The container's own `scope: file` composites (see
        // `evaluate_container_self_scope`) run first, so that a pooling
        // composite below can use one as a leg: `scope: outer` over an
        // APK-layout composite whose legs are the APK's own member list.
        self.evaluate_container_self_scope(
            container_report,
            member_files,
            &embedded,
            container_bytes,
            rule_file_type,
            &mut container_findings,
            &mut seen_ids,
            &mut seen_rules,
        );

        // `finding_origins` is built by the caller before this pass, so it
        // cannot know the composites this pass produces. Without an origin a
        // finding fails every restricted `for:` mask (`origin_allows`), which
        // made a container-level composite unusable as a leg of another: the
        // chain resolved in `test-rules` (no origins) and never in a scan. A
        // composite produced here is a finding *of the container node*, so it
        // is stamped with the container's own type, exactly like the
        // container's atomics.
        let container_bit = rule_file_type.type_bit();
        let mut origins: Option<rustc_hash::FxHashMap<String, TypeMask>> = finding_origins.cloned();
        let stamp = |origins: &mut Option<rustc_hash::FxHashMap<String, TypeMask>>, id: &str| {
            if let Some(map) = origins.as_mut() {
                *map.entry(id.to_string()).or_default() |= container_bit;
            }
        };
        for finding in &container_findings {
            stamp(&mut origins, finding.id.as_str());
        }

        // Evaluate all composite rules at container level. Rules can match on:
        // - nested file findings across the container
        // - parent/container atomics evaluated above
        // This enables cross-file patterns like "npm package with .dll" and
        // parent-byte patterns like encrypted ZIP/APK members.

        // Reach a fixed point before finishing the negative-condition pass.
        // A fixed five-round budget can be consumed entirely by positive
        // dependencies, starving every rule with `unless:`. Each productive
        // round inserts at least one previously unseen composite ID, so the
        // rule count bounds productive rounds; one final round proves stability.
        let worklists = self.composite_worklists(rule_file_type);
        let gate = self
            .composite_ref_gate
            .get_or_init(|| CompositeRefGate::build(self.rules.all_composites()));
        let mut candidates = gate.unconditional.clone();
        for finding in container_report
            .findings
            .iter()
            .chain(nested_findings.iter().copied())
            .chain(&container_findings)
        {
            gate.add(&finding.id, &mut candidates);
        }
        for _ in 0..=self.rules.composite_count() {
            let mut ctx = EvaluationContext::new(
                container_report,
                container_bytes,
                rule_file_type,
                &self.platforms,
                None,
                None, // No AST for container
            );
            ctx.findings = crate::composite_rules::FindingScope::with_pooled(
                &container_report.findings,
                &nested_findings,
                &container_findings,
            );
            ctx.member_files = member_files;
            ctx.finding_origins = origins.as_ref();
            // Rules are evaluated one at a time so `for_mask` can be set per
            // rule: it is the only piece of per-rule state the condition
            // evaluators need, and threading it through every evaluator
            // signature would touch dozens of call sites to say one thing.
            // Same shape as `current_trait_idx` in the atomic pass.
            let mut new_findings: Vec<(usize, Finding)> = Vec::new();
            for &i in &worklists.pooled_positive {
                let pos = i as usize;
                if seen_rules[pos] || !candidates.contains(pos) {
                    continue;
                }
                let rule = self.rules.composite(pos);
                ctx.for_mask = rule.for_mask();
                if let Some(finding) = rule.evaluate_pregated(&ctx)
                    && !seen_ids.contains(finding.id.as_str())
                {
                    new_findings.push((pos, finding));
                }
            }
            ctx.for_mask = TypeMask::ALL;

            if !new_findings.is_empty() {
                drop(ctx);
                for (pos, finding) in new_findings {
                    gate.add(&finding.id, &mut candidates);
                    stamp(&mut origins, finding.id.as_str());
                    seen_ids.insert(finding.id.clone().to_string());
                    seen_rules[pos] = true;
                    container_findings.push(finding);
                }
                let self_new = self.evaluate_container_self_scope(
                    container_report,
                    member_files,
                    &embedded,
                    container_bytes,
                    rule_file_type,
                    &mut container_findings,
                    &mut seen_ids,
                    &mut seen_rules,
                );
                for finding in &container_findings[self_new] {
                    gate.add(&finding.id, &mut candidates);
                    stamp(&mut origins, finding.id.as_str());
                }
                continue;
            }

            // The positive set is stable, so `unless:` composites can now
            // observe any matching exception composites before they emit host
            // findings. Keep them in their own pass just as the ordinary
            // per-file evaluator does.
            let mut negative_findings: Vec<(usize, Finding)> = Vec::new();
            for &i in &worklists.pooled_negative {
                let pos = i as usize;
                if seen_rules[pos] || !candidates.contains(pos) {
                    continue;
                }
                let rule = self.rules.composite(pos);
                ctx.for_mask = rule.for_mask();
                if let Some(finding) = rule.evaluate_pregated(&ctx)
                    && !seen_ids.contains(finding.id.as_str())
                {
                    negative_findings.push((pos, finding));
                }
            }
            ctx.for_mask = TypeMask::ALL;
            drop(ctx);

            if negative_findings.is_empty() {
                break;
            }

            for (pos, finding) in negative_findings {
                gate.add(&finding.id, &mut candidates);
                stamp(&mut origins, finding.id.as_str());
                seen_ids.insert(finding.id.clone().to_string());
                seen_rules[pos] = true;
                container_findings.push(finding);
            }
        }

        // The loop above deliberately skips `scope: file` and `scope: leaf`
        // composites, because nested findings arrive without a member location
        // and pooling two unrelated members' legs into one "file" is how
        // OpenSSH and a Fedora source RPM earned hostile verdicts.
        //
        // That exclusion also caught a case with nothing to pool. A container's
        // *own* traits -- `chm.html_entry_count`, `rpm.*`, `vsix.*`, the parent
        // atomics evaluated above -- all describe one object: the container
        // file itself. A `scope: file` composite over those is asking exactly
        // what `scope: file` means, and the answer is unambiguous.
        //
        // So run the skipped rules once more against container-level findings
        // and the findings of the container's anonymous embedded leaves, which
        // are the same file (`embedded_scope`). Other nested findings are not
        // in scope here, which is what makes it safe: there is only one file in
        // this set, so nothing can pool across members.
        //
        // Symptom this fixes: fifteen abuse.ch CHM droppers scored four
        // notables and nothing else, while `chm-tiny-payload`,
        // `chm-single-entry-active-container` and two *hostile* rules written
        // for exactly that shape never fired. `test-rules` resolved them all,
        // which is the tell -- it evaluates a rule directly and never applies
        // this filter.
        self.evaluate_container_self_scope(
            container_report,
            member_files,
            &embedded,
            container_bytes,
            rule_file_type,
            &mut container_findings,
            &mut seen_ids,
            &mut seen_rules,
        );

        tracing::debug!(
            findings = ?container_findings.iter().map(|finding| finding.id.as_str()).collect::<Vec<_>>(),
            "Container composites evaluated"
        );

        // Mark container-level findings with source context
        for finding in &mut container_findings {
            if finding.evidence.is_empty() {
                finding.evidence.push(Evidence {
                    method: "container-composite".to_string(),
                    source: "cross-file-analysis".to_string(),
                    value: "Finding spans multiple files in container".to_string(),
                    // Cross-file container finding — anchor at the container head.
                    location: Some("0x0".to_string()),
                    ..Default::default()
                });
            }
        }

        container_findings
    }

    /// Run the container's own `scope: file` / `scope: leaf` composites to a
    /// fixed point, over container-level findings and those of the
    /// container's anonymous embedded leaves (`##elf@0x…`, `##base64@…`,
    /// located by `embedded_scope` so `scope: leaf` still separates them). Named carves and archive members never join, so
    /// nothing can pool across members. A composite a leaf already reported is
    /// left to it. Appends new findings to
    /// `container_findings`, records them in `seen_ids`, and returns their range
    /// so the caller can stamp their origins without copying the findings.
    ///
    /// This was a single pass, so only the first level of a composite chain
    /// resolved: `android-apk-archive-layout` (three member-path atoms) fired,
    /// but every composite built on it -- at any crit, in any scope -- stayed
    /// dark in a scan while `test-rules`, which evaluates rules directly,
    /// reported them all matched.
    #[allow(clippy::too_many_arguments)]
    fn evaluate_container_self_scope<'a>(
        &self,
        container_report: &'a AnalysisReport,
        member_files: Option<&'a [&'a crate::types::FileAnalysis]>,
        embedded: &[&Finding],
        container_bytes: &[u8],
        rule_file_type: RuleFileType,
        container_findings: &mut Vec<Finding>,
        seen_ids: &mut rustc_hash::FxHashSet<String>,
        seen_rules: &mut [bool],
    ) -> std::ops::Range<usize> {
        let worklists = self.composite_worklists(rule_file_type);
        let self_rules = &worklists.local;
        // A composite an embedded leaf already reported stays the leaf's.
        let embedded_ids: rustc_hash::FxHashSet<&str> =
            embedded.iter().map(|finding| finding.id.as_str()).collect();
        let start = container_findings.len();
        let gate = self
            .composite_ref_gate
            .get_or_init(|| CompositeRefGate::build(self.rules.all_composites()));
        let mut candidates = gate.unconditional.clone();
        for finding in container_report
            .findings
            .iter()
            .chain(embedded.iter().copied())
            .chain(container_findings.iter())
        {
            gate.add(&finding.id, &mut candidates);
        }
        // Each productive round adds at least one unseen rule id, so the rule
        // count bounds the rounds; the last round proves stability.
        for _ in 0..=self_rules.len() {
            // The old concatenation included the report's findings a second
            // time in the additional scope. Preserve its order and duplicate
            // semantics while borrowing every slice.
            let findings =
                FindingScope::with_pooled(&container_report.findings, embedded, container_findings)
                    .with_mid_findings(&container_report.findings);
            let mut self_ctx = EvaluationContext::new_with_findings(
                container_report,
                container_bytes,
                rule_file_type,
                &self.platforms,
                findings,
                None, // No AST for container
            );
            self_ctx.member_files = member_files;
            let round: Vec<(usize, Finding)> = self_rules
                .iter()
                .map(|&idx| idx as usize)
                .filter(|&pos| !seen_rules[pos] && candidates.contains(pos))
                .filter(|&pos| !embedded_ids.contains(self.rules.composite(pos).id.as_str()))
                .filter_map(|pos| {
                    self.rules
                        .composite(pos)
                        .evaluate_pregated(&self_ctx)
                        .map(|f| (pos, f))
                })
                .collect();
            if round.is_empty() {
                break;
            }
            for (pos, finding) in round {
                gate.add(&finding.id, &mut candidates);
                seen_ids.insert(finding.id.clone().to_string());
                seen_rules[pos] = true;
                container_findings.push(finding);
            }
        }
        start..container_findings.len()
    }
}

mod package;
use package::downgrade_spans_container;

#[cfg(test)]
mod tests;
