//! Skip `eval_raw` for a component/baseline whose every consumer composite
//! is already unsatisfiable on this file.
//!
//! A component that matches but is never named by a *local* fired composite
//! is not evidence on that file. Official `strip_unmatched_traits` still
//! unions `trait_refs` across the report, so evaluating the regex just to
//! leave a copy for a sibling's composite is wasted work. This skip drops
//! those sibling-rescued copies; container-scoped composites are never
//! skipped (partners may live on another member).
//!
//! Never skip:
//! - notable+ traits
//! - `unless:` / `downgrade:` targets
//! - `any:` legs that can satisfy a composite alone
//! - traits required by `scope: outer|archive|package` composites
//! - directory-prefix / ambiguous short refs used as the only partner
//!
//! Rescue: if the file still has no notable+ after the non-doomed pass,
//! evaluate the doomed traits anyway so `rescue_low_tier` is unchanged.

use crate::composite_rules::{
    CompositeTrait, Condition, FileType, Platform, RawQuery, Scope, TextQuery, TraitDefinition,
    platforms_intersect,
};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::borrow::Cow;

use super::MatchIndexes;
use super::evaluate_traits::TraitEvalCache;

#[derive(Debug, Clone)]
struct AllConsumer {
    composite_idx: usize,
    other_partners: Vec<usize>,
}

#[derive(Debug, Default)]
pub(crate) struct DoomedSkipIndex {
    consumers: Vec<Vec<AllConsumer>>,
    never_skip: Vec<bool>,
}

/// The canonical table form of a [`DoomedSkipIndex`]: per trait, its
/// consumers as `(composite, other partners)`.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct DoomedTable {
    consumers: Vec<Vec<(usize, Vec<usize>)>>,
    never_skip: Vec<bool>,
}

impl DoomedSkipIndex {
    pub(super) fn to_table(&self) -> DoomedTable {
        DoomedTable {
            consumers: self
                .consumers
                .iter()
                .map(|list| {
                    list.iter()
                        .map(|c| (c.composite_idx, c.other_partners.clone()))
                        .collect()
                })
                .collect(),
            never_skip: self.never_skip.clone(),
        }
    }

    pub(super) fn from_table(table: DoomedTable) -> Self {
        Self {
            consumers: table
                .consumers
                .into_iter()
                .map(|list| {
                    list.into_iter()
                        .map(|(composite_idx, other_partners)| AllConsumer {
                            composite_idx,
                            other_partners,
                        })
                        .collect()
                })
                .collect(),
            never_skip: table.never_skip,
        }
    }

    /// Built across the pool: each rule's references are read on its own,
    /// and only marking and the consumer lists are joined serially. One
    /// thread over ~170k rules was the longest leg of a one-file run's
    /// rule warm-up.
    pub(super) fn build(
        traits: &[TraitDefinition],
        composites: &[CompositeTrait],
        trait_id_map: &super::TraitIdMap,
    ) -> Self {
        let n = traits.len();
        let mut leaf_hits: FxHashMap<&str, Vec<usize>> = FxHashMap::default();
        for (idx, def) in traits.iter().enumerate() {
            leaf_hits.entry(trait_leaf(&def.id)).or_default().push(idx);
        }
        let (sorted, (trait_refs, composite_parts)) = rayon::join(
            || {
                let mut sorted: Vec<(&str, usize)> = traits
                    .iter()
                    .enumerate()
                    .map(|(idx, def)| (def.id.as_str(), idx))
                    .collect();
                sorted.par_sort_unstable();
                sorted
            },
            || {
                rayon::join(
                    || {
                        traits
                            .par_iter()
                            .flat_map_iter(|def| {
                                let mut refs = Vec::new();
                                suppressor_refs(&def.unless, &def.downgrade, &mut refs);
                                refs
                            })
                            .collect::<Vec<_>>()
                    },
                    || {
                        composites
                            .par_iter()
                            .map(|rule| composite_refs(rule, trait_id_map, &leaf_hits))
                            .collect::<Vec<_>>()
                    },
                )
            },
        );
        let ids = IdIndex {
            sorted,
            leaf_hits: &leaf_hits,
        };

        // Rules name the same refs over and over, many of them whole
        // directories, and marking is idempotent: each distinct ref is
        // resolved once. Resolving every occurrence walked ~5M trait slots.
        let mut consumers = vec![Vec::new(); n];
        let mut refs = trait_refs;
        for (composite_idx, (rule_refs, required)) in composite_parts.into_iter().enumerate() {
            refs.extend(rule_refs);
            for &t_idx in &required {
                let other_partners: Vec<usize> =
                    required.iter().copied().filter(|&p| p != t_idx).collect();
                consumers[t_idx].push(AllConsumer {
                    composite_idx,
                    other_partners,
                });
            }
        }
        refs.par_sort_unstable();
        refs.dedup();
        let never: Vec<usize> = refs
            .par_iter()
            .flat_map_iter(|raw| ids.resolve_all(raw, trait_id_map))
            .collect();

        let mut never_skip: Vec<_> = traits
            .iter()
            .map(|def| {
                !matches!(
                    def.crit,
                    crate::types::Criticality::Component | crate::types::Criticality::Baseline
                )
            })
            .collect();
        for idx in never {
            if idx < n {
                never_skip[idx] = true;
            }
        }
        Self {
            consumers,
            never_skip,
        }
    }

    pub(super) fn should_skip(
        &self,
        trait_idx: usize,
        rules: &super::store::RuleStore,
        mapper_platforms: &[Platform],
        ctx: &crate::composite_rules::EvaluationContext<'_>,
        indexes: &MatchIndexes,
        cache: &TraitEvalCache<'_>,
    ) -> bool {
        let file_type = ctx.file_type;
        if trait_idx >= self.never_skip.len() || self.never_skip[trait_idx] {
            return false;
        }
        let list = &self.consumers[trait_idx];
        if list.is_empty() {
            return false;
        }
        let raw_text = file_type.uses_raw_text_search_in(ctx.report);
        let mut applies = false;
        for consumer in list {
            if !rules
                .get_composite(consumer.composite_idx)
                .is_some_and(|rule| composite_applies(rule, mapper_platforms, file_type))
            {
                continue;
            }
            applies = true;
            if !consumer.other_partners.iter().any(|&p| {
                partner_cannot_match(p, rules, mapper_platforms, ctx, raw_text, indexes, cache)
            }) {
                return false;
            }
        }
        applies
    }
}

/// The references an `unless:` or `downgrade:` clause makes: what they name
/// is never skipped.
fn suppressor_refs<'a>(
    unless: &'a Option<Vec<Condition>>,
    downgrade: &Option<crate::composite_rules::DowngradeConditions>,
    out: &mut Vec<Cow<'a, str>>,
) {
    for cond in unless.iter().flatten() {
        out.extend(
            cond.trait_references()
                .iter()
                .map(|id| Cow::Borrowed(id.as_str())),
        );
    }
    if let Some(downgrade) = downgrade {
        let mut ids = std::collections::BTreeSet::new();
        downgrade.collect_trait_refs(&mut ids);
        out.extend(ids.into_iter().map(Cow::Owned));
    }
}

/// What `rule` contributes: the references whose targets are never skipped,
/// and the traits it cannot match without (each the others' partner).
fn composite_refs<'a>(
    rule: &'a CompositeTrait,
    trait_id_map: &super::TraitIdMap,
    leaf_hits: &FxHashMap<&str, Vec<usize>>,
) -> (Vec<Cow<'a, str>>, Vec<usize>) {
    let mut refs = Vec::new();
    suppressor_refs(&rule.unless, &rule.downgrade, &mut refs);
    let legs = || rule.all.iter().flatten().chain(rule.any.iter().flatten());
    let borrowed = |cond: &'a Condition| {
        cond.trait_references()
            .iter()
            .map(|id| Cow::Borrowed(id.as_str()))
    };

    // A directory can contribute multiple matches, so its peers are not
    // necessarily mandatory even when needs equals the leg count.
    let multi_any = rule.any.as_ref().is_some_and(|conds| {
        conds.iter().any(|c| {
            matches!(c,
            Condition::Trait { id } if id.contains('/') && !id.contains("::"))
        })
    });
    // Rules pooling matches across archive members need every leg.
    if multi_any || rule.scope.is_some_and(Scope::pools_members) {
        refs.extend(legs().flat_map(borrowed));
    }
    if rule.scope.is_some_and(Scope::pools_members) {
        return (refs, Vec::new());
    }

    let any_trait_ids = || {
        rule.any.iter().flatten().filter_map(|cond| match cond {
            Condition::Trait { id } => Some(id.as_str()),
            _ => None,
        })
    };
    let any_len = rule.any.as_ref().map_or(0, Vec::len);
    let required_from_any = rule.needs.unwrap_or(1);
    if rule.any.is_some() && required_from_any < any_len {
        refs.extend(any_trait_ids().map(Cow::Borrowed));
    }

    let leaf_unique = |id: &str| resolve_unique(id, trait_id_map, leaf_hits);
    let mut required: Vec<usize> = rule
        .all
        .iter()
        .flatten()
        .filter_map(|cond| match cond {
            Condition::Trait { id } => leaf_unique(id),
            _ => None,
        })
        .collect();
    if rule.any.is_some() && required_from_any >= any_len && !multi_any {
        required.extend(any_trait_ids().filter_map(leaf_unique));
    }
    (refs, required)
}

fn trait_leaf(id: &str) -> &str {
    id.rsplit_once("::")
        .map_or(id, |(_, v)| v)
        .rsplit('/')
        .next()
        .unwrap_or(id)
}

/// The one trait `id` names, if it names exactly one: an exact `ns::leaf`
/// id, or a bare short name that is a single trait's leaf.
fn resolve_unique(
    id: &str,
    exact: &super::TraitIdMap,
    leaf_hits: &FxHashMap<&str, Vec<usize>>,
) -> Option<usize> {
    let id = id.trim_end_matches('/');
    if id.contains("::") {
        return exact.get(id).copied();
    }
    if id.contains('/') {
        return None;
    }
    match leaf_hits.get(id)?.as_slice() {
        &[idx] => Some(idx),
        _ => None,
    }
}

/// Sorted trait ids for directory-prefix lookups, plus the leaf map for bare
/// short refs. `unless:`/`downgrade:` refs are resolved for every trait and
/// composite at build time; the previous resolver walked all ~71k trait ids
/// with `starts_with`/`ends_with` per ref, which made this index cost ~5 s of
/// one thread on the first analysis of every process (memcmp-bound). Two
/// binary searches per prefix and one hash probe per leaf make the build a
/// few milliseconds.
struct IdIndex<'a> {
    /// `(id, index into traits)`, sorted by id.
    sorted: Vec<(&'a str, usize)>,
    leaf_hits: &'a FxHashMap<&'a str, Vec<usize>>,
}

impl<'a> IdIndex<'a> {
    fn with_prefix<'p>(&'p self, prefix: &'p str) -> impl Iterator<Item = usize> + 'p {
        let start = self.sorted.partition_point(|(id, _)| *id < prefix);
        self.sorted[start..]
            .iter()
            .take_while(move |(id, _)| id.starts_with(prefix))
            .map(|(_, idx)| *idx)
    }

    /// Same contract as the old `resolve_all`: an exact `ns::leaf` id, a
    /// directory prefix (`ns/` — itself, `ns/…` legacy ids and `ns::…`), or a
    /// bare short name matching by leaf.
    fn resolve_all(&self, id: &str, exact: &super::TraitIdMap) -> Vec<usize> {
        let id = id.trim_end_matches('/');
        if id.contains("::") {
            return exact.get(id).copied().into_iter().collect();
        }
        if id.contains('/') {
            let mut out: Vec<usize> = exact.get(id).copied().into_iter().collect();
            out.extend(self.with_prefix(&format!("{id}::")));
            out.extend(self.with_prefix(&format!("{id}/")));
            out.sort_unstable();
            out.dedup();
            return out;
        }
        // A bare name matches every trait whose leaf is that name, which is
        // exactly the `::name` / `/name` suffix test the linear scan did.
        self.leaf_hits.get(id).cloned().unwrap_or_default()
    }
}

fn composite_applies(
    rule: &CompositeTrait,
    mapper_platforms: &[Platform],
    file_type: FileType,
) -> bool {
    if !platforms_intersect(&rule.platforms, mapper_platforms) {
        return false;
    }
    // Must mirror `CapabilityMapper::composite_worklists` exactly.
    FileType::rule_applies_to(&rule.r#for, file_type)
}

fn trait_applies_to_file(
    def: &TraitDefinition,
    mapper_platforms: &[Platform],
    file_type: FileType,
) -> bool {
    if !platforms_intersect(&def.platforms, mapper_platforms) {
        return false;
    }
    // Must mirror the atomic gate in `TraitDefinition::evaluate` exactly.
    FileType::rule_applies_to(&def.r#for, file_type) && def.r#if.can_match_file_type(&file_type)
}

fn partner_cannot_match(
    partner_idx: usize,
    rules: &super::store::RuleStore,
    mapper_platforms: &[Platform],
    ctx: &crate::composite_rules::EvaluationContext<'_>,
    raw_text: bool,
    indexes: &MatchIndexes,
    cache: &TraitEvalCache<'_>,
) -> bool {
    let file_type = ctx.file_type;
    let Some(def) = rules.get_trait(partner_idx) else {
        return true;
    };
    if !trait_applies_to_file(def, mapper_platforms, file_type) {
        return true;
    }
    let file_len = ctx.binary_data.len();
    if def.size_min.is_some_and(|min| file_len < min)
        || def.size_max.is_some_and(|max| file_len > max)
    {
        return true;
    }
    if let Some(sigs) = cache.file_signatures.get()
        && let Some(slot) = indexes.signatures.get(partner_idx)
    {
        let req = slot.get_or_init(|| super::content_signature::Requirement::of(def));
        if !req.accepts(
            sigs.raw.as_ref(),
            sigs.source.as_ref(),
            sigs.path.as_ref(),
            sigs.literals.as_ref(),
        ) {
            return true;
        }
    }
    if indexes
        .kinds
        .symbol_match_index
        .is_symbol_trait(partner_idx)
        && !cache.symbol_matched_traits.contains(&partner_idx)
    {
        return true;
    }
    if indexes
        .kinds
        .literal_match_index
        .is_indexed_trait(partner_idx)
        && cache
            .literal_candidates
            .is_some_and(|cands| !cands.contains_key(&partner_idx))
    {
        return true;
    }
    if indexes.kinds.hex_match_index.is_indexed_trait(partner_idx)
        && cache
            .hex_matched_traits
            .is_some_and(|hits| !hits.contains(&partner_idx))
    {
        return true;
    }
    if let Condition::Yara {
        namespace: Some(ns),
        ..
    } = &def.r#if
        && ctx
            .inline_yara_results
            .is_some_and(|m| !m.get(ns.as_str()).is_some_and(|v| !v.is_empty()))
    {
        return true;
    }
    let has_content_regex = match &def.r#if {
        Condition::Raw(RawQuery { regex: Some(_), .. })
        | Condition::Raw(RawQuery { word: Some(_), .. })
        | Condition::Raw(RawQuery {
            substr: Some(_), ..
        })
        | Condition::Raw(RawQuery { exact: Some(_), .. }) => true,
        Condition::Text(TextQuery { regex: Some(_), .. })
        | Condition::Text(TextQuery { word: Some(_), .. })
        | Condition::Text(TextQuery {
            substr: Some(_), ..
        })
        | Condition::Text(TextQuery { exact: Some(_), .. }) => {
            raw_text && (cache.decoded_candidates.is_some() || ctx.encoded_strings().is_empty())
        }
        _ => false,
    };
    if has_content_regex
        && cache.raw_regex_matches.is_some()
        && indexes
            .raw_content_regex_index
            .is_indexed_trait(partner_idx)
        && cache
            .raw_regex_matches
            .is_some_and(|s| !s.contains(&partner_idx))
    {
        return true;
    }
    if has_content_regex && cache.content_is_ascii && def.requires_non_ascii() {
        return true;
    }
    let use_string_index = cache.source_text_prefiltered || !raw_text;
    if use_string_index
        && indexes.kinds.string_match_index.is_exact_trait(partner_idx)
        && !cache.string_matched_traits.contains(&partner_idx)
    {
        return true;
    }
    if !raw_text
        && indexes
            .kinds
            .string_match_index
            .is_substr_trait(partner_idx)
        && !cache.string_matched_traits.contains(&partner_idx)
    {
        return true;
    }
    false
}
