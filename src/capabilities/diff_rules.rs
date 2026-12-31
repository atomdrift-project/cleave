//! Diff rules: rules about what a release changed.
//!
//! A rule is a diff rule because of what it reads, not where it is filed or
//! what its file is called: it uses `gained:` or `lost:`, reads a `delta.`
//! fact, or cites by id a rule that does. The loader sets such rules apart
//! ([`DiffRules::take`]): they are evaluated only where there is an old side,
//! which is a diff of two paths, or a file that a patch changes.
//!
//! Everything one reads is in one record: the new file's findings (`id:`),
//! the difference between them and the old file's (`gained:`, `lost:`), and
//! the measurements of the change (`delta.`, see [`METRICS`] and [`VALUES`]).
//! There are no bytes. A claim about distance or scope belongs in an ordinary
//! rule, which a diff rule can then say was gained.

use crate::composite_rules::condition::{KvQuery, MetricsQuery};
use crate::composite_rules::{
    CompositeTrait, Condition, DowngradeConditions, EvaluationContext, FileType, FindingScope,
    Platform, Scope, TraitDefinition,
};
use crate::types::{AnalysisReport, Criticality, Finding};
#[cfg(feature = "lint")]
use rustc_hash::FxHashMap;
use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Where every fact about a change is found.
pub(crate) const PREFIX: &str = "delta.";

/// The numbers a diff rule may read with `type: metrics`.
#[cfg(any(test, feature = "lint"))]
pub(crate) const METRICS: &[&str] = &[
    "delta.steps",
    "delta.files_added",
    "delta.files_removed",
    "delta.files_changed",
    "delta.files_unchanged",
    "delta.files_touched",
    "delta.overall_roc",
    "delta.scope_roc.traits",
    "delta.scope_roc.metrics",
    "delta.scope_roc.value",
    "delta.scope_roc.symbols",
    "delta.scope_roc.strings",
    "delta.scope_roc.sections",
    "delta.gained.hostile",
    "delta.gained.suspicious",
    "delta.lost.hostile",
    "delta.lost.suspicious",
];

/// Prefixes that go before an ordinary metric's name: its value in the old
/// file, and the new value over the old.
pub(crate) const OLD: &str = "delta.old.";
/// See [`OLD`].
pub(crate) const GROWTH: &str = "delta.growth.";

/// The values a diff rule may read with `type: value`.
#[cfg(any(test, feature = "lint"))]
pub(crate) const VALUES: &[&str] = &[
    "delta.unit",
    "delta.status",
    "delta.identity",
    "delta.old.identity.version",
    "delta.new.identity.version",
    "delta.values",
    "delta.local_reference_sources",
    "delta.package_lock.origin_pin_changes",
];

/// The rules set apart, each list in the order it is evaluated.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct DiffRules {
    pub(crate) traits: Vec<TraitDefinition>,
    pub(crate) composites: Vec<CompositeTrait>,
    /// How many composites are in each round: a round cites only rounds
    /// before it, so `unless:` and `downgrade:` see what they name.
    rounds: Vec<usize>,
}

impl DiffRules {
    /// Move the diff rules out of a finished rule set.
    pub(crate) fn take(
        traits: &mut Vec<TraitDefinition>,
        composites: &mut Vec<CompositeTrait>,
    ) -> Self {
        let ids = diff_rule_ids(traits, composites);
        if ids.is_empty() {
            return Self::default();
        }
        let traits = extract(traits, |rule| ids.contains(&rule.id));
        let mut composites = extract(composites, |rule| ids.contains(&rule.id));
        for rule in &mut composites {
            // A record is one unit, and its measurements have no location. A
            // scope chosen from `for:` would hold them apart from the findings.
            rule.scope.get_or_insert(Scope::Outer);
        }
        let (composites, rounds) = in_rounds(composites);
        Self {
            traits,
            composites,
            rounds,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.traits.is_empty() && self.composites.is_empty()
    }

    /// What these rules find in the record `ctx` describes: its report holds
    /// the facts, its findings are the new file's, and `old_findings` the old
    /// one's. Fragments and exceptions are working parts, and are not
    /// returned.
    pub(crate) fn evaluate(&self, ctx: &EvaluationContext<'_>) -> Vec<Finding> {
        let mut found = self.all_found(ctx);
        found.retain(|finding| {
            !matches!(
                finding.crit,
                Criticality::Component | Criticality::Exception
            )
        });
        found
    }

    /// [`Self::evaluate`], working parts and all.
    fn all_found(&self, ctx: &EvaluationContext<'_>) -> Vec<Finding> {
        let mut found: Vec<Finding> = self
            .traits
            .iter()
            .filter_map(|rule| rule.evaluate(ctx))
            .collect();
        let mut rest = self.composites.as_slice();
        for &size in &self.rounds {
            let (round, later) = rest.split_at(size.min(rest.len()));
            rest = later;
            let matched: Vec<Finding> = {
                let mut ctx = ctx.clone();
                ctx.findings = ctx.findings.with_extra(&found);
                round
                    .iter()
                    .filter_map(|rule| rule.evaluate(&ctx))
                    .collect()
            };
            found.extend(matched);
        }
        found
    }

    /// Selectors for findings the diff reads from the old or new report.
    pub(super) fn report_references(&self) -> BTreeSet<String> {
        let mut references = BTreeSet::new();
        for condition in self
            .traits
            .iter()
            .flat_map(trait_conditions)
            .chain(self.composites.iter().flat_map(composite_conditions))
        {
            condition.collect_trait_refs(&mut references);
        }
        references
    }

    /// Whether any rule here is for files of this type.
    pub(crate) fn any_for(&self, file_type: FileType) -> bool {
        let traits = self.traits.iter().map(|rule| &rule.r#for);
        traits
            .chain(self.composites.iter().map(|rule| &rule.r#for))
            .any(|types| FileType::rule_applies_to(types, file_type))
    }

    /// Whether any rule here is `reference`, or in the directory it names.
    pub(crate) fn selects_any(&self, reference: &str) -> bool {
        let traits = self.traits.iter().map(|rule| &rule.id);
        traits
            .chain(self.composites.iter().map(|rule| &rule.id))
            .any(|id| selects(reference, id))
    }

    /// Every condition of each rule `reference` selects, tried against `ctx`.
    pub(crate) fn trace(&self, ctx: &EvaluationContext<'_>, reference: &str) -> Vec<RuleTrace> {
        // Everything found, fragments and exceptions included, since a
        // condition may cite one.
        let found = self.all_found(ctx);
        let mut ctx = ctx.clone();
        ctx.findings = ctx.findings.with_extra(&found);
        let fired = |id: &str| found.iter().any(|finding| finding.id == id);
        let try_all = |key: &'static str, conditions: &Option<Vec<Condition>>| {
            conditions
                .iter()
                .flatten()
                .map(|condition| (key, describe(condition), met(condition, &ctx)))
                .collect::<Vec<_>>()
        };
        let mut traces = Vec::new();
        for rule in self
            .traits
            .iter()
            .filter(|rule| selects(reference, &rule.id))
        {
            let fired = fired(&rule.id);
            let result = match &rule.r#if {
                // A trait on one value fires exactly when the value passes.
                Condition::Kv(_) if fired => Ok(()),
                Condition::Kv(KvQuery { path, .. }) => Err(value_of(&ctx, path)),
                other => met(other, &ctx),
            };
            traces.push(RuleTrace {
                id: rule.id.clone(),
                fired,
                conditions: vec![("if", describe(&rule.r#if), result)],
            });
        }
        for rule in self
            .composites
            .iter()
            .filter(|rule| selects(reference, &rule.id))
        {
            let mut conditions = try_all("all", &rule.all);
            conditions.extend(try_all("any", &rule.any));
            conditions.extend(try_all("unless", &rule.unless));
            if let Some(downgrade) = &rule.downgrade {
                conditions.extend(try_all("downgrade", &downgrade.all));
                conditions.extend(try_all("downgrade", &downgrade.any));
            }
            traces.push(RuleTrace {
                id: rule.id.clone(),
                fired: fired(&rule.id),
                conditions,
            });
        }
        traces
    }
}

/// One rule tried against one file.
#[derive(Debug)]
pub(crate) struct RuleTrace {
    pub(crate) id: String,
    pub(crate) fired: bool,
    /// Each condition: the key it is under, what it says, and what came of it.
    conditions: Vec<(&'static str, String, Result<(), String>)>,
}

impl RuleTrace {
    /// How many of the conditions that make the rule fire were met.
    pub(crate) fn met(&self) -> usize {
        self.conditions
            .iter()
            .filter(|(key, _, met)| matches!(*key, "if" | "all" | "any") && met.is_ok())
            .count()
    }

    pub(crate) fn render(&self, path: &str) -> String {
        let mut out = format!(
            "\n{} {}\n  {path}\n",
            if self.fired { "✓" } else { "✗" },
            self.id
        );
        for (key, condition, met) in &self.conditions {
            match met {
                Ok(()) => out.push_str(&format!("    ✓ {key}: {condition}\n")),
                Err(why) => out.push_str(&format!("    ✗ {key}: {condition} ({why})\n")),
            }
        }
        out
    }
}

/// A condition as its rule states it.
fn describe(condition: &Condition) -> String {
    match condition {
        Condition::Trait { id } => format!("id: {id}"),
        Condition::Gained { id } => format!("gained: {id}"),
        Condition::Lost { id } => format!("lost: {id}"),
        Condition::Metrics(MetricsQuery {
            field, min, max, ..
        }) => {
            let bound = |name, value: &Option<f64>| {
                value.map_or_else(String::new, |value| format!(" {name} {value}"))
            };
            format!("{field}{}{}", bound("min", min), bound("max", max))
        }
        Condition::Kv(KvQuery {
            path,
            exact,
            substr,
            regex,
            ..
        }) => {
            let test = exact.as_ref().or(substr.as_ref()).or(regex.as_ref());
            format!("{path} {}", test.map_or("exists", String::as_str))
        }
        other => format!("{other:?}"),
    }
}

/// Whether a condition holds, or why not.
fn met(condition: &Condition, ctx: &EvaluationContext<'_>) -> Result<(), String> {
    use crate::composite_rules::evaluators::{eval_gained, eval_lost, eval_trait};
    let is = |matched: bool, why: &str| {
        if matched { Ok(()) } else { Err(why.to_owned()) }
    };
    match condition {
        Condition::Trait { id } => is(eval_trait(id, ctx).matched, "the new file lacks it"),
        Condition::Gained { id } => is(
            eval_gained(id, ctx).matched,
            "no new trait matches the reference",
        ),
        Condition::Lost { id } => is(
            eval_lost(id, ctx).matched,
            if eval_trait(id, ctx).matched {
                "the new file still has it"
            } else {
                "the old file lacks it"
            },
        ),
        Condition::Metrics(MetricsQuery {
            field, min, max, ..
        }) => match crate::types::scores::metric_value(ctx.report, field) {
            None => Err("not measured".to_owned()),
            Some(value)
                if min.is_none_or(|min| value >= min) && max.is_none_or(|max| value <= max) =>
            {
                Ok(())
            }
            Some(value) => Err(format!("it is {value}")),
        },
        // A composite cites values through traits; validation rejects the rest.
        _ => Err("not something a rule about a change can test here".to_owned()),
    }
}

/// The value at `delta.<name>`, as a reason a condition on it failed.
fn value_of(ctx: &EvaluationContext<'_>, path: &str) -> String {
    path.strip_prefix(PREFIX)
        .and_then(|name| ctx.report.values_tree.as_ref()?.get("delta")?.get(name))
        .map_or_else(
            || "not measured".to_owned(),
            |value| format!("it is {value}"),
        )
}

/// Whether a condition can be answered only by comparing two versions.
fn reads_a_change(condition: &Condition) -> bool {
    match condition {
        Condition::Gained { .. } | Condition::Lost { .. } => true,
        Condition::Metrics(MetricsQuery { field, .. }) => field.starts_with(PREFIX),
        Condition::Kv(KvQuery { path, .. }) => path.starts_with(PREFIX),
        _ => false,
    }
}

fn trait_conditions(rule: &TraitDefinition) -> impl Iterator<Item = &Condition> {
    std::iter::once(&rule.r#if)
        .chain(rule.unless.iter().flatten())
        .chain(downgrade_conditions(rule.downgrade.as_ref()))
}

fn composite_conditions(rule: &CompositeTrait) -> impl Iterator<Item = &Condition> {
    [&rule.all, &rule.any, &rule.unless]
        .into_iter()
        .flatten()
        .flatten()
        .chain(downgrade_conditions(rule.downgrade.as_ref()))
}

fn downgrade_conditions(rule: Option<&DowngradeConditions>) -> impl Iterator<Item = &Condition> {
    rule.into_iter()
        .flat_map(|downgrade| [&downgrade.any, &downgrade.all])
        .flatten()
        .flatten()
}

/// The id of every rule, and every condition it states.
fn stated<'a>(
    traits: &'a [TraitDefinition],
    composites: &'a [CompositeTrait],
) -> Vec<(&'a str, Vec<&'a Condition>)> {
    traits
        .iter()
        .map(|rule| (rule.id.as_str(), trait_conditions(rule).collect()))
        .chain(
            composites
                .iter()
                .map(|rule| (rule.id.as_str(), composite_conditions(rule).collect())),
        )
        .collect()
}

/// The ids of every diff rule: those that read a change themselves, and those
/// that cite one by id, until there are no more. A directory reference makes
/// nothing a diff rule: an ordinary rule that selects a directory must not
/// change because of what is filed there.
fn diff_rule_ids(traits: &[TraitDefinition], composites: &[CompositeTrait]) -> FxHashSet<String> {
    let rules = stated(traits, composites);
    let mut ids = FxHashSet::default();
    loop {
        let is_one = |condition: &&Condition| {
            reads_a_change(condition)
                || condition
                    .trait_references()
                    .iter()
                    .any(|id| ids.contains(id))
        };
        let more: Vec<String> = rules
            .iter()
            .filter(|(id, conditions)| !ids.contains(*id) && conditions.iter().any(is_one))
            .map(|(id, _)| (*id).to_owned())
            .collect();
        if more.is_empty() {
            return ids;
        }
        ids.extend(more);
    }
}

/// Move every rule `wanted` names out of `rules`, both keeping their order.
fn extract<T>(rules: &mut Vec<T>, wanted: impl Fn(&T) -> bool) -> Vec<T> {
    let (taken, kept) = std::mem::take(rules).into_iter().partition(wanted);
    *rules = kept;
    taken
}

/// `rules` ordered so that each cites only rules in earlier rounds, and the
/// size of each round. Rules that cite each other in a circle, which
/// validation rejects, come last together.
fn in_rounds(mut rules: Vec<CompositeTrait>) -> (Vec<CompositeTrait>, Vec<usize>) {
    let mut ordered = Vec::with_capacity(rules.len());
    let mut rounds = Vec::new();
    while !rules.is_empty() {
        let waiting: Vec<String> = rules.iter().map(|rule| rule.id.clone()).collect();
        let mut ready = extract(&mut rules, |rule| {
            let mut cited = BTreeSet::new();
            for condition in composite_conditions(rule) {
                // Gains only read the original reports.
                if !matches!(condition, Condition::Gained { .. }) {
                    condition.collect_trait_refs(&mut cited);
                }
            }
            !cited.iter().any(|reference| {
                waiting
                    .iter()
                    .any(|id| *id != rule.id && selects(reference, id))
            })
        });
        if ready.is_empty() {
            ready = std::mem::take(&mut rules);
        }
        rounds.push(ready.len());
        ordered.append(&mut ready);
    }
    (ordered, rounds)
}

/// Whether `reference`, an id or a directory, selects the rule `id`.
fn selects(reference: &str, id: &str) -> bool {
    id.strip_prefix(reference)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with("::") || rest.starts_with('/'))
}

/// What is wrong with a diff rule, for its author.
#[cfg(feature = "lint")]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Problem {
    pub id: String,
    /// The rule reads a fact of a change that this build does not record, as
    /// a rule for a newer build may.
    pub unknown: bool,
    pub problem: String,
}

/// Every diff rule at fault, and why.
#[cfg(feature = "lint")]
pub(crate) fn problems(
    traits: &[TraitDefinition],
    composites: &[CompositeTrait],
    known_metric: impl Fn(&str) -> bool,
) -> Vec<Problem> {
    let ids = diff_rule_ids(traits, composites);
    let crits: FxHashMap<&str, Criticality> = traits
        .iter()
        .map(|rule| (rule.id.as_str(), rule.crit))
        .chain(composites.iter().map(|rule| (rule.id.as_str(), rule.crit)))
        .collect();
    let mut problems = Vec::new();
    for (id, conditions) in stated(traits, composites) {
        if !ids.contains(id) {
            continue;
        }
        for condition in conditions {
            if let Some((unknown, problem)) =
                condition_problem(condition, &ids, &crits, &known_metric)
            {
                problems.push(Problem {
                    id: id.to_owned(),
                    unknown,
                    problem,
                });
            }
        }
    }
    for rule in composites.iter().filter(|rule| ids.contains(&rule.id)) {
        for (set, key) in [
            (rule.scope.is_some(), "scope"),
            (rule.near_lines.is_some(), "near_lines"),
            (rule.near_bytes.is_some(), "near_bytes"),
        ] {
            if set {
                problems.push(Problem {
                    id: rule.id.clone(),
                    unknown: false,
                    problem: format!(
                        "a rule about a change reads one file's record and takes no `{key}:`; \
                         state it in an ordinary rule and cite that with `gained:`"
                    ),
                });
            }
        }
    }
    problems
}

/// What is wrong with `condition`, and whether it is only that it reads a fact
/// this build does not record.
#[cfg(feature = "lint")]
fn condition_problem(
    condition: &Condition,
    diff_rules: &FxHashSet<String>,
    crits: &FxHashMap<&str, Criticality>,
    known_metric: &impl Fn(&str) -> bool,
) -> Option<(bool, String)> {
    match condition {
        Condition::Metrics(MetricsQuery { field, .. }) if field.starts_with(PREFIX) => {
            let known = METRICS.contains(&field.as_str())
                || [OLD, GROWTH]
                    .iter()
                    .any(|prefix| field.strip_prefix(prefix).is_some_and(known_metric));
            (!known).then(|| (true, format!("no such measurement of a change: `{field}`")))
        }
        Condition::Kv(KvQuery { path, .. }) if path.starts_with(PREFIX) => {
            let known = VALUES.contains(&path.as_str());
            (!known).then(|| (true, format!("no such value of a change: `{path}`")))
        }
        Condition::Gained { id } | Condition::Lost { id } if diff_rules.contains(id) => Some((
            false,
            format!(
                "`{id}` is already about a change, so it cannot be gained or lost; cite it with `id:`"
            ),
        )),
        // A report drops an ordinary finding below notable that no rule of its
        // own scan used, so one cited here may be missing.
        Condition::Trait { id } | Condition::Gained { id } | Condition::Lost { id } => {
            let weak = crits
                .get(id.as_str())
                .is_some_and(|crit| *crit < Criticality::Notable);
            (weak && !diff_rules.contains(id)).then(|| {
                (
                    false,
                    format!(
                        "`{id}` is below notable, and a report does not keep every such finding; \
                         cite a notable rule built on it"
                    ),
                )
            })
        }
        _ => Some((
            false,
            "a rule about a change has no file to search; put this matcher in an ordinary rule \
             and cite that with `id:` or `gained:`"
                .to_owned(),
        )),
    }
}

/// What a diff rule may see of a file's findings: those at notable or above.
/// A report drops a weaker one that no rule of its own scan used, so whether
/// it is there says nothing about the file.
pub(crate) fn visible(findings: &[Finding]) -> Vec<&Finding> {
    findings
        .iter()
        .filter(|finding| finding.crit >= Criticality::Notable)
        .collect()
}

/// One file's change, which is all a diff rule reads.
pub(crate) struct Record<'a> {
    /// The new file, with the facts of the change under `delta.`
    pub(crate) report: AnalysisReport,
    /// What each side shows (see [`visible`]).
    pub(crate) old: Vec<&'a Finding>,
    pub(crate) new: Vec<&'a Finding>,
}

impl Record<'_> {
    pub(crate) fn context(&self) -> EvaluationContext<'_> {
        let mut ctx = EvaluationContext::new_with_findings(
            &self.report,
            &[],
            FileType::from_str(&self.report.target.file_type),
            &[Platform::All],
            FindingScope::from_pooled(&self.new, &[]),
            None,
        );
        ctx.old_findings = Some(FindingScope::from_pooled(&self.old, &[]));
        ctx
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
