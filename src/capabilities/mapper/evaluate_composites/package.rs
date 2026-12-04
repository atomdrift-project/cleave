//! Package/registry-boundary composite evaluation (`scope: outer`).

use crate::composite_rules::{EvaluationContext, FileType as RuleFileType};
use crate::types::{AnalysisReport, Finding};

impl super::super::CapabilityMapper {
    /// Evaluate `scope: outer` composites over a synthetic finding pool.
    ///
    /// Used when findings from an external source (e.g., package registry
    /// metadata) are combined with findings from an artifact analysis so
    /// composites referencing both sides can fire. Unlike per-file composite
    /// evaluation, no file bytes or AST are available — only trait/composite
    /// finding-based composites pool here.
    ///
    /// Only composites with `scope: outer` participate. `scope: package` no
    /// longer means "pool by presence" — it now means "nearest enclosing
    /// package-ecosystem archive," a real location-keyed scope evaluated
    /// through the normal per-node pass, same as `archive`. `outer` is the
    /// one scope left that pools by presence (empty scope key), which is what
    /// this synthetic pass needs: by the time the artifact and registry
    /// reports meet they are both finalized, so their evidence locations are
    /// gone, and a location-keyed scope would collapse every item to the
    /// empty key and fire spuriously. `file`/`archive`/`leaf`/`package` are
    /// excluded for that reason. Returns only newly-matched composite
    /// findings (none of the `seed_findings` are echoed back).
    #[must_use]
    pub(crate) fn evaluate_package_composites<'a>(
        &self,
        seed_findings: impl IntoIterator<Item = &'a Finding>,
    ) -> Vec<Finding> {
        use crate::composite_rules::Scope;

        // Composites that pool across the artifact↔registry boundary.
        let package_rules: Vec<(usize, &crate::composite_rules::CompositeTrait)> = self
            .rules
            .loaded_composites()
            .filter(|(_, r)| matches!(r.scope, Some(Scope::Outer)))
            .collect();
        if package_rules.is_empty() {
            return Vec::new();
        }

        // A synthetic node with no bytes of its own, typed `registry`: this is
        // the registry-joined view of the artifact, and `for:` gates it like
        // any other node. It used to be typed `all`, which worked only while
        // the gate treated a node of type `All` as a wildcard admitting every
        // rule. That carve-out is gone (see `evaluate_with_gates`), so a rule
        // that wants to run here says so: `for: [registry, <what it mixes>]`.
        let report = AnalysisReport::new(crate::types::TargetInfo {
            path: String::new(),
            file_type: "registry".to_string(),
            size_bytes: 0,
            sha256: String::new(),
            architectures: None,
        });
        let no_bytes: &[u8] = &[];

        // The seed may span many archive members. Borrow it through every
        // fixed-point iteration instead of cloning its findings and evidence
        // for every declaring member in the follow phase.
        let seed: Vec<&Finding> = seed_findings.into_iter().collect();
        let composite_by_id = self.composite_id_index();
        let mut seen_rules: Vec<bool> = vec![false; self.rules.composite_count()];
        for finding in &seed {
            if let Some(&pos) = composite_by_id.get(finding.id.as_str()) {
                seen_rules[pos] = true;
            }
        }
        let mut new_findings: Vec<Finding> = Vec::new();

        // Fixed-point loop so a package composite can feed another.
        const MAX_ITERATIONS: usize = 5;
        for _ in 0..MAX_ITERATIONS {
            // No `finding_origins` here: by the time the artifact and registry
            // reports meet, both are finalized and merged into one seed list
            // with no side marked, so nothing can be stamped. `for:` still
            // gates the node (it must name `registry`); it just cannot also
            // filter which side a leg came from. See SCOPE_PLAN.md ("Open").
            let mut ctx = EvaluationContext::new(
                &report,
                no_bytes,
                RuleFileType::Registry,
                &self.platforms,
                None,
                None,
            );
            ctx.findings = crate::composite_rules::FindingScope::from_pooled(&seed, &new_findings);
            let matched: Vec<(usize, Finding)> = package_rules
                .iter()
                .filter(|(pos, _)| !seen_rules[*pos])
                .filter_map(|(pos, rule)| rule.evaluate(&ctx).map(|f| (*pos, f)))
                .collect();
            if matched.is_empty() {
                break;
            }
            for (pos, finding) in matched {
                seen_rules[pos] = true;
                new_findings.push(finding);
            }
        }
        new_findings
    }
}

/// Whether a `downgrade:` asked to see evidence from outside its own file.
///
/// The default is [`Scope::File`], which is what `unless:` has always done: a
/// suppressor resolves against the file the rule matched in. Only a block that
/// explicitly widens its scope takes part in the container pass below, so one
/// archive member can no longer silence a rule in an unrelated member unless
/// the rule author asked for exactly that.
pub(super) fn downgrade_spans_container(
    downgrade: &crate::composite_rules::DowngradeConditions,
) -> bool {
    downgrade.scope.unwrap_or_default().pools_members()
}
