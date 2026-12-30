//! Helper functions for validation, file type detection, and metric field handling.

use crate::composite_rules::RawQuery;
use crate::composite_rules::{
    CompositeTrait, Condition, FileType as RuleFileType, TraitDefinition,
};
#[cfg(feature = "lint")]
use rustc_hash::FxHashSet;
use std::path::Path;

/// Bit names for [`super::CapabilityMapper::trait_eval_flags`].
pub(crate) mod flags {
    pub(crate) const SIMPLE_EXACT: u16 = 1 << 0;
    pub(crate) const SIMPLE_SUBSTR: u16 = 1 << 1;
    pub(crate) const IDX_EXACT: u16 = 1 << 2;
    pub(crate) const IDX_SUBSTR: u16 = 1 << 3;
    pub(crate) const IDX_REGEX: u16 = 1 << 4;
    pub(crate) const IDX_SYMBOL: u16 = 1 << 5;
    pub(crate) const CONTENT_RAW: u16 = 1 << 6;
    pub(crate) const CONTENT_TEXT: u16 = 1 << 7;
    pub(crate) const RAW_INDEXED: u16 = 1 << 8;
    pub(crate) const NEEDS_COUNT: u16 = 1 << 9;
    pub(crate) const NEEDS_LOCATIONS: u16 = 1 << 10;
    pub(crate) const IDX_LITERAL: u16 = 1 << 11;
    pub(crate) const IDX_HEX: u16 = 1 << 12;
    pub(crate) const REQUIRES_NON_ASCII: u16 = 1 << 13;
    pub(crate) const TEXT_ENCODING_NONE: u16 = 1 << 14;
}

impl super::CapabilityMapper {
    /// Detect file type from file type string
    pub(crate) fn detect_file_type(&self, file_type: &str) -> RuleFileType {
        RuleFileType::from_str(file_type)
    }

    /// The rule file type `report` is evaluated as: its detected type,
    /// except that a small `.com` identification could not type is taken
    /// as the DOS COM image its name says it is. A COM file has no header
    /// to identify it by, so a short one can come back `unknown`; the
    /// `dos_com` rules are the ones that can read it, wherever they live.
    pub(crate) fn evaluation_file_type(
        &self,
        report: &crate::types::AnalysisReport,
        data_len: usize,
    ) -> RuleFileType {
        let file_type = self.detect_file_type(&report.target.file_type);
        let unidentified_small_com = file_type == RuleFileType::Unknown
            && data_len <= 4096
            && Path::new(&report.target.path)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("com"));
        if unidentified_small_com {
            RuleFileType::DosCom
        } else {
            file_type
        }
    }

    /// Direct path inputs restricted to rules that can apply to `file_type`,
    /// letting byte-identical members reuse cached analyses across path prefixes
    /// that only rules for unrelated formats inspect.
    pub(crate) fn paths_equivalent_for_type(&self, a: &str, b: &str, file_type: &str) -> bool {
        if a == b {
            return true;
        }
        if file_type.is_empty() {
            return self.paths_equivalent(a, b);
        }
        // Strip any lineage suffix (`javascript<zip!!` / `javascript#base64` -> `javascript`).
        let base_ft = file_type.split(['<', '@', '#']).next().unwrap_or(file_type);
        let rule_ft = self.detect_file_type(base_ft);
        if matches!(rule_ft, RuleFileType::All | RuleFileType::Unknown) || rule_ft.is_archive() {
            return self.paths_equivalent(a, b);
        }
        let cache = &self.match_indexes().path_inputs_by_type;
        let cached = cache.read().get(&rule_ft).cloned();
        if let Some(inputs) = cached {
            return inputs.iter().all(|i| i.same_under(a, b));
        }
        // Only rules for `rule_ft` matter, so a one-type rule subset can answer
        // for the types it covers; for any other, its run is discarded.
        self.rules.note_file_type(rule_ft);
        let mut out = Vec::new();
        for (_, t) in self.rules.loaded_traits() {
            if !t.r#for.is_empty() && !RuleFileType::rule_applies_to(&t.r#for, rule_ft) {
                continue;
            }
            t.r#if.collect_path_inputs(&mut out);
            for c in t.unless.iter().flatten() {
                c.collect_path_inputs(&mut out);
            }
            if let Some(d) = &t.downgrade {
                for c in d.any.iter().flatten().chain(d.all.iter().flatten()) {
                    c.collect_path_inputs(&mut out);
                }
            }
        }
        for (_, r) in self.rules.loaded_composites() {
            if !r.r#for.is_empty() && !RuleFileType::rule_applies_to(&r.r#for, rule_ft) {
                continue;
            }
            for c in r
                .all
                .iter()
                .flatten()
                .chain(r.any.iter().flatten())
                .chain(r.unless.iter().flatten())
            {
                c.collect_path_inputs(&mut out);
            }
            if let Some(d) = &r.downgrade {
                for c in d.any.iter().flatten().chain(d.all.iter().flatten()) {
                    c.collect_path_inputs(&mut out);
                }
            }
        }
        let arc: std::sync::Arc<[crate::composite_rules::PathInput]> = out.into();
        let ok = arc.iter().all(|i| i.same_under(a, b));
        cache.write().insert(rule_ft, arc);
        ok
    }

    /// Canonical cache-key label for a named archive member's parent type.
    ///
    /// Rules that read `parent.type` mostly distinguish source/document/binary
    /// parents or check `exists: true`. Archive formats such as `zip` and `tar`
    /// that no rule matches by value produce identical member findings (apart
    /// from re-stamped `parent.type` metadata), so folding them into one
    /// `"member"` bucket lets identical files shared across a release's wheel
    /// and sdist hit the in-process analysis memo.
    pub(crate) fn canonical_member_parent_label<'a>(&self, parent_label: &'a str) -> &'a str {
        let distinguished = self
            .match_indexes()
            .distinguished_parent_types
            .get_or_init(|| self.collect_distinguished_parent_types());
        match distinguished {
            Some(set) if !set.contains(parent_label) => "member",
            _ => parent_label,
        }
    }

    fn collect_distinguished_parent_types(&self) -> Option<rustc_hash::FxHashSet<Box<str>>> {
        let mut set = rustc_hash::FxHashSet::default();
        let mut inspect = |cond: &Condition| -> bool {
            let Condition::Kv(kv) = cond else {
                return true;
            };
            if kv.path != "parent.type" {
                return true;
            }
            if kv.substr.is_some()
                || kv.regex.is_some()
                || kv.eq.is_some()
                || kv.ne.is_some()
                || kv.length_min.is_some()
                || kv.length_max.is_some()
                || kv.is_check.is_some()
                || kv.not.is_some()
                || kv.case_insensitive
            {
                return false;
            }
            if let Some(exact) = &kv.exact {
                set.insert(exact.as_str().into());
            }
            true
        };
        for (_, t) in self.rules.loaded_traits() {
            if !inspect(&t.r#if) {
                return None;
            }
            for c in t.unless.iter().flatten() {
                if !inspect(c) {
                    return None;
                }
            }
            if let Some(d) = &t.downgrade {
                for c in d.any.iter().flatten().chain(d.all.iter().flatten()) {
                    if !inspect(c) {
                        return None;
                    }
                }
            }
        }
        for (_, r) in self.rules.loaded_composites() {
            for c in r
                .all
                .iter()
                .flatten()
                .chain(r.any.iter().flatten())
                .chain(r.unless.iter().flatten())
            {
                if !inspect(c) {
                    return None;
                }
            }
            if let Some(d) = &r.downgrade {
                for c in d.any.iter().flatten().chain(d.all.iter().flatten()) {
                    if !inspect(c) {
                        return None;
                    }
                }
            }
        }
        Some(set)
    }
}

/// Validate trait and composite conditions for problematic patterns.
/// Returns true if errors were found.
pub(super) fn validate_conditions(
    trait_definitions: &[TraitDefinition],
    composite_rules: &[CompositeTrait],
    path: &Path,
) -> bool {
    let mut has_errors = false;

    // Check trait definitions
    for trait_def in trait_definitions {
        if check_condition(&trait_def.r#if, &trait_def.id, path) {
            has_errors = true;
        }
    }

    // Check composite rules
    for rule in composite_rules {
        // Check all conditions in the rule
        if let Some(all_conditions) = &rule.all {
            for cond in all_conditions {
                if check_condition(cond, &rule.id, path) {
                    has_errors = true;
                }
            }
        }
        if let Some(any_conditions) = &rule.any {
            for cond in any_conditions {
                if check_condition(cond, &rule.id, path) {
                    has_errors = true;
                }
            }
        }
        if let Some(unless_conditions) = &rule.unless {
            for cond in unless_conditions {
                if check_condition(cond, &rule.id, path) {
                    has_errors = true;
                }
            }
        }
    }

    has_errors
}

/// Check raw YAML content for meaningless patterns before parsing.
/// Returns a list of warnings for patterns that are valid YAML but semantically meaningless.
pub(super) fn check_yaml_patterns(content: &str, path: &Path) -> Vec<String> {
    let mut warnings = Vec::new();

    // An indented `key: null` line, as the regex `^\s+key:\s*null\s*$` would
    // match it. Plain string tests: a regex run over every line of every
    // trait file cost ~0.15 CPU-s a load.
    let null_value = |line: &str, key: &str| {
        let rest = line.trim_start();
        rest.len() < line.len()
            && rest
                .strip_prefix(key)
                .and_then(|value| value.strip_prefix(':'))
                .is_some_and(|value| value.trim() == "null")
    };

    // Check for explicit 'offset: null' which is meaningless (same as not specifying)
    for (line_num, line) in content.lines().enumerate() {
        if null_value(line, "offset") {
            warnings.push(format!(
                "{} line {}: 'offset: null' is meaningless (same as not specifying offset) - remove this line",
                path.display(),
                line_num + 1
            ));
        }
    }

    // Check for explicit 'section: null' which is also meaningless
    for (line_num, line) in content.lines().enumerate() {
        if null_value(line, "section") {
            warnings.push(format!(
                "{} line {}: 'section: null' is meaningless (same as not specifying section) - remove this line",
                path.display(),
                line_num + 1
            ));
        }
    }

    // Check for directories named "obfuscation" or "obfuscate" under micro-behaviors/.
    // Obfuscation detection describes attacker intent (anti-analysis evasion), not observable
    // capability — it belongs in objectives/, not micro-behaviors/.
    {
        let components: Vec<_> = path.components().collect();
        // Find the index of the "micro-behaviors" directory component
        let cap_idx = components.iter().position(|c| {
            c.as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case("micro-behaviors")
        });
        if let Some(cap_pos) = cap_idx {
            // Check directory components after "micro-behaviors/" but before the filename
            let dir_components = &components[cap_pos + 1..components.len().saturating_sub(1)];
            for component in dir_components {
                let name = component.as_os_str().to_string_lossy();
                if name.eq_ignore_ascii_case("obfuscation")
                    || name.eq_ignore_ascii_case("obfuscate")
                {
                    warnings.push(format!(
                        "{}: directory '{}' must not be under 'micro-behaviors/' — obfuscation detection \
                         describes attacker intent (anti-analysis evasion), not an observable \
                         capability. Move this file to 'objectives/anti-static/obfuscation/' or \
                         'objectives/anti-analysis/obfuscation/'. See TAXONOMY.md: micro-behaviors/ captures \
                         what code can do; objectives/ captures attacker goals.",
                        path.display(),
                        name
                    ));
                    break; // one warning per file is enough
                }
            }
        }
    }

    warnings
}

/// Check a single condition for problematic patterns.
/// Returns true if an error was found.
fn check_condition(condition: &Condition, trait_id: &str, path: &Path) -> bool {
    if let Condition::Raw(RawQuery { exact: Some(_), .. }) = condition {
        eprintln!(
            "❌ ERROR: Trait '{}' in {} uses 'type: raw' with 'exact' match. \
            This requires the entire file content to exactly match the pattern, \
            which is rarely useful. Consider using 'substr' instead.",
            trait_id,
            path.display()
        );
        return true;
    }

    false
}

/// Suggest a similar metric field for typos (simple Levenshtein distance)
#[cfg(feature = "lint")]
pub(super) fn suggest_metric_field(valid_fields: &FxHashSet<String>, typo: &str) -> Option<String> {
    let mut best_match: Option<(String, usize)> = None;

    for valid_field in valid_fields {
        let distance = strsim::levenshtein(typo, valid_field);
        if distance <= 3 {
            // Only suggest if within 3 edits
            if let Some((_, best_dist)) = best_match {
                if distance < best_dist {
                    best_match = Some((valid_field.clone(), distance));
                }
            } else {
                best_match = Some((valid_field.clone(), distance));
            }
        }
    }

    best_match.map(|(field, _)| field)
}

#[cfg(test)]
mod tests {
    use super::check_yaml_patterns;

    /// The string tests flag exactly the lines the regexes they replaced did.
    #[test]
    #[allow(clippy::expect_used)]
    fn null_value_lines_match_the_regexes_they_replaced() {
        let lines = [
            "  offset: null",
            "\toffset:null  ",
            "    section:   null\t",
            "\u{a0}offset: null",
            "offset: null",
            "  offset: nul",
            "  offset: null # why",
            "  offsets: null",
            "  section: ~",
            "  - section: null",
            "  section: nullable",
        ];
        let content = lines.join("\n");
        let flagged = check_yaml_patterns(&content, std::path::Path::new("t.yaml"));
        for key in ["offset", "section"] {
            let re = regex::Regex::new(&format!(r"^\s+{key}:\s*null\s*$")).expect("regex");
            for (n, line) in lines.iter().enumerate() {
                let reported = flagged
                    .iter()
                    .any(|w| w.starts_with(&format!("t.yaml line {}: '{key}: null'", n + 1)));
                assert_eq!(reported, re.is_match(line), "{key} on {line:?}");
            }
        }
    }
}
