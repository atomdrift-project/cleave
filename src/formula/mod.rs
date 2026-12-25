//! Formula string generation from findings.
//!
//! Generates molecular formula strings like "O₄(CaLaPC)H₂(DbPo)" from analysis findings.
//!
//! # Formula Structure
//!
//! - Top-level isotope number = count of unique second-level directories
//! - Subcategory isotope number = count of unique third-level+ directories
//! - Subcategories sorted by severity (most severe first), then alphabetically
//! - Isotope of 1 is omitted
//!
//! Example: `O₄(CaLaPC)H₂(DbPo)` means:
//! - O₄: 4 unique objective categories (Ca, La, P, C)
//! - H₂: 2 unique micro-behavior categories (Db, Po)
//!
//! Directories in [`EXCLUDED`] are left out entirely: they neither count
//! toward their parent's isotope nor get an element.

mod elements;

use crate::types::{Criticality, Finding};
use elements::{HYDROGEN_MICRO, MENDELEVIUM, OXYGEN, POTASSIUM, THORIUM, category_to_element};
use rustc_hash::{FxHashMap, FxHashSet};

/// Second-level directories left out of the formula. Their traits describe a
/// file's name, location and raw content shape, not what it does, so they
/// would add noise to a behavioral fingerprint. Rule packs that still carry
/// the retired `file` and `filename` directories get the same formula.
const EXCLUDED: [(&str, &str); 3] = [
    ("metadata", "file"),
    ("metadata", "filename"),
    ("metadata", "path"),
];

/// The formula for a file's findings: notable-or-higher findings, aggregated
/// by directory, or `None` when there are none.
///
/// Reads what [`crate::output::filter_findings_for_formula`] keeps, without
/// building it. That aggregate clones every finding, evidence included, to
/// pick each directory's best, and the formula then reads two fields of the
/// notable ones. A directory's best finding is its most critical, so a
/// finding below notable never decides one that is kept: only the notable
/// findings need visiting, and only their criticality and confidence
/// compared. Formulas are refreshed for every file of a report up to three
/// times (inheritance, finalize, the unmatched-trait strip); on a
/// 10,400-member APK the clones were 0.2 s of one thread each time.
pub(crate) fn of(findings: &[Finding]) -> Option<String> {
    let mut best: FxHashMap<&str, (Criticality, f32)> = FxHashMap::default();
    let mut inputs: Vec<FindingInput> = Vec::new();
    for finding in findings {
        if finding.crit < Criticality::Notable {
            continue;
        }
        if crate::output::is_internal_finding(finding) {
            if finding.conf >= crate::output::FORMULA_MIN_CONF {
                inputs.push(FindingInput {
                    id: finding.id.to_string(),
                    severity: Severity::from(finding.crit),
                });
            }
            continue;
        }
        let directory = crate::output::finding_directory(finding);
        best.entry(directory)
            .and_modify(|(crit, conf)| {
                // The aggregate's rule: higher criticality, then higher
                // confidence. Its last tie-break, on id, changes neither.
                if finding.crit > *crit || (finding.crit == *crit && finding.conf > *conf) {
                    (*crit, *conf) = (finding.crit, finding.conf);
                }
            })
            .or_insert((finding.crit, finding.conf));
    }
    inputs.extend(
        best.into_iter()
            .filter(|&(_, (_, conf))| conf >= crate::output::FORMULA_MIN_CONF)
            .map(|(directory, (crit, _))| FindingInput {
                id: directory.to_string(),
                severity: Severity::from(crit),
            }),
    );
    let formula = generate_formula(inputs.iter());
    (!formula.is_empty()).then_some(formula)
}

/// The formula as built from the full directory aggregate: what [`of`] must
/// equal for any findings.
#[cfg(test)]
fn of_aggregate(findings: &[Finding]) -> Option<String> {
    let inputs: Vec<FindingInput> = crate::output::filter_findings_for_formula(findings)
        .iter()
        .map(|f| FindingInput {
            id: f.id.to_string(),
            severity: Severity::from(f.crit),
        })
        .collect();
    let formula = generate_formula(inputs.iter());
    (!formula.is_empty()).then_some(formula)
}

/// How a finding orders its category in the formula.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Severity {
    #[default]
    Neutral,
    Notable,
    Suspicious,
    Hostile,
}

impl From<Criticality> for Severity {
    fn from(crit: Criticality) -> Self {
        match crit {
            Criticality::Hostile => Self::Hostile,
            Criticality::Suspicious => Self::Suspicious,
            Criticality::Notable => Self::Notable,
            Criticality::Baseline
            | Criticality::Component
            | Criticality::Exception
            | Criticality::Filtered => Self::Neutral,
        }
    }
}

/// A parsed finding for formula generation.
#[derive(Debug, Clone)]
struct FindingInput {
    /// Finding ID path (e.g., "objectives/lateral-movement/supply-chain/npm")
    id: String,
    /// Severity level
    severity: Severity,
}

/// Tracks unique subdirectories and max severity for a subcategory element.
#[derive(Debug, Default, Clone)]
struct SubcategoryInfo {
    /// Unique third-level+ directory paths beneath this subcategory
    unique_deeper_paths: FxHashSet<String>,
    /// Maximum severity among findings in this subcategory
    max_severity: Severity,
}

/// Top-level category with its subcategory elements.
#[derive(Debug, Default)]
struct CategoryGroup {
    /// Unique second-level directory names (determines top-level isotope)
    unique_second_levels: FxHashSet<String>,
    /// Maximum severity among all findings in this category
    max_severity: Severity,
    /// Subcategory elements mapped by symbol
    subcategories: FxHashMap<&'static str, SubcategoryInfo>,
}

/// Generates a formula string from findings.
///
/// # Arguments
/// * `findings` - Iterator of finding inputs
///
/// # Returns
/// A formula string like "O₄(CaLaPC)H₂(DbPo)" where:
/// - Top-level isotope = count of unique second-level directories
/// - Subcategory isotope = count of unique third-level+ directories
/// - Subcategories sorted by severity (most severe first), then alphabetically
#[must_use]
fn generate_formula<'a>(findings: impl Iterator<Item = &'a FindingInput>) -> String {
    // Track each top-level category with its subcategories
    let mut well_known = CategoryGroup::default();
    let mut objectives = CategoryGroup::default();
    let mut micro = CategoryGroup::default();
    let mut metadata = CategoryGroup::default();
    let mut third_party = CategoryGroup::default();

    for finding in findings {
        let parts: Vec<&str> = finding.id.split('/').collect();
        if parts.len() < 2 || EXCLUDED.contains(&(parts[0], parts[1])) {
            continue;
        }

        // Determine which category group this finding belongs to
        let group = match parts[0] {
            "well-known" => &mut well_known,
            "objectives" => &mut objectives,
            "micro-behaviors" => &mut micro,
            "metadata" => &mut metadata,
            "third_party" | "third-party" => &mut third_party,
            _ => continue,
        };

        // Track unique second-level directory for top-level isotope
        group.unique_second_levels.insert(parts[1].to_string());

        // Update max severity
        if finding.severity > group.max_severity {
            group.max_severity = finding.severity;
        }

        // Find subcategory element from second-level directory
        if let Some(element) = category_to_element(parts[0], parts[1]) {
            let entry = group.subcategories.entry(element.symbol).or_default();

            // Track unique third-level+ paths for subcategory isotope
            if parts.len() > 2 {
                // Join all remaining path components as the "deeper path"
                let deeper_path = parts[2..].join("/");
                entry.unique_deeper_paths.insert(deeper_path);
            }

            if finding.severity > entry.max_severity {
                entry.max_severity = finding.severity;
            }
        }
    }

    // Build formula in fixed order: well-known, objectives, micro-behaviors, metadata, third-party
    let mut formula = String::with_capacity(64);

    let categories: [(&CategoryGroup, &str); 5] = [
        (&well_known, POTASSIUM.symbol),
        (&objectives, OXYGEN.symbol),
        (&micro, HYDROGEN_MICRO.symbol),
        (&metadata, MENDELEVIUM.symbol),
        (&third_party, THORIUM.symbol),
    ];

    for (group, symbol) in categories {
        // Use unique second-level count for top-level isotope
        let top_level_count = group.unique_second_levels.len();
        if top_level_count == 0 {
            continue;
        }

        // Add top-level symbol with isotope (omit if 1)
        formula.push_str(symbol);
        if top_level_count > 1 {
            formula.push_str(&to_subscript(top_level_count));
        }

        // Add subcategories in parentheses if any
        if !group.subcategories.is_empty() {
            // Sort subcategories by severity (most severe first), then alphabetically by symbol
            let mut subs: Vec<_> = group.subcategories.iter().collect();
            subs.sort_by(|a, b| {
                severity_to_priority(a.1.max_severity)
                    .cmp(&severity_to_priority(b.1.max_severity))
                    .then_with(|| a.0.cmp(b.0))
            });

            formula.push('(');
            for (sym, info) in subs {
                formula.push_str(sym);
                // Use unique deeper paths count for subcategory isotope (omit if 1)
                let sub_count = info.unique_deeper_paths.len();
                if sub_count > 1 {
                    formula.push_str(&to_subscript(sub_count));
                }
            }
            formula.push(')');
        }
    }

    formula
}

/// Converts severity to sort priority (lower = more severe = first).
fn severity_to_priority(sev: Severity) -> u8 {
    match sev {
        Severity::Hostile => 0,
        Severity::Suspicious => 1,
        Severity::Notable => 2,
        Severity::Neutral => 3,
    }
}

/// Converts a number to subscript Unicode characters.
fn to_subscript(n: usize) -> String {
    const SUBSCRIPTS: [char; 10] = ['₀', '₁', '₂', '₃', '₄', '₅', '₆', '₇', '₈', '₉'];

    if n == 0 {
        return String::from("₀");
    }

    let mut result = String::new();
    let mut num = n;
    let mut digits = Vec::new();

    while num > 0 {
        digits.push(SUBSCRIPTS[num % 10]);
        num /= 10;
    }

    for d in digits.into_iter().rev() {
        result.push(d);
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_subscript() {
        assert_eq!(to_subscript(1), "₁");
        assert_eq!(to_subscript(5), "₅");
        assert_eq!(to_subscript(12), "₁₂");
        assert_eq!(to_subscript(100), "₁₀₀");
    }

    #[test]
    fn test_generate_formula() {
        let input = |id: &str, severity| FindingInput {
            id: id.to_string(),
            severity,
        };
        let findings = [
            input(
                "objectives/lateral-movement/supply-chain/npm",
                Severity::Suspicious,
            ),
            input("objectives/execution/interpreter/script", Severity::Notable),
            input("micro-behaviors/fs/file", Severity::Notable),
            input("micro-behaviors/network/dns", Severity::Notable),
            input("metadata/signature/absent", Severity::Notable),
            input("metadata/signature/certificate", Severity::Notable),
            // Excluded: no element, and no part in Md's isotope.
            input("metadata/file/entropy", Severity::Notable),
            input("metadata/filename/brand", Severity::Hostile),
            input("metadata/path/system", Severity::Hostile),
        ];

        // La sorts before Xe by severity; equal severities sort by symbol.
        assert_eq!(generate_formula(findings.iter()), "O₂(LaXe)H₂(FN)Md(Si₂)");
    }

    #[test]
    fn excluded_directories_alone_produce_no_formula() {
        let findings = [FindingInput {
            id: "metadata/filename/brand".to_string(),
            severity: Severity::Hostile,
        }];
        assert_eq!(generate_formula(findings.iter()), "");
    }

    /// Every second-level directory in a traits source tree has an element
    /// unless it is excluded. Runs only when `CLEAVE_TRAITS_DIR` points at a
    /// source checkout: installed rule packs have no directory tree.
    #[test]
    fn traits_tree_directories_have_elements() {
        let Some(root) = std::env::var_os("CLEAVE_TRAITS_DIR").map(std::path::PathBuf::from) else {
            return;
        };
        let subdirs = |dir: &std::path::Path| -> Vec<String> {
            std::fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|e| e.path().is_dir())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        };
        let mut missing = Vec::new();
        for top in ["objectives", "micro-behaviors", "metadata", "well-known"] {
            for sub in subdirs(&root.join(top)) {
                if !EXCLUDED.contains(&(top, sub.as_str()))
                    && category_to_element(top, &sub).is_none()
                {
                    missing.push(format!("{top}/{sub}"));
                }
            }
        }
        missing.sort();
        assert!(missing.is_empty(), "no formula element for: {missing:?}");
    }
}

#[cfg(test)]
mod finding_tests {
    use super::*;
    use crate::types::{Evidence, FindingKind};

    fn test_finding(id: &str, crit: Criticality) -> Finding {
        Finding {
            precomputed_spans: None,
            src: None,
            id: id.to_string().into(),
            kind: FindingKind::Capability,
            desc: "Test".to_string().into(),
            conf: 0.9,
            crit,
            mbc: None,
            attack: None,
            trait_refs: vec![],
            evidence: vec![Evidence {
                method: "test".to_string(),
                source: "test".to_string(),
                value: "test_value".to_string(),
                location: None,
                ..Default::default()
            }],
            match_count: 1,
            source_file: None,
            downgraded: false,
        }
    }

    #[test]
    fn test_formula_generation() {
        let findings = vec![
            test_finding(
                "objectives/lateral-movement/supply-chain",
                Criticality::Suspicious,
            ),
            test_finding("micro-behaviors/fs/file", Criticality::Notable),
        ];

        let formula = of(&findings).unwrap_or_default();
        assert!(formula.contains('O'), "Expected O (Oxygen) for objectives");
        assert!(
            formula.contains('H'),
            "Expected H (Hydrogen) for micro-behaviors"
        );
    }

    /// `of` visits the notable findings alone; the aggregate it replaced
    /// built every directory's best finding first. They must agree wherever
    /// criticality, confidence, variants and internal findings mix.
    #[test]
    fn formula_is_the_aggregates() {
        let finding = |id: &str, crit: Criticality, conf: f32, source: &str| {
            let mut finding = test_finding(id, crit);
            finding.conf = conf;
            if let Some(evidence) = finding.evidence.first_mut() {
                evidence.source = source.to_string();
            }
            finding
        };
        let crits = [
            Criticality::Baseline,
            Criticality::Notable,
            Criticality::Suspicious,
            Criticality::Hostile,
        ];
        let confs = [0.2_f32, 0.5, 0.9];
        let ids = [
            "objectives/lateral-movement/supply-chain::npm",
            "objectives/lateral-movement/supply-chain::pypi",
            "objectives/lateral-movement/supply-chain",
            "micro-behaviors/fs/file::open",
            "micro-behaviors/fs/file::unlink",
            "micro-behaviors/net/socket",
            "well-known/tools/curl::flag",
        ];
        // Every pair of findings over the grid, with an internal finding and
        // a baseline one riding along: each directory sees each ordering of
        // criticality and confidence, on either side of the confidence floor.
        let mut cases = 0_usize;
        for (a, id_a) in ids.iter().enumerate() {
            for id_b in ids.iter().skip(a) {
                for crit_a in crits {
                    for crit_b in crits {
                        for conf_a in confs {
                            for conf_b in confs {
                                let findings = vec![
                                    finding(id_a, crit_a, conf_a, "test"),
                                    finding(id_b, crit_b, conf_b, "test"),
                                    finding(
                                        "micro-behaviors/fs/file",
                                        crit_b,
                                        conf_a,
                                        "binary_analyzer",
                                    ),
                                    finding(id_a, Criticality::Baseline, 1.0, "test"),
                                ];
                                assert_eq!(
                                    of(&findings),
                                    of_aggregate(&findings),
                                    "{id_a} {crit_a:?} {conf_a} / {id_b} {crit_b:?} {conf_b}"
                                );
                                cases += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(cases > 4000, "the grid was walked: {cases}");
        assert_eq!(of(&[]), of_aggregate(&[]));
    }
}
