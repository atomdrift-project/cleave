//! Shared validation controls and display metadata.
//!
//! This keeps temporary validator disables centralized while validators are
//! re-enabled one at a time.

#[cfg(feature = "lint")]
use anyhow::{Result, bail};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{OnceLock, RwLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ValidatorCategory {
    Quality,
    Dedup,
    Reuse,
    Policy,
    Regression,
}

impl ValidatorCategory {
    #[must_use]
    pub(crate) const fn display(self) -> &'static str {
        match self {
            Self::Quality => "qual",
            Self::Dedup => "dedup",
            Self::Reuse => "reuse",
            Self::Policy => "policy",
            Self::Regression => "regress",
        }
    }
}

/// How serious a validation problem is.
///
/// This is the single axis that decides pass/fail. `validate` rejects any
/// problem; `validate --soft` rejects only [`Severity::Hard`] ones. The ordering
/// (`Soft < Hard`) lets the command pick a threshold and fail when a problem
/// meets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Severity {
    /// The rule loads and fires correctly — it is just badly organized,
    /// duplicated, or styled. Fatal for `validate`, reported-only for `--soft`.
    Soft,
    /// The rule won't load or won't fire as written, so detection is lost or
    /// wrong. Fatal for both `validate` and `validate --soft`.
    Hard,
}

/// Validators whose failure means a rule won't load or won't fire correctly —
/// detection is lost or wrong. Everything not listed here is authoring hygiene
/// ([`Severity::Soft`]): the rule works, it is just poorly organized. Keeping the
/// hard set explicit in one place is the whole pass/fail policy — `validate
/// --soft` fails on exactly these (plus unparseable YAML and uncompilable regex,
/// which are structural errors handled before validators run).
const HARD_VALIDATOR_IDS: &[&str] = &[
    // A `directory::id` collision silently shadows one definition; references
    // resolve by id, so a real detection disappears.
    "duplicate-trait-id",
    // `for:` names a structurally invalid file type — the rule can never match.
    "invalid-file-type",
    // The resolved `for:` list is empty (every name unknown, or all excluded /
    // platform-filtered away), so the rule applies to no file and never fires.
    "empty-file-type",
    // Fixture score regressed past its cap: a measured detection regression.
    "score-caps",
    // A trait or composite that references itself never fires.
    "self-reference",
    // A rule about a change that reads something no change records never fires.
    "diff-rule",
    // A suppression that trusts an unverified signature lets whoever made the
    // certificate excuse the rule.
    "unverified-signature-suppressor",
    // A signature rule outside claim/ reads a name the signer chose, so its
    // path claims a structure fact it cannot prove.
    "misfiled-signature-claim",
    // A composite that excuses other rules rests on a certificate name its
    // maker chose, so the maker can trigger the excuse.
    "unproven-signer-suppressor",
    // A composite references a trait id that does not exist — it never fires.
    "broken-reference",
    // size/count/needs bounds make the rule unsatisfiable (or always-true).
    "impossible-constraint",
    // Nothing concrete to match (empty pattern, or one so short it matches
    // everything) — the rule cannot produce a meaningful detection.
    "no-search-pattern",
    // The condition is structurally broken (e.g. `not:` without `regex:`,
    // proximity on a none-only rule), so it matches incorrectly.
    "malformed-condition",
    // count_min totals occurrences across all regex alternatives, so repeated
    // hits on one branch can incorrectly satisfy a rule intended to require
    // distinct signals.
    "count-min-regex-alternation",
    // An id with invalid characters can't be referenced, breaking composites.
    "invalid-id-chars",
    // The pattern uses lookaround/backreferences the linear-time engine can't
    // compile, so the condition silently never matches — the rule is dead.
    "incompatible-regex",
    // A malformed hex pattern cannot be evaluated, so the trait would be
    // silently dead if it were allowed to load.
    "invalid-hex-pattern",
    // A `type: tree-sitter` `query:` that compiles against no grammar it can
    // run on. Evaluation caches the compile failure and the rule never fires.
    "ast-query-compile",
    // An unrecognized `crit:` loads the rule as baseline, silently demoting a
    // hostile or suspicious detection.
    "invalid-criticality",
    // The third-party YARA config does not parse, so all of its overrides
    // (disables, crit changes, unless guards) are dropped at scan time.
    "third-party-config",
    // Anchored tree-sitter evaluation found different matches than the
    // whole-tree walk: an engine fault that drops or invents detections.
    "ast-anchor-soundness",
];

/// The severity of a validator, looked up by id. Unknown/legacy ids default to
/// [`Severity::Soft`]; only the detection-integrity ids in [`HARD_VALIDATOR_IDS`]
/// are [`Severity::Hard`].
#[must_use]
pub(crate) fn validator_severity(id: &str) -> Severity {
    if HARD_VALIDATOR_IDS.contains(&id) {
        Severity::Hard
    } else {
        Severity::Soft
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ValidatorSpec {
    pub(crate) id: &'static str,
    pub(crate) category: ValidatorCategory,
    pub(crate) display_id: &'static str,
    pub(crate) description: &'static str,
    pub(crate) fix: &'static str,
}

impl ValidatorSpec {
    #[must_use]
    pub(crate) fn label(self) -> String {
        format!("{}/{}", self.category.display(), self.display_id)
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ValidationIssue {
    pub(crate) validator_id: &'static str,
    pub(crate) severity: Severity,
    pub(crate) label: String,
    pub(crate) category: &'static str,
    pub(crate) display_id: &'static str,
    pub(crate) description: &'static str,
    pub(crate) fix: &'static str,
    pub(crate) message: String,
    pub(crate) count: usize,
    pub(crate) file: Option<String>,
    pub(crate) line: Option<usize>,
    pub(crate) rule_id: Option<String>,
}

#[derive(Debug, Default)]
pub(crate) struct ValidationIssues {
    issues: Vec<ValidationIssue>,
}

impl ValidationIssues {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self { issues: Vec::new() }
    }

    #[cfg(feature = "lint")]
    pub(crate) fn push(&mut self, message: impl Into<String>) {
        self.push_legacy(message);
    }

    pub(crate) fn push_id(&mut self, validator_id: &'static str, message: impl Into<String>) {
        self.issues
            .push(ValidationIssue::new(validator_id, message));
    }

    #[cfg(feature = "lint")]
    pub(crate) fn push_issue(&mut self, issue: ValidationIssue) {
        self.issues.push(issue);
    }

    #[cfg(feature = "lint")]
    pub(crate) fn push_count(
        &mut self,
        validator_id: &'static str,
        count: usize,
        message: impl Into<String>,
    ) {
        self.issues
            .push(ValidationIssue::new(validator_id, message).with_count(count));
    }

    pub(crate) fn push_legacy(&mut self, message: impl Into<String>) {
        self.issues.push(ValidationIssue::legacy(message));
    }

    pub(crate) fn extend_legacy(&mut self, messages: impl IntoIterator<Item = String>) {
        self.issues
            .extend(messages.into_iter().map(ValidationIssue::legacy));
    }

    pub(crate) fn collect_as(
        &mut self,
        validator_id: &'static str,
        f: impl FnOnce(&mut Vec<String>),
    ) {
        let mut messages = Vec::new();
        f(&mut messages);
        self.issues.extend(
            messages
                .into_iter()
                .map(|message| ValidationIssue::new(validator_id, message)),
        );
    }

    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.issues.is_empty()
    }

    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.issues.len()
    }

    #[must_use]
    pub(crate) fn as_slice(&self) -> &[ValidationIssue] {
        &self.issues
    }

    pub(crate) fn truncate(&mut self, len: usize) {
        self.issues.truncate(len);
    }

    /// Keep only the issues for which `keep` returns `true`.
    ///
    /// Used to drop disabled-validator issues before deciding fatality, so the
    /// disabled set (including the `--soft` preset) is authoritative over
    /// pass/fail even for issues pushed without a per-site gate.
    pub(crate) fn retain(&mut self, keep: impl Fn(&ValidationIssue) -> bool) {
        self.issues.retain(|issue| keep(issue));
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &ValidationIssue> {
        self.issues.iter()
    }
}

impl ValidationIssue {
    #[must_use]
    pub(crate) fn new(validator_id: &'static str, message: impl Into<String>) -> Self {
        let spec = validator_spec(validator_id).unwrap_or(&UNKNOWN_VALIDATOR);
        Self {
            validator_id: spec.id,
            severity: validator_severity(spec.id),
            label: spec.label(),
            category: spec.category.display(),
            display_id: spec.display_id,
            description: spec.description,
            fix: spec.fix,
            message: message.into(),
            count: 1,
            file: None,
            line: None,
            rule_id: None,
        }
    }

    #[must_use]
    pub(crate) fn legacy(message: impl Into<String>) -> Self {
        let message = message.into();
        let (file, line) = parse_location(&message);
        let mut issue = Self::new("validation", message);
        if let Some(file) = file {
            issue = issue.with_location(file, line);
        }
        issue
    }

    #[must_use]
    pub(crate) fn with_location(mut self, file: impl Into<String>, line: Option<usize>) -> Self {
        self.file = Some(file.into());
        self.line = line;
        self
    }

    #[must_use]
    #[cfg(feature = "lint")]
    pub(crate) fn with_count(mut self, count: usize) -> Self {
        self.count = count;
        self
    }

    #[must_use]
    pub(crate) fn location(&self) -> String {
        match (&self.file, self.line) {
            (Some(file), Some(line)) => format!("{file}:{line}"),
            (Some(file), None) => file.clone(),
            (None, _) => "-".to_string(),
        }
    }

    #[must_use]
    pub(crate) fn compact_message(&self) -> String {
        let mut out = format!("{} {}", self.label, self.message);
        if let Some(rule_id) = &self.rule_id {
            out.push_str(&format!(" [{rule_id}]"));
        }
        out
    }
}

fn parse_location(message: &str) -> (Option<String>, Option<usize>) {
    if let Some((file, line)) = parse_prefix_location(message) {
        return (Some(file), Some(line));
    }
    if let Some(file) = parse_in_location(message) {
        return (Some(file), None);
    }
    (None, None)
}

fn parse_prefix_location(message: &str) -> Option<(String, usize)> {
    let (left, rest) = message.split_once(':')?;
    if left.is_empty() {
        return None;
    }
    let (line_text, _) = rest.split_once(':')?;
    let line = line_text.parse().ok()?;
    Some((left.trim_matches('"').to_string(), line))
}

fn parse_in_location(message: &str) -> Option<String> {
    let start = message.find(" in ")?;
    let after = message[start + 4..].trim_start();
    let quote = after.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = &after[1..];
    let end = rest.find(quote)?;
    Some(rest[..end].to_string())
}

const UNKNOWN_VALIDATOR: ValidatorSpec = ValidatorSpec {
    id: "validation",
    category: ValidatorCategory::Quality,
    display_id: "validation",
    description: "General validation issue.",
    fix: "Review the validation message and update the trait.",
};

static DISABLED_VALIDATOR_OVERRIDE: OnceLock<RwLock<Option<BTreeSet<String>>>> = OnceLock::new();

/// Whether validation runs in `--soft` mode, where only [`Severity::Hard`]
/// problems are fatal. Set once per process by the `validate` command (or the
/// `CLEAVE_VALIDATE_SOFT` env toggle) before the mapper loads.
static SOFT_VALIDATION_MODE: AtomicBool = AtomicBool::new(false);

/// Enable or disable soft validation for the rest of the process.
#[cfg(feature = "lint")]
pub(crate) fn set_soft_validation_mode(on: bool) {
    SOFT_VALIDATION_MODE.store(on, Ordering::Relaxed);
}

/// The pass/fail threshold: in soft mode only [`Severity::Hard`] problems fail;
/// otherwise any problem (`Soft` or `Hard`) fails.
#[must_use]
pub(crate) fn fatal_severity_threshold() -> Severity {
    if SOFT_VALIDATION_MODE.load(Ordering::Relaxed) {
        Severity::Hard
    } else {
        Severity::Soft
    }
}

/// Output format selector for validation issues emitted during mapper load.
///
/// `validate` sets this so the mapper loader can render warnings using the
/// caller's chosen format without consulting the process environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ValidationOutputFormat {
    #[cfg_attr(not(feature = "lint"), allow(dead_code))]
    Terminal,
    #[cfg_attr(not(feature = "lint"), allow(dead_code))]
    Json,
}

/// 0 = unset, 1 = terminal, 2 = JSON.
static VALIDATION_OUTPUT_FORMAT: AtomicU8 = AtomicU8::new(0);

/// Set the validation-issue output format for the rest of the process.
/// Pass `None` to clear (the mapper will fall back to terminal rendering).
#[cfg(feature = "lint")]
pub(crate) fn set_validation_output_format(fmt: Option<ValidationOutputFormat>) {
    let code = match fmt {
        None => 0,
        Some(ValidationOutputFormat::Terminal) => 1,
        Some(ValidationOutputFormat::Json) => 2,
    };
    VALIDATION_OUTPUT_FORMAT.store(code, Ordering::Relaxed);
}

#[must_use]
pub(crate) fn validation_output_format() -> Option<ValidationOutputFormat> {
    match VALIDATION_OUTPUT_FORMAT.load(Ordering::Relaxed) {
        1 => Some(ValidationOutputFormat::Terminal),
        2 => Some(ValidationOutputFormat::Json),
        _ => None,
    }
}

fn disabled_validator_override() -> &'static RwLock<Option<BTreeSet<String>>> {
    DISABLED_VALIDATOR_OVERRIDE.get_or_init(|| RwLock::new(None))
}

pub(crate) const VALIDATOR_SPECS: &[ValidatorSpec] = &[
    UNKNOWN_VALIDATOR,
    ValidatorSpec {
        id: "impossible-composite-filetype",
        category: ValidatorCategory::Policy,
        display_id: "ft-impossible",
        description: "Composite lists a file type a required leg cannot match.",
        fix: "Drop the unreachable type. If the rule fires on a container, declare the container type -- its legs arrive as inherited member findings.",
    },
    ValidatorSpec {
        id: "leg-outside-for",
        category: ValidatorCategory::Policy,
        display_id: "for-missing-leg-type",
        description: "A required leg fires only on file types the composite's `for:` does not list.",
        fix: "Add the leg's file types to `for:`, or drop the leg. `for:` lists what the rule is about -- the container it reports on and the members it may mix -- and naming those types is what keeps the rule from being satisfied by unrelated members.",
    },
    ValidatorSpec {
        id: "dead-any-alternative",
        category: ValidatorCategory::Policy,
        display_id: "for-missing-any-type",
        description: "An `any:` alternative fires only on file types the pooling composite's `for:` does not list, while another alternative keeps the rule alive (warning only).",
        fix: "Add the alternative's file types to `for:`, or drop the alternative. The rule still fires through its other branches, so this one is dead code that reads like coverage.",
    },
    ValidatorSpec {
        id: "pooling-scope-no-container",
        category: ValidatorCategory::Policy,
        display_id: "scope-no-container",
        description: "Composite pools across an archive but names no container type in `for:`.",
        fix: "Name the container node the rule reports on (npm, zip, vsix, ...). A pooling composite only attaches at a container, so one declaring only leaf types never pools across members -- it does still fire on a standalone file of that type, which is why such a rule looks like it works until its target arrives inside an archive. For `scope: outer` the fix is often to drop the scope instead: outer pools by presence, so on a leaf it is already a no-op.",
    },
    ValidatorSpec {
        id: "unbindable-package-scope",
        category: ValidatorCategory::Policy,
        display_id: "scope-package",
        description: "Composite declares a `scope: package` that can never bind to a package boundary.",
        fix: "Use `scope: outer` -- the scope that pools a fetched artifact with its separately-fetched registry metadata. `scope: package` keys on the nearest enclosing package archive, which registry nodes never have.",
    },
    ValidatorSpec {
        id: "exhaustive-suppressor",
        category: ValidatorCategory::Policy,
        display_id: "unless-exhaustive",
        description: "A directory `unless:` expands to members that together cover every file.",
        fix: "Reference the one member trait you meant instead of the directory, so the exclusion stops matching every file that emits the metric.",
    },
    ValidatorSpec {
        id: "leg-suppression",
        category: ValidatorCategory::Policy,
        display_id: "unless-covers-leg",
        description: "A file-scoped composite's unless:/downgrade: covers one of its own required legs, so every match suppresses (or downgrades) it.",
        fix: "Reference the specific benign-context trait you meant instead of a directory that also holds the leg; if the leg itself is the exclusion, the rule is dead and should be removed.",
    },
    ValidatorSpec {
        id: "archive-filetype-mix",
        category: ValidatorCategory::Policy,
        display_id: "ft-archive-mix",
        description: "Atomic trait declares both archive and non-archive file types.",
        fix: "Split into two traits: one for the archive node, one for the files inside it. An atomic runs on a single node, and cleave never content-scans a container's own bytes.",
    },
    ValidatorSpec {
        id: "regex-length",
        category: ValidatorCategory::Quality,
        display_id: "re-len",
        description: "Regex pattern is too long for a single trait.",
        fix: "Split long regex into named atoms/composites; prefer kv, symbol, or ast when available.",
    },
    ValidatorSpec {
        id: "regex-contains-literal",
        category: ValidatorCategory::Dedup,
        display_id: "re-lit",
        description: "Regex duplicates an existing literal matcher.",
        fix: "Reuse the literal atom or remove the duplicate local pattern.",
    },
    ValidatorSpec {
        id: "regex-alternative-subset",
        category: ValidatorCategory::Dedup,
        display_id: "re-alt",
        description: "Regex alternatives duplicate another regex.",
        fix: "Remove redundant alternatives or split shared atoms.",
    },
    ValidatorSpec {
        id: "unnecessary-non-capturing-group",
        category: ValidatorCategory::Quality,
        display_id: "re-group",
        description: "Regex has grouping that does not change meaning.",
        fix: "Remove the unnecessary group.",
    },
    ValidatorSpec {
        id: "incompatible-regex",
        category: ValidatorCategory::Quality,
        display_id: "re-incompatible",
        description: "Regex does not compile with the engine (lookaround/backreference, \
                      or an over-escaped pattern), so the rule silently never fires.",
        fix: "Rewrite with \\b or an anchored alternation; unescape `\\\\b`→`\\b`; or split \
              into composite legs.",
    },
    ValidatorSpec {
        id: "invalid-hex-pattern",
        category: ValidatorCategory::Quality,
        display_id: "hex-invalid",
        description: "Hex pattern cannot be parsed by cleave, so the trait would never fire.",
        fix: "Use valid YARA-style two-digit bytes, wildcards, alternations, or gaps.",
    },
    ValidatorSpec {
        id: "brittle-path-pattern",
        category: ValidatorCategory::Quality,
        display_id: "path-brittle",
        description: "type: path substr/regex won't match consistently once an archive is extracted.",
        fix: "Match a basename or single component, not the archive prefix/layout: no '!', \u{2264}2 '/' separators, \u{2264}64 chars.",
    },
    ValidatorSpec {
        id: "defaults-hoist",
        category: ValidatorCategory::Reuse,
        display_id: "defaults",
        description: "Repeated file-level fields should use defaults.",
        fix: "Move shared field values into defaults.",
    },
    ValidatorSpec {
        id: "unbounded-negated-char-class",
        category: ValidatorCategory::Quality,
        display_id: "re-negclass",
        description: "Regex has an unbounded negated character class.",
        fix: "Bound broad negated classes.",
    },
    ValidatorSpec {
        id: "simple-alternation-chain",
        category: ValidatorCategory::Reuse,
        display_id: "alt-chain",
        description: "Simple alternatives should be reusable atoms.",
        fix: "Split alternatives into atoms and join with a composite.",
    },
    ValidatorSpec {
        id: "count-min-regex-alternation",
        category: ValidatorCategory::Quality,
        display_id: "count-re-alt",
        description: "count_min on a regex alternation counts repeated branches, not distinct alternatives.",
        fix: "Split alternatives into atomic conditions and use a composite with any: and needs:.",
    },
    ValidatorSpec {
        id: "case-insensitive-no-effect",
        category: ValidatorCategory::Quality,
        display_id: "case-noop",
        description: "case_insensitive has no effect.",
        fix: "Remove case_insensitive.",
    },
    ValidatorSpec {
        id: "duplicate-composites",
        category: ValidatorCategory::Dedup,
        display_id: "dup-comp",
        description: "Composite rules duplicate each other.",
        fix: "Keep one composite and update references.",
    },
    ValidatorSpec {
        id: "duplicate-trait-id",
        category: ValidatorCategory::Dedup,
        display_id: "dup-id",
        description: "Two traits or composites resolve to the same directory::id.",
        fix: "Rename or remove one definition; each directory::id must be unique. References resolve by id, so a collision silently shadows one definition.",
    },
    ValidatorSpec {
        id: "duplicate-inline-exclusion",
        category: ValidatorCategory::Dedup,
        display_id: "dup-unless",
        description: "The same inline unless: exclusion is copy-pasted across many files.",
        fix: "Define one shared atom and reference it via `- id:` in each unless block, or delete the guard if the matched file type is never processed.",
    },
    ValidatorSpec {
        id: "orphaned-components",
        category: ValidatorCategory::Reuse,
        display_id: "orphan-comp",
        description: "Component traits are never referenced.",
        fix: "Reference components from a composite, or convert/delete them.",
    },
    ValidatorSpec {
        id: "dupe-atomic",
        category: ValidatorCategory::Dedup,
        display_id: "dupe-atomic",
        description: "Atomic traits use the same matcher.",
        fix: "Keep one atom in the best taxonomy location and reference it.",
    },
    ValidatorSpec {
        id: "oversized-dir",
        category: ValidatorCategory::Policy,
        display_id: "oversized-dir",
        description: "Directory is too broad for useful ML directory signal.",
        fix: "Audit this directory for duplicate or redundant traits first; then reorganize the remaining traits into meaningful subdirectories only when each child adds precision under TAXONOMY.md. Merely moving the same broad set to another location is not a fix; keep the split technique-based and platform-neutral where possible, and stay within the configured rule limit. Review parent and peer categories before adding a level.",
    },
    ValidatorSpec {
        id: "sibling-restate",
        category: ValidatorCategory::Policy,
        display_id: "sibling-restate",
        description: "Sibling directory names may describe overlapping subjects.",
        fix: "Review placement contracts: nest genuine refinements or merge synonyms; retain distinct subjects with documented boundaries.",
    },
    ValidatorSpec {
        id: "deep-taxonomy",
        category: ValidatorCategory::Policy,
        display_id: "deep-taxonomy",
        description: "Directory path exceeds five levels below the tier.",
        fix: "Flatten only when the shorter path preserves the technique distinction.",
    },
    ValidatorSpec {
        id: "sparse-siblings",
        category: ValidatorCategory::Policy,
        display_id: "sparse-siblings",
        description: "Parent has more than three child directories averaging fewer than ten rules each.",
        fix: "Review the child directories; merge only branches that answer the same taxonomy question.",
    },
    ValidatorSpec {
        id: "wide-dir",
        category: ValidatorCategory::Policy,
        display_id: "wide-dir",
        description: "Directory has too many immediate subdirectories to navigate or group.",
        fix: "Add an intermediate grouping layer (ecosystem, vendor, or family) so each level stays browsable.",
    },
    ValidatorSpec {
        id: "leaf-yaml",
        category: ValidatorCategory::Policy,
        display_id: "leaf-yaml",
        description: "YAML traits are defined above leaf directories.",
        fix: "Put YAML in leaf directories named for the shared technique; flatten child YAML up when extra depth adds no ML signal.",
    },
    ValidatorSpec {
        id: "many-directory-references",
        category: ValidatorCategory::Reuse,
        display_id: "many-dir-refs",
        description: "Composite any: clause enumerates every rule in a directory.",
        fix: "Use directory syntax only for any: lists covering the entire directory; preserve partial lists and all: conjunctions.",
    },
    ValidatorSpec {
        id: "directory-alias-composite",
        category: ValidatorCategory::Reuse,
        display_id: "dir-alias",
        description: "Composite is equivalent to a directory reference.",
        fix: "Delete the composite and reference the directory directly.",
    },
    ValidatorSpec {
        id: "literal-covered-by-regexes",
        category: ValidatorCategory::Dedup,
        display_id: "lit-covered",
        description: "Several same-tier regexes already match a literal phrase.",
        fix: "Look for opportunities to consolidate the regular expressions and/or literals in a way that adheres to TAXONOMY.md",
    },
    ValidatorSpec {
        id: "duplicate-patterns",
        category: ValidatorCategory::Dedup,
        display_id: "dup-pattern",
        description: "Pattern is duplicated across traits.",
        fix: "Keep the best-located trait and reference it where appropriate.",
    },
    ValidatorSpec {
        id: "tier-violation",
        category: ValidatorCategory::Policy,
        display_id: "tier",
        description: "Trait violates taxonomy dependency direction.",
        fix: "Move or reference traits according to TAXONOMY.md tiers.",
    },
    ValidatorSpec {
        id: "bare-or-crit-escalation",
        category: ValidatorCategory::Policy,
        display_id: "or-escalation",
        description: "A bare `any:` composite outranks legs it does not narrow, so the tier a file gets depends on which leg matched.",
        fix: "Raise those legs to the composite's crit:, or add the all:/needs:/unless:/for: that earns the higher tier.",
    },
    ValidatorSpec {
        id: "wellknown-basename-crit",
        category: ValidatorCategory::Policy,
        display_id: "wk-name-crit",
        description: "A well-known filename-only observation exceeds notable.",
        fix: "Use notable for the filename fact and require corroborating content or behavior for a stronger claim.",
    },
    ValidatorSpec {
        id: "wellknown-baseline",
        category: ValidatorCategory::Policy,
        display_id: "wk-baseline",
        description: "A well-known rule uses baseline criticality.",
        fix: "Review the evidence: use notable for a meaningful identity or filename fact, component for an incomplete fragment, or move a general property to its actual subject.",
    },
    ValidatorSpec {
        id: "suppression-only-building-block",
        category: ValidatorCategory::Policy,
        display_id: "supp-only",
        description: "Baseline/component rule in objectives/ or well-known/ never feeds a notable+ detection (only suppressed, or unreferenced).",
        fix: "Add the missing notable identifier these fragments feed, relocate a genuine suppressor per TAXONOMY.md, or raise the consuming composite's crit:.",
    },
    ValidatorSpec {
        id: "exception-atomic",
        category: ValidatorCategory::Policy,
        display_id: "exc-atomic",
        description: "Atomic trait declares crit: exception, which is composite-only.",
        fix: "Make it a composite, or use a different criticality.",
    },
    ValidatorSpec {
        id: "exception-positive-ref",
        category: ValidatorCategory::Policy,
        display_id: "exc-positive",
        description: "A crit: exception composite is referenced as positive evidence.",
        fix: "Reference exceptions only from unless:/downgrade: clauses, never all:/any:/atomic if:.",
    },
    ValidatorSpec {
        id: "exception-unreferenced",
        category: ValidatorCategory::Policy,
        display_id: "exc-unref",
        description: "A crit: exception composite is never referenced by any rule.",
        fix: "Reference it from some rule's unless:/downgrade:, or remove it.",
    },
    ValidatorSpec {
        id: "exception-member-crit",
        category: ValidatorCategory::Policy,
        display_id: "exc-member",
        description: "A member of a crit: exception composite is not exactly notable.",
        fix: "Build exceptions only from named notable traits; drop baseline/component or suspicious/hostile members.",
    },
    ValidatorSpec {
        id: "exception-inline-condition",
        category: ValidatorCategory::Policy,
        display_id: "exc-inline",
        description: "A crit: exception composite has an inline (non-trait) condition.",
        fix: "Promote inline matchers to named traits and reference them; exceptions are named-traits-only.",
    },
    ValidatorSpec {
        id: "benign-misplaced",
        category: ValidatorCategory::Policy,
        display_id: "benign-loc",
        description: "Rule reads as benign suppression (benign / *-context / *-fp / *-exceptions / false-positive / allowlist) but sits in objectives/ or well-known/malware/.",
        fix: "Make it a crit: exception composite (may live anywhere) referenced from unless:/downgrade:, or rename it for what it detects. See TAXONOMY.md.",
    },
    ValidatorSpec {
        id: "long-description",
        category: ValidatorCategory::Quality,
        display_id: "desc-len",
        description: "Composite description is too long for one-line triage.",
        fix: "Shorten desc: to a concise one-line summary — name the key entities, drop filler.",
    },
    ValidatorSpec {
        id: "regex-case-subsumption",
        category: ValidatorCategory::Dedup,
        display_id: "re-case",
        description: "Case-insensitive regex already covers another regex.",
        fix: "Remove the covered regex.",
    },
    ValidatorSpec {
        id: "simple-word-boundary-regex",
        category: ValidatorCategory::Quality,
        display_id: "re-word",
        description: "Regex is only a word-boundary literal.",
        fix: "Use word or exact when semantics match.",
    },
    ValidatorSpec {
        id: "regex-or-literal-overlap",
        category: ValidatorCategory::Dedup,
        display_id: "re-or-lit",
        description: "Regex alternatives overlap literal atoms.",
        fix: "Remove redundant alternatives or reference the literal atoms.",
    },
    ValidatorSpec {
        id: "case-subsumption",
        category: ValidatorCategory::Dedup,
        display_id: "case-sub",
        description: "Case-insensitive pattern covers another pattern.",
        fix: "Remove the covered pattern.",
    },
    ValidatorSpec {
        id: "duplicate-case-only",
        category: ValidatorCategory::Dedup,
        display_id: "dup-case",
        description: "Case-insensitive duplicates differ only by spelling.",
        fix: "Keep one canonical spelling.",
    },
    ValidatorSpec {
        id: "regex-vs-literal-duplicate",
        category: ValidatorCategory::Dedup,
        display_id: "re-lit-dup",
        description: "Regex and literal express the same signal.",
        fix: "Keep the more semantic matcher type.",
    },
    ValidatorSpec {
        id: "overlapping-regex-patterns",
        category: ValidatorCategory::Dedup,
        display_id: "re-overlap",
        description: "Regexes overlap for the same file types.",
        fix: "Merge or narrow rules so each trait has distinct signal.",
    },
    ValidatorSpec {
        id: "redundant-patterns",
        category: ValidatorCategory::Dedup,
        display_id: "redundant",
        description: "Pattern is redundant with a broader matcher.",
        fix: "Remove only when the broader matcher is the right home.",
    },
    ValidatorSpec {
        id: "nested-quantifier",
        category: ValidatorCategory::Quality,
        display_id: "re-nested",
        description: "Regex has nested quantifiers.",
        fix: "Rewrite with bounded or simpler structure.",
    },
    ValidatorSpec {
        id: "exact-regex-canonicalization",
        category: ValidatorCategory::Quality,
        display_id: "re-exact",
        description: "Regex is only an anchored literal.",
        fix: "Use exact matching.",
    },
    ValidatorSpec {
        id: "cross-type-canonicalization",
        category: ValidatorCategory::Dedup,
        display_id: "cross-type",
        description: "Same signal appears under multiple matcher types.",
        fix: "Keep the matcher type that best expresses the signal.",
    },
    ValidatorSpec {
        id: "wellknown-size-filter",
        category: ValidatorCategory::Policy,
        display_id: "wk-size",
        description: "well-known traits lack file-size bounds.",
        fix: "Add size_min or size_max for the family/tool marker.",
    },
    ValidatorSpec {
        id: "binary-section-filter",
        category: ValidatorCategory::Policy,
        display_id: "bin-section",
        description: "Binary text/raw/hex trait lacks a section filter.",
        fix: "Add a normalized section filter, usually text, rdata, data, or rsrc.",
    },
    ValidatorSpec {
        id: "metadata-binary-section",
        category: ValidatorCategory::Policy,
        display_id: "meta-section",
        description: "Metadata binary text trait lacks a section filter.",
        fix: "Add a section filter when the claim depends on location; otherwise refine the validator for file-wide facts.",
    },
    ValidatorSpec {
        id: "broad-filetype-cap",
        category: ValidatorCategory::Policy,
        display_id: "ft-cap",
        description: "Trait `for:` targets more file types than its matcher-type cap allows.",
        fix: "Narrow `for:`, or add a type-qualified allowlist entry (\"<type>:<dir-prefix>\").",
    },
    ValidatorSpec {
        id: "stale-filetype-allowlist",
        category: ValidatorCategory::Policy,
        display_id: "stale-ft-cap",
        description: "A file-type exemption covers no trait that exceeds its matcher cap.",
        fix: "Remove the exemption or update its matcher type and path after a reviewed move.",
    },
    ValidatorSpec {
        id: "all-platforms-directory",
        category: ValidatorCategory::Policy,
        display_id: "plat-all",
        description: "A rule declares platforms: [all] outside reviewed directory contracts.",
        fix: "Audit OS support and declare explicit platforms; allowlist a directory only when its evidence is independent of the target OS.",
    },
    ValidatorSpec {
        id: "broad-platform-scope",
        category: ValidatorCategory::Policy,
        display_id: "plat-scope",
        description: "An atomic trait declares 4+ platforms.",
        fix: "Check that the matcher supports every declared platform. Preserve justified coverage; do not duplicate or relocate rules solely to satisfy a platform count.",
    },
    ValidatorSpec {
        id: "dangling-directory-ref",
        category: ValidatorCategory::Quality,
        display_id: "dangling-dir",
        description: "A reference without `::` resolves to no traits, so the leg contributes nothing and the rule quietly matches on whatever is left.",
        fix: "Point it at a directory that exists, or delete the leg and say so in the rule. Check the path first: a directory reference that never matched is not the same as one that stopped matching, and a rule whose name promises evidence it never had needs its description fixed too, not just its reference.",
    },
    ValidatorSpec {
        id: "overlapping-scope-duplicate",
        category: ValidatorCategory::Quality,
        display_id: "scope-dup",
        description: "Two composites carry identical evidence and their for:/platforms: scopes overlap, so both fire on the same file.",
        fix: "Merge them into one rule covering the union of the scopes. If their crit: differs, decide which verdict the evidence earns before merging -- the same legs cannot be hostile in one file and suspicious in another, and whichever a reader sees is then an accident of which rule they opened. If the scopes were meant to be disjoint, make them disjoint.",
    },
    ValidatorSpec {
        id: "subsumed-required-leg",
        category: ValidatorCategory::Policy,
        display_id: "subsumed-leg",
        description: "A suspicious/hostile composite has an all: leg that another leg already requires, so the conviction counts one fact as several and reads better-evidenced than it is.",
        fix: "Delete the redundant leg -- the rule matches exactly the same files without it. If the two legs were meant to be different evidence, one of them is not matching what its name claims: check for an exact and a regex spelling of the same value, or a nested composite that already contains the other leg.",
    },
    ValidatorSpec {
        id: "one-fact-conviction",
        category: ValidatorCategory::Policy,
        display_id: "one-fact",
        description: "A suspicious/hostile composite requires two all: legs that read the same fact and match the same text, so it counts one observation as two pieces of evidence.",
        fix: "Delete one leg, or replace it with evidence of a different kind. The two legs are the same match spelled differently -- an exact and a regex naming one value, or two extension lists that meet on the spelling the sample actually uses -- so the rule convicts on a single fact while reading as though it had corroboration. Legs that require two DIFFERENT values are not reported: a root launcher AND a staged binary is a layout, not a restatement.",
    },
    ValidatorSpec {
        id: "conviction-without-content",
        category: ValidatorCategory::Policy,
        display_id: "no-content",
        description: "A suspicious/hostile composite rests only on name, size and metric facts, so it fingerprints one artifact instead of detecting the malware.",
        fix: "Add a leg derived from the contents -- a string, symbol, import, or structural match that states what the sample does. Names, sizes and `strings.count` describe what a file is called, weighs and counts, so they corroborate a conviction but cannot be all of it; the next build changes every one of them. If no content evidence exists for this family, it is an identity record rather than a detection: keep the traits at notable and drop the conviction.",
    },
    ValidatorSpec {
        id: "container-name-conviction",
        category: ValidatorCategory::Policy,
        display_id: "container-name",
        description: "A suspicious/hostile composite requires an exact match on the scanned container's filename, which a collector assigns rather than the attack, so the rule convicts one stored copy.",
        fix: "Drop the basename leg and let the rule rest on what is inside the artifact -- the other legs usually already carry it. If the filename is real evidence, move it to any: so it corroborates instead of gating. A name the format mandates (SKILL.md, package.json, AUTOEXEC.BAT) is fine to require, but belongs in metadata/ or well-known/app/ as a notable format fact; a name the attacker chose survives only until the next build. See TAXONOMY.md, \"Names an attacker or a collector chose\".",
    },
    ValidatorSpec {
        id: "hostile-too-few-notable-legs",
        category: ValidatorCategory::Policy,
        display_id: "hostile-notable-legs",
        description: "Hostile composite references fewer than two distinct notable-or-higher evidence legs, so its capability is buried at the wrong tier.",
        fix: "Upgrade purpose-defining legs to notable per TAXONOMY.md, relocate mislabelled capabilities, or delete a low-quality hostile composite.",
    },
    ValidatorSpec {
        id: "unknown-subdirectory",
        category: ValidatorCategory::Policy,
        display_id: "unknown-subdir",
        description: "Directory is not an allowed subdirectory for its taxonomy tier.",
        fix: "Move the rules under an allowed subdirectory (see TAXONOMY.md).",
    },
    ValidatorSpec {
        id: "metadata-path-content",
        category: ValidatorCategory::Policy,
        display_id: "meta-path-content",
        description: "A metadata/path/ rule reads the file's bytes, not just its name, directories, or extension.",
        fix: "Move the rule to the subject its content shows: a magic under metadata/magic/ or a format under metadata/format/, a quoted pathname with the resource it names, or a single project's file under well-known/ (see TAXONOMY.md).",
    },
    ValidatorSpec {
        id: "duplicate-second-level-dir",
        category: ValidatorCategory::Policy,
        display_id: "dup-2nd-dir",
        description: "Second-level directory name is duplicated across tiers.",
        fix: "Rename or consolidate so each second-level directory is unique.",
    },
    ValidatorSpec {
        id: "metadata-hostile-criticality",
        category: ValidatorCategory::Policy,
        display_id: "meta-hostile",
        description: "metadata/ rule declares hostile criticality.",
        fix: "Lower the criticality or move the detection out of metadata/.",
    },
    ValidatorSpec {
        id: "malware-subcategory",
        category: ValidatorCategory::Policy,
        display_id: "malware-subcat",
        description: "malware/ used as a subcategory of objectives/ or micro-behaviors/.",
        fix: "Place malware-family rules under the malware/ tier, not as a subcategory.",
    },
    ValidatorSpec {
        id: "wellknown-version-path",
        category: ValidatorCategory::Policy,
        display_id: "wk-registry-id",
        description: "well-known/ trait identifies a family by registry metadata (version anywhere; name under malware/supply-chain).",
        fix: "Detect what the code does, not which package published it. Known-bad name/version pairs belong in dependency analysis.",
    },
    ValidatorSpec {
        id: "wellknown-composite-only",
        category: ValidatorCategory::Policy,
        display_id: "wk-comp-only",
        description: "well-known/ directory contains only composites, no atomic identifier.",
        fix: "Add an atomic identifier trait for the family/tool in this directory.",
    },
    ValidatorSpec {
        id: "overlapping-conditions",
        category: ValidatorCategory::Dedup,
        display_id: "overlap-cond",
        description: "Composite has overlapping all:/any: conditions.",
        fix: "Remove the redundant condition leg.",
    },
    ValidatorSpec {
        id: "pure-alias",
        category: ValidatorCategory::Reuse,
        display_id: "pure-alias",
        description: "Trait is a pure alias that adds no detection value.",
        fix: "Reference the underlying trait directly instead of aliasing it.",
    },
    ValidatorSpec {
        id: "unknown-metric-field",
        category: ValidatorCategory::Policy,
        display_id: "unknown-metric",
        description: "Trait references a metric field this engine does not define.",
        fix: "Use a known metric field; a newer field degrades gracefully on older engines.",
    },
    ValidatorSpec {
        id: "diff-rule",
        category: ValidatorCategory::Policy,
        display_id: "diff-rule",
        description: "Rule about a change reads something a change does not record.",
        fix: "Use `id:`, `gained:`, `lost:` and `delta.` facts; put every other matcher in an ordinary rule and cite it.",
    },
    ValidatorSpec {
        id: "composite-inline-primitive",
        category: ValidatorCategory::Reuse,
        display_id: "inline-prim",
        description: "Composite inlines a primitive instead of referencing a building block.",
        fix: "Extract the primitive into an atomic trait and reference it.",
    },
    ValidatorSpec {
        id: "single-trait-composite",
        category: ValidatorCategory::Reuse,
        display_id: "single-comp",
        description: "Single-trait composite adds no value over the referenced trait.",
        fix: "Reference the trait directly instead of wrapping it in a composite.",
    },
    ValidatorSpec {
        id: "unless-only-composite",
        category: ValidatorCategory::Reuse,
        display_id: "unless-comp",
        description: "Single-trait composite only adds an 'unless' clause.",
        fix: "Fold the 'unless' clause into the referenced trait or a shared exclusion.",
    },
    ValidatorSpec {
        id: "rule-performance",
        category: ValidatorCategory::Policy,
        display_id: "rule-perf",
        description: "Rule exhausts an execution budget or is an extreme cost outlier on a fixture.",
        fix: "Narrow the matcher or rewrite the expensive query; retain a representative performance fixture.",
    },
    ValidatorSpec {
        id: "regex-performance",
        category: ValidatorCategory::Policy,
        display_id: "re-perf",
        description: "Regex is costly on broad input.",
        fix: "Add literal focus, split broad scans, or use bounded matchers like kv/symbol.",
    },
    ValidatorSpec {
        id: "regex-memory",
        category: ValidatorCategory::Policy,
        display_id: "re-mem",
        description: "Regex compiles to an oversized engine that wastes memory and CPU.",
        fix: "Replace counted runs (`X{4000,}`) with a loop plus length_min (`X+` + `length_min: 4000`); split wide `X{0,N}` gaps into atomic traits joined by a near_lines:/near_bytes: composite.",
    },
    ValidatorSpec {
        id: "regex-explosion",
        category: ValidatorCategory::Policy,
        display_id: "re-explode",
        description: "Regex's lazy DFA explodes on its own alphabet (overlapping counted repetitions); it falls back to the PikeVM on real files.",
        fix: r"Exclude the start byte from the counted class or anchor the run to the last delimiter before the literal (`[\/][^
]{1,120}` -> `[\/][^
\/]{0,120}`), keeping a `^` case as its own branch.",
    },
    ValidatorSpec {
        id: "ast-anchor-soundness",
        category: ValidatorCategory::Regression,
        display_id: "ast-anchor",
        description: "Anchored tree-sitter evaluation (running a query only at the nodes its \
                      required literals place) found different matches than the whole-tree \
                      walk on a fixture.",
        fix: "An engine fault, not a rule fault: report it with the fixture and query. \
              CLEAVE_AST_ANCHORS=0 restores the whole-tree walk meanwhile.",
    },
    ValidatorSpec {
        id: "ast-query-compile",
        category: ValidatorCategory::Quality,
        display_id: "ast-compile",
        description: "Tree-sitter `query:` does not compile against any grammar the rule runs \
                      on, so evaluation caches the failure and the rule silently never fires.",
        fix: "Fix the S-expression (balanced parens, node types that exist in the target \
              grammar, predicates spelled `#eq?`/`#match?`), or narrow `for:` to the types the \
              query actually parses. A `type: tree-sitter` rule targets at most two file types \
              (see policy/ft-cap), so every one of them must compile.",
    },
    ValidatorSpec {
        id: "long-query",
        category: ValidatorCategory::Quality,
        display_id: "long-query",
        description: "Tree-sitter `query:` or YARA `source:` is over its character or word \
                      cap: one opaque body that no other rule can reuse and no reviewer can \
                      hold in their head.",
        fix: "Split it into small native traits (values and other keys with `type: kv`, sizes \
              and counts with `type: metrics`, calls with `symbol`, constants with `literal` or \
              `hex`) and combine them in a composite (`all:`/`any:`, with `near_lines:` where \
              position matters). The rewrite need not match exactly what the query did, only \
              enough to keep out false positives. Keep a short query only for the one \
              structural relationship no native trait expresses.",
    },
    ValidatorSpec {
        id: "whole-file-hash",
        category: ValidatorCategory::Quality,
        display_id: "file-hash",
        description: "YARA `source:` digests the whole file (`hash.sha256(0, filesize)`): YARA \
                      reads every byte of every file the rule covers to compute a digest the \
                      scanner already has.",
        fix: "Name the file with `type: value`, `path: file.sha256` and `exact:` (`regex:` for \
              several digests). An MD5 or SHA-1 has no native form: look the file up and use \
              its SHA-256.",
    },
    ValidatorSpec {
        id: "decode-in-condition",
        category: ValidatorCategory::Quality,
        display_id: "yara-decode",
        description: "YARA `source:` decodes in its condition: it loops over bytes it reads \
                      with `uint8()` and XORs or shifts them. YARA interprets that one byte at \
                      a time wherever the rule's strings match, so the scanner does not run \
                      the rule and it matches nothing.",
        fix: "Match the decoded text with `type: encoded`: the string extractor decodes \
              Base64, XOR and keystream text once per file. For a packed script, have an \
              unpacker rebuild the stage and match that.",
    },
    ValidatorSpec {
        id: "ast-text-call-performance",
        category: ValidatorCategory::Policy,
        display_id: "ast-call",
        description: "Text/raw function-call pattern should use symbols.",
        fix: "Use symbol matching when context is not needed.",
    },
    ValidatorSpec {
        id: "literal-regex",
        category: ValidatorCategory::Policy,
        display_id: "lit-regex",
        description: "Regex matcher spells out a plain literal.",
        fix: "Use `exact:` when the pattern is fully anchored, `substr:` when it is unanchored.",
    },
    ValidatorSpec {
        id: "raw-should-use-text",
        category: ValidatorCategory::Policy,
        display_id: "raw-text",
        description: "Raw binary matcher should use text matching.",
        fix: "Use text when byte-exact raw matching is not needed.",
    },
    ValidatorSpec {
        id: "string-literal-should-use-text",
        category: ValidatorCategory::Policy,
        display_id: "strlit-text",
        description: "String-literal matcher should use text matching.",
        fix: "Use text for literal strings when parser context is not needed.",
    },
    ValidatorSpec {
        id: "basename-duplicate",
        category: ValidatorCategory::Dedup,
        display_id: "base-dupe",
        description: "Basename patterns duplicate each other.",
        fix: "Keep one filename matcher in the best taxonomy location and reference it.",
    },
    ValidatorSpec {
        id: "precision",
        category: ValidatorCategory::Quality,
        display_id: "precision",
        description: "Trait or composite precision is below threshold.",
        fix: "Tighten the matcher, add context, or lower the rule criticality.",
    },
    ValidatorSpec {
        id: "invalid-file-type",
        category: ValidatorCategory::Quality,
        display_id: "for-invalid",
        description: "Trait uses an invalid file type.",
        fix: "Use a supported file type or named group; for: [none]/[unknown]/[] are not allowed.",
    },
    ValidatorSpec {
        id: "for-all",
        category: ValidatorCategory::Policy,
        display_id: "for-all",
        description: "Trait uses for: [all] instead of concrete types or named groups.",
        fix: "Name concrete file types or combine groups explicitly (e.g. for: [binaries, scripts]).",
    },
    ValidatorSpec {
        id: "third-party-config",
        category: ValidatorCategory::Quality,
        display_id: "third-party-config",
        description: "third-party/config.yaml does not parse.",
        fix: "Fix the YAML; until then every override in it is ignored.",
    },
    ValidatorSpec {
        id: "invalid-criticality",
        category: ValidatorCategory::Quality,
        display_id: "invalid-crit",
        description: "Trait or composite has an unrecognized crit: value.",
        fix: "Use one of exception, component, baseline, notable, suspicious, hostile.",
    },
    ValidatorSpec {
        id: "unknown-file-type",
        category: ValidatorCategory::Quality,
        display_id: "for-unknown",
        description: "Trait uses a file type unknown to this binary.",
        fix: "Upgrade cleave or update the trait to a supported file type.",
    },
    ValidatorSpec {
        id: "unknown-rule-feature",
        category: ValidatorCategory::Quality,
        display_id: "rule-unknown",
        description: "Rule uses a field, type or fact unknown to this binary, or cites one that does, so it does not run.",
        fix: "Upgrade cleave, or correct the name.",
    },
    ValidatorSpec {
        id: "empty-file-type",
        category: ValidatorCategory::Quality,
        display_id: "for-empty",
        description: "Rule's resolved for: targets no file type, so it can never fire.",
        fix: "Name at least one supported file type or group that survives exclusions and platforms.",
    },
    ValidatorSpec {
        id: "path-only-suppression",
        category: ValidatorCategory::Policy,
        display_id: "path-suppression",
        description: "An exclusion uses more than one path-only trait or a downgrade uses more than eight.",
        fix: "Reduce path-only traits or add independent content evidence.",
    },
    ValidatorSpec {
        id: "exclusion-directory-width",
        category: ValidatorCategory::Policy,
        display_id: "exclusion-width",
        description: "An expanded suppression exceeds 64 rules for an exclusion or 256 for a downgrade.",
        fix: "Narrow the suppressor to the specific evidence that justifies it.",
    },
    ValidatorSpec {
        id: "certain-one-kind",
        category: ValidatorCategory::Policy,
        display_id: "certain",
        description: "A hostile rule states `conf: 1.0`, that a false positive is impossible, but can \
                      match on one kind of evidence. Text, raw, hex and YARA searches are one kind \
                      together unless they read different encodings; paths are none. Two different \
                      tree-sitter matches are enough.",
        fix: "Require a second kind (syntax, symbol, literal, manifest value, metric, encoding) \
              or a second syntax match, or state 0.99.",
    },
    ValidatorSpec {
        id: "excessive-suppression",
        category: ValidatorCategory::Policy,
        display_id: "suppress",
        description: "Rule relies on too many unless:/downgrade: suppressions.",
        fix: "Tighten the matcher, split by technique, lower criticality, or delete low-signal catch-alls.",
    },
    ValidatorSpec {
        id: "unverified-signature-suppressor",
        category: ValidatorCategory::Policy,
        display_id: "unverified-signature-suppressor",
        description: "unless:/downgrade: relies on unverified signature evidence.",
        fix: "Cite a metadata/signature/verified/ finding, or move the reference into a detection leg.",
    },
    ValidatorSpec {
        id: "misfiled-signature-claim",
        category: ValidatorCategory::Policy,
        display_id: "misfiled-signature-claim",
        description: "A metadata/signature/ rule outside claim/ tests a certificate subject, issuer or code identifier the signer chose.",
        fix: "Move the rule to metadata/signature/claim/ and describe it as \"Claims ...\", or cite the engine's <state>/signer:: finding instead.",
    },
    ValidatorSpec {
        id: "unproven-signer-suppressor",
        category: ValidatorCategory::Policy,
        display_id: "unproven-signer-suppressor",
        description: "An exception, or a composite cited by unless:/downgrade:, requires a certificate subject or code identifier without a verified signature.",
        fix: "Add metadata/signature/verified/ to all:, or cite metadata/signature/verified/signer::<name>.",
    },
    ValidatorSpec {
        id: "ambiguous-is-subject",
        category: ValidatorCategory::Quality,
        display_id: "is-subject",
        description: "An `is:` validator judges fixed text (`exact:`/`substr:`/`word:`), or a regex with several capture groups, where only the first is judged.",
        fix: "`is:` judges a regex's first capture group, else its match. Match the value with a regex, and make every group but the one to judge non-capturing `(?:...)`.",
    },
    ValidatorSpec {
        id: "dead-exception",
        category: ValidatorCategory::Quality,
        display_id: "dead-not",
        description: "A `not:` exception on a regex or word condition can never apply to what the condition matches, or the exceptions exclude every match.",
        fix: "A `not:` judges only the matched text. Take the context the exception names into the regex as an optional group (`(localhost/)?` before the part that must match), move file-level context to `unless:`, or drop the exception.",
    },
    ValidatorSpec {
        id: "dead-downgrade",
        category: ValidatorCategory::Quality,
        display_id: "dead-downgrade",
        description: "downgrade: condition is already in unless:, so it can never lower the criticality.",
        fix: "Drop the dead downgrade entry, or remove it from unless: if the intent was to soften rather than suppress.",
    },
    ValidatorSpec {
        id: "score-caps",
        category: ValidatorCategory::Regression,
        display_id: "score-caps",
        description: "Fixture score exceeded its regression cap.",
        fix: "Review score changes before adjusting traits or caps.",
    },
    ValidatorSpec {
        id: "self-reference",
        category: ValidatorCategory::Quality,
        display_id: "self-ref",
        description: "Trait or composite references itself, so it can never fire.",
        fix: "Remove the self-reference or point it at the intended other rule.",
    },
    ValidatorSpec {
        id: "broken-reference",
        category: ValidatorCategory::Quality,
        display_id: "broken-ref",
        description: "An atomic trait or composite references a rule id that does not exist.",
        fix: "Use a known rule id or add the missing definition.",
    },
    ValidatorSpec {
        id: "impossible-constraint",
        category: ValidatorCategory::Quality,
        display_id: "impossible",
        description: "size/count/needs bounds make the rule unsatisfiable or always-true.",
        fix: "Correct the bounds so the constraint can be met (size_min ≤ size_max, needs ≥ 1, etc.).",
    },
    ValidatorSpec {
        id: "no-search-pattern",
        category: ValidatorCategory::Quality,
        display_id: "no-pattern",
        description: "Trait has no concrete pattern, or one too short to match meaningfully.",
        fix: "Add a pattern of at least 3 concrete characters/bytes.",
    },
    ValidatorSpec {
        id: "malformed-condition",
        category: ValidatorCategory::Quality,
        display_id: "malformed",
        description: "Condition is structurally broken (e.g. not: without regex:, proximity on a none-only rule).",
        fix: "Fix the condition so it expresses a valid match.",
    },
    ValidatorSpec {
        id: "inline-content-duplicate",
        category: ValidatorCategory::Dedup,
        display_id: "inline-dup",
        description: "Inline whole-file content matcher duplicates a named trait, or the same inline is repeated across files.",
        fix: "Reference the existing trait with `- id:`, or promote the repeated inline to a named trait.",
    },
    ValidatorSpec {
        id: "invalid-id-chars",
        category: ValidatorCategory::Quality,
        display_id: "id-chars",
        description: "Trait/rule id contains characters that break referencing.",
        fix: "Use only the allowed id characters so composites can reference it.",
    },
];

#[must_use]
pub(crate) fn validator_spec(id: &str) -> Option<&'static ValidatorSpec> {
    VALIDATOR_SPECS.iter().find(|spec| spec.id == id)
}

#[cfg(feature = "lint")]
fn resolve_validator_id(id: &str) -> Option<&'static str> {
    if id == "full-directory-composite" || id == "full-dir" || id == "reuse/full-dir" {
        return Some("many-directory-references");
    }
    VALIDATOR_SPECS
        .iter()
        .find(|spec| id == spec.id || id == spec.display_id || id == spec.label())
        .map(|spec| spec.id)
}

#[cfg(feature = "lint")]
pub(crate) fn set_disabled_validators_override(ids: Option<&str>) -> Result<()> {
    let Some(ids) = ids else {
        return Ok(());
    };

    let mut disabled = BTreeSet::new();
    for raw_id in ids.split(',') {
        let raw_id = raw_id.trim();
        if raw_id.is_empty() {
            continue;
        }
        let Some(id) = resolve_validator_id(raw_id) else {
            bail!("unknown validator in --exclude: {raw_id}");
        };
        disabled.insert(id.to_string());
    }

    *disabled_validator_override()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(disabled);
    Ok(())
}

/// Whether a validator has been silenced for this run via `--exclude`.
///
/// No validator is disabled by default: `validate` runs every check. Soft mode
/// does not disable validators — it only changes which severities are fatal (see
/// [`fatal_severity_threshold`]) — so soft issues are still reported, just not
/// fatal under `--soft`.
#[must_use]
pub(crate) fn is_validator_disabled(id: &str) -> bool {
    disabled_validator_override()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .is_some_and(|disabled| disabled.contains(id))
}

#[derive(Debug, Serialize)]
pub(crate) struct DisabledValidatorView {
    pub(crate) id: &'static str,
    pub label: String,
    pub(crate) category: &'static str,
    pub(crate) display_id: &'static str,
    pub(crate) description: &'static str,
    pub(crate) fix: &'static str,
}

#[must_use]
pub(crate) fn disabled_validators_by_category() -> BTreeMap<&'static str, Vec<DisabledValidatorView>>
{
    let mut grouped: BTreeMap<&'static str, Vec<DisabledValidatorView>> = BTreeMap::new();
    for spec in VALIDATOR_SPECS
        .iter()
        .filter(|spec| is_validator_disabled(spec.id))
    {
        grouped
            .entry(spec.category.display())
            .or_default()
            .push(DisabledValidatorView {
                id: spec.id,
                label: spec.label(),
                category: spec.category.display(),
                display_id: spec.display_id,
                description: spec.description,
                fix: spec.fix,
            });
    }
    grouped
}

#[must_use]
#[cfg(feature = "lint")]
pub(crate) fn format_disabled_validators_terminal() -> String {
    let grouped = disabled_validators_by_category();
    if grouped.is_empty() {
        return String::new();
    }

    let mut out = String::new();
    for (category, specs) in grouped {
        let labels = specs
            .iter()
            .map(|spec| spec.display_id)
            .collect::<Vec<_>>()
            .join(",");
        out.push_str(&format!("NOTE: disabled {category} validators: {labels}\n"));
    }
    out
}

#[must_use]
pub(crate) fn format_validation_issues_terminal(issues: &[ValidationIssue]) -> String {
    if issues.is_empty() {
        return String::new();
    }

    let mut grouped: BTreeMap<String, Vec<&ValidationIssue>> = BTreeMap::new();
    for issue in issues {
        grouped.entry(issue.location()).or_default().push(issue);
    }

    let mut out = String::new();
    out.push_str(&format!(
        "\nvalidation failed: {} issue(s) in {} location(s)\n",
        issues.len(),
        grouped.len()
    ));
    out.push_str("counts\n");
    for (label, count) in issue_counts(issues) {
        out.push_str(&format!("  {label:<24} {count}\n"));
    }
    out.push('\n');
    for (location, group) in grouped {
        out.push_str(&format!("{location}\n"));
        for issue in group {
            out.push_str(&format!("  {:<24} {}\n", issue.label, issue.message));
            if let Some(rule_id) = &issue.rule_id {
                out.push_str(&format!("  {:<24} {}\n", "", rule_id));
            }
        }
    }

    out.push_str("\nsuggested fixes\n");
    for line in issue_fix_lines(issues) {
        out.push_str(&format!("  {line}\n"));
    }
    out
}

#[must_use]
pub(crate) fn format_validation_issues_json(issues: &[ValidationIssue]) -> String {
    #[derive(Serialize)]
    struct ValidationFailure<'a> {
        ok: bool,
        counts: BTreeMap<String, usize>,
        issues: &'a [ValidationIssue],
        fixes: Vec<String>,
    }

    let failure = ValidationFailure {
        ok: false,
        counts: issue_counts(issues),
        issues,
        fixes: issue_fix_lines(issues),
    };
    serde_json::to_string_pretty(&failure).unwrap_or_else(|_| "{\"ok\":false}".to_string())
}

fn issue_counts(issues: &[ValidationIssue]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for issue in issues {
        *counts.entry(issue.label.clone()).or_insert(0) += issue.count;
    }
    counts
}

fn issue_fix_lines(issues: &[ValidationIssue]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut lines = Vec::new();
    for issue in issues {
        if seen.insert(issue.label.clone()) {
            lines.push(format!("{}: {}", issue.label, issue.fix));
        }
    }
    lines
}

#[cfg(test)]
mod tests;
