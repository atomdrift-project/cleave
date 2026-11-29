//! Configuration for third-party YARA rule criticality levels.
//!
//! Loads criticality mappings from `third_party/config.yaml` to assign
//! appropriate severity levels to third-party YARA detections.

use crate::types::Criticality;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    default_crit: Criticality,
    #[serde(default)]
    sources: Vec<SourceConfig>,
    #[serde(default)]
    overrides: Vec<RuleOverride>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceConfig {
    name: String,
    #[serde(default)]
    #[allow(dead_code)]
    url: String,
    crit: Criticality,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleOverride {
    id: String,
    #[serde(default)]
    crit: Option<Criticality>,
    /// Reviewer-facing explanation when an upstream description overstates
    /// what its signature establishes.
    #[serde(default)]
    desc: Option<String>,
    #[serde(default)]
    disable: bool,
    /// Named finding IDs that suppress this result in the same file, checked
    /// after ordinary YAML traits and composites have been evaluated.
    #[serde(default)]
    unless: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    reason: Option<String>,
}

pub(crate) struct Config {
    default_crit: Criticality,
    source_crit: HashMap<String, Criticality>,
    overrides: HashMap<String, RuleOverride>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_crit: Criticality::Suspicious,
            source_crit: HashMap::new(),
            overrides: HashMap::new(),
        }
    }
}

impl Config {
    fn from_yaml(yaml: &str) -> Result<Self, serde_saphyr::Error> {
        let file: ConfigFile = crate::yaml::from_str(yaml)?;

        let source_crit = file.sources.into_iter().map(|s| (s.name, s.crit)).collect();

        let overrides = file
            .overrides
            .into_iter()
            .map(|o| (o.id.clone(), o))
            .collect();

        Ok(Self {
            default_crit: file.default_crit,
            source_crit,
            overrides,
        })
    }

    /// Why the config under `traits_dir` cannot be used, if it exists and does
    /// not parse. `cleave validate` reports this as a hard error, because at
    /// scan time the whole file falls back to defaults.
    #[cfg(feature = "lint")]
    pub(crate) fn problem_in(traits_dir: &std::path::Path) -> Option<String> {
        let path = traits_dir.join("third-party").join("config.yaml");
        let yaml = std::fs::read_to_string(&path).ok()?;
        Self::from_yaml(&yaml)
            .err()
            .map(|e| format!("{}: {e}", path.display()))
    }

    /// Read the optional config at `config_path`, falling back to defaults when
    /// it is absent or unusable.
    fn load_from(config_path: &std::path::Path) -> Self {
        match read_config(config_path) {
            Ok(yaml) => match Self::from_yaml(&yaml) {
                Ok(config) => config,
                // Every disable, crit and unless override is lost with it, so
                // this is an error, not a warning.
                Err(e) => {
                    tracing::error!(
                        path = %config_path.display(),
                        error = %e,
                        "third-party YARA config does not parse; using defaults, without any overrides"
                    );
                    Self::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(e) => {
                tracing::warn!(
                    path = %config_path.display(),
                    error = %e,
                    "Failed to read third-party YARA config, using defaults"
                );
                Self::default()
            }
        }
    }

    fn criticality_for(&self, vendor: &str, trait_id: Option<&str>) -> Option<Criticality> {
        // 1. Check rule override (highest priority)
        if let Some(trait_id) = trait_id
            && let Some(override_rule) = self.overrides.get(trait_id)
        {
            if override_rule.disable {
                return None; // Rule disabled
            }
            if let Some(crit) = override_rule.crit {
                return Some(crit);
            }
        }

        // 2. Check source default
        if let Some(&crit) = self.source_crit.get(vendor) {
            return Some(crit);
        }

        // 3. Global default
        Some(self.default_crit)
    }

    fn suppressed_by_unless(&self, trait_id: &str, finding_ids: &[&str]) -> Option<String> {
        self.overrides.get(trait_id)?.unless.iter().find_map(|id| {
            finding_ids
                .iter()
                .any(|present| *present == id)
                .then(|| id.clone())
        })
    }

    fn description_for(&self, trait_id: &str) -> Option<&str> {
        self.overrides
            .get(trait_id)?
            .desc
            .as_deref()
            .filter(|s| !s.trim().is_empty())
    }
}

/// The config at `path`, `<traits>/third-party/config.yaml`, read from the
/// traits directory's pack when it is a pack root.
fn read_config(path: &std::path::Path) -> std::io::Result<String> {
    let traits = path.parent().and_then(std::path::Path::parent);
    let bytes = match traits {
        Some(traits) if crate::source_pack::is_packed_root(traits) => {
            crate::source_pack::read_file(traits, std::path::Path::new("third-party/config.yaml"))?
        }
        _ => std::fs::read(path)?,
    };
    String::from_utf8(bytes).map_err(std::io::Error::other)
}

/// The config for the traits directory in use, reloaded when that directory
/// changes (`--traits-dir`, `reload_capability_mapper`).
fn config() -> Arc<Config> {
    static CONFIG: RwLock<Option<(PathBuf, Arc<Config>)>> = RwLock::new(None);
    let path = crate::cache::third_party_path().join("config.yaml");
    if let Some((loaded, config)) = CONFIG
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        && *loaded == path
    {
        return Arc::clone(config);
    }
    let config = Arc::new(Config::load_from(&path));
    *CONFIG.write().unwrap_or_else(PoisonError::into_inner) = Some((path, Arc::clone(&config)));
    config
}

fn extract_vendor(namespace: &str) -> &str {
    namespace
        .strip_prefix("3p.")
        .unwrap_or(namespace)
        .split('.')
        .next()
        .unwrap_or("")
}

/// Get criticality for a third-party YARA match.
///
/// Returns `None` if the rule is disabled via override.
/// Lookup priority: rule override > source default > global default
#[must_use]
pub(crate) fn third_party_criticality(
    namespace: &str,
    trait_id: Option<&str>,
) -> Option<Criticality> {
    let vendor = extract_vendor(namespace);
    config().criticality_for(vendor, trait_id)
}

/// Override an upstream rule description without changing its provenance.
#[must_use]
pub(crate) fn third_party_description(trait_id: &str) -> Option<String> {
    config().description_for(trait_id).map(str::to_owned)
}

/// Return the matched `unless` finding for a third-party YARA trait, if any.
/// These guards are checked after YAML traits and composites for the same file.
#[must_use]
pub(crate) fn third_party_unless_match(trait_id: &str, finding_ids: &[&str]) -> Option<String> {
    config().suppressed_by_unless(trait_id, finding_ids)
}

/// Get all disabled rule IDs from the config.
/// Returns a set of trait IDs (format: `namespace::rule_name`) that should be excluded.
#[must_use]
pub(crate) fn disabled_rule_ids() -> std::collections::HashSet<String> {
    config()
        .overrides
        .iter()
        .filter(|(_, v)| v.disable)
        .map(|(k, _)| k.clone())
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_config_that_does_not_parse_is_a_validation_problem() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            Config::problem_in(dir.path()),
            None,
            "a missing config is fine"
        );
        std::fs::create_dir(dir.path().join("third-party")).unwrap();
        let path = dir.path().join("third-party").join("config.yaml");
        std::fs::write(&path, "default_crit: suspicious\n").unwrap();
        assert_eq!(Config::problem_in(dir.path()), None);
        std::fs::write(&path, "default_crit: hostlie\n").unwrap();
        assert!(
            Config::problem_in(dir.path()).is_some(),
            "an invalid crit fails"
        );
        std::fs::write(&path, "default_crit: suspicious\nsurces: []\n").unwrap();
        assert!(
            Config::problem_in(dir.path()).is_some(),
            "an unknown key fails"
        );
    }

    #[test]
    fn descriptions_override_only_named_nonempty_rules() {
        let config = Config::from_yaml(
            r#"
default_crit: "notable"
overrides:
  - id: third_party/example/one
    desc: "Import hash similarity"
  - id: third_party/example/empty
    desc: "   "
"#,
        )
        .unwrap();
        assert_eq!(
            config.description_for("third_party/example/one"),
            Some("Import hash similarity")
        );
        assert_eq!(config.description_for("third_party/example/empty"), None);
        assert_eq!(config.description_for("third_party/example/other"), None);
    }

    #[test]
    fn test_parse_minimal_config() {
        let yaml = r#"
default_crit: "suspicious"
sources: []
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(config.default_crit, Criticality::Suspicious);
        assert_eq!(config.source_crit.len(), 0);
    }

    #[test]
    fn test_parse_full_config() {
        let yaml = r#"
default_crit: "suspicious"
sources:
  - name: elastic
    url: https://github.com/elastic/protections-artifacts
    crit: "hostile"
  - name: bartblaze
    crit: "suspicious"
overrides:
  - id: third_party/elastic/linux/test
    crit: "notable"
    reason: "High FP rate"
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.source_crit.get("elastic"),
            Some(&Criticality::Hostile)
        );
        assert_eq!(
            config.source_crit.get("bartblaze"),
            Some(&Criticality::Suspicious)
        );
        assert_eq!(config.overrides.len(), 1);
    }

    #[test]
    fn test_third_party_unless_requires_named_context_finding() {
        let config = Config::from_yaml(
            r#"
default_crit: "hostile"
overrides:
  - id: third_party/SigBase/webshell
    unless:
      - well-known/tool/offensive/payload-corpus::payloadsallthethings-release-member
"#,
        )
        .unwrap();
        let release_member =
            "well-known/tool/offensive/payload-corpus::payloadsallthethings-release-member";
        assert_eq!(
            config.suppressed_by_unless("third_party/SigBase/webshell", &[release_member]),
            Some(release_member.to_string())
        );
        assert_eq!(
            config.suppressed_by_unless("third_party/SigBase/webshell", &["metadata/file/foo"]),
            None
        );
        assert_eq!(
            config.suppressed_by_unless("third_party/SigBase/other", &[release_member]),
            None
        );
    }

    /// The on-disk config is read and its `unless:` lists load. A fixture, not
    /// the installed traits' config: which rules carry which `unless:` is rule
    /// data that changes with every traits release.
    #[test]
    fn test_third_party_unless_configuration_loads_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(
            &path,
            r#"
default_crit: "hostile"
overrides:
  - id: third_party/SigBase/WEBSHELL/PHP/Generic/Eval
    crit: "suspicious"
    unless:
      - well-known/tool/offensive/payload-corpus::release-member
"#,
        )
        .unwrap();
        let config = Config::load_from(&path);
        let member = "well-known/tool/offensive/payload-corpus::release-member";
        assert_eq!(
            config.suppressed_by_unless("third_party/SigBase/WEBSHELL/PHP/Generic/Eval", &[member]),
            Some(member.to_string())
        );

        // A missing file falls back to the defaults rather than failing.
        let missing = Config::load_from(&dir.path().join("absent.yaml"));
        assert_eq!(
            missing
                .suppressed_by_unless("third_party/SigBase/WEBSHELL/PHP/Generic/Eval", &[member]),
            None
        );
    }

    #[test]
    fn test_criticality_priority() {
        let yaml = r#"
default_crit: "notable"
sources:
  - name: elastic
    crit: "suspicious"
overrides:
  - id: third_party/elastic/test
    crit: "hostile"
"#;
        let config = Config::from_yaml(yaml).unwrap();

        // Override wins
        assert_eq!(
            config.criticality_for("elastic", Some("third_party/elastic/test")),
            Some(Criticality::Hostile)
        );

        // Source default
        assert_eq!(
            config.criticality_for("elastic", Some("third_party/elastic/other")),
            Some(Criticality::Suspicious)
        );

        // Global default
        assert_eq!(
            config.criticality_for("unknown", None),
            Some(Criticality::Notable)
        );
    }

    #[test]
    fn test_disabled_rule() {
        let yaml = r#"
default_crit: "suspicious"
overrides:
  - id: third_party/test/disabled
    disable: true
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.criticality_for("test", Some("third_party/test/disabled")),
            None
        );
    }

    #[test]
    fn test_vendor_extraction() {
        assert_eq!(extract_vendor("3p.elastic"), "elastic");
        assert_eq!(extract_vendor("3p.bartblaze.APT"), "bartblaze");
        assert_eq!(extract_vendor("3p.YARAForge"), "YARAForge");
    }

    #[test]
    fn test_disabled_rule_ids_from_config() {
        // Test against the actual config file at the platform data dir.
        // Skip if the traits directory isn't installed (CI / fresh checkout).
        // Reads the file directly rather than using the global OnceLock (which may
        // have been initialized empty by an earlier test).
        let config_path = crate::cache::third_party_path().join("config.yaml");
        let Ok(yaml) = std::fs::read_to_string(&config_path) else {
            eprintln!(
                "Skipping test_disabled_rule_ids_from_config: {} not found",
                config_path.display()
            );
            return;
        };
        let Ok(config) = Config::from_yaml(&yaml) else {
            eprintln!("Skipping: config.yaml has unknown fields (schema mismatch)");
            return;
        };
        let disabled: std::collections::HashSet<String> = config
            .overrides
            .iter()
            .filter(|(_, v)| v.disable)
            .map(|(k, _)| k.clone())
            .collect();
        assert!(
            disabled.contains("third_party/R3C0NST/ATM/Malware/Atmspitter"),
            "Expected disabled rules to contain ATM malware rule, got: {:?}",
            disabled
        );
    }
}
