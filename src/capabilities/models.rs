//! Data structures for YAML parsing and capability definitions.
//!
//! This module defines the structures used to parse trait and composite rule
//! definitions from YAML files. These include:
//! - File-level defaults
//! - Raw trait definitions (before default application)
//! - Raw composite rules (before default application)

use serde::Deserialize;

/// File-level defaults that apply to all traits in a file
#[derive(Debug, Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct TraitDefaults {
    #[serde(default)]
    pub(crate) r#for: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) platforms: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) arch: Option<Vec<String>>,
    #[serde(default, alias = "criticality")]
    pub(crate) crit: Option<String>,
    #[serde(default, alias = "confidence")]
    pub(crate) conf: Option<f32>,
    #[serde(default)]
    pub(crate) mbc: Option<String>,
    #[serde(default)]
    pub(crate) attack: Option<String>,
    #[serde(default)]
    pub(crate) size_min: Option<usize>,
    #[serde(default)]
    pub(crate) size_max: Option<usize>,
    #[serde(default)]
    pub(crate) entropy_min: Option<f64>,
    #[serde(default)]
    pub(crate) entropy_max: Option<f64>,
}

/// Raw trait definition for parsing (fields can be absent to inherit defaults)
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawTraitDefinition {
    pub(crate) id: String,
    #[serde(alias = "description")]
    pub(crate) desc: String,
    #[serde(default, alias = "confidence")]
    pub(crate) conf: Option<f32>,
    #[serde(default, alias = "criticality")]
    pub(crate) crit: Option<String>,
    #[serde(default)]
    pub(crate) mbc: Option<String>,
    #[serde(default)]
    pub(crate) attack: Option<String>,
    /// Reference that inspired this trait: a source URL or "sha256:<hash>" of a
    /// motivating sample. Provenance carried through to TraitDefinition; not
    /// used during matching.
    #[serde(default)]
    pub(crate) r#ref: Option<String>,
    #[serde(default)]
    pub(crate) platforms: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) arch: Option<Vec<String>>,
    #[serde(default, rename = "for")]
    pub(crate) file_types: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) size_min: Option<usize>,
    #[serde(default)]
    pub(crate) size_max: Option<usize>,
    #[serde(default)]
    pub(crate) count_min: Option<usize>,
    #[serde(default)]
    pub(crate) count_max: Option<usize>,
    #[serde(default)]
    pub(crate) per_kb_min: Option<f64>,
    #[serde(default)]
    pub(crate) per_kb_max: Option<f64>,
    #[serde(default)]
    pub(crate) entropy_min: Option<f64>,
    #[serde(default)]
    pub(crate) entropy_max: Option<f64>,
    #[serde(default, alias = "if")]
    pub(crate) condition: Option<crate::composite_rules::Condition>,
    #[serde(default)]
    pub(crate) not: Option<Vec<crate::composite_rules::condition::NotException>>,
    #[serde(default)]
    pub(crate) unless: Option<Vec<crate::composite_rules::Condition>>,
    #[serde(default)]
    pub(crate) downgrade: Option<crate::composite_rules::DowngradeConditions>,
}

/// Raw composite rule for parsing (fields can be absent to inherit defaults)
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawCompositeRule {
    pub(crate) id: String,
    #[serde(alias = "description")]
    pub(crate) desc: String,
    #[serde(default, alias = "confidence")]
    pub(crate) conf: Option<f32>,
    #[serde(default, alias = "criticality")]
    pub(crate) crit: Option<String>,
    #[serde(default)]
    pub(crate) mbc: Option<String>,
    #[serde(default)]
    pub(crate) attack: Option<String>,
    /// Reference that inspired this rule: a source URL or "sha256:<hash>".
    /// Provenance carried through to CompositeTrait; not used during matching.
    #[serde(default)]
    pub(crate) r#ref: Option<String>,
    #[serde(default)]
    pub(crate) platforms: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) arch: Option<Vec<String>>,
    #[serde(default, rename = "for")]
    pub(crate) file_types: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) size_min: Option<usize>,
    #[serde(default)]
    pub(crate) size_max: Option<usize>,
    // Boolean operators
    #[serde(default)]
    pub(crate) all: Option<Vec<crate::composite_rules::Condition>>,
    #[serde(default)]
    pub(crate) any: Option<Vec<crate::composite_rules::Condition>>,
    /// Minimum number of conditions that must match (for `any` lists)
    #[serde(default)]
    pub(crate) needs: Option<usize>,
    // Single condition (for simple composite rules)
    #[serde(default, alias = "if")]
    pub(crate) condition: Option<crate::composite_rules::Condition>,
    // Proximity constraint: all evidence must be within N lines
    #[serde(default)]
    pub(crate) near_lines: Option<usize>,
    // Proximity constraint: all evidence must be within N bytes/characters
    #[serde(default)]
    pub(crate) near_bytes: Option<usize>,
    // Co-occurrence scope (see crate::composite_rules::Scope).
    // Defaults to Scope::File when omitted.
    #[serde(default)]
    pub(crate) scope: Option<crate::composite_rules::Scope>,
    // File-level skip conditions
    #[serde(default)]
    pub(crate) unless: Option<Vec<crate::composite_rules::Condition>>,
    #[serde(default)]
    pub(crate) not: Option<Vec<crate::composite_rules::condition::NotException>>,
    /// Criticality downgrade rules - map of target criticality to conditions
    #[serde(default)]
    pub(crate) downgrade: Option<crate::composite_rules::DowngradeConditions>,
}

/// YAML file structure
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TraitMappings {
    #[serde(default, deserialize_with = "null_as_empty")]
    pub(crate) defaults: TraitDefaults,

    #[serde(default, deserialize_with = "null_as_empty")]
    pub(crate) traits: Vec<RawTraitDefinition>,

    #[serde(default, deserialize_with = "null_as_empty")]
    pub(crate) composite_rules: Vec<RawCompositeRule>,
}

/// A section written with nothing under it (`traits:` alone on its line) is
/// YAML null, and means an empty section: the rule files have such sections
/// (130 in one feed), and serde-saphyr 2 no longer reads null as empty.
fn null_as_empty<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod empty_section_tests {
    /// A file's sections may be written with nothing under them.
    #[test]
    fn empty_sections_read_as_empty() {
        let mappings: super::TraitMappings =
            crate::yaml::from_str("defaults:\ntraits:\ncomposite_rules:\n").expect("parses");
        assert!(mappings.traits.is_empty() && mappings.composite_rules.is_empty());
    }
}
