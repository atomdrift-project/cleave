//! Capability mapping and trait evaluation system.
//!
//! This module provides the infrastructure for mapping binary/script features to
//! security capabilities and behaviors. It consists of:
//!
//! - **Indexes**: Performance optimization structures for fast trait lookup
//! - **Models**: YAML parsing structures and data models
//! - **Parsing**: Default application and type parsing
//! - **Validation**: Rule validation and precision analysis
//! - **Mapper**: Core CapabilityMapper implementation
//!
//! ## Architecture
//!
//! The capability system works in layers:
//!
//! 1. **Symbol Mapping**: Direct symbol name → capability ID lookups
//! 2. **Trait Definitions**: Pattern-based atomic trait detection (strings, YARA, AST)
//! 3. **Composite Rules**: Combine traits using boolean logic to detect behaviors
//!
//! ## Public API
//!
//! The main entry point is `CapabilityMapper`:
//! - `CapabilityMapper::load(LoadOptions)` / `try_new()` - Load from the traits directory or a YAML file
//! - `mapper.evaluate_traits()` - Evaluate atomic traits against a report
//! - `mapper.evaluate_composite_rules()` - Evaluate composite rules

pub(crate) mod derivation_memo;
pub(crate) mod diff_rules;
mod error_formatting;
pub(crate) mod indexes;
pub(crate) mod keyed_text;
mod mapper;
#[cfg(feature = "lint")]
pub(crate) use mapper::change_scope::scope_key;
mod models;
mod parsing;
pub(crate) mod precision;
#[cfg(feature = "lint")]
pub(crate) mod validation;

// Re-export public API (allow unreachable_pub: accessible via lib crate)
#[allow(unreachable_pub)]
pub(crate) use mapper::AnalysisBorrow;
pub(crate) use mapper::TraitIdMap;
pub(crate) use mapper::evaluate_merged::RAW_GATE_MAX_BYTES;
pub(crate) use mapper::evaluate_merged::merge_filefacts_context;
pub(crate) use mapper::evaluate_traits::ByteSweeps;
pub(crate) use mapper::evaluate_traits::log_raw_gate_stats;
pub(crate) use mapper::evaluate_traits::record_ast_kind_node;
pub(crate) use mapper::filters::Citations;
pub(crate) use mapper::imports::is_dynamic_import_ref;
pub(crate) use mapper::tables::Tables as RuleTables;
#[allow(unreachable_pub)]
pub use mapper::{CapabilityMapper, LoadOptions};
pub(crate) use parsing::parse_file_types;

// Test module needs access to internal types
// It tests the linter's checks alongside loading.
#[cfg(all(test, feature = "lint"))]
mod tests;

#[cfg(test)]
mod mapper_test;

#[cfg(test)]
mod filter_low_value_any_test;
