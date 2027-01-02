//! Regression guard for XOR detection in source.
//!
//! stng's XOR scanners are built for binaries and run only on binary input:
//! they recovered nothing from real-world source, and only noise from benign
//! source. XOR in source is matched in the syntax tree instead. Each fixture
//! in `testdata/xor/` pairs a single-byte-XOR payload with a genuine `^`-based
//! decoder, which a tree-sitter rule must be able to find.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::support::{analyze_with_rules, trait_crit};

const RULES: &str = r#"
defaults:
  platforms: [all]
  crit: notable
  conf: 1.0
traits:
  - id: js-charcode-xor
    desc: JavaScript XORs a character code
    for: [javascript]
    if:
      type: tree-sitter
      query: '(binary_expression left: (call_expression) operator: "^" right: (identifier)) @xor'
  - id: python-byte-xor
    desc: Python XORs bytes in a comprehension
    for: [python]
    if:
      type: tree-sitter
      query: '(generator_expression body: (binary_operator operator: "^")) @xor'
"#;

#[test]
fn xor_decoders_in_source_match_syntax_rules() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/xor");
    for (name, id) in [
        ("xor_loader.js", "js-charcode-xor"),
        ("xor_base64_stealer.py", "python-byte-xor"),
    ] {
        let report = analyze_with_rules(RULES, &dir.join(name));
        assert!(trait_crit(&report, id).is_some(), "{name}: {report}");
    }
}
