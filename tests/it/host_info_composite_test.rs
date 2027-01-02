//! A `needs:` composite fires once enough of its legs match strings in the
//! file, and records the legs it fired on.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::support::{analyze_with_rules, trait_crit};

const RULES: &str = r#"
defaults:
  for: [all]
  platforms: [all]
  crit: notable
  conf: 1.0
traits:
  - id: lanip-label
    desc: LAN address label
    if: {type: text, substr: "LanIP:"}
  - id: gateway-label
    desc: Gateway address label
    if: {type: text, substr: "GateWay:"}
  - id: osinfo-label
    desc: Operating system label
    if: {type: text, substr: "OSInfo:"}
  - id: userame-label-typo
    desc: Misspelled user name label
    if: {type: text, substr: "Userame:"}
composite_rules:
  - id: host-info-strings
    desc: Labels of a host information report
    crit: suspicious
    needs: 3
    any:
      - id: lanip-label
      - id: gateway-label
      - id: osinfo-label
      - id: userame-label-typo
"#;

fn analyze(text: &str) -> serde_json::Value {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report.txt");
    std::fs::write(&path, text).unwrap();
    analyze_with_rules(RULES, &path)
}

#[test]
fn needs_composite_fires_on_enough_legs_and_records_them() {
    const SUSPICIOUS: i64 = 4;
    let report =
        analyze("LanIP: 192.168.1.1\nGateWay: 192.168.1.254\nOSInfo: Linux\nUserame: root\n");
    assert_eq!(
        trait_crit(&report, "host-info-strings"),
        Some(SUSPICIOUS),
        "{report}"
    );
    let traits = report["files"][0]["traits"].as_array().unwrap();
    let composite = traits
        .iter()
        .find(|t| t["id"] == "host-info-strings")
        .unwrap();
    let legs = composite["uses"].as_array().expect("composite edges");
    assert!(legs.len() >= 3, "{report}");

    let report = analyze("LanIP: 192.168.1.1\nGateWay: 192.168.1.254\n");
    assert!(trait_crit(&report, "lanip-label").is_some(), "{report}");
    assert_eq!(trait_crit(&report, "host-info-strings"), None, "{report}");
}
