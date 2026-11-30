//! Bounded per-file analysis diagnostics, separate from malware findings.
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU16, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
/// Why an analysis query could not establish complete evidence.
pub enum AnalysisGap {
    /// No flow producer was available for a requested query.
    FlowUnavailable,
    /// The producer's graph schema is newer or unsupported.
    FlowSchemaUnsupported,
    /// The producer reported a parse, syntax, or resource limitation.
    FlowGraphLimited,
    /// A symbol call or argument could not be associated with the graph.
    FlowCallUnavailable,
    /// A requested object field could not be fully resolved.
    FlowFieldUnavailable,
    /// Value traversal encountered unknown evidence or exhausted a budget.
    FlowQueryIncomplete,
    /// Additional diagnostic-only member records were elided from compact output.
    ReportRetentionLimited,
    /// An embedded script or compiled module exceeded analysis limits.
    EmbeddedSourceIncomplete,
    /// Rule evaluation ran past its wall-clock deadline. Conditions checked
    /// after it report no match, so findings may be missing, and how many
    /// depends on how loaded the machine was: the report is not cached.
    EvaluationDeadline,
    /// The source parse hit filefacts' wall-clock backstop or was cancelled,
    /// so the AST facts (calls, imports, literals) are missing for this run
    /// only. A later run may parse: the report is not cached.
    SourceParseIncomplete,
    /// An archive could only be read in part: members were skipped or failed
    /// to extract. Each problem is in the report's `metadata.errors`.
    ExtractionPartial,
    /// Decoding or carving stopped at a nesting limit. The limit counts from
    /// where the analysis started, so the same bytes reached through fewer
    /// containers analyze further: the report is not cached.
    NestingLimit,
    /// A YARA scan timed out, failed or panicked, so its matches are missing
    /// for this run only: the report is not cached.
    YaraIncomplete,
    /// A temporary file a decoded or embedded child is analyzed from could
    /// not be written, so that child is missing for this run only: the
    /// report is not cached.
    IoFailure,
    /// An external extractor the file needed (UPX, 7-Zip, innoextract) is
    /// not installed, so what it would have unpacked is missing. The report
    /// is not cached: a host that installs the tool analyzes the file in
    /// full, and no host pays to look for tools a file never needed.
    ToolMissing,
}

const ALL: [AnalysisGap; 15] = [
    AnalysisGap::FlowUnavailable,
    AnalysisGap::FlowSchemaUnsupported,
    AnalysisGap::FlowGraphLimited,
    AnalysisGap::FlowCallUnavailable,
    AnalysisGap::FlowFieldUnavailable,
    AnalysisGap::FlowQueryIncomplete,
    AnalysisGap::ReportRetentionLimited,
    AnalysisGap::EmbeddedSourceIncomplete,
    AnalysisGap::EvaluationDeadline,
    AnalysisGap::SourceParseIncomplete,
    AnalysisGap::ExtractionPartial,
    AnalysisGap::NestingLimit,
    AnalysisGap::YaraIncomplete,
    AnalysisGap::IoFailure,
    AnalysisGap::ToolMissing,
];

impl AnalysisGap {
    /// Stable diagnostic label, independent of taxonomy identifiers.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::FlowUnavailable => "flow-unavailable",
            Self::FlowSchemaUnsupported => "flow-schema-unsupported",
            Self::FlowGraphLimited => "flow-graph-limited",
            Self::FlowCallUnavailable => "flow-call-unavailable",
            Self::FlowFieldUnavailable => "flow-field-unavailable",
            Self::FlowQueryIncomplete => "flow-query-incomplete",
            Self::ReportRetentionLimited => "report-retention-limited",
            Self::EmbeddedSourceIncomplete => "embedded-source-incomplete",
            Self::EvaluationDeadline => "evaluation-deadline",
            Self::SourceParseIncomplete => "source-parse-incomplete",
            Self::ExtractionPartial => "extraction-partial",
            Self::NestingLimit => "nesting-limit",
            Self::YaraIncomplete => "yara-incomplete",
            Self::IoFailure => "io-failure",
            Self::ToolMissing => "tool-missing",
        }
    }
}

/// Parallel evaluators share their report, not a process-global warning sink.
/// Clone takes a snapshot: subsequent scans cannot contaminate a cached copy.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(from = "Vec<AnalysisGap>", into = "Vec<AnalysisGap>")]
pub struct AnalysisGaps(AtomicU16);

impl AnalysisGaps {
    /// Record a gap without allocating or duplicating diagnostics.
    pub fn record(&self, gap: AnalysisGap) {
        self.0.fetch_or(1 << gap as u16, Ordering::Relaxed);
    }
    /// Whether `gap` has been recorded.
    pub fn contains(&self, gap: AnalysisGap) -> bool {
        self.0.load(Ordering::Relaxed) & (1 << gap as u16) != 0
    }
    /// Whether no gaps have been recorded; this is not a safety verdict.
    pub fn is_empty(&self) -> bool {
        self.0.load(Ordering::Relaxed) == 0
    }
    /// Iterate over a stable snapshot of the recorded gaps.
    pub fn iter(&self) -> impl Iterator<Item = AnalysisGap> {
        let bits = self.0.load(Ordering::Relaxed);
        ALL.into_iter()
            .filter(move |gap| bits & (1 << *gap as u16) != 0)
    }
}
impl Clone for AnalysisGaps {
    fn clone(&self) -> Self {
        Self(AtomicU16::new(self.0.load(Ordering::Relaxed)))
    }
}
impl From<Vec<AnalysisGap>> for AnalysisGaps {
    fn from(gaps: Vec<AnalysisGap>) -> Self {
        let result = Self::default();
        for gap in gaps {
            result.record(gap);
        }
        result
    }
}
impl From<AnalysisGaps> for Vec<AnalysisGap> {
    fn from(gaps: AnalysisGaps) -> Self {
        gaps.iter().collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[test]
    fn parallel_gaps_are_bounded_serializable_and_snapshot_cloned() {
        let gaps = AnalysisGaps::default();
        std::thread::scope(|s| {
            for gap in ALL {
                let gaps = &gaps;
                s.spawn(move || {
                    for _ in 0..100 {
                        gaps.record(gap);
                    }
                });
            }
        });
        assert_eq!(gaps.iter().count(), ALL.len());
        let json = serde_json::to_string(&gaps).unwrap();
        let restored: AnalysisGaps = serde_json::from_str(&json).unwrap();
        assert_eq!(serde_json::to_string(&restored).unwrap(), json);
        let empty = AnalysisGaps::default();
        let copy = empty.clone();
        empty.record(AnalysisGap::FlowUnavailable);
        assert!(copy.is_empty());
    }
}
