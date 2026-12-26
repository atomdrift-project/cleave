//! What a release changed, judged: the output of the drift rules.
//!
//! [`super::DiffReportV1`] says what is different between two versions. This
//! says what to make of it. The two are kept apart so that a reader who wants
//! a scan's own findings never meets one that needed an older version to
//! exist.

use super::traits_findings::Finding;
use serde::{Deserialize, Serialize};

/// The drift rules' findings over one diff.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Drift {
    /// What the two sides say the change is.
    pub release: Release,
    /// The files a drift rule had something to say about, by path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileDrift>,
}

/// One file's drift findings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileDrift {
    /// The file's path, as in the diff's own entry for it.
    pub path: String,
    /// Its detected type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_type: Option<String>,
    /// What the drift rules found, in rule order.
    pub findings: Vec<Finding>,
}

/// How large a change the two sides declare themselves to be.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    /// The unit of change.
    pub unit: Unit,
    /// How many of that unit: `5.4.5` to `5.6.0` is two minor releases, and a
    /// pull request of four commits is four. Zero where there is no distance.
    #[serde(default, skip_serializing_if = "super::is_zero_u64")]
    pub steps: u64,
}

/// The kinds of change, named as rules read them (`delta.unit`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Unit {
    /// One commit against its parent, or a working tree against its commit.
    Commit,
    /// A pull request, from its merge base to its head.
    Pr,
    /// The same version numbers, a later prerelease or the release itself.
    Prerelease,
    /// The third version component, or any after it, went up.
    Patch,
    /// The second version component went up.
    Minor,
    /// The first version component went up.
    Major,
    /// One version, on both sides.
    Same,
    /// The version went backwards.
    Downgrade,
    /// No version could be read on one side or the other.
    #[default]
    Unknown,
}

impl Unit {
    /// Every unit, in declaration order.
    pub const ALL: [Self; 9] = [
        Self::Commit,
        Self::Pr,
        Self::Prerelease,
        Self::Patch,
        Self::Minor,
        Self::Major,
        Self::Same,
        Self::Downgrade,
        Self::Unknown,
    ];

    /// The name rules and reports use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Pr => "pr",
            Self::Prerelease => "prerelease",
            Self::Patch => "patch",
            Self::Minor => "minor",
            Self::Major => "major",
            Self::Same => "same",
            Self::Downgrade => "downgrade",
            Self::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for Unit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
