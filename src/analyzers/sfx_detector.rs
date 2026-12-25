//! SFX installer format detection for NSIS, Inno Setup and InstallShield.
//!
//! Detects self-extracting installer formats that are heavily used in malware
//! distribution. Unlike simple overlay archives (handled by overlay.rs), these
//! formats use proprietary data blocks embedded within the PE body itself.
//!
//! # Extraction
//!
//! Extraction is attempted via system tools (`7zz`/`7z`, `innoextract`) when
//! available. InstallShield `ISSetupStream` launchers and NSIS install
//! scripts are decoded by filefacts; [`installer_members`] writes what it
//! decodes as members. A detection finding is always emitted even if
//! extraction fails or tooling is absent.

use crate::analyzers::archive::{ArchiveAnalyzer, ArchiveAnalyzerConfig};
use crate::types::{AnalysisReport, Criticality, Evidence, Finding, FindingKind};
use crate::yara_engine::YaraEngine;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;

/// Known SFX installer kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SfxKind {
    Nsis,
    InnoSetup,
    PyInstaller,
    Nuitka,
    IExpress,
    /// An InstallShield launcher carrying an `ISSetupStream`.
    InstallShield,
}

mod installer_members;

/// The installer filefacts identified in a PE (`binary.installer`) and the
/// offset its data starts at, moved back by `prefix` bytes of junk before
/// the PE the caller analyzes.
pub(crate) fn installer_from_values(
    values: &filefacts::Values,
    prefix: usize,
) -> Option<(SfxKind, Option<usize>)> {
    let kind = match values.get("binary.installer.kind")?.as_str()? {
        "nsis" => SfxKind::Nsis,
        "inno" => SfxKind::InnoSetup,
        "pyinstaller" => SfxKind::PyInstaller,
        "nuitka" => SfxKind::Nuitka,
        "iexpress" => SfxKind::IExpress,
        "installshield" => SfxKind::InstallShield,
        _ => return None,
    };
    let marker_offset = values
        .get("binary.installer.marker_offset")
        .and_then(serde_json::Value::as_u64)
        .and_then(|offset| usize::try_from(offset).ok())
        .and_then(|offset| offset.checked_sub(prefix));
    Some((kind, marker_offset))
}

/// The password an Inno Setup header carries for its own encrypted files
/// (`binary.installer.setup.embedded_password`): filefacts found it among the
/// header's strings by the installer's own password check.
pub(crate) fn inno_password(values: &filefacts::Values) -> Option<String> {
    values
        .get("binary.installer.setup.embedded_password")?
        .as_str()
        .map(str::to_string)
}

/// Result of an SFX analysis attempt.
#[derive(Debug)]
pub(crate) struct SfxResult {
    /// Findings describing extraction/parser diagnostics from external tools.
    pub extraction_findings: Vec<Finding>,
    /// Analysis report from extracted contents, if extraction succeeded.
    pub archive_report: Option<AnalysisReport>,
    /// The extractor this installer needs (7-Zip, innoextract) is not
    /// installed; the caller records `AnalysisGap::ToolMissing`.
    pub tool_missing: bool,
    /// Why some or all of the installer's contents are missing: an extractor
    /// stopped before it finished, or a bundle that did not decode. The caller
    /// passes it to [`record_incomplete`].
    pub incomplete: Option<String>,
}

/// How a run of an external extractor ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolRun {
    Succeeded,
    /// Exited unsuccessfully, or could not be started.
    Failed,
    /// Stopped by [`crate::subprocess::extract_with_timeout`].
    Killed,
}

impl ToolRun {
    fn of(result: &std::io::Result<Option<std::process::Output>>) -> Self {
        match result {
            Ok(Some(output)) if output.status.success() => Self::Succeeded,
            Ok(Some(_)) | Err(_) => Self::Failed,
            Ok(None) => Self::Killed,
        }
    }
}

pub(crate) const UNEXPECTED_LOADER_REVISION_ID: &str =
    "metadata/installer/layout::inno-setup-unexpected-loader-revision";
pub(crate) const LOADER_CHECKSUM_MISMATCH_ID: &str =
    "metadata/installer/layout::inno-setup-loader-checksum-mismatch";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InnoExtractDiagnosticKind {
    UnexpectedLoaderRevision,
    LoaderChecksumMismatch,
}

impl InnoExtractDiagnosticKind {
    fn id(self) -> &'static str {
        match self {
            Self::UnexpectedLoaderRevision => UNEXPECTED_LOADER_REVISION_ID,
            Self::LoaderChecksumMismatch => LOADER_CHECKSUM_MISMATCH_ID,
        }
    }

    fn desc(self) -> &'static str {
        match self {
            Self::UnexpectedLoaderRevision => "Unexpected setup loader revision",
            Self::LoaderChecksumMismatch => "Setup loader checksum mismatch",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InnoExtractDiagnostic {
    kind: InnoExtractDiagnosticKind,
    message: String,
}

/// Attempt to extract a detected SFX installer and analyze its contents.
///
/// Always returns an [`SfxResult`] with a detection finding. Extraction is
/// attempted via system tools and is best-effort — missing tools degrade
/// gracefully to detection-only mode. `inno_password`, from
/// [`inno_password`], opens an Inno installer's encrypted files.
/// `data_sha256` is the digest of `data` when the caller has it: an archive
/// unpacked from memory is reported under it, and is not hashed again.
#[allow(clippy::too_many_arguments)]
pub(crate) fn analyze_sfx(
    file_path: &Path,
    kind: SfxKind,
    marker_offset: Option<usize>,
    inno_password: Option<&str>,
    data: &[u8],
    data_sha256: Option<&str>,
    engine: &crate::Engine,
    yara_engine: Option<Arc<YaraEngine>>,
    archive_config: Option<&ArchiveAnalyzerConfig>,
) -> SfxResult {
    let extraction = try_extract(
        file_path,
        data,
        data_sha256,
        kind,
        engine,
        yara_engine,
        archive_config,
        marker_offset,
        inno_password,
    );
    let extraction_findings: Vec<Finding> = extraction
        .inno_diagnostics
        .iter()
        .map(build_innoextract_finding)
        .collect();

    SfxResult {
        extraction_findings,
        archive_report: extraction.archive_report,
        tool_missing: extraction.tool_missing,
        incomplete: extraction.incomplete,
    }
}

/// Unpack and analyze, beside the extraction of the PE `ctx` holds, the
/// PyInstaller archive it is forecast to carry, and hold the result for its
/// analyzer ([`crate::analysis_context::AnalysisContext::take_sfx`]).
///
/// The archive is found from the bytes alone, yet the parse names it only
/// with everything else it extracts: a 60 MB bundle's 1,100 members were
/// first unpacked 1.7 s into its scan, after the host's strings, and then
/// analyzed for a second with nothing else of the file left to do. Only
/// PyInstaller's, which unpacks in memory: the other installers run a tool
/// into a directory, some with a password the parse reads.
pub(crate) fn analyze_sfx_ahead(
    ctx: &crate::analysis_context::AnalysisContext<'_>,
    sha256: &str,
    engine: &crate::Engine,
    archive_config: &ArchiveAnalyzerConfig,
) {
    // Bytes before `MZ` move the image, and the analyzer then reads another
    // slice than this one.
    if !ctx.content.starts_with(b"MZ") {
        return;
    }
    let Some(("pyinstaller", marker_offset)) = ctx.parsed.installer_ahead() else {
        return;
    };
    let kind = SfxKind::PyInstaller;
    let result = analyze_sfx(
        ctx.path,
        kind,
        marker_offset,
        None,
        ctx.content,
        Some(sha256),
        engine,
        engine.yara().cloned(),
        Some(archive_config),
    );
    ctx.hold_sfx(crate::analysis_context::SfxAhead {
        path: ctx.path.to_path_buf(),
        kind,
        marker_offset,
        result,
    });
}

/// Unpack a cross-platform Python single-file bundle (PyInstaller or Nuitka)
/// carried by an ELF or Mach-O host and merge its members into `report`.
///
/// PE hosts go through the full SFX dispatcher in `pe.rs` (which also handles
/// NSIS, Inno Setup, InstallShield, and IExpress). Sharing this helper between
/// ELF and Mach-O keeps both Unix native binary formats identical.
#[allow(clippy::too_many_arguments)]
pub(crate) fn analyze_python_bundle(
    path: &Path,
    data: &[u8],
    values: Option<&filefacts::Values>,
    engine: &crate::Engine,
    report: &mut AnalysisReport,
    config: &ArchiveAnalyzerConfig,
    yara: Option<Arc<YaraEngine>>,
) {
    let Some((kind @ (SfxKind::Nuitka | SfxKind::PyInstaller), marker_offset)) =
        values.and_then(|values| installer_from_values(values, 0))
    else {
        return;
    };
    let sfx = analyze_sfx(
        path,
        kind,
        marker_offset,
        None,
        data,
        None,
        engine,
        yara,
        Some(config),
    );
    report.findings.extend(sfx.extraction_findings);
    if sfx.tool_missing {
        report
            .analysis_gaps
            .record(crate::types::AnalysisGap::ToolMissing);
    }
    if let Some(reason) = sfx.incomplete {
        record_incomplete(report, &reason);
    }
    if let Some(child) = sfx.archive_report {
        report.findings.extend(child.findings);
        let parent = path.to_string_lossy();
        let parent_prefix = format!("{parent}{}", crate::types::file_analysis::ARCHIVE_DELIMITER);
        for mut file in child.files {
            if !file.path.starts_with(&parent_prefix) {
                file.path = crate::types::file_analysis::encode_archive_path(&parent, &file.path);
            }
            report.files.push(file);
        }
        for mut entry in child.archive_contents {
            if !entry
                .path
                .contains(crate::types::file_analysis::ARCHIVE_DELIMITER)
            {
                entry.path = crate::types::file_analysis::encode_archive_path(&parent, &entry.path);
            }
            report.archive_contents.push(entry);
        }
        if let Some(inner_kv) = child.values_tree
            && let serde_json::Value::Object(map) = *inner_kv
        {
            for (ns, value) in map {
                report.merge_kv_subtree(&ns, value);
            }
        }
        for tool in child.metadata.tools_used {
            if !report.metadata.tools_used.contains(&tool) {
                report.metadata.tools_used.push(tool);
            }
        }
    }
}

/// Mark `report` as missing an installer's contents for `reason`. Without
/// this the report reads as a complete analysis, and an installer built to
/// stall or break its extractor would pass as one with nothing inside.
pub(crate) fn record_incomplete(report: &mut AnalysisReport, reason: &str) {
    report
        .analysis_gaps
        .record(crate::types::AnalysisGap::ExtractionPartial);
    report
        .metadata
        .errors
        .push(format!("installer extraction incomplete: {reason}"));
}

fn stopped(tool: &str) -> String {
    format!("{tool} was stopped (deadline, stall, size budget, or cancellation)")
}

#[derive(Default)]
struct SfxExtraction {
    archive_report: Option<AnalysisReport>,
    inno_diagnostics: Vec<InnoExtractDiagnostic>,
    tool_missing: bool,
    incomplete: Option<String>,
}

fn build_innoextract_finding(diagnostic: &InnoExtractDiagnostic) -> Finding {
    Finding {
        precomputed_spans: None,
        src: None,
        kind: FindingKind::Capability,
        id: diagnostic.kind.id().to_string().into(),
        desc: diagnostic.kind.desc().to_string().into(),
        conf: 0.95,
        crit: Criticality::Suspicious,
        mbc: None,
        attack: Some("T1027.009".into()),
        evidence: vec![Evidence {
            method: "innoextract".to_string(),
            source: "sfx_detector".to_string(),
            value: diagnostic.message.clone(),
            ..Default::default()
        }],
        match_count: 1,
        trait_refs: vec![],
        source_file: None,
        downgraded: false,
    }
}

/// Try to extract the SFX contents using system tools.
#[allow(clippy::too_many_arguments)]
fn try_extract(
    file_path: &Path,
    data: &[u8],
    data_sha256: Option<&str>,
    kind: SfxKind,
    engine: &crate::Engine,
    yara_engine: Option<Arc<YaraEngine>>,
    archive_config: Option<&ArchiveAnalyzerConfig>,
    marker_offset: Option<usize>,
    inno_password: Option<&str>,
) -> SfxExtraction {
    // Bound nested Nuitka bundles, including those reached through encoded PEs.
    if kind == SfxKind::Nuitka
        && (file_path.to_string_lossy().matches("!!").count() >= 8
            || archive_config.is_some_and(|config| config.depth() >= 3))
    {
        return SfxExtraction::default();
    }
    // PyInstaller path: extract + analyze entirely in memory, no tmpdir.
    if kind == SfxKind::PyInstaller {
        return match analyze_pyinstaller_in_memory(
            data,
            data_sha256,
            file_path,
            engine,
            yara_engine,
            archive_config,
        ) {
            Ok(report) => SfxExtraction {
                archive_report: Some(report),
                ..SfxExtraction::default()
            },
            Err(err) => SfxExtraction {
                incomplete: Some(err.to_string()),
                ..SfxExtraction::default()
            },
        };
    }

    // Distinct prefix from the archive extractor's: both sites strand dirs on
    // an abnormal exit, and identical names would make the two leaks
    // indistinguishable on disk. See archive/mod.rs for the full reasoning.
    let Some(tmp) = tempfile::Builder::new()
        .prefix("cleave-sfx-")
        .tempdir()
        .ok()
    else {
        return SfxExtraction::default();
    };

    // Always give an external extractor a private copy of the bytes Cleave
    // actually analyzed. Archive members commonly carry only a logical path,
    // and trusting a same-sized file at that path can make an attacker-selected
    // member redirect extraction to an unrelated file in Cleave's working
    // directory. Native extractors read `data` directly.
    let materialized_input = match kind {
        SfxKind::Nsis | SfxKind::IExpress | SfxKind::InnoSetup => {
            match materialize_extraction_input(data) {
                Ok(input) => Some(input),
                Err(_) => return SfxExtraction::default(),
            }
        }
        SfxKind::Nuitka | SfxKind::InstallShield | SfxKind::PyInstaller => None,
    };
    let extraction_path = materialized_input
        .as_ref()
        .map(tempfile::NamedTempFile::path);
    // The external extractor this kind needs, when it is not installed: the
    // report then lacks the installer's contents and must not be cached.
    let tool_missing = match kind {
        SfxKind::Nsis | SfxKind::IExpress => sevenzip_cmd().is_none(),
        SfxKind::InnoSetup => innoextract_cmd().is_none(),
        SfxKind::Nuitka | SfxKind::InstallShield | SfxKind::PyInstaller => false,
    };

    let cancelled = archive_config.and_then(ArchiveAnalyzerConfig::cancellation);
    let mut inno_diagnostics = vec![];
    let mut incomplete = None;
    let mut sevenzip = |input: &Path| {
        let run = run_7z(input, tmp.path(), cancelled);
        if run == ToolRun::Killed {
            incomplete = Some(stopped("7-Zip"));
        }
        run == ToolRun::Succeeded
    };
    let extracted = match kind {
        SfxKind::Nsis => {
            // The files come from 7-Zip; the install script, which 7-Zip
            // leaves out, is decoded natively from the header.
            let files = extraction_path.is_some_and(&mut sevenzip);
            let script = installer_members::write_nsis_script(data, file_path, tmp.path());
            files || script
        }
        SfxKind::IExpress => extraction_path.is_some_and(&mut sevenzip),
        SfxKind::Nuitka => marker_offset.is_some_and(|offset| {
            // Members before a malformed record are still worth reading.
            if let Err(err) = extract_nuitka_to(data, offset, tmp.path()) {
                incomplete = Some(format!("Nuitka payload: {err}"));
            }
            std::fs::read_dir(tmp.path()).is_ok_and(|mut members| members.next().is_some())
        }),
        SfxKind::InstallShield => marker_offset
            .and_then(|offset| data.get(offset..))
            .is_some_and(|stream| {
                let members = installer_members::extract_installshield(stream, file_path, tmp.path());
                tracing::info!(path = %file_path.display(), members, "extracted InstallShield ISSetupStream");
                members > 0
            }),
        SfxKind::InnoSetup => match (innoextract_cmd(), extraction_path) {
            (Some(innoextract), Some(input)) => {
                let result =
                    run_innoextract(&innoextract, input, tmp.path(), inno_password, cancelled);
                inno_diagnostics = result.diagnostics;
                if result.run == ToolRun::Killed {
                    incomplete = Some(stopped("innoextract"));
                }
                result.run == ToolRun::Succeeded
            }
            _ => false,
        },
        SfxKind::PyInstaller => {
            // Early return above ensures this is unreachable.
            return SfxExtraction::default();
        }
    };

    if !extracted {
        return SfxExtraction {
            archive_report: None,
            inno_diagnostics,
            tool_missing,
            incomplete,
        };
    }

    SfxExtraction {
        archive_report: analyze_dir(tmp.path(), file_path, engine, yara_engine, archive_config),
        inno_diagnostics,
        tool_missing,
        incomplete,
    }
}

/// Return a private, extractor-readable copy of the exact bytes being analyzed.
fn materialize_extraction_input(data: &[u8]) -> std::io::Result<tempfile::NamedTempFile> {
    let mut materialized = tempfile::Builder::new().suffix(".exe").tempfile()?;
    materialized.write_all(data)?;
    materialized.flush()?;
    Ok(materialized)
}

fn analyze_pyinstaller_in_memory(
    data: &[u8],
    data_sha256: Option<&str>,
    file_path: &Path,
    engine: &crate::Engine,
    yara_engine: Option<Arc<YaraEngine>>,
    archive_config: Option<&ArchiveAnalyzerConfig>,
) -> anyhow::Result<AnalysisReport> {
    let mut analyzer = ArchiveAnalyzer::new();
    if let Some(config) = archive_config {
        analyzer = config.apply(analyzer);
    }
    analyzer = analyzer.with_all_files_members();
    analyzer = analyzer.with_engine(engine.clone());
    if let Some(engine) = yara_engine {
        analyzer = analyzer.with_yara_arc(engine);
    }
    analyzer.analyze_pyinstaller_bytes(data, data_sha256, file_path)
}

pub(crate) fn innoextract_cmd() -> Option<std::path::PathBuf> {
    static CHOICE: OnceLock<std::path::PathBuf> = OnceLock::new();
    crate::subprocess::probed_tool(&CHOICE, &["innoextract"], &["--version"])
}

pub(crate) fn sevenzip_cmd() -> Option<std::path::PathBuf> {
    static CHOICE: OnceLock<std::path::PathBuf> = OnceLock::new();
    crate::subprocess::probed_tool(&CHOICE, &["7zz", "7z", "7za", "7zr"], &["i"])
}

pub(crate) fn run_7z(src: &Path, out: &Path, cancelled: Option<&AtomicBool>) -> ToolRun {
    let Some(command) = sevenzip_cmd() else {
        return ToolRun::Failed;
    };
    let mut command = std::process::Command::new(command);
    command
        .args(["x", "-y", &format!("-o{}", out.display()), "--"])
        .arg(src)
        // No stdin: an encrypted archive would otherwise wait at a password
        // prompt until the timeout.
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    crate::subprocess::scrub_env(&mut command);
    ToolRun::of(&crate::subprocess::extract_with_timeout(
        &mut command,
        crate::subprocess::EXTRACT_TIMEOUT,
        crate::subprocess::EXTRACT_STALL_TIMEOUT,
        out,
        crate::analyzers::archive::MAX_TOTAL_SIZE,
        cancelled,
    ))
}

struct InnoExtractResult {
    run: ToolRun,
    diagnostics: Vec<InnoExtractDiagnostic>,
}

fn run_innoextract(
    command: &Path,
    src: &Path,
    out: &Path,
    password: Option<&str>,
    cancelled: Option<&AtomicBool>,
) -> InnoExtractResult {
    let mut extract = std::process::Command::new(command);
    extract.arg("--extract").arg("--output-dir").arg(out);
    // One `--password=` argument, so a password that starts with `-` stays
    // the option's value.
    if let Some(password) = password {
        extract.arg(format!("--password={password}"));
    }
    extract
        .arg("--")
        .arg(src)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    crate::subprocess::scrub_env(&mut extract);
    let result = crate::subprocess::extract_with_timeout(
        &mut extract,
        crate::subprocess::EXTRACT_TIMEOUT,
        crate::subprocess::EXTRACT_STALL_TIMEOUT,
        out,
        crate::analyzers::archive::MAX_TOTAL_SIZE,
        cancelled,
    );
    // Killed, or failed to start: no diagnostics to judge.
    let diagnostics = match &result {
        Ok(Some(output)) => {
            classify_innoextract_diagnostics(&String::from_utf8_lossy(&output.stderr))
        }
        Ok(None) | Err(_) => vec![],
    };
    InnoExtractResult {
        run: ToolRun::of(&result),
        diagnostics,
    }
}

fn classify_innoextract_diagnostics(output: &str) -> Vec<InnoExtractDiagnostic> {
    let mut diagnostics = vec![];
    let lower = output.to_ascii_lowercase();

    for (needle, kind) in [
        (
            "unexpected setup loader revision",
            InnoExtractDiagnosticKind::UnexpectedLoaderRevision,
        ),
        (
            "setup loader checksum mismatch",
            InnoExtractDiagnosticKind::LoaderChecksumMismatch,
        ),
    ] {
        if let Some(message) = matching_diagnostic_line(output, &lower, needle) {
            diagnostics.push(InnoExtractDiagnostic { kind, message });
        }
    }
    diagnostics
}

fn matching_diagnostic_line(output: &str, lower_output: &str, needle: &str) -> Option<String> {
    let start = lower_output.find(needle)?;
    let line_start = output[..start].rfind('\n').map_or(0, |pos| pos + 1);
    let line_end = output[start..]
        .find('\n')
        .map_or(output.len(), |pos| start + pos);
    Some(truncate_diagnostic(output[line_start..line_end].trim()))
}

fn truncate_diagnostic(message: &str) -> String {
    const MAX_DIAGNOSTIC_LEN: usize = 240;
    if message.len() <= MAX_DIAGNOSTIC_LEN {
        return message.to_string();
    }

    let mut end = MAX_DIAGNOSTIC_LEN;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &message[..end])
}

/// Analyze the extracted directory directly with ArchiveAnalyzer.
fn analyze_dir(
    dir: &Path,
    original_path: &Path,
    engine: &crate::Engine,
    yara_engine: Option<Arc<YaraEngine>>,
    archive_config: Option<&ArchiveAnalyzerConfig>,
) -> Option<AnalysisReport> {
    let mut analyzer = ArchiveAnalyzer::new();
    if let Some(config) = archive_config {
        analyzer = config.apply(analyzer);
    }
    analyzer = analyzer.with_all_files_members();
    analyzer = analyzer.with_engine(engine.clone());
    if let Some(engine) = yara_engine {
        analyzer = analyzer.with_yara_arc(engine);
    }

    analyzer
        .analyze_extracted_directory(dir, original_path)
        .ok()
}

/// Extract the Nuitka payload that starts `offset` bytes into
/// `data` into `out`, one new file per member. `unpack::nuitka` validates
/// every name and bounds the output; members stream straight to disk.
fn extract_nuitka_to(data: &[u8], offset: usize, out: &Path) -> std::io::Result<()> {
    unpack::nuitka::extract(data, offset, |relative, member| {
        let path = out.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        std::io::copy(member, &mut file).map(drop)
    })
    .map(drop)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
