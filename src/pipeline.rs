//! The single-file analysis pipeline.

// Split out of the parent module for size; it shares the parent's namespace.
#[allow(clippy::wildcard_imports)]
use super::*;

/// Maximum recursion depth for nested payload analysis.
/// Each level adds a full analysis stack frame; 8 levels is generous for
/// legitimate multi-layer encoding while preventing stack overflows from
/// adversarial nesting (e.g., base64-in-hex-in-base64 ad infinitum).
pub(super) const MAX_ANALYSIS_DEPTH: u32 = 8;

/// Extract a human-readable message from a panic payload (`String` or `&str`).
///
/// `std::panic::catch_unwind` hands back the payload as `Box<dyn Any + Send>`;
/// the standard panic machinery boxes either a `String` (from `format!`-style
/// panics) or a `&'static str`, so those two cases cover every panic we raise.
pub(crate) fn panic_payload_message(payload: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else {
        "unknown panic".to_string()
    }
}

/// Analyze one file under `engine`: the core every single-file entry point
/// converges on. `preloaded` and `precomputed_sha256` let a caller that
/// already read and hashed the file for a cache lookup skip doing it twice,
/// a non-trivial cost on large inputs. The report carries `engine`, so a
/// later [`AnalysisReport::finalize`] folds it under the same rules.
pub(super) fn analyze_file_with_engine<P: AsRef<Path>>(
    path: P,
    options: &AnalysisOptions,
    engine: &Engine,
    preloaded: Option<file_io::FileData>,
    precomputed_sha256: Option<String>,
) -> Result<AnalysisReport> {
    let path = path.as_ref();
    // Every public single-file entry point converges here, including workers
    // that call `analyze_file` concurrently from independent blocking tasks.
    // Keeping the top-level counter only in directory-scan wrappers missed
    // exactly that worker case: the counter stayed at zero, so all 24 analyses
    // independently enabled nested trait/YARA/AC `par_iter`s over the same
    // global Rayon pool. Besides severe head-of-line starvation, each Rayon
    // thread then retained regex scratch from many unrelated analyses.
    let _in_flight = crate::rayon_nest::enter_toplevel_analysis_on(options.dedicated_pool);

    // Catch panics from any analyzer so a single malformed or adversarial file
    // (e.g. a header offset pointing past EOF that trips unchecked slice
    // indexing) can't unwind across the caller's thread boundary — a rayon
    // worker or a tokio `spawn_blocking` task — and take down unrelated work.
    // Library callers instead get a plain `Err` they can classify and log. The
    // per-frame `ThreadLocalCacheClearGuard` inside the analysis still runs
    // during the unwind, so thread-local caches are left clean before we return.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        analyze_file_with_resources_at_depth(
            path,
            options,
            engine,
            preloaded,
            precomputed_sha256,
            0,
            None,
        )
    }));

    // Tree-sitter queries first compile during analysis; keep what they
    // taught the derivation memo so the next process can skip them.
    // Batch fixture validation persists once when the session ends instead of
    // serializing ~20 MB of bincode after every fixture across 16 workers.
    if !crate::validation_performance::running_fixtures() {
        crate::capabilities::derivation_memo::persist();
    }
    match outcome {
        Ok(result) => result.map(|mut report| {
            report.engine = Some(engine.clone());
            report
        }),
        Err(payload) => {
            let message = panic_payload_message(&payload);
            tracing::error!(
                path = %path.display(),
                panic = %message,
                "analyzer panicked; recovered as error",
            );
            Err(anyhow::anyhow!(
                "analysis panicked for {}: {message}",
                path.display()
            ))
        }
    }
}

/// Re-stamp path-derived values on a cache-hit report.
///
/// The analysis cache is keyed by content hash, so a hit may originate from an
/// identical-bytes file with a *different name*; `file.basename`/`file.stem`
/// in the cached values tree describe the cache donor, not the file being
/// analyzed. Observed symptom: `cleave diff` of two identical files reported a
/// phantom `file.basename` change against an unrelated donor's name.
pub(crate) fn restamp_path_derived_values(report: &mut AnalysisReport, path: &Path) {
    let name = path.file_name().and_then(|n| n.to_str());
    let stem = path.file_stem().and_then(|s| s.to_str());

    // Reports reconstructed from the cross-context FileAnalysis cache carry
    // only flattened member kv; their values_tree was intentionally dropped.
    // Re-stamp that representation too, otherwise identical bytes reused under
    // another archive path retain the cache donor's name and create a phantom
    // kv diff.
    if let Some(kv) = report.cached_member_kv.as_mut() {
        if let Some(name) = name
            && let Some(basename) = kv.get_mut("file.basename")
        {
            *basename = serde_json::Value::String(name.to_string());
        }
        if let Some(stem) = stem
            && let Some(value) = kv.get_mut("file.stem")
        {
            *value = serde_json::Value::String(stem.to_string());
        }
    }

    let Some(file_values) = report
        .values_tree
        .as_deref_mut()
        .and_then(|tree| tree.get_mut("file"))
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    if let Some(name) = name
        && let Some(basename) = file_values.get_mut("basename")
    {
        *basename = serde_json::Value::String(name.to_string());
    }
    // `Path::file_stem` matches the extractor's stem convention: leading-dot
    // names keep the dot, and only the last extension is stripped.
    if let Some(s) = stem
        && let Some(stem) = file_values.get_mut("stem")
    {
        *stem = serde_json::Value::String(s.to_string());
    }
}

/// Re-stamp `parent.type` metadata when an archive member's cached report is
/// reused across two undistinguished archive formats (e.g. a `.whl` zip and a
/// `.tar.gz` sdist sharing identical `.py` bytes).
pub(crate) fn restamp_lineage_parent(
    report: &mut AnalysisReport,
    lineage: Option<&crate::analyzers::Lineage>,
) {
    let Some(lineage) = lineage else { return };
    let parent_ft = crate::composite_rules::FileType::from_str(lineage.parent.label());
    let parent_label = parent_ft.label();
    report.parent_type = Some(parent_ft);
    if let Some(kv) = report.cached_member_kv.as_mut()
        && let Some(value) = kv.get_mut("parent.type")
    {
        *value = serde_json::Value::String(parent_label.to_string());
    }
    if let Some(parent_values) = report
        .values_tree
        .as_deref_mut()
        .and_then(|tree| tree.get_mut("parent"))
        .and_then(serde_json::Value::as_object_mut)
        && let Some(value) = parent_values.get_mut("type")
    {
        *value = serde_json::Value::String(parent_label.to_string());
    }
    for finding in &mut report.findings {
        for evidence in &mut finding.evidence {
            if evidence.location.as_deref() == Some("value:parent.type")
                && evidence.method == "value"
            {
                evidence.value = parent_label.to_string();
            }
        }
    }
}

/// Synthesize an `AnalysisReport` from a cached `FileAnalysis` (cross-context file cache hit).
pub(crate) fn report_from_file_analysis(
    fa: types::FileAnalysis,
    path: String,
) -> types::AnalysisReport {
    use types::TargetInfo;
    // Exhaustive on purpose: a new `FileAnalysis` field is a compile error
    // here until someone decides whether a cache replay restores it.
    let types::FileAnalysis {
        file_type,
        size,
        sha256,
        arch,
        traits,
        findings,
        suppressions,
        context,
        structure,
        strings,
        imports,
        exports,
        functions,
        sections,
        syscalls,
        yara_matches,
        filefacts,
        analysis_gaps,
        filefacts_metrics,
        identity,
        kv,
        // Placement and derived output, recomputed when the report is folded
        // back into a file entry.
        id: _,
        path: _,
        parent_id: _,
        depth: _,
        rel: _,
        via: _,
        role: _,
        score: _,
        counts: _,
        encoding: _,
        formula: _,
        composite_sources: _,
        precompact_facts: _,
        precompact_refs: _,
    } = fa;
    let target = TargetInfo {
        path,
        file_type,
        size_bytes: size,
        sha256,
        architectures: arch.map(|a| vec![a]),
    };
    let mut report = types::AnalysisReport::new(target);
    // Every caller synthesizes from a file-analysis cache entry, so the report
    // is a replay rather than a fresh pass.
    report.cache_hit = true;
    report.traits = traits;
    report.findings = findings;
    report.suppressions = suppressions;
    report.context = context;
    report.structure = structure;
    report.strings = strings;
    report.imports = imports;
    report.exports = exports;
    report.functions = functions;
    report.sections = sections;
    report.syscalls = syscalls;
    report.yara_matches = yara_matches;
    report.filefacts = filefacts;
    report.analysis_gaps = analysis_gaps;
    report.filefacts_metrics = filefacts_metrics;
    report.identity = identity;
    // The compact member cache stores kv already flattened (no `values_tree`).
    // Carry it through so `into_file_analysis` restores it verbatim rather than
    // yielding empty kv — the diff reads both `identity` and `kv`, and dropping
    // them made an unchanged cached member read as changed. See
    // `AnalysisReport::cached_member_kv`.
    if !kv.is_empty() {
        report.cached_member_kv = Some(kv);
    }
    let actual_path = report.target.path.clone();
    restamp_path_derived_values(&mut report, Path::new(&actual_path));
    report
}

/// Rebase a decoded child's temporary path onto the decoded layer's name.
/// An absolute temporary path names the layer, `decoded`; a bare basename
/// names `member`, which is the layer itself unless the layer is one
/// compressed stream, whose single member is named after it.
pub(super) fn rebase_decoded_child_path(
    path: &str,
    temporary: &std::path::Path,
    decoded: &str,
    member: &str,
) -> String {
    let is_rest = |s: &str| s.is_empty() || s.starts_with("!!") || s.starts_with("##");
    if let Some(rest) = path.strip_prefix(temporary.to_string_lossy().as_ref())
        && is_rest(rest)
    {
        return format!("{decoded}{rest}");
    }
    let name = temporary.file_name().and_then(|n| n.to_str()).unwrap_or("");
    match path.strip_prefix(name) {
        Some(rest) if !name.is_empty() && is_rest(rest) => format!("{member}{rest}"),
        _ => path.to_string(),
    }
}

/// Where a decoded layer's bare-named children live. A compressed stream
/// holds one member named after the stream; a decoded layer has no file
/// name, so its member takes the layer's own, as an extension-less `foo`
/// stream holds `foo`.
fn decoded_member_root(virtual_path: &str, detected_type: FileType) -> String {
    if detected_type.group() != filefacts::Group::Compressed {
        return virtual_path.to_string();
    }
    let leaf = virtual_path
        .rsplit(['/', '#', '!'])
        .next()
        .unwrap_or_default();
    format!("{virtual_path}!!{leaf}")
}

mod binary;
#[cfg(test)]
mod decoded_child_path_tests;
#[cfg(test)]
mod nesting_limit_tests;

/// Process encoded payloads discovered during string extraction: emit the
/// `metadata/encoded-payload/*` finding for each and analyze the decoded
/// bytes (depth-limited) as a leaf of this file.
///
/// Factored out of `analyze_file_with_resources_at_depth` so the archive
/// member path can run the SAME payload analysis — previously only top-level
/// files got it, so an obfuscated payload inside an archive (npm/zip/jar) lost
/// its encoded-payload finding and every trait derived from the decoded
/// content. Detection must not depend on whether a file was scanned standalone
/// or as an archive member.
pub(crate) fn process_encoded_payloads(
    encoded_payloads: &[types::ExtractedPayload],
    report: &mut types::AnalysisReport,
    path: &std::path::Path,
    source: &[u8],
    file_type: FileType,
    analysis_depth: u32,
    options: &AnalysisOptions,
    engine: &Engine,
) {
    for payload in encoded_payloads {
        if options
            .cancellation
            .as_ref()
            .is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed))
        {
            break;
        }
        if let Some(reason) = payload_filter::skip_reason(file_type, payload, source, report) {
            tracing::debug!(reason, preview = %payload.preview, "skipping decoded payload");
            continue;
        }

        // Add finding for the encoded payload
        let is_unknown_unicode_escape = payload.detected_type == FileType::Unknown
            && payload
                .encoding_chain
                .iter()
                .any(|encoding| encoding == "unicode-escape");
        // minisign/signify signatures; judged by the decoded text, not by the
        // file name, which the author chooses.
        let is_detached_signature_data = payload.detected_type == FileType::Unknown
            && payload
                .preview
                .to_ascii_lowercase()
                .starts_with("untrusted comment: signature");
        // Every model carries a chat template, and many a description; their
        // findings come from their own analysis, so presence alone is baseline.
        let is_chat_template = matches!(
            payload.encoding_chain.as_slice(),
            [only]
                if matches!(
                    only.as_str(),
                    "gguf-chat-template"
                        | "json-chat-template"
                        | "safetensors-chat-template"
                        | "onnx-chat-template"
                )
        );
        let is_model_metadata = matches!(
            payload.encoding_chain.as_slice(),
            [only]
                if matches!(
                    only.as_str(),
                    "gguf-metadata" | "safetensors-metadata" | "onnx-metadata"
                )
        );
        // The logo is still analyzed, so script in its SVG is found there.
        let is_mail_logo = file_type == FileType::Text
            && payload.encoding_chain.as_slice() == ["base64"]
            && matches!(payload.detected_type, FileType::Unknown | FileType::Svg)
            && payload_filter::is_mail_brand_logo(source, payload.original_offset);
        let is_mime_body = file_type == FileType::Text
            && payload.detected_type == FileType::Unknown
            && payload.encoding_chain.as_slice() == ["base64"]
            && filefacts::fileid::detect_content(&payload.data).is_none()
            && payload_filter::is_declared_mime_body(source, payload.original_offset);
        let crit = if is_unknown_unicode_escape
            || is_mime_body
            || is_mail_logo
            || is_detached_signature_data
            || is_chat_template
            || is_model_metadata
        {
            types::Criticality::Baseline
        } else if payload.encoding_chain.as_slice() == ["nrv2b-8"] {
            // Static decompression is neutral; infer intent from child analysis.
            types::Criticality::Notable
        } else {
            match payload.detected_type {
                FileType::Python
                | FileType::Shell
                | FileType::Elf
                | FileType::MachO
                | FileType::Pe => types::Criticality::Suspicious,
                _ => types::Criticality::Notable,
            }
        };
        let desc = if is_detached_signature_data {
            "Encoded detached signature data".to_string()
        } else if is_mail_logo {
            "Sender's brand logo in a mail header".to_string()
        } else if is_mime_body {
            "Base64 body of a mail message part".to_string()
        } else if is_unknown_unicode_escape {
            "Decoded unicode-escape content".to_string()
        } else if payload.detected_type == FileType::Pe
            && payload.encoding_chain.as_slice() == ["nrv2b-8"]
        {
            "NRV2B-8 compressed PE image recovered".to_string()
        } else if payload.detected_type == FileType::Pe
            && payload.encoding_chain.as_slice() == ["xor"]
        {
            "XOR-encoded PE image recovered".to_string()
        } else if payload.detected_type == FileType::Pe
            && payload.encoding_chain.as_slice() == ["media-xor-pe"]
        {
            "XOR-encoded PE recovered from image".to_string()
        } else if payload.detected_type == FileType::Pe
            && payload.encoding_chain.as_slice() == ["media-base64-pe"]
        {
            "Base64-encoded PE recovered from image".to_string()
        } else if payload.encoding_chain.as_slice() == ["url"] {
            "Percent-encoded content decoded".to_string()
        } else if is_chat_template {
            "GGUF model chat template".to_string()
        } else if is_model_metadata {
            "GGUF model metadata string".to_string()
        } else if payload.encoding_chain.as_slice() == ["gguf-trailing-data"] {
            "Data past a GGUF model's last tensor".to_string()
        } else if payload.detected_type == FileType::Unknown {
            // Successful decoding alone does not establish an embedded payload.
            // Uniform padding, identifiers and arbitrary data can also decode.
            format!(
                "Candidate bytes decoded: {}",
                payload.encoding_chain.join(" → ")
            )
        } else {
            format!(
                "Encoded content decoded: {}",
                payload.encoding_chain.join(" → ")
            )
        };

        report.findings.push(types::Finding {
            precomputed_spans: None,
            src: None,
            id: format!(
                "metadata/encoded-payload/{}",
                payload.encoding_chain.join("-")
            )
            .into(),
            kind: types::FindingKind::Structural,
            desc: desc.into(),
            conf: 0.9,
            crit,
            mbc: None,
            attack: None,
            trait_refs: vec![],
            evidence: vec![types::Evidence {
                method: "pattern".to_string(),
                source: "cleave".to_string(),
                value: format!("{} <{}>", payload.preview, payload.encoding_chain.join("+")),
                location: Some(format!("offset:{}", payload.original_offset)),
                ..Default::default()
            }],
            match_count: 0,
            source_file: None,
            downgraded: false,
        });

        // Unknown-type payloads have no analyzer and would immediately bail — skip
        // the expensive temp-file write + full pipeline call.  The encoded-payload
        // finding was already pushed above so the discovery is still recorded.
        if payload.detected_type == FileType::Unknown {
            tracing::debug!(
                encoding = %payload.encoding_chain.join("+"),
                preview = %payload.preview,
                "Skipping recursive analysis for unrecognized payload type"
            );
            continue;
        }

        // Analyze the decoded payload (with depth limit to prevent stack overflow)
        if analysis_depth >= MAX_ANALYSIS_DEPTH {
            tracing::warn!(
                depth = analysis_depth,
                path = %path.display(),
                "Encoded payload analysis depth limit reached ({MAX_ANALYSIS_DEPTH}), skipping deeper analysis"
            );
            // The limit counts from where this analysis began: the same
            // bytes analyzed directly decode further, so this report must
            // not be cached under their content key.
            report
                .analysis_gaps
                .record(types::AnalysisGap::NestingLimit);
            report.findings.push(types::Finding {
                precomputed_spans: None,
                src: None,
                id: "objectives/anti-static/obfuscation/multi-layer/deep-nesting"
                    .to_string()
                    .into(),
                kind: types::FindingKind::Indicator,
                desc: format!(
                    "Encoded payload nesting exceeds {MAX_ANALYSIS_DEPTH} layers, \
                     a technique used to resist automated analysis"
                )
                .into(),
                conf: 0.95,
                crit: types::Criticality::Suspicious,
                mbc: Some("OB0002".into()),
                attack: Some("T1027".into()),
                trait_refs: vec![],
                evidence: vec![types::Evidence {
                    method: "structural".to_string(),
                    source: "cleave".to_string(),
                    value: format!("depth={analysis_depth}"),
                    location: None,
                    ..Default::default()
                }],
                match_count: 0,
                source_file: None,
                downgraded: false,
            });
            break;
        }
        // A chat template has no content signature; its conventional name
        // types it, as it did when the layer was extracted.
        let suffix = match payload.encoding_chain.as_slice() {
            [only]
                if matches!(
                    only.as_str(),
                    "gguf-chat-template"
                        | "json-chat-template"
                        | "safetensors-chat-template"
                        | "onnx-chat-template"
                ) =>
            {
                extractors::encoded_payload::GGUF_TEMPLATE_NAME
            }
            // Text by extension, and named so rules know where it came from.
            [only] if only == "gguf-metadata" => extractors::encoded_payload::GGUF_METADATA_SUFFIX,
            [only] if matches!(only.as_str(), "safetensors-metadata" | "onnx-metadata") => ".json",
            // No extension, so content alone types it; the name says where it hid.
            [only] if only == "gguf-trailing-data" => "gguf-trailing-data",
            _ => "",
        };
        // Analyze the decoded payload directly in memory under a synthetic path
        // carrying `suffix`, avoiding a temp-file create/write/re-read/unlink
        // round-trip on disk for every decoded layer.
        let synthetic_path = if suffix == extractors::encoded_payload::GGUF_TEMPLATE_NAME {
            std::path::PathBuf::from(format!(
                "/cleave-decoded/payload-{}/{suffix}",
                payload.original_offset
            ))
        } else {
            std::path::PathBuf::from(format!(
                "/cleave-decoded/payload-{}{suffix}",
                payload.original_offset
            ))
        };
        // A decoded payload is a leaf of this file: its rules know the file's
        // type and the chain it was decoded through, and its findings stay
        // its own, as an archive member's do.
        let lineage = analyzers::Lineage::new(file_type, Some(payload.encoding_chain.clone()));
        if let Ok(payload_report) = analyze_file_with_resources_at_depth(
            &synthetic_path,
            options,
            engine,
            Some(file_io::FileData::Owned(payload.data.clone())),
            None,
            analysis_depth + 1,
            Some(&lineage),
        ) {
            let virtual_path = types::leaf_path(
                &path.display().to_string(),
                &payload.encoding_chain.join("+"),
                payload.original_offset as u64,
            );
            let (mut entry, mut children) =
                payload_report.into_leaf(engine, virtual_path.clone(), 1, &payload.data);
            let member = decoded_member_root(&virtual_path, payload.detected_type);
            let rebase =
                |p: &str| rebase_decoded_child_path(p, &synthetic_path, &virtual_path, &member);
            for child in &mut children {
                child.path = rebase(&child.path);
                child.depth += 1;
            }
            for finding in std::iter::once(&mut entry)
                .chain(&mut children)
                .flat_map(|file| &mut file.findings)
            {
                if let Some(source) = &mut finding.source_file {
                    *source = rebase(source);
                }
            }
            report.files.push(entry);
            report.files.extend(children);
        }
    }
    evaluate_child_composites(report, source, engine);
}

/// The type bits each finding id of `report` may satisfy a container
/// composite's `for:` with, for the shared container pass. `test-rules`
/// traces a container with this same map, so it cannot disagree with a scan
/// about what a member contributes.
///
/// An analyzer that pooled its members' findings into `report.findings`
/// (archives) stamped their origins where the members were in hand, in
/// [`AnalysisReport::child_origins`]; stamping every pooled copy with the
/// parent's type let a rule `for: [jar]` count a leg found only in a
/// `.class` member. A finding no child produced and the analyzer did not
/// stamp is the parent's own. A finding of an anonymous leaf (an ELF's
/// embedded script) also counts as its host's type, so the parent's own copy
/// of it keeps the parent's bit through the leaf.
pub(crate) fn container_origins(
    report: &AnalysisReport,
) -> rustc_hash::FxHashMap<String, crate::composite_rules::TypeMask> {
    let root_bit = crate::composite_rules::FileType::from_str(&report.target.file_type).type_bit();
    let mut origins = report.child_origins.clone().unwrap_or_default();
    types::core::stamp_child_origins(&report.target, &report.files, &report.files, &mut origins);
    for finding in &report.findings {
        if !origins.contains_key(finding.id.as_str()) {
            origins.insert(finding.id.to_string(), root_bit);
        }
    }
    origins
}

/// Shared container pass: format analyzers supply children, never their own
/// pooling policy. Run before low-tier filtering, with the parent's real bytes.
fn evaluate_child_composites(report: &mut AnalysisReport, source: &[u8], engine: &Engine) {
    if report.files.is_empty() {
        return;
    }
    let origins = container_origins(report);
    let nested: Vec<_> = report
        .files
        .iter()
        .flat_map(|child| &child.findings)
        .collect();
    let members: Vec<_> = report.files.iter().collect();
    let findings = engine
        .rules()
        .evaluate_container_composites_with_members_after_own_traits(
            report,
            source,
            nested,
            &report.target.file_type,
            Some(&origins),
            Some(&members),
        );
    report.findings.extend(findings);
}

/// An XOR "payload" whose evidence sits in ELF metadata that is never loaded
/// (comments, symbol and string tables, debug info) is not an encoded blob.
fn drop_xor_hits_in_elf_metadata(report: &mut AnalysisReport) {
    let sections = &report.sections;
    report.findings.retain(|finding| {
        finding.id != "metadata/encoded-payload/xor"
            || !finding.evidence.iter().any(|evidence| {
                evidence
                    .location
                    .as_deref()
                    .and_then(|location| location.strip_prefix("offset:"))
                    .and_then(|value| value.parse::<usize>().ok())
                    .is_some_and(|offset| payload_filter::is_elf_metadata_offset(offset, sections))
            })
    });
}

/// Payloads encoded inside the file (hex, base64, XOR, packed executables,
/// MIME attachments), found from its strings and bytes.
///
/// Archive members call this too. Members and standalone files share the
/// analysis caches, so the two must decode the same payloads: a member that
/// skipped a decode would cache a verdict missing the decoded child's
/// findings, and serve it to a standalone copy of the same bytes.
pub(crate) fn encoded_payloads(
    file_type: FileType,
    file_data: &[u8],
    stng_strings: &[stng::ExtractedString],
    file_ctx: Option<&crate::analysis_context::AnalysisContext<'_>>,
) -> Vec<types::ExtractedPayload> {
    let mut payloads = if stng_strings.is_empty() {
        Vec::new()
    } else {
        extractors::encoded_payload::extract_encoded_payloads(stng_strings)
    };
    payloads.extend(extractors::encoded_payload::extract_nibble_table_payloads(
        file_data,
    ));
    payloads.extend(extractors::encoded_payload::extract_mime_attachments(
        file_data,
    ));
    if matches!(
        file_type,
        FileType::Gif | FileType::Jpeg | FileType::Png | FileType::Bmp | FileType::Webp
    ) {
        payloads.extend(extractors::encoded_payload::extract_media_base64_pes(
            file_data,
        ));
        payloads.extend(extractors::encoded_payload::extract_media_xor_pes(
            file_data,
        ));
    }
    payloads.extend(file_ctx.and_then(|ctx| {
        extractors::encoded_payload::xor_encoded_payload(ctx.parsed.fileid(), file_data)
    }));
    if matches!(
        file_type,
        FileType::Unknown | FileType::Text | FileType::Data
    ) && let Some(whole_enc) = extractors::encoded_payload::whole_file_encoded_payload(file_data)
    {
        payloads.retain(|p| {
            !(p.original_offset == 0
                && p.detected_type == FileType::Unknown
                && matches!(
                    p.encoding_chain.first().map(String::as_str),
                    Some("base64" | "hex")
                ))
        });
        payloads.push(whole_enc);
    }
    if matches!(file_type, FileType::Ics | FileType::Vcf) {
        payloads.extend(extractors::encoded_payload::rfc5545_unfolded(
            file_type, file_data,
        ));
    }
    if file_type == FileType::Xml {
        payloads.extend(extractors::encoded_payload::pkg_distribution_scripts(
            file_data,
        ));
    }
    if matches!(file_type, FileType::MachO | FileType::Elf | FileType::Pe)
        && let Some(ctx) = file_ctx
    {
        payloads.extend(extractors::encoded_payload::binary_overlay_encoded_payload(
            &ctx.parsed,
            file_data,
        ));
    }
    payloads.extend(extractors::encoded_payload::xor_encoded_machos(
        file_data,
        stng_strings,
    ));
    payloads.extend(extractors::encoded_payload::xor_embedded_pes(
        file_data,
        stng_strings,
    ));
    payloads.extend(extractors::encoded_payload::xor_embedded_native_binaries(
        file_data,
        stng_strings,
    ));
    let xor_structured =
        extractors::encoded_payload::xor_embedded_structured_payloads(file_data, stng_strings);
    if !xor_structured.is_empty() {
        payloads.retain(|p| {
            !(p.encoding_chain.as_slice() == ["xor"]
                && xor_structured.iter().any(|xs| {
                    p.original_offset >= xs.original_offset
                        && p.original_offset < xs.original_offset + xs.data.len()
                }))
        });
        payloads.extend(xor_structured);
    }

    if file_type == FileType::Pe {
        payloads.extend(extractors::encoded_payload::nrv8_encoded_pes(file_data));
    }
    if file_type == FileType::Gguf
        && let Some(ctx) = file_ctx
    {
        payloads.extend(extractors::encoded_payload::gguf_layers(
            &ctx.parsed,
            file_data,
        ));
    }
    if file_type == FileType::Json {
        payloads.extend(extractors::encoded_payload::json_chat_templates(file_data));
    }
    if file_type == FileType::Data {
        payloads.extend(extractors::encoded_payload::safetensors_layers(file_data));
    }
    if matches!(file_type, FileType::Data | FileType::Unknown) {
        payloads.extend(extractors::encoded_payload::onnx_layers(file_data));
    }
    if file_type.is_source_code() {
        payloads.extend(extractors::powershell_literal_payload(file_data));
    }
    if file_type == FileType::PowerShell {
        payloads.extend(extractors::powershell_payloads(file_data));
    }
    if matches!(file_type, FileType::JavaScript | FileType::TypeScript) {
        payloads.extend(
            unpack::aes_payload::extract_aes_payloads(file_data)
                .into_iter()
                .map(|aes| types::ExtractedPayload {
                    detected_type: aes
                        .detected_type
                        .map_or(FileType::Unknown, extractors::language_file_type),
                    data: aes.data,
                    encoding_chain: aes.encoding_chain,
                    preview: aes.preview,
                    original_offset: aes.original_offset,
                }),
        );
    }
    payloads
}

/// A finished report for these bytes from the analysis caches: the
/// whole-report cache first, then the per-file cache shared with archive
/// members.
fn cached_report(
    sha256: &str,
    file_type_key: &str,
    options: &AnalysisOptions,
    engine: &Engine,
    path: &Path,
) -> Option<AnalysisReport> {
    let path_string = path.display().to_string();
    if let Some(mut report) = analysis_cache::named_file_report_lookup(
        sha256,
        file_type_key,
        options,
        engine.settings(),
        &path_string,
        || Some(engine.rules().as_ref()),
    ) {
        report.analysis_timestamp = Some(chrono::Utc::now());
        report.cache_hit = true;
        tracing::debug!(sha256, "analysis cache hit (report)");
        return Some(report);
    }
    let fa = analysis_cache::file_analysis_cache_lookup(
        sha256,
        file_type_key,
        options,
        engine.settings(),
        &path_string,
        || Some(engine.rules().as_ref()),
    )?;
    tracing::debug!(sha256, "analysis cache hit (file, cross-context)");
    Some(report_from_file_analysis(fa, path_string))
}

pub(super) fn analyze_file_with_resources_at_depth<P: AsRef<Path>>(
    path: P,
    options: &AnalysisOptions,
    engine: &Engine,
    preloaded: Option<file_io::FileData>,
    precomputed_sha256: Option<String>,
    analysis_depth: u32,
    lineage: Option<&analyzers::Lineage>,
) -> Result<AnalysisReport> {
    // The rules are taken where they are first needed, not here: an engine
    // whose rules are still loading lets detection and string extraction run
    // meanwhile (see `shared_resources::engine_for_options_overlapped`).
    let yara_engine = engine.yara();
    // Every file this analysis parses goes through these: the engine's cache
    // settings, and the request's cancellation flag.
    let facts_options = match options.cancellation.as_deref() {
        Some(flag) => engine.filefacts_options().cancellation(flag),
        None => engine.filefacts_options(),
    };
    struct ThreadLocalCacheClearGuard;

    impl Drop for ThreadLocalCacheClearGuard {
        fn drop(&mut self) {
            crate::composite_rules::evaluators::clear_thread_local_caches();
        }
    }

    let path = path.as_ref();
    // Clear thread-local UTF-8 / scanner caches after every analysis frame,
    // including nested payload decoding (analysis_depth > 0). Leaving entries
    // in the LRU across depth levels let a deep decoding chain pin multiple
    // multi-hundred-MB UTF-8 caches on a single worker thread.
    let _thread_local_cache_clear_guard = ThreadLocalCacheClearGuard;
    let span = tracing::info_span!("analyze", path = %path.display());
    let _enter = span.enter();

    // Report fine-grained progress through the phase tracker so a stuck
    // analysis says something more useful than `cleave:init` for ten minutes.
    let set_phase = |p: &str| {
        if let Some(ref tracker) = options.phase {
            tracker.set(p);
        }
    };

    // Log BEFORE processing to ensure we capture what file causes OOM crashes
    tracing::debug!("Starting analysis");

    // Read file once — reuse pre-loaded data if available (e.g. from analyze_bytes
    // or the fast-path cache check). When data is preloaded the path may be synthetic
    // and not exist on disk, so skip the filesystem checks.
    set_phase("cleave:read");
    let file_data_wrapper = match preloaded {
        Some(data) => data,
        None => {
            if !path.exists() {
                anyhow::bail!("Path does not exist: {}", path.display());
            }
            if path.is_dir() {
                anyhow::bail!(
                    "Path is a directory, use scan_directory instead: {}",
                    path.display()
                );
            }
            file_io::read_file_smart(path)?
        }
    };
    let file_data = file_data_wrapper.as_slice();
    let path_label = path.to_str().unwrap_or("unknown");

    // Detect file type from already-loaded data (no extra read). Keep the full
    // `FileId` so `AnalysisContext::open_with` below can skip re-running magic,
    // tar inflation, and generic XOR recovery while preserving mismatch facts.
    set_phase("cleave:detect");
    tracing::debug!("Detecting file type for: {}", path.display());
    let fileid = filefacts::FileId::from_path_and_bytes(path, file_data);
    let detected = (fileid.file_type() != FileType::Unknown).then(|| fileid.file_type());
    let file_type = analyzers::detect_file_type_from_detected(path, file_data, detected);
    // A leaf's findings depend on where it sits, so its cache entries do too.
    let file_type_key = analyzers::Lineage::cache_key(lineage, file_type.label());
    let file_type_key = file_type_key.as_str();
    tracing::debug!(
        "Detected file type: {:?} for: {}",
        file_type,
        path.display()
    );
    // A caller that readies something per type hears of this file's as it
    // does of each member's: what scores an archive scores the file it is.
    if let Some(seen) = &options.member_types {
        (seen.0)(&crate::analyzers::FileTypeExt::report_file_type(&file_type));
    }

    // Explicit file analysis should still run for unknown top-level inputs so callers can
    // inspect ad hoc files directly. Directory scans keep their own pre-filtering logic.

    // Get file size for memory tracking (from loaded data, avoiding a metadata syscall)
    let file_size = file_data.len() as u64;

    // Log memory state before processing
    memory_tracker::log_before_file_processing(path_label, file_size);

    let analysis_start = std::time::Instant::now();

    // Track file read for memory monitoring
    memory_tracker::global_tracker().record_file_read(file_size, path_label);

    // Reuse a precomputed hash when the caller already hashed these bytes for a
    // fast-path cache lookup; otherwise compute it here. Skipping the recompute
    // matters for large inputs — SHA256 of a 100 MB archive is ~200 ms.
    let sha256_hex = precomputed_sha256
        .or_else(|| file_data_wrapper.sha256().map(str::to_owned))
        .unwrap_or_else(|| analyzers::utils::calculate_sha256(file_data));

    // Caller skip hook: consulted with the sha256 right after hashing, before any
    // analysis. A `true` short-circuits to a minimal target-only report — the
    // caller (e.g. an embedding host's known-good bloom filter) already has a verdict and
    // recognizes the skip by re-checking the sha. Cheaper than the cache lookup,
    // and bloom-agnostic.
    if let Some(predicate) = &options.skip_predicate
        && (predicate.0)(&sha256_hex, path)
    {
        return Ok(AnalysisReport::new(types::TargetInfo {
            path: path.display().to_string(),
            file_type: String::new(),
            size_bytes: file_size,
            sha256: sha256_hex,
            architectures: None,
        }));
    }

    // A patch is read with the files it was made for when they lie beside it.
    // That result is about more than these bytes, so no cache holds it.
    let neighbors = if analysis_depth == 0 {
        analyzers::patched_files::originals::Neighbors::of(path, file_type, file_data)
    } else {
        Default::default()
    };
    let cached = || {
        neighbors
            .is_empty()
            .then(|| cached_report(&sha256_hex, file_type_key, options, engine, path))
            .flatten()
    };

    set_phase("cleave:cache_lookup");
    if let Some(report) = cached() {
        memory_tracker::log_after_file_processing(path_label, file_size, analysis_start.elapsed());
        return Ok(report);
    }

    // Two sides of a directory/archive diff commonly reach this point with
    // the same SHA256 at the same time. The persistent cache cannot prevent
    // that first-wave race, so single-flight identical analyses in-process.
    let (flight, archive_walk) = loop {
        if !neighbors.is_empty() {
            break (None, None);
        }
        // A root's name can change its findings, even for identical archives.
        // Share the walk before evaluating the container under each name.
        if analysis_depth == 0 && analyzers::archive::shareable_walk(file_type) {
            let walk = analysis_cache::acquire_archive_flight(
                &sha256_hex,
                file_type_key,
                options,
                engine.settings(),
            );
            break (None, Some(walk));
        }
        let flight = analysis_cache::acquire_report_flight(
            &sha256_hex,
            file_type_key,
            options,
            engine.settings(),
        );
        if flight.is_owner() {
            break (Some(flight), None);
        }
        if let Some(mut report) = flight.wait() {
            // A content match cannot carry filename findings to a path with
            // different rule inputs. Analyze independently when it cannot be adopted.
            if !shared_resources::adopt_report_under(
                &mut report,
                &path.display().to_string(),
                engine.rules().as_ref(),
            ) {
                break (None, None);
            }
            report.analysis_timestamp = Some(chrono::Utc::now());
            restamp_path_derived_values(&mut report, path);
            tracing::debug!(sha256 = %sha256_hex, "Analysis single-flight hit");
            memory_tracker::log_after_file_processing(
                path_label,
                file_size,
                analysis_start.elapsed(),
            );
            return Ok(report);
        }
        if rayon::current_thread_index().is_some() {
            tracing::debug!(
                sha256 = %sha256_hex,
                "Analysis flight busy on Rayon worker; analyzing independently"
            );
            break (None, None);
        }
        // The owner failed. Its Drop released the slot; retry so this caller
        // can provide the normal error (or successful fallback) itself.
    };

    // Recheck persistent caches after becoming owner. A non-overlapping
    // caller may have completed between the first lookup and acquisition.
    if let Some(report) = cached() {
        if let Some(flight) = flight {
            flight.complete(None);
        }
        return Ok(report);
    }

    // Extension/content mismatch is emitted by YAML traits under
    // objectives/evasion/masquerade/extension-mismatch/ (consuming the
    // filefacts consistency.extension_content_mismatch metric).

    // Normalize text encoding (UTF-16 LE/BE BOM -> UTF-8) before string
    // extraction, metrics, and trait matching.
    //
    // Why: `type: text` on source/text file types is evaluated by `eval_raw()`
    // against the file content (so cross-line regexes like `[\s\S]{0,N}` keep
    // working — ~950 traits depend on that). A UTF-16 script is null-interleaved
    // at the byte level (`E\0x\0e\0c\0...`), so without normalization no text
    // pattern matches and the file looks empty (e.g. a UTF-16 VBS dropper). We
    // normalize the content the matcher reads rather than reroute `type: text`
    // to the per-line stng strings, which would lose those cross-line patterns.
    //
    // Normalization mirrors `file_io::read_file_normalized`. A BOM is the easy
    // case; BOM-less UTF-16 is recognized by the NUL-interleaving itself, which
    // no binary or archive format survives (it needs ~95% of one byte of every
    // pair to be NUL and ~90% of the other to be printable text). SHA and
    // file-type detection above already ran on the original bytes, so file
    // identity is unchanged either way.
    let normalized_data: Option<file_io::FileData> =
        match file_io::normalize_text_encoding(file_data) {
            std::borrow::Cow::Owned(decoded) => Some(file_io::FileData::Owned(decoded)),
            std::borrow::Cow::Borrowed(_) => None,
        };
    let file_data: &[u8] = normalized_data
        .as_ref()
        .map_or(file_data, file_io::FileData::as_slice);

    // For binary types (PE, ELF, MachO) run the YARA scan concurrently with stng extraction.
    // Both only need file_data and are independent of each other, so they can overlap.
    // On production runs where recovery output is cached, YARA (~270ms) otherwise sits between
    // stng (~290ms) and structural (~50ms), adding to the critical path.  Running them in
    // parallel eliminates that 270ms from the wall-clock total.
    let binary_yara_buckets = crate::analyzers::FileTypeExt::yara_filetypes(&file_type);
    let binary_yara_ftypes: Option<&[&str]> = if yara_engine.is_none()
        || !matches!(file_type, FileType::Pe | FileType::Elf | FileType::MachO)
    {
        None
    } else {
        Some(binary_yara_buckets.as_slice())
    };

    // Extract strings with stng ONCE - used for encoded payloads and passed to analyzers.
    // Skip extraction for archive files themselves as they are expected to contain
    // binary noise and their contents will be analyzed separately.
    // For binary types, overlap stng with YARA scan (both need only file_data).
    set_phase(if binary_yara_ftypes.is_some() {
        "cleave:stng+yara"
    } else {
        "cleave:stng"
    });
    let cancel_for_yara = options.cancellation.clone();
    // filefacts is the single string-extraction authority. lib.rs opens the
    // full-file context ONCE here (overlapping parse+scan with the YARA
    // prefetch for binaries) and harvests `text()`. PE/ELF additionally
    // thread this context into their arm for structural facts; Mach-O opens a
    // per-arch slice for structure but still sources its strings from here.
    // Types whose analyzer reads from a filefacts `AnalysisContext`: open it
    // once here and thread it through `AnalysisInput` so the file is parsed a
    // single time. Every non-archive format except the dedicated native-binary
    // arms (which borrow `file_ctx` directly) and Office containers (which run
    // their own OLE/OOXML subfile pipeline) consumes `input.parsed_ctx`.
    let threads_ctx = !file_type.is_archive()
        && !matches!(file_type, FileType::Pe | FileType::Elf | FileType::MachO);
    let yara_prefetch = |ftypes: &[&str]| {
        if cancel_for_yara
            .as_ref()
            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
        {
            return None;
        }
        yara_engine
            .filter(|e| e.is_loaded())
            .map(|e| e.scan_bytes(file_data, Some(ftypes)))
    };
    // Open filefacts on the full file and harvest its `text()` rows — the same
    // string scan cleave used to run standalone, but now sourced from the one
    // authority. The rows are extracted here, inside the timed (and possibly
    // YARA-overlapped) closure, and borrowed from the context below; the
    // caller threads the same context into the analyzer (avoiding a second
    // parse). Mirrors `stng_scan`'s `(_, elapsed)`.
    let open_ctx_strings = || {
        let t = std::time::Instant::now();
        let opts = if normalized_data.is_none() {
            facts_options.clone().fileid(fileid)
        } else {
            facts_options.clone()
        };
        let ctx = crate::analysis_context::AnalysisContext::open_with(opts, path, file_data);
        // An ELF's embedded images are analyzed as children beside its
        // extraction, where this analysis may fan out: they read the bytes
        // alone, and on a large binary would otherwise wait seconds for the
        // function recovery that the parse finishes with.
        if file_type == FileType::Elf && crate::rayon_nest::inner_work_parallel() {
            let cancelled = || {
                options
                    .cancellation
                    .as_ref()
                    .is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
            };
            rayon::join(
                || {
                    let _ = ctx.text_rows();
                    // What the analysis makes of the parse alone, made
                    // while the children are still on their way.
                    binary::elf_analyzer(options, engine).draft_ahead(
                        path,
                        file_data,
                        Some(sha256_hex.as_str()),
                        &ctx,
                    );
                },
                || {
                    analyzers::utils::analyze_embedded_children_ahead(
                        &ctx, engine, &cancelled, true,
                    );
                },
            );
        } else if file_type == FileType::Pe && crate::rayon_nest::inner_work_parallel() {
            // A PE's PyInstaller archive is unpacked and analyzed beside
            // its extraction likewise.
            rayon::join(
                || {
                    let _ = ctx.text_rows();
                },
                || {
                    analyzers::sfx_detector::analyze_sfx_ahead(
                        &ctx,
                        sha256_hex.as_str(),
                        engine,
                        &analyzers::archive::ArchiveAnalyzerConfig::from_analysis_options(options),
                    );
                },
            );
        } else {
            let _ = ctx.text_rows();
        }
        (Some(ctx), t.elapsed().as_millis() as u64)
    };
    // Release the parsed file before analyzing decoded children. The report now
    // owns the identity and filefacts projections used by later stages.
    let (mut report, encoded_payloads, rule_data, stage_stng_ms, stage_structural_ms) = {
        let (file_ctx, stage_stng_ms, prefetched_yara) = if file_type.is_archive() {
            (None, 0u64, None)
        } else if let Some(ftypes) = binary_yara_ftypes {
            // A lone binary benefits from overlapping filefacts with YARA. In a
            // worker, however, every top-level analysis already runs on its own
            // blocking thread. Letting all of them enter `rayon::join` adds two
            // runnable trees per file on top of those coordinators (48 analyses on
            // uruk-hai drove 111/128 cores while completing fewer files than 24).
            // Keep the overlap only on the single-analysis fast path.
            if crate::rayon_nest::inner_work_parallel() {
                // A native binary above `RAW_GATE_MAX_BYTES` gets no
                // raw-content gate within its evaluation, so every raw regex
                // that applies to its type sweeps the whole file: on a 148 MB
                // Go library ~140 such traits were 12 of the evaluation's 30
                // CPU-seconds, and the type's string and symbol indexes were
                // then built for ~0.7 s with the pool idle. Both read only
                // the bytes and the rules, and the parse beside them spends
                // seconds on one thread (function recovery): swept and built
                // here, as an archive's large members already are, they cost
                // the evaluation nothing. Presence only, exactly the gate the
                // member path holds; the arm takes it from the context.
                let gate_label = match file_type {
                    FileType::Elf => Some("elf"),
                    FileType::Pe => Some("pe"),
                    FileType::MachO => Some("macho"),
                    _ => None,
                }
                .filter(|_| file_data.len() > crate::capabilities::RAW_GATE_MAX_BYTES);
                let gate_ahead = || {
                    let label = gate_label?;
                    let rules = engine.rules();
                    let gate_type = rules.detect_file_type(label);
                    let ((), hits) = rayon::join(
                        || rules.warm_text_indexes(label),
                        || rules.sweep_raw_gate(file_data, &gate_type),
                    );
                    hits.map(|hits| (gate_type, hits))
                };
                let ((ctx, ms), (yara, gate)) = rayon::join(open_ctx_strings, || {
                    rayon::join(|| yara_prefetch(ftypes), gate_ahead)
                });
                if let (Some(ctx), Some((gate_type, hits))) = (ctx.as_ref(), gate) {
                    ctx.hold_raw_gate(gate_type, hits);
                }
                (ctx, ms, yara)
            } else {
                let (ctx, ms) = open_ctx_strings();
                let yara = yara_prefetch(ftypes);
                (ctx, ms, yara)
            }
        } else {
            // Every other type sources strings from the same filefacts view.
            // Source + image types additionally thread the context into their
            // analyzer (below) so the file is parsed a single time.
            let (ctx, ms) = open_ctx_strings();
            (ctx, ms, None)
        };
        let stng_strings = file_ctx
            .as_ref()
            .map_or(&[][..], crate::analysis_context::AnalysisContext::text_rows);

        let encoded_payloads =
            encoded_payloads(file_type, file_data, stng_strings, file_ctx.as_ref());
        // What the passes after analysis read of this file: all of it, but
        // only a model's header, never gigabytes of weights.
        let rule_data = if file_type == FileType::Gguf {
            extractors::encoded_payload::gguf_header(
                file_ctx.as_ref().map(|c| &c.parsed),
                file_data,
            )
        } else {
            file_data
        };

        // Create unified analysis input - all analyzers receive the same pre-extracted data
        let mut input = analyzers::AnalysisInput::with_payloads(
            path,
            file_data,
            stng_strings,
            &encoded_payloads,
            file_type,
        )
        .with_sha256(sha256_hex.clone());
        input.trees = &neighbors.trees;
        input.cancellation = options.cancellation.clone();
        input.lineage = lineage.cloned();

        // Hand the source/image analyzer the context we already opened so it
        // reuses the filefacts parse instead of opening its own. Binary arms use
        // `file_ctx` directly (below), so only the threaded path lends it to the
        // input.
        if threads_ctx && let Some(ctx) = file_ctx.as_ref() {
            input = input.with_parsed_ctx(ctx);
        }

        // Bail early if already cancelled before starting expensive structural analysis
        if options
            .cancellation
            .as_ref()
            .is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed))
        {
            anyhow::bail!("Analysis cancelled before structural phase");
        }

        // Route to appropriate analyzer.
        // Binary analyzers (MachO, Elf, Pe) use parallel YARA for performance.
        // All other analyzers use analyze_input() for unified data flow.
        let structural_start = std::time::Instant::now();
        // Default structural phase for every file type. The specialized arms below
        // (binary struct+yara, archive) refine it; the office and factory arms set
        // no phase of their own, so without this they would
        // report the prior `cleave:stng` phase for their entire structural pass.
        set_phase(&format!("analyze:{}", file_type.report_file_type()));
        let compact_nested_values = engine.compact_members();
        let mut report = match file_type {
            FileType::MachO => Ok(binary::analyze_macho(
                binary::BinaryInput {
                    path,
                    data: file_data,
                    sha256: &sha256_hex,
                    ctx: file_ctx.as_ref(),
                    options,
                    engine,
                    prefetched_yara,
                    lineage,
                },
                stng_strings,
                &facts_options,
                analysis_depth,
            )),
            FileType::Elf => Ok(binary::analyze_elf(
                binary::BinaryInput {
                    path,
                    data: file_data,
                    sha256: &sha256_hex,
                    ctx: file_ctx.as_ref(),
                    options,
                    engine,
                    prefetched_yara,
                    lineage,
                },
                analysis_depth,
            )),
            FileType::Pe => binary::analyze_pe(binary::BinaryInput {
                path,
                data: file_data,
                sha256: &sha256_hex,
                ctx: file_ctx.as_ref(),
                options,
                engine,
                prefetched_yara,
                lineage,
            }),
            FileType::OleDoc | FileType::Msi | FileType::Ooxml => {
                analyzers::office::OfficeAnalyzer::new()
                    .with_engine(engine.clone())
                    .with_cancellation(options.cancellation.clone())
                    .analyze_input(&input)
            }
            ref ft if ft.is_archive() => {
                set_phase(&format!("archive:{}", ft.report_file_type()));
                let mut analyzer = analyzers::archive::ArchiveAnalyzer::new()
                    .with_engine(engine.clone())
                    .with_zip_passwords(options.zip_passwords.clone())
                    .with_max_memory_file_size(options.max_memory_file_size)
                    .with_analysis_options(Arc::new(options.clone()))
                    .with_originals(neighbors.archives.clone());
                if let Some(engine) = yara_engine {
                    analyzer = analyzer.with_yara_arc(engine.clone());
                }
                if let Some(ref flag) = options.cancellation {
                    analyzer = analyzer.with_cancellation(flag.clone());
                }
                if normalized_data.is_some() {
                    analyzer.analyze_input(&input)
                } else {
                    analyzer.analyze_archive_bytes(
                        input.data,
                        input.path,
                        Some((fileid, &sha256_hex)),
                        archive_walk,
                        None,
                    )
                }
            }
            // All source code languages use the unified analyzer (or generic fallback)
            _ => {
                if let Some(analyzer) = analyzers::analyzer_for_file_type_arc(&file_type, engine) {
                    analyzer.analyze_input(&input)
                } else if analyzers::embedded_images::has_wrapped_binary(&file_type, file_data) {
                    // An unidentified carrier (filesystem image, firmware blob)
                    // holding a whole executable: carve it exactly as an archive
                    // member of the same bytes would be.
                    analyzers::generic::GenericAnalyzer::new(file_type)
                        .with_engine(engine.clone())
                        .analyze_input(&input)
                } else {
                    // No dedicated analyzer — return a minimal report with basic metadata.
                    // This allows callers (analyze_file, scan_directory with all_files=true)
                    // to handle files of any type without erroring.
                    let target = types::TargetInfo {
                        path: path.display().to_string(),
                        file_type: file_type.report_file_type(),
                        size_bytes: file_data.len() as u64,
                        sha256: sha256_hex.clone(),
                        architectures: None,
                    };
                    Ok(types::AnalysisReport::new(target))
                }
            }
        }?;

        // Identity and the filefacts view are normalized the same way for every
        // file. Most analyzers attach them from the context they already opened;
        // for the rest (documents, images, the no-dedicated-analyzer path) attach
        // them here so no analyzer can silently drop them — losing, e.g., a
        // manifest's declared dependencies. Gated on `is_none` so a path that
        // already attached pays nothing, and the single open serves both.
        if report.identity.is_none() || report.filefacts.is_none() {
            // Reuse the context already opened for this file (binary/source/generic
            // paths all opened one above). Its extraction — recovery included — is
            // cached on the `ParsedFile`, so deriving identity here is free.
            // Re-`open`ing instead, as this used to, re-ran the *entire*
            // extraction pipeline (a second recovery per binary) just to recompute
            // an identity that is empty for stripped/unsigned files. Open a
            // fresh context only for paths that never opened one.
            //
            // An archive whose analyzer attached its facts is not one of them:
            // it opened these bytes under this path and derived the identity
            // there, so `None` means the identity is empty. Opening again
            // decoded and walked a compressed tar a second time, on one
            // thread after its members had finished, to learn that again.
            let derived = file_type.is_archive() && report.filefacts.is_some();
            let fresh = if file_ctx.is_none() && input.parsed_ctx.is_none() && !derived {
                Some(crate::analysis_context::AnalysisContext::open_with(
                    facts_options.clone(),
                    path,
                    file_data,
                ))
            } else {
                None
            };
            let ctx = file_ctx.as_ref().or(input.parsed_ctx).or(fresh.as_ref());
            if let Some(ctx) = ctx {
                if report.identity.is_none() {
                    report.identity = ctx.identity();
                }
                if report.filefacts.is_none() {
                    let view = crate::types::FilefactsView::of(ctx, compact_nested_values);
                    if !view.is_empty() {
                        report.filefacts = Some(view);
                    }
                }
            }
        }
        (
            report,
            encoded_payloads,
            rule_data,
            stage_stng_ms,
            structural_start.elapsed().as_millis() as u64,
        )
    };
    // Analyzers see the normalized text; the report describes the file.
    if normalized_data.is_some() {
        report.target.size_bytes = file_size;
    }
    // Process encoded payloads and analyze them
    let payloads_start = std::time::Instant::now();
    if !encoded_payloads.is_empty() {
        set_phase("payloads");
    }
    process_encoded_payloads(
        &encoded_payloads,
        &mut report,
        path,
        rule_data,
        file_type,
        analysis_depth,
        options,
        engine,
    );
    drop(encoded_payloads);
    let stage_payloads_ms = payloads_start.elapsed().as_millis() as u64;

    // Bail early if cancelled — skip YARA and remaining phases
    if options
        .cancellation
        .as_ref()
        .is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed))
    {
        anyhow::bail!("Analysis cancelled before YARA phase");
    }

    // Run YARA for file types that didn't handle it internally.
    // Binary types (MachO, Elf, Pe) and archives already ran YARA with parallel scanning above.
    set_phase("yara");
    let yara_start = std::time::Instant::now();
    let handled_yara_internally =
        matches!(file_type, FileType::MachO | FileType::Elf | FileType::Pe)
            || file_type.is_archive();
    // The YARA policy archive members follow too (rule sources, large source
    // maps and licence files): see `engine::yara_skip_reason`.
    let yara_skipped =
        crate::engine::yara_skip_reason(&path.display().to_string(), file_type, rule_data.len())
            .is_some();
    if !handled_yara_internally
        && !report
            .metadata
            .tools_used
            .iter()
            .any(|tool| tool == "yara-x")
        && !yara_skipped
        && yara_engine.is_some_and(|yara| yara.is_loaded())
        && file_type.is_analyzed()
    {
        // This fallback also uses the shared stage, so inline results support
        // traits instead of being discarded by a late findings-only scan.
        engine.evaluate_and_merge_findings_with_precomputed(
            &mut report,
            rule_data,
            crate::capabilities::AnalysisBorrow::new(None),
            None,
            None,
            None,
            options.cancellation.as_deref(),
        );
        engine
            .rules()
            .apply_retroactive_unless_suppression_to_findings(
                &mut report.findings,
                crate::composite_rules::ReportLayout {
                    archive_contents: &report.archive_contents,
                    file_type: &report.target.file_type,
                },
                None,
            );
    }
    let stage_yara_ms = yara_start.elapsed().as_millis() as u64;
    set_phase("done");

    if file_type == FileType::Elf {
        drop_xor_hits_in_elf_metadata(&mut report);
    }

    // Filter low-value composite "any" rules (needs=1) before caching: they add
    // nothing over the underlying trait that matched — UNLESS a composite depends
    // on one. A trait referenced by a composite is, by definition, not low value:
    // it's what ties that composite to the file (and offset) it fired on, so
    // dropping it would erase the composite's cross-file provenance. Nor is one
    // that outranks every leg it fired on: that wrapper *is* the verdict, not a
    // restatement of it — see `drops_as_low_value`.
    // Parent-scoped downgrades use each child's exact immediate parent. This
    // also covers nested decoded/container files without admitting siblings or
    // more distant ancestors as context.
    engine.rules().reeval_parent_scope_in_file_tree(
        &mut report,
        rule_data,
        crate::composite_rules::FileType::from(file_type),
    );

    let removed = engine.rules().filter_low_value(&mut report);
    if removed > 0 {
        tracing::debug!("Filtered {} low-value composite 'any' rules", removed);
    }

    let total_ms = analysis_start.elapsed().as_millis() as u64;

    // Identify the slowest stage for quick bottleneck spotting
    let slowest = [
        ("stng", stage_stng_ms),
        ("structural", stage_structural_ms),
        ("payloads", stage_payloads_ms),
        ("yara", stage_yara_ms),
    ]
    .into_iter()
    .max_by_key(|(_, ms)| *ms)
    .map(|(name, _)| name)
    .unwrap_or("none");

    // Per-file stage timing summary — debug! because this fires for every
    // file and serializes on the tracing writer mutex at info level. At 10M
    // files × 24 workers, the mutex cost dominates the log itself.
    tracing::debug!(
        total_ms,
        stng_ms = stage_stng_ms,
        structural_ms = stage_structural_ms,
        payloads_ms = stage_payloads_ms,
        yara_ms = stage_yara_ms,
        slowest,
        file_type = ?file_type,
        size_kb = file_size / 1024,
        findings = report.findings.len(),
        traits = report.traits.len(),
        "Analysis complete",
    );

    // Log memory state after processing
    memory_tracker::log_after_file_processing(path_label, file_size, analysis_start.elapsed());

    // Universal file-level metrics — guaranteed populated regardless of
    // which analyzer ran, so consumers (cleave diff in particular) can
    // rely on `file.size` for every analyzed file. Writes directly into
    // the flat metric map; the typed `FileMetrics` struct is retired
    // (#41).
    {
        use crate::types::MetricsExt;
        let size = report.target.size_bytes;
        report
            .filefacts_metrics
            .get_or_insert_with(Default::default)
            .set_u("file.size", size);
    }

    // A standalone scanner binary is finalized here. Archive containers are
    // not: their findings are the member rollup, and a sibling member's
    // signature hits must survive when one member is the scanner.
    if !file_type.is_archive() {
        report.suppress_scanner_catalog_self_hits();
    }

    // Collapse duplicate findings (same id) before anything downstream sees
    // the report. Some analyzers emit one finding per match site; consumers
    // (diff, ML feature extraction, JSON viewers) want one logical finding
    // per id with merged evidence.
    report.dedupe_findings();

    // Capture merged, render-ready context windows from the findings while the
    // file bytes are still in scope. This is the output surface that
    // replaces raw per-finding evidence; it rides the report into both caches.
    // Findings here are already final — the low-value filter ran above.
    crate::context::capture(&mut report, file_data, file_type, &Default::default());

    // A cancellation that landed after the last checkpoint above still cut
    // evaluation short somewhere: mark the report incomplete so neither cache
    // nor an in-process waiter takes it for a full analysis.
    if options
        .cancellation
        .as_ref()
        .is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed))
    {
        report
            .analysis_gaps
            .record(types::AnalysisGap::EvaluationDeadline);
    }

    // A run on one file type's rules can still prove to need others (see
    // `mapper::store`): nothing it computed is kept until it has finished
    // complete, so a nested analysis inside it keeps nothing at all.
    let rules = engine.rules();
    let keep = neighbors.is_empty()
        && !rules.subset_incomplete()
        && (analysis_depth == 0 || !rules.is_subset());

    // Store result in per-file cache (cross-context: shared with archive member analysis)
    if keep {
        analysis_cache::file_analysis_cache_store(
            &sha256_hex,
            file_type_key,
            options,
            engine,
            path,
            &report,
            rules.traits_revision(),
        );
    }

    // Store result in analysis cache for future lookups
    // Key on the mapper this analysis ran with, not on the process-global
    // traits scan: a reload (`/reload`, scan's renewal task) can have replaced
    // the latter while this file was being analyzed.
    //
    // A decoded payload (depth > 0) is reused through the per-file store
    // above; its whole report would only repeat what its parent's holds.
    if analysis_depth == 0 && keep {
        analysis_cache::report_cache_store(
            &sha256_hex,
            file_type_key,
            options,
            engine.settings(),
            &mut report,
            rules.traits_revision(),
        );
    }
    if let Some(flight) = flight {
        // Shared only when the persistent cache would keep it too.
        if !keep || analysis_cache::evaluation_incomplete(&report) {
            flight.complete(None);
        } else {
            flight.complete(Some(&report));
        }
    }

    Ok(report)
}

#[cfg(test)]
mod carrier_tests;
#[cfg(test)]
mod gguf_tests;
