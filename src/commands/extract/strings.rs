//! String extraction command.
//!
//! Extracts strings from binary files and source code, with support for:
//! - Binary string extraction (imports, exports, functions, stack strings, etc.)
//! - AST-based extraction for source files
//! - Multiple encoding detection (UTF-8, UTF-16, base64, etc.)
//! - String classification (URLs, IPs, emails, paths, shell commands)
//! - Layer filtering (e.g., --layer upx@0x0 for UPX-unpacked content)

use crate::Engine;
use crate::analyzers::{FileType, detect_file_type};
use crate::cli;
use crate::commands::extract::extract_layer_file_analysis;
use crate::commands::shared::{dev_engine, extract_strings_from_ast};
use crate::strings;
use anyhow::Result;
use std::fs;
use std::path::Path;

/// Extract strings from a target, optionally from a named analysis layer.
pub fn run(
    target: &str,
    min_length: usize,
    layer: Option<&str>,
    format: &cli::OutputFormat,
    disabled: &cli::DisabledComponents,
) -> Result<String> {
    let engine = dev_engine(crate::capabilities::CapabilityMapper::empty(), disabled);
    // If a layer is specified, we need to run full analysis to get that layer's data
    if let Some(layer_name) = layer {
        return run_with_layer(target, min_length, layer_name, format, &engine);
    }
    run_direct(target, min_length, format, &engine)
}

/// Run string extraction with layer filtering (requires full analysis)
fn run_with_layer(
    target: &str,
    min_length: usize,
    layer: &str,
    format: &cli::OutputFormat,
    engine: &Engine,
) -> Result<String> {
    let file_analysis = extract_layer_file_analysis(target, layer, engine)?;

    // Filter strings by minimum length
    let strings: Vec<_> = file_analysis
        .strings
        .iter()
        .filter(|s| s.value.len() >= min_length)
        .cloned()
        .collect();

    format_strings_output(&strings, format)
}

/// Direct string extraction without layer filtering (fast path)
fn run_direct(
    target: &str,
    min_length: usize,
    format: &cli::OutputFormat,
    engine: &Engine,
) -> Result<String> {
    let path = Path::new(target);
    if !path.exists() {
        anyhow::bail!("File does not exist: {}", target);
    }

    // Reject archives — strings on compressed data is meaningless.
    // Use `cleave strings <file> --layer <member>` or run on extracted members.
    if let Ok(file_type) = detect_file_type(path)
        && file_type.is_archive()
    {
        anyhow::bail!(
            "Unsupported file type for string extraction: {:?}. \
                 Run on extracted archive members instead (e.g. cleave strings <extracted_file>).",
            file_type
        );
    }

    let data = fs::read(path)?;

    // A binary encoding filefacts parsed (a compiled script's UTF-16BE
    // literals) holds strings raw stng rows cannot expose.
    let ctx = crate::analysis_context::AnalysisContext::open(path, &data);
    if ctx.parsed.metrics().get("file.binary") == Some(1.0) {
        let mut rows = strings::strings_from_context(&ctx);
        rows.retain(|s| s.value.len() >= min_length);
        return format_strings_output(&rows, format);
    }

    // For source code files with AST support, extract strings via AST parsing
    if let Ok(file_type) = detect_file_type(path)
        && file_type.is_source_code()
    {
        return extract_strings_from_ast(path, &file_type, min_length, format);
    }

    // One parse serves the symbols and the strings: for a native binary it
    // runs binform's recovery.
    let parsed = engine.filefacts_options().path(path).open(&data);
    let mut imports = std::collections::HashSet::new();
    let mut import_libraries = std::collections::HashMap::new();
    let mut exports = std::collections::HashSet::new();
    let mut functions = std::collections::HashSet::new();

    // Try to extract symbols if it's a binary file
    if let Ok(file_type) = detect_file_type(path) {
        // The matched arm reuses `file_type` by value (macOS nm path), so this
        // can't collapse into the outer `if let` without losing the binding.
        #[allow(clippy::collapsible_match)]
        match file_type {
            FileType::Elf | FileType::MachO | FileType::Pe => {
                // macOS specific optimization: use nm -u -m for highly accurate import library mappings
                #[cfg(target_os = "macos")]
                {
                    if file_type == FileType::MachO
                        && let Some(nm) = crate::tool_resolution::resolve("nm")
                        && let Ok(Some(nm_output)) = undefined_symbols_by_library(&nm, path)
                    {
                        let nm_str = String::from_utf8_lossy(&nm_output.stdout);
                        for line in nm_str.lines() {
                            let trimmed = line.trim();
                            if let Some(sym_start) = trimmed.find("external ") {
                                let sym_part = &trimmed[sym_start + 9..];
                                if let Some(lib_start) = sym_part.find(" (from ") {
                                    let mut sym = sym_part[..lib_start].trim().to_string();
                                    // Strip leading underscore for consistency
                                    if sym.starts_with('_') {
                                        sym = sym[1..].to_string();
                                    }
                                    let lib_part = &sym_part[lib_start + 7..];
                                    let lib = lib_part.trim_end_matches(')').to_string();
                                    imports.insert(sym.clone());
                                    import_libraries.insert(sym, lib);
                                }
                            }
                        }
                    }
                }

                // Imports / exports / functions come from filefacts's typed
                // views whether goblin parsed the binary or binform
                // recovered them.
                // Realize the parse so the typed views are populated.
                let _ = parsed.values();
                populate_symbols_from_filefacts(
                    &parsed,
                    &mut imports,
                    &mut import_libraries,
                    &mut exports,
                    &mut functions,
                );
            }
            _ => {}
        }
    }

    let extractor = strings::StringExtractor::new()
        .with_min_length(min_length)
        .with_imports(&imports)
        .with_import_libraries(import_libraries)
        .with_exports(&exports)
        .with_functions(&functions);

    // Strings come from filefacts' `text()` view (the string-extraction
    // authority); the configured extractor classifies them.
    let rows: Vec<stng::ExtractedString> = parsed.text().iter().cloned().collect();
    let strings = extractor.convert_stng_strings(&rows);
    format_strings_output(&strings, format)
}

/// Fold filefacts's typed `imports` / `exports` / `functions` views into
/// the symbol sets the string-extractor consumes for classification.
/// Leading-underscore stripping mirrors the historical r2-symbol
/// normalisation; symbol names that appear in any of imports/exports
/// are excluded from `functions` so each name is classified once.
fn populate_symbols_from_filefacts(
    parsed: &filefacts::ParsedFile<'_>,
    imports: &mut std::collections::HashSet<String>,
    import_libraries: &mut std::collections::HashMap<String, String>,
    exports: &mut std::collections::HashSet<String>,
    functions: &mut std::collections::HashSet<String>,
) {
    for sym in parsed.symbols().iter_kind(filefacts::SymbolKind::Import) {
        let filefacts::Symbol::Import { name, library, .. } = sym else {
            continue;
        };
        let stripped = name.trim_start_matches('_').to_string();
        imports.insert(stripped.clone());
        if let Some(lib) = library {
            import_libraries.insert(stripped, lib.clone());
        }
    }
    for sym in parsed.symbols().iter_kind(filefacts::SymbolKind::Export) {
        let filefacts::Symbol::Export { name, .. } = sym else {
            continue;
        };
        let stripped = name.trim_start_matches('_').to_string();
        exports.insert(stripped);
    }
    for sym in parsed.symbols().iter_kind(filefacts::SymbolKind::Function) {
        let filefacts::Symbol::Function { name, .. } = sym else {
            continue;
        };
        let stripped = name.trim_start_matches('_').to_string();
        if stripped.is_empty() || imports.contains(&stripped) || exports.contains(&stripped) {
            continue;
        }
        functions.insert(stripped);
    }
}

/// Format strings output for display
fn format_strings_output(
    strings: &[crate::types::StringInfo],
    format: &cli::OutputFormat,
) -> Result<String> {
    match format {
        cli::OutputFormat::Json => Ok(serde_json::to_string_pretty(&strings)?),
        cli::OutputFormat::Annotate | cli::OutputFormat::Index => {
            let mut output = String::new();

            // Sort strings by offset to show them in file order
            let mut strings: Vec<_> = strings.to_vec();
            strings.sort_by_key(|s| s.offset);

            let mut current_section: Option<&str> = None;

            for s in &strings {
                let section = s.section.as_deref();

                // Print section header when section changes
                if section != current_section {
                    if current_section.is_some() {
                        output.push('\n');
                    }
                    let section_name = section.unwrap_or("(unknown)");
                    output.push_str(&format!("── {} ──\n", section_name));
                    current_section = section;
                }

                let offset = s
                    .offset
                    .map(|o| format!("{}", o))
                    .unwrap_or_else(|| "-".to_string());

                // Use stng-style type labels
                let stype_str = match s.string_type {
                    Some(crate::types::StringType::Import) => "import",
                    Some(crate::types::StringType::Export) => "export",
                    Some(crate::types::StringType::FuncName) => "func",
                    Some(crate::types::StringType::StackString) => "stack",
                    Some(crate::types::StringType::Url) => "url",
                    Some(crate::types::StringType::Ip) => "ip",
                    Some(crate::types::StringType::Email) => "email",
                    Some(crate::types::StringType::Path) => "path",
                    Some(crate::types::StringType::Base64) => "base64",
                    Some(crate::types::StringType::ShellCmd) => "shell",
                    _ => "-",
                };

                // Format encoding chain as a separate column
                let encoding_str = if s.encoding_chain.is_empty() {
                    "-".to_string()
                } else {
                    s.encoding_chain.join("+")
                };

                // Escape control characters for display
                let mut val_display = s
                    .value
                    .replace('\n', "\\n")
                    .replace('\r', "\\r")
                    .replace('\t', "\\t");

                if s.string_type == Some(crate::types::StringType::Base64) {
                    use base64::{Engine as _, engine::general_purpose};

                    if let Ok(decoded) = general_purpose::STANDARD.decode(s.value.trim())
                        && !decoded.is_empty()
                        && decoded.iter().all(|&b| {
                            (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t'
                        })
                        && let Ok(decoded_str) = String::from_utf8(decoded)
                    {
                        let escaped = decoded_str
                            .replace('\n', "\\n")
                            .replace('\r', "\\r")
                            .replace('\t', "\\t");

                        val_display = format!("{}  [{}]", val_display, escaped);
                    }
                }

                output.push_str(&format!(
                    "{:>10} {:<12} {:<10} {}\n",
                    offset, stype_str, encoding_str, val_display
                ));
            }
            Ok(output)
        }
    }
}

/// Run `nm -u -m` on `path`. nm parses the sample, so like every tool run on
/// analysis input it gets a deadline, a bounded capture, and none of the
/// caller's secrets in its environment.
#[cfg(target_os = "macos")]
fn undefined_symbols_by_library(
    nm: &std::path::Path,
    path: &std::path::Path,
) -> std::io::Result<Option<std::process::Output>> {
    let mut command = std::process::Command::new(nm);
    command
        .args(["-u", "-m", "--"])
        .arg(path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    crate::subprocess::scrub_env(&mut command);
    crate::subprocess::output_with_timeout(&mut command, crate::subprocess::LIST_TIMEOUT)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    #[test]
    fn scpt_base64_strings_command_includes_parsed_rows() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/scpt-base64.scpt");
        let output = super::run(
            path.to_str().unwrap(),
            4,
            None,
            &crate::cli::OutputFormat::Json,
            &crate::cli::DisabledComponents::default(),
        )
        .unwrap();
        let rows: Vec<serde_json::Value> = serde_json::from_str(&output).unwrap();
        let decoded: Vec<_> = rows
            .iter()
            .filter(|s| {
                s["value"] == r"printf '%s\n' 'SCPT_BASE64_OK'"
                    && s["encoding_chain"] == serde_json::json!(["scpt", "base64"])
            })
            .collect();
        assert_eq!(decoded.len(), 1);
        assert_eq!(
            decoded[0]["encoding_chain"],
            serde_json::json!(["scpt", "base64"])
        );
        let parent = rows
            .iter()
            .find(|s| {
                s["encoding"] == "utf16be"
                    && s["value"] == "cHJpbnRmICclc1xuJyAnU0NQVF9CQVNFNjRfT0sn"
            })
            .unwrap();
        // Section is internal provenance and intentionally omitted from JSON.
        assert!(decoded[0].get("section").is_none());
        assert!(decoded[0]["offset"].is_string());
        assert_eq!(decoded[0]["offset"], parent["offset"]);
        let filtered = super::run(
            path.to_str().unwrap(),
            4096,
            None,
            &crate::cli::OutputFormat::Json,
            &crate::cli::DisabledComponents::default(),
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&filtered).unwrap(),
            serde_json::json!([])
        );
    }
}
