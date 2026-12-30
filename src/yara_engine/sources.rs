//! Collecting and classifying YARA rule sources: built-in, third-party and inline.

// Split out of the parent module for size; it shares the parent's namespace.
#[allow(clippy::wildcard_imports)]
use super::*;

/// Bucket source above which a bucket is split into shards, and roughly the
/// source each shard gets. A bucket compiles on one thread (yara-x parses and
/// compiles a ruleset serially), and the `pe` bucket's ~19 MB made a first PE
/// scan ~3.5 s; shards compile side by side. Each shard is also another scan
/// of the file, so smaller is not free. Swept on 12 cores (first PE run /
/// warm CPU on an 8.5 MB PE): unsharded 3.5 s / 3.20 s, 8 MB 1.40 / 3.35,
/// 4 MB 1.07 / 3.44, 2 MB 0.85 / 3.70, 1 MB 1.02 / 3.94; RSS and warm wall
/// unchanged. 2 MB has the best wall, which this project puts ahead of CPU.
/// Independent of the host, so a cache's shard files stay the same.
const SHARD_BYTES: usize = 2 << 20;
/// Most shards one bucket is split into.
const MAX_SHARDS: usize = 16;

/// A stable 64-bit FNV-1a over `parts`: shard assignment must not change
/// between runs or hosts, or every run would recompile every shard.
fn stable_hash(parts: &[&str]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for byte in part.bytes().chain(std::iter::once(0)) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    hash
}

/// The bucket a shard key belongs to: `pe#3` → `pe`.
pub(super) fn bucket_base(key: &str) -> &str {
    key.split_once('#').map_or(key, |(base, _)| base)
}

impl YaraEngine {
    /// Split every bucket with more than [`SHARD_BYTES`] of source into
    /// `bucket#0`..`bucket#k` as well, each compiled, cached and scanned as a
    /// bucket of its own; a scan of the bucket scans all of them until the
    /// whole bucket is built (see `Whole` and `buckets_to_scan`). Each public rule goes to the shard its namespace
    /// and name hash to, carrying its source's header (imports) and every
    /// private or global rule, exactly as bucket routing already splits one
    /// file across buckets: public rules never reference each other. Stable
    /// assignment also means a rule update recompiles only the shards whose
    /// rules it changed.
    pub(super) fn shard_large_buckets(
        tiers: HashMap<String, Vec<(String, String)>>,
    ) -> HashMap<String, Vec<(String, String)>> {
        let Some(rule_re) = rule_start_re() else {
            return tiers;
        };
        let mut out = HashMap::with_capacity(tiers.len());
        for (bucket, sources) in tiers {
            let bytes: usize = sources.iter().map(|(_, src)| src.len()).sum();
            let shards = bytes.div_ceil(SHARD_BYTES).min(MAX_SHARDS);
            if shards < 2 {
                out.insert(bucket, sources);
                continue;
            }
            let mut sharded: Vec<Vec<(String, String)>> = vec![Vec::new(); shards];
            for (namespace, source) in &sources {
                let (namespace, source) = (namespace.clone(), source.as_str());
                let heads: Vec<_> = rule_re.captures_iter(source).collect();
                let Some(first) = heads.first().and_then(|cap| cap.get(0)) else {
                    let shard = stable_hash(&[&namespace]) as usize % shards;
                    sharded[shard].push((namespace, source.to_owned()));
                    continue;
                };
                // Everything a public rule may need from its source: every
                // import (concatenated files import mid-file, in the tail of
                // whatever rule precedes them), the header before the first
                // rule, and each private or global rule. Repeated imports
                // compile.
                let mut preamble: String = source
                    .lines()
                    .filter(|line| line.trim_start().starts_with("import "))
                    .flat_map(|line| [line, "\n"])
                    .collect();
                preamble.push_str(&source[..first.start()]);
                let mut public: Vec<Vec<&str>> = vec![Vec::new(); shards];
                for (i, cap) in heads.iter().enumerate() {
                    let (Some(start), Some(name)) = (cap.get(0), cap.get(3)) else {
                        continue;
                    };
                    let end = heads
                        .get(i + 1)
                        .and_then(|next| next.get(0))
                        .map_or(source.len(), |next| next.start());
                    let text = &source[start.start()..end];
                    if cap.get(2).is_some_and(|m| !m.as_str().trim().is_empty()) {
                        preamble.push_str(text);
                    } else {
                        let shard = stable_hash(&[&namespace, name.as_str()]) as usize % shards;
                        public[shard].push(text);
                    }
                }
                for (shard, texts) in public.into_iter().enumerate() {
                    if texts.is_empty() {
                        continue;
                    }
                    let mut text = preamble.clone();
                    text.push('\n');
                    for rule in texts {
                        text.push_str(rule);
                    }
                    sharded[shard].push((namespace.clone(), text));
                }
            }
            for (i, shard) in sharded.into_iter().enumerate() {
                if !shard.is_empty() {
                    out.insert(format!("{bucket}#{i}"), shard);
                }
            }
            out.insert(bucket, sources);
        }
        out
    }

    /// Collect built-in YARA rule sources from the traits directory, bucketing
    /// each rule by filetype with the same splitter used for third-party
    /// collections.
    ///
    /// Returns `(tier_sources, rule_contexts, builtin_file_count)`.
    #[cfg(test)]
    pub(super) fn collect_builtin_sources_tiered(
        dir: &Path,
    ) -> (
        HashMap<String, Vec<(String, String)>>,
        HashMap<String, RuleContext>,
        usize,
    ) {
        Self::collect_builtin_sources_tiered_with_sources(dir, None)
    }

    pub(super) fn collect_builtin_sources_tiered_with_sources(
        dir: &Path,
        sources: Option<&crate::rule_sources::RuleSources>,
    ) -> (
        HashMap<String, Vec<(String, String)>>,
        HashMap<String, RuleContext>,
        usize,
    ) {
        let rule_files: Vec<PathBuf> = if let Some(sources) = sources {
            sources
                .files()
                .iter()
                .filter(|file| {
                    !file.follows_directory_symlink()
                        && !file
                            .relative_path
                            .components()
                            .any(|c| c.as_os_str() == "third-party")
                        && matches!(
                            file.relative_path.extension().and_then(|e| e.to_str()),
                            Some("yar" | "yara")
                        )
                })
                .map(|file| dir.join(&file.relative_path))
                .collect()
        } else {
            WalkDir::new(dir)
                .follow_links(false)
                .into_iter()
                .filter_entry(|entry| {
                    crate::traits_repo::is_rule_source_entry(entry)
                        && (entry.depth() == 0 || entry.file_name() != "third-party")
                })
                .filter_map(std::result::Result::ok)
                .filter(|entry| {
                    let path = entry.path();
                    path.is_file()
                        && path
                            .extension()
                            .map(|ext| ext == "yar" || ext == "yara")
                            .unwrap_or(false)
                })
                .map(|entry| entry.path().to_path_buf())
                .collect()
        };

        tracing::debug!("Found {} built-in YARA rule files", rule_files.len());

        let Some(re) = rule_start_re() else {
            tracing::warn!(
                "failed to compile YARA rule-start regex; skipping built-in YARA preprocessing"
            );
            return (HashMap::new(), HashMap::new(), 0);
        };

        let process_one = |path: &PathBuf| {
            let bytes = Self::read_source(sources, dir, path)?;
            let raw_source = String::from_utf8_lossy(&bytes);
            let source = yara_classify::inject_condition_filetype_hints(&raw_source);
            let split = Self::split_monolithic_by_tier(&source, "traits", re);
            tracing::trace!(
                path = %path.display(),
                buckets = ?split.tiers.keys().collect::<Vec<_>>(),
                "Collected built-in YARA source"
            );
            Some(split)
        };

        let processed: Vec<SplitSource> = off_pool_flat_map(&rule_files, |f| {
            process_one(f).into_iter().collect::<Vec<_>>()
        });

        let mut tier_sources: HashMap<String, Vec<(String, String)>> = HashMap::new();
        let mut rule_contexts: HashMap<String, RuleContext> = HashMap::new();
        let mut tier_counts: HashMap<String, usize> = HashMap::new();
        // Count actual public rules, not files: a single .yar file holds many rules.
        let mut rule_count = 0usize;

        for split in processed {
            rule_count += split.contexts.len();
            rule_contexts.extend(split.contexts);
            for (bucket, source) in split.tiers {
                *tier_counts.entry(bucket.clone()).or_insert(0) += 1;
                tier_sources
                    .entry(bucket)
                    .or_default()
                    .push(("traits".to_string(), source));
            }
        }

        for (bucket, count) in &tier_counts {
            tracing::info!("Built-in bucket {bucket}: {count} source(s)");
        }

        (tier_sources, rule_contexts, rule_count)
    }

    /// Collect third-party YARA rule sources, bucketing each rule by filetype.
    ///
    /// Small files (single-rule or few rules from one vendor) are classified as a whole.
    /// Large monolithic files (like YARAForge's single .yar with ~11K rules) are split
    /// per-rule so each rule goes to the correct bucket(s).
    ///
    /// Returns `(tier_sources, rule_contexts, total_source_count, unusable_count, disabled_count)`.
    /// `tier_sources` maps each filetype bucket (or [`FALLBACK_BUCKET`]) to its
    /// list of `(namespace, source)` pairs.
    #[cfg(test)]
    pub(super) fn collect_third_party_sources_tiered(
        dir: &Path,
    ) -> (
        HashMap<String, Vec<(String, String)>>,
        HashMap<String, RuleContext>,
        usize,
        usize,
        usize,
    ) {
        Self::collect_third_party_sources_tiered_with_sources(dir, None)
    }

    pub(super) fn collect_third_party_sources_tiered_with_sources(
        dir: &Path,
        sources: Option<&crate::rule_sources::RuleSources>,
    ) -> (
        HashMap<String, Vec<(String, String)>>,
        HashMap<String, RuleContext>,
        usize,
        usize,
        usize,
    ) {
        let disabled_rules = crate::third_party_config::disabled_rule_ids();

        let rule_files: Vec<PathBuf> = if let Some(sources) = sources {
            sources
                .files()
                .iter()
                .filter(|file| {
                    !file.follows_directory_symlink()
                        && true
                        && matches!(
                            file.relative_path.extension().and_then(|e| e.to_str()),
                            Some("yar" | "yara")
                        )
                })
                .map(|file| dir.join(&file.relative_path))
                .collect()
        } else {
            WalkDir::new(dir)
                .follow_links(false)
                .into_iter()
                .filter_entry(crate::traits_repo::is_rule_source_entry)
                .filter_map(std::result::Result::ok)
                .filter(|entry| {
                    let path = entry.path();
                    path.is_file()
                        && path
                            .extension()
                            .map(|e| e == "yar" || e == "yara")
                            .unwrap_or(false)
                })
                .map(|entry| entry.path().to_path_buf())
                .collect()
        };

        tracing::debug!("Found {} third-party YARA files", rule_files.len());

        let Some(re) = rule_start_re() else {
            tracing::warn!(
                "failed to compile YARA rule-start regex; skipping third-party YARA preprocessing"
            );
            return (HashMap::new(), HashMap::new(), 0, 0, 0);
        };

        struct Processed {
            path: PathBuf,
            namespace: String,
            split: SplitSource,
            unusable_stripped: usize,
            disabled_stripped: usize,
        }

        let process_one = |path: &PathBuf| {
            let bytes = Self::read_source(sources, dir, path)?;

            let namespace = path
                .strip_prefix(dir)
                .ok()
                .and_then(|rel| rel.to_str())
                .map(|s| {
                    let parts: Vec<&str> = s
                        .split(std::path::MAIN_SEPARATOR)
                        .filter(|p| !p.is_empty())
                        .collect();
                    let mut ns_parts = parts.to_vec();
                    if let Some(last) = ns_parts.last_mut() {
                        *last = last.trim_end_matches(".yar").trim_end_matches(".yara");
                    }
                    format!("3p.{}", ns_parts.join("."))
                })
                .unwrap_or_else(|| "3p".to_string());

            let raw_source = String::from_utf8_lossy(&bytes);

            let (raw_source, unusable_stripped) =
                if raw_source.contains("vt.") || raw_source.contains("hash.") {
                    let (filtered, count) = Self::filter_unusable_rules(&raw_source, re);
                    (std::borrow::Cow::Owned(filtered), count)
                } else {
                    (raw_source, 0)
                };

            if raw_source.trim().is_empty() {
                return None;
            }

            let source = yara_classify::inject_condition_filetype_hints(&raw_source);

            let (filtered_source, disabled_stripped) =
                Self::filter_disabled_rules(&source, &namespace, &disabled_rules, re);

            if filtered_source.trim().is_empty() {
                return None;
            }

            let split = Self::split_monolithic_by_tier(&filtered_source, &namespace, re);
            Some(Processed {
                path: path.clone(),
                namespace,
                split,
                unusable_stripped,
                disabled_stripped,
            })
        };

        // Read and preprocess in parallel unless already on a rayon worker.
        // The transform is pure, but nested rayon here can deadlock cold YARA
        // initialization when other workers are waiting on the singleton.
        let processed: Vec<Processed> = off_pool_flat_map(&rule_files, |f| {
            process_one(f).into_iter().collect::<Vec<_>>()
        });

        let mut tier_sources: HashMap<String, Vec<(String, String)>> = HashMap::new();
        let mut rule_contexts: HashMap<String, RuleContext> = HashMap::new();
        // `fragments` counts per-bucket source splits (for diagnostics);
        // `rule_count` counts actual public rules — a monolithic pack holds
        // thousands per file.
        let mut fragments = 0;
        let mut rule_count = 0;
        let mut unusable_count = 0;
        let mut disabled_count = 0;
        let mut tier_counts: HashMap<String, usize> = HashMap::new();

        for p in processed {
            if p.unusable_stripped > 0 {
                tracing::debug!(
                    "{}: stripped {} rule(s) that need VirusTotal context or hash the whole file",
                    p.path.display(),
                    p.unusable_stripped,
                );
            }
            unusable_count += p.unusable_stripped;
            disabled_count += p.disabled_stripped;
            rule_count += p.split.contexts.len();
            rule_contexts.extend(p.split.contexts);

            for (bucket, tier_source) in p.split.tiers {
                fragments += 1;
                *tier_counts.entry(bucket.clone()).or_insert(0) += 1;
                tier_sources
                    .entry(bucket)
                    .or_default()
                    .push((p.namespace.clone(), tier_source));
            }
        }

        for (bucket, count) in &tier_counts {
            tracing::info!("Third-party bucket {bucket}: {count} source(s)");
        }
        tracing::debug!(
            "Successfully added {} third-party YARA source(s) across {} bucket(s)",
            fragments,
            tier_counts.len().max(1),
        );

        (
            tier_sources,
            rule_contexts,
            rule_count,
            unusable_count,
            disabled_count,
        )
    }

    pub(super) fn derive_rule_context(
        rule_name: &str,
        rule_text: &str,
        namespace: &str,
    ) -> RuleContext {
        let lower = rule_text.to_ascii_lowercase();
        let tags = extract_header_tags_from_source(rule_text);
        let mut filetypes: Vec<String> = Vec::new();
        let mut filetype_source = "none".to_string();
        let mut os_meta: Option<String> = None;
        let mut arch_context: Option<String> = None;
        let mut metadata_hint_text = String::new();

        for line in lower.lines() {
            let trimmed = line.trim();
            if (trimmed.starts_with("filetype") || trimmed.starts_with("filetypes"))
                && trimmed.contains('=')
                && let Some(val) = trimmed.split('=').nth(1)
            {
                filetypes = val
                    .split(',')
                    .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !filetypes.is_empty() {
                    filetype_source = "metadata".to_string();
                }
            }
            if trimmed.starts_with("os") && trimmed.contains('=') {
                let after_os = &trimmed[2..];
                if (after_os.starts_with(' ') || after_os.starts_with('='))
                    && let Some(val) = trimmed.split('=').nth(1)
                {
                    let val = val.trim().trim_matches('"').trim_matches('\'');
                    if !val.is_empty() {
                        os_meta = Some(val.to_string());
                    }
                }
            }
            if trimmed.starts_with("arch_context")
                && trimmed.contains('=')
                && let Some(val) = trimmed.split('=').nth(1)
            {
                let val = val.trim().trim_matches('"').trim_matches('\'');
                if !val.is_empty() {
                    arch_context = Some(val.to_string());
                }
            }
            if let Some((key, val)) = trimmed.split_once('=') {
                let key = key.trim();
                if matches!(
                    key,
                    "description"
                        | "source_url"
                        | "reference"
                        | "category"
                        | "classification"
                        | "threat_name"
                        | "scan_context"
                        | "tags"
                ) {
                    if !metadata_hint_text.is_empty() {
                        metadata_hint_text.push(' ');
                    }
                    metadata_hint_text.push_str(val.trim().trim_matches('"').trim_matches('\''));
                }
            }
        }

        // Strongest signal: the rule's own condition. A magic-byte check
        // (MZ / ELF / Mach-O / PDF / OLE / ZIP) or a YARA module reference
        // (`pe.` / `elf.` / `macho.` / `dotnet.`) pins the filetype regardless
        // of name or metadata, and catches rules with no naming signal at all.
        if filetypes.is_empty()
            && let Some(ft) = yara_classify::filetype_from_magic(&lower)
        {
            filetypes = vec![ft.to_string()];
            filetype_source = "condition".to_string();
        }
        // High-confidence string markers in the body (e.g. the `_CorExeMain`
        // .NET entry-point symbol) when there is no magic/module signal.
        if filetypes.is_empty() {
            let inferred = yara_classify::infer_filetypes_from_string_markers(&lower);
            if !inferred.is_empty() {
                filetypes = inferred
                    .iter()
                    .map(std::string::ToString::to_string)
                    .collect();
                filetype_source = "string-marker".to_string();
            }
        }
        if filetypes.is_empty() {
            let inferred = yara_classify::infer_filetypes_from_tags(&tags);
            if !inferred.is_empty() {
                filetypes = inferred
                    .iter()
                    .map(std::string::ToString::to_string)
                    .collect();
                filetype_source = "tag".to_string();
            }
        }
        if filetypes.is_empty() {
            let inferred = yara_classify::infer_filetypes_from_metadata_text(&metadata_hint_text);
            if !inferred.is_empty() {
                filetypes = inferred
                    .iter()
                    .map(std::string::ToString::to_string)
                    .collect();
                filetype_source = "metadata-text".to_string();
            }
        }
        if filetypes.is_empty() {
            let inferred = yara_classify::infer_filetypes(rule_name, os_meta.as_deref());
            if !inferred.is_empty() {
                filetypes = inferred
                    .iter()
                    .map(std::string::ToString::to_string)
                    .collect();
                filetype_source = "rule-name".to_string();
            }
        }
        if filetypes.is_empty() {
            let inferred =
                yara_classify::infer_filetypes_from_namespace(namespace, os_meta.as_deref());
            if !inferred.is_empty() {
                filetypes = inferred
                    .iter()
                    .map(std::string::ToString::to_string)
                    .collect();
                filetype_source = "namespace".to_string();
            }
        }
        // Last resort: curated rule-name → filetype overrides for known families
        // with no inferable signal. Anything still empty stays in `fallback`.
        if filetypes.is_empty() {
            let inferred = yara_classify::filetypes_from_override(rule_name);
            if !inferred.is_empty() {
                filetypes = inferred
                    .iter()
                    .map(std::string::ToString::to_string)
                    .collect();
                filetype_source = "override-table".to_string();
            }
        }

        // Collapse binary-format aliases (dll/exe -> pe, so/ko -> elf,
        // dylib/kext -> macho) so each rule lands in exactly one bucket. A scan
        // loads every alias of a detected type together, so separate alias
        // buckets would only duplicate the rule.
        for ft in &mut filetypes {
            let canon = yara_classify::canonical_binary_filetype(ft);
            if canon != ft.as_str() {
                *ft = canon.to_string();
            }
        }
        {
            let mut seen = std::collections::HashSet::new();
            filetypes.retain(|ft| seen.insert(ft.clone()));
        }

        let mut platforms: Vec<String> =
            crate::third_party_yara::platforms_from_name_and_os(rule_name, os_meta.as_deref())
                .iter()
                .map(platform_label)
                .map(std::string::ToString::to_string)
                .collect();

        if platforms.is_empty()
            && filetypes
                .iter()
                .any(|ft| matches!(ft.as_str(), "sh" | "bash" | "zsh"))
        {
            platforms.push("unix".to_string());
        }
        if platforms.is_empty() && looks_like_unix_shell_payload(&lower) {
            platforms.push("unix".to_string());
        }

        // Route by canonical filefacts labels only. Tags that name no file
        // type are dropped, so such a rule lands in the fallback bucket rather
        // than in a bucket no scan ever loads.
        let canonical = crate::analyzers::yara_buckets_for_tags(&filetypes);
        if canonical.is_empty() && !filetypes.is_empty() {
            tracing::debug!(
                rule = rule_name,
                tags = ?filetypes,
                "YARA filetype tags name no file type; routing to fallback"
            );
            filetype_source = "none".to_string();
        }
        let filetypes = canonical;

        RuleContext {
            filetypes,
            filetype_source,
            platforms,
            os_meta,
            arch_context,
        }
    }

    /// Split a large monolithic YARA source into per-filetype-bucket chunks.
    ///
    /// Extracts import statements and private rules, then buckets each public
    /// rule by the filetype strings of its derived [`RuleContext`] (drawn from
    /// the same vocabulary as
    /// [`crate::analyzers::FileTypeExt::yara_filetypes`]). A rule with no
    /// filetype constraint lands in [`FALLBACK_BUCKET`] (always scanned). Private
    /// rules are duplicated into every bucket that has dependents (simplest
    /// approach since there are typically <30 private rules).
    pub(super) fn split_monolithic_by_tier(
        source: &str,
        namespace: &str,
        rule_re: &regex::Regex,
    ) -> SplitSource {
        // Extract imports from top of file
        let mut imports = String::new();
        for line in source.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("import ") {
                imports.push_str(line);
                imports.push('\n');
            }
            // Stop scanning for imports once we hit a rule
            if trimmed.starts_with("rule ") || trimmed.starts_with("private rule") {
                break;
            }
        }

        // Parse rule boundaries
        struct RuleInfo<'a> {
            start: usize,
            end: usize,
            name: &'a str,
            is_private: bool,
        }

        let mut rules: Vec<RuleInfo<'_>> = Vec::new();
        for cap in rule_re.captures_iter(source) {
            let (Some(name_match), Some(start_match)) = (cap.get(3), cap.get(0)) else {
                continue;
            };
            let name = name_match.as_str();
            let start = start_match.start();
            let is_private = cap
                .get(2)
                .map(|m| m.as_str().contains("private"))
                .unwrap_or(false);
            rules.push(RuleInfo {
                start,
                end: 0,
                name,
                is_private,
            });
        }

        // Fill end positions: each rule ends where the next begins
        let starts: Vec<usize> = rules.iter().map(|r| r.start).collect();
        for (i, rule) in rules.iter_mut().enumerate() {
            rule.end = starts.get(i + 1).copied().unwrap_or(source.len());
        }

        // Collect private rules (included in every tier)
        let private_chunk: String = rules
            .iter()
            .filter(|r| r.is_private)
            .map(|r| &source[r.start..r.end])
            .collect::<Vec<_>>()
            .join("\n");

        // Bucket each public rule into each of its filetype strings, or the
        // fallback bucket when it carries no filetype constraint.
        let mut tier_rules: HashMap<String, Vec<&str>> = HashMap::new();
        let mut contexts: HashMap<String, RuleContext> = HashMap::new();
        let public: Vec<&RuleInfo<'_>> = rules.iter().filter(|r| !r.is_private).collect();
        let derive = |r: &&RuleInfo<'_>| {
            std::iter::once(Self::derive_rule_context(
                r.name,
                &source[r.start..r.end],
                namespace,
            ))
        };
        // A concatenated rule file runs to ~12k rules (YARAForge's does), and
        // deriving their contexts on one thread was the longest piece of a
        // first run's rule collection. Small files are not worth the threads.
        let derived: Vec<RuleContext> = if public.len() >= 512 {
            off_pool_flat_map(&public, derive)
        } else {
            public.iter().flat_map(derive).collect()
        };
        let is_third_party = namespace.starts_with("3p.");
        for (r, mut context) in public.into_iter().zip(derived) {
            let rule_text = &source[r.start..r.end];
            if context.filetypes.is_empty() {
                tier_rules
                    .entry(FALLBACK_BUCKET.to_string())
                    .or_default()
                    .push(rule_text);
            } else {
                // Drop buckets for types that do not take third-party YARA
                // (text, data, json, unknown) without leaking rules targeted
                // solely at those types into the always-scanned fallback.
                context.filetypes.retain(|ft| {
                    if is_third_party {
                        !crate::analyzers::skips_third_party_yara_bucket(ft)
                    } else {
                        !ft.eq_ignore_ascii_case(crate::FileType::Unknown.label())
                    }
                });
                if context.filetypes.is_empty() {
                    tracing::trace!(
                        rule = r.name,
                        namespace,
                        "Dropping YARA rule targeted only at excluded file types"
                    );
                    continue;
                }
                for ft in &context.filetypes {
                    tier_rules.entry(ft.clone()).or_default().push(rule_text);
                }
            }
            contexts.insert(rule_context_key(namespace, r.name), context);
        }

        // Build per-bucket source strings
        let mut result: HashMap<String, String> = HashMap::new();
        for (bucket, rule_texts) in tier_rules {
            let mut s = String::with_capacity(imports.len() + private_chunk.len() + 4096);
            s.push_str(&imports);
            s.push('\n');
            if !private_chunk.is_empty() {
                s.push_str(&private_chunk);
                s.push('\n');
            }
            for text in rule_texts {
                s.push_str(text);
            }
            result.insert(bucket, s);
        }

        SplitSource {
            tiers: result,
            contexts,
        }
    }

    /// Filter out disabled rules from YARA source.
    /// Returns the filtered source and the count of removed rules.
    pub(super) fn filter_disabled_rules(
        source: &str,
        namespace: &str,
        disabled_rules: &std::collections::HashSet<String>,
        re: &regex::Regex,
    ) -> (String, usize) {
        // Quick check: if no disabled rules, return as-is
        if disabled_rules.is_empty() {
            return (source.to_string(), 0);
        }

        let mut result = String::with_capacity(source.len());
        let mut last_end = 0;
        let mut removed = 0;

        // Find all rule starts and their positions
        let mut rule_ranges: Vec<(usize, usize, &str)> = Vec::new();
        for cap in re.captures_iter(source) {
            let (Some(rule_name_match), Some(rule_start_match)) = (cap.get(3), cap.get(0)) else {
                continue;
            };
            let rule_name = rule_name_match.as_str();
            let rule_start = rule_start_match.start();
            rule_ranges.push((rule_start, 0, rule_name)); // end will be filled later
        }

        // Fill in rule end positions (start of next rule or end of source)
        let range_starts: Vec<usize> = rule_ranges.iter().map(|r| r.0).collect();
        for (i, range) in rule_ranges.iter_mut().enumerate() {
            range.1 = range_starts.get(i + 1).copied().unwrap_or(source.len());
        }

        // Build filtered source
        for (start, end, rule_name) in rule_ranges {
            // Use trait_id format (third_party/vendor/...) for consistency with config
            let trait_id = crate::third_party_yara::derive_trait_id(namespace, rule_name);
            if disabled_rules.contains(&trait_id) {
                // Skip this rule - add any content before it that hasn't been added yet
                if start > last_end {
                    result.push_str(&source[last_end..start]);
                }
                last_end = end;
                removed += 1;
                tracing::debug!("Filtered disabled rule: {}", trait_id);
            }
        }

        // Add remaining content
        if last_end < source.len() {
            result.push_str(&source[last_end..]);
        }

        // If nothing was removed, return original to avoid allocation
        if removed == 0 {
            return (source.to_string(), 0);
        }

        (result, removed)
    }

    /// Strip the rules this scanner has no use for: those that reference the
    /// VirusTotal module (`vt.`), which has no data here, and those that
    /// digest the whole file (see [`hashes_whole_file`]) or a section or
    /// resource of it (see [`hashes_laid_out_part`]).
    ///
    /// Returns the filtered source and the count of removed rules; every other
    /// rule is kept as it is.
    pub(super) fn filter_unusable_rules(source: &str, re: &regex::Regex) -> (String, usize) {
        let mut rule_ranges: Vec<(usize, usize)> = Vec::new();
        for cap in re.captures_iter(source) {
            let Some(rule_start_match) = cap.get(0) else {
                continue;
            };
            let rule_start = rule_start_match.start();
            rule_ranges.push((rule_start, 0));
        }

        if rule_ranges.is_empty() {
            return (source.to_string(), 0);
        }

        // Fill end positions: each rule ends where the next begins
        let starts: Vec<usize> = rule_ranges.iter().map(|r| r.0).collect();
        for (i, range) in rule_ranges.iter_mut().enumerate() {
            range.1 = starts.get(i + 1).copied().unwrap_or(source.len());
        }

        let mut result = String::with_capacity(source.len());
        let mut last_end = 0;
        let mut removed = 0;

        for (start, end) in &rule_ranges {
            let rule_text = &source[*start..*end];
            if rule_text.contains("vt.")
                || hashes_whole_file(rule_text)
                || hashes_laid_out_part(rule_text)
            {
                // Skip this rule, keep content before it
                if *start > last_end {
                    result.push_str(&source[last_end..*start]);
                }
                last_end = *end;
                removed += 1;
            }
        }

        if removed == 0 {
            return (source.to_string(), 0);
        }

        if last_end < source.len() {
            result.push_str(&source[last_end..]);
        }

        (result, removed)
    }
}

/// Whether a rule digests the whole file, as `hash.sha1(0, filesize)` does.
///
/// Such a rule names one file by its MD5, SHA-1 or SHA-256, and to ask it
/// YARA reads every byte of every file it scans: 0.1 s of a 40 MB library's
/// scan went to three digests no rule matched. A file is already known here
/// by its SHA-256 (`file.sha256` in a trait, and the known-bad lists), so
/// these rules are dropped instead of run.
pub(crate) fn hashes_whole_file(rule: &str) -> bool {
    hash_calls(rule).any(|arguments| {
        let mut arguments = arguments.split(',').map(str::trim);
        arguments.next() == Some("0")
            && arguments.next() == Some("filesize")
            && arguments.next().is_none()
    })
}

/// Whether a rule digests a part of the file that the file's own layout
/// sizes: a section, a resource, an overlay, as
/// `hash.md5(pe.sections[i].raw_data_offset, pe.sections[i].raw_data_size)`
/// does, in a loop over every one of them.
///
/// Such a rule names one sample by the MD5 or SHA-256 of a section, and to
/// ask it YARA reads every section of every file of that format: two rules
/// were 0.12 s of the scan of two 42 MB libraries, and 45 more ask the same
/// of every PE's sections and resources. Nothing matched by them is caught
/// another way yet, and they are dropped all the same: a digest finds only
/// the bytes it was taken from.
///
/// A digest of a stated number of bytes (`hash.md5(0, 1024)`) reads that
/// many, and one of a value (`hash.md5(pe.rich_signature.clear_data)`) reads
/// none of the file; both are kept.
pub(crate) fn hashes_laid_out_part(rule: &str) -> bool {
    hash_calls(rule).any(|arguments| {
        let Some((_, size)) = arguments.split_once(',') else {
            return false;
        };
        let size: String = size.chars().filter(|c| !c.is_whitespace()).collect();
        [".size", ".raw_data_size", ".length"]
            .iter()
            .any(|member| size.ends_with(member))
    })
}

/// The arguments of each `hash.` call in `rule`, as written. A call on a
/// `//` line is not one: a rule's text runs to the start of the next, and a
/// rule commented out below it would have it dropped for what it never asks.
fn hash_calls(rule: &str) -> impl Iterator<Item = &str> {
    rule.match_indices("hash.").filter_map(|(at, _)| {
        let line = &rule[rule[..at].rfind('\n').map_or(0, |end| end + 1)..at];
        if line.trim_start().starts_with("//") {
            return None;
        }
        let (_, rest) = rule[at..].split_once('(')?;
        Some(rest.split_once(')')?.0)
    })
}

/// Loops in a condition from which it is a decoder, whatever they range over.
const DECODER_LOOPS: usize = 4;

/// Whether a rule's condition is itself a decoder: it loops over a range,
/// reads bytes with `uint8()` and its kin, and XORs or shifts what it reads,
/// either across the file (a bound names `filesize` or a section's size) or
/// in [`DECODER_LOOPS`] loops or more.
///
/// YARA interprets such a condition one byte at a time, at every place its
/// strings match: 121 of 2,805 inline rules were 71% of the YARA time of the
/// slowest rules over the fixtures. They are not compiled. What they looked
/// for is decoded once by the string extractor or an unpacker instead, and
/// matched as it reads (`type: encoded`).
///
/// A source of several rules is judged whole, from its first condition on.
pub(crate) fn decodes_in_condition(source: &str) -> bool {
    let Some((_, condition)) = source.split_once("condition:") else {
        return false;
    };
    let (Some(reads), Some(loops), Some(ranges), Some(whole)) = (
        static_regex!(r"\bu?int(?:8|16|32|64)(?:be)?\("),
        static_regex!(r"\bfor\s+(?:any|all|none|\d+)\s"),
        static_regex!(
            r"\bfor\s+(?:any|all|none|\d+)\s+\w+(?:\s*,\s*\w+)?\s+in\s+\(([^()]*(?:\([^()]*\)[^()]*)*)\.\.([^()]*(?:\([^()]*\)[^()]*)*)\)"
        ),
        static_regex!(r"filesize|\.size\b|raw_data_size|\.length\b"),
    ) else {
        return false;
    };
    let condition: String = condition
        .lines()
        .map(|line| line.split_once("//").map_or(line, |(code, _)| code))
        .flat_map(|code| [code, "\n"])
        .collect();
    if !["^", "<<", ">>"].iter().any(|op| condition.contains(op)) || !reads.is_match(&condition) {
        return false;
    }
    let mut ranges = ranges.captures_iter(&condition).peekable();
    ranges.peek().is_some()
        && (loops.find_iter(&condition).count() >= DECODER_LOOPS
            || ranges.any(|range| {
                range
                    .iter()
                    .skip(1)
                    .flatten()
                    .any(|bound| whole.is_match(bound.as_str()))
            }))
}

fn contains_word_ci(haystack: &str, word: &str) -> bool {
    let hb = haystack.as_bytes();
    let wb = word.as_bytes();
    if wb.is_empty() || hb.len() < wb.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    for i in 0..=hb.len() - wb.len() {
        if hb[i..i + wb.len()].eq_ignore_ascii_case(wb)
            && (i == 0 || !is_word(hb[i - 1]))
            && (i + wb.len() == hb.len() || !is_word(hb[i + wb.len()]))
        {
            return true;
        }
    }
    false
}

/// Prepend `any of them and (...)` to monotonic positive single-rule YARA
/// sources that invoke module structure loops/calls (`pe.sections`, `elf.sections`,
/// `dotnet.streams`, `pe.imports`, etc.) before checking whether any pattern in
/// `strings:` matched the file.
pub(super) fn hoist_any_of_them_gate(source: &str) -> String {
    if !source.contains("import ")
        || !source.contains("strings:")
        || !source.contains("condition:")
        || source.contains("private rule")
        || source.matches("rule ").count() != 1
    {
        return source.to_string();
    }
    let Some((before_cond, after_cond)) = source.split_once("condition:") else {
        return source.to_string();
    };
    let Some((_, strings_block)) = before_cond.split_once("strings:") else {
        return source.to_string();
    };
    if !strings_block
        .lines()
        .any(|l| l.trim_start().starts_with('$'))
    {
        return source.to_string();
    }
    let Some(close) = after_cond.rfind('}') else {
        return source.to_string();
    };
    if !after_cond[close + 1..].trim().is_empty() {
        return source.to_string();
    }
    let body = &after_cond[..close];
    if !body.contains(".sections")
        && !body.contains(".number_of_sections")
        && !body.contains(".streams")
        && !body.contains(".segments")
        && !body.contains(".imports(")
        && !body.contains(".exports(")
    {
        return source.to_string();
    }
    let clean: String = body
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    let trimmed = clean.trim_start();
    if trimmed.starts_with('$')
        || trimmed.starts_with("any of them")
        || trimmed.starts_with("all of them")
    {
        return source.to_string();
    }
    if contains_word_ci(&clean, "or")
        || contains_word_ci(&clean, "not")
        || contains_word_ci(&clean, "none")
        || (clean.contains("for all") && !clean.contains("for all of"))
    {
        return source.to_string();
    }
    let cb = clean.as_bytes();
    for (i, &b) in cb.iter().enumerate() {
        if b == b'#' && (i < 2 || &cb[i - 2..i] != b"..") {
            return source.to_string();
        }
    }
    let has_pos_str = clean.contains(" of them") || clean.contains("..#") || clean.contains('$');
    if !has_pos_str {
        return source.to_string();
    }
    format!(
        "{before_cond}condition:\n    any of them and (\n{body}\n    )\n}}{}",
        &after_cond[close + 1..]
    )
}
