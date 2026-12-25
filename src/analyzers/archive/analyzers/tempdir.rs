//! Archive analyzers that extract to a temporary directory: PyInstaller, JAR and generic archives.

// Split out of the parent module for size; it shares the parent's namespace.
#[allow(clippy::wildcard_imports)]
use super::*;

impl ArchiveAnalyzer {
    /// Analyze a PyInstaller-bundled executable entirely in memory. Decodes
    /// every CArchive entry and PYZ contents via `unpack::pyinstaller`, then
    /// feeds each as a [`MemoryArchiveMember`] into the same per-member
    /// pipeline used for ZIP archives.
    pub(in super::super) fn analyze_pyinstaller_archive_in_memory(
        &self,
        mem: unpack::pyinstaller::MemoryStats,
        archive_path: &Path,
        report: &mut AnalysisReport,
        start: std::time::Instant,
    ) {
        let member = |entry: unpack::pyinstaller::MemoryEntry| {
            let logical = Path::new(&entry.name);
            let file_type = crate::analyzers::detect_file_type_from_data(logical, &entry.data);
            let sha256 = calculate_sha256(&entry.data);
            MemoryArchiveMember {
                relative_path: entry.name,
                data: entry.data.into(),
                file_type,
                sha256,
                container_kind: Some(pyinstaller_entry_kind(entry.kind).to_string()),
                fileid: None,
            }
        };
        // Each entry is typed and digested by itself, and a bundle's are
        // its interpreter and libraries: 0.1 s of a 60 MB one's on one
        // thread, before any of them could be analyzed.
        let members: Vec<MemoryArchiveMember> = if crate::rayon_nest::inner_work_parallel() {
            use rayon::prelude::*;
            mem.entries.into_par_iter().map(member).collect()
        } else {
            mem.entries.into_iter().map(member).collect()
        };

        let mut pyarmor = pyarmor_members::Collector::default();
        for member in &members {
            pyarmor.observe(member);
        }
        let mut members = members;
        members.extend(pyarmor.recover(
            |message| {
                report
                    .analysis_gaps
                    .record(crate::types::AnalysisGap::EmbeddedSourceIncomplete);
                report.metadata.errors.push(message);
            },
            || self.is_cancelled(),
        ));

        self.analyze_in_memory_members(
            members,
            archive_path,
            report,
            start,
            "PyInstaller archive",
            "memory PyInstaller",
            vec!["archive_analyzer".to_string(), "pyinstx".to_string()],
        );

        // The interpreter version is filefacts' `binary.installer.python_version`.
    }

    /// Analyze JAR-like archives (JAR, WAR, EAR, APK, AAR) with optimized class file handling.
    ///
    /// JAR analysis is optimized with a three-phase approach:
    /// 1. YARA scan ALL .class files in parallel (fast)
    /// 2. Full analysis on interesting classes (main class, YARA-flagged, sample)
    /// 3. Analyze non-class files (scripts, configs, manifests)
    ///
    /// This avoids full decompilation of thousands of benign library classes while
    /// ensuring suspicious classes are thoroughly analyzed.
    ///
    /// # Arguments
    /// * `temp_dir` - Extracted archive directory
    /// * `report` - Mutable report to aggregate findings into
    /// * `start` - Analysis start time for duration tracking
    pub(in super::super) fn analyze_jar_archive(
        &self,
        temp_dir: &Path,
        report: &mut AnalysisReport,
        start: std::time::Instant,
    ) {
        // Find main class from MANIFEST.MF
        let main_class = find_main_class(temp_dir);
        if let Some(ref mc) = main_class {
            debug!("Main-Class: {}", mc);
        }

        // `jar.*` kv comes from filefacts's dual emission in the
        // capability mapper — no temp-dir walk needed here.

        // Collect all files
        let all_files = extracted_files(temp_dir, report);

        // Separate class files from non-class files
        let (class_files, other_files): (Vec<_>, Vec<_>) = all_files
            .into_iter()
            .partition(|e| e.path().extension().is_some_and(|ext| ext == "class"));

        let total_class_files = class_files.len();
        debug!("Found {} .class files", total_class_files);

        // Phase 1: score every class and optionally run class-bucket YARA in
        // the same read, so salience ranking does not add a second archive walk.
        let yara_start = std::time::Instant::now();
        let triage_results = self.triage_jar_classes(
            self.yara_engine.as_deref(),
            &report.analysis_gaps,
            &class_files,
            |entry| match std::fs::read(entry.path()) {
                Ok(data) => Some(std::borrow::Cow::Owned(data)),
                Err(e) => {
                    debug!("Failed to read {}: {}", entry.path().display(), e);
                    None
                }
            },
        );
        debug!(
            "JAR class triage completed in {:.2}s",
            yara_start.elapsed().as_secs_f64()
        );

        let mut flagged_classes = HashSet::new();
        let mut collected_yara_matches = Vec::with_capacity(50);
        let mut class_scores = vec![0usize; class_files.len()];
        for triage in triage_results {
            class_scores[triage.index] = triage.score;
            if triage.retain {
                flagged_classes.insert(class_files[triage.index].path().to_path_buf());
            }
            for ym in triage.matches {
                if !collected_yara_matches
                    .iter()
                    .any(|m: &YaraMatch| m.rule == ym.rule)
                {
                    collected_yara_matches.push(ym);
                }
            }
        }

        // Add collected YARA matches to report
        for ym in collected_yara_matches {
            if !report.yara_matches.iter().any(|m| m.rule == ym.rule) {
                report.yara_matches.push(ym);
            }
        }

        debug!("{} classes flagged by YARA", flagged_classes.len());

        // Phase 2: Run full JavaClassAnalyzer only on interesting classes
        // - Main class
        // - YARA-flagged classes
        // - A sample ranked by salient APIs. A package name is chosen by
        //   whoever built the jar, so a library-looking one earns no pass.
        let interesting_classes: Vec<_> = class_files
            .iter()
            .filter(|e| {
                let path = e.path();
                let path_str = path.to_string_lossy();

                // Always analyze main class
                if let Some(ref mc) = main_class {
                    let class_path = mc.replace('.', "/") + ".class";
                    if path_str.ends_with(&class_path) {
                        return true;
                    }
                }

                // Always analyze YARA-flagged classes; the rest compete
                // for the ranked sample below.
                flagged_classes.contains(path)
            })
            .collect();

        // Also include a bounded sample of non-flagged classes,
        // prioritizing classes with salient APIs rather than attacker-controlled
        // archive order. Exclude main/YARA classes already selected.
        let interesting_paths: HashSet<&Path> = interesting_classes
            .iter()
            .map(|entry| entry.path())
            .collect();
        let mut sample_classes: Vec<(usize, u64, _)> = class_files
            .iter()
            .enumerate()
            .filter(|(_, entry)| !interesting_paths.contains(entry.path()))
            .map(|(index, entry)| {
                let len = entry.metadata().map_or(0, |meta| meta.len());
                (index, len, entry)
            })
            .collect();
        keep_top_ranked(
            &mut sample_classes,
            20,
            |(left_idx, left_len, left), (right_idx, right_len, right)| {
                class_scores[*right_idx]
                    .cmp(&class_scores[*left_idx])
                    .then_with(|| right_len.cmp(left_len))
                    .then_with(|| left.path().cmp(right.path()))
            },
        );

        let mut classes_to_analyze: Vec<_> = interesting_classes
            .into_iter()
            .chain(sample_classes.into_iter().map(|(_, _, entry)| entry))
            .collect();
        let class_paths: Vec<String> = class_files
            .iter()
            .map(|entry| posix_relative_path(entry.path(), temp_dir))
            .collect();
        let selected_paths: Vec<String> = classes_to_analyze
            .iter()
            .map(|entry| posix_relative_path(entry.path(), temp_dir))
            .collect();
        let companions =
            jar_nest_companion_indices(&class_paths, selected_paths.iter().map(String::as_str));
        classes_to_analyze.extend(companions.into_iter().map(|index| &class_files[index]));

        debug!("Full analysis on {} classes", classes_to_analyze.len());

        // Run full analysis on selected classes and stream completed results
        // into one accumulator. The class and non-class phases share it so the
        // JAR's tallies span every analyzed member without retaining both full
        // result vectors until the end.
        let expected_count = classes_to_analyze.len();
        let mut acc = MemberAccumulator::default();

        let members_done = std::sync::atomic::AtomicUsize::new(0);
        let last_progress_ms = AtomicU64::new(0);
        let jar_display = self
            .archive_path_prefix
            .as_deref()
            .unwrap_or(report.target.path.as_str());

        par_filter_fold_members(
            &classes_to_analyze,
            self.members_run_parallel(classes_to_analyze.len()),
            self.current_depth,
            |_| None,
            // In walk order: an entry's size is a `stat` away.
            |_| 0,
            |entry| {
                let _thread_local_cache_clear_guard = ThreadLocalCacheClearGuard;
                if self.is_cancelled() {
                    return None;
                }
                let relative_path = posix_relative_path(entry.path(), temp_dir);
                let entry_path = self.format_entry_path(&relative_path);
                let archive_location = self.format_evidence_location(&relative_path);

                // Large files use anonymous snapshots. The disk member
                // windows bound how many bytes are read concurrently.
                let member_data = {
                    let _extract = crate::mem_profile::phase(crate::mem_profile::Phase::Extract);
                    match crate::file_io::read_file_smart(entry.path()) {
                        Ok(data) => data,
                        Err(e) => {
                            debug!("Failed to read archive member {}: {}", entry_path, e);
                            return None;
                        }
                    }
                };
                let file_data: &[u8] = member_data.as_slice();
                let file_type =
                    crate::analyzers::detect_file_type_from_data(entry.path(), file_data);
                let sha256 = calculate_sha256(file_data);

                let entry_metadata = archive_entry_metadata(
                    entry_path.clone(),
                    &file_type,
                    sha256.clone(),
                    file_data,
                    None,
                );

                let member_start = std::time::Instant::now();

                let _analyze = crate::mem_profile::phase(crate::mem_profile::Phase::Analyze);
                let report = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.analyze_extracted_member(
                        entry.path(),
                        &relative_path,
                        file_data,
                        &file_type,
                        &sha256,
                        None,
                    )
                })) {
                    Ok(Ok(Some(mut r))) => {
                        // Matching is done; drop the fields nothing downstream
                        // reads so they don't pile up across the archive's
                        // members — the same release the windowed member path
                        // performs. These disk-walk paths never did, so every
                        // member of a jar/generic archive kept its traits,
                        // strings, structure, YARA matches, syscalls, paths,
                        // directories and env vars live until the whole scan
                        // finished (57 857 members on the MiniMax sample).
                        r.clear_unserialized_member_fields();
                        Some(r)
                    }
                    Ok(Ok(None)) => None,
                    Ok(Err(e)) => {
                        debug!("Failed to analyze archive member {}: {}", entry_path, e);
                        None
                    }
                    Err(_panic) => {
                        tracing::error!(
                            path = %entry_path,
                            "panic during archive member analysis (caught)"
                        );
                        FAILED_ANALYSES.fetch_add(1, Ordering::Relaxed);
                        None
                    }
                };

                let member_elapsed = member_start.elapsed();
                tracing::debug!(
                    relative_path,
                    file_type = %file_type.report_file_type(),
                    size_bytes = file_data.len(),
                    elapsed_ms = member_elapsed.as_millis() as u64,
                    rayon_thread = ?rayon::current_thread_index(),
                    "archive member timing",
                );
                if member_elapsed.as_millis() > SLOW_ARCHIVE_MEMBER_ANALYSIS_MS {
                    tracing::warn!(
                        relative_path,
                        file_type = %file_type.report_file_type(),
                        size_bytes = file_data.len(),
                        elapsed_ms = member_elapsed.as_millis() as u64,
                        rayon_thread = ?rayon::current_thread_index(),
                        "Slow archive member analysis (JAR)",
                    );
                }

                let done = members_done.fetch_add(1, Ordering::Relaxed) + 1;
                let elapsed_ms = start.elapsed().as_millis() as u64;
                if should_log_progress(done, expected_count, elapsed_ms, &last_progress_ms) {
                    tracing::info!(
                        archive = jar_display,
                        progress = %format!("{done}/{expected_count}"),
                        total_elapsed_ms = elapsed_ms,
                        "jar member analysis progress",
                    );
                }

                Some(MemberAnalysisResult::new(
                    None,
                    entry_path,
                    &archive_location,
                    entry_metadata,
                    report,
                    &self.engine,
                ))
            },
            |result| acc.fold(result),
        );

        // Phase 3: Analyze non-class files (scripts, configs, etc.)
        //
        // The cap here samples a Java archive's incidental resources --
        // images, properties, XML -- and only archives that actually carry
        // bytecode now reach this function; `contains_java_members` sends the
        // rest to the generic path. Before that split every zip-shaped format
        // landed here, which made an npm package's *entire* payload
        // "non-class files" and truncated it in walkdir order -- dropping
        // whatever sorted late, manifests included.
        //
        // Ordering by signal before the cap is the second half: a sample taken
        // for size should never be what decides a verdict, so the members a
        // verdict rests on sort to the front and survive it.
        // Type each member from its bytes, as the in-memory path does.
        let mut non_class_files: Vec<_> = other_files
            .into_iter()
            .filter(|e| {
                let path = e.path();
                let file_type =
                    crate::analyzers::detect_file_type(path).unwrap_or(FileType::Unknown);
                is_interesting_jar_resource(path, &file_type)
            })
            .collect();
        // Path breaks rank ties so the selection is reproducible; walkdir
        // order is filesystem order, which is not.
        non_class_files.sort_by_cached_key(|e| {
            let inside = e.path().strip_prefix(temp_dir).unwrap_or(e.path());
            (member_signal_rank(inside), e.path().to_path_buf())
        });
        non_class_files.truncate(JAR_RESOURCE_SAMPLE);

        let member_count = non_class_files.len();
        let members_done = std::sync::atomic::AtomicUsize::new(0);
        let last_progress_ms = AtomicU64::new(0);
        let analysis_start = std::time::Instant::now();

        let archive_display: &str = self
            .archive_path_prefix
            .as_deref()
            .unwrap_or(report.target.path.as_str());

        tracing::info!(
            archive = archive_display,
            members = member_count,
            depth = self.current_depth,
            "starting parallel archive member analysis",
        );

        par_filter_fold_members(
            &non_class_files,
            self.members_run_parallel(non_class_files.len()),
            self.current_depth,
            |_| None,
            // In walk order: an entry's size is a `stat` away.
            |_| 0,
            |entry| {
                let _thread_local_cache_clear_guard = ThreadLocalCacheClearGuard;
                if self.is_cancelled() {
                    return None;
                }
                let relative_path = posix_relative_path(entry.path(), temp_dir);
                let entry_path = self.format_entry_path(&relative_path);
                let archive_location = self.format_evidence_location(&relative_path);

                // Map large members instead of reading them. This closure runs
                // on every rayon worker at once and nothing bounds how much
                // member data is resident here — unlike the in-memory path,
                // which meters itself through `member_window_bytes`. A read is
                // anonymous dirty memory the kernel cannot reclaim, and
                // installers carry members far larger than that budget (see
                // MEMORY_EXPERIMENTS.md: one sample held ~1.4 GB of member
                // `Vec<u8>` live at once). `read_file_smart` maps above 10 MiB
                // and reads smaller members inline; it does NOT normalize
                // encoding, so the bytes — and with them the sha256 and the
                // detected type — are identical to the previous `fs::read`.
                let member_data = {
                    let _extract = crate::mem_profile::phase(crate::mem_profile::Phase::Extract);
                    match crate::file_io::read_file_smart(entry.path()) {
                        Ok(data) => data,
                        Err(e) => {
                            debug!("Failed to read archive member {}: {}", entry_path, e);
                            return None;
                        }
                    }
                };
                let file_data: &[u8] = member_data.as_slice();
                let file_type =
                    crate::analyzers::detect_file_type_from_data(entry.path(), file_data);
                let sha256 = calculate_sha256(file_data);

                let entry_metadata = archive_entry_metadata(
                    entry_path.clone(),
                    &file_type,
                    sha256.clone(),
                    file_data,
                    None,
                );

                let member_start = std::time::Instant::now();

                let _analyze = crate::mem_profile::phase(crate::mem_profile::Phase::Analyze);
                let report = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.analyze_extracted_member(
                        entry.path(),
                        &relative_path,
                        file_data,
                        &file_type,
                        &sha256,
                        None,
                    )
                })) {
                    Ok(Ok(Some(mut r))) => {
                        // Matching is done; drop the fields nothing downstream
                        // reads so they don't pile up across the archive's
                        // members — the same release the windowed member path
                        // performs. These disk-walk paths never did, so every
                        // member of a jar/generic archive kept its traits,
                        // strings, structure, YARA matches, syscalls, paths,
                        // directories and env vars live until the whole scan
                        // finished (57 857 members on the MiniMax sample).
                        r.clear_unserialized_member_fields();
                        Some(r)
                    }
                    Ok(Ok(None)) => None,
                    Ok(Err(e)) => {
                        debug!("Failed to analyze archive member {}: {}", entry_path, e);
                        None
                    }
                    Err(_panic) => {
                        tracing::error!(
                            path = %entry_path,
                            "panic during archive member analysis (caught)"
                        );
                        FAILED_ANALYSES.fetch_add(1, Ordering::Relaxed);
                        None
                    }
                };

                let done = members_done.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                let member_ms = member_start.elapsed().as_millis();
                tracing::debug!(
                    relative_path = %entry_path,
                    file_type = %file_type.report_file_type(),
                    size_bytes = file_data.len(),
                    elapsed_ms = member_ms as u64,
                    rayon_thread = ?rayon::current_thread_index(),
                    "archive member timing",
                );
                if member_ms > 5000 {
                    tracing::warn!(
                        archive = archive_display,
                        member = %entry_path,
                        file_type = %file_type.report_file_type(),
                        size_kb = file_data.len() / 1024,
                        elapsed_ms = member_ms,
                        progress = %format!("{done}/{member_count}"),
                        rayon_thread = rayon::current_thread_index().unwrap_or(usize::MAX),
                        "slow archive member analysis",
                    );
                } else {
                    let elapsed_ms = analysis_start.elapsed().as_millis() as u64;
                    if should_log_progress(done, member_count, elapsed_ms, &last_progress_ms) {
                        tracing::info!(
                            archive = archive_display,
                            progress = %format!("{done}/{member_count}"),
                            total_elapsed_ms = elapsed_ms,
                            "archive member analysis progress",
                        );
                    }
                }

                Some(MemberAnalysisResult::new(
                    None,
                    entry_path,
                    &archive_location,
                    entry_metadata,
                    report,
                    &self.engine,
                ))
            },
            |result| acc.fold(result),
        );

        // Merge JAR collected results into the report
        let MemberCounts {
            files_analyzed,
            trait_count,
            capability_count,
        } = acc.merge_into(report);

        // Add metadata about archive contents
        report.metadata.errors.push(format!(
            "JAR archive: {} total classes, {} YARA-flagged, {} fully analyzed, {} traits and {} capabilities detected",
            total_class_files,
            flagged_classes.len(),
            files_analyzed,
            trait_count,
            capability_count
        ));

        report.metadata.analysis_duration_ms = start.elapsed().as_millis() as u64;
        report.metadata.tools_used = vec![
            "archive_analyzer".to_string(),
            "yara".to_string(),
            "java_class_analyzer".to_string(),
        ];
    }

    /// Analyze generic archives (non-JAR formats).
    ///
    /// Performs comprehensive analysis of all extracted files including:
    /// - YARA scanning for known malicious patterns
    /// - File-type-specific analysis (scripts, binaries, configs)
    /// - Archive entry metadata collection
    /// - Nested archive handling
    ///
    /// Files are analyzed in parallel for performance, with progress tracking
    /// for large archives.
    ///
    /// # Arguments
    /// * `temp_dir` - Extracted archive directory
    /// * `report` - Mutable report to aggregate findings into
    /// * `start` - Analysis start time for duration tracking
    pub(in super::super) fn analyze_generic_archive(
        &self,
        temp_dir: &Path,
        report: &mut AnalysisReport,
        start: std::time::Instant,
    ) {
        debug!(
            "Analyzing generic archive, scanning temp dir: {:?}",
            temp_dir
        );

        // Collect all files to analyze
        let files = extracted_files(temp_dir, report);

        let total_files = files.len();
        debug!("Found {} files to analyze", total_files);

        // Analyze files in parallel — no shared Mutexes. Nested rayon calls
        // (analyze_extracted_member → rayon::join, scan_bytes → par_iter) are
        // handled by work-stealing; the outer worker participates in inner tasks.
        tracing::debug!(
            file_count = total_files,
            on_rayon_thread = rayon::current_thread_index().is_some(),
            "Starting parallel archive member analysis"
        );
        let parallel = self.members_run_parallel(files.len());
        let sizes: Vec<u64> = files
            .iter()
            .map(|entry| entry.metadata().map_or(0, |m| m.len()))
            .collect();
        // The longest chains of work start beside the walk, when it fans out.
        let early = if parallel {
            let mut early = early_starts(sizes.iter().copied());
            let chains = long_chain_starts(
                files
                    .iter()
                    .zip(&sizes)
                    .map(|(entry, &bytes)| bytes.saturating_mul(chain_weight(entry.path()))),
                &early,
            );
            early.extend(chains);
            early.sort_unstable();
            early
        } else {
            Vec::new()
        };
        let scripts: Vec<bool> = files
            .iter()
            .map(|entry| chain_weight(entry.path()) == SCRIPT_WEIGHT)
            .collect();
        let mut acc = fold_disk_members(
            &files,
            &sizes,
            &scripts,
            &early,
            parallel,
            self.current_depth,
            |entry: &walkdir::DirEntry| {
                let _thread_local_cache_clear_guard = ThreadLocalCacheClearGuard;
                if self.is_cancelled() {
                    return None;
                }

                let relative_path = posix_relative_path(entry.path(), temp_dir);
                let entry_path = self.format_entry_path(&relative_path);
                let archive_location = self.format_evidence_location(&relative_path);

                // Map large members instead of reading them. This closure runs
                // on every rayon worker at once and nothing bounds how much
                // member data is resident here — unlike the in-memory path,
                // which meters itself through `member_window_bytes`. A read is
                // anonymous dirty memory the kernel cannot reclaim, and
                // installers carry members far larger than that budget (see
                // MEMORY_EXPERIMENTS.md: one sample held ~1.4 GB of member
                // `Vec<u8>` live at once). `read_file_smart` maps above 10 MiB
                // and reads smaller members inline; it does NOT normalize
                // encoding, so the bytes — and with them the sha256 and the
                // detected type — are identical to the previous `fs::read`.
                let member_data = {
                    let _extract = crate::mem_profile::phase(crate::mem_profile::Phase::Extract);
                    match crate::file_io::read_file_smart(entry.path()) {
                        Ok(data) => data,
                        Err(e) => {
                            debug!("Failed to read archive member {}: {}", entry_path, e);
                            return None;
                        }
                    }
                };
                let file_data: &[u8] = member_data.as_slice();
                let file_type =
                    crate::analyzers::detect_file_type_from_data(entry.path(), file_data);
                let sha256 = calculate_sha256(file_data);

                let entry_metadata = archive_entry_metadata(
                    entry_path.clone(),
                    &file_type,
                    sha256.clone(),
                    file_data,
                    None,
                );

                let member_start = std::time::Instant::now();

                let _analyze = crate::mem_profile::phase(crate::mem_profile::Phase::Analyze);
                let report = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.analyze_extracted_member(
                        entry.path(),
                        &relative_path,
                        file_data,
                        &file_type,
                        &sha256,
                        None,
                    )
                })) {
                    Ok(Ok(Some(mut r))) => {
                        // Matching is done; drop the fields nothing downstream
                        // reads so they don't pile up across the archive's
                        // members — the same release the windowed member path
                        // performs. These disk-walk paths never did, so every
                        // member of a jar/generic archive kept its traits,
                        // strings, structure, YARA matches, syscalls, paths,
                        // directories and env vars live until the whole scan
                        // finished (57 857 members on the MiniMax sample).
                        r.clear_unserialized_member_fields();
                        Some(r)
                    }
                    Ok(Ok(None)) => None,
                    Ok(Err(e)) => {
                        debug!("Failed to analyze archive member {}: {}", entry_path, e);
                        None
                    }
                    Err(_panic) => {
                        tracing::error!(
                            path = %entry_path,
                            "panic during archive member analysis (caught)"
                        );
                        FAILED_ANALYSES.fetch_add(1, Ordering::Relaxed);
                        None
                    }
                };

                let member_elapsed = member_start.elapsed();
                tracing::debug!(
                    relative_path,
                    file_type = %file_type.report_file_type(),
                    size_bytes = file_data.len(),
                    elapsed_ms = member_elapsed.as_millis() as u64,
                    rayon_thread = ?rayon::current_thread_index(),
                    "archive member timing",
                );
                if member_elapsed.as_millis() > SLOW_ARCHIVE_MEMBER_ANALYSIS_MS {
                    tracing::warn!(
                        relative_path,
                        file_type = %file_type.report_file_type(),
                        size_bytes = file_data.len(),
                        elapsed_ms = member_elapsed.as_millis() as u64,
                        rayon_thread = ?rayon::current_thread_index(),
                        "Slow archive member analysis (generic)",
                    );
                }

                Some(MemberAnalysisResult::new(
                    (file_type == FileType::Go).then(|| {
                        if file_data.len() <= 2 * 1024 * 1024 {
                            String::from_utf8_lossy(file_data).into_owned()
                        } else {
                            String::new()
                        }
                    }),
                    entry_path,
                    &archive_location,
                    entry_metadata,
                    report,
                    &self.engine,
                ))
            },
        );

        // Surface the most severe members first under a hard ceiling, then drain
        // the aggregate into the report.
        acc.sort_files_by_severity(100_000);
        let MemberCounts {
            files_analyzed,
            trait_count,
            capability_count,
        } = acc.merge_into(report);

        report.prune_archive_directories();

        // Add metadata about archive contents
        report.metadata.errors.push(format!(
            "Archive contains {files_analyzed} files analyzed, {trait_count} traits and \
             {capability_count} capabilities detected"
        ));

        report.metadata.analysis_duration_ms = start.elapsed().as_millis() as u64;
        report.metadata.tools_used = vec!["archive_analyzer".to_string(), "walkdir".to_string()];
    }
}

/// A member this large is analysed for seconds, most of them on one thread.
const EARLY_START_MIN_BYTES: u64 = 16 * 1024 * 1024;

/// How many members of one archive start early. Each holds its mapped file
/// and working set beside the walk's windows, and its report until the walk
/// ends.
const EARLY_STARTS: usize = 4;

/// How many long chains of work start early besides the largest members
/// ([`long_chain_starts`]).
const LONG_CHAIN_STARTS: usize = 12;

/// How many times its size a member counts for when the long chains are
/// chosen, or zero for a member that is not one. Only the order of the work
/// depends on it, never a result.
///
/// A compressed archive holds several times its size, and what it holds is
/// analysed file by file: a 67 MiB source tarball took longer than an 834 MiB
/// library beside it. A script is parsed, walked and matched on one thread
/// for most of its analysis: a 22 MiB bundle took 15 s where a 390 MiB
/// framework binary took 38 s.
fn chain_weight(path: &Path) -> u64 {
    const ARCHIVES: [&str; 16] = [
        "7z", "apk", "bz2", "crate", "gem", "gz", "jar", "nupkg", "tbz2", "tgz", "txz", "vsix",
        "whl", "xz", "zip", "zst",
    ];
    const SCRIPTS: [&str; 12] = [
        "cjs", "htm", "html", "js", "jsx", "lua", "mjs", "php", "py", "rb", "ts", "tsx",
    ];
    let Some(extension) = path.extension().and_then(|extension| extension.to_str()) else {
        return 0;
    };
    let named = |known: &[&str]| {
        known
            .iter()
            .any(|name| extension.eq_ignore_ascii_case(name))
    };
    if named(&ARCHIVES) {
        16
    } else if named(&SCRIPTS) {
        SCRIPT_WEIGHT
    } else {
        0
    }
}

/// What [`chain_weight`] gives a script.
const SCRIPT_WEIGHT: u64 = 6;

/// The long chains that start as the walk does, besides the `taken` members:
/// indices into `weights` ([`chain_weight`] times the member's size), heaviest
/// first, of the members weighing [`EARLY_START_MIN_BYTES`] or more,
/// [`LONG_CHAIN_STARTS`] at most, the earlier of equals.
///
/// The walk starts its heavy members first, but only those of the files it
/// has reached: an app bundle's 26 MiB and 10 MiB scripts sat in the second
/// and third parts of its walk and started 20 s and 70 s after the scripts of
/// the first, each to run on alone at the end.
fn long_chain_starts(weights: impl Iterator<Item = u64>, taken: &[usize]) -> Vec<usize> {
    let mut chains: Vec<(std::cmp::Reverse<u64>, usize)> = weights
        .enumerate()
        .filter(|&(index, weight)| weight >= EARLY_START_MIN_BYTES && !taken.contains(&index))
        .map(|(index, weight)| (std::cmp::Reverse(weight), index))
        .collect();
    chains.sort_unstable();
    chains.truncate(LONG_CHAIN_STARTS);
    chains.into_iter().map(|(_, index)| index).collect()
}

/// The members that start as the walk does, by index into `sizes` in
/// ascending order: the largest of those at least
/// [`EARLY_START_MIN_BYTES`], [`EARLY_STARTS`] at most, the earlier of equals.
fn early_starts(sizes: impl Iterator<Item = u64>) -> Vec<usize> {
    let mut large: Vec<(std::cmp::Reverse<u64>, usize)> = sizes
        .enumerate()
        .filter(|&(_, size)| size >= EARLY_START_MIN_BYTES)
        .map(|(index, size)| (std::cmp::Reverse(size), index))
        .collect();
    large.sort_unstable();
    large.truncate(EARLY_STARTS);
    let mut early: Vec<usize> = large.into_iter().map(|(_, index)| index).collect();
    early.sort_unstable();
    early
}

/// Analyze `items` and fold every result in item order, with the members at
/// the `early` indices (ascending) started at once on a pool of their own,
/// beside the walk of the rest. `sizes` holds each item's bytes and `scripts`
/// whether it is named like a script, by index: the walk starts its heavy
/// members first ([`disk_member_priority`](super::disk_member_priority)), and
/// both it and the early pool hold a script back while the scripts being
/// analysed fill the working-set budget.
///
/// Results fold in order, so one member analysed for a long time holds back
/// every member after it: the walk analyses a window past it and then waits.
/// An app bundle's main binary did that to the 5,300 files behind it for 9 s
/// of a 35 s scan. Holding the finished reports instead costs their memory
/// (+0.9 GB for those files). So the members between two early ones fold into
/// an accumulator of their own as they finish, and the accumulators are
/// joined around the early members' results in item order
/// ([`MemberAccumulator::absorb`] keeps a fold's order), which is the result
/// of folding every member in turn.
///
/// An early member is the scan's longest chain of work, and on the walk's
/// pool the two bury each other: a worker waiting on one of the member's
/// joins steals a file of the walk and returns late, and the walk's own
/// thread steals seconds of the member's function recovery and holds its
/// window open while every other worker idles. On a pool of their own
/// ([`with_isolated_leaf_pool`](crate::rayon_nest::with_isolated_leaf_pool))
/// the early members' joins are served by threads that have nothing else to
/// run. They are the early members of the whole walk, not of a window of it:
/// a 2.6 GiB toolkit's 834 MiB library and its source tarball, the two
/// longest chains of a 180 s scan, sat in its fourth and sixth windows and
/// started 75 s and 117 s in, to finish with most of the machine idle.
///
/// The rest is walked in windows, which limit the total size of the
/// snapshots the walk holds: consecutive ranges, so absorption preserves item
/// order, and a single over-budget member gets a window to itself. A walk
/// that fans out begins a window beside the last members of the one before
/// it (see [`roll_batches`](super::roll_batches)), given the bytes those
/// members leave of the budget.
fn fold_disk_members<T: Sync>(
    items: &[T],
    sizes: &[u64],
    scripts: &[bool],
    early: &[usize],
    parallel: bool,
    depth: usize,
    analyze: impl Fn(&T) -> Option<MemberAnalysisResult> + Sync + Send,
) -> MemberAccumulator {
    let rest: Vec<(usize, &T)> = items
        .iter()
        .enumerate()
        .filter(|(index, _)| early.binary_search(index).is_err())
        .collect();
    let size = |at: usize| sizes.get(rest[at].0).copied().unwrap_or(0);
    let budget = super::member_window_bytes().saturating_mul(EARLY_STARTS) as u64;
    // The window of `rest` at `start` that fits in `room`: one member at least.
    let window = |start: usize, room: u64| {
        let mut bytes = size(start);
        let mut end = start + 1;
        while end < rest.len() && bytes.saturating_add(size(end)) <= room {
            bytes += size(end);
            end += 1;
        }
        (end, bytes)
    };
    let analyze = &analyze;
    // Bytes of the early members still being analysed: the windows leave
    // them their share of the budget.
    let early_bytes = std::sync::atomic::AtomicU64::new(
        early
            .iter()
            .map(|&index| sizes.get(index).copied().unwrap_or(0))
            .fold(0, u64::saturating_add),
    );
    let early_bytes = &early_bytes;
    // One window's members, folded apart around the early ones: those after
    // `k` early members and before the next, at `k`.
    let walk = |window: std::ops::Range<usize>, finished: &(dyn Fn(u64) + Sync)| {
        let mut between: Vec<MemberAccumulator> = (0..=early.len())
            .map(|_| MemberAccumulator::default())
            .collect();
        par_filter_fold_members(
            &rest[window],
            parallel,
            depth,
            |&(index, _)| {
                sizes.get(index).and_then(|&bytes| {
                    disk_member_priority(bytes, scripts.get(index).copied().unwrap_or(false))
                })
            },
            |&(index, _)| {
                sizes
                    .get(index)
                    .map_or(0, |&bytes| usize::try_from(bytes).unwrap_or(usize::MAX))
            },
            |&(index, item)| {
                let result = analyze(item);
                finished(sizes.get(index).copied().unwrap_or(0));
                result.map(|result| (index, result))
            },
            |(index, result)| {
                let _aggregate = crate::mem_profile::phase(crate::mem_profile::Phase::Aggregate);
                between[early.partition_point(|&e| e < index)].fold(result);
            },
        );
        between
    };
    let mut windows: Vec<(usize, Vec<MemberAccumulator>)> = Vec::new();
    let early_results: Vec<Option<MemberAnalysisResult>> = std::thread::scope(|scope| {
        let started = (!early.is_empty()).then(|| {
            let threads = rayon::current_num_threads();
            scope.spawn(move || {
                crate::rayon_nest::with_isolated_leaf_pool(threads, || {
                    // By position in `early`: the scripts first, the one
                    // expected to hold most at their head, so those the
                    // working-set budget holds back are the lighter ones.
                    let bytes = |at: usize| sizes.get(early[at]).copied().unwrap_or(0);
                    let working_set = |at: usize| {
                        let script = scripts.get(early[at]).copied().unwrap_or(false);
                        super::source_working_set(script, bytes(at))
                    };
                    let mut ranked: Vec<usize> = (0..early.len()).collect();
                    ranked.sort_by_key(|&at| std::cmp::Reverse((working_set(at), bytes(at))));
                    let results: Vec<parking_lot::Mutex<Option<MemberAnalysisResult>>> = early
                        .iter()
                        .map(|_| parking_lot::Mutex::new(None))
                        .collect();
                    super::for_each_priority_member(&ranked, ranked.len(), &working_set, |at| {
                        let result = analyze(&items[early[at]]);
                        early_bytes.fetch_sub(bytes(at), std::sync::atomic::Ordering::Relaxed);
                        *results[at].lock() = result;
                    });
                    results
                        .into_iter()
                        .map(parking_lot::Mutex::into_inner)
                        .collect()
                })
            })
        });
        if parallel {
            let cursor = parking_lot::Mutex::new(0);
            let walked = parking_lot::Mutex::new(Vec::new());
            super::roll_batches(
                |ahead| {
                    let mut start = cursor.lock();
                    if *start >= rest.len() {
                        return super::NextBatch::Done;
                    }
                    let room = budget
                        .saturating_sub(early_bytes.load(std::sync::atomic::Ordering::Relaxed))
                        .saturating_sub(ahead.bytes);
                    if ahead.items > 0 && size(*start) > room {
                        return super::NextBatch::Wait;
                    }
                    let (end, bytes) = window(*start, room);
                    let batch = *start..end;
                    *start = end;
                    drop(start);
                    super::NextBatch::Start {
                        items: batch.len(),
                        batch,
                        bytes,
                    }
                },
                |batch: std::ops::Range<usize>, finished| {
                    let start = batch.start;
                    let between = walk(batch, finished);
                    walked.lock().push((start, between));
                },
            );
            windows = walked.into_inner();
            windows.sort_unstable_by_key(|&(start, _)| start);
        } else {
            let mut start = 0;
            while start < rest.len() {
                let (end, _) = window(start, budget);
                windows.push((start, walk(start..end, &|_| {})));
                start = end;
            }
        }
        started.map_or_else(Vec::new, |members| {
            members
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
    });
    // The members after `k` early ones, of every window in turn.
    let mut between = (0..=early.len()).map(|k| {
        let mut pieces = windows
            .iter_mut()
            .map(|(_, between)| std::mem::take(&mut between[k]));
        let mut acc = pieces.next().unwrap_or_default();
        for piece in pieces {
            acc.absorb(piece);
        }
        acc
    });
    let mut acc = between.next().unwrap_or_default();
    for (result, after) in early_results.into_iter().zip(between) {
        if let Some(result) = result {
            let _aggregate = crate::mem_profile::phase(crate::mem_profile::Phase::Aggregate);
            acc.fold(result);
        }
        acc.absorb(after);
    }
    acc
}

/// The regular files extracted under `temp_dir`, at most
/// [`MAX_ARCHIVE_MEMBER_DEPTH`](super::super::guards::MAX_ARCHIVE_MEMBER_DEPTH)
/// directories deep and [`MAX_FILE_COUNT`](super::super::guards::MAX_FILE_COUNT)
/// in number. What the walk leaves out is recorded on `report`: a payload
/// buried deeper, behind padding files, or under an unreadable directory
/// shows as a cut in the analysis rather than as nothing at all.
pub(super) fn extracted_files(
    temp_dir: &Path,
    report: &mut AnalysisReport,
) -> Vec<walkdir::DirEntry> {
    use super::super::guards::{MAX_ARCHIVE_MEMBER_DEPTH, MAX_FILE_COUNT};

    let mut files = Vec::new();
    let (mut too_deep, mut unreadable, mut over_count) = (0usize, 0usize, 0usize);
    // One level past the cap, so entries beyond it are seen and counted.
    for entry in walkdir::WalkDir::new(temp_dir)
        .min_depth(1)
        .max_depth(MAX_ARCHIVE_MEMBER_DEPTH + 1)
    {
        match entry {
            Ok(entry) if entry.depth() > MAX_ARCHIVE_MEMBER_DEPTH => too_deep += 1,
            Ok(entry) if entry.file_type().is_file() => {
                if files.len() < MAX_FILE_COUNT {
                    files.push(entry);
                } else {
                    over_count += 1;
                }
            }
            Ok(_) => {}
            Err(_) => unreadable += 1,
        }
    }
    for (count, what) in [
        (
            too_deep,
            format!("entries deeper than {MAX_ARCHIVE_MEMBER_DEPTH} directories not analyzed"),
        ),
        (
            over_count,
            format!("files past the first {MAX_FILE_COUNT} not analyzed"),
        ),
        (
            unreadable,
            "extracted entries could not be read".to_string(),
        ),
    ] {
        if count > 0 {
            report.metadata.errors.push(format!("{count} {what}"));
            report
                .analysis_gaps
                .record(crate::types::AnalysisGap::EmbeddedSourceIncomplete);
        }
    }
    files
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod early_start_tests {
    use super::*;
    use crate::types::{Criticality, Evidence, Finding, FindingKind, TargetInfo, YaraMatch};

    const MIB: u64 = 1024 * 1024;

    /// The largest members at or above the floor start early, a bounded
    /// number of them, named in walk order.
    #[test]
    fn early_starts_are_the_largest_members_over_the_floor() {
        let pick = |sizes: &[u64]| early_starts(sizes.iter().copied());
        assert!(pick(&[]).is_empty());
        assert!(pick(&[0, 4096, 16 * MIB - 1]).is_empty());
        assert_eq!(pick(&[1, 16 * MIB, 2, 300 * MIB]), [1, 3]);
        // Five over the floor: the four largest, and the earlier of equals.
        let sizes = [
            40 * MIB,
            17 * MIB,
            90 * MIB,
            17 * MIB,
            3,
            20 * MIB,
            64 * MIB,
        ];
        assert_eq!(pick(&sizes), [0, 2, 5, 6]);
        assert_eq!(pick(&[32 * MIB; 6]), [0, 1, 2, 3]);
    }

    /// Long chains are scripts and compressed archives by weighted size,
    /// apart from the members already chosen for their size.
    #[test]
    fn long_chains_are_the_heaviest_scripts_and_archives() {
        let weigh = |members: &[(&str, u64)]| -> Vec<u64> {
            members
                .iter()
                .map(|&(name, bytes)| bytes * chain_weight(Path::new(name)))
                .collect()
        };
        let members = [
            ("Electron Framework", 389 * MIB),
            ("workbench.js", 38 * MIB),
            ("small.js", 2 * MIB),
            ("daemon.CJS", 26 * MIB),
            ("licenses.html.gz", 2 * MIB),
            ("notes.txt", 64 * MIB),
            ("engine.cjs", 10 * MIB),
            ("README", 64 * MIB),
        ];
        let weights = weigh(&members);
        assert_eq!(weights[0], 0);
        assert_eq!(weights[5], 0);
        // Member 1 was chosen for its size; 2 is under the floor (12 MiB).
        assert_eq!(
            long_chain_starts(weights.iter().copied(), &[0, 1]),
            [3, 6, 4]
        );
        let many = weigh(&[("bundle.js", 8 * MIB); 20]);
        assert_eq!(
            long_chain_starts(many.iter().copied(), &[]),
            (0..LONG_CHAIN_STARTS).collect::<Vec<_>>()
        );
    }

    /// One member's result: findings whose rollup ties and wins depend on
    /// fold order, a YARA match several members share, a Go source and an
    /// archive entry. Member 7 yields nothing, as a member that fails to read.
    fn member(index: usize, engine: &crate::Engine) -> Option<MemberAnalysisResult> {
        if index == 7 {
            return None;
        }
        let path = format!("m{index:02}");
        let mut report = AnalysisReport::new(TargetInfo {
            path: path.clone(),
            file_type: "shell".to_string(),
            size_bytes: 1,
            sha256: format!("{index:064x}"),
            architectures: None,
        });
        let finding = |id: &str, crit, conf: f32| Finding {
            precomputed_spans: None,
            src: None,
            id: id.to_string().into(),
            kind: FindingKind::Structural,
            desc: format!("from {path}").into(),
            conf,
            crit,
            mbc: None,
            attack: None,
            trait_refs: vec![],
            evidence: vec![Evidence {
                method: "test".to_string(),
                source: path.clone(),
                value: path.clone(),
                ..Default::default()
            }],
            match_count: 1,
            source_file: None,
            downgraded: false,
        };
        // Every member ties on this one: the first in order is kept.
        report
            .findings
            .push(finding("t/tied", Criticality::Notable, 0.5));
        // Later members out-rank earlier ones in steps, with ties between.
        let step = [
            Criticality::Baseline,
            Criticality::Notable,
            Criticality::Suspicious,
        ];
        report.findings.push(finding(
            "t/rising",
            step[index / 14],
            (index % 5) as f32 / 10.0,
        ));
        report.findings.push(finding(
            &format!("t/own-{index}"),
            Criticality::Notable,
            0.9,
        ));
        report.yara_matches.push(YaraMatch {
            rule: format!("rule{}", index % 6),
            namespace: path.clone(),
            crit: Criticality::Notable,
            desc: String::new(),
            matched_strings: vec![],
            is_capability: false,
            mbc: None,
            attack: None,
            arch_context: None,
            trait_id: None,
        });
        Some(MemberAnalysisResult::new(
            index.is_multiple_of(9).then(|| format!("package m{index}")),
            path.clone(),
            &format!("archive:{path}"),
            ArchiveEntry {
                path,
                ..ArchiveEntry::default()
            },
            Some(report),
            engine,
        ))
    }

    /// What an accumulator holds, in the order it holds it.
    fn held(acc: MemberAccumulator) -> impl PartialEq + std::fmt::Debug {
        let mut traits: Vec<_> = acc
            .collected_traits
            .into_iter()
            .map(|(id, f)| (id, f.crit, f.conf.to_bits(), f.desc.to_string(), f.evidence))
            .map(|(id, crit, conf, desc, evidence)| {
                let from: Vec<_> = evidence.into_iter().map(|e| e.location).collect();
                (id, crit, conf, desc, from)
            })
            .collect();
        traits.sort();
        let mut ids: Vec<_> = acc.distinct_finding_ids.into_iter().collect();
        ids.sort();
        let files: Vec<_> = acc.collected_files.into_iter().map(|f| f.path).collect();
        let entries: Vec<_> = acc
            .collected_archive_entries
            .into_iter()
            .map(|e| e.path)
            .collect();
        let yara: Vec<_> = acc
            .collected_yara
            .into_iter()
            .map(|m| (m.rule, m.namespace))
            .collect();
        (
            traits,
            ids,
            files,
            entries,
            yara,
            acc.go.sources,
            acc.go.incomplete,
            acc.files_analyzed,
        )
    }

    /// Members started early are folded where the walk has them: whichever
    /// members start early, and however late they finish, the accumulator
    /// holds what folding every member in turn gives. Rollup ties, the YARA
    /// match kept for a rule, and the order of files, entries and Go sources
    /// all follow fold order, so each would show a member folded out of turn.
    #[test]
    fn early_members_fold_in_walk_order() {
        let engine = crate::Engine::empty();
        let items: Vec<usize> = (0..42).collect();
        let mut in_turn = MemberAccumulator::default();
        for &index in &items {
            if let Some(result) = member(index, &engine) {
                in_turn.fold(result);
            }
        }
        let in_turn = held(in_turn);
        // Force multiple windows, including oversized singletons.
        let oversized: Vec<_> = items
            .iter()
            .map(|&i| if i % 5 == 0 { u64::MAX } else { 1 })
            .collect();
        for parallel in [false, true] {
            let acc = fold_disk_members(&items, &oversized, &[], &[], parallel, 0, |&i| {
                member(i, &engine)
            });
            assert_eq!(format!("{:?}", held(acc)), format!("{in_turn:?}"));
        }
        // Every fifth member is heavy: a serial walk analyses some of those
        // ahead of their turn, a parallel one ranks them.
        let sizes: Vec<u64> = items
            .iter()
            .map(|&index| if index % 5 == 0 { 1 << 20 } else { 1 << 10 })
            .collect();

        for early in [
            vec![],
            vec![0],
            vec![41],
            vec![7],
            vec![3, 17, 30],
            vec![0, 1, 40, 41],
        ] {
            // In one window, and in many.
            for (sizes, parallel) in [
                (&sizes, true),
                (&sizes, false),
                (&oversized, true),
                (&oversized, false),
            ] {
                let acc =
                    fold_disk_members(&items, sizes, &[], &early, parallel, 0, |&index: &usize| {
                        // An early member is the slow one: it finishes after
                        // the members behind it.
                        if early.contains(&index) {
                            std::thread::sleep(std::time::Duration::from_millis(40));
                        }
                        member(index, &engine)
                    });
                assert_eq!(
                    format!("{:?}", held(acc)),
                    format!("{in_turn:?}"),
                    "early {early:?}, parallel {parallel}"
                );
            }
        }
    }
}
