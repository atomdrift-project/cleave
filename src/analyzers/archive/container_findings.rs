//! Container-level evaluation: the archive's own traits and composites, run
//! once its members are analyzed, and the cross-scope downgrades and
//! suppressions that depend on both.

// Split out of the parent module for size; it shares the parent's namespace.
#[allow(clippy::wildcard_imports)]
use super::*;
use crate::composite_rules::SectionMap;

impl ArchiveAnalyzer {
    /// Run container-level basename traits + composite rules and merge
    /// the results into `report.findings`. Shared between the in-memory
    /// and temp_dir analysis paths so both produce the same composites
    /// (e.g. `python-package-with-dll`).
    pub(super) fn evaluate_container_findings(
        &self,
        report: &mut AnalysisReport,
        archive_data: &[u8],
        archive_type: FileType,
        ahead: Ahead,
    ) {
        let timing = tracing::enabled!(tracing::Level::DEBUG).then(std::time::Instant::now);
        if carries_system_symlinks(archive_type, &report.archive_contents) {
            drop_system_container_symlink_escapes(report);
        }

        // Cross-member npm consistency: a runtime dependency declared in
        // package.json that no shipped module imports is a phantom dependency
        // — the install-time-payload shape of a hijacked-publisher release
        // (the package code never references the injected dropper). Computed
        // here, before container composites run, so a `type: metrics` trait can
        // read `consistency.unused_runtime_deps` at archive scope.
        if let Some(count) = compute_unused_runtime_deps(report) {
            report
                .filefacts_metrics
                .get_or_insert_with(Default::default)
                .insert("consistency.unused_runtime_deps".to_string(), count as f64);
        }

        // Cross-member Python startup linkage: `.pth` hook imports that land
        // on a native extension or sourceless bytecode shipped in the same
        // archive, read by `type: metrics` traits at archive scope.
        if let Some(pth) = compute_pth_startup_imports(report) {
            let metrics = report
                .filefacts_metrics
                .get_or_insert_with(Default::default);
            metrics.insert(
                "consistency.pth_native_imports".to_string(),
                pth.native as f64,
            );
            metrics.insert(
                "consistency.pth_bytecode_imports".to_string(),
                pth.bytecode as f64,
            );
        }

        // Every single-manifest judgement -- typosquat, copied identity,
        // cloned summary, self-dependency, extension-pack composition,
        // `name_repo_mismatch`, `publisher_repo_owner_mismatch` -- is a
        // filefacts metric emitted with the manifest's parse, on the package
        // itself and on a bare or in-archive manifest member.

        // Context is input to atomic value traits as well as composites.
        // Attach it before either pass (library callers need not re-evaluate).
        source_context::attach(report);
        let mapper = self.engine.rules();
        // Archive-level inline YARA rules describe the original container
        // bytes (for example, relationships between tar headers). Member
        // analysis cannot supply those matches. Feed the same pre-scanned
        // inline evidence used by other analyzers into the atomic pass.
        let inline_yara = self
            .yara_engine
            .as_ref()
            .filter(|engine| engine.is_loaded())
            .and_then(|engine| {
                let scan = ahead.scan.unwrap_or_else(|| {
                    engine.scan_bytes(archive_data, Some(&archive_type.yara_filetypes()))
                });
                match scan {
                    Ok(scan) => Some(scan.inline_traits),
                    Err(error) => {
                        tracing::warn!(%error, "archive inline YARA scan failed");
                        report.metadata.errors.push(format!("yara: {error:#}"));
                        report
                            .analysis_gaps
                            .record(crate::types::AnalysisGap::YaraIncomplete);
                        None
                    }
                }
            });
        let mut archive_atomic_findings = mapper.evaluate_traits_with_ast(
            report,
            archive_data,
            None,
            inline_yara.as_ref(),
            ahead.sweeps,
        );
        locate_archive_root_findings(&mut archive_atomic_findings);
        report
            .findings
            .extend(archive_atomic_findings.iter().cloned());

        // Rank by reference, then clone only the survivors. A container's
        // members can carry far more than the 50k cap between them (63k
        // TypeScript members produce several hundred thousand), and cloning
        // every one — evidence vectors included — just to drop 90% of them at
        // the truncate was pure waste in the single-threaded finalize path.
        const MAX_NESTED_FINDINGS: usize = 50_000;

        // Where each finding came from, as a type mask keyed by finding id.
        // This is what makes `for:` mean "the file types this rule is about":
        // a composite's leg is satisfied only by a finding from a member whose
        // type it declared. Built here because this is the one place the
        // member and its findings are both in hand -- `Finding` itself carries
        // no usable origin (`source_file` is set only by the embedded-code and
        // overlay analyzers).
        let container_bit =
            crate::composite_rules::FileType::from_str(&report.target.file_type).type_bit();
        let mut finding_origins: rustc_hash::FxHashMap<String, crate::composite_rules::TypeMask> =
            rustc_hash::FxHashMap::default();
        crate::types::core::stamp_child_origins(
            &report.target,
            &report.files,
            &report.files,
            &mut finding_origins,
        );
        // The container's own atomics, and the basename traits derived from its
        // entry list, are findings *of the container node* -- they belong to
        // its own type, not to any member.
        for finding in &archive_atomic_findings {
            *finding_origins.entry(finding.id.to_string()).or_default() |= container_bit;
        }

        let mut ranked: Vec<(&Finding, Option<&str>)> = report
            .files
            .iter()
            .flat_map(|file| {
                file.findings
                    .iter()
                    .map(move |finding| (finding, Some(file.path.as_str())))
            })
            .chain(
                archive_atomic_findings
                    .iter()
                    .map(|finding| (finding, None)),
            )
            .collect();
        ranked.sort_unstable_by(|(a, _), (b, _)| {
            b.crit.cmp(&a.crit).then_with(|| b.conf.total_cmp(&a.conf))
        });
        ranked.truncate(MAX_NESTED_FINDINGS);
        // A nested archive's members are named under its path from the
        // outermost archive, which its own report's path is only one level
        // down. Left on, the prefix puts them in another archive than this
        // one's own findings, and no `scope: archive` rule can join the two.
        let container_path = self
            .archive_path_prefix
            .as_deref()
            .unwrap_or(&report.target.path);
        let located = |(finding, member_path): (&Finding, Option<&str>)| {
            let mut finding = finding.clone();
            if let Some(member_path) = member_path {
                let relative_path = archive_member_relative_path(container_path, member_path);
                locate_archive_member_finding(&mut finding, &relative_path);
            }
            finding
        };
        // Each copy is its own, and the pool has nothing else to do by now:
        // one thread copied a 9,600-member APK's 50,000 for 50 ms of the
        // 0.3 s this pass took, and a 5,600-member bundle's inside it for
        // 35 ms before that.
        let mut nested_findings: Vec<Finding> =
            if ranked.len() >= 1024 && crate::rayon_nest::inner_work_parallel() {
                use rayon::prelude::*;
                ranked.into_par_iter().map(located).collect()
            } else {
                ranked.into_iter().map(located).collect()
            };

        let entry_names: Vec<String> = report
            .archive_contents
            .iter()
            .map(|e| e.path.clone())
            .collect();
        if !entry_names.is_empty() {
            let mut basename_findings = mapper.evaluate_basename_traits_for_entries(&entry_names);
            locate_archive_root_findings(&mut basename_findings);
            for finding in &basename_findings {
                *finding_origins.entry(finding.id.to_string()).or_default() |= container_bit;
            }
            nested_findings.extend(basename_findings);
        }

        let container_findings = mapper.evaluate_container_composites_after_own_traits(
            report,
            archive_data,
            &nested_findings,
            &report.target.file_type,
            Some(&finding_origins),
        );
        // Hand the stamped origins to the shared container pass
        // (`pipeline::evaluate_child_composites`), which runs after this
        // analyzer: it cannot tell a pooled member copy in `report.findings`
        // from the archive's own finding. The composites that just fired are
        // the archive's own.
        for finding in &container_findings {
            *finding_origins.entry(finding.id.to_string()).or_default() |= container_bit;
        }
        report.child_origins = Some(finding_origins);
        let container_suppression_targets: rustc_hash::FxHashSet<String> = archive_atomic_findings
            .iter()
            .chain(container_findings.iter())
            .map(|finding| finding.id.to_string())
            .collect();
        report.findings.extend(container_findings);

        // Cross-scope downgrade pass: per-file findings (in report.files[*])
        // were originally evaluated with only their own file's findings in
        // scope. Now that container composites have been added to
        // report.findings, give every per-file finding a second chance to
        // apply downgrades that reference container-level traits (e.g.
        // `metadata/format/browser-extension::mozilla-extension`). Pass empty bytes
        // and an empty SectionMap — id-reference conditions don't need them,
        // and re-reading every file's bytes here would be prohibitive.
        let container_file_type = mapper.detect_file_type(&report.target.file_type);
        let empty_section_map = SectionMap::default();
        let container_snapshot: Vec<crate::types::Finding> = report.findings.clone();
        // Re-evaluate downgrades on the container's own findings using the
        // same findings list as extras. This catches container-level
        // composites whose downgrade clauses reference other container-level
        // composites (e.g. `broad-content-injection` referencing
        // `mozilla-extension`) — both fire at this scope but the initial
        // composite eval doesn't re-run downgrades.
        let mut container_findings = std::mem::take(&mut report.findings);
        mapper.reeval_downgrades_cross_scope(
            &mut container_findings,
            &container_snapshot,
            report,
            &[],
            container_file_type,
            &empty_section_map,
        );
        report.findings = container_findings;
        // Detach files so we can pass `report` immutably to the reeval; the
        // reeval evaluator only reads report-level metadata (target.path,
        // values_tree) so this swap is safe.
        let mut files = std::mem::take(&mut report.files);
        // The type of every member a decoded file (`host##layer`) was carved
        // out of: its path names that host, so path rules must admit it too.
        let fragment_hosts: rustc_hash::FxHashSet<&str> = files
            .iter()
            .filter_map(|file| crate::composite_rules::evaluators::fragment_host_path(&file.path))
            .collect();
        let host_types: rustc_hash::FxHashMap<String, String> = files
            .iter()
            .filter(|file| fragment_hosts.contains(file.path.as_str()))
            .map(|file| (file.path.clone(), file.file_type.clone()))
            .collect();
        // Each file's findings re-evaluate independently against the same
        // immutable container snapshot, so this parallelizes cleanly — on a
        // 13k-member archive the serial loop was a single-threaded tail that
        // ran after all member analysis had finished.
        let reeval_file = |file: &mut crate::types::FileAnalysis| {
            if file.path.contains("##") {
                let host_type = crate::composite_rules::evaluators::fragment_host_path(&file.path)
                    .and_then(|host| host_types.get(host))
                    .map(String::as_str);
                let path_findings =
                    mapper.evaluate_path_traits_for_file(&file.path, &file.file_type, host_type);
                if !path_findings.is_empty() {
                    for finding in path_findings {
                        if !file
                            .findings
                            .iter()
                            .any(|existing| existing.id == finding.id)
                        {
                            file.findings.push(finding);
                        }
                    }
                    mapper.apply_retroactive_unless_suppression_to_findings(
                        &mut file.findings,
                        crate::composite_rules::ReportLayout {
                            archive_contents: &report.archive_contents,
                            file_type: &report.target.file_type,
                        },
                        None,
                    );
                }
            }
            mapper.reeval_downgrades_cross_scope_at_path(
                &mut file.findings,
                &container_snapshot,
                report,
                &[],
                container_file_type,
                &empty_section_map,
                Some(&file.path),
            );
        };
        if crate::rayon_nest::inner_work_parallel() {
            use rayon::prelude::*;
            files.par_iter_mut().for_each(reeval_file);
        } else {
            files.iter_mut().for_each(reeval_file);
        }
        report.files = files;
        // The aggregate was copied before member downgrades. Refresh its
        // severity from every retained member, preserving the strongest one.
        // At the member retention ceiling an omitted contributor may still
        // justify the original tier, so leave aggregates conservative there.
        if report.files.len() < 100_000 {
            let mut member_criticality = rustc_hash::FxHashMap::default();
            for file in &report.files {
                for finding in &file.findings {
                    member_criticality
                        .entry(finding.id.as_str())
                        .and_modify(|state: &mut (Criticality, bool)| {
                            if finding.crit > state.0
                                || finding.crit == state.0 && !finding.downgraded
                            {
                                *state = (finding.crit, finding.downgraded);
                            }
                        })
                        .or_insert((finding.crit, finding.downgraded));
                }
            }
            for finding in &mut report.findings {
                // Container-owned detections have their own evidence and must
                // not be demoted to the tier of a similarly named member fact.
                if !container_suppression_targets.contains(finding.id.as_str())
                    && let Some(&(crit, downgraded)) = member_criticality.get(finding.id.as_str())
                {
                    finding.crit = crit;
                    finding.downgraded = downgraded;
                }
            }
        }
        // Container composites are assembled after the ordinary per-file
        // pipeline. Re-check their `unless:` legs now that every archive-level
        // finding is available; otherwise an exception composite discovered
        // in the same archive can arrive after its dependent finding and leave
        // that finding stale in the final report.
        // Aggregated member findings have already been suppressed in their
        // own scope. A sibling's build/test marker must not erase them here.
        mapper.apply_retroactive_unless_suppression_to_selected_findings(
            &mut report.findings,
            crate::composite_rules::ReportLayout {
                archive_contents: &report.archive_contents,
                file_type: &report.target.file_type,
            },
            &container_suppression_targets,
        );
        if let Some(timing) = timing {
            tracing::debug!(
                path = %report.target.path,
                elapsed_ms = timing.elapsed().as_millis() as u64,
                "archive container evaluation timing",
            );
        }
    }
}
