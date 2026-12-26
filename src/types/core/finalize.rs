//! Finalizing a report: stripping, child inheritance, composite sources and reference links.

// Split out of the parent module for size; it shares the parent's namespace.
#[allow(clippy::wildcard_imports)]
use super::*;

impl AnalysisReport {
    /// Strip Component- and Baseline-criticality findings that no fired composite
    /// references, then recompute summaries. Component traits are composite
    /// building blocks and baseline traits are universal noise; both are only
    /// worth keeping in the output once a composite that uses them has fired (its
    /// id appears in some finding's `trait_refs`). Dropping the rest is the bulk
    /// of what shrinks large archive reports.
    ///
    /// MUST run only after every up-the-chain composite recomputation (archive and
    /// encoding-layer inheritance, container re-evaluation): those parent
    /// composites consume the component/baseline findings as inputs, so stripping
    /// earlier would stop them firing. See `Self::attach_composite_sources`,
    /// which deliberately records each composite→member tie *before* this strip
    /// removes the low-tier traits.
    ///
    /// As an exception, a file that would otherwise be left with no
    /// notable-or-higher finding keeps its `RESCUE_LOW_TIER_KEEP` best
    /// low-tier traits. An empty findings list tells a downstream consumer
    /// nothing about the file; a few weak traits at least give it a clue.
    ///
    /// Returns `(components_removed, baselines_removed)`.
    pub fn strip_unmatched_traits(&mut self) -> (usize, usize) {
        // `crit: exception` composites are assembly-only: they drive `unless:` /
        // `downgrade:` suppression while composites are evaluated, and by the time
        // we finalize a report that work is already baked into the surviving
        // findings' criticalities. They must never surface in output, so drop them
        // unconditionally here — before the component/baseline strip and its
        // low-tier rescue, so an exception can never be referenced-rescued or
        // low-tier-rescued back into the rendered findings.
        self.findings.retain(|f| f.crit != Criticality::Exception);
        for file in &mut self.files {
            file.findings.retain(|f| f.crit != Criticality::Exception);
        }

        // A trait is kept regardless of its own criticality when a fired
        // composite that had it in scope cites it — never one that fired in a
        // sibling member (see `Citations`). The scopes are the rules': the
        // report's own engine, or the global one `finalize` also falls back to.
        let fallback;
        let rules = match &self.engine {
            Some(engine) => engine.rules(),
            None => {
                fallback = crate::shared_resources::fallback_engine();
                fallback.rules()
            }
        };
        let citations = crate::capabilities::Citations::of(rules, self);

        // A component/baseline finding is strippable unless a fired composite
        // references it — or unless it *arrived* at that tier via its own
        // `downgrade:`. A rule that downgrades asked for less emphasis, not for
        // deletion; stripping those made a notable behavior vanish from the
        // report and from `--format=json` whenever nothing happened to
        // reference it, while an identical referenced trait survived at the
        // lower tier. Honour the tier the downgrade asked for.
        let low_tier = |f: &Finding| {
            matches!(f.crit, Criticality::Component | Criticality::Baseline)
                && !f.downgraded
                // Import identity remains useful to ML/diffs even at baseline.
                && !crate::capabilities::is_dynamic_import_ref(&f.id)
        };
        let top = citations.for_path(None);
        let strippable =
            |f: &Finding| low_tier(f) && !top.iter().any(|c| c.contains(f.id.as_str()));

        use rayon::prelude::*;
        let tally = |f: &Finding, c: &mut usize, b: &mut usize| match f.crit {
            Criticality::Component => *c += 1,
            Criticality::Baseline => *b += 1,
            _ => {}
        };

        // Top-level findings are cleared at finalize and never serve as the
        // per-file clue, so they follow the base rule with no rescue.
        let mut components = 0usize;
        let mut baselines = 0usize;
        self.findings.retain(|f| {
            let keep = !strippable(f);
            if !keep {
                tally(f, &mut components, &mut baselines);
            }
            keep
        });

        // Per file: rescue the best low-tier traits when nothing else survives.
        // A file's strip reads only that file plus the citations in its scope,
        // so archives fan out and each worker tallies locally — the counts are
        // summed after, rather than funnelled through one shared closure. Same
        // split (and threshold) as `filter_findings`.
        let strip_file = |file: &mut FileAnalysis| -> (usize, usize) {
            let cited = citations.for_path(Some(file.path.as_str()));
            let strippable =
                |f: &Finding| low_tier(f) && !cited.iter().any(|c| c.contains(f.id.as_str()));
            let rescued = Self::rescue_low_tier(&file.findings, &strippable);
            let (mut c, mut b) = (0usize, 0usize);
            file.findings.retain(|f| {
                let keep = !strippable(f) || rescued.contains(f.id.as_str());
                if !keep {
                    tally(f, &mut c, &mut b);
                }
                keep
            });
            (c, b)
        };
        let parallel = self.files.len() >= 32 && crate::rayon_nest::inner_work_parallel();
        let (file_components, file_baselines) = if parallel {
            self.files
                .par_iter_mut()
                .map(strip_file)
                .reduce(|| (0, 0), |a, x| (a.0 + x.0, a.1 + x.1))
        } else {
            self.files
                .iter_mut()
                .map(strip_file)
                .fold((0, 0), |a, x| (a.0 + x.0, a.1 + x.1))
        };
        components += file_components;
        baselines += file_baselines;

        if components + baselines > 0 {
            if parallel {
                self.files.par_iter_mut().for_each(|file| {
                    Self::refresh_formula(file);
                    file.compute_summary();
                });
            } else {
                for file in &mut self.files {
                    Self::refresh_formula(file);
                    file.compute_summary();
                }
            }
            self.summary = Some(ReportSummary::from_files(&self.files));
            tracing::debug!(
                components_removed = components,
                baselines_removed = baselines,
                "stripped unmatched component and baseline traits before render",
            );
        }

        (components, baselines)
    }

    /// Pick the ids of the low-tier traits to keep for a file that carries no
    /// notable-or-higher signal, so its findings list is never empty. Returns an
    /// empty set when the file already has real signal (no rescue needed) or has
    /// no strippable traits to offer.
    ///
    /// Candidates rank best-first by score (criticality × confidence), with the
    /// trait id as a deterministic final tiebreak.
    pub(super) fn rescue_low_tier<F>(
        findings: &[Finding],
        strippable: &F,
    ) -> std::collections::HashSet<crate::types::Istr>
    where
        F: Fn(&Finding) -> bool,
    {
        if findings.iter().any(|f| f.crit >= Criticality::Notable) {
            return std::collections::HashSet::new();
        }

        let score = |f: &Finding| f32::from(f.crit.rank()) * f.conf;
        let mut candidates: Vec<&Finding> = findings.iter().filter(|f| strippable(f)).collect();
        candidates.sort_by(|a, b| score(b).total_cmp(&score(a)).then(a.id.cmp(&b.id)));
        candidates
            .into_iter()
            .take(RESCUE_LOW_TIER_KEEP)
            .map(|f| f.id.clone())
            .collect()
    }

    /// Add child-file findings to their containing wrapper while preserving the
    /// child entries. This keeps archive members, embedded binaries, and UPX
    /// layers attributable as separate files, but ensures filtering and root
    /// summaries still reflect behavior hidden behind the wrapper.
    pub fn inherit_child_findings_into_wrappers(&mut self) -> Vec<usize> {
        use rustc_hash::{FxHashMap, FxHashSet};

        if self.files.len() <= 1 {
            return Vec::new();
        }

        let path_to_index: FxHashMap<String, usize> = self
            .files
            .iter()
            .enumerate()
            .map(|(idx, file)| (file.path.clone(), idx))
            .collect();

        let id_to_index: FxHashMap<u32, usize> = self
            .files
            .iter()
            .enumerate()
            .map(|(idx, file)| (file.id, idx))
            .collect();
        let parents: Vec<Option<usize>> = self
            .files
            .iter()
            .enumerate()
            .map(|(idx, file)| {
                file.parent_id
                    .and_then(|id| id_to_index.get(&id).copied())
                    .filter(|&parent| parent != idx)
                    .or_else(|| {
                        immediate_wrapper_path(&file.path)
                            .and_then(|path| path_to_index.get(path).copied())
                            .filter(|&parent| parent != idx)
                    })
            })
            .collect();

        // Sort key: deepest wrappers first, so findings propagate level by
        // level — a child merges into its immediate wrapper before that
        // wrapper is itself merged (as a child) into the next level up.
        // Read once per file: a key the sort recomputes counts the path's
        // delimiters at every comparison.
        let levels: Vec<(u32, usize)> = self
            .files
            .iter()
            .map(|file| (file.depth, wrapper_delimiter_count(&file.path)))
            .collect();
        let mut child_indices: Vec<usize> = (0..self.files.len())
            .filter(|&idx| parents[idx].is_some())
            .collect();
        child_indices.sort_by_key(|&idx| std::cmp::Reverse(levels[idx]));
        let parallel = self.files.len() >= 32 && crate::rayon_nest::inner_work_parallel();

        // Merge one level at a time, batching every child of the same parent
        // into a single extend + dedupe. The per-child variant re-deduplicated
        // the parent's entire findings list (evidence dedup included) once per
        // child — on a 63k-member archive whose members share one wrapper,
        // that is 63k full-list dedups of the same accumulating list, and it
        // made this pass dominate archive scans (2,865 s for a
        // corpus that scans in 337 s as loose files). Batching is safe because
        // a parent's own upward merge always happens at a strictly later
        // level than everything it receives (its (depth, delimiter) key is
        // strictly below its children's), so flushing at level boundaries
        // preserves the propagation order.
        let mut changed = FxHashSet::default();
        let mut i = 0;
        while i < child_indices.len() {
            let level = levels[child_indices[i]];
            let end = i + child_indices[i..]
                .iter()
                .take_while(|&&idx| levels[idx] == level)
                .count();
            let givers: Vec<(usize, usize)> = child_indices[i..end]
                .iter()
                .filter_map(|&child_idx| Some((child_idx, parents[child_idx]?)))
                .filter(|&(child_idx, parent_idx)| {
                    parent_idx != child_idx && !self.files[child_idx].findings.is_empty()
                })
                .collect();
            i = end;

            // A level's children are read, never written, until its flush:
            // their copies are made side by side and handed over in the
            // order the children stand in. One thread copied a 10,400-member
            // APK's findings for 0.1 s of the 0.5 s this pass took, with the
            // scan's other threads idle.
            let copies: Vec<Vec<Finding>> = if parallel && givers.len() >= 32 {
                use rayon::prelude::*;
                givers
                    .par_iter()
                    .map(|&(child_idx, _)| inherited_copies(&self.files[child_idx]))
                    .collect()
            } else {
                givers
                    .iter()
                    .map(|&(child_idx, _)| inherited_copies(&self.files[child_idx]))
                    .collect()
            };
            let mut pending: FxHashMap<usize, Vec<Finding>> = FxHashMap::default();
            for (&(_, parent_idx), copies) in givers.iter().zip(copies) {
                pending.entry(parent_idx).or_default().extend(copies);
                changed.insert(parent_idx);
            }
            // Flush the level: one extend + one dedupe per parent, however many
            // children contributed.
            for (parent_idx, findings) in pending {
                let parent = &mut self.files[parent_idx];
                parent.findings.extend(findings);
                dedupe_finding_list(&mut parent.findings, parallel);
            }
        }

        // Formula and summary are derived views — nothing in the upward
        // propagation reads them — so refresh each changed parent once at the
        // end rather than once per contributing child. Each parent's are its
        // own, so a large archive's are refreshed side by side.
        let refresh = |parent: &mut FileAnalysis| {
            Self::refresh_formula(parent);
            parent.compute_summary();
        };
        if parallel && changed.len() >= 2 {
            use rayon::prelude::*;
            self.files
                .par_iter_mut()
                .enumerate()
                .filter(|(idx, _)| changed.contains(idx))
                .for_each(|(_, parent)| refresh(parent));
        } else {
            for &idx in &changed {
                refresh(&mut self.files[idx]);
            }
        }
        let mut changed: Vec<usize> = changed.into_iter().collect();
        changed.sort_unstable();
        changed
    }

    /// Resolve, for every cross-file composite finding, the archive members it
    /// drew components from — recording each as a [`CompositeSource`] (member
    /// file id plus the component's location when a context note pins it). The
    /// composite's `trait_refs` name its component traits; a member contributed
    /// if it carries a finding with one of those ids. Stored on the container
    /// file's `composite_sources`, keyed by composite finding id.
    ///
    /// Runs during `finalize`, before component findings are filtered from the
    /// output: the low-tier traits that link a composite to a member (e.g. an
    /// install-hook presence trait on a package.json) are gone by render/compact
    /// time, so this is the one point where the tie is recoverable.
    pub(super) fn attach_composite_sources(files: &mut [FileAnalysis]) {
        use super::super::file_analysis::CompositeSource;
        use rustc_hash::FxHashMap;
        use std::collections::BTreeMap;

        // A composite spanning more members than this is treated as a ubiquitous
        // pattern, not targeted provenance — its sources are dropped (see below).
        const MAX_COMPOSITE_SOURCES: usize = 8;

        // Component finding id → files where it was observed. Anonymous
        // embedded files are real sources too; inherited copies are proxies.
        // Each file's own ids are read side by side in a large archive, and
        // filed in file order as before: reading 10,000 members' findings in
        // turn is a wait on memory for each, on the thread the scan ends on.
        let parallel = files.len() >= 32 && crate::rayon_nest::inner_work_parallel();
        fn observed(f: &FileAnalysis) -> Vec<&str> {
            f.findings
                .iter()
                .filter(|finding| finding.src.is_none_or(|source| source == f.id))
                .map(|finding| finding.id.as_str())
                .collect()
        }
        let own_ids: Vec<Vec<&str>> = if parallel {
            use rayon::prelude::*;
            files.par_iter().map(observed).collect()
        } else {
            files.iter().map(observed).collect()
        };
        let mut id_to_files: FxHashMap<&str, Vec<usize>> = FxHashMap::default();
        for (i, ids) in own_ids.into_iter().enumerate() {
            for id in ids {
                id_to_files.entry(id).or_default().push(i);
            }
        }

        // Invert containment ONCE: file index → member set, from every path
        // ancestor (archive or decoded boundary) plus the parent_id link.
        // The membership test below is then a set probe instead of a
        // per-candidate path prefix compare, and files with no members skip
        // resolution outright. The old shape tested every carrier of a
        // component id against every composite-bearing file's path: leaf
        // members (which have no children, so the ubiquitous early-break never
        // fired) each scanned the full carrier list — on a 63k-member archive
        // with ~8k manifest composites, ~10^8 string compares that made this
        // pass the dominant single-thread finalize cost (the bulk
        // of a ~330 s tail on a 1,870 s scan; 8/14 tail stack samples).
        use rustc_hash::FxHashSet;
        let path_to_index: FxHashMap<&str, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.path.as_str(), i))
            .collect();
        let id_to_index: FxHashMap<u32, usize> =
            files.iter().enumerate().map(|(i, f)| (f.id, i)).collect();
        let mut members_of: FxHashMap<usize, FxHashSet<usize>> = FxHashMap::default();
        for (mi, member) in files.iter().enumerate() {
            let mut ancestor = immediate_wrapper_path(&member.path);
            while let Some(path) = ancestor {
                if let Some(&ci) = path_to_index.get(path)
                    && ci != mi
                {
                    members_of.entry(ci).or_default().insert(mi);
                }
                ancestor = immediate_wrapper_path(path);
            }
            // A grafted direct child (linked by `parent_id`, not path) — e.g.
            // the `*.registry.json` provenance node the fetch pass hangs off
            // the artifact. A package-scoped composite's registry leg lives on
            // this link, so path ancestry alone would drop it.
            if let Some(pid) = member.parent_id
                && let Some(&ci) = id_to_index.get(&pid)
                && ci != mi
            {
                members_of.entry(ci).or_default().insert(mi);
            }
        }

        // Borrow `files` immutably to resolve, collect owned results, then write
        // back — the resolution reads every file while we build per-container maps.
        let mut resolved: Vec<(usize, BTreeMap<String, Vec<CompositeSource>>)> = Vec::new();
        for (ci, container) in files.iter().enumerate() {
            let Some(member_set) = members_of.get(&ci) else {
                continue; // no nested members or grafted children — nothing to resolve
            };
            let sources = |finding: &Finding| -> Option<(String, Vec<CompositeSource>)> {
                if finding.trait_refs.is_empty() {
                    return None;
                }
                // member file id → source (dedup per member, earliest source location wins).
                let mut by_member: BTreeMap<u32, CompositeSource> = BTreeMap::new();
                let mut ubiquitous = false;
                'refs: for trait_ref in &finding.trait_refs {
                    let Some(idxs) = id_to_files.get(trait_ref.as_str()) else {
                        continue;
                    };
                    for &mi in idxs {
                        if mi == ci || !member_set.contains(&mi) {
                            continue; // neither a nested member nor a direct child
                        }
                        let member = &files[mi];
                        let entry = by_member
                            .entry(member.id)
                            .or_insert_with(|| CompositeSource {
                                file: member.id,
                                ..Default::default()
                            });
                        if let Some((line, offset)) = evidence_location(member, trait_ref) {
                            let candidate = (line, offset);
                            let current = (entry.line, entry.offset);
                            if source_location_order(candidate) < source_location_order(current) {
                                entry.line = line;
                                entry.offset = offset;
                            }
                        }
                        // A composite that spans most of the archive isn't *based
                        // on* particular files — it's a ubiquitous pattern (a
                        // sourcemap reference, a language sigil). Recording every
                        // member as a "source" is noise and bloats the output, so
                        // drop the provenance once it stops being a targeted set.
                        if by_member.len() > MAX_COMPOSITE_SOURCES {
                            ubiquitous = true;
                            break 'refs;
                        }
                    }
                }
                (!ubiquitous && !by_member.is_empty()).then(|| {
                    (
                        finding.id.clone().to_string(),
                        by_member.into_values().collect(),
                    )
                })
            };
            // A finding's sources are its own to resolve; a later finding of
            // the same id still replaces an earlier one's.
            let per_finding: BTreeMap<String, Vec<CompositeSource>> =
                if parallel && container.findings.len() >= 64 {
                    use rayon::prelude::*;
                    let found: Vec<_> = container.findings.par_iter().filter_map(sources).collect();
                    found.into_iter().collect()
                } else {
                    container.findings.iter().filter_map(sources).collect()
                };
            if !per_finding.is_empty() {
                resolved.push((ci, per_finding));
            }
        }

        // Merge, don't replace: `link_flagged_references` also records
        // `composite_sources` (for flagged-reference findings, which carry no
        // `trait_refs` and are skipped above), and a re-run after the fetch graft
        // (`refresh_composite_sources`) must not clobber those. Keys are finding
        // ids, so extend refreshes each composite's own entry in place.
        for (ci, map) in resolved {
            files[ci].composite_sources.extend(map);
        }
    }

    /// Shrink all Vec fields to fit their contents, freeing excess capacity.
    /// Call this after analysis is complete to reduce memory footprint.
    pub fn shrink_to_fit(&mut self) {
        self.traits.shrink_to_fit();
        self.findings.shrink_to_fit();
        self.structure.shrink_to_fit();
        self.functions.shrink_to_fit();
        self.strings.shrink_to_fit();
        self.sections.shrink_to_fit();
        self.imports.shrink_to_fit();
        self.exports.shrink_to_fit();
        self.yara_matches.shrink_to_fit();
        self.syscalls.shrink_to_fit();
        self.archive_contents.shrink_to_fit();
        self.files.shrink_to_fit();
    }

    /// Drop the analysis fields that nothing downstream consumes, the moment a
    /// member's analysis (matching) is complete.
    ///
    /// `traits`, `structure`, `strings`, `yara_matches` and `syscalls` are
    /// produced by analyzers and matched against during trait evaluation, but the compact output
    /// (`compact::convert_file`) never serializes them and archive-scope
    /// evaluation consumes only the member's matched `findings`. On an archive
    /// with thousands of members, retaining them until the end accumulates
    /// multiple GB of live, unused memory. Clearing them here — right after the
    /// member's matching finishes, before the result is collected — keeps the
    /// compact output identical (render context and YARA findings have already
    /// been materialized into `context` / `findings`).
    pub(crate) fn clear_unserialized_member_fields(&mut self) {
        self.traits = Vec::new();
        self.structure = Vec::new();
        self.strings = Vec::new();
        self.yara_matches = Vec::new();
        self.syscalls = Vec::new();
        for file in &mut self.files {
            file.clear_unserialized_fields();
        }
    }

    /// Tie a file to the report's other files it references, and flag any
    /// reference to a file that was itself detected hostile/suspicious.
    ///
    /// Each [`filefacts`] reference is resolved against the report's files (see
    /// [`super::super::reference_graph`]): an external dependency (PURL) matches a
    /// file whose declared identity carries that package name, a relative path
    /// matches a sibling member by full path. When a resolved target's verdict
    /// is suspicious or hostile, the referrer gains a finding:
    /// - an **external** dependency raises one
    ///   `objectives/supply-chain/malicious-dependency` finding, one
    ///   criticality below the target (a hostile dep → a suspicious referrer);
    /// - an npm script that names a hostile member raises a notable trigger
    ///   finding that cites the specific target file;
    /// - another **internal** sibling raises one neutral `metadata/relationship`
    ///   fact — the bundle's hostility already lives on the bad member, so the
    ///   referrer is recorded, not re-scored.
    ///
    /// The general (benign-included) file→file edge is filled separately on the
    /// compact `refs` (`compact::link_reference_targets`); this pass adds only
    /// the flagged-target findings, whose `composite_sources` name the targets.
    pub(super) fn link_flagged_references(files: &mut [FileAnalysis]) {
        use super::super::file_analysis::CompositeSource;
        use super::super::reference_graph as rg;
        use super::super::traits_findings::FindingKind;
        use std::collections::HashMap;

        // Index the report once: declared identity name → file id (external),
        // full path → file id (internal), and each file's own verdict (its
        // strongest native finding). Owned keys so the mutable pass is free of
        // the index's borrow.
        let mut by_name: HashMap<String, u32> = HashMap::new();
        let mut by_path: HashMap<String, u32> = HashMap::new();
        let mut verdict: HashMap<u32, Criticality> = HashMap::new();
        let mut duplicate_paths = std::collections::HashSet::new();
        let mut remote_eval = std::collections::HashSet::new();
        for f in files.iter() {
            match by_path.entry(f.path.clone()) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(f.id);
                }
                std::collections::hash_map::Entry::Occupied(_) => {
                    duplicate_paths.insert(f.path.clone());
                }
            }
            if let Some(identity) = &f.identity {
                for name in rg::identity_names(identity) {
                    by_name.entry(name.to_string()).or_insert(f.id);
                }
            }
            let v = f
                .findings
                .iter()
                .filter(|fd| fd.src.is_none())
                .map(|fd| fd.crit)
                .max()
                .unwrap_or(Criticality::Baseline);
            if f.findings.iter().any(|finding| {
                finding.src.is_none()
                    && matches!(finding.id.as_str(),
                        "objectives/execution/payload/network-script-eval/in-process/javascript-eval::http-response-eval"
                        | "objectives/execution/payload/network-script-eval/package-hook::npm-install-fetches-and-evaluates-response-text")
            }) {
                remote_eval.insert(f.id);
            }
            verdict.insert(f.id, v);
        }

        let exact_path = |path: &str| {
            (!duplicate_paths.contains(path))
                .then(|| by_path.get(path).copied())
                .flatten()
        };
        let has_workflows = files
            .iter()
            .any(|file| matches!(file.file_type.as_str(), "github_actions" | "github-actions"));
        let mut package_scripts = HashMap::new();
        let mut static_imports = HashMap::new();
        for file in files.iter() {
            if exact_path(&file.path) != Some(file.id) {
                continue;
            }
            if has_workflows
                && matches!(file.file_type.as_str(), "package_json" | "package.json")
                && let Some(facts) = &file.filefacts
            {
                for reference in &facts.references {
                    if let Some(name) = rg::npm_script_hook(&reference.source)
                        && let filefacts::RefLocator::Path(path) = &reference.locator
                        && let Some(target) = rg::resolve_relative_path(&file.path, path)
                    {
                        package_scripts.insert((file.path.clone(), name.to_owned()), target);
                    }
                }
            }
            if matches!(file.file_type.as_str(), "javascript" | "typescript") {
                let dependencies: Vec<_> = rg::static_js_imports(file)
                    .filter_map(|spec| rg::resolve_relative_path(&file.path, spec))
                    .filter_map(|path| exact_path(&path))
                    .collect();
                if !dependencies.is_empty() {
                    static_imports.insert(file.id, dependencies);
                }
            }
        }

        for f in files.iter_mut() {
            let own_id = f.id;
            let own_path = f.path.clone();
            // Snapshot the locators, dropping the immutable `filefacts` borrow
            // before mutating `findings`.
            let refs: Vec<_> = match &f.filefacts {
                Some(ff) => ff
                    .references
                    .iter()
                    .map(|r| {
                        (
                            r.locator.clone(),
                            rg::npm_script_hook(&r.source).is_some(),
                            matches!(
                                rg::npm_script_hook(&r.source),
                                Some("preinstall" | "install" | "postinstall")
                            ),
                            r.offset,
                        )
                    })
                    .collect(),
                None => Vec::new(),
            };

            let workflow_targets = rg::reachable_flagged_scripts(
                rg::credentialed_workflow_scripts(f, &package_scripts)
                    .iter()
                    .filter_map(|path| exact_path(path)),
                &static_imports,
                &verdict,
            );
            // Flagged targets, deduped, split by edge kind.
            let mut ext: Vec<(u32, Option<u64>, String, Criticality)> = Vec::new();
            let mut int: Vec<(u32, Option<u64>)> = Vec::new();
            let mut script_targets = Vec::new();
            let mut install_entries = Vec::new();
            for (locator, npm_script, install_hook, offset) in &refs {
                let (target, external, label) = match locator {
                    filefacts::RefLocator::Purl(p) => match rg::package_name_from_purl(p) {
                        Some(name) => (by_name.get(&name).copied(), true, name),
                        None => continue,
                    },
                    filefacts::RefLocator::Path(p) => {
                        let lookup = |path: &str| by_path.get(path).copied();
                        let target = if *npm_script {
                            rg::resolve_node_script_target(&own_path, p, |path| {
                                (!duplicate_paths.contains(path))
                                    .then(|| lookup(path))
                                    .flatten()
                            })
                        } else {
                            rg::resolve_local_target(&own_path, p, lookup)
                        };
                        (target, false, String::new())
                    }
                    // URLs, and locator kinds newer than this build.
                    _ => continue,
                };
                let Some(tid) = target else { continue };
                if tid == own_id {
                    continue;
                }
                if *install_hook && !external && !install_entries.contains(&tid) {
                    install_entries.push(tid);
                }
                let tv = verdict.get(&tid).copied().unwrap_or(Criticality::Baseline);
                if tv < Criticality::Suspicious {
                    continue;
                }
                if external {
                    if !ext.iter().any(|(id, ..)| *id == tid) {
                        ext.push((tid, *offset, label, tv));
                    }
                } else if *npm_script && tv == Criticality::Hostile {
                    if !script_targets
                        .iter()
                        .any(|target: &CompositeSource| target.file == tid)
                    {
                        script_targets.push(CompositeSource {
                            file: tid,
                            line: None,
                            offset: None,
                        });
                    }
                } else if !int.iter().any(|(id, _)| *id == tid) {
                    int.push((tid, *offset));
                }
            }

            // External: one supply-chain finding, crit one-below the worst target.
            if let Some(worst) = ext.iter().map(|(.., v)| *v).max()
                && let Some(crit) = rg::one_below(worst)
            {
                let names = ext
                    .iter()
                    .map(|(.., n, _)| n.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                let sources = ext
                    .iter()
                    .map(|(tid, off, ..)| CompositeSource {
                        file: *tid,
                        line: None,
                        offset: *off,
                    })
                    .collect();
                Self::push_reference_finding(
                    f,
                    "objectives/supply-chain/malicious-dependency::references-malicious-component",
                    FindingKind::Indicator,
                    crit,
                    format!("References a flagged dependency: {names}"),
                    sources,
                );
            }
            if !script_targets.is_empty() {
                Self::push_reference_finding(
                    f,
                    "objectives/execution/trigger/package/lifecycle::npm-script-targets-hostile-file",
                    FindingKind::Indicator,
                    Criticality::Notable,
                    "npm script invokes a hostile file".to_owned(),
                    script_targets,
                );
            }
            let install_targets =
                rg::reachable_flagged_scripts(install_entries, &static_imports, &verdict)
                    .into_iter()
                    .map(|(id, crit)| {
                        (
                            id,
                            if remote_eval.contains(&id) {
                                Criticality::Hostile
                            } else {
                                crit
                            },
                        )
                    })
                    .collect();
            for (targets, id, description) in [
                (
                    workflow_targets,
                    "objectives/supply-chain/trojanized/ci-pipeline::credentialed-workflow-invokes-flagged-script",
                    "Credentialed workflow reaches a flagged script",
                ),
                (
                    install_targets,
                    "objectives/execution/trigger/package/lifecycle::npm-install-invokes-flagged-script",
                    "npm install hook reaches a flagged script",
                ),
            ] {
                if let Some(crit) = targets.iter().map(|(_, crit)| *crit).max() {
                    let sources = targets
                        .into_iter()
                        .map(|(file, _)| CompositeSource {
                            file,
                            line: None,
                            offset: None,
                        })
                        .collect();
                    Self::push_reference_finding(
                        f,
                        id,
                        FindingKind::Indicator,
                        crit,
                        description.to_owned(),
                        sources,
                    );
                }
            }
            // Internal: one neutral metadata fact naming the flagged sibling(s).
            if !int.is_empty() {
                let sources = int
                    .iter()
                    .map(|(tid, off)| CompositeSource {
                        file: *tid,
                        line: None,
                        offset: *off,
                    })
                    .collect();
                Self::push_reference_finding(
                    f,
                    "metadata/relationship::references-flagged-component",
                    FindingKind::Structural,
                    Criticality::Baseline,
                    "References a flagged file in this bundle".to_string(),
                    sources,
                );
            }
        }
    }

    /// Report a statically reachable flagged member under a VSIX runtime main.
    /// Follow parsed runtime imports and call arguments, excluding quoted
    /// examples and keeping targets inside the extension's own archive.
    fn link_vscode_entry_points(files: &mut [FileAnalysis]) {
        use super::super::traits_findings::FindingKind;
        use super::super::{file_analysis::CompositeSource, reference_graph as rg};
        use std::collections::{HashMap, HashSet};

        if !files.iter().any(|file| file.file_type == "vsix") {
            return;
        }

        let mut paths = HashMap::new();
        for (index, file) in files.iter().enumerate() {
            paths
                .entry(file.path.as_str())
                .and_modify(|entry| *entry = None)
                .or_insert(Some(index));
        }
        let mut matches = Vec::new();
        for (index, manifest) in files.iter().enumerate() {
            let Some((archive, "extension/package.json")) = manifest.path.rsplit_once("!!") else {
                continue;
            };
            let Some(root) = paths.get(archive).copied().flatten() else {
                continue;
            };
            if files[root].file_type != "vsix"
                || paths.get(manifest.path.as_str()).copied().flatten() != Some(index)
            {
                continue;
            }
            let Some(facts) = &manifest.filefacts else {
                continue;
            };
            let lookup = |path: &str| {
                let (container, member) = path.rsplit_once("!!")?;
                if container != archive || !member.starts_with("extension/") {
                    return None;
                }
                paths
                    .get(path)
                    .copied()
                    .flatten()
                    .and_then(|i| u32::try_from(i).ok())
            };
            let mut pending = Vec::new();
            for reference in &facts.references {
                if reference.source == "package.json:main"
                    && let filefacts::RefLocator::Path(path) = &reference.locator
                    && !path.starts_with('/')
                    && !path.contains([':', '\\', '!'])
                    && let Some(entry) = rg::resolve_local_target(&manifest.path, path, lookup)
                {
                    pending.push(entry as usize);
                }
            }
            let mut seen = HashSet::from([index]);
            let mut sources = Vec::new();
            while let Some(target) = pending.pop() {
                if !seen.insert(target) {
                    continue;
                }
                let file = &files[target];
                if file
                    .findings
                    .iter()
                    .any(|f| f.src.is_none() && f.crit == Criticality::Hostile)
                {
                    sources.push(CompositeSource {
                        file: file.id,
                        line: None,
                        offset: None,
                    });
                }
                if !matches!(file.file_type.as_str(), "javascript" | "typescript") {
                    continue;
                }
                let Some(facts) = &file.filefacts else {
                    continue;
                };
                let mut add_module = |spec: &str, commonjs: bool| {
                    if !(spec.starts_with("./") || spec.starts_with("../"))
                        || spec.contains([':', '\\', '!', '?', '#'])
                    {
                        return;
                    }
                    let target = if commonjs {
                        rg::resolve_local_target(&file.path, spec, lookup)
                    } else {
                        rg::resolve_relative_path(&file.path, spec)
                            .as_deref()
                            .and_then(lookup)
                    };
                    if let Some(target) = target {
                        pending.push(target as usize);
                    }
                };
                for spec in rg::static_js_imports(file) {
                    add_module(spec, false);
                }
                for symbol in &facts.symbols {
                    if let filefacts::Symbol::Call {
                        target: Some(op),
                        args,
                        ..
                    } = symbol
                        && matches!(op.as_str(), "require" | "import")
                        && let Some(filefacts::Arg::String { value }) = args.first()
                    {
                        add_module(value, op == "require");
                    }
                }
            }
            if !sources.is_empty() {
                sources.sort_unstable_by_key(|source| source.file);
                matches.push((index, sources));
            }
        }
        for (index, sources) in matches {
            Self::push_reference_finding(
                &mut files[index],
                "objectives/supply-chain/trojanized/app/ide-extension::vscode-main-reaches-hostile-member",
                FindingKind::Indicator,
                Criticality::Suspicious,
                "VS Code entry point reaches a hostile bundled file".into(),
                sources,
            );
        }
    }

    /// Add a synthesized reference finding to `file` (idempotent on the id), with
    /// the flagged targets recorded as its `composite_sources` trail.
    pub(super) fn push_reference_finding(
        file: &mut FileAnalysis,
        id: &str,
        kind: super::super::traits_findings::FindingKind,
        crit: Criticality,
        desc: String,
        sources: Vec<super::super::file_analysis::CompositeSource>,
    ) {
        if file.findings.iter().any(|fd| fd.id == id) {
            return; // already linked (e.g. a re-finalize)
        }
        file.findings.push(Finding {
            precomputed_spans: None,
            id: id.to_string().into(),
            kind,
            desc: desc.into(),
            conf: 0.9,
            crit,
            trait_refs: Vec::new(),
            src: None,
            mbc: None,
            attack: None,
            evidence: Vec::new(),
            match_count: 0,
            source_file: None,
            downgraded: false,
        });
        file.composite_sources.insert(id.to_string(), sources);
    }

    /// Finalize the report for output: populate files[], clear top-level duplicates,
    /// merge metadata into summary, filter internal symbols findings.
    ///
    /// After this call, `files[]` is the single source of truth and `version` is "3".
    pub fn finalize(&mut self) {
        let filefacts = self.filefacts.clone();
        self.finalize_with(filefacts);
    }

    /// [`Self::finalize`], for a caller that reads the root's filefacts view
    /// from `files[0]` alone afterwards: the view moves there, and the
    /// report's own is left empty.
    ///
    /// A native binary's view holds every call site recovered from it.
    /// Copying a 148 MB Go library's took 80 ms of the thread carrying its
    /// verdict to the output, and freeing the original, which nothing read,
    /// 15 ms more.
    pub fn finalize_moving_filefacts(&mut self) {
        let filefacts = self.filefacts.take();
        self.finalize_with(filefacts);
    }

    /// [`Self::finalize`], the root file given `filefacts` for its view.
    fn finalize_with(&mut self, filefacts: Option<crate::types::FilefactsView>) {
        let engine = self
            .engine
            .clone()
            .unwrap_or_else(crate::shared_resources::fallback_engine);
        // Move the root's analysis vectors into files[0]. The report retains
        // its separate context and filefacts views for existing callers.
        let parts = super::ReportFileParts {
            target: self.target.clone(),
            traits: std::mem::take(&mut self.traits),
            findings: std::mem::take(&mut self.findings),
            suppressions: std::mem::take(&mut self.suppressions),
            analysis_gaps: std::mem::take(&mut self.analysis_gaps),
            context: self.context.clone(),
            filefacts,
            identity: self.identity.clone(),
            filefacts_metrics: self.filefacts_metrics.clone(),
            structure: std::mem::take(&mut self.structure),
            functions: std::mem::take(&mut self.functions),
            strings: std::mem::take(&mut self.strings),
            imports: std::mem::take(&mut self.imports),
            exports: std::mem::take(&mut self.exports),
            sections: std::mem::take(&mut self.sections),
            yara_matches: std::mem::take(&mut self.yara_matches),
            syscalls: std::mem::take(&mut self.syscalls),
        };
        let mut root_file = Self::project_file(0, parts, self.values_tree.as_deref(), &engine);
        root_file.compute_summary();

        if self.files.is_empty() {
            // Simple case: just the root file
            self.files.push(root_file);
        } else {
            // Files were pre-populated by archive/payload analyzers
            // Renumber IDs and insert root file at position 0
            let root_path = self.target.path.clone();
            let root_name = std::path::Path::new(&root_path)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or(&root_path);
            // A real member may share the root's basename. In that case the
            // matching prefix belongs to that member and must stay nested.
            let alias_is_member = self.files.iter().any(|file| file.path == root_name);
            for (idx, file) in self.files.iter_mut().enumerate() {
                file.id = (idx + 1) as u32; // Shift IDs to make room for root
                if file.depth == 1 && file.parent_id.is_none() {
                    file.parent_id = Some(0); // Point to root
                }
                file.path = rooted_member_path(&root_path, &file.path, alias_is_member);
            }
            self.files.insert(0, root_file);
        }

        // Nested analyzers often return local IDs (or no parent ID). After
        // flattening and renumbering, fill missing containment links from the
        // same logical-path relationship used by wrapper finding inheritance.
        // Explicit graft/reference links remain authoritative.
        // Resolve against a borrowed index, then apply: the index keys point
        // into the very paths the update walks, so the two passes cannot
        // overlap. An owning index would clone every member path to say so.
        let path_ids: rustc_hash::FxHashMap<&str, u32> = self
            .files
            .iter()
            .map(|file| (file.path.as_str(), file.id))
            .collect();
        let parent_ids: Vec<Option<u32>> = self
            .files
            .iter()
            .map(|file| {
                let logical_parent = immediate_wrapper_path(&file.path)
                    .and_then(|parent| path_ids.get(parent).copied())
                    .filter(|id| *id != file.id);
                if matches!(
                    file.rel,
                    super::super::file_analysis::Rel::Member
                        | super::super::file_analysis::Rel::Unpacked
                ) {
                    logical_parent.or(file.parent_id)
                } else {
                    file.parent_id.or(logical_parent)
                }
            })
            .collect();
        for (file, parent_id) in self.files.iter_mut().zip(parent_ids) {
            file.parent_id = parent_id;
        }

        self.inherit_child_findings_into_wrappers();

        // Attribute findings that arrived via the archive *aggregate* (their
        // evidence carries an `archive:<member>` location but no `src` yet — the
        // aggregate copy predates `inherit`'s id-stamping and wins de-dup). Map
        // the member name back to its file id so every inherited finding can be
        // traced to where it was located. Runs before evidence is stripped, since
        // the location lives on the (transient) evidence.
        {
            use rustc_hash::FxHashMap;
            let member_to_id: FxHashMap<String, u32> = self
                .files
                .iter()
                .filter(|f| {
                    f.path
                        .contains(super::super::file_analysis::ARCHIVE_DELIMITER)
                })
                .map(|f| (leaf_member(&f.path).to_string(), f.id))
                .collect();
            let attribute = |file: &mut FileAnalysis| {
                let own_id = file.id;
                for finding in &mut file.findings {
                    if finding.src.is_some() {
                        continue;
                    }
                    let src = finding
                        .evidence
                        .iter()
                        .find_map(|e| located_member_id(e.location.as_deref()?, &member_to_id));
                    // Only mark when it points at a *different* file — a member's
                    // own finding listed on the member itself stays native.
                    if let Some(id) = src
                        && id != own_id
                    {
                        finding.src = Some(id);
                    }
                }
            };
            // A file's findings are its own to stamp.
            if self.files.len() >= 32 && crate::rayon_nest::inner_work_parallel() {
                use rayon::prelude::*;
                self.files.par_iter_mut().for_each(attribute);
            } else {
                self.files.iter_mut().for_each(attribute);
            }
        }

        // Tie each cross-file composite to the members it fired on, while the
        // per-member component findings/notes are still present (the compact
        // output and the terminal component-filter drop the low-tier ones that
        // link a composite to a member, e.g. an install-hook trait on a
        // package.json). Must run before those drops.
        Self::attach_composite_sources(&mut self.files);

        // Flag references to a file that was itself detected hostile/suspicious,
        // before the score is recomputed so a referrer's verdict reflects it.
        Self::link_flagged_references(&mut self.files);
        Self::link_vscode_entry_points(&mut self.files);

        // Context windows on sub-notable, un-cited members serve no reader:
        // the ML pipeline never reads `ctx`, and a report viewer renders member context only
        // for records with signal — a notable+ finding, or membership in a
        // fired composite's `from` legs (`composite_sources`, resolved just
        // above). On a member-heavy archive those windows were the largest
        // single JSON term (dt: 71 MB of 227 MB under `--show all`) read by
        // nothing. Sweep them here — AFTER attach/link so the cited set is
        // the exact fired-leg set, not a static reachability approximation
        // (measured: rule-reference reachability kept 43k of 54k members'
        // ctx; the fired set is ~16k).
        {
            {
                use rustc_hash::FxHashSet;
                let cited: FxHashSet<u32> = self
                    .files
                    .iter()
                    .flat_map(|f| f.composite_sources.values().flatten().map(|s| s.file))
                    .collect();
                for file in &mut self.files {
                    if file.depth == 0
                        || file.context.is_empty()
                        || cited.contains(&file.id)
                        || file.findings.iter().any(|f| f.crit >= Criticality::Notable)
                    {
                        continue;
                    }
                    file.context = Vec::new();
                }
            }
        }

        // Each file's formula, summary and output order read that file alone.
        // One thread took 0.25 s here over a 10,400-member APK, with nothing
        // else in the scan left to run beside it.
        let settle = |file: &mut FileAnalysis| {
            file.strip_source_fields();
            Self::refresh_formula(file);
            file.compute_summary();
            sort_for_output(file);
        };
        if self.files.len() >= 32 && crate::rayon_nest::inner_work_parallel() {
            use rayon::prelude::*;
            self.files.par_iter_mut().for_each(settle);
        } else {
            self.files.iter_mut().for_each(settle);
        }

        // Compute report summary and merge metadata into it
        let mut summary = ReportSummary::from_files(&self.files);
        summary.duration_ms = self.metadata.analysis_duration_ms;
        summary.tools = std::mem::take(&mut self.metadata.tools_used);
        summary.errors = std::mem::take(&mut self.metadata.errors);
        self.summary = Some(summary);

        let _ = std::mem::take(&mut self.archive_contents);

        // Clear fields that are redundant with files[0] / summary
        self.target = TargetInfo::default();
        self.analysis_timestamp = None;
        self.metadata = AnalysisMetadata::default();
        self.scanned_path = None;

        // Set version to v3
        self.version = "3".to_string();
    }
}

/// `path` as a member of the root at `root_path`.
///
/// Nested analyzers file a child under their local root, the host's file
/// name (`manager##elf@0x10`, `doc.pdf!!pdf/js`), as an enclosing
/// archive's rebase expects; that local root names the root itself and is
/// replaced by its full path, not nested under it again
/// (`/samples/manager!!manager##elf@0x10`). A path already under
/// the root is kept, and any other path becomes a member of the root.
fn rooted_member_path(root_path: &str, path: &str, alias_is_member: bool) -> String {
    use super::super::file_analysis::{ARCHIVE_DELIMITER, ENCODING_DELIMITER};

    let under = |prefix: &str| {
        path.strip_prefix(prefix).is_some_and(|rest| {
            rest.starts_with(ARCHIVE_DELIMITER) || rest.starts_with(ENCODING_DELIMITER)
        })
    };
    if under(root_path) {
        return path.to_string();
    }
    let root_name = std::path::Path::new(root_path)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !alias_is_member && !name.is_empty() && under(name));
    match root_name.and_then(|name| path.strip_prefix(name)) {
        Some(rest) => format!("{root_path}{rest}"),
        None => super::super::file_analysis::encode_archive_path(root_path, path),
    }
}
