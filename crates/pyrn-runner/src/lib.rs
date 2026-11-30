#![forbid(unsafe_code)]

//! `pyrn-runner` — Isolated warm-pool Rust execution engine, container-aware worker resource
//! budgeter, and unified TIA + CAS-cached pytest pipeline.
//!
//! Public entry points for `pyrn-cli` and programmatic callers:
//! - [`execute_unified_run`]: Unified pipeline supporting full execution, `--tia` symbol-level
//!   impact selection, `--cache` SQLite WAL CAS hits/seeding, `--daemon` persistent warm pool,
//!   `--trace` PEP 669 + PEP 578 + `os.environ` dynamic tracing, and `--cov-sysmon` coverage.
//! - [`execute_cold_run`] / [`execute_via_daemon`]: Direct cold or warm-daemon execution.
//! - [`serve_daemon`] / [`daemon_status`] / [`daemon_stop`]: Persistent warm worker daemon control.
//! - [`detect_worker_budget`] / [`physical_default_workers`]: Container-aware physical-core sizing.
//! - [`collect_doctor_report`]: Environment, cgroup budget, Python/sysmon, and daemon health checks.
//! - [`build_compact_receipt`] / [`format_metrics_kv`] / [`emit_metrics_kv`]: structured receipts and KV metrics.

pub mod daemon;
pub mod diagnostics;
pub mod discovery;
pub mod isolation;
pub mod progress;
pub mod protocol;
pub mod resources;
pub mod scheduler;
pub mod supervisor;

pub use daemon::{
    DaemonServeConfig, DaemonStateFile, daemon_status, daemon_stop, execute_via_daemon,
    execute_via_daemon_with_exclusions, send_daemon_request, serve_daemon,
};
pub use diagnostics::{
    DoctorReport, build_compact_receipt, build_run_metrics, collect_doctor_report, emit_metrics_kv,
    emit_ndjson_from_report, format_junit_xml, format_metrics_kv, print_human_summary,
    write_junit_xml,
};
pub use discovery::{
    DiscoveredFile, FileContentSig, RepoFingerprint, ResolvedTargets, compute_migrations_hash,
    diff_changed_test_files, discover_test_files, discover_test_files_with_targets,
    intersect_nodeid_selectors, merge_explicit_allowlists, nodeid_matches_selector,
    normalize_ignore_entries, resolve_targets, scan_repo_fingerprint, to_rel_posix,
};
pub use isolation::{
    CacheLayout, CoverageReportKind, CoverageReportOutcome, EMBEDDED_TRACE_PLUGIN_PY,
    EMBEDDED_WORKER_PY, WorkerSandbox, clean_canonical_path, generate_auth_token,
    generate_coverage_reports, has_non_empty_cov_filters, merge_coverage_shards,
    merge_coverage_shards_with_config, merge_coverage_shards_with_options, parse_cov_report_spec,
    resolve_cov_config, short_sandbox_root, validate_cov_fail_under, validate_cov_filters,
    validate_cov_report_specs,
};
pub use progress::{
    DaemonProgressGuard, LiveProgress, ProgressDecisionInputs, ProgressSnapshot,
    detect_live_progress_enabled, format_progress_line, should_enable_live_progress,
};
pub use protocol::{
    CompactReceipt, ConfidenceTier, CoverageFilterOptions, CrashCapsule, DEFAULT_METRICS_PREFIX,
    DaemonRequest, DaemonResponse, DynamicTestTrace, DynamicTraceFile, EmptyCollectedFile,
    ExecVerdict, IgnoreFilterOptions, LastFailedNoFailures, MAX_CRASH_CAPSULE_BYTES,
    MAX_RECEIPT_BYTES, ResourceLane, RunMetrics, RunReport, SlotRole, StreamEvent, TestOutcome,
    TestRecord, WorkerCommand, WorkerEvent, WorkerStats,
};
pub use resources::{
    DEFAULT_WORKER_MEM_MB, EffectiveWorkerBudget, HostConstraints, ResourceBudget,
    RunnerResourceConfig, detect_host_constraints, detect_worker_budget,
    load_runner_resource_config, parse_cgroup_memory_max, parse_cgroup_v1_quota,
    parse_cgroup_v2_cpu_max, parse_cpuset_list, parse_proc_self_cgroup_v2_rel,
    physical_default_workers, resolve_worker_budget,
};
pub use scheduler::{
    AffinityWorkQueue, LastFailedStore, TimingHistory, WorkUnit, plan_worker_split,
};
pub use supervisor::{
    LiveWorker, RunConfig, WorkerSpawnSpec, compute_verdict, emit_stream, empty_report,
    execute_cold_run, execute_cold_run_with_exclusions, execute_on_pool, find_conftest_seed_dir,
    spawn_worker, spawn_worker_pool,
};

use anyhow::{Context, Result, bail};
use pyrn_core::cache::{CachedEmptyCollectionEntry, CachedTestEntry, CasTestCache};
use pyrn_core::config::PyrnConfig;
use pyrn_core::dynamic::{DynamicTraceIndex, base_nodeid};
use pyrn_core::git_replay::git_changed_specs_against_base;
use pyrn_core::graph::{ChangedFileSpec, DependencyGraph, GraphConfig, ImpactResult};
use pyrn_core::key::{FileCollectionKeyRecord, TestCacheKeyRecord};
use pyrn_core::tree::{InMemoryTree, TreeSource, normalize_rel_path};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// High-level options for [`execute_unified_run`] combining execution, TIA, CAS cache, and daemon.
#[derive(Clone, Debug, Default)]
pub struct UnifiedRunOptions {
    pub run: RunConfig,
    /// Route execution misses through an already-running warm persistent daemon.
    pub daemon: bool,
    /// Enable symbol-level Test Impact Analysis via `pyrn-core`.
    pub tia: bool,
    /// Enable SQLite WAL content-addressed test result caching via `pyrn-core::CasTestCache`.
    pub cache: bool,
    /// Explicitly allow combining `--cache` with coverage capture even though cached tests skip
    /// Python execution and emit partial coverage.
    pub allow_partial_cov: bool,
    /// Git base ref for TIA symbol diffing (e.g. `"HEAD"`, `"main"`, `"origin/main"`).
    pub base_ref: Option<String>,
    /// Explicit changed file paths for TIA (takes precedence over `base_ref` when non-empty).
    pub changed_files: Vec<String>,
    /// Optional pre-existing dynamic trace JSON path to refine TIA edges & cache keys.
    pub trace_in: Option<PathBuf>,
    /// Optional output path to write collected `DynamicTraceFile` JSON.
    pub trace_out: Option<PathBuf>,
    /// Optional commit SHA metadata recorded when seeding CAS cache entries.
    pub commit_sha: Option<String>,
}

/// Complete outcome of [`execute_unified_run`], ready for CLI output, receipts, and KV metrics.
#[derive(Clone, Debug)]
pub struct UnifiedRunOutcome {
    pub report: RunReport,
    pub impact: Option<ImpactResult>,
    pub env_fingerprint: String,
    pub cache_seeded: usize,
    pub resource_budget: ResourceBudget,
}

/// Execute the unified `pyrn` pipeline:
/// 1. When neither `--tia` nor `--cache` is enabled, runs directly in cold or `--daemon` pool.
/// 2. When `--tia` and/or `--cache` is enabled:
///    - Loads `InMemoryTree` + `PyrnConfig` + optional `DynamicTraceIndex` and builds `DependencyGraph`.
///    - Computes impacted test files (for `--tia`) and BLAKE3 closure cache keys (for `--cache`).
///    - Serves verified passing (`outcome == "passed"`), non-tainted cache hits from `CasTestCache`
///      (respecting `SlotRole::{Agent, Verify}` segregation).
///    - Executes ONLY uncached impacted tests in the cold or `--daemon` warm pool (collecting PEP 669
///      + PEP 578 + `os.environ` traces when caching is active so dynamic taints/env-reads are enforced).
///    - Seeds ONLY all-passing, non-tainted test families back into `CasTestCache`.
pub async fn execute_unified_run(opts: &UnifiedRunOptions) -> Result<UnifiedRunOutcome> {
    execute_unified_run_with_env(opts, None).await
}

/// Like [`execute_unified_run`], allowing callers/tests to inject an explicit environment map
/// (e.g. `DJANGO_SETTINGS_MODULE`) without mutating process-global environment variables.
pub async fn execute_unified_run_with_env(
    opts: &UnifiedRunOptions,
    env_override: Option<&BTreeMap<String, String>>,
) -> Result<UnifiedRunOutcome> {
    let t_total = Instant::now();
    let project_root =
        clean_canonical_path(fs::canonicalize(&opts.run.project_root).with_context(|| {
            format!("resolve project_root {}", opts.run.project_root.display())
        })?);

    let mut run_cfg = opts.run.clone();
    run_cfg.project_root = project_root.clone();
    validate_cov_filters(&run_cfg.cov_source, &run_cfg.cov_include)?;
    let _ = validate_cov_report_specs(&run_cfg.cov_report)?;
    let _ = validate_cov_fail_under(run_cfg.cov_fail_under)?;
    let _ = resolve_cov_config(&project_root, run_cfg.cov_config.as_deref())?;
    if opts.cache && run_cfg.coverage_enabled() && !opts.allow_partial_cov {
        bail!(
            "--cache cannot be combined with coverage capture (--cov-sysmon / --cov-branch / --cov-out / --cov-source / --cov-include / --cov-omit / --cov-config / --cov-report / --cov-fail-under) because cached tests skip Python execution and emit silently incomplete coverage; omit --cache for accurate coverage, or pass --allow-partial-cov to intentionally measure only uncached tests"
        );
    }
    let resolved_targets = resolve_targets(&project_root, &run_cfg.targets)?;

    let migrations_hash = compute_migrations_hash(&project_root, &run_cfg.python_exe);
    let layout = CacheLayout::prepare(
        run_cfg.cache_dir.as_deref(),
        run_cfg.role,
        &project_root,
        &run_cfg.python_exe,
        &migrations_hash,
    )?;
    let resource_budget = detect_worker_budget(Some(&project_root), run_cfg.workers, None);

    // Fast direct path when neither TIA nor CAS caching is enabled.
    if !opts.tia && !opts.cache {
        let report = if opts.daemon {
            let rep = execute_via_daemon(&run_cfg).await?;
            if run_cfg.ndjson {
                emit_ndjson_from_report(&rep, &project_root);
            }
            rep
        } else {
            execute_cold_run(&run_cfg).await?
        };

        if let Some(ref trace_out) = opts.trace_out
            && !report.traces.is_empty()
        {
            write_trace_file(trace_out, &report.traces, report.wall_ms as f64)?;
        }

        return Ok(UnifiedRunOutcome {
            report,
            impact: None,
            env_fingerprint: layout.env_fingerprint,
            cache_seeded: 0,
            resource_budget,
        });
    }

    // --- Unified TIA + CAS Cache Pipeline ---
    if run_cfg.last_failed {
        let lf_store = LastFailedStore::load_existing(&layout.last_failed_path, &project_root);
        if lf_store.is_empty() {
            if run_cfg.last_failed_no_failures == LastFailedNoFailures::None {
                let mode_label = if opts.daemon {
                    "warm-daemon+cas"
                } else {
                    "cold+cas"
                };
                let rep = empty_report(
                    mode_label,
                    run_cfg.role,
                    run_cfg.tier,
                    0,
                    "last_failed_none",
                    t_total.elapsed().as_millis() as u64,
                    0,
                );
                return Ok(UnifiedRunOutcome {
                    report: rep,
                    impact: None,
                    env_fingerprint: layout.env_fingerprint,
                    cache_seeded: 0,
                    resource_budget,
                });
            }
        } else {
            run_cfg.explicit_nodeids_by_file = Some(merge_explicit_allowlists(
                run_cfg.explicit_nodeids_by_file.as_ref(),
                &lf_store.failed_by_file,
            ));
        }
    }

    let mut pyrn_cfg = PyrnConfig::load_from_dir(&project_root);
    let norm_ignores = normalize_ignore_entries(&project_root, &run_cfg.ignore);
    pyrn_cfg.extend_ignores(&norm_ignores, &run_cfg.ignore_globs);
    let tree = InMemoryTree::load_from_fs(&project_root)
        .with_context(|| format!("load repo tree {}", project_root.display()))?;

    let persisted_trace_path = layout.project_dir.join("dynamic_traces.json");
    let mut dynamic_idx = DynamicTraceIndex::default();
    if let Some(ref trace_in) = opts.trace_in
        && trace_in.is_file()
        && let Ok(loaded) = DynamicTraceIndex::load_json(trace_in)
    {
        for tr in loaded.by_nodeid.into_values() {
            dynamic_idx.merge(DynamicTraceFile {
                schema_version: 1,
                python_version: String::new(),
                monitoring_backend: "loaded".to_owned(),
                total_wall_ms: 0.0,
                tests: vec![tr],
            });
        }
    } else if persisted_trace_path.is_file()
        && let Ok(loaded) = DynamicTraceIndex::load_json(&persisted_trace_path)
    {
        dynamic_idx = loaded;
    }

    let env_map = match env_override {
        Some(custom) => normalize_env_map(custom),
        None => collect_normalized_env(),
    };
    let collection_env_map = match env_override {
        Some(custom) => {
            let mut merged = collect_normalized_env();
            for (k, v) in normalize_env_map(custom) {
                merged.insert(k, v);
            }
            merged
        }
        None => env_map.clone(),
    };

    let mut base_graph_cfg = GraphConfig::from_project(pyrn_cfg.clone());
    if let Some(dsm) = env_map
        .get("DJANGO_SETTINGS_MODULE")
        .filter(|s| !s.is_empty())
    {
        base_graph_cfg.django_settings_module = dsm.clone();
    }
    let (eff_cfg, _) = base_graph_cfg.clone().effective_for_tier(run_cfg.tier);

    let graph = DependencyGraph::build(
        &tree,
        (!dynamic_idx.is_empty()).then_some(&dynamic_idx),
        eff_cfg,
    );
    let tia_parse_ms = graph.timings.parse_and_hash_ms.round() as u64;
    let tia_graph_ms = graph.timings.graph_build_ms.round() as u64;

    // 1. Determine selected files (either via TIA impact analysis or full discovery).
    // Include ALL discovered test files when `!opts.tia` so files with 0 static `def test_*`
    // functions (e.g. inherited `unittest.TestCase` subclasses or `pytest_generate_tests`) are NEVER dropped!
    let (impact_opt, selected_files): (Option<ImpactResult>, BTreeSet<String>) = if opts.tia {
        let (changed_specs, imp): (Vec<ChangedFileSpec>, ImpactResult) =
            if !opts.changed_files.is_empty() {
                let specs: Vec<ChangedFileSpec> = opts
                    .changed_files
                    .iter()
                    .map(|p| ChangedFileSpec::all(p.as_str()))
                    .collect();
                let impact = graph.compute_impact_with_symbols(&specs, run_cfg.tier);
                (specs, impact)
            } else {
                let base = opts.base_ref.as_deref().unwrap_or("HEAD");
                match git_changed_specs_against_base(&project_root, base, &pyrn_cfg) {
                    Ok(specs) => {
                        let impact = graph.compute_impact_with_symbols(&specs, run_cfg.tier);
                        (specs, impact)
                    }
                    Err(err) => {
                        // Fail closed whenever git diff / merge-base cannot be computed
                        // (e.g. shallow clone missing base ref) instead of selecting 0 tests.
                        let mut fallback =
                            graph.compute_impact_with_symbols(&[], ConfidenceTier::FullVerified);
                        fallback.full_fallback_reasons = vec![format!(
                            "git diff against {base} failed (fail-closed): {err}"
                        )];
                        (Vec::new(), fallback)
                    }
                }
            };
        let mut files: BTreeSet<String> = imp
            .impacted
            .iter()
            .map(|i| normalize_rel_path(&i.test_file))
            .collect();
        // Safety net for test files with 0 static `def test_*` functions (e.g. inherited
        // `unittest.TestCase` subclasses or `pytest_generate_tests` modules) that may not have
        // static entries in `graph.tests_by_file`: include them whenever `FullVerified` triggers
        // or they are reachable in `graph.reverse_deps` from any changed file!
        if let Ok(discovered) = discover_test_files(
            &project_root,
            &resolved_targets.file_targets,
            run_cfg.markers.as_deref(),
            &pyrn_cfg,
        ) {
            let zero_static: Vec<String> = discovered
                .into_iter()
                .map(|df| normalize_rel_path(&df.rel_path))
                .filter(|rel| !graph.tests_by_file.contains_key(rel))
                .collect();
            if !zero_static.is_empty() {
                if imp.effective_tier == ConfidenceTier::FullVerified {
                    files.extend(zero_static);
                } else {
                    let reachable = reverse_reachable_from_changes(&graph, &changed_specs);
                    for rel in zero_static {
                        if reachable.contains(&rel) {
                            files.insert(rel);
                        }
                    }
                }
            }
        }
        if !resolved_targets.is_empty() {
            files.retain(|f| resolved_targets.matches_file(f));
        }
        if let Some(ref caller_map) = run_cfg.explicit_nodeids_by_file {
            files.retain(|f| caller_map.get(f).is_some_and(|v| !v.is_empty()));
        }
        (Some(imp), files)
    } else {
        let mut files: BTreeSet<String> = graph.tests_by_file.keys().cloned().collect();
        if let Ok(discovered) = discover_test_files(
            &project_root,
            &resolved_targets.file_targets,
            run_cfg.markers.as_deref(),
            &pyrn_cfg,
        ) {
            for df in discovered {
                files.insert(normalize_rel_path(&df.rel_path));
            }
        }
        if !resolved_targets.is_empty() {
            files.retain(|f| resolved_targets.matches_file(f));
        }
        if let Some(ref caller_map) = run_cfg.explicit_nodeids_by_file {
            files.retain(|f| caller_map.get(f).is_some_and(|v| !v.is_empty()));
        }
        (None, files)
    };

    // 2. Compute BLAKE3 cache keys across selected test nodes.
    let effective_tier = impact_opt
        .as_ref()
        .map_or(run_cfg.tier, |i| i.effective_tier);
    let all_key_records = graph.compute_all_cache_keys(&env_map, effective_tier);

    let selected_key_records: Vec<TestCacheKeyRecord> = all_key_records
        .into_iter()
        .filter(|r| selected_files.contains(&r.file_path))
        .filter(|r| resolved_targets.allows_static_nodeid(&r.file_path, &r.nodeid))
        .filter(|r| {
            run_cfg
                .explicit_nodeids_by_file
                .as_ref()
                .is_none_or(|caller_map| {
                    caller_map.get(&r.file_path).is_some_and(|sels| {
                        sels.iter().any(|sel| {
                            !sel.contains('[') && nodeid_matches_selector(&r.nodeid, sel)
                        })
                    })
                })
        })
        .collect();

    let tests_selected = selected_key_records.len();
    let tests_tainted = selected_key_records
        .iter()
        .filter(|r| r.safety.is_tainted())
        .count();

    // Include marker/keyword expression in CAS env fingerprint when specified so filtered runs
    // and full runs never collide in the cache table.
    let cas_env_fp = compute_cas_env_fingerprint(
        &graph.env_fingerprint,
        run_cfg.markers.as_deref(),
        run_cfg.keyword.as_deref(),
    );

    // 3. Look up verified passing (`outcome == "passed"`) non-tainted cache hits and build a
    //    STRICT NEGATIVE SKIP-LIST (`exclude_by_file`) rather than a positive allowlist.
    //    This guarantees inherited `unittest.TestCase` methods and `pytest_generate_tests`
    //    items are NEVER silently dropped!
    let mut cached_records: Vec<TestRecord> = Vec::new();
    let mut cached_base_nodeids: BTreeSet<String> = BTreeSet::new();
    let mut exclude_by_file: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut static_total_by_file: BTreeMap<String, usize> = BTreeMap::new();
    let mut static_cached_by_file: BTreeMap<String, usize> = BTreeMap::new();
    let mut key_by_base_nodeid: BTreeMap<String, TestCacheKeyRecord> = BTreeMap::new();

    let mut cas_opt = if opts.cache && !run_cfg.collect_only {
        Some(CasTestCache::open(&layout.cas_db_path)?)
    } else {
        None
    };

    // When TIA fails closed to `FullVerified` (unmapped non-Python file, global trigger, or git
    // diff failure), bypass CAS reads so 100% of selected tests execute cold and cannot serve
    // stale hits from before an untracked external file changed; fresh results are still seeded.
    let bypass_cas_reads = impact_opt.as_ref().is_some_and(|i| {
        i.effective_tier == ConfidenceTier::FullVerified && !i.full_fallback_reasons.is_empty()
    });

    if let Some(ref mut cas) = cas_opt
        && !bypass_cas_reads
    {
        let cacheable_keys: Vec<String> = selected_key_records
            .iter()
            .filter(|r| !r.safety.is_tainted())
            .map(|r| r.cache_key.clone())
            .collect();

        let hits = cas.lookup_passing_hits(
            run_cfg.role,
            &graph.project_fingerprint,
            &cas_env_fp,
            &cacheable_keys,
            true,
        )?;

        for rec in selected_key_records {
            *static_total_by_file
                .entry(rec.file_path.clone())
                .or_insert(0) += 1;
            if !rec.safety.is_tainted()
                && let Some(hit) = hits.get(&rec.cache_key)
            {
                *static_cached_by_file
                    .entry(rec.file_path.clone())
                    .or_insert(0) += 1;
                cached_base_nodeids.insert(rec.nodeid.clone());
                exclude_by_file
                    .entry(rec.file_path.clone())
                    .or_default()
                    .push(rec.nodeid.clone());
                cached_records.push(TestRecord {
                    nodeid: rec.nodeid.clone(),
                    outcome: TestOutcome::Cached,
                    setup_ms: 0.0,
                    call_ms: 0.0,
                    teardown_ms: 0.0,
                    total_ms: 0.0,
                    worker_id: "cas-cache".to_owned(),
                    lane: ResourceLane::Hermetic,
                    fast_path: true,
                    attempts: 0,
                    longrepr: Some(format!("CAS hit (saved {:.1}ms)", hit.duration_ms)),
                });
                continue;
            }
            key_by_base_nodeid.insert(rec.nodeid.clone(), rec);
        }
    } else {
        for rec in selected_key_records {
            *static_total_by_file
                .entry(rec.file_path.clone())
                .or_insert(0) += 1;
            key_by_base_nodeid.insert(rec.nodeid.clone(), rec);
        }
    }

    // Build dynamic base-nodeid inventory per file from persisted traces so mixed files with
    // inherited/generated items NEVER get skipped as "100% cached" on Run 2!
    let mut dynamic_bases_by_file: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for tr in dynamic_idx.by_nodeid.values() {
        let f = normalize_rel_path(&tr.file_path);
        dynamic_bases_by_file
            .entry(f)
            .or_default()
            .insert(base_nodeid(&tr.nodeid));
    }

    // Decide which selected files STILL need pytest execution:
    // A file may only be skipped completely if:
    //   (a) `--cache` is enabled, AND
    //   (b) it has >= 1 static AST test node AND 100% of its static AST test nodes hit CAS, AND
    //   (c) its source has no custom subclassed `Test*` classes or dynamic test generators, AND
    //   (d) every dynamically observed base nodeid for this file (from prior runs) is in CAS hits!
    let mut files_to_run: Vec<String> = Vec::new();
    for file in &selected_files {
        let static_total = static_total_by_file.get(file).copied().unwrap_or(0);
        let static_cached = static_cached_by_file.get(file).copied().unwrap_or(0);
        let all_static_cached = opts.cache
            && !run_cfg.collect_only
            && static_total > 0
            && static_cached == static_total;

        let all_target_selectors_cached = resolved_targets
            .explicit_nodeids_by_file
            .get(file)
            .is_none_or(|sels| {
                sels.iter().all(|sel| {
                    !sel.contains('[')
                        && cached_base_nodeids
                            .iter()
                            .any(|nid| nodeid_matches_selector(nid, sel))
                })
            });
        let all_caller_selectors_cached = run_cfg
            .explicit_nodeids_by_file
            .as_ref()
            .and_then(|m| m.get(file))
            .is_none_or(|sels| {
                sels.iter().all(|sel| {
                    !sel.contains('[')
                        && cached_base_nodeids
                            .iter()
                            .any(|nid| nodeid_matches_selector(nid, sel))
                })
            });

        let may_have_non_static = tree
            .get(file)
            .and_then(|b| std::str::from_utf8(b).ok())
            .is_none_or(file_may_have_non_static_tests);

        let has_uncached_dynamic = dynamic_bases_by_file.get(file).is_some_and(|bases| {
            bases.iter().any(|b| {
                resolved_targets.matches_dynamic_base(file, b) && !cached_base_nodeids.contains(b)
            })
        });

        if all_static_cached
            && all_target_selectors_cached
            && all_caller_selectors_cached
            && !may_have_non_static
            && !has_uncached_dynamic
        {
            continue;
        }
        files_to_run.push(file.clone());
    }

    // 3b. Consult content-addressed verified empty-collection cache (`collection_empty_cache`)
    //     for filtered `--cache` runs (`-m` / `-k`) without coverage capture or `--collect-only`.
    //     Never skips a file with explicit nodeid selectors or partial `test_cache` exclusions,
    //     and always retains at least 1 probe file if every selected file would be skipped with
    //     zero cached test hits so pytest still validates `-m`/`-k` syntax, `--strict-markers`,
    //     and exact empty-collection exit codes.
    let has_selector = run_cfg
        .markers
        .as_deref()
        .is_some_and(|m| !m.trim().is_empty())
        || run_cfg
            .keyword
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty());
    let daemon_custom_cfg =
        opts.daemon && (run_cfg.config_file.is_some() || !run_cfg.extra_pytest_args.is_empty());
    let empty_cache_enabled = opts.cache
        && !run_cfg.collect_only
        && !run_cfg.coverage_enabled()
        && has_selector
        && !daemon_custom_cfg;

    let collection_env_fp_opt = if empty_cache_enabled {
        compute_collection_env_fingerprint(
            &project_root,
            &tree,
            &graph,
            effective_tier,
            &run_cfg,
            &selected_files,
            &collection_env_map,
        )
    } else {
        None
    };

    let mut empty_cached_deselected = 0usize;
    let mut skipped_empty_files: Vec<String> = Vec::new();
    if empty_cache_enabled
        && !bypass_cas_reads
        && let (Some(cas), Some(col_env)) = (cas_opt.as_mut(), collection_env_fp_opt.as_ref())
    {
        let empty_candidates: BTreeSet<String> = files_to_run
            .iter()
            .filter(|f| {
                static_cached_by_file.get(*f).copied().unwrap_or(0) == 0
                    && !exclude_by_file.contains_key(*f)
                    && !resolved_targets.explicit_nodeids_by_file.contains_key(*f)
                    && run_cfg
                        .explicit_nodeids_by_file
                        .as_ref()
                        .is_none_or(|m| !m.contains_key(*f))
                    && !is_session_wide_collection_candidate(f, &tree, &graph)
            })
            .cloned()
            .collect();

        if !empty_candidates.is_empty() {
            let file_keys =
                graph.compute_file_collection_keys(&empty_candidates, &collection_env_map);
            let lookup_keys: Vec<String> = file_keys
                .values()
                .filter(|r| r.cacheable)
                .map(|r| r.file_key.clone())
                .collect();
            let empty_hits = cas.lookup_empty_collection_hits(
                run_cfg.role,
                &graph.project_fingerprint,
                &col_env.fingerprint,
                &lookup_keys,
                true,
            )?;

            if !empty_hits.is_empty() {
                let mut remaining: Vec<String> = Vec::with_capacity(files_to_run.len());
                let mut skipped_empty: Vec<(String, usize)> = Vec::new();
                for file in files_to_run {
                    if let Some(rec) = file_keys.get(&file)
                        && rec.cacheable
                        && let Some(hit) = empty_hits.get(&rec.file_key)
                    {
                        empty_cached_deselected += hit.deselected;
                        skipped_empty.push((file, hit.deselected));
                        continue;
                    }
                    remaining.push(file);
                }
                if remaining.is_empty() && cached_records.is_empty() && !skipped_empty.is_empty() {
                    let (probe_file, probe_desel) = skipped_empty.remove(0);
                    empty_cached_deselected = empty_cached_deselected.saturating_sub(probe_desel);
                    remaining.push(probe_file);
                }
                skipped_empty_files = skipped_empty.into_iter().map(|(f, _)| f).collect();
                files_to_run = remaining;
            }
        }
    }

    let mut cached_count = cached_records.len();

    // 4. Execute ONLY files with uncached or potentially non-static tests (skipping workers
    //    completely when 100% of selected files are provably cached!).
    let mut report = if files_to_run.is_empty() {
        let mode_label = if opts.daemon {
            "warm-daemon+cas"
        } else {
            "cold+cas"
        };
        let mut rep = empty_report(
            mode_label,
            run_cfg.role,
            effective_tier,
            0,
            "all_cached",
            t_total.elapsed().as_millis() as u64,
            0,
        );
        rep.tests_selected = tests_selected;
        rep.tests_cached = cached_count;
        rep.tests_tainted = tests_tainted;
        rep.deselected = empty_cached_deselected;
        rep.tia_parse_ms = tia_parse_ms;
        rep.tia_graph_ms = tia_graph_ms;
        rep.results = cached_records;
        rep.results.sort_by(|a, b| a.nodeid.cmp(&b.nodeid));
        if run_cfg.ndjson {
            emit_ndjson_from_report(&rep, &project_root);
        }
        rep
    } else {
        let mut exec_cfg = run_cfg.clone();
        exec_cfg.targets = files_to_run
            .iter()
            .flat_map(
                |file| match resolved_targets.explicit_nodeids_by_file.get(file) {
                    Some(sels) if !sels.is_empty() => sels.clone(),
                    _ => vec![file.clone()],
                },
            )
            .collect();
        exec_cfg.tier = effective_tier;
        exec_cfg.explicit_nodeids_by_file = run_cfg.explicit_nodeids_by_file.as_ref().map(|map| {
            let run_set: BTreeSet<&str> = files_to_run.iter().map(String::as_str).collect();
            map.iter()
                .filter(|(k, _)| run_set.contains(k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        });
        // Automatically enable PEP 669 + PEP 578 + os.environ tracing when caching is active so
        // dynamic taints (subprocess.Popen/socket.connect), non-static nodeids, & env reads guard cache seeding!
        if opts.cache {
            exec_cfg.trace = true;
        }
        let emit_ndjson_after = exec_cfg.ndjson;
        let defer_ndjson = cached_count > 0 || !skipped_empty_files.is_empty();
        if defer_ndjson {
            exec_cfg.ndjson = false;
        }

        let exclude_arg = (!exclude_by_file.is_empty()).then_some(&exclude_by_file);
        let mut rep = if opts.daemon {
            execute_via_daemon_with_exclusions(&exec_cfg, exclude_arg).await?
        } else {
            supervisor::execute_cold_run_with_options(&exec_cfg, exclude_arg, opts.cache).await?
        };

        if rep.dynamic_plugin_registered
            && (!skipped_empty_files.is_empty()
                || !cached_records.is_empty()
                || exclude_arg.is_some())
        {
            // A module registered a non-conftest pytest plugin dynamically during collection
            // (e.g. computed `pytest_plugins`); re-execute all selected files without CAS
            // exclusions or empty skips so the runtime plugin cannot hide sibling failures.
            let fallback_files: Vec<String> = selected_files.iter().cloned().collect();
            exec_cfg.targets = fallback_files
                .iter()
                .flat_map(
                    |file| match resolved_targets.explicit_nodeids_by_file.get(file) {
                        Some(sels) if !sels.is_empty() => sels.clone(),
                        _ => vec![file.clone()],
                    },
                )
                .collect();
            exec_cfg.explicit_nodeids_by_file =
                run_cfg.explicit_nodeids_by_file.as_ref().map(|map| {
                    let run_set: BTreeSet<&str> =
                        fallback_files.iter().map(String::as_str).collect();
                    map.iter()
                        .filter(|(k, _)| run_set.contains(k.as_str()))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                });
            cached_records.clear();
            cached_count = 0;
            empty_cached_deselected = 0;
            let initial_rep = rep;
            let fallback_rep = if opts.daemon {
                execute_via_daemon_with_exclusions(&exec_cfg, None).await?
            } else {
                supervisor::execute_cold_run_with_options(&exec_cfg, None, opts.cache).await?
            };
            rep = merge_fallback_run_reports(initial_rep, fallback_rep, run_cfg.reruns);
            rep.dynamic_plugin_registered = true;
            if !run_cfg.collect_only {
                let ran_partial_subset = !run_cfg.targets.is_empty()
                    || run_cfg.markers.is_some()
                    || run_cfg.keyword.is_some()
                    || run_cfg.last_failed
                    || run_cfg.maxfail.is_some_and(|n| n > 0)
                    || run_cfg.explicit_nodeids_by_file.is_some();
                let mut lf_store =
                    LastFailedStore::load_existing(&layout.last_failed_path, &project_root);
                lf_store.update_from_results(&rep.results, ran_partial_subset);
                lf_store.save(&layout.last_failed_path);
            }
        }

        rep.tia_parse_ms = tia_parse_ms;
        rep.tia_graph_ms = tia_graph_ms;
        rep.tests_selected = tests_selected.max(rep.total_collected + cached_count);
        rep.tests_cached = cached_count;
        rep.tests_tainted = tests_tainted;
        rep.deselected += empty_cached_deselected;
        rep.tier = effective_tier;

        if !cached_records.is_empty() {
            rep.results.extend(cached_records);
            rep.results.sort_by(|a, b| a.nodeid.cmp(&b.nodeid));
        }

        if emit_ndjson_after && (opts.daemon || defer_ndjson) {
            emit_ndjson_from_report(&rep, &project_root);
        }

        rep
    };

    // 5. Seed ONLY verified all-passing, non-tainted base nodeid families and verified
    //    empty-collected files back into CasTestCache!
    let mut cache_seeded = 0usize;
    if let Some(ref mut cas) = cas_opt {
        let mut updated_graph_opt: Option<DependencyGraph> = None;
        let commit_sha = opts
            .commit_sha
            .clone()
            .unwrap_or_else(|| "working-tree".to_owned());

        if !report.results.is_empty() && !report.dynamic_plugin_registered {
            let mut dynamic_taint_by_base: BTreeSet<String> = BTreeSet::new();
            for tr in &report.traces {
                if !tr.taint_reasons.is_empty() {
                    dynamic_taint_by_base.insert(base_nodeid(&tr.nodeid));
                }
            }

            // If new traces discovered `env_vars_read` or `read_assets`, recompute keys using the
            // EXACT same `base_graph_cfg` (preserving `django_settings_module`!) so lookup and seed
            // `env_fingerprint`s always match 100%!
            if !report.traces.is_empty() {
                let new_trace_bundle = DynamicTraceFile {
                    schema_version: 1,
                    python_version: String::new(),
                    monitoring_backend: "pyrn-worker.sys.monitoring+audit+environ".to_owned(),
                    total_wall_ms: report.wall_ms as f64,
                    tests: report.traces.clone(),
                };
                dynamic_idx.merge(new_trace_bundle);

                let merged_list: Vec<DynamicTestTrace> =
                    dynamic_idx.by_nodeid.values().cloned().collect();
                let _ =
                    write_trace_file(&persisted_trace_path, &merged_list, report.wall_ms as f64);

                let (re_cfg, _) = base_graph_cfg.clone().effective_for_tier(effective_tier);
                let updated_graph = DependencyGraph::build(&tree, Some(&dynamic_idx), re_cfg);
                let updated_keys = updated_graph.compute_all_cache_keys(&env_map, effective_tier);
                for rec in updated_keys {
                    if key_by_base_nodeid.contains_key(&rec.nodeid) {
                        key_by_base_nodeid.insert(rec.nodeid.clone(), rec);
                    }
                }
                updated_graph_opt = Some(updated_graph);
            }

            // Aggregate executed outcomes per base nodeid (handling parametrized families soundly).
            let mut family_outcomes: BTreeMap<String, (usize, usize, f64)> = BTreeMap::new();
            for r in &report.results {
                if r.outcome == TestOutcome::Cached {
                    continue;
                }
                let base = base_nodeid(&r.nodeid);
                let entry = family_outcomes.entry(base).or_insert((0, 0, 0.0));
                if r.outcome == TestOutcome::Passed {
                    entry.0 += 1;
                } else {
                    entry.1 += 1;
                }
                entry.2 += r.total_ms;
            }

            let eligible_families: Vec<(String, f64)> = family_outcomes
                .into_iter()
                .filter_map(|(base_nid, (passed_n, non_passed_n, dur_ms))| {
                    if passed_n == 0
                        || non_passed_n > 0
                        || dynamic_taint_by_base.contains(&base_nid)
                        || !key_by_base_nodeid.contains_key(&base_nid)
                    {
                        None
                    } else {
                        Some((base_nid, dur_ms))
                    }
                })
                .collect();

            if !eligible_families.is_empty() {
                let mut to_seed = Vec::new();
                let mut seeded_nodeids: BTreeSet<String> = BTreeSet::new();

                for (base_nid, dur_ms) in &eligible_families {
                    let Some(key_rec) = key_by_base_nodeid.get(base_nid) else {
                        continue;
                    };
                    if key_rec.safety.is_tainted() {
                        continue;
                    }
                    seeded_nodeids.insert(base_nid.clone());
                    to_seed.push(CachedTestEntry {
                        cache_key: key_rec.cache_key.clone(),
                        role: run_cfg.role,
                        project_fp: graph.project_fingerprint.clone(),
                        env_fingerprint: cas_env_fp.clone(),
                        nodeid: base_nid.clone(),
                        outcome: "passed".to_owned(),
                        duration_ms: *dur_ms,
                        commit_sha: commit_sha.clone(),
                        witness_128b: "pass".to_owned(),
                        confidence_tier: effective_tier.as_str().to_owned(),
                        created_at_epoch_s: 0,
                        hit_count: 0,
                    });
                }

                // Monotonic cross-tier dual-seeding: a verified passing run at a stronger confidence
                // tier (`FullVerified` > `TransitiveImpacted` > `StrictImpacted`) also seeds keys for
                // strictly weaker tiers so PR runs (`--tier strict --tia --cache`) get hits from
                // `main`-seeded `--tier full --cache` databases, while weaker runs never satisfy
                // stronger tiers.
                let lower_tiers = lower_tiers_to_dual_seed(effective_tier);
                if !lower_tiers.is_empty() {
                    let eligible_set: BTreeSet<&str> = eligible_families
                        .iter()
                        .map(|(nid, _)| nid.as_str())
                        .collect();
                    let current_graph = updated_graph_opt.as_ref().unwrap_or(&graph);
                    let dynamic_ref = (!dynamic_idx.is_empty()).then_some(&dynamic_idx);

                    for &lower_tier in lower_tiers {
                        let owned_graph;
                        let tier_graph: &DependencyGraph = if effective_tier
                            == ConfidenceTier::FullVerified
                            && lower_tier == ConfidenceTier::TransitiveImpacted
                        {
                            // Both `FullVerified` and `TransitiveImpacted` share the exact same
                            // `effective_for_tier` graph configuration (`StrictAllImports`, raw hash).
                            current_graph
                        } else {
                            let (lower_cfg, _) =
                                base_graph_cfg.clone().effective_for_tier(lower_tier);
                            owned_graph = DependencyGraph::build(&tree, dynamic_ref, lower_cfg);
                            &owned_graph
                        };

                        let tier_cas_env_fp = compute_cas_env_fingerprint(
                            &tier_graph.env_fingerprint,
                            run_cfg.markers.as_deref(),
                            run_cfg.keyword.as_deref(),
                        );
                        let tier_keys: BTreeMap<String, TestCacheKeyRecord> = tier_graph
                            .compute_all_cache_keys(&env_map, lower_tier)
                            .into_iter()
                            .filter(|rec| eligible_set.contains(rec.nodeid.as_str()))
                            .map(|rec| (rec.nodeid.clone(), rec))
                            .collect();

                        for (base_nid, dur_ms) in &eligible_families {
                            let Some(key_rec) = tier_keys.get(base_nid) else {
                                continue;
                            };
                            if key_rec.safety.is_tainted() {
                                continue;
                            }
                            seeded_nodeids.insert(base_nid.clone());
                            to_seed.push(CachedTestEntry {
                                cache_key: key_rec.cache_key.clone(),
                                role: run_cfg.role,
                                project_fp: tier_graph.project_fingerprint.clone(),
                                env_fingerprint: tier_cas_env_fp.clone(),
                                nodeid: base_nid.clone(),
                                outcome: "passed".to_owned(),
                                duration_ms: *dur_ms,
                                commit_sha: commit_sha.clone(),
                                witness_128b: "pass".to_owned(),
                                confidence_tier: lower_tier.as_str().to_owned(),
                                created_at_epoch_s: 0,
                                hit_count: 0,
                            });
                        }
                    }
                }

                if !to_seed.is_empty() {
                    cas.put_passing_batch(&to_seed)?;
                    cache_seeded = seeded_nodeids.len();
                }
            }
        }

        // 5b. Seed verified empty-collected files (with monotonic cross-tier dual-seeding)
        //     even when `report.results` is empty (e.g. a selector matching 0 tests in a unit).
        //     Only cold workers (`!opts.daemon`) spawned with this run's exact env/config/extra_args
        //     may certify new empty-collection entries.
        if empty_cache_enabled
            && !opts.daemon
            && !report.empty_collected_files.is_empty()
            && report.collection_errors.is_empty()
            && !report.dynamic_plugin_registered
            && report.crashed == 0
            && report.timed_out == 0
        {
            let allow_pure_static_reuse =
                !has_naming_config_override(&run_cfg, &collection_env_map);
            let executed_result_files: BTreeSet<String> = report
                .results
                .iter()
                .filter(|r| r.outcome != TestOutcome::Cached)
                .map(|r| normalize_rel_path(r.nodeid.split("::").next().unwrap_or(&r.nodeid)))
                .collect();

            let eligible_empty: Vec<&EmptyCollectedFile> = report
                .empty_collected_files
                .iter()
                .filter(|ecf| {
                    !executed_result_files.contains(&ecf.file_path)
                        && !exclude_by_file.contains_key(&ecf.file_path)
                        && !resolved_targets
                            .explicit_nodeids_by_file
                            .contains_key(&ecf.file_path)
                        && run_cfg
                            .explicit_nodeids_by_file
                            .as_ref()
                            .is_none_or(|m| !m.contains_key(&ecf.file_path))
                        && !is_session_wide_collection_candidate(&ecf.file_path, &tree, &graph)
                })
                .collect();

            if !eligible_empty.is_empty() {
                let current_graph = updated_graph_opt.as_ref().unwrap_or(&graph);
                let seed_col_env_opt = if updated_graph_opt.is_some() {
                    compute_collection_env_fingerprint(
                        &project_root,
                        &tree,
                        current_graph,
                        effective_tier,
                        &run_cfg,
                        &selected_files,
                        &collection_env_map,
                    )
                } else {
                    collection_env_fp_opt.clone()
                };

                if let Some(seed_col_env) = seed_col_env_opt {
                    let candidate_paths: BTreeSet<String> =
                        eligible_empty.iter().map(|e| e.file_path.clone()).collect();
                    let seed_keys = current_graph
                        .compute_file_collection_keys(&candidate_paths, &collection_env_map);

                    let mut empty_to_seed: Vec<CachedEmptyCollectionEntry> = Vec::new();
                    let mut sound_empty: Vec<&EmptyCollectedFile> = Vec::new();
                    for ecf in &eligible_empty {
                        let Some(key_rec) = seed_keys.get(&ecf.file_path) else {
                            continue;
                        };
                        if !key_rec.cacheable
                            || !collection_entry_is_sound(
                                ecf,
                                key_rec,
                                &seed_col_env,
                                &pyrn_cfg,
                                allow_pure_static_reuse,
                            )
                        {
                            continue;
                        }
                        sound_empty.push(*ecf);
                        empty_to_seed.push(CachedEmptyCollectionEntry {
                            role: run_cfg.role,
                            project_fp: current_graph.project_fingerprint.clone(),
                            env_fingerprint: seed_col_env.fingerprint.clone(),
                            file_key: key_rec.file_key.clone(),
                            file_path: ecf.file_path.clone(),
                            deselected: ecf.deselected,
                            commit_sha: commit_sha.clone(),
                            confidence_tier: effective_tier.as_str().to_owned(),
                            created_at_epoch_s: 0,
                            hit_count: 0,
                        });
                    }

                    let lower_tiers = lower_tiers_to_dual_seed(effective_tier);
                    if !sound_empty.is_empty() && !lower_tiers.is_empty() {
                        let sound_paths: BTreeSet<String> =
                            sound_empty.iter().map(|e| e.file_path.clone()).collect();
                        let dynamic_ref = (!dynamic_idx.is_empty()).then_some(&dynamic_idx);

                        for &lower_tier in lower_tiers {
                            let owned_graph;
                            let tier_graph: &DependencyGraph = if effective_tier
                                == ConfidenceTier::FullVerified
                                && lower_tier == ConfidenceTier::TransitiveImpacted
                            {
                                current_graph
                            } else {
                                let (lower_cfg, _) =
                                    base_graph_cfg.clone().effective_for_tier(lower_tier);
                                owned_graph = DependencyGraph::build(&tree, dynamic_ref, lower_cfg);
                                &owned_graph
                            };

                            let Some(lower_col_env) = compute_collection_env_fingerprint(
                                &project_root,
                                &tree,
                                tier_graph,
                                lower_tier,
                                &run_cfg,
                                &selected_files,
                                &collection_env_map,
                            ) else {
                                continue;
                            };
                            let lower_keys = tier_graph
                                .compute_file_collection_keys(&sound_paths, &collection_env_map);
                            for ecf in &sound_empty {
                                let Some(key_rec) = lower_keys.get(&ecf.file_path) else {
                                    continue;
                                };
                                if !key_rec.cacheable
                                    || !collection_entry_is_sound(
                                        ecf,
                                        key_rec,
                                        &lower_col_env,
                                        &pyrn_cfg,
                                        allow_pure_static_reuse,
                                    )
                                {
                                    continue;
                                }
                                empty_to_seed.push(CachedEmptyCollectionEntry {
                                    role: run_cfg.role,
                                    project_fp: tier_graph.project_fingerprint.clone(),
                                    env_fingerprint: lower_col_env.fingerprint.clone(),
                                    file_key: key_rec.file_key.clone(),
                                    file_path: ecf.file_path.clone(),
                                    deselected: ecf.deselected,
                                    commit_sha: commit_sha.clone(),
                                    confidence_tier: lower_tier.as_str().to_owned(),
                                    created_at_epoch_s: 0,
                                    hit_count: 0,
                                });
                            }
                        }
                    }

                    if !empty_to_seed.is_empty() {
                        cas.put_empty_collection_batch(&empty_to_seed)?;
                    }
                }
            }
        }
    }

    if let Some(ref trace_out) = opts.trace_out
        && !report.traces.is_empty()
    {
        write_trace_file(trace_out, &report.traces, report.wall_ms as f64)?;
    }

    report.wall_ms = t_total.elapsed().as_millis() as u64;

    Ok(UnifiedRunOutcome {
        report,
        impact: impact_opt,
        env_fingerprint: graph.env_fingerprint,
        cache_seeded,
        resource_budget,
    })
}

fn merge_fallback_run_reports(
    initial: RunReport,
    mut fallback: RunReport,
    reruns: u32,
) -> RunReport {
    let mut initial_by_nodeid: BTreeMap<String, TestRecord> = BTreeMap::new();
    for rec in initial.results {
        initial_by_nodeid.insert(rec.nodeid.clone(), rec);
    }

    let mut merged_by_nodeid: BTreeMap<String, TestRecord> = BTreeMap::new();
    for mut rec in fallback.results {
        if let Some(prev) = initial_by_nodeid.remove(&rec.nodeid) {
            if prev.outcome.is_failure() {
                if reruns == 0
                    || prev.outcome == TestOutcome::TimedOut
                    || prev.attempts > reruns
                    || !matches!(rec.outcome, TestOutcome::Passed | TestOutcome::Flaky)
                {
                    // Never discard an initial failure when reruns are disabled, timed out,
                    // exhausted, or when Pass 2 did not actually pass (e.g. Skipped/Xfailed).
                    merged_by_nodeid.insert(prev.nodeid.clone(), prev);
                    continue;
                }
                rec.outcome = TestOutcome::Flaky;
                rec.attempts = prev.attempts.saturating_add(rec.attempts.max(1));
            } else if prev.outcome == TestOutcome::Flaky && !rec.outcome.is_failure() {
                if matches!(rec.outcome, TestOutcome::Passed | TestOutcome::Flaky) {
                    rec.outcome = TestOutcome::Flaky;
                    rec.attempts = prev.attempts.saturating_add(rec.attempts.max(1));
                } else {
                    merged_by_nodeid.insert(prev.nodeid.clone(), prev);
                    continue;
                }
            }
        }
        merged_by_nodeid.insert(rec.nodeid.clone(), rec);
    }
    for (nid, prev) in initial_by_nodeid {
        merged_by_nodeid.insert(nid, prev);
    }

    let mut merged_errors = initial.collection_errors;
    for err in fallback.collection_errors {
        if !merged_errors.contains(&err) {
            merged_errors.push(err);
        }
    }

    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    let mut xfailed = 0usize;
    let mut xpassed = 0usize;
    let mut errors = 0usize;
    let mut timed_out = 0usize;
    let mut crashed = 0usize;
    let mut flaky = 0usize;
    let mut cached = 0usize;
    let mut fast_path_tests = 0usize;
    let mut full_pytest_tests = 0usize;

    let merged_results: Vec<TestRecord> = merged_by_nodeid.into_values().collect();
    for r in &merged_results {
        match r.outcome {
            TestOutcome::Passed => passed += 1,
            TestOutcome::Failed => failed += 1,
            TestOutcome::Skipped => skipped += 1,
            TestOutcome::Xfailed => xfailed += 1,
            TestOutcome::Xpassed => xpassed += 1,
            TestOutcome::Error => errors += 1,
            TestOutcome::TimedOut => timed_out += 1,
            TestOutcome::Crashed => crashed += 1,
            TestOutcome::Flaky => flaky += 1,
            TestOutcome::Cached => cached += 1,
        }
        if r.fast_path {
            fast_path_tests += 1;
        } else {
            full_pytest_tests += 1;
        }
    }

    let verdict = compute_verdict(
        failed,
        errors,
        timed_out,
        crashed,
        flaky,
        !merged_errors.is_empty(),
    );
    fallback.exit_code = verdict.exit_code();
    fallback.verdict = verdict;
    fallback.collection_errors = merged_errors;
    fallback.total_collected = merged_results.len();
    fallback.tests_selected = merged_results.len();
    fallback.tests_cached = cached;
    fallback.passed = passed;
    fallback.failed = failed;
    fallback.skipped = skipped;
    fallback.xfailed = xfailed;
    fallback.xpassed = xpassed;
    fallback.errors = errors;
    fallback.timed_out = timed_out;
    fallback.crashed = crashed;
    fallback.flaky = flaky;
    fallback.fast_path_tests = fast_path_tests;
    fallback.full_pytest_tests = full_pytest_tests;
    fallback.results = merged_results;
    fallback.empty_collected_files.clear();
    fallback.traces.extend(initial.traces);
    fallback.wall_ms = fallback.wall_ms.saturating_add(initial.wall_ms);
    fallback.collect_total_ms += initial.collect_total_ms;
    fallback.db_setup_total_ms += initial.db_setup_total_ms;
    fallback.db_template_hits = fallback
        .db_template_hits
        .saturating_add(initial.db_template_hits);
    fallback.worker_restarts = fallback
        .worker_restarts
        .saturating_add(initial.worker_restarts);
    fallback
}

fn lower_tiers_to_dual_seed(effective_tier: ConfidenceTier) -> &'static [ConfidenceTier] {
    match effective_tier {
        ConfidenceTier::FullVerified => &[
            ConfidenceTier::TransitiveImpacted,
            ConfidenceTier::StrictImpacted,
        ],
        ConfidenceTier::TransitiveImpacted => &[ConfidenceTier::StrictImpacted],
        ConfidenceTier::StrictImpacted => &[],
    }
}

fn reverse_reachable_from_changes(
    graph: &DependencyGraph,
    changed_specs: &[ChangedFileSpec],
) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut queue = std::collections::VecDeque::new();
    for spec in changed_specs {
        let p = normalize_rel_path(&spec.path);
        if visited.insert(p.clone()) {
            queue.push_back(p);
        }
    }
    while let Some(cur) = queue.pop_front() {
        if let Some(dependents) = graph.reverse_deps.get(&cur) {
            for dep in dependents {
                if visited.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }
    visited
}

fn collect_normalized_env() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in std::env::vars() {
        #[cfg(windows)]
        {
            map.insert(k.to_ascii_uppercase(), v.clone());
        }
        map.insert(k, v);
    }
    map
}

fn normalize_env_map(src: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in src {
        #[cfg(windows)]
        {
            map.insert(k.to_ascii_uppercase(), v.clone());
        }
        map.insert(k.clone(), v.clone());
    }
    map
}

const KNOWN_PURE_TEST_BASE_CLASSES: &[&str] = &[
    "object",
    "TestCase",
    "SimpleTestCase",
    "TransactionTestCase",
    "LiveServerTestCase",
    "unittest.TestCase",
    "django.test.TestCase",
    "django.test.SimpleTestCase",
    "django.test.TransactionTestCase",
];

/// Conservative static check: returns `true` if a test file might collect tests not visible as
/// direct `def test_*` functions (inherited `unittest.TestCase` mixins, `pytest_generate_tests`,
/// `load_tests`, or custom collectors). When `true`, `--cache` will still collect the file and
/// exclude only verified CAS hits rather than skipping the file completely.
fn file_may_have_non_static_tests(source: &str) -> bool {
    if source.contains("pytest_generate_tests")
        || source.contains("pytest_pycollect_makeitem")
        || source.contains("def load_tests")
        || source.contains("TestSuite")
    {
        return true;
    }
    for line in source.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("class ")
            && let Some(open_paren) = rest.find('(')
        {
            let cls_name = rest[..open_paren].trim();
            if cls_name.starts_with("Test") {
                let after = &rest[open_paren + 1..];
                let bases_str = after.split(')').next().unwrap_or(after).trim();
                for base in bases_str.split(',') {
                    let b = base.trim();
                    if b.is_empty() {
                        continue;
                    }
                    if !KNOWN_PURE_TEST_BASE_CLASSES.contains(&b) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn compute_cas_env_fingerprint(
    base_env_fp: &str,
    markers: Option<&str>,
    keyword: Option<&str>,
) -> String {
    if markers.is_none() && keyword.is_none() {
        return base_env_fp.to_owned();
    }
    let mut h = blake3::Hasher::new();
    h.update(b"pyrn.cas-env.v1\0");
    h.update(base_env_fp.as_bytes());
    h.update(b"\0m=");
    if let Some(m) = markers {
        h.update(m.as_bytes());
    }
    h.update(b"\0k=");
    if let Some(k) = keyword {
        h.update(k.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

const PYTEST_CONFIG_FILENAMES: &[&str] = &[
    "pyproject.toml",
    "pytest.toml",
    ".pytest.toml",
    "pytest.ini",
    ".pytest.ini",
    "tox.ini",
    "setup.cfg",
];

const EXTRA_LOCKFILES: &[&str] = &[
    "poetry.lock",
    "pylock.toml",
    "pdm.lock",
    "Pipfile.lock",
    "requirements.txt",
    "requirements-dev.txt",
];

const COLLECTION_ENV_FP_KEYS: &[&str] = &[
    "PYTEST_ADDOPTS",
    "PYTEST_PLUGINS",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
    "PY_IGNORE_IMPORTMISMATCH",
    "PYTHONOPTIMIZE",
    "PYTHONHASHSEED",
    "PYTHONUTF8",
    "PYTHONNOUSERSITE",
    "PYTHONUSERBASE",
    "PYTHONSAFEPATH",
    "DJANGO_SETTINGS_MODULE",
    "DJANGO_CONFIGURATION",
    "FAIL_INVALID_TEMPLATE_VARS",
    "TZ",
    "LC_ALL",
    "LANG",
];

const MAX_PYTHONPATH_FILES: usize = 512;
const MAX_PYTHONPATH_BYTES: usize = 8 * 1024 * 1024;
const MAX_SITE_PACKAGES_DIRS: usize = 16;
const MAX_TOP_LEVEL_SITE_PY_HASH_BYTES: u64 = 64 * 1024;

#[derive(Clone, Debug)]
struct CollectionEnvFingerprint {
    fingerprint: String,
    covered_files: BTreeSet<String>,
    covered_env_keys: BTreeSet<String>,
}

fn env_lookup<'a>(env_map: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    #[cfg(windows)]
    {
        env_map
            .get(key)
            .or_else(|| env_map.get(&key.to_ascii_uppercase()))
            .map(String::as_str)
    }
    #[cfg(not(windows))]
    {
        env_map.get(key).map(String::as_str)
    }
}

fn env_key_in_set(set: &BTreeSet<String>, key: &str) -> bool {
    #[cfg(windows)]
    {
        set.contains(key) || set.iter().any(|k| k.eq_ignore_ascii_case(key))
    }
    #[cfg(not(windows))]
    {
        set.contains(key)
    }
}

fn env_key_matches_prefix(prefixes: &[String], key: &str) -> bool {
    #[cfg(windows)]
    {
        let upper = key.to_ascii_uppercase();
        prefixes
            .iter()
            .any(|p| key.starts_with(p) || upper.starts_with(&p.to_ascii_uppercase()))
    }
    #[cfg(not(windows))]
    {
        prefixes.iter().any(|p| key.starts_with(p))
    }
}

fn has_naming_config_override(run_cfg: &RunConfig, env_map: &BTreeMap<String, String>) -> bool {
    if run_cfg.config_file.is_some() {
        return true;
    }
    for arg in &run_cfg.extra_pytest_args {
        if arg == "-c"
            || arg == "--config-file"
            || arg.starts_with("--config-file=")
            || (arg.starts_with("-c") && arg.len() > 2 && !arg.starts_with("--"))
            || arg == "-o"
            || arg == "--override-ini"
            || arg.starts_with("--override-ini=")
            || (arg.starts_with("-o") && arg.len() > 2 && !arg.starts_with("--"))
        {
            return true;
        }
    }
    if let Some(addopts) = env_lookup(env_map, "PYTEST_ADDOPTS") {
        for tok in addopts.split_whitespace() {
            if tok == "-o"
                || tok == "--override-ini"
                || tok.starts_with("--override-ini=")
                || (tok.starts_with("-o") && tok.len() > 2 && !tok.starts_with("--"))
            {
                return true;
            }
        }
    }
    false
}

fn collection_entry_is_sound(
    ecf: &EmptyCollectedFile,
    key_rec: &FileCollectionKeyRecord,
    col_env: &CollectionEnvFingerprint,
    pyrn_cfg: &PyrnConfig,
    allow_pure_static_reuse: bool,
) -> bool {
    if !ecf.isolated_clean_worker
        && (!allow_pure_static_reuse || !key_rec.pure_static_collection_surface)
    {
        return false;
    }

    for ev in &ecf.collection_env_vars {
        let in_col_env = env_key_in_set(&col_env.covered_env_keys, ev);
        let in_file_key = env_key_in_set(&key_rec.hashed_env_keys, ev);
        let in_allowlist = env_key_matches_prefix(&pyrn_cfg.env_allowlist_prefixes, ev);
        if !in_col_env && !in_file_key && !in_allowlist {
            return false;
        }
    }

    for asset in &ecf.collection_read_assets {
        let norm = normalize_rel_path(asset);
        let in_file = key_rec.closure_files.contains(&norm);
        let in_col = col_env.covered_files.contains(&norm);
        if !in_file && !in_col {
            return false;
        }
    }

    for py in &ecf.collection_py_files {
        let norm = normalize_rel_path(py);
        let is_self = norm == ecf.file_path;
        let in_file = key_rec.closure_files.contains(&norm);
        let in_col = col_env.covered_files.contains(&norm);
        if !is_self && !in_file && !in_col {
            return false;
        }
    }

    true
}

fn parse_extra_pytest_config_files(extra_args: &[String]) -> Option<(Vec<PathBuf>, Vec<String>)> {
    let mut configs = Vec::new();
    let mut plugins = Vec::new();
    let mut i = 0usize;
    while i < extra_args.len() {
        let arg = &extra_args[i];
        if arg == "--rootdir"
            || arg.starts_with("--rootdir=")
            || arg == "--confcutdir"
            || arg.starts_with("--confcutdir=")
        {
            return None;
        }
        if arg == "-c" || arg == "--config-file" {
            let next = extra_args.get(i + 1)?;
            configs.push(PathBuf::from(next));
            i += 2;
            continue;
        }
        if arg == "-p" {
            let next = extra_args.get(i + 1)?;
            if !next.starts_with("no:") {
                plugins.push(next.clone());
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg
            .strip_prefix("--config-file=")
            .or_else(|| arg.strip_prefix("-c="))
        {
            configs.push(PathBuf::from(val));
        } else if arg.starts_with("-c") && arg.len() > 2 && !arg.starts_with("--") {
            configs.push(PathBuf::from(&arg[2..]));
        } else if let Some(val) = arg.strip_prefix("-p=") {
            if !val.starts_with("no:") {
                plugins.push(val.to_owned());
            }
        } else if arg.starts_with("-p") && arg.len() > 2 && !arg.starts_with("--") {
            let val = &arg[2..];
            if !val.starts_with("no:") {
                plugins.push(val.to_owned());
            }
        }
        i += 1;
    }
    Some((configs, plugins))
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn is_pytest_config_filename(name: &str) -> bool {
    PYTEST_CONFIG_FILENAMES.contains(&name)
}

fn resolve_in_repo_plugin_module(
    mod_name: &str,
    raw_hashes: &BTreeMap<String, String>,
) -> Option<String> {
    let rel_base = mod_name.trim().replace('.', "/");
    if rel_base.is_empty() {
        return None;
    }
    [
        format!("{rel_base}.py"),
        format!("{rel_base}/__init__.py"),
        format!("src/{rel_base}.py"),
        format!("src/{rel_base}/__init__.py"),
    ]
    .into_iter()
    .find(|cand| raw_hashes.contains_key(cand))
}

fn is_valid_numeric_hash_seed(raw: &str) -> bool {
    !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) && raw.parse::<u32>().is_ok()
}

fn pytest_addopts_is_cache_safe(raw: &str) -> bool {
    if raw.trim().is_empty() {
        return true;
    }
    if raw.contains('"') || raw.contains('\'') || raw.contains('\\') {
        return false;
    }
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "-c"
            || tok == "--config-file"
            || tok.starts_with("--config-file=")
            || tok.starts_with("-c=")
            || (tok.starts_with("-c") && tok.len() > 2 && !tok.starts_with("--"))
            || tok == "--rootdir"
            || tok.starts_with("--rootdir=")
            || tok == "--confcutdir"
            || tok.starts_with("--confcutdir=")
        {
            return false;
        }
        if tok == "-p" {
            let Some(next) = tokens.get(i + 1) else {
                return false;
            };
            if !next.starts_with("no:") {
                return false;
            }
            i += 2;
            continue;
        }
        if let Some(val) = tok.strip_prefix("-p=") {
            if !val.starts_with("no:") {
                return false;
            }
        } else if tok.starts_with("-p")
            && tok.len() > 2
            && !tok.starts_with("--")
            && !tok[2..].starts_with("no:")
        {
            return false;
        }
        i += 1;
    }
    true
}

fn hash_closure_into_collection_env(
    file: &str,
    graph: &DependencyGraph,
    env_map: &BTreeMap<String, String>,
    hasher: &mut blake3::Hasher,
    covered_files: &mut BTreeSet<String>,
    covered_env_keys: &mut BTreeSet<String>,
    fail_on_parse_fallback: bool,
) -> Option<()> {
    let closure = graph.transitive_deps_detailed(file, false);
    let mut env_keys: BTreeSet<&str> = BTreeSet::new();
    for dep in closure.keys() {
        covered_files.insert(dep.clone());
        let h = graph
            .raw_hashes
            .get(dep)
            .map(String::as_str)
            .unwrap_or("MISSING");
        hasher.update(b"DEP:");
        hasher.update(dep.as_bytes());
        hasher.update(b"=");
        hasher.update(h.as_bytes());
        hasher.update(b"\n");
        if let Some(parsed) = graph.py_files.get(dep) {
            if fail_on_parse_fallback && parsed.parse_fallback {
                return None;
            }
            for ev in &parsed.env_vars_read {
                env_keys.insert(ev.as_str());
            }
        }
    }
    for ev in env_keys {
        covered_env_keys.insert(ev.to_owned());
        hasher.update(b"ENV:");
        hasher.update(ev.as_bytes());
        hasher.update(b"=");
        if let Some(v) = env_lookup(env_map, ev) {
            hasher.update(b"SET:");
            hasher.update(v.as_bytes());
        } else {
            hasher.update(b"UNSET");
        }
        hasher.update(b"\n");
    }
    Some(())
}

fn hash_module_and_plugins_into_collection_env(
    root_file: &str,
    graph: &DependencyGraph,
    env_map: &BTreeMap<String, String>,
    hasher: &mut blake3::Hasher,
    covered_files: &mut BTreeSet<String>,
    covered_env_keys: &mut BTreeSet<String>,
    fail_on_parse_fallback: bool,
) -> Option<()> {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    visited.insert(root_file.to_owned());
    queue.push_back(root_file.to_owned());

    while let Some(cur) = queue.pop_front() {
        hash_closure_into_collection_env(
            &cur,
            graph,
            env_map,
            hasher,
            covered_files,
            covered_env_keys,
            fail_on_parse_fallback,
        )?;
        if let Some(parsed) = graph.py_files.get(&cur) {
            for plugin_mod in &parsed.pytest_plugins {
                if let Some(resolved) = resolve_in_repo_plugin_module(plugin_mod, &graph.raw_hashes)
                    && visited.insert(resolved.clone())
                {
                    queue.push_back(resolved);
                }
            }
        }
    }
    Some(())
}

fn is_session_wide_collection_candidate(
    file: &str,
    tree: &InMemoryTree,
    graph: &DependencyGraph,
) -> bool {
    let Some(parsed) = graph.py_files.get(file) else {
        return true;
    };
    if parsed.parse_fallback
        || !parsed.pytest_plugins.is_empty()
        || parsed.imports.iter().any(|imp| imp.is_wildcard)
    {
        return true;
    }
    let Some(raw) = tree.get(file) else {
        return true;
    };
    contains_subslice(raw, b"pytest_plugins")
        || contains_subslice(raw, b"def pytest_")
        || contains_subslice(raw, b"pytest_generate_tests")
        || contains_subslice(raw, b"hookimpl")
        || contains_subslice(raw, b"pluginmanager")
}

fn collect_pythonpath_dir_files(
    base_dir: &Path,
    cur_dir: &Path,
    visited_dirs: &mut BTreeSet<PathBuf>,
    out: &mut Vec<(String, PathBuf)>,
    file_count: &mut usize,
) -> Option<()> {
    let canon = fs::canonicalize(cur_dir).ok()?;
    if !visited_dirs.insert(canon) {
        return None;
    }
    let entries = fs::read_dir(cur_dir).ok()?;
    for entry_res in entries {
        let entry = entry_res.ok()?;
        let path = entry.path();
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        let meta = fs::metadata(&path).ok()?;
        if meta.is_dir() {
            if matches!(
                name.as_ref(),
                "__pycache__"
                    | ".git"
                    | ".venv"
                    | "node_modules"
                    | "target"
                    | ".mypy_cache"
                    | ".ruff_cache"
                    | ".pytest_cache"
            ) {
                continue;
            }
            collect_pythonpath_dir_files(base_dir, &path, visited_dirs, out, file_count)?;
        } else if meta.is_file() {
            let relevant = name.ends_with(".py")
                || name.ends_with(".pth")
                || name.as_ref() == "entry_points.txt";
            if !relevant {
                continue;
            }
            *file_count += 1;
            if *file_count > MAX_PYTHONPATH_FILES {
                return None;
            }
            let rel = path.strip_prefix(base_dir).ok()?;
            let rel_posix = normalize_rel_path(&rel.to_string_lossy());
            out.push((rel_posix, path));
        }
    }
    Some(())
}

fn hash_pythonpath_entries(
    project_root: &Path,
    raw_pythonpath: &str,
    hasher: &mut blake3::Hasher,
) -> Option<()> {
    let mut total_files = 0usize;
    let mut total_bytes = 0usize;

    for (entry_idx, entry) in std::env::split_paths(raw_pythonpath).enumerate() {
        let resolved = if entry.as_os_str().is_empty() {
            project_root.to_path_buf()
        } else if entry.is_absolute() {
            entry
        } else {
            project_root.join(entry)
        };

        if !resolved.exists() && fs::symlink_metadata(&resolved).is_err() {
            hasher.update(format!("PP:{entry_idx}:MISSING\n").as_bytes());
            continue;
        }

        let canon = clean_canonical_path(fs::canonicalize(&resolved).ok()?);
        if canon == project_root {
            hasher.update(format!("PP:{entry_idx}:PROJECT_ROOT\n").as_bytes());
            continue;
        }

        let meta = fs::metadata(&canon).ok()?;
        if meta.is_file() {
            total_files += 1;
            if total_files > MAX_PYTHONPATH_FILES {
                return None;
            }
            let bytes = fs::read(&canon).ok()?;
            total_bytes = total_bytes.checked_add(bytes.len())?;
            if total_bytes > MAX_PYTHONPATH_BYTES {
                return None;
            }
            let fname = canon
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let digest = blake3::hash(&bytes).to_hex().to_string();
            hasher.update(format!("PP:{entry_idx}:FILE:{fname}={digest}\n").as_bytes());
        } else if meta.is_dir() {
            let mut visited_dirs = BTreeSet::new();
            let mut files = Vec::new();
            collect_pythonpath_dir_files(
                &canon,
                &canon,
                &mut visited_dirs,
                &mut files,
                &mut total_files,
            )?;
            files.sort_by(|a, b| a.0.cmp(&b.0));
            hasher.update(format!("PP:{entry_idx}:DIR:{}\n", files.len()).as_bytes());
            for (rel_posix, path) in files {
                let bytes = fs::read(&path).ok()?;
                total_bytes = total_bytes.checked_add(bytes.len())?;
                if total_bytes > MAX_PYTHONPATH_BYTES {
                    return None;
                }
                let digest = blake3::hash(&bytes).to_hex().to_string();
                hasher.update(format!("PP:{entry_idx}:{rel_posix}={digest}\n").as_bytes());
            }
        } else {
            return None;
        }
    }
    Some(())
}

fn replace_root_prefix_portable(haystack: &str, needle: &str, placeholder: &str) -> String {
    if needle.is_empty() {
        return haystack.to_owned();
    }
    #[cfg(windows)]
    {
        let h_lower = haystack.to_ascii_lowercase();
        let n_lower = needle.to_ascii_lowercase();
        if !h_lower.contains(&n_lower) {
            return haystack.to_owned();
        }
        let mut out = String::with_capacity(haystack.len());
        let mut start = 0usize;
        while let Some(rel_pos) = h_lower[start..].find(&n_lower) {
            let pos = start + rel_pos;
            let end = pos + n_lower.len();
            if haystack.is_char_boundary(pos) && haystack.is_char_boundary(end) {
                out.push_str(&haystack[start..pos]);
                out.push_str(placeholder);
                start = end;
            } else {
                return haystack.replace(needle, placeholder);
            }
        }
        out.push_str(&haystack[start..]);
        out
    }
    #[cfg(not(windows))]
    {
        haystack.replace(needle, placeholder)
    }
}

fn normalize_portable_site_bytes(
    project_root: &Path,
    venv_root: Option<&Path>,
    user_base: Option<&Path>,
    raw: &[u8],
) -> Vec<u8> {
    let mut text = String::from_utf8_lossy(raw).into_owned();
    let mut roots: Vec<(PathBuf, &'static str)> =
        vec![(project_root.to_path_buf(), "<PROJECT_ROOT>")];
    if let Ok(canon_proj) = fs::canonicalize(project_root) {
        let cleaned = clean_canonical_path(canon_proj);
        if cleaned != project_root {
            roots.push((cleaned, "<PROJECT_ROOT>"));
        }
    }
    if let Some(vr) = venv_root {
        roots.push((vr.to_path_buf(), "<VENV_ROOT>"));
        if let Ok(canon_vr) = fs::canonicalize(vr) {
            let cleaned = clean_canonical_path(canon_vr);
            if cleaned != vr {
                roots.push((cleaned, "<VENV_ROOT>"));
            }
        }
    }
    if let Some(ub) = user_base {
        roots.push((ub.to_path_buf(), "<USER_BASE>"));
        if let Ok(canon_ub) = fs::canonicalize(ub) {
            let cleaned = clean_canonical_path(canon_ub);
            if cleaned != ub {
                roots.push((cleaned, "<USER_BASE>"));
            }
        }
    }
    for (root, tag) in roots {
        let raw_s = root.to_string_lossy().into_owned();
        let trimmed = raw_s.trim_end_matches(['/', '\\']);
        if trimmed.is_empty() {
            continue;
        }
        let slash = trimmed.replace('\\', "/");
        let file_url = format!("file:///{}", slash.trim_start_matches('/'));
        let escaped = trimmed.replace('\\', "\\\\");
        for cand in [file_url.as_str(), escaped.as_str(), slash.as_str(), trimmed] {
            text = replace_root_prefix_portable(&text, cand, tag);
        }
    }
    text.into_bytes()
}

fn resolve_python_exe_path(
    project_root: &Path,
    raw_python_exe: &str,
    env_map: &BTreeMap<String, String>,
) -> Option<PathBuf> {
    let trimmed = raw_python_exe.trim();
    if trimmed.is_empty() {
        return None;
    }
    let raw = Path::new(trimmed);
    if raw.is_absolute() || trimmed.contains('/') || trimmed.contains('\\') {
        let cand = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            project_root.join(raw)
        };
        if cand.is_file() {
            return Some(cand);
        }
        #[cfg(windows)]
        if cand.extension().is_none() {
            let with_exe = cand.with_extension("exe");
            if with_exe.is_file() {
                return Some(with_exe);
            }
        }
        return None;
    }

    let path_os = env_lookup(env_map, "PATH")
        .map(std::ffi::OsString::from)
        .or_else(|| std::env::var_os("PATH"))?;

    #[cfg(windows)]
    let path_exts: Vec<String> = env_lookup(env_map, "PATHEXT")
        .unwrap_or(".COM;.EXE;.BAT;.CMD")
        .split(';')
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_owned())
        .collect();

    for dir in std::env::split_paths(&path_os) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        #[cfg(windows)]
        {
            if raw.extension().is_some() {
                let exact = dir.join(raw);
                if exact.is_file() {
                    return Some(exact);
                }
            }
            for ext in &path_exts {
                let cand = dir.join(format!("{trimmed}{ext}"));
                if cand.is_file() {
                    return Some(cand);
                }
            }
            let fallback = dir.join(raw);
            if fallback.is_file() {
                return Some(fallback);
            }
        }
        #[cfg(not(windows))]
        {
            let cand = dir.join(raw);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn detect_prefix_python_version_tag(prefix: &Path) -> Option<String> {
    let mut best: Option<String> = None;
    for lib_name in ["lib", "lib64"] {
        let lib_dir = prefix.join(lib_name);
        let Ok(rd) = fs::read_dir(&lib_dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let lower = name.to_ascii_lowercase();
            let is_ver_dir = (lower.starts_with("python")
                && lower.len() > 6
                && lower.as_bytes()[6].is_ascii_digit())
                || (lower.starts_with("pypy")
                    && lower.len() > 4
                    && lower.as_bytes()[4].is_ascii_digit());
            if is_ver_dir
                && entry.path().is_dir()
                && best.as_ref().is_none_or(|cur| {
                    lower.len() > cur.len() || (lower.len() == cur.len() && lower > *cur)
                })
            {
                best = Some(lower);
            }
        }
    }
    if best.is_some() {
        return best;
    }
    if let Ok(rd) = fs::read_dir(prefix) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let lower = name.to_ascii_lowercase();
            if let Some(stem) = lower.strip_suffix(".dll")
                && stem.starts_with("python3")
                && stem.len() > 7
                && stem[7..].bytes().all(|b| b.is_ascii_digit() || b == b't')
                && best.as_ref().is_none_or(|cur| stem.len() > cur.len())
            {
                best = Some(stem.to_owned());
            }
        }
    }
    best
}

fn collect_prefix_site_dirs(prefix: &Path, include_dist_packages: bool, out: &mut Vec<PathBuf>) {
    for rel in ["Lib/site-packages", "site-packages"] {
        let cand = prefix.join(rel);
        if cand.is_dir() {
            out.push(cand);
        }
    }
    if include_dist_packages {
        let cand = prefix.join("Lib/dist-packages");
        if cand.is_dir() {
            out.push(cand);
        }
    }
    for lib_name in ["lib", "lib64"] {
        let lib_dir = prefix.join(lib_name);
        let Ok(rd) = fs::read_dir(&lib_dir) else {
            continue;
        };
        let mut subdirs: Vec<(String, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let lower = name.to_ascii_lowercase();
                if lower.starts_with("python") || lower.starts_with("pypy") {
                    let p = e.path();
                    if p.is_dir() {
                        return Some((name, p));
                    }
                }
                None
            })
            .collect();
        subdirs.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, sub) in subdirs {
            let sp = sub.join("site-packages");
            if sp.is_dir() {
                out.push(sp);
            }
            if include_dist_packages {
                let dp = sub.join("dist-packages");
                if dp.is_dir() {
                    out.push(dp);
                }
            }
        }
    }
    if include_dist_packages && prefix == Path::new("/usr") {
        collect_prefix_site_dirs(Path::new("/usr/local"), true, out);
    }
}

fn collect_windows_python_user_subdirs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut subs: Vec<(String, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("python") || lower.starts_with("pypy") {
                let p = e.path();
                if p.is_dir() {
                    return Some((name, p));
                }
            }
            None
        })
        .collect();
    subs.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, sub) in subs {
        let sp = sub.join("site-packages");
        if sp.is_dir() {
            out.push(sp);
        }
    }
}

fn resolve_explicit_user_base(
    project_root: &Path,
    env_map: &BTreeMap<String, String>,
) -> Option<PathBuf> {
    let ub = env_lookup(env_map, "PYTHONUSERBASE")?;
    if ub.is_empty() {
        return None;
    }
    let raw = Path::new(ub);
    if raw.is_absolute() {
        Some(raw.to_path_buf())
    } else {
        Some(project_root.join(raw))
    }
}

fn collect_user_site_dirs(
    project_root: &Path,
    env_map: &BTreeMap<String, String>,
    out: &mut Vec<PathBuf>,
) {
    if let Some(base) = resolve_explicit_user_base(project_root, env_map) {
        // Covers POSIX (`{userbase}/lib/pythonX.Y/site-packages`, `lib64`) and macOS Framework
        // (`{userbase}/lib/python/site-packages`), plus Windows `nt_user`
        // (`{userbase}/PythonXY/site-packages`).
        collect_prefix_site_dirs(&base, false, out);
        collect_windows_python_user_subdirs(&base, out);
        collect_windows_python_user_subdirs(&base.join("Python"), out);
        return;
    }
    #[cfg(windows)]
    if let Some(appdata) = env_lookup(env_map, "APPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("APPDATA")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| {
            env_lookup(env_map, "USERPROFILE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
    {
        collect_windows_python_user_subdirs(&appdata.join("Python"), out);
    }
    #[cfg(not(windows))]
    if let Some(home) = env_lookup(env_map, "HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
    {
        collect_prefix_site_dirs(&home.join(".local"), false, out);
        let mac_fw_root = home.join("Library").join("Python");
        if let Ok(rd) = fs::read_dir(&mac_fw_root) {
            let mut vers: Vec<(String, PathBuf)> = rd
                .flatten()
                .filter_map(|e| {
                    let p = e.path();
                    p.is_dir()
                        .then(|| (e.file_name().to_string_lossy().into_owned(), p))
                })
                .collect();
            vers.sort_by(|a, b| a.0.cmp(&b.0));
            for (_, ver_dir) in vers {
                collect_prefix_site_dirs(&ver_dir, false, out);
            }
        }
    }
}

/// Hash portable interpreter identity (`OS`, `ARCH`, Python version / `pyvenv.cfg` flags) and
/// installed `site-packages` metadata (`*.dist-info` / `*.egg-info` names, `entry_points.txt`,
/// `direct_url.json`, `*.pth` / `*.egg-link`, and top-level `.py` modules) with zero subprocess
/// spawns and zero absolute paths. Fails closed (`None`) if `python_exe` or its `site-packages`
/// cannot be located.
fn hash_interpreter_and_site_packages(
    project_root: &Path,
    run_cfg: &RunConfig,
    env_map: &BTreeMap<String, String>,
    hasher: &mut blake3::Hasher,
) -> Option<()> {
    if env_lookup(env_map, "PYTHONHOME").is_some_and(|v| !v.is_empty()) {
        return None;
    }

    hasher.update(b"\0interp=");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b":");
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"\n");

    let resolved_exe = resolve_python_exe_path(project_root, &run_cfg.python_exe, env_map)?;
    let exe_dir = resolved_exe.parent()?;

    let pyvenv_hit: Option<(PathBuf, PathBuf)> = {
        let flat = exe_dir.join("pyvenv.cfg");
        if flat.is_file() {
            Some((exe_dir.to_path_buf(), flat))
        } else if let Some(parent) = exe_dir.parent() {
            let std_cfg = parent.join("pyvenv.cfg");
            if std_cfg.is_file() {
                Some((parent.to_path_buf(), std_cfg))
            } else {
                None
            }
        } else {
            None
        }
    };

    let mut raw_site_dirs: Vec<PathBuf> = Vec::new();
    let venv_root_opt: Option<PathBuf>;
    let allow_user_site: bool;

    if let Some((venv_root, cfg_path)) = pyvenv_hit {
        let cfg_text = fs::read_to_string(&cfg_path).ok()?;
        let mut include_system = false;
        let mut portable_kv: BTreeMap<String, String> = BTreeMap::new();
        let mut home_dir: Option<PathBuf> = None;

        for line in cfg_text.lines() {
            let Some((raw_k, raw_v)) = line.split_once('=') else {
                continue;
            };
            let k = raw_k.trim().to_ascii_lowercase();
            let v = raw_v.trim();
            match k.as_str() {
                "include-system-site-packages" => {
                    include_system =
                        matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes");
                }
                "version_info" | "version" | "implementation" => {
                    portable_kv.insert(k, v.to_owned());
                }
                "home" if !v.is_empty() => {
                    home_dir = Some(PathBuf::from(v));
                }
                _ => {}
            }
        }

        let ver_tag = portable_kv
            .get("version_info")
            .or_else(|| portable_kv.get("version"))
            .cloned()
            .or_else(|| detect_prefix_python_version_tag(&venv_root))
            .or_else(|| {
                home_dir.as_deref().and_then(|hd| {
                    detect_prefix_python_version_tag(hd)
                        .or_else(|| hd.parent().and_then(detect_prefix_python_version_tag))
                })
            })
            .or_else(|| {
                let canon = fs::canonicalize(&resolved_exe).ok()?;
                let cp = canon.parent()?;
                detect_prefix_python_version_tag(cp)
                    .or_else(|| cp.parent().and_then(detect_prefix_python_version_tag))
            })
            .or_else(|| {
                let len = fs::metadata(&resolved_exe).ok()?.len();
                Some(format!("bin_len:{len}"))
            })?;

        hasher.update(b"MODE:venv\n");
        hasher.update(format!("INC_SYS:{include_system}\nVER:{ver_tag}\n").as_bytes());
        for (k, v) in &portable_kv {
            hasher.update(format!("CFG:{k}={v}\n").as_bytes());
        }

        collect_prefix_site_dirs(&venv_root, include_system, &mut raw_site_dirs);
        if include_system {
            let mut sys_dirs = Vec::new();
            if let Some(ref hd) = home_dir {
                collect_prefix_site_dirs(hd, true, &mut sys_dirs);
                if let Some(hdp) = hd.parent() {
                    collect_prefix_site_dirs(hdp, true, &mut sys_dirs);
                }
            }
            if let Ok(canon) = fs::canonicalize(&resolved_exe) {
                let cleaned = clean_canonical_path(canon);
                if let Some(cp) = cleaned.parent() {
                    collect_prefix_site_dirs(cp, true, &mut sys_dirs);
                    if let Some(cpp) = cp.parent() {
                        collect_prefix_site_dirs(cpp, true, &mut sys_dirs);
                    }
                }
            }
            if sys_dirs.is_empty() {
                return None;
            }
            raw_site_dirs.extend(sys_dirs);
        }
        venv_root_opt = Some(venv_root);
        allow_user_site = include_system;
    } else {
        let canon_exe = clean_canonical_path(fs::canonicalize(&resolved_exe).ok()?);
        let c_dir = canon_exe.parent()?;
        collect_prefix_site_dirs(c_dir, true, &mut raw_site_dirs);
        if let Some(c_parent) = c_dir.parent() {
            collect_prefix_site_dirs(c_parent, true, &mut raw_site_dirs);
        }
        let ver_tag = detect_prefix_python_version_tag(c_dir)
            .or_else(|| c_dir.parent().and_then(detect_prefix_python_version_tag))
            .or_else(|| {
                let len = fs::metadata(&canon_exe).ok()?.len();
                let fname = canon_exe
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                Some(format!("{fname}:{len}"))
            })?;
        hasher.update(b"MODE:base\n");
        hasher.update(format!("VER:{ver_tag}\n").as_bytes());
        venv_root_opt = None;
        allow_user_site = true;
    }

    let explicit_user_base = resolve_explicit_user_base(project_root, env_map);
    if allow_user_site && env_lookup(env_map, "PYTHONNOUSERSITE").is_none_or(str::is_empty) {
        collect_user_site_dirs(project_root, env_map, &mut raw_site_dirs);
    }

    let proj_canon = fs::canonicalize(project_root)
        .map(clean_canonical_path)
        .unwrap_or_else(|_| project_root.to_path_buf());

    let mut seen_site_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut site_queue: Vec<PathBuf> = Vec::new();
    for dir in raw_site_dirs {
        if let Ok(canon) = fs::canonicalize(&dir) {
            let cleaned = clean_canonical_path(canon);
            if seen_site_dirs.insert(cleaned.clone()) {
                site_queue.push(cleaned);
            }
        }
    }

    if site_queue.is_empty() {
        return None;
    }

    let mut sp_idx = 0usize;
    while sp_idx < site_queue.len() {
        if site_queue.len() > MAX_SITE_PACKAGES_DIRS {
            return None;
        }
        let sp_dir = site_queue[sp_idx].clone();
        hasher.update(format!("SP:{sp_idx}\n").as_bytes());

        let rd = fs::read_dir(&sp_dir).ok()?;
        let mut entries: Vec<(String, PathBuf, fs::Metadata)> = Vec::new();
        for entry_res in rd {
            let entry = entry_res.ok()?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "__pycache__" {
                continue;
            }
            let path = entry.path();
            let ft = entry.file_type().ok()?;
            let meta = if ft.is_symlink() {
                let Ok(m) = fs::metadata(&path) else {
                    hasher.update(format!("BROKEN_LINK:{name}\n").as_bytes());
                    continue;
                };
                m
            } else {
                entry.metadata().ok()?
            };
            entries.push((name, path, meta));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path, meta) in entries {
            if meta.is_dir() && (name.ends_with(".dist-info") || name.ends_with(".egg-info")) {
                hasher.update(format!("DIST:{name}\n").as_bytes());
                let ep = path.join("entry_points.txt");
                if ep.is_file() {
                    let ep_bytes = fs::read(&ep).ok()?;
                    let ep_dig = blake3::hash(&ep_bytes).to_hex().to_string();
                    hasher.update(format!("EP:{ep_dig}\n").as_bytes());
                }
                let durl = path.join("direct_url.json");
                if durl.is_file() {
                    let durl_bytes = fs::read(&durl).ok()?;
                    let norm = normalize_portable_site_bytes(
                        project_root,
                        venv_root_opt.as_deref(),
                        explicit_user_base.as_deref(),
                        &durl_bytes,
                    );
                    let durl_dig = blake3::hash(&norm).to_hex().to_string();
                    hasher.update(format!("DURL:{durl_dig}\n").as_bytes());
                }
            } else if meta.is_file()
                && (name.ends_with(".pth")
                    || name.ends_with(".egg-link")
                    || name.ends_with(".egg-info"))
            {
                let raw_bytes = fs::read(&path).ok()?;
                let norm = normalize_portable_site_bytes(
                    project_root,
                    venv_root_opt.as_deref(),
                    explicit_user_base.as_deref(),
                    &raw_bytes,
                );
                let dig = blake3::hash(&norm).to_hex().to_string();
                hasher.update(format!("PTH:{name}={dig}\n").as_bytes());

                if name.ends_with(".pth") || name.ends_with(".egg-link") {
                    let text = String::from_utf8_lossy(&raw_bytes);
                    for line in text.lines() {
                        let trimmed = line.trim();
                        if trimmed.is_empty()
                            || trimmed.starts_with('#')
                            || trimmed.starts_with("import ")
                            || trimmed.starts_with("import\t")
                        {
                            continue;
                        }
                        let cand = Path::new(trimmed);
                        let linked = if cand.is_absolute() {
                            cand.to_path_buf()
                        } else {
                            sp_dir.join(cand)
                        };
                        if let Ok(canon_linked) = fs::canonicalize(&linked) {
                            let cleaned = clean_canonical_path(canon_linked);
                            if cleaned.is_dir()
                                && !cleaned.starts_with(&proj_canon)
                                && seen_site_dirs.insert(cleaned.clone())
                            {
                                site_queue.push(cleaned);
                            }
                        }
                    }
                }
            } else if meta.is_file()
                && (name.ends_with(".py")
                    || name.ends_with(".pyd")
                    || name.ends_with(".so")
                    || name.ends_with(".dylib"))
            {
                if name.ends_with(".py") && meta.len() <= MAX_TOP_LEVEL_SITE_PY_HASH_BYTES {
                    let raw_bytes = fs::read(&path).ok()?;
                    let norm = normalize_portable_site_bytes(
                        project_root,
                        venv_root_opt.as_deref(),
                        explicit_user_base.as_deref(),
                        &raw_bytes,
                    );
                    let dig = blake3::hash(&norm).to_hex().to_string();
                    hasher.update(format!("PY:{name}={dig}\n").as_bytes());
                } else {
                    hasher.update(format!("EXT:{name}:{}\n", meta.len()).as_bytes());
                }
            }
        }
        sp_idx += 1;
    }

    Some(())
}

/// Compute a portable (zero absolute paths!) collection environment fingerprint for
/// `collection_empty_cache`. Returns `None` (fail-closed, disabling empty-collection caching)
/// if explicit config files or bounded `PYTHONPATH` entries cannot be read safely or if
/// `--rootdir`/`--confcutdir` is overridden via `extra_pytest_args`.
fn compute_collection_env_fingerprint(
    project_root: &Path,
    tree: &InMemoryTree,
    graph: &DependencyGraph,
    tier: ConfidenceTier,
    run_cfg: &RunConfig,
    selected_files: &BTreeSet<String>,
    env_map: &BTreeMap<String, String>,
) -> Option<CollectionEnvFingerprint> {
    let mut h = blake3::Hasher::new();
    let mut covered_files: BTreeSet<String> = BTreeSet::new();
    let mut covered_env_keys: BTreeSet<String> = BTreeSet::new();

    h.update(b"pyrn.collection-env-fp.v2\0");
    h.update(graph.env_fingerprint.as_bytes());
    hash_interpreter_and_site_packages(project_root, run_cfg, env_map, &mut h)?;
    h.update(b"\0tier=");
    h.update(tier.as_str().as_bytes());

    h.update(b"\0m=");
    if let Some(ref m) = run_cfg.markers {
        h.update(b"1:");
        h.update(m.as_bytes());
    } else {
        h.update(b"0");
    }

    h.update(b"\0k=");
    if let Some(ref k) = run_cfg.keyword {
        h.update(b"1:");
        h.update(k.as_bytes());
    } else {
        h.update(b"0");
    }

    h.update(b"\0extra=");
    h.update(&(run_cfg.extra_pytest_args.len() as u32).to_le_bytes());
    for arg in &run_cfg.extra_pytest_args {
        h.update(arg.as_bytes());
        h.update(b"\0");
    }

    h.update(b"\0pure_hooks=");
    let mut pure_hooks: Vec<&str> = graph
        .config
        .project
        .pure_collection_hooks
        .iter()
        .map(String::as_str)
        .collect();
    pure_hooks.sort_unstable();
    pure_hooks.dedup();
    h.update(&(pure_hooks.len() as u32).to_le_bytes());
    for hook in pure_hooks {
        h.update(hook.as_bytes());
        h.update(b"\0");
    }

    // Explicit config files (`run_cfg.config_file` + any `-c` / `--config-file` in extra args)
    // and explicit `-p <plugin>` modules.
    let (mut explicit_configs, mut explicit_plugins) =
        parse_extra_pytest_config_files(&run_cfg.extra_pytest_args)?;
    if let Some(ref cfg_path) = run_cfg.config_file {
        explicit_configs.insert(0, cfg_path.clone());
    }
    h.update(b"\0cfg=");
    for cfg_path in explicit_configs {
        let resolved = if cfg_path.is_absolute() {
            cfg_path
        } else {
            project_root.join(cfg_path)
        };
        let bytes = fs::read(&resolved).ok()?;
        let label = match resolved.strip_prefix(project_root) {
            Ok(rel) => {
                let norm = normalize_rel_path(&rel.to_string_lossy());
                covered_files.insert(norm.clone());
                format!("rel:{norm}")
            }
            Err(_) => {
                let fname = resolved
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                format!("ext:{fname}")
            }
        };
        let digest = blake3::hash(&bytes).to_hex().to_string();
        h.update(label.as_bytes());
        h.update(b"=");
        h.update(digest.as_bytes());
        h.update(b"\n");
    }

    // Relevant pytest & Python environment variables (`PYTEST_ADDOPTS`, `PYTEST_PLUGINS`, etc.).
    h.update(b"\0pytest_env=");
    for &key in COLLECTION_ENV_FP_KEYS {
        covered_env_keys.insert(key.to_owned());
        h.update(key.as_bytes());
        h.update(b"=");
        if key == "PYTHONHASHSEED" {
            match env_lookup(env_map, key) {
                Some(v) => {
                    if !is_valid_numeric_hash_seed(v) {
                        return None;
                    }
                    h.update(b"SET:");
                    h.update(v.as_bytes());
                }
                None => {
                    // Cacheable workers receive deterministic `PYTHONHASHSEED=0` when unset.
                    h.update(b"SET:0");
                }
            }
        } else if let Some(v) = env_lookup(env_map, key) {
            if key == "PYTEST_ADDOPTS" && !pytest_addopts_is_cache_safe(v) {
                return None;
            }
            h.update(b"SET:");
            if key == "PYTHONUSERBASE" {
                let norm_ub = normalize_portable_site_bytes(project_root, None, None, v.as_bytes());
                h.update(&norm_ub);
            } else {
                h.update(v.as_bytes());
            }
            if key == "PYTEST_PLUGINS" {
                for mod_name in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    explicit_plugins.push(mod_name.to_owned());
                }
            }
        } else {
            h.update(b"UNSET");
        }
        h.update(b"\n");
    }

    h.update(b"\0explicit_plugins=");
    explicit_plugins.sort();
    explicit_plugins.dedup();
    for plugin_mod in &explicit_plugins {
        if let Some(resolved) = resolve_in_repo_plugin_module(plugin_mod, &graph.raw_hashes) {
            hash_module_and_plugins_into_collection_env(
                &resolved,
                graph,
                env_map,
                &mut h,
                &mut covered_files,
                &mut covered_env_keys,
                true,
            )?;
        }
    }

    // Bounded `PYTHONPATH` file contents (zero absolute paths).
    covered_env_keys.insert("PYTHONPATH".to_owned());
    h.update(b"\0pythonpath=");
    if let Some(pp) = env_lookup(env_map, "PYTHONPATH")
        && !pp.is_empty()
    {
        hash_pythonpath_entries(project_root, pp, &mut h)?;
    }

    // Additional repo dependency lockfiles + config files already in `graph.env_fingerprint`.
    for key_file in [
        "uv.lock",
        "pyproject.toml",
        ".python-version",
        "pytest.ini",
        ".pytest.ini",
        "tox.ini",
        "setup.cfg",
        ".pyrn.toml",
        "pyrn.toml",
        "tests/conftest.py",
    ] {
        if graph.raw_hashes.contains_key(key_file) {
            covered_files.insert(key_file.to_owned());
        }
    }
    h.update(b"\0locks=");
    for &lf in EXTRA_LOCKFILES {
        if let Some(hash) = graph.raw_hashes.get(lf) {
            covered_files.insert(lf.to_owned());
            h.update(lf.as_bytes());
            h.update(b"=");
            h.update(hash.as_bytes());
            h.update(b"\n");
        }
    }

    // All `conftest.py` files (with full transitive closures & resolved `pytest_plugins`) and all
    // pytest config files present in `tree`.
    h.update(b"\0tree_conftest_cfg=");
    let mut conftest_paths: Vec<&String> = Vec::new();
    for (rel, raw_hash) in &graph.raw_hashes {
        let base = rel.rsplit('/').next().unwrap_or(rel.as_str());
        if base == "conftest.py" || is_pytest_config_filename(base) {
            covered_files.insert(rel.clone());
            h.update(rel.as_bytes());
            h.update(b"=");
            h.update(raw_hash.as_bytes());
            h.update(b"\n");
            if base == "conftest.py" {
                conftest_paths.push(rel);
            }
        }
    }
    for cf in conftest_paths {
        hash_module_and_plugins_into_collection_env(
            cf,
            graph,
            env_map,
            &mut h,
            &mut covered_files,
            &mut covered_env_keys,
            true,
        )?;
    }

    // Unindexed / gitignored `conftest.py` and pytest config files on disk in `project_root`,
    // `tests/`, and ancestor directories of `selected_files`.
    let mut dirs_to_probe: BTreeSet<String> = BTreeSet::new();
    dirs_to_probe.insert(String::new());
    dirs_to_probe.insert("tests".to_owned());
    for f in selected_files {
        let mut cur = f.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if !dirs_to_probe.insert(parent.to_owned()) {
                break;
            }
            cur = parent;
        }
    }

    h.update(b"\0disk_unindexed=");
    let mut has_root_config = false;
    for rel_dir in &dirs_to_probe {
        let dir_path = if rel_dir.is_empty() {
            project_root.to_path_buf()
        } else {
            project_root.join(rel_dir)
        };
        if !dir_path.is_dir() {
            continue;
        }
        for &fname in std::iter::once(&"conftest.py").chain(PYTEST_CONFIG_FILENAMES.iter()) {
            let full = dir_path.join(fname);
            if full.symlink_metadata().is_err() {
                continue;
            }
            if rel_dir.is_empty() && is_pytest_config_filename(fname) {
                has_root_config = true;
            }
            let rel_posix = if rel_dir.is_empty() {
                fname.to_owned()
            } else {
                format!("{rel_dir}/{fname}")
            };
            if graph.raw_hashes.contains_key(&rel_posix) {
                continue;
            }
            if fname == "conftest.py" {
                // Fail closed when an unindexed/gitignored `conftest.py` exists on disk because
                // its transitive imports are not indexed in `graph`.
                return None;
            }
            let bytes = fs::read(&full).ok()?;
            covered_files.insert(rel_posix.clone());
            let digest = blake3::hash(&bytes).to_hex().to_string();
            h.update(rel_posix.as_bytes());
            h.update(b"=");
            h.update(digest.as_bytes());
            h.update(b"\n");
        }
    }

    // When `project_root` has no root pytest config file, hash any ancestor pytest config files
    // above `project_root` (portable depth + filename + content digest, zero absolute paths).
    if !has_root_config {
        h.update(b"\0upward_cfg=");
        let mut cur = project_root.parent();
        let mut depth = 1usize;
        while let Some(dir) = cur {
            for &fname in PYTEST_CONFIG_FILENAMES {
                let full = dir.join(fname);
                if full.symlink_metadata().is_ok() {
                    let bytes = fs::read(&full).ok()?;
                    let digest = blake3::hash(&bytes).to_hex().to_string();
                    h.update(format!("UP:{depth}:{fname}={digest}\n").as_bytes());
                }
            }
            cur = dir.parent();
            depth += 1;
        }
    }

    // Session-wide plugin/hook candidate guard across all repo test files + `selected_files`
    // (scanning the full repo test set rather than only TIA-selected files keeps `collection_env_fp`
    // invariant between `main` (`--tier full`) and PRs (`--tier strict --tia`) unless a plugin or
    // hook file is actually added/modified!).
    let mut candidate_pool: BTreeSet<&String> = BTreeSet::new();
    candidate_pool.extend(graph.tests_by_file.keys());
    candidate_pool.extend(selected_files.iter());

    h.update(b"\0session_candidates=");
    for f in candidate_pool {
        if !is_session_wide_collection_candidate(f, tree, graph) {
            continue;
        }
        covered_files.insert(f.clone());
        let raw_h = graph
            .raw_hashes
            .get(f)
            .map(String::as_str)
            .unwrap_or("MISSING");
        h.update(b"CAND:");
        h.update(f.as_bytes());
        h.update(b"=");
        h.update(raw_h.as_bytes());
        h.update(b"\n");
        hash_module_and_plugins_into_collection_env(
            f,
            graph,
            env_map,
            &mut h,
            &mut covered_files,
            &mut covered_env_keys,
            false,
        )?;
    }

    Some(CollectionEnvFingerprint {
        fingerprint: h.finalize().to_hex().to_string(),
        covered_files,
        covered_env_keys,
    })
}

fn write_trace_file(path: &Path, traces: &[DynamicTestTrace], total_wall_ms: f64) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let payload = DynamicTraceFile {
        schema_version: 1,
        python_version: "3.12".to_owned(),
        monitoring_backend: "pyrn-worker.sys.monitoring+audit+environ".to_owned(),
        total_wall_ms,
        tests: traces.to_vec(),
    };
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, serde_json::to_string_pretty(&payload)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod collection_env_fp_tests {
    use super::*;

    fn populate_synthetic_worktree(wt: &Path, home_hint: &str, prompt: &str) -> PathBuf {
        fs::create_dir_all(wt.join("src/pkg")).unwrap();
        fs::create_dir_all(wt.join("tests")).unwrap();
        fs::write(
            wt.join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
        )
        .unwrap();
        fs::write(wt.join("src/pkg/__init__.py"), "VAL = 1\n").unwrap();
        fs::write(
            wt.join("tests/test_sample.py"),
            "def test_ok():\n    assert True\n",
        )
        .unwrap();

        let venv = wt.join(".venv");
        let bin_dir = if cfg!(windows) {
            venv.join("Scripts")
        } else {
            venv.join("bin")
        };
        let sp_dir = if cfg!(windows) {
            venv.join("Lib/site-packages")
        } else {
            venv.join("lib/python3.12/site-packages")
        };
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&sp_dir).unwrap();

        let py_exe = if cfg!(windows) {
            bin_dir.join("python.exe")
        } else {
            bin_dir.join("python")
        };
        fs::write(&py_exe, b"synthetic-python-launcher").unwrap();
        fs::write(
            venv.join("pyvenv.cfg"),
            format!(
                "home = {home_hint}\nimplementation = CPython\nversion_info = 3.12.12\ninclude-system-site-packages = false\nprompt = {prompt}\n"
            ),
        )
        .unwrap();

        let pytest_dist = sp_dir.join("pytest-9.2.0.dist-info");
        fs::create_dir_all(&pytest_dist).unwrap();
        fs::write(
            pytest_dist.join("METADATA"),
            "Name: pytest\nVersion: 9.2.0\n",
        )
        .unwrap();

        let proj_dist = sp_dir.join("pkg-0.1.0.dist-info");
        fs::create_dir_all(&proj_dist).unwrap();
        let wt_slash = wt.to_string_lossy().replace('\\', "/");
        let file_url = format!("file:///{}", wt_slash.trim_start_matches('/'));
        fs::write(
            proj_dist.join("direct_url.json"),
            format!("{{\"dir_info\":{{\"editable\":true}},\"url\":\"{file_url}\"}}\n"),
        )
        .unwrap();
        fs::write(
            sp_dir.join("_editable_impl_pkg.pth"),
            format!("{}\n", wt.join("src").display()),
        )
        .unwrap();

        py_exe
    }

    #[test]
    fn collection_env_fp_is_worktree_portable_and_detects_plugins_and_missing_site_packages() {
        let wt1 = tempfile::tempdir().unwrap();
        let wt2 = tempfile::tempdir().unwrap();
        let py1 = populate_synthetic_worktree(wt1.path(), "/opt/toolchains/py312-a", "wt-alpha");
        let py2 = populate_synthetic_worktree(wt2.path(), "/srv/runners/py312-b", "wt-beta");

        let tree1 = InMemoryTree::load_from_fs(wt1.path()).unwrap();
        let graph1 = DependencyGraph::build(&tree1, None, GraphConfig::default());
        let tree2 = InMemoryTree::load_from_fs(wt2.path()).unwrap();
        let graph2 = DependencyGraph::build(&tree2, None, GraphConfig::default());

        let selected: BTreeSet<String> = ["tests/test_sample.py".to_owned()].into_iter().collect();
        let env_map = BTreeMap::new();

        let cfg1 = RunConfig {
            python_exe: py1.to_string_lossy().into_owned(),
            markers: Some("selected".to_owned()),
            ..RunConfig::default()
        };
        let cfg2 = RunConfig {
            python_exe: py2.to_string_lossy().into_owned(),
            markers: Some("selected".to_owned()),
            ..RunConfig::default()
        };

        let fp1 = compute_collection_env_fingerprint(
            wt1.path(),
            &tree1,
            &graph1,
            ConfidenceTier::default(),
            &cfg1,
            &selected,
            &env_map,
        )
        .expect("fp1 should succeed");
        let fp2 = compute_collection_env_fingerprint(
            wt2.path(),
            &tree2,
            &graph2,
            ConfidenceTier::default(),
            &cfg2,
            &selected,
            &env_map,
        )
        .expect("fp2 should succeed");

        assert_eq!(
            fp1.fingerprint, fp2.fingerprint,
            "collection_env_fp must remain zero-absolute-path portable across worktrees with editable .pth and direct_url.json"
        );

        // Adding a [pytest11] plugin to wt2's site-packages must change the fingerprint.
        let sp2 = if cfg!(windows) {
            wt2.path().join(".venv/Lib/site-packages")
        } else {
            wt2.path().join(".venv/lib/python3.12/site-packages")
        };
        let plugin_dist = sp2.join("autoselect-0.1.0.dist-info");
        fs::create_dir_all(&plugin_dist).unwrap();
        fs::write(
            plugin_dist.join("entry_points.txt"),
            "[pytest11]\nautoselect = autoselect_plugin\n",
        )
        .unwrap();
        let fp2_plugin = compute_collection_env_fingerprint(
            wt2.path(),
            &tree2,
            &graph2,
            ConfidenceTier::default(),
            &cfg2,
            &selected,
            &env_map,
        )
        .expect("fp2_plugin should succeed");
        assert_ne!(
            fp1.fingerprint, fp2_plugin.fingerprint,
            "adding a [pytest11] entry point must change collection_env_fp"
        );

        // Missing site-packages directory must fail closed (`None`).
        fs::remove_dir_all(&sp2).unwrap();
        let fp_missing_sp = compute_collection_env_fingerprint(
            wt2.path(),
            &tree2,
            &graph2,
            ConfidenceTier::default(),
            &cfg2,
            &selected,
            &env_map,
        );
        assert!(
            fp_missing_sp.is_none(),
            "missing site-packages must fail closed (return None)"
        );
    }

    #[test]
    fn collection_env_fp_includes_user_site_under_pythonsafepath_and_respects_pythonnousersite() {
        let wt = tempfile::tempdir().unwrap();
        let ub = tempfile::tempdir().unwrap();
        fs::create_dir_all(wt.path().join("tests")).unwrap();
        fs::write(
            wt.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
        )
        .unwrap();
        fs::write(
            wt.path().join("tests/test_sample.py"),
            "def test_ok():\n    assert True\n",
        )
        .unwrap();

        // Synthetic base interpreter (no pyvenv.cfg -> user-site enabled unless PYTHONNOUSERSITE).
        let base_py_root = wt.path().join(".base_py");
        let base_bin = base_py_root.join("bin");
        let base_sp = base_py_root.join("lib/python3.14/site-packages");
        fs::create_dir_all(&base_bin).unwrap();
        fs::create_dir_all(&base_sp).unwrap();
        let py_exe = if cfg!(windows) {
            base_bin.join("python.exe")
        } else {
            base_bin.join("python")
        };
        fs::write(&py_exe, b"synthetic-base-python").unwrap();
        let pytest_dist = base_sp.join("pytest-9.2.0.dist-info");
        fs::create_dir_all(&pytest_dist).unwrap();
        fs::write(pytest_dist.join("METADATA"), "Name: pytest\n").unwrap();

        let tree = InMemoryTree::load_from_fs(wt.path()).unwrap();
        let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
        let selected: BTreeSet<String> = ["tests/test_sample.py".to_owned()].into_iter().collect();
        let cfg = RunConfig {
            python_exe: py_exe.to_string_lossy().into_owned(),
            markers: Some("selected".to_owned()),
            ..RunConfig::default()
        };

        // Verify all three CPython user-site layouts (`posix_user`, `osx_framework_user`, `nt_user`)
        // invalidate `collection_env_fp` even when `PYTHONSAFEPATH=1` is set!
        for rel_sp in [
            "lib/python3.14/site-packages",
            "lib/python/site-packages",
            "Python314/site-packages",
        ] {
            let case_ub = ub.path().join(rel_sp.replace('/', "_"));
            fs::create_dir_all(&case_ub).unwrap();
            let mut env_safe = BTreeMap::new();
            env_safe.insert("PYTHONSAFEPATH".to_owned(), "1".to_owned());
            env_safe.insert(
                "PYTHONUSERBASE".to_owned(),
                case_ub.to_string_lossy().into_owned(),
            );
            let env_safe_norm = normalize_env_map(&env_safe);

            let fp_before = compute_collection_env_fingerprint(
                wt.path(),
                &tree,
                &graph,
                ConfidenceTier::default(),
                &cfg,
                &selected,
                &env_safe_norm,
            )
            .expect("fp_before");
            assert!(fp_before.covered_env_keys.contains("PYTHONUSERBASE"));

            let user_sp = case_ub.join(rel_sp);
            let dist = user_sp.join("user_plugin-0.1.0.dist-info");
            fs::create_dir_all(&dist).unwrap();
            fs::write(
                dist.join("entry_points.txt"),
                "[pytest11]\nuser_plugin = user_plugin_mod\n",
            )
            .unwrap();

            let fp_after = compute_collection_env_fingerprint(
                wt.path(),
                &tree,
                &graph,
                ConfidenceTier::default(),
                &cfg,
                &selected,
                &env_safe_norm,
            )
            .expect("fp_after");
            assert_ne!(
                fp_before.fingerprint, fp_after.fingerprint,
                "user-site layout {rel_sp} must change collection_env_fp under PYTHONSAFEPATH=1"
            );

            // Modifying the user-site plugin with `PYTHONNOUSERSITE=1` must NOT affect user-site scan.
            let mut env_nouser = env_safe.clone();
            env_nouser.insert("PYTHONNOUSERSITE".to_owned(), "1".to_owned());
            let env_nouser_norm = normalize_env_map(&env_nouser);
            let fp_nouser_1 = compute_collection_env_fingerprint(
                wt.path(),
                &tree,
                &graph,
                ConfidenceTier::default(),
                &cfg,
                &selected,
                &env_nouser_norm,
            )
            .expect("fp_nouser_1");
            fs::write(
                dist.join("entry_points.txt"),
                "[pytest11]\nuser_plugin = user_plugin_mod_v2\n",
            )
            .unwrap();
            let fp_nouser_2 = compute_collection_env_fingerprint(
                wt.path(),
                &tree,
                &graph,
                ConfidenceTier::default(),
                &cfg,
                &selected,
                &env_nouser_norm,
            )
            .expect("fp_nouser_2");
            assert_eq!(
                fp_nouser_1.fingerprint, fp_nouser_2.fingerprint,
                "PYTHONNOUSERSITE=1 must exclude user-site packages from fingerprinting"
            );
        }
    }
}
