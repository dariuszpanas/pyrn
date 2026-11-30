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
pub mod env_fp;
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
pub use env_fp::{
    InterpreterEnvFingerprint, compute_interpreter_env_fingerprint, resolve_python_exe_for_project,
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
    DaemonRequest, DaemonResponse, DynamicTestTrace, DynamicTraceFile, ExecVerdict,
    IgnoreFilterOptions, LastFailedNoFailures, MAX_CRASH_CAPSULE_BYTES, MAX_RECEIPT_BYTES,
    ResourceLane, RunMetrics, RunReport, SlotRole, StreamEvent, TestOutcome, TestRecord,
    WorkerCommand, WorkerEvent, WorkerStats,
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
use pyrn_core::cache::{CachedTestEntry, CasTestCache};
use pyrn_core::config::PyrnConfig;
use pyrn_core::dynamic::{DynamicTraceIndex, base_nodeid};
use pyrn_core::git_replay::git_changed_specs_against_base;
use pyrn_core::graph::{ChangedFileSpec, DependencyGraph, GraphConfig, ImpactResult};
use pyrn_core::key::TestCacheKeyRecord;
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
    let effective_interp_env = match env_override {
        Some(custom) => merge_env_override(&collect_normalized_env(), custom),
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

    // Include portable interpreter + site-packages + user-site metadata, marker/keyword
    // filters, explicit pytest config file contents, and extra pytest args in the CAS env
    // fingerprint so different virtualenvs/plugins/flags never collide. Fails closed (disables
    // CAS reads and seeding) when the interpreter environment or explicit config cannot be
    // fingerprinted soundly.
    let runtime_fp_opt = if opts.cache && !run_cfg.collect_only {
        let indexed_repo_py_files: BTreeSet<String> = tree
            .paths()
            .iter()
            .filter(|p| p.ends_with(".py"))
            .map(|p| normalize_rel_path(p))
            .collect();
        compute_runtime_env_fingerprint(
            &project_root,
            &run_cfg.python_exe,
            run_cfg.config_file.as_deref(),
            &run_cfg.extra_pytest_args,
            &effective_interp_env,
            Some(&indexed_repo_py_files),
        )
    } else {
        None
    };
    let cas_env_fp_opt = runtime_fp_opt.as_ref().map(|(_, runtime_fp)| {
        compute_cas_env_fingerprint(
            &graph.env_fingerprint,
            runtime_fp,
            run_cfg.markers.as_deref(),
            run_cfg.keyword.as_deref(),
        )
    });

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

    let mut cas_opt = if cas_env_fp_opt.is_some() {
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

    if let (Some(cas), Some(cas_env_fp)) = (cas_opt.as_mut(), cas_env_fp_opt.as_deref())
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
            cas_env_fp,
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

    let cached_count = cached_records.len();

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
        // On cold runs, pass the exact resolved absolute interpreter path that was fingerprinted
        // so execution and fingerprinting can never resolve different relative interpreters.
        if !opts.daemon
            && let Some((ref interp_fp, _)) = runtime_fp_opt
        {
            exec_cfg.python_exe = interp_fp.resolved_python_exe.to_string_lossy().into_owned();
        }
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
        if cas_opt.is_some() {
            exec_cfg.trace = true;
        }
        let emit_ndjson_after = exec_cfg.ndjson;
        if cached_count > 0 {
            exec_cfg.ndjson = false;
        }

        let exclude_arg = (!exclude_by_file.is_empty()).then_some(&exclude_by_file);
        let mut rep = if opts.daemon {
            execute_via_daemon_with_exclusions(&exec_cfg, exclude_arg).await?
        } else {
            execute_cold_run_with_exclusions(&exec_cfg, exclude_arg).await?
        };

        rep.tia_parse_ms = tia_parse_ms;
        rep.tia_graph_ms = tia_graph_ms;
        rep.tests_selected = tests_selected.max(rep.total_collected + cached_count);
        rep.tests_cached = cached_count;
        rep.tests_tainted = tests_tainted;
        rep.tier = effective_tier;

        if !cached_records.is_empty() {
            rep.results.extend(cached_records);
            rep.results.sort_by(|a, b| a.nodeid.cmp(&b.nodeid));
        }

        if emit_ndjson_after && (opts.daemon || cached_count > 0) {
            emit_ndjson_from_report(&rep, &project_root);
        }

        rep
    };

    // 5. Seed ONLY verified all-passing, non-tainted base nodeid families back into CasTestCache!
    // In `--daemon` mode, verify the daemon pool's runtime env fingerprint and observed worker
    // env vars match the client's fingerprint so stale/mismatched warm workers never poison CAS.
    let mut cache_seeded = 0usize;
    let daemon_env_matches = if opts.daemon {
        runtime_fp_opt.as_ref().is_some_and(|(_, client_rt_fp)| {
            report.daemon_runtime_env_fp.as_deref() == Some(client_rt_fp.as_str())
                && report.traces.iter().all(|tr| {
                    tr.env_vars_read
                        .iter()
                        .all(|(k, observed)| env_fp::env_get(&env_map, k) == observed.as_deref())
                })
        })
    } else {
        true
    };
    if let (Some(cas), Some(cas_env_fp), Some((_, client_rt_fp))) = (
        cas_opt.as_mut(),
        cas_env_fp_opt.as_deref(),
        runtime_fp_opt.as_ref(),
    ) && daemon_env_matches
        && !report.results.is_empty()
    {
        let mut dynamic_taint_by_base: BTreeSet<String> = BTreeSet::new();
        for tr in &report.traces {
            if !tr.taint_reasons.is_empty() {
                dynamic_taint_by_base.insert(base_nodeid(&tr.nodeid));
            }
        }

        // If new traces discovered `env_vars_read` or `read_assets`, recompute keys using the
        // EXACT same `base_graph_cfg` (preserving `django_settings_module`!) so lookup and seed
        // `env_fingerprint`s always match 100%!
        let mut updated_graph_opt: Option<DependencyGraph> = None;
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
            let _ = write_trace_file(&persisted_trace_path, &merged_list, report.wall_ms as f64);

            // Rebuild `dynamic_idx` from the exact persisted `by_nodeid` snapshot so the
            // in-memory aggregates used to compute seeded cache keys match what the next run
            // loads from `dynamic_traces.json` (dropping stale aggregates from overwritten runs).
            dynamic_idx = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
                schema_version: 1,
                python_version: String::new(),
                monitoring_backend: "pyrn-worker.sys.monitoring+audit+environ".to_owned(),
                total_wall_ms: report.wall_ms as f64,
                tests: merged_list,
            });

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
            let commit_sha = opts
                .commit_sha
                .clone()
                .unwrap_or_else(|| "working-tree".to_owned());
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
                    env_fingerprint: cas_env_fp.to_owned(),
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
                        let (lower_cfg, _) = base_graph_cfg.clone().effective_for_tier(lower_tier);
                        owned_graph = DependencyGraph::build(&tree, dynamic_ref, lower_cfg);
                        &owned_graph
                    };

                    let tier_cas_env_fp = compute_cas_env_fingerprint(
                        &tier_graph.env_fingerprint,
                        client_rt_fp,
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

    if let Some(ref trace_out) = opts.trace_out
        && !report.traces.is_empty()
    {
        write_trace_file(trace_out, &report.traces, report.wall_ms as f64)?;
    }

    report.wall_ms = t_total.elapsed().as_millis() as u64;

    Ok(UnifiedRunOutcome {
        report,
        impact: impact_opt,
        env_fingerprint: cas_env_fp_opt.unwrap_or(graph.env_fingerprint),
        cache_seeded,
        resource_budget,
    })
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

pub(crate) fn collect_normalized_env() -> BTreeMap<String, String> {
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

fn merge_env_override(
    base: &BTreeMap<String, String>,
    overrides: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut merged = base.clone();
    for (k, v) in overrides {
        #[cfg(windows)]
        {
            merged.retain(|existing, _| !existing.eq_ignore_ascii_case(k));
            merged.insert(k.to_ascii_uppercase(), v.clone());
        }
        merged.insert(k.clone(), v.clone());
    }
    merged
}

/// Read and hash any explicit pytest config file specified via `run_cfg.config_file` or `-c`
/// inside `extra_pytest_args`, AND validate/content-hash any `pythonpath` search-path entries
/// configured in explicit configs, auto-detected pytest configs, or `-o pythonpath=...` overrides.
/// Returns `(false, None)` (fail closed) if a referenced config file cannot be read or contains
/// unparsable `pythonpath` syntax.
fn hash_explicit_pytest_configs(
    project_root: &Path,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    indexed_repo_py_files: Option<&BTreeSet<String>>,
) -> (bool, Option<String>) {
    let mut explicit_cfg_paths: Vec<PathBuf> = Vec::new();
    let mut override_pythonpaths: Vec<String> = Vec::new();
    if let Some(p) = config_file {
        explicit_cfg_paths.push(p.to_path_buf());
    }
    let mut idx = 0usize;
    while idx < extra_pytest_args.len() {
        let arg = &extra_pytest_args[idx];
        if arg == "--" {
            break;
        }
        if arg == "-c" || arg == "--config-file" {
            if let Some(next) = extra_pytest_args.get(idx + 1) {
                explicit_cfg_paths.push(PathBuf::from(next));
                idx += 2;
                continue;
            }
            return (false, None);
        } else if let Some(rest) = arg.strip_prefix("-c=") {
            explicit_cfg_paths.push(PathBuf::from(rest));
        } else if let Some(rest) = arg.strip_prefix("--config-file=") {
            explicit_cfg_paths.push(PathBuf::from(rest));
        } else if let Some(rest) = arg.strip_prefix("-c")
            && !rest.is_empty()
        {
            explicit_cfg_paths.push(PathBuf::from(rest));
        } else if arg == "-o" || arg == "--override-ini" {
            if let Some(next) = extra_pytest_args.get(idx + 1) {
                if let Some(val) = extract_override_pythonpath(next) {
                    override_pythonpaths.push(val);
                }
                idx += 2;
                continue;
            }
            return (false, None);
        } else if let Some(rest) = arg
            .strip_prefix("-o=")
            .or_else(|| arg.strip_prefix("--override-ini="))
            && let Some(val) = extract_override_pythonpath(rest)
        {
            override_pythonpaths.push(val);
        }
        idx += 1;
    }

    let project_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );

    // Collect resolved `pythonpath` directories from explicit configs, auto-detected repo config
    // (when no explicit `-c` was passed), and `-o pythonpath=...` CLI overrides.
    let mut resolved_pythonpaths: Vec<PathBuf> = Vec::new();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"pyrn.pytest-cfg.v3\0");
    let mut has_any_payload = false;

    for raw in &explicit_cfg_paths {
        has_any_payload = true;
        let resolved = if raw.is_absolute() {
            raw.clone()
        } else {
            project_canon.join(raw)
        };
        let Ok(canon_cfg) = fs::canonicalize(&resolved).map(clean_canonical_path) else {
            return (false, None);
        };
        let Ok(bytes) = fs::read(&canon_cfg) else {
            return (false, None);
        };
        let cfg_dir = canon_cfg.parent().unwrap_or(&project_canon);
        let text = String::from_utf8_lossy(&bytes);
        let Some(entries) = parse_pytest_config_pythonpath(&canon_cfg, &text) else {
            return (false, None);
        };
        for entry in entries {
            let p = PathBuf::from(&entry);
            resolved_pythonpaths.push(if p.is_absolute() { p } else { cfg_dir.join(p) });
        }

        // Include normalized config file location because pytest resolves relative settings
        // against the config file's parent directory.
        if let Some(rel) = env_fp::strip_prefix_portable(&canon_cfg, &project_canon) {
            hasher.update(b"loc:project\0");
            hasher.update(&(rel.len() as u64).to_le_bytes());
            hasher.update(rel.as_bytes());
        } else {
            let loc = canon_cfg.to_string_lossy().replace('\\', "/");
            hasher.update(b"loc:external\0");
            hasher.update(&(loc.len() as u64).to_le_bytes());
            hasher.update(loc.as_bytes());
        }
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }

    // Even without an explicit `-c`, an auto-detected `pytest.ini`/`pyproject.toml`/`tox.ini`/`setup.cfg`
    // may declare `pythonpath = .venv/src/dep` or a gitignored directory outside `InMemoryTree`.
    if explicit_cfg_paths.is_empty()
        && let Some(auto_cfg) = PyrnConfig::detect_pytest_config_in_dir(&project_canon)
        && let Ok(bytes) = fs::read(&auto_cfg)
    {
        let text = String::from_utf8_lossy(&bytes);
        let Some(entries) = parse_pytest_config_pythonpath(&auto_cfg, &text) else {
            return (false, None);
        };
        let cfg_dir = auto_cfg.parent().unwrap_or(&project_canon);
        for entry in entries {
            let p = PathBuf::from(&entry);
            resolved_pythonpaths.push(if p.is_absolute() { p } else { cfg_dir.join(p) });
        }
    }

    for raw_val in override_pythonpaths {
        let Some(entries) = split_simple_ini_pythonpath(&raw_val) else {
            return (false, None);
        };
        for entry in entries {
            let p = PathBuf::from(&entry);
            resolved_pythonpaths.push(if p.is_absolute() {
                p
            } else {
                project_canon.join(p)
            });
        }
    }

    if !resolved_pythonpaths.is_empty() {
        has_any_payload = true;
        if env_fp::hash_extra_search_paths(
            &mut hasher,
            &resolved_pythonpaths,
            &project_canon,
            indexed_repo_py_files,
        )
        .is_none()
        {
            return (false, None);
        }
    }

    if !has_any_payload {
        return (true, None);
    }
    (true, Some(hasher.finalize().to_hex().to_string()))
}

fn extract_override_pythonpath(spec: &str) -> Option<String> {
    let (k, v) = spec.split_once('=')?;
    k.trim()
        .eq_ignore_ascii_case("pythonpath")
        .then(|| v.trim().to_owned())
}

fn split_simple_ini_pythonpath(raw: &str) -> Option<Vec<String>> {
    // Reject configparser interpolation or quoted tokens we do not shell-unescape.
    if raw.contains("%(") || raw.contains('"') || raw.contains('\'') {
        return None;
    }
    Some(
        raw.split_whitespace()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
    )
}

/// Extract `pythonpath` search-path entries from a pytest INI or TOML config file.
/// Returns `Some(vec)` on clean parse (empty if `pythonpath` is not configured) or `None`
/// (fail closed) if a `pythonpath` setting uses syntax that cannot be resolved reliably.
fn parse_pytest_config_pythonpath(path: &Path, text: &str) -> Option<Vec<String>> {
    let is_toml = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
    if is_toml {
        parse_toml_pythonpath(text)
    } else {
        parse_ini_pythonpath(text)
    }
}

fn parse_ini_pythonpath(text: &str) -> Option<Vec<String>> {
    let mut entries: Vec<String> = Vec::new();
    let mut in_pytest_section = false;
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            i += 1;
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let sec = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            in_pytest_section = sec == "pytest" || sec == "tool:pytest";
            i += 1;
            continue;
        }
        if in_pytest_section
            && !line.starts_with(' ')
            && !line.starts_with('\t')
            && let Some(sep_idx) = line.find(['=', ':'])
        {
            let key = line[..sep_idx].trim();
            if key.eq_ignore_ascii_case("pythonpath") {
                let mut combined = line[sep_idx + 1..].trim().to_owned();
                i += 1;
                while i < lines.len() {
                    let cont = lines[i];
                    if cont.trim().is_empty() {
                        i += 1;
                        continue;
                    }
                    if cont.starts_with(' ') || cont.starts_with('\t') {
                        let ct = cont.trim();
                        if !ct.starts_with('#') && !ct.starts_with(';') {
                            combined.push(' ');
                            combined.push_str(ct);
                        }
                        i += 1;
                    } else {
                        break;
                    }
                }
                let parsed = split_simple_ini_pythonpath(&combined)?;
                entries.extend(parsed);
                continue;
            }
        }
        i += 1;
    }
    Some(entries)
}

fn parse_toml_pythonpath(text: &str) -> Option<Vec<String>> {
    let mut entries: Vec<String> = Vec::new();
    let mut in_pytest_table = false;
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        if trimmed.starts_with('[') && !trimmed.starts_with("[[") && trimmed.ends_with(']') {
            let sec = trimmed[1..trimmed.len() - 1].trim();
            in_pytest_table = sec == "tool.pytest.ini_options" || sec == "pytest";
            i += 1;
            continue;
        }
        if in_pytest_table
            && let Some((raw_k, raw_v)) = trimmed.split_once('=')
            && raw_k.trim() == "pythonpath"
        {
            let mut rhs = strip_toml_inline_comment(raw_v).trim().to_owned();
            if rhs.starts_with('[') {
                while !rhs.contains(']') {
                    i += 1;
                    if i >= lines.len() {
                        return None;
                    }
                    rhs.push(' ');
                    rhs.push_str(strip_toml_inline_comment(lines[i]).trim());
                }
                let inner = rhs.trim().strip_prefix('[')?.strip_suffix(']')?.trim();
                if !inner.is_empty() {
                    for part in inner.split(',') {
                        let p = part.trim();
                        if p.is_empty() {
                            continue;
                        }
                        let unquoted = unquote_simple_toml_string(p)?;
                        entries.push(unquoted);
                    }
                }
            } else {
                let unquoted = unquote_simple_toml_string(&rhs)?;
                entries.extend(unquoted.split_whitespace().map(str::to_owned));
            }
            i += 1;
            continue;
        }
        i += 1;
    }
    Some(entries)
}

fn strip_toml_inline_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
        } else if !in_double && ch == '\'' {
            in_single = !in_single;
        } else if !in_single && !in_double && ch == '#' {
            return &s[..idx];
        }
    }
    s
}

fn unquote_simple_toml_string(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|r| r.strip_suffix('\''))
    {
        if inner.contains('\'') {
            return None;
        }
        return Some(inner.to_owned());
    }
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        if inner.contains('\\') || inner.contains('"') {
            return None;
        }
        return Some(inner.to_owned());
    }
    None
}

pub(crate) fn compute_runtime_env_fingerprint(
    project_root: &Path,
    python_exe: &str,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_map: &BTreeMap<String, String>,
    indexed_repo_py_files: Option<&BTreeSet<String>>,
) -> Option<(InterpreterEnvFingerprint, String)> {
    let (config_file_fp_valid, config_file_hash) = hash_explicit_pytest_configs(
        project_root,
        config_file,
        extra_pytest_args,
        indexed_repo_py_files,
    );
    if !config_file_fp_valid {
        return None;
    }
    let interp_fp = env_fp::compute_interpreter_env_fingerprint_with_indexed_files(
        project_root,
        python_exe,
        env_map,
        indexed_repo_py_files,
    )?;
    let mut h = blake3::Hasher::new();
    let write_lp = |hasher: &mut blake3::Hasher, data: &[u8]| {
        hasher.update(&(data.len() as u64).to_le_bytes());
        hasher.update(data);
    };
    write_lp(&mut h, b"pyrn.runtime-env.v1");
    write_lp(&mut h, interp_fp.fingerprint.as_bytes());
    match config_file_hash.as_deref() {
        Some(ch) => {
            write_lp(&mut h, b"cfg:set");
            write_lp(&mut h, ch.as_bytes());
        }
        None => write_lp(&mut h, b"cfg:none"),
    }
    h.update(&(extra_pytest_args.len() as u64).to_le_bytes());
    for arg in extra_pytest_args {
        write_lp(&mut h, arg.as_bytes());
    }
    let rt_fp = h.finalize().to_hex().to_string();
    Some((interp_fp, rt_fp))
}

fn compute_cas_env_fingerprint(
    base_env_fp: &str,
    runtime_env_fp: &str,
    markers: Option<&str>,
    keyword: Option<&str>,
) -> String {
    let mut h = blake3::Hasher::new();
    let write_lp = |hasher: &mut blake3::Hasher, data: &[u8]| {
        hasher.update(&(data.len() as u64).to_le_bytes());
        hasher.update(data);
    };
    write_lp(&mut h, b"pyrn.cas-env.v2");
    write_lp(&mut h, base_env_fp.as_bytes());
    write_lp(&mut h, runtime_env_fp.as_bytes());
    match markers {
        Some(m) => {
            write_lp(&mut h, b"m:set");
            write_lp(&mut h, m.as_bytes());
        }
        None => write_lp(&mut h, b"m:none"),
    }
    match keyword {
        Some(k) => {
            write_lp(&mut h, b"k:set");
            write_lp(&mut h, k.as_bytes());
        }
        None => write_lp(&mut h, b"k:none"),
    }
    h.finalize().to_hex().to_string()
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
mod cas_config_tests {
    use super::*;

    #[test]
    fn explicit_config_location_and_pythonpath_targets_are_fingerprinted_soundly() {
        let tmp = tempfile::tempdir().unwrap();
        let wt1 = tmp.path().join("wt1");
        let wt2 = tmp.path().join("wt2");
        let ext_a = tmp.path().join("ext_a");
        let ext_b = tmp.path().join("ext_b");
        fs::create_dir_all(wt1.join("dir_a/lib")).unwrap();
        fs::create_dir_all(wt1.join("dir_b/lib")).unwrap();
        fs::create_dir_all(wt2.join("dir_a/lib")).unwrap();
        fs::create_dir_all(ext_a.join("lib")).unwrap();
        fs::create_dir_all(&ext_b).unwrap();

        let ini_body = "[pytest]\npythonpath = lib\n";
        fs::write(wt1.join("dir_a/custom.ini"), ini_body).unwrap();
        fs::write(wt1.join("dir_b/custom.ini"), ini_body).unwrap();
        fs::write(wt2.join("dir_a/custom.ini"), ini_body).unwrap();

        let (ok_a, hash_a) =
            hash_explicit_pytest_configs(&wt1, Some(Path::new("dir_a/custom.ini")), &[], None);
        let (ok_b, hash_b) =
            hash_explicit_pytest_configs(&wt1, Some(Path::new("dir_b/custom.ini")), &[], None);
        let (ok_wt2, hash_wt2) =
            hash_explicit_pytest_configs(&wt2, Some(Path::new("dir_a/custom.ini")), &[], None);

        assert!(ok_a && ok_b && ok_wt2);
        assert_ne!(
            hash_a, hash_b,
            "identical config files in different directories must produce different hashes"
        );
        assert_eq!(
            hash_a, hash_wt2,
            "identical in-repo config files at the same relative path must stay worktree-portable"
        );

        // Root-level `pytest.ini` pointing `pythonpath` at `.venv/src/dep` MUST content-hash it!
        let venv_dep = wt1.join(".venv/src/dep");
        fs::create_dir_all(&venv_dep).unwrap();
        fs::write(venv_dep.join("mod.py"), "X = 1\n").unwrap();
        fs::write(
            wt1.join("pytest.ini"),
            "[pytest]\npythonpath = .venv/src/dep\n",
        )
        .unwrap();
        let (ok_v1, h_v1) =
            hash_explicit_pytest_configs(&wt1, Some(Path::new("pytest.ini")), &[], None);
        fs::write(venv_dep.join("mod.py"), "X = 2\n").unwrap();
        let (ok_v2, h_v2) =
            hash_explicit_pytest_configs(&wt1, Some(Path::new("pytest.ini")), &[], None);
        assert!(ok_v1 && ok_v2);
        assert_ne!(
            h_v1, h_v2,
            "editing pythonpath = .venv/src/dep target must invalidate config hash"
        );

        // External config specifying `pythonpath = lib` resolves against config dir and content-hashes `lib`.
        fs::write(ext_a.join("lib/helper.py"), "V = 1\n").unwrap();
        fs::write(ext_a.join("pp.ini"), "[pytest]\npythonpath = lib\n").unwrap();
        let (ok_ep1, h_ep1) =
            hash_explicit_pytest_configs(&wt1, Some(&ext_a.join("pp.ini")), &[], None);
        fs::write(ext_a.join("lib/helper.py"), "V = 2\n").unwrap();
        let (ok_ep2, h_ep2) =
            hash_explicit_pytest_configs(&wt1, Some(&ext_a.join("pp.ini")), &[], None);
        assert!(ok_ep1 && ok_ep2);
        assert_ne!(
            h_ep1, h_ep2,
            "editing external config's pythonpath target must invalidate config hash"
        );

        // Unparsable pythonpath syntax (interpolation) fails closed.
        fs::write(
            ext_b.join("bad.ini"),
            "[pytest]\npythonpath = %(here)s/lib\n",
        )
        .unwrap();
        let (ok_bad, h_bad) =
            hash_explicit_pytest_configs(&wt1, Some(&ext_b.join("bad.ini")), &[], None);
        assert!(!ok_bad && h_bad.is_none());
    }
}
