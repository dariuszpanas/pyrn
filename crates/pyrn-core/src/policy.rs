//! Pure in-memory zero-checkout test planning API for library embedders and CLI consumers.
//!
//! - Evaluates directly over `base_tree: &dyn TreeSource` and `candidate_tree: &dyn TreeSource`
//!   (e.g. virtual snapshots or content-addressed Merkle trees) with ZERO checkout and ZERO subprocesses.
//! - Reads authoritative project policy (`.pyrn.toml` / `pyproject.toml`) from `base_tree`
//!   (fallback `candidate_tree` only if empty-repo seed), preventing candidate branches from
//!   weakening their own test selection policy.
//! - Computes exact AST & symbol-level diffs directly between `base_tree` and `candidate_tree`.

use std::collections::{BTreeMap, BTreeSet};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::config::{PyrnConfig, is_non_test_config_edit};
use crate::dynamic::DynamicTraceIndex;
use crate::graph::{CacheSafety, ChangedFileSpec, DependencyGraph, GraphConfig, ImpactResult};
pub use crate::graph::{is_django_synthetic_deleted_path, is_django_synthetic_path_for_tree};
use crate::key::TestCacheKeyRecord;
use crate::parser::{ParsedPyFile, parse_python_file};
use crate::receipt::{CompactReceipt, ConfidenceTier, ExecVerdict, RunMetrics, SlotRole};
use crate::tree::{DOMAIN_RAW_BLOB, TreeSource, blake3_domain_hex};

/// Input options for zero-checkout in-memory test planning (`plan_python_tests`).
#[derive(Debug, Clone)]
pub struct PlanOptions {
    pub tier: ConfidenceTier,
    pub role: SlotRole,
    pub platform_tag: String,
    pub python_version: String,
    pub django_settings_module: String,
    pub env_values: BTreeMap<String, String>,
    /// Optional explicit changed paths; when `None`, paths are computed by diffing `base_tree` vs `candidate_tree`.
    pub explicit_changed: Option<Vec<ChangedFileSpec>>,
    /// Extra repository-relative paths to ignore during planning (merged with `.pyrn.toml` `ignore`).
    pub extra_ignore: Vec<String>,
    /// Extra glob patterns to ignore during planning (merged with `.pyrn.toml` `ignore_globs`).
    pub extra_ignore_globs: Vec<String>,
    /// When `true` (resolved from a trusted git base or fail-closed fallback), keeps Django
    /// project classification enabled even if candidate edits removed Django markers/imports.
    pub trusted_is_django_project: bool,
    /// Extra repository-relative paths or glob patterns excluded from TIA impact triggering
    /// (merged with `.pyrn.toml` `tia_exclude`).
    pub extra_tia_exclude: Vec<String>,
    /// Extra module paths, dotted names, or globs exempted from `dynamic_import_suspect` fan-out
    /// (merged with `.pyrn.toml` `exempt_dynamic_imports`).
    pub extra_exempt_dynamic_imports: Vec<String>,
    /// Whether `plan_python_tests` should compute full-suite `pyrn.test-key.v3` cache keys
    /// (`true` by default; `cmd_plan` sets `false` when per-test cache key digests are unused).
    pub include_cache_keys: bool,
    /// Pre-loaded authoritative `PyrnConfig` (e.g. from a resolved Git `--base` commit).
    /// When `Some`, overrides `base_tree` / `candidate_tree` config loading.
    pub authoritative_config: Option<PyrnConfig>,
}

impl Default for PlanOptions {
    fn default() -> Self {
        Self {
            tier: ConfidenceTier::StrictImpacted,
            role: SlotRole::Agent,
            platform_tag: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            python_version: "3.12".to_string(),
            django_settings_module: "default".to_string(),
            env_values: BTreeMap::new(),
            explicit_changed: None,
            extra_ignore: Vec::new(),
            extra_ignore_globs: Vec::new(),
            trusted_is_django_project: false,
            extra_tia_exclude: Vec::new(),
            extra_exempt_dynamic_imports: Vec::new(),
            include_cache_keys: true,
            authoritative_config: None,
        }
    }
}

/// Complete in-memory test plan returned by `plan_python_tests`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestPlan {
    pub env_fingerprint: String,
    pub project_fingerprint: String,
    pub impact: ImpactResult,
    pub selected_files: Vec<String>,
    pub selected_nodeids: Vec<String>,
    pub cache_keys: Vec<TestCacheKeyRecord>,
    pub metrics: RunMetrics,
    pub receipt: CompactReceipt,
    pub parse_and_hash_ms: f64,
    pub graph_build_ms: f64,
}

/// Compute exact changed files AND symbol-level Python AST diffs directly between two `TreeSource`s
/// with zero filesystem checkout and zero `git` subprocesses!
#[must_use]
pub fn diff_trees_with_symbols(
    base_tree: &dyn TreeSource,
    candidate_tree: &dyn TreeSource,
    config: &PyrnConfig,
) -> Vec<ChangedFileSpec> {
    diff_trees_with_symbols_cached(base_tree, candidate_tree, config, None)
}

fn diff_trees_with_symbols_cached(
    base_tree: &dyn TreeSource,
    candidate_tree: &dyn TreeSource,
    config: &PyrnConfig,
    candidate_parsed: Option<&BTreeMap<String, ParsedPyFile>>,
) -> Vec<ChangedFileSpec> {
    let mut path_set: BTreeSet<&str> = BTreeSet::new();
    for p in base_tree.paths() {
        path_set.insert(p.as_str());
    }
    for p in candidate_tree.paths() {
        path_set.insert(p.as_str());
    }
    let all_paths: Vec<&str> = path_set.into_iter().collect();

    all_paths
        .into_par_iter()
        .filter_map(
            |path| match (base_tree.get(path), candidate_tree.get(path)) {
                (Some(b), Some(c)) if b == c => None,
                (Some(b), Some(c)) if path.ends_with(".py") => {
                    let raw_b = blake3_domain_hex(DOMAIN_RAW_BLOB, b);
                    let parsed_b = parse_python_file(path, b, &raw_b, config);
                    let parsed_c;
                    let candidate =
                        if let Some(cached_c) = candidate_parsed.and_then(|m| m.get(path)) {
                            cached_c
                        } else {
                            let raw_c = blake3_domain_hex(DOMAIN_RAW_BLOB, c);
                            parsed_c = parse_python_file(path, c, &raw_c, config);
                            &parsed_c
                        };
                    Some(ChangedFileSpec::python_edit(path, &parsed_b, candidate))
                }
                (Some(b), Some(c)) if is_non_test_config_edit(path, b, c, config) => {
                    Some(ChangedFileSpec::with_symbols(
                        path,
                        crate::parser::ChangedSymbols::NonGlobalAssetOnly,
                    ))
                }
                (Some(_), Some(_)) => Some(ChangedFileSpec::all(path)),
                // One or both sides may hold a streaming digest (oversized non-Python asset) or be absent.
                _ => match (
                    base_tree.raw_blob_hash(path),
                    candidate_tree.raw_blob_hash(path),
                ) {
                    (Some(bh), Some(ch)) if bh == ch => None,
                    (Some(_), None) => Some(ChangedFileSpec::deleted(path)),
                    (None, None) => None,
                    _ => Some(ChangedFileSpec::all(path)),
                },
            },
        )
        .collect()
}

/// Pure in-memory zero-checkout test planning entrypoint for library embedders
/// and local CLI `pyrn plan`.
///
/// Policy authority rule:
/// Reads `.pyrn.toml` / `pyproject.toml` from `base_tree` when non-empty (falling back to
/// `candidate_tree` only on empty-repo seed), so candidate edits cannot weaken test selection.
#[must_use]
pub fn plan_python_tests(
    base_tree: Option<&dyn TreeSource>,
    candidate_tree: &dyn TreeSource,
    dynamic: Option<&DynamicTraceIndex>,
    opts: &PlanOptions,
) -> TestPlan {
    // Authoritative config from explicit `opts.authoritative_config` or `base_tree`
    // (fallback `candidate_tree` only if base is absent/empty).
    let mut auth_project = match &opts.authoritative_config {
        Some(cfg) => cfg.clone(),
        None => match base_tree {
            Some(bt) if !bt.paths().is_empty() => PyrnConfig::from_tree(bt),
            _ => PyrnConfig::from_tree(candidate_tree),
        },
    };
    let mut all_config_errors: Vec<String> = auth_project.config_errors.clone();
    for err in PyrnConfig::from_tree(candidate_tree).config_errors {
        if !all_config_errors.contains(&err) {
            all_config_errors.push(err);
        }
    }
    let has_config_errors = !all_config_errors.is_empty();
    auth_project.extend_ignores(&opts.extra_ignore, &opts.extra_ignore_globs);
    auth_project.extend_tia_exclusions(&opts.extra_tia_exclude, &opts.extra_exempt_dynamic_imports);

    auth_project.implicit_fixture_requests |= opts.env_values.iter().any(|(key, value)| {
        !value.is_empty()
            && (key.eq_ignore_ascii_case("PYTEST_ADDOPTS")
                || key.eq_ignore_ascii_case("PYTEST_PLUGINS"))
    });
    let mut base_graph_cfg = GraphConfig::from_project(auth_project.clone());
    if opts.env_values.iter().any(|(key, value)| {
        key.eq_ignore_ascii_case("PYTEST_ADDOPTS")
            && value.to_ascii_lowercase().contains("usefixtures")
    }) {
        base_graph_cfg.conftest_policy = crate::ConftestPolicy::StrictAllImports;
    }
    base_graph_cfg.platform_tag = opts.platform_tag.clone();
    base_graph_cfg.python_version = opts.python_version.clone();
    if let Some(dsm) = effective_plan_django_settings_module(opts, &auth_project) {
        base_graph_cfg.django_settings_module = dsm;
    }
    base_graph_cfg.trusted_is_django_project = opts.trusted_is_django_project;
    if let Some(bt) = base_tree
        && !bt.paths().is_empty()
    {
        base_graph_cfg.trusted_helm_chart_roots =
            Some(crate::graph::collect_helm_chart_roots(bt.paths()));
        base_graph_cfg.trusted_is_django_project |= crate::graph::tree_is_django_project(
            bt,
            &auth_project,
            &base_graph_cfg.django_settings_module,
        );
    }
    let (eff_cfg, _force_raw) = base_graph_cfg.effective_for_tier(opts.tier);

    let mut graph = DependencyGraph::build(candidate_tree, dynamic, eff_cfg);
    if has_config_errors {
        for safety in &mut graph.test_safety {
            match safety {
                CacheSafety::DeterministicCacheable | CacheSafety::EnvDependentCacheable { .. } => {
                    *safety = CacheSafety::TaintedAlwaysRun {
                        reasons: vec!["config_error".to_string()],
                    };
                }
                CacheSafety::TaintedAlwaysRun { reasons } => {
                    if !reasons.iter().any(|r| r == "config_error") {
                        reasons.push("config_error".to_string());
                    }
                }
            }
        }
    }

    let changed_specs = match &opts.explicit_changed {
        Some(explicit) => explicit.clone(),
        None => match base_tree {
            Some(bt) => diff_trees_with_symbols_cached(
                bt,
                candidate_tree,
                &auth_project,
                Some(&graph.py_files),
            ),
            None => Vec::new(),
        },
    };

    // Fail closed (`FullVerified` + `config_errors`) whenever `config_errors` is non-empty,
    // or if neither explicit changes nor a base tree was given.
    let mut impact =
        if has_config_errors || (opts.explicit_changed.is_none() && base_tree.is_none()) {
            graph.compute_impact_with_symbols(&[], ConfidenceTier::FullVerified)
        } else if opts.explicit_changed.is_none() {
            // A comparison of two complete in-memory snapshots measures the
            // changes between those snapshots, with no live checkout to verify.
            graph.compute_impact_with_base(&changed_specs, opts.tier, base_tree)
        } else {
            graph.compute_run_impact(&changed_specs, opts.tier, base_tree)
        };
    if has_config_errors {
        for err in &all_config_errors {
            let reason = format!("config_error: {err}");
            if !impact.full_fallback_reasons.contains(&reason) {
                impact.full_fallback_reasons.push(reason);
            }
        }
        impact.tainted_test_nodes = impact.total_test_nodes;
        for item in &mut impact.impacted {
            if item.test_count > 0 {
                item.has_tainted_tests = true;
            }
        }
    }

    let selected_files: Vec<String> = impact
        .impacted
        .iter()
        .map(|i| i.test_file.clone())
        .collect();
    let selected_set: BTreeSet<&str> = selected_files.iter().map(String::as_str).collect();
    let selected_nodeids: Vec<String> = graph
        .tests
        .iter()
        .filter(|t| {
            selected_set.contains(t.file_path.as_str())
                && impact
                    .selected_nodeids_by_file
                    .get(&t.file_path)
                    .is_none_or(|ids| ids.contains(&t.nodeid))
        })
        .map(|t| t.nodeid.clone())
        .collect();

    let cache_keys = if opts.include_cache_keys {
        graph.compute_all_cache_keys(&opts.env_values, opts.tier)
    } else {
        Vec::new()
    };

    let metrics = RunMetrics {
        tests_total: impact.total_test_nodes as i64,
        tests_selected: impact.impacted_test_nodes as i64,
        tests_cached: (impact
            .total_test_nodes
            .saturating_sub(impact.impacted_test_nodes)) as i64,
        tests_tainted: impact.tainted_test_nodes as i64,
        tia_parse_ms: graph.timings.parse_and_hash_ms.round() as i64,
        tia_graph_ms: graph.timings.graph_build_ms.round() as i64,
        ..RunMetrics::default()
    };

    let summary = format!(
        "plan tier={} selected={}/{} files={}/{} reduction={:.1}% symbol_pruned={}",
        impact.effective_tier.as_str(),
        impact.impacted_test_nodes,
        impact.total_test_nodes,
        impact.impacted_test_files,
        impact.total_test_files,
        impact.reduction_pct,
        impact.symbol_pruned_edges,
    );

    let receipt = CompactReceipt {
        schema: CompactReceipt::SCHEMA_V1.to_string(),
        verdict: if has_config_errors {
            ExecVerdict::ConfigError
        } else {
            ExecVerdict::Pass
        },
        tier: impact.effective_tier,
        role: opts.role,
        env_fingerprint: graph.env_fingerprint[..16.min(graph.env_fingerprint.len())].to_string(),
        wall_ms: (graph.timings.total_ms + impact.eval_ms).round() as u64,
        tests_total: impact.total_test_nodes,
        tests_selected: impact.impacted_test_nodes,
        tests_cached: impact
            .total_test_nodes
            .saturating_sub(impact.impacted_test_nodes),
        tests_tainted: impact.tainted_test_nodes,
        tests_passed: 0,
        tests_failed: 0,
        tests_skipped: 0,
        tests_xfailed: 0,
        tests_xpassed: 0,
        tests_errors: 0,
        tests_flaky: 0,
        worker_restarts: 0,
        fast_path_tests: 0,
        crash_capsule: None,
        summary,
    };

    TestPlan {
        env_fingerprint: graph.env_fingerprint,
        project_fingerprint: graph.project_fingerprint,
        impact,
        selected_files,
        selected_nodeids,
        cache_keys,
        metrics,
        receipt,
        parse_and_hash_ms: graph.timings.parse_and_hash_ms,
        graph_build_ms: graph.timings.graph_build_ms,
    }
}

fn effective_plan_django_settings_module(
    opts: &PlanOptions,
    auth_project: &PyrnConfig,
) -> Option<String> {
    let explicit = opts.django_settings_module.trim();
    if !explicit.is_empty() && explicit != "default" {
        return Some(explicit.to_owned());
    }
    if let Some(env_dsm) = opts
        .env_values
        .get("DJANGO_SETTINGS_MODULE")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "default")
    {
        return Some(env_dsm.to_owned());
    }
    if opts
        .platform_tag
        .to_ascii_lowercase()
        .starts_with("windows")
        && let Some(env_dsm) = opts
            .env_values
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("DJANGO_SETTINGS_MODULE"))
            .map(|(_, v)| v.trim())
            .filter(|s| !s.is_empty() && *s != "default")
    {
        return Some(env_dsm.to_owned());
    }
    auth_project
        .django_settings_module
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "default")
        .map(ToOwned::to_owned)
}
