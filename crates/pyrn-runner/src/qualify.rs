//! Built-in differential parity engine (`pyrn qualify`) comparing native `pytest`
//! (`BackendMode::Pytest`) against `pyrn`'s isolated worker pool (`BackendMode::Pyrn`)
//! on the exact same test selection.
//!
//! Both legs execute without `--cache`, `--tia`, `--daemon`, `--reruns`, or `--trace`,
//! and each leg receives its own ephemeral `cache_dir` so `LastFailedStore` and timing
//! history cannot mutate persistent state or bleed from leg 1 into leg 2.

use crate::discovery::{
    EffectiveDiscoveryEnv, configured_pytest_args, normalize_run_config_file,
    resolve_effective_discovery_for_project_and_config_root,
};
use crate::env_fp::{INVOCATION_DIR_KEY, env_get, strip_prefix_portable};
use crate::isolation::clean_canonical_path;
use crate::protocol::{ExecVerdict, RunReport, TestOutcome};
use crate::pytest_backend::has_interactive_or_inspection_flag;
use crate::supervisor::{ENV_REMOVE_SENTINEL, RunConfig};
use crate::{BackendMode, UnifiedRunOptions, execute_unified_run_with_empty_exit_code};
use anyhow::{Context, Result, bail};
use pyrn_core::config::PyrnConfig;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Classification of a differential parity mismatch between native `pytest` and `pyrn`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualifyDivergenceKind {
    /// `pytest` failed, errored, timed out, or crashed while `pyrn` returned a non-failure outcome.
    FalseGreen,
    /// Both backends executed the node ID, but their outcomes disagreed (and not a false green).
    OutcomeMismatch,
    /// `pytest` collected or executed this node ID, but `pyrn` dropped/missed it.
    MissingInPyrn,
    /// `pyrn` collected or executed this node ID, but `pytest` did not.
    ExtraInPyrn,
    /// Both backends executed the node ID, but a different number of times.
    CountMismatch,
    /// Collection errors differed between `pytest` and `pyrn`.
    CollectionErrorMismatch,
    /// Overall process exit code differed between `pytest` and `pyrn`.
    ExitCodeMismatch,
}

impl QualifyDivergenceKind {
    /// Short stable snake_case label for diagnostics and human summaries.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FalseGreen => "false_green",
            Self::OutcomeMismatch => "outcome_mismatch",
            Self::MissingInPyrn => "missing_in_pyrn",
            Self::ExtraInPyrn => "extra_in_pyrn",
            Self::CountMismatch => "count_mismatch",
            Self::CollectionErrorMismatch => "collection_error_mismatch",
            Self::ExitCodeMismatch => "exit_code_mismatch",
        }
    }
}

/// A single differential parity divergence detected between `pytest` and `pyrn`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualifyDivergence {
    pub kind: QualifyDivergenceKind,
    /// Normalized test node ID (`path/to/test_file.py::test_name`), or empty for suite-level checks.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nodeid: String,
    /// Deduplicated repo-relative POSIX test file path associated with this divergence, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Outcome reported by native `pytest` (when applicable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pytest_outcome: Option<TestOutcome>,
    /// Outcome reported by `pyrn` (when applicable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pyrn_outcome: Option<TestOutcome>,
    /// Concise human-readable explanation of the divergence.
    pub detail: String,
}

/// Deduplicated repo-relative test file exhibiting parity divergences, recommended for quarantining.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualifyFileCandidate {
    /// Repo-relative POSIX path (e.g. `tests/test_legacy.py`).
    pub path: String,
    /// Total number of divergences attributed to this file.
    pub divergence_count: usize,
    /// `true` when at least one divergence in this file was a false green.
    pub has_false_green: bool,
    /// Sorted, deduplicated divergence kinds observed in this file.
    pub kinds: Vec<QualifyDivergenceKind>,
}

/// Wall-clock timing comparison between native `pytest` and `pyrn`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QualifyTiming {
    /// Wall-clock duration of the native `pytest` leg in milliseconds.
    pub pytest_ms: u64,
    /// Wall-clock duration of the `pyrn` leg in milliseconds.
    pub pyrn_ms: u64,
    /// Speedup factor (`pytest_ms / pyrn_ms`), or `None` when `pyrn_ms == 0`.
    pub speedup: Option<f64>,
}

impl QualifyTiming {
    /// Construct timing metrics from wall-clock millisecond measurements.
    #[must_use]
    pub fn from_wall_ms(pytest_ms: u64, pyrn_ms: u64) -> Self {
        let speedup = if pyrn_ms == 0 {
            None
        } else {
            Some(pytest_ms as f64 / pyrn_ms as f64)
        };
        Self {
            pytest_ms,
            pyrn_ms,
            speedup,
        }
    }
}

/// Normalized test outcome counts and exit status for one backend leg of `pyrn qualify`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualifyLegSummary {
    pub exit_code: i32,
    pub total_collected: usize,
    pub total_executed: usize,
    pub passed: usize,
    pub failed: usize,
    pub errors: usize,
    pub skipped: usize,
    pub xfailed: usize,
    pub xpassed: usize,
    pub timed_out: usize,
    pub crashed: usize,
    pub collection_errors: usize,
}

impl QualifyLegSummary {
    fn from_report(report: &RunReport) -> Self {
        Self {
            exit_code: report.exit_code,
            total_collected: report.total_collected,
            total_executed: report.results.len(),
            passed: report.passed,
            failed: report.failed,
            errors: report.errors,
            skipped: report.skipped,
            xfailed: report.xfailed,
            xpassed: report.xpassed,
            timed_out: report.timed_out,
            crashed: report.crashed,
            collection_errors: report.collection_errors.len(),
        }
    }
}

/// Complete differential parity report returned by [`run_qualify`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QualifyReport {
    /// `true` iff both legs agreed on every node ID, outcome, collection status, and exit code
    /// without empty-selection or collection-error failures.
    pub ok: bool,
    /// Qualification process exit code:
    /// - `0`: parity verified
    /// - `1`: parity divergence detected (missing/extra node, false green, outcome or exit mismatch)
    /// - `2`: collection failed identically in both backends
    /// - `5`: no tests collected by either backend
    pub exit_code: i32,
    /// Native `pytest` reference leg summary.
    pub pytest: QualifyLegSummary,
    /// `pyrn` worker-pool leg summary.
    pub pyrn: QualifyLegSummary,
    /// Wall-clock comparison (`pytest_ms`, `pyrn_ms`, `speedup`).
    pub timing: QualifyTiming,
    /// Number of node IDs present in both legs with matching outcomes (or collected in `--collect-only`).
    pub matched_nodes: usize,
    /// Count of false-green divergences (`pytest` failed/errored/timed-out/crashed while `pyrn` did not).
    pub false_greens: usize,
    /// Count of node IDs present in `pytest` but missing in `pyrn`.
    pub missing_in_pyrn: usize,
    /// Count of node IDs present in `pyrn` but absent in `pytest`.
    pub extra_in_pyrn: usize,
    /// Count of per-node outcome mismatches (excluding false greens).
    pub outcome_mismatches: usize,
    /// Ordered list of all detected divergences.
    pub divergences: Vec<QualifyDivergence>,
    /// Deduplicated repo-relative test files exhibiting divergences.
    pub quarantine_candidates: Vec<QualifyFileCandidate>,
}

/// Normalize a repo-relative file path to POSIX forward slashes without leading `./`.
fn normalize_rel_file_path(raw: &str, project_root: Option<&Path>) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('<') {
        return trimmed.to_owned();
    }
    if let Some(root) = project_root
        && Path::new(trimmed).is_absolute()
    {
        let abs = Path::new(trimmed);
        let rel = strip_prefix_portable(abs, root).or_else(|| {
            let canon_abs = clean_canonical_path(fs::canonicalize(abs).ok()?);
            let canon_root =
                clean_canonical_path(fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf()));
            strip_prefix_portable(&canon_abs, &canon_root)
        });
        if let Some(rel) = rel
            && !rel.is_empty()
        {
            return strip_leading_dot_slash(&rel).to_owned();
        }
    }
    let posix = trimmed.replace('\\', "/");
    strip_leading_dot_slash(&posix).to_owned()
}

fn strip_leading_dot_slash(mut path: &str) -> &str {
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    path
}

/// Normalize a pytest test node ID so its file path uses POSIX `/` separators and no leading `./`,
/// while preserving any `::...` suffix (including parametrize IDs) verbatim.
#[must_use]
pub fn normalize_nodeid(nodeid: &str, project_root: Option<&Path>) -> String {
    let trimmed = nodeid.trim();
    if let Some((path_part, suffix)) = trimmed.split_once("::") {
        let norm_path = normalize_rel_file_path(path_part, project_root);
        format!("{norm_path}::{suffix}")
    } else {
        normalize_rel_file_path(trimmed, project_root)
    }
}

/// Extract a repo-relative POSIX file path from a normalized node ID, ignoring synthetic or external paths.
fn extract_repo_file(norm_nodeid: &str) -> Option<String> {
    let file = norm_nodeid
        .split_once("::")
        .map_or(norm_nodeid, |(path, _)| path)
        .trim();
    if file.is_empty()
        || file == "."
        || file.starts_with('<')
        || file.starts_with('/')
        || Path::new(file).is_absolute()
        || file.as_bytes().get(1) == Some(&b':')
    {
        return None;
    }
    Some(file.to_owned())
}

/// Extract a repo-relative file path prefix from a formatted collection error (`"<path>: <msg>"`).
fn extract_file_from_collection_error(err: &str, project_root: Option<&Path>) -> Option<String> {
    let first_line = err.lines().next()?.trim();
    let (prefix, _) = first_line.split_once(": ")?;
    let trimmed = prefix.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('<')
        || trimmed.chars().any(char::is_whitespace)
        || matches!(trimmed, "ERROR" | "pytest" | "INTERNALERROR")
    {
        return None;
    }
    if !(trimmed.contains('.') || trimmed.contains('/') || trimmed.contains('\\')) {
        return None;
    }
    let norm = normalize_rel_file_path(trimmed, project_root);
    (!norm.is_empty() && norm != ".").then_some(norm)
}

fn format_outcomes(outcomes: &[TestOutcome]) -> String {
    outcomes
        .iter()
        .map(|o| o.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn is_false_green_outcome(pytest_outcome: TestOutcome, pyrn_outcome: TestOutcome) -> bool {
    pytest_outcome.is_failure() && !pyrn_outcome.is_failure()
}

fn first_failing_outcome(outcomes: &[TestOutcome]) -> Option<TestOutcome> {
    outcomes.iter().copied().find(|o| o.is_failure())
}

fn first_non_failing_outcome(outcomes: &[TestOutcome]) -> Option<TestOutcome> {
    outcomes.iter().copied().find(|o| !o.is_failure())
}

fn sorted_outcomes(outcomes: &[TestOutcome]) -> Vec<TestOutcome> {
    let mut copy = outcomes.to_vec();
    copy.sort_by_key(|o| o.as_str());
    copy
}

fn summarize_error_line(err: &str) -> String {
    let line = err
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("collection error");
    const MAX_CHARS: usize = 160;
    if line.chars().count() <= MAX_CHARS {
        line.to_owned()
    } else {
        let truncated: String = line.chars().take(MAX_CHARS).collect();
        format!("{truncated}...")
    }
}

/// Compare a native `pytest` reference [`RunReport`] against a `pyrn` [`RunReport`] and produce a
/// structured [`QualifyReport`].
#[must_use]
pub fn compare_qualify_reports(
    pytest_report: &RunReport,
    pyrn_report: &RunReport,
    project_root: Option<&Path>,
) -> QualifyReport {
    let mut divergences: Vec<QualifyDivergence> = Vec::new();
    let mut matched_nodes = 0usize;
    let mut false_greens = 0usize;
    let mut missing_in_pyrn = 0usize;
    let mut extra_in_pyrn = 0usize;
    let mut outcome_mismatches = 0usize;

    let collect_only_comparison = pytest_report.results.is_empty()
        && pyrn_report.results.is_empty()
        && (!pytest_report.collected_nodeids.is_empty()
            || !pyrn_report.collected_nodeids.is_empty());

    if collect_only_comparison {
        let mut pytest_counts: BTreeMap<String, usize> = BTreeMap::new();
        for raw in &pytest_report.collected_nodeids {
            let norm = normalize_nodeid(raw, project_root);
            if !norm.is_empty() {
                *pytest_counts.entry(norm).or_insert(0) += 1;
            }
        }
        let mut pyrn_counts: BTreeMap<String, usize> = BTreeMap::new();
        for raw in &pyrn_report.collected_nodeids {
            let norm = normalize_nodeid(raw, project_root);
            if !norm.is_empty() {
                *pyrn_counts.entry(norm).or_insert(0) += 1;
            }
        }
        let all_nodes: BTreeSet<&str> = pytest_counts
            .keys()
            .chain(pyrn_counts.keys())
            .map(String::as_str)
            .collect();
        for nid in all_nodes {
            let pt_n = pytest_counts.get(nid).copied().unwrap_or(0);
            let py_n = pyrn_counts.get(nid).copied().unwrap_or(0);
            if pt_n == py_n {
                matched_nodes += pt_n;
            } else if py_n == 0 {
                missing_in_pyrn += 1;
                divergences.push(QualifyDivergence {
                    kind: QualifyDivergenceKind::MissingInPyrn,
                    nodeid: nid.to_owned(),
                    file: extract_repo_file(nid),
                    pytest_outcome: None,
                    pyrn_outcome: None,
                    detail: format!("collected {pt_n} time(s) by pytest, missing in pyrn"),
                });
            } else if pt_n == 0 {
                extra_in_pyrn += 1;
                divergences.push(QualifyDivergence {
                    kind: QualifyDivergenceKind::ExtraInPyrn,
                    nodeid: nid.to_owned(),
                    file: extract_repo_file(nid),
                    pytest_outcome: None,
                    pyrn_outcome: None,
                    detail: format!("collected {py_n} time(s) by pyrn, absent in pytest"),
                });
            } else {
                divergences.push(QualifyDivergence {
                    kind: QualifyDivergenceKind::CountMismatch,
                    nodeid: nid.to_owned(),
                    file: extract_repo_file(nid),
                    pytest_outcome: None,
                    pyrn_outcome: None,
                    detail: format!("collected {pt_n} time(s) by pytest, {py_n} time(s) by pyrn"),
                });
            }
        }
    } else {
        let mut pytest_map: BTreeMap<String, Vec<TestOutcome>> = BTreeMap::new();
        for rec in &pytest_report.results {
            let norm = normalize_nodeid(&rec.nodeid, project_root);
            pytest_map.entry(norm).or_default().push(rec.outcome);
        }
        let mut pyrn_map: BTreeMap<String, Vec<TestOutcome>> = BTreeMap::new();
        for rec in &pyrn_report.results {
            let norm = normalize_nodeid(&rec.nodeid, project_root);
            pyrn_map.entry(norm).or_default().push(rec.outcome);
        }

        let all_nodes: BTreeSet<&str> = pytest_map
            .keys()
            .chain(pyrn_map.keys())
            .map(String::as_str)
            .collect();

        for nid in all_nodes {
            match (pytest_map.get(nid), pyrn_map.get(nid)) {
                (Some(pt), Some(py)) => {
                    if pt.len() == 1 && py.len() == 1 {
                        let o_pt = pt[0];
                        let o_py = py[0];
                        if o_pt == o_py {
                            matched_nodes += 1;
                        } else if is_false_green_outcome(o_pt, o_py) {
                            false_greens += 1;
                            divergences.push(QualifyDivergence {
                                kind: QualifyDivergenceKind::FalseGreen,
                                nodeid: nid.to_owned(),
                                file: extract_repo_file(nid),
                                pytest_outcome: Some(o_pt),
                                pyrn_outcome: Some(o_py),
                                detail: format!(
                                    "false green: pytest={}, pyrn={}",
                                    o_pt.as_str(),
                                    o_py.as_str()
                                ),
                            });
                        } else {
                            outcome_mismatches += 1;
                            divergences.push(QualifyDivergence {
                                kind: QualifyDivergenceKind::OutcomeMismatch,
                                nodeid: nid.to_owned(),
                                file: extract_repo_file(nid),
                                pytest_outcome: Some(o_pt),
                                pyrn_outcome: Some(o_py),
                                detail: format!(
                                    "outcome mismatch: pytest={}, pyrn={}",
                                    o_pt.as_str(),
                                    o_py.as_str()
                                ),
                            });
                        }
                    } else {
                        let pt_sorted = sorted_outcomes(pt);
                        let py_sorted = sorted_outcomes(py);
                        if pt_sorted == py_sorted {
                            matched_nodes += pt.len();
                        } else {
                            let pt_failures = pt.iter().filter(|o| o.is_failure()).count();
                            let py_failures = py.iter().filter(|o| o.is_failure()).count();
                            if pt_failures > py_failures {
                                false_greens += 1;
                                divergences.push(QualifyDivergence {
                                    kind: QualifyDivergenceKind::FalseGreen,
                                    nodeid: nid.to_owned(),
                                    file: extract_repo_file(nid),
                                    pytest_outcome: first_failing_outcome(pt)
                                        .or_else(|| pt.first().copied()),
                                    pyrn_outcome: first_non_failing_outcome(py)
                                        .or_else(|| py.first().copied()),
                                    detail: format!(
                                        "false green: pytest=[{}], pyrn=[{}]",
                                        format_outcomes(pt),
                                        format_outcomes(py)
                                    ),
                                });
                            } else if pt.len() != py.len() {
                                divergences.push(QualifyDivergence {
                                    kind: QualifyDivergenceKind::CountMismatch,
                                    nodeid: nid.to_owned(),
                                    file: extract_repo_file(nid),
                                    pytest_outcome: pt.first().copied(),
                                    pyrn_outcome: py.first().copied(),
                                    detail: format!(
                                        "execution count mismatch: pytest ran {} time(s) [{}], pyrn ran {} time(s) [{}]",
                                        pt.len(),
                                        format_outcomes(pt),
                                        py.len(),
                                        format_outcomes(py)
                                    ),
                                });
                            } else {
                                outcome_mismatches += 1;
                                divergences.push(QualifyDivergence {
                                    kind: QualifyDivergenceKind::OutcomeMismatch,
                                    nodeid: nid.to_owned(),
                                    file: extract_repo_file(nid),
                                    pytest_outcome: pt.first().copied(),
                                    pyrn_outcome: py.first().copied(),
                                    detail: format!(
                                        "outcome mismatch: pytest=[{}], pyrn=[{}]",
                                        format_outcomes(pt),
                                        format_outcomes(py)
                                    ),
                                });
                            }
                        }
                    }
                }
                (Some(pt), None) => {
                    missing_in_pyrn += 1;
                    let rep_outcome = first_failing_outcome(pt).or_else(|| pt.first().copied());
                    divergences.push(QualifyDivergence {
                        kind: QualifyDivergenceKind::MissingInPyrn,
                        nodeid: nid.to_owned(),
                        file: extract_repo_file(nid),
                        pytest_outcome: rep_outcome,
                        pyrn_outcome: None,
                        detail: format!(
                            "missing in pyrn (pytest outcome: {})",
                            format_outcomes(pt)
                        ),
                    });
                }
                (None, Some(py)) => {
                    extra_in_pyrn += 1;
                    let rep_outcome = first_failing_outcome(py).or_else(|| py.first().copied());
                    divergences.push(QualifyDivergence {
                        kind: QualifyDivergenceKind::ExtraInPyrn,
                        nodeid: nid.to_owned(),
                        file: extract_repo_file(nid),
                        pytest_outcome: None,
                        pyrn_outcome: rep_outcome,
                        detail: format!(
                            "extra node in pyrn not present in pytest (pyrn outcome: {})",
                            format_outcomes(py)
                        ),
                    });
                }
                (None, None) => unreachable!(),
            }
        }

        // Guard against early termination (e.g. `pytest.exit()` during execution) masking
        // unexecuted collection differences when executed partial `results` happen to match.
        let keep_duplicates_dedup_only = pytest_report.total_collected
            == pytest_report.results.len()
            && pyrn_report.total_collected == pyrn_map.len()
            && pytest_report.results.len() == pyrn_report.results.len()
            && pytest_map.len() == pyrn_map.len();
        if pytest_report.total_collected != pyrn_report.total_collected
            && !keep_duplicates_dedup_only
            && missing_in_pyrn == 0
            && extra_in_pyrn == 0
            && !divergences.iter().any(|d| {
                matches!(
                    d.kind,
                    QualifyDivergenceKind::CountMismatch
                        | QualifyDivergenceKind::CollectionErrorMismatch
                )
            })
        {
            divergences.push(QualifyDivergence {
                kind: QualifyDivergenceKind::CountMismatch,
                nodeid: String::new(),
                file: None,
                pytest_outcome: None,
                pyrn_outcome: None,
                detail: format!(
                    "collected test count mismatch: pytest collected {}, pyrn collected {}",
                    pytest_report.total_collected, pyrn_report.total_collected
                ),
            });
        }
    }

    // Compare module/collector-level collection skips (e.g. `pytest.skip(..., allow_module_level=True)`).
    let pytest_skips: BTreeSet<String> = pytest_report
        .collection_skips
        .keys()
        .map(|k| normalize_nodeid(k, project_root))
        .filter(|k| !k.is_empty())
        .collect();
    let pyrn_skips: BTreeSet<String> = pyrn_report
        .collection_skips
        .keys()
        .map(|k| normalize_nodeid(k, project_root))
        .filter(|k| !k.is_empty())
        .collect();
    for nid in pytest_skips.difference(&pyrn_skips) {
        missing_in_pyrn += 1;
        divergences.push(QualifyDivergence {
            kind: QualifyDivergenceKind::MissingInPyrn,
            nodeid: nid.clone(),
            file: extract_repo_file(nid),
            pytest_outcome: Some(TestOutcome::Skipped),
            pyrn_outcome: None,
            detail: "collection skip recorded by pytest but missing in pyrn".to_owned(),
        });
    }
    for nid in pyrn_skips.difference(&pytest_skips) {
        extra_in_pyrn += 1;
        divergences.push(QualifyDivergence {
            kind: QualifyDivergenceKind::ExtraInPyrn,
            nodeid: nid.clone(),
            file: extract_repo_file(nid),
            pytest_outcome: None,
            pyrn_outcome: Some(TestOutcome::Skipped),
            detail: "collection skip recorded by pyrn but absent in pytest".to_owned(),
        });
    }

    // Compare collection error presence and attributable files.
    let pt_has_ce = !pytest_report.collection_errors.is_empty();
    let py_has_ce = !pyrn_report.collection_errors.is_empty();
    if pt_has_ce || py_has_ce {
        let pt_ce_files: BTreeSet<String> = pytest_report
            .collection_errors
            .iter()
            .filter_map(|e| extract_file_from_collection_error(e, project_root))
            .collect();
        let py_ce_files: BTreeSet<String> = pyrn_report
            .collection_errors
            .iter()
            .filter_map(|e| extract_file_from_collection_error(e, project_root))
            .collect();
        let mut emitted_ce_diff = false;
        for file in pt_ce_files.difference(&py_ce_files) {
            emitted_ce_diff = true;
            divergences.push(QualifyDivergence {
                kind: QualifyDivergenceKind::CollectionErrorMismatch,
                nodeid: file.clone(),
                file: Some(file.clone()),
                pytest_outcome: Some(TestOutcome::Error),
                pyrn_outcome: None,
                detail: format!("collection error in pytest for '{file}' not reported by pyrn"),
            });
        }
        for file in py_ce_files.difference(&pt_ce_files) {
            emitted_ce_diff = true;
            divergences.push(QualifyDivergence {
                kind: QualifyDivergenceKind::CollectionErrorMismatch,
                nodeid: file.clone(),
                file: Some(file.clone()),
                pytest_outcome: None,
                pyrn_outcome: Some(TestOutcome::Error),
                detail: format!("collection error in pyrn for '{file}' not reported by pytest"),
            });
        }
        if !emitted_ce_diff && pt_has_ce != py_has_ce {
            let summary = if pt_has_ce {
                format!(
                    "pytest reported {} collection error(s) (e.g. {}), pyrn reported 0",
                    pytest_report.collection_errors.len(),
                    summarize_error_line(&pytest_report.collection_errors[0])
                )
            } else {
                format!(
                    "pyrn reported {} collection error(s) (e.g. {}), pytest reported 0",
                    pyrn_report.collection_errors.len(),
                    summarize_error_line(&pyrn_report.collection_errors[0])
                )
            };
            divergences.push(QualifyDivergence {
                kind: QualifyDivergenceKind::CollectionErrorMismatch,
                nodeid: String::new(),
                file: None,
                pytest_outcome: pt_has_ce.then_some(TestOutcome::Error),
                pyrn_outcome: py_has_ce.then_some(TestOutcome::Error),
                detail: summary,
            });
        }
    }

    // Check overall exit-code parity.
    if pytest_report.exit_code != pyrn_report.exit_code {
        divergences.push(QualifyDivergence {
            kind: QualifyDivergenceKind::ExitCodeMismatch,
            nodeid: String::new(),
            file: None,
            pytest_outcome: None,
            pyrn_outcome: None,
            detail: format!(
                "exit code mismatch: pytest exited {}, pyrn exited {}",
                pytest_report.exit_code, pyrn_report.exit_code
            ),
        });
    }

    // Collect deduplicated repo-relative diverging files as quarantine candidates.
    let mut by_file: BTreeMap<String, (usize, bool, BTreeSet<QualifyDivergenceKind>)> =
        BTreeMap::new();
    for div in &divergences {
        if let Some(ref file) = div.file {
            let entry = by_file
                .entry(file.clone())
                .or_insert_with(|| (0, false, BTreeSet::new()));
            entry.0 += 1;
            if div.kind == QualifyDivergenceKind::FalseGreen {
                entry.1 = true;
            }
            entry.2.insert(div.kind);
        }
    }
    let quarantine_candidates: Vec<QualifyFileCandidate> = by_file
        .into_iter()
        .map(
            |(path, (divergence_count, has_false_green, kinds))| QualifyFileCandidate {
                path,
                divergence_count,
                has_false_green,
                kinds: kinds.into_iter().collect(),
            },
        )
        .collect();

    let (ok, exit_code) = if !divergences.is_empty() {
        (false, 1)
    } else if pytest_report.exit_code == 5 && pyrn_report.exit_code == 5 {
        (false, 5)
    } else if matches!(pytest_report.exit_code, 2..=4)
        || pytest_report.verdict == ExecVerdict::ConfigError
        || pyrn_report.verdict == ExecVerdict::ConfigError
    {
        (false, 2)
    } else {
        (true, 0)
    };

    QualifyReport {
        ok,
        exit_code,
        pytest: QualifyLegSummary::from_report(pytest_report),
        pyrn: QualifyLegSummary::from_report(pyrn_report),
        timing: QualifyTiming::from_wall_ms(pytest_report.wall_ms, pyrn_report.wall_ms),
        matched_nodes,
        false_greens,
        missing_in_pyrn,
        extra_in_pyrn,
        outcome_mismatches,
        divergences,
        quarantine_candidates,
    }
}

fn flag_takes_separate_value(tok: &str) -> bool {
    matches!(
        tok,
        "-c" | "--config-file"
            | "-k"
            | "--keyword"
            | "-m"
            | "-o"
            | "--override-ini"
            | "-p"
            | "-r"
            | "-W"
            | "--pythonwarnings"
            | "--rootdir"
            | "--confcutdir"
            | "--basetemp"
            | "--tb"
            | "--capture"
            | "--color"
            | "--durations"
            | "--doctest-glob"
            | "--ignore"
            | "--ignore-glob"
            | "--deselect"
            | "--maxfail"
            | "--import-mode"
    )
}

fn short_cluster_contains_exitfirst(tok: &str) -> bool {
    let Some(rest) = tok.strip_prefix('-') else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('-') {
        return false;
    }
    for ch in rest.chars() {
        if ch == 'x' {
            return true;
        }
        // Stop once a value-taking short option consumes the rest of the token (e.g. `-rx` / `-rxs`).
        if matches!(ch, 'c' | 'k' | 'm' | 'n' | 'o' | 'p' | 'r' | 'W') {
            return false;
        }
    }
    false
}

fn is_fail_fast_token(tok: &str, next: Option<&str>) -> bool {
    if tok == "--exitfirst" || short_cluster_contains_exitfirst(tok) {
        return true;
    }
    if tok == "--maxfail" {
        return next.map(str::trim) != Some("0");
    }
    if let Some(val) = tok.strip_prefix("--maxfail=") {
        return val.trim() != "0";
    }
    false
}

fn is_collect_only_token(tok: &str) -> bool {
    matches!(tok, "--collect-only" | "--collectonly" | "--co")
}

fn is_interactive_or_inspection_token(tok: &str) -> bool {
    matches!(
        tok,
        "--pdb" | "--trace" | "--markers" | "--fixtures" | "--funcargs" | "--fixtures-per-test"
    )
}

fn is_stateful_selection_token(tok: &str) -> bool {
    matches!(
        tok,
        "--lf"
            | "--last-failed"
            | "--ff"
            | "--failed-first"
            | "--nf"
            | "--new-first"
            | "--sw"
            | "--stepwise"
            | "--sw-skip"
            | "--stepwise-skip"
            | "--sw-reset"
            | "--stepwise-reset"
            | "--lfnf"
            | "--last-failed-no-failures"
            | "--cache-clear"
            | "--cache-show"
    ) || tok.starts_with("--lfnf=")
        || tok.starts_with("--last-failed-no-failures=")
        || tok.starts_with("--cache-show=")
}

fn is_report_flag_token(tok: &str) -> bool {
    matches!(
        tok,
        "--cov"
            | "--cov-report"
            | "--cov-config"
            | "--cov-fail-under"
            | "--cov-branch"
            | "--cov-append"
            | "--no-cov"
            | "--junitxml"
            | "--junit-xml"
    ) || tok.starts_with("--cov=")
        || tok.starts_with("--cov-")
        || tok.starts_with("--junitxml=")
        || tok.starts_with("--junit-xml=")
}

fn is_xdist_flag_token(tok: &str) -> bool {
    matches!(tok, "-n" | "--numprocesses")
        || tok.starts_with("--numprocesses=")
        || (tok.starts_with("-n") && tok.len() > 2 && !tok.starts_with("--"))
}

fn validate_qualify_token_stream(
    tokens: &[String],
    source: &str,
    reject_report_and_xdist: bool,
    collect_only: &mut bool,
) -> Result<()> {
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if tok == "--" {
            break;
        }
        if is_interactive_or_inspection_token(tok) {
            bail!(
                "pyrn qualify cannot run interactive debugging or pytest inspection flag '{tok}' from {source}"
            );
        }
        if is_stateful_selection_token(tok) {
            bail!(
                "pyrn qualify does not support stateful pytest selection/cache flag '{tok}' from {source} because both backends must execute the exact same selection"
            );
        }
        if is_fail_fast_token(tok, tokens.get(i + 1).map(String::as_str)) {
            bail!(
                "pyrn qualify does not support fail-fast flag '{tok}' from {source} because early termination can hide unexecuted collection or outcome divergences"
            );
        }
        if reject_report_and_xdist && is_report_flag_token(tok) {
            bail!(
                "pyrn qualify does not support coverage or JUnit report flag '{tok}' from {source}; omit report flags when running differential parity checks"
            );
        }
        if reject_report_and_xdist && is_xdist_flag_token(tok) {
            bail!(
                "pyrn qualify does not accept pytest-xdist flag '{tok}' from {source}; pass `-w/--workers` directly to `pyrn qualify`"
            );
        }
        if is_collect_only_token(tok) {
            *collect_only = true;
            i += 1;
            continue;
        }
        if flag_takes_separate_value(tok) {
            i += if i + 1 < tokens.len() { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    Ok(())
}

fn validate_and_normalize_qualify_extra_args(
    args: &mut Vec<String>,
    collect_only: &mut bool,
) -> Result<()> {
    if has_interactive_or_inspection_flag(args) {
        bail!(
            "pyrn qualify cannot run interactive debugging or pytest inspection flags (--pdb, --trace, --markers, --fixtures)"
        );
    }
    validate_qualify_token_stream(args, "passthrough arguments", true, collect_only)?;

    let mut normalized = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" {
            normalized.extend(args[i..].iter().cloned());
            break;
        }
        if is_collect_only_token(tok) {
            *collect_only = true;
            i += 1;
            continue;
        }
        if flag_takes_separate_value(tok) {
            normalized.push(args[i].clone());
            if i + 1 < args.len() {
                normalized.push(args[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        normalized.push(args[i].clone());
        i += 1;
    }
    *args = normalized;
    Ok(())
}

fn parse_ini_override_value(raw: &str, key: &str) -> Option<String> {
    let (k, v) = raw.split_once('=')?;
    if !k.trim().eq_ignore_ascii_case(key) {
        return None;
    }
    let trimmed = v.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn extract_last_ini_override(sources: &[&[String]], key: &str) -> Option<String> {
    let mut found = None;
    for tokens in sources {
        let mut i = 0usize;
        while i < tokens.len() {
            let tok = tokens[i].as_str();
            if tok == "--" {
                break;
            }
            if matches!(tok, "-o" | "--override-ini") {
                if let Some(val) = tokens.get(i + 1)
                    && let Some(parsed) = parse_ini_override_value(val, key)
                {
                    found = Some(parsed);
                }
                i += if i + 1 < tokens.len() { 2 } else { 1 };
                continue;
            }
            if let Some(rest) = tok.strip_prefix("--override-ini=") {
                if let Some(parsed) = parse_ini_override_value(rest, key) {
                    found = Some(parsed);
                }
                i += 1;
                continue;
            }
            if let Some(rest) = tok.strip_prefix("-o")
                && !tok.starts_with("--")
                && !rest.is_empty()
            {
                if let Some(parsed) = parse_ini_override_value(rest, key) {
                    found = Some(parsed);
                }
                i += 1;
                continue;
            }
            if flag_takes_separate_value(tok) {
                i += if i + 1 < tokens.len() { 2 } else { 1 };
                continue;
            }
            i += 1;
        }
    }
    found
}

fn extract_last_rootdir(sources: &[&[String]]) -> Option<String> {
    let mut found = None;
    for tokens in sources {
        let mut i = 0usize;
        while i < tokens.len() {
            let tok = tokens[i].as_str();
            if tok == "--" {
                break;
            }
            if tok == "--rootdir" {
                if let Some(val) = tokens.get(i + 1) {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        found = Some(trimmed.to_owned());
                    }
                }
                i += if i + 1 < tokens.len() { 2 } else { 1 };
                continue;
            }
            if let Some(rest) = tok.strip_prefix("--rootdir=") {
                let trimmed = rest.trim();
                if !trimmed.is_empty() {
                    found = Some(trimmed.to_owned());
                }
                i += 1;
                continue;
            }
            if flag_takes_separate_value(tok) {
                i += if i + 1 < tokens.len() { 2 } else { 1 };
                continue;
            }
            i += 1;
        }
    }
    found
}

fn read_cache_dir_from_config_file(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if file_name.ends_with(".toml") {
        let doc: toml::Value = toml::from_str(&text).ok()?;
        let raw = doc
            .get("tool")
            .and_then(|t| t.get("pytest"))
            .and_then(|p| {
                p.get("ini_options")
                    .and_then(|ini| ini.get("cache_dir"))
                    .or_else(|| p.get("cache_dir"))
            })
            .or_else(|| doc.get("pytest").and_then(|p| p.get("cache_dir")))
            .and_then(toml::Value::as_str)?;
        let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
        return (!trimmed.is_empty()).then(|| trimmed.to_owned());
    }

    let mut in_pytest_section = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let section = trimmed[1..trimmed.len() - 1].trim();
            in_pytest_section = section.eq_ignore_ascii_case("pytest")
                || section.eq_ignore_ascii_case("tool:pytest");
            continue;
        }
        if !in_pytest_section {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=').or_else(|| trimmed.split_once(':'))
            && k.trim().eq_ignore_ascii_case("cache_dir")
        {
            let val = v.trim().trim_matches(|c| c == '"' || c == '\'').trim();
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn resolve_initial_pytest_cache_dir(
    project_root: &Path,
    invocation_dir: Option<&str>,
    pyrn_cfg: &PyrnConfig,
    config_file: Option<&Path>,
    config_addopts: &[String],
    env_addopts: &[String],
    extra_args: &[String],
) -> PathBuf {
    let sources = [config_addopts, env_addopts, extra_args];
    let exec_cwd = match invocation_dir {
        Some(rel) if !rel.is_empty() => project_root.join(rel),
        _ => project_root.to_path_buf(),
    };
    let resolved_cfg_file = config_file
        .map(|p| {
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                let from_cwd = exec_cwd.join(p);
                if from_cwd.exists() {
                    from_cwd
                } else {
                    project_root.join(p)
                }
            }
        })
        .or_else(|| {
            pyrn_cfg
                .pytest_config_source
                .as_deref()
                .map(|src| project_root.join(src))
                .filter(|p| p.is_file())
        });

    let rootpath = if let Some(raw_root) = extract_last_rootdir(&sources) {
        let p = PathBuf::from(raw_root);
        if p.is_absolute() { p } else { exec_cwd.join(p) }
    } else if config_file.is_some()
        && let Some(parent) = resolved_cfg_file.as_deref().and_then(Path::parent)
    {
        parent.to_path_buf()
    } else {
        project_root.to_path_buf()
    };

    let raw_cache_dir = extract_last_ini_override(&sources, "cache_dir")
        .or_else(|| {
            resolved_cfg_file
                .as_deref()
                .and_then(read_cache_dir_from_config_file)
        })
        .unwrap_or_else(|| ".pytest_cache".to_owned());

    let candidate = PathBuf::from(&raw_cache_dir);
    if candidate.is_absolute() {
        candidate
    } else {
        rootpath.join(candidate)
    }
}

fn copy_dir_tree_no_symlinks(src: &Path, dst: &Path, depth: usize) -> Result<()> {
    const MAX_CACHE_COPY_DEPTH: usize = 32;
    if depth > MAX_CACHE_COPY_DEPTH {
        return Ok(());
    }
    let meta = match fs::symlink_metadata(src) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).with_context(|| format!("inspect pytest cache '{}'", src.display()));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dst)
        .with_context(|| format!("create isolated pytest cache dir '{}'", dst.display()))?;
    for entry in
        fs::read_dir(src).with_context(|| format!("read pytest cache dir '{}'", src.display()))?
    {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let child_src = entry.path();
        let child_dst = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_dir_tree_no_symlinks(&child_src, &child_dst, depth + 1)?;
        } else if ft.is_file() {
            fs::copy(&child_src, &child_dst).with_context(|| {
                format!(
                    "copy pytest cache file '{}' to '{}'",
                    child_src.display(),
                    child_dst.display()
                )
            })?;
        }
    }
    Ok(())
}

fn insert_ini_override_before_double_dash(args: &mut Vec<String>, override_kv: String) {
    let pos = args.iter().position(|a| a == "--").unwrap_or(args.len());
    args.insert(pos, override_kv);
    args.insert(pos, "-o".to_owned());
}

/// Execute the exact same target selection through both native `pytest` (`BackendMode::Pytest`)
/// and `pyrn` workers (`BackendMode::Pyrn`), returning a structured [`QualifyReport`].
///
/// Both legs run with `--cache`, `--tia`, `--daemon`, `--reruns`, `--trace`, `--lf`, `--ff`,
/// coverage capture, and live/NDJSON output disabled, and each leg uses its own ephemeral
/// `cache_dir` so `LastFailedStore` and timing state never bleed between legs or mutate
/// persistent user state.
pub async fn run_qualify(cfg: &RunConfig) -> Result<QualifyReport> {
    if cfg.maxfail.is_some_and(|n| n > 0) {
        bail!(
            "pyrn qualify does not support fail-fast --maxfail because early termination can hide unexecuted collection or outcome divergences"
        );
    }

    let project_root = clean_canonical_path(
        fs::canonicalize(&cfg.project_root)
            .with_context(|| format!("resolve project_root '{}'", cfg.project_root.display()))?,
    );

    let mut base_cfg = cfg.clone();
    base_cfg.project_root = project_root.clone();
    base_cfg.reruns = 0;
    base_cfg.last_failed = false;
    base_cfg.failed_first = false;
    base_cfg.ndjson = false;
    base_cfg.live_progress = false;
    base_cfg.log_progress = None;
    base_cfg.passthrough_stdout = false;
    base_cfg.trace = false;
    base_cfg.cov_sysmon = false;
    base_cfg.cov_branch = false;
    base_cfg.cov_append = false;
    base_cfg.cov_out = None;
    base_cfg.cov_source.clear();
    base_cfg.cov_include.clear();
    base_cfg.cov_omit.clear();
    base_cfg.cov_config = None;
    base_cfg.cov_report.clear();
    base_cfg.cov_fail_under = None;
    base_cfg.report_outputs.clear();

    let ambient_addopts = std::env::var("PYTEST_ADDOPTS").ok();
    let env_addopts = env_get(&base_cfg.env_overrides, "PYTEST_ADDOPTS")
        .or(ambient_addopts.as_deref())
        .filter(|v| *v != ENV_REMOVE_SENTINEL);
    let ambient_plugins = std::env::var("PYTEST_PLUGINS").ok();
    let env_plugins = env_get(&base_cfg.env_overrides, "PYTEST_PLUGINS")
        .or(ambient_plugins.as_deref())
        .filter(|v| *v != ENV_REMOVE_SENTINEL);
    normalize_run_config_file(
        &mut base_cfg.config_file,
        &mut base_cfg.extra_pytest_args,
        env_addopts,
    )?;

    let pyrn_cfg = PyrnConfig::try_load_from_dir(&project_root)?;
    let (config_addopts_tokens, env_addopts_tokens) = configured_pytest_args(
        &project_root,
        base_cfg.config_file.as_deref(),
        &base_cfg.extra_pytest_args,
        env_addopts,
    );
    let effective_discovery = resolve_effective_discovery_for_project_and_config_root(
        &project_root,
        &project_root,
        &pyrn_cfg,
        base_cfg.config_file.as_deref(),
        &base_cfg.extra_pytest_args,
        EffectiveDiscoveryEnv {
            addopts: env_addopts,
            plugins: env_plugins,
            pythonpath: None,
            invocation_dir: env_get(&base_cfg.env_overrides, INVOCATION_DIR_KEY),
        },
        false,
    );

    validate_qualify_token_stream(
        &config_addopts_tokens,
        "pytest addopts",
        false,
        &mut base_cfg.collect_only,
    )?;
    validate_qualify_token_stream(
        &env_addopts_tokens,
        "PYTEST_ADDOPTS",
        false,
        &mut base_cfg.collect_only,
    )?;
    validate_and_normalize_qualify_extra_args(
        &mut base_cfg.extra_pytest_args,
        &mut base_cfg.collect_only,
    )?;

    // Isolate both PyRN runtime state (`LastFailedStore`, `TimingHistory`) and pytest's own
    // `cache_dir` (`.pytest_cache`) per leg so leg 1 can never mutate leg 2's initial cache state
    // or modify the user's persistent cache.
    let pytest_cache_dir = tempfile::Builder::new()
        .prefix("pyrn-qualify-pytest-")
        .tempdir()
        .context("create isolated cache directory for native pytest leg")?;
    let pyrn_cache_dir = tempfile::Builder::new()
        .prefix("pyrn-qualify-pyrn-")
        .tempdir()
        .context("create isolated cache directory for pyrn leg")?;

    let cacheprovider_disabled = effective_discovery
        .disabled_plugins
        .contains("cacheprovider")
        || effective_discovery
            .disabled_plugins
            .contains("_pytest.cacheprovider");

    let mut pytest_run_cfg = base_cfg.clone();
    pytest_run_cfg.cache_dir = Some(pytest_cache_dir.path().to_path_buf());
    let mut pyrn_run_cfg = base_cfg;
    pyrn_run_cfg.cache_dir = Some(pyrn_cache_dir.path().to_path_buf());

    if !cacheprovider_disabled {
        let invocation_dir = env_get(&pyrn_run_cfg.env_overrides, INVOCATION_DIR_KEY);
        let initial_pytest_cache = resolve_initial_pytest_cache_dir(
            &project_root,
            invocation_dir,
            &pyrn_cfg,
            pyrn_run_cfg.config_file.as_deref(),
            &config_addopts_tokens,
            &env_addopts_tokens,
            &pyrn_run_cfg.extra_pytest_args,
        );
        let pytest_leg_cache = pytest_cache_dir.path().join("pytest-cache");
        let pyrn_leg_cache = pyrn_cache_dir.path().join("pytest-cache");
        fs::create_dir_all(&pytest_leg_cache)
            .context("create isolated pytest cache directory for native pytest leg")?;
        fs::create_dir_all(&pyrn_leg_cache)
            .context("create isolated pytest cache directory for pyrn leg")?;
        copy_dir_tree_no_symlinks(&initial_pytest_cache, &pytest_leg_cache, 0)?;
        copy_dir_tree_no_symlinks(&initial_pytest_cache, &pyrn_leg_cache, 0)?;

        insert_ini_override_before_double_dash(
            &mut pytest_run_cfg.extra_pytest_args,
            format!(
                "cache_dir={}",
                pytest_leg_cache.to_string_lossy().replace('\\', "/")
            ),
        );
        insert_ini_override_before_double_dash(
            &mut pyrn_run_cfg.extra_pytest_args,
            format!(
                "cache_dir={}",
                pyrn_leg_cache.to_string_lossy().replace('\\', "/")
            ),
        );
    }

    let pytest_opts = UnifiedRunOptions {
        run: pytest_run_cfg,
        backend: Some(BackendMode::Pytest),
        daemon: false,
        tia: false,
        cache: false,
        disable_hybrid_lane: true,
        ..Default::default()
    };

    let pyrn_opts = UnifiedRunOptions {
        run: pyrn_run_cfg,
        backend: Some(BackendMode::Pyrn),
        daemon: false,
        tia: false,
        cache: false,
        disable_hybrid_lane: true,
        ..Default::default()
    };

    let pytest_outcome = execute_unified_run_with_empty_exit_code(&pytest_opts, None, 5).await?;
    let pyrn_outcome = execute_unified_run_with_empty_exit_code(&pyrn_opts, None, 5).await?;

    // Surface pytest CLI usage/internal errors that hit both legs as operational errors (exit 2).
    if matches!(pytest_outcome.report.exit_code, 3 | 4)
        && (matches!(pyrn_outcome.report.exit_code, 2..=4)
            || pyrn_outcome.report.verdict == ExecVerdict::ConfigError)
    {
        let detail = pytest_outcome
            .report
            .collection_errors
            .first()
            .map(|e| summarize_error_line(e))
            .unwrap_or_else(|| format!("exit code {}", pytest_outcome.report.exit_code));
        bail!("pytest invocation failed in both backends: {detail}");
    }

    Ok(compare_qualify_reports(
        &pytest_outcome.report,
        &pyrn_outcome.report,
        Some(&project_root),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ConfidenceTier, ResourceLane, SlotRole, TestRecord};
    use crate::supervisor::empty_report;

    fn make_record(nodeid: &str, outcome: TestOutcome) -> TestRecord {
        TestRecord {
            nodeid: nodeid.to_owned(),
            outcome,
            setup_ms: 1.0,
            call_ms: 2.0,
            teardown_ms: 0.5,
            total_ms: 3.5,
            worker_id: "w0".to_owned(),
            lane: ResourceLane::Hermetic,
            fast_path: false,
            attempts: 1,
            longrepr: None,
        }
    }

    fn make_report(
        mode: &str,
        wall_ms: u64,
        exit_code: i32,
        records: Vec<TestRecord>,
    ) -> RunReport {
        let mut rep = empty_report(
            mode,
            SlotRole::Verify,
            ConfidenceTier::FullVerified,
            1,
            "test",
            wall_ms,
            0,
        );
        rep.exit_code = exit_code;
        rep.total_collected = records.len();
        rep.tests_selected = records.len();
        for rec in &records {
            match rec.outcome {
                TestOutcome::Passed => rep.passed += 1,
                TestOutcome::Failed => rep.failed += 1,
                TestOutcome::Skipped => rep.skipped += 1,
                TestOutcome::Xfailed => rep.xfailed += 1,
                TestOutcome::Xpassed => rep.xpassed += 1,
                TestOutcome::Error => rep.errors += 1,
                TestOutcome::TimedOut => rep.timed_out += 1,
                TestOutcome::Crashed => rep.crashed += 1,
                TestOutcome::Flaky => rep.flaky += 1,
                TestOutcome::Cached => rep.tests_cached += 1,
            }
        }
        rep.results = records;
        rep
    }

    #[test]
    fn matching_outcomes_across_all_variants_qualify_with_exact_speedup() {
        let records = vec![
            make_record("./tests\\test_a.py::test_pass", TestOutcome::Passed),
            make_record("tests/test_a.py::test_fail", TestOutcome::Failed),
            make_record("tests/test_a.py::test_err", TestOutcome::Error),
            make_record("tests/test_b.py::test_skip", TestOutcome::Skipped),
            make_record("tests/test_b.py::test_xfail", TestOutcome::Xfailed),
            make_record("tests/test_b.py::test_xpass", TestOutcome::Xpassed),
            make_record("tests/test_b.py::test_timeout", TestOutcome::TimedOut),
        ];
        let pyrn_records = vec![
            make_record("tests/test_a.py::test_pass", TestOutcome::Passed),
            make_record("tests/test_a.py::test_fail", TestOutcome::Failed),
            make_record("tests/test_a.py::test_err", TestOutcome::Error),
            make_record("tests/test_b.py::test_skip", TestOutcome::Skipped),
            make_record("tests/test_b.py::test_xfail", TestOutcome::Xfailed),
            make_record("tests/test_b.py::test_xpass", TestOutcome::Xpassed),
            make_record("tests/test_b.py::test_timeout", TestOutcome::TimedOut),
        ];
        let pt = make_report("pytest", 1000, 1, records);
        let py = make_report("cold", 400, 1, pyrn_records);

        let report = compare_qualify_reports(&pt, &py, None);
        assert!(report.ok, "{report:?}");
        assert_eq!(report.exit_code, 0);
        assert_eq!(report.matched_nodes, 7);
        assert_eq!(report.false_greens, 0);
        assert_eq!(report.missing_in_pyrn, 0);
        assert_eq!(report.extra_in_pyrn, 0);
        assert_eq!(report.outcome_mismatches, 0);
        assert!(report.divergences.is_empty());
        assert!(report.quarantine_candidates.is_empty());
        assert_eq!(report.timing.pytest_ms, 1000);
        assert_eq!(report.timing.pyrn_ms, 400);
        assert!((report.timing.speedup.unwrap() - 2.5).abs() < 1e-9);
    }

    #[test]
    fn false_green_and_outcome_mismatch_hard_fail_and_deduplicate_candidates() {
        let pt = make_report(
            "pytest",
            500,
            1,
            vec![
                make_record("tests/test_fg.py::test_fail_to_pass", TestOutcome::Failed),
                make_record("tests/test_fg.py::test_err_to_skip", TestOutcome::Error),
                make_record(
                    "tests/test_fg.py::test_timeout_to_pass",
                    TestOutcome::TimedOut,
                ),
                make_record(
                    "tests/test_mismatch.py::test_pass_to_fail",
                    TestOutcome::Passed,
                ),
            ],
        );
        let py = make_report(
            "cold",
            250,
            1,
            vec![
                make_record("tests/test_fg.py::test_fail_to_pass", TestOutcome::Passed),
                make_record("tests/test_fg.py::test_err_to_skip", TestOutcome::Skipped),
                make_record(
                    "tests/test_fg.py::test_timeout_to_pass",
                    TestOutcome::Passed,
                ),
                make_record(
                    "tests/test_mismatch.py::test_pass_to_fail",
                    TestOutcome::Failed,
                ),
            ],
        );

        let report = compare_qualify_reports(&pt, &py, None);
        assert!(!report.ok);
        assert_eq!(report.exit_code, 1);
        assert_eq!(report.false_greens, 3);
        assert_eq!(report.outcome_mismatches, 1);
        assert_eq!(report.quarantine_candidates.len(), 2);
        assert_eq!(report.quarantine_candidates[0].path, "tests/test_fg.py");
        assert_eq!(report.quarantine_candidates[0].divergence_count, 3);
        assert!(report.quarantine_candidates[0].has_false_green);
        assert_eq!(
            report.quarantine_candidates[0].kinds,
            vec![QualifyDivergenceKind::FalseGreen]
        );
        assert_eq!(
            report.quarantine_candidates[1].path,
            "tests/test_mismatch.py"
        );
        assert_eq!(report.quarantine_candidates[1].divergence_count, 1);
        assert!(!report.quarantine_candidates[1].has_false_green);
        assert_eq!(
            report.quarantine_candidates[1].kinds,
            vec![QualifyDivergenceKind::OutcomeMismatch]
        );
    }

    #[test]
    fn missing_extra_and_exit_code_mismatch_hard_fail() {
        let pt = make_report(
            "pytest",
            100,
            0,
            vec![
                make_record("tests/test_a.py::test_keep", TestOutcome::Passed),
                make_record("tests/test_drop.py::test_dropped", TestOutcome::Passed),
            ],
        );
        let py = make_report(
            "cold",
            0,
            0,
            vec![
                make_record("tests/test_a.py::test_keep", TestOutcome::Passed),
                make_record("tests/test_extra.py::test_bonus", TestOutcome::Passed),
            ],
        );

        let report = compare_qualify_reports(&pt, &py, None);
        assert!(!report.ok);
        assert_eq!(report.exit_code, 1);
        assert_eq!(report.matched_nodes, 1);
        assert_eq!(report.missing_in_pyrn, 1);
        assert_eq!(report.extra_in_pyrn, 1);
        assert_eq!(report.timing.speedup, None);
        let paths: Vec<&str> = report
            .quarantine_candidates
            .iter()
            .map(|c| c.path.as_str())
            .collect();
        assert_eq!(paths, vec!["tests/test_drop.py", "tests/test_extra.py"]);

        // Pure exit-code mismatch even when executed records match still hard-fails.
        let pt_exit = make_report(
            "pytest",
            100,
            1,
            vec![make_record(
                "tests/test_a.py::test_keep",
                TestOutcome::Passed,
            )],
        );
        let py_exit = make_report(
            "cold",
            50,
            0,
            vec![make_record(
                "tests/test_a.py::test_keep",
                TestOutcome::Passed,
            )],
        );
        let exit_report = compare_qualify_reports(&pt_exit, &py_exit, None);
        assert!(!exit_report.ok);
        assert_eq!(exit_report.exit_code, 1);
        assert!(
            exit_report
                .divergences
                .iter()
                .any(|d| d.kind == QualifyDivergenceKind::ExitCodeMismatch)
        );
    }

    #[test]
    fn normalize_nodeid_preserves_parametrize_backslashes() {
        assert_eq!(
            normalize_nodeid(r".\tests\sub\test_param.py::test_rx[a\b]", None),
            r"tests/sub/test_param.py::test_rx[a\b]"
        );
    }

    #[test]
    fn extra_args_validation_rejects_stateful_and_interactive_flags_and_normalizes_collect_only() {
        let mut co = vec!["-k".to_owned(), "smoke".to_owned(), "--co".to_owned()];
        let mut collect_only = false;
        validate_and_normalize_qualify_extra_args(&mut co, &mut collect_only).unwrap();
        assert!(collect_only);
        assert_eq!(co, vec!["-k", "smoke"]);

        let mut legacy_co = vec!["--collectonly".to_owned(), "-q".to_owned()];
        collect_only = false;
        validate_and_normalize_qualify_extra_args(&mut legacy_co, &mut collect_only).unwrap();
        assert!(collect_only);
        assert_eq!(legacy_co, vec!["-q"]);

        // Value to `-k` matching `--lf` must not be mistaken for a top-level flag.
        let mut kw = vec!["-k".to_owned(), "--lf".to_owned()];
        collect_only = false;
        validate_and_normalize_qualify_extra_args(&mut kw, &mut collect_only).unwrap();
        assert_eq!(kw, vec!["-k", "--lf"]);

        for bad in [
            "--lf",
            "--last-failed",
            "--ff",
            "--stepwise",
            "--sw-skip",
            "--stepwise-reset",
            "--sw-reset",
            "--cache-clear",
            "--cache-show",
            "--cache-show=*",
            "--pdb",
            "--markers",
            "--funcargs",
            "--exitfirst",
            "-x",
            "-vx",
            "-qx",
            "--maxfail=1",
            "--maxfail",
            "--cov=pkg",
            "--junitxml=out.xml",
            "-n",
            "--numprocesses=4",
        ] {
            let mut args = vec![bad.to_owned()];
            let err = validate_and_normalize_qualify_extra_args(&mut args, &mut collect_only)
                .expect_err(bad);
            assert!(!err.to_string().is_empty());
        }

        // `-rx` / `-rxs` (report chars for xfail/skip) and `--maxfail=0` are NOT fail-fast flags.
        let mut allowed = vec![
            "-rxs".to_owned(),
            "--maxfail=0".to_owned(),
            "--maxfail".to_owned(),
            "0".to_owned(),
        ];
        collect_only = false;
        validate_and_normalize_qualify_extra_args(&mut allowed, &mut collect_only).unwrap();
        assert_eq!(allowed, vec!["-rxs", "--maxfail=0", "--maxfail", "0"]);
    }

    #[test]
    fn partial_execution_with_mismatched_total_collected_hard_fails() {
        let mut pt = make_report(
            "pytest",
            100,
            1,
            vec![make_record(
                "tests/test_a.py::test_stop",
                TestOutcome::Failed,
            )],
        );
        pt.total_collected = 5;
        let mut py = make_report(
            "cold",
            80,
            1,
            vec![make_record(
                "tests/test_a.py::test_stop",
                TestOutcome::Failed,
            )],
        );
        py.total_collected = 3;

        let rep = compare_qualify_reports(&pt, &py, None);
        assert!(!rep.ok, "{rep:?}");
        assert_eq!(rep.exit_code, 1);
        assert!(
            rep.divergences
                .iter()
                .any(|d| d.kind == QualifyDivergenceKind::CountMismatch
                    && d.detail.contains("collected test count mismatch")),
            "{:?}",
            rep.divergences
        );
    }

    #[test]
    fn insert_ini_override_places_cache_dir_before_double_dash() {
        let mut args = vec![
            "-k".to_owned(),
            "smoke".to_owned(),
            "--".to_owned(),
            "tests/test_a.py".to_owned(),
        ];
        insert_ini_override_before_double_dash(&mut args, "cache_dir=/tmp/leg".to_owned());
        assert_eq!(
            args,
            vec![
                "-k",
                "smoke",
                "-o",
                "cache_dir=/tmp/leg",
                "--",
                "tests/test_a.py"
            ]
        );
    }
}
