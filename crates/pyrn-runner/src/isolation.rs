//! Per-worker isolation: ephemeral RAII temp directories, deterministic port ranges,
//! sterile environment sanitization, `--cov-sysmon` per-worker coverage shards + combine,
//! and `(role, project_fp, runtime_fp)` cache segregation by [`SlotRole`].

use crate::protocol::SlotRole;
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};

/// Embedded unified Python worker source (keeps the Rust library/binary 100% self-contained).
pub const EMBEDDED_WORKER_PY: &str = include_str!("../python/pyrn_worker.py");

/// Embedded standalone pytest dynamic trace plugin source.
pub const EMBEDDED_TRACE_PLUGIN_PY: &str = include_str!("../python/pytest_pyrn_trace.py");

/// Env vars stripped from every worker to eliminate xdist/pytest/ambient bleed.
const STRIPPED_ENV_KEYS: &[&str] = &[
    "PYTEST_CURRENT_TEST",
    "PYTEST_XDIST_WORKER",
    "PYTEST_XDIST_WORKER_COUNT",
    "PYTEST_XDIST_TESTRUNUID",
    "PYTEST_ADDOPTS",
    "COVERAGE_FILE",
    "COVERAGE_CORE",
    "COV_CORE_SOURCE",
    "COV_CORE_CONFIG",
    "COV_CORE_DATAFILE",
    "FORCE_COLOR",
    "CLICOLOR_FORCE",
];

/// Cache layout segregated by `(role: agent|verify, project_fp, runtime_fp)`.
#[derive(Clone, Debug)]
pub struct CacheLayout {
    pub project_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub worker_script: PathBuf,
    pub sqlite_template_path: PathBuf,
    pub timings_path: PathBuf,
    pub last_failed_path: PathBuf,
    pub daemon_state_path: PathBuf,
    pub cas_db_path: PathBuf,
    pub default_cov_out_path: PathBuf,
    pub project_fp: String,
    pub runtime_fp: String,
    pub env_fingerprint: String,
}

/// Strip Windows extended-length verbatim prefix (`\\?\...`) so child
/// processes like Python, Node.js, and Git receive standard native paths.
#[must_use]
pub fn clean_canonical_path(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\")
            && rest.len() >= 2
            && rest.as_bytes()[1] == b':'
        {
            return PathBuf::from(rest);
        }
    }
    path
}

/// Short OS-temp base directory for ephemeral worker `TMPDIR`/`TEMP` sandboxes.
/// Kept short intentionally to avoid Windows 260-char `MAX_PATH` failures when tests
/// create content-addressed SHA-256 filenames inside `pytest`'s `tmp_path`.
#[must_use]
pub fn short_sandbox_root() -> PathBuf {
    clean_canonical_path(std::env::temp_dir()).join("pr")
}

impl CacheLayout {
    pub fn prepare(
        cache_base: Option<&Path>,
        role: SlotRole,
        project_root: &Path,
        python_exe: &str,
        migrations_hash: &str,
    ) -> Result<Self> {
        let base = match cache_base {
            Some(p) => p.to_path_buf(),
            None => clean_canonical_path(std::env::temp_dir()).join("pyrn-cache"),
        };

        let project_canon = clean_canonical_path(
            fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
        );
        let project_fp = blake3::hash(project_canon.to_string_lossy().as_bytes())
            .to_hex()
            .as_str()[..16]
            .to_owned();

        // Runtime fingerprint (OS + ARCH + python_exe) is stable across code/conftest/migration
        // edits so `run --daemon` and `daemon stop` ALWAYS discover the live daemon and let it
        // recycle workers cleanly on `core_epoch` / `migrations_hash` changes.
        let mut rt_h = blake3::Hasher::new();
        rt_h.update(b"pyrn.runtime.v1\0");
        rt_h.update(std::env::consts::OS.as_bytes());
        rt_h.update(b"\0");
        rt_h.update(std::env::consts::ARCH.as_bytes());
        rt_h.update(b"\0");
        rt_h.update(python_exe.as_bytes());
        let runtime_fp = rt_h.finalize().to_hex().to_string();
        let runtime_short = &runtime_fp[..16];

        let mut env_h = blake3::Hasher::new();
        env_h.update(b"pyrn.env.v1\0");
        env_h.update(runtime_fp.as_bytes());
        env_h.update(b"\0");
        env_h.update(migrations_hash.as_bytes());
        let env_fingerprint = env_h.finalize().to_hex().to_string();

        let project_dir = base.join(role.as_str()).join(&project_fp);
        let runtime_dir = project_dir.join(runtime_short);
        fs::create_dir_all(&runtime_dir)
            .with_context(|| format!("create isolated cache dir {}", runtime_dir.display()))?;

        // Materialize versioned embedded worker script outside target repo.
        let worker_hash_full = blake3::hash(EMBEDDED_WORKER_PY.as_bytes()).to_hex();
        let worker_hash = &worker_hash_full.as_str()[..16];
        let worker_script = runtime_dir.join(format!("pyrn_worker_{worker_hash}.py"));
        if !worker_script.is_file() {
            let tmp = runtime_dir.join(format!(
                "pyrn_worker_{worker_hash}.tmp.{}",
                std::process::id()
            ));
            fs::write(&tmp, EMBEDDED_WORKER_PY)?;
            let _ = fs::rename(&tmp, &worker_script);
        }

        // SQLite template remains strictly keyed by `migrations_hash` so schema edits
        // automatically miss and rebuild a fresh template snapshot!
        let sqlite_template_path = runtime_dir.join(format!(
            "sqlite_template_{}.sqlite3",
            &migrations_hash[..16.min(migrations_hash.len())]
        ));
        let timings_path = project_dir.join("timings.json");
        let last_failed_path = project_dir.join("last_failed.json");
        let daemon_state_path = runtime_dir.join("daemon.json");
        let cas_db_path = project_dir.join("cas_cache.sqlite3");
        let default_cov_out_path = runtime_dir.join("coverage").join(".coverage");

        Ok(Self {
            project_dir,
            runtime_dir,
            worker_script,
            sqlite_template_path,
            timings_path,
            last_failed_path,
            daemon_state_path,
            cas_db_path,
            default_cov_out_path,
            project_fp,
            runtime_fp,
            env_fingerprint,
        })
    }
}

/// Ephemeral isolated workspace directory for one worker process (RAII-cleaned on drop).
#[derive(Debug)]
pub struct WorkerSandbox {
    pub tmp_dir: PathBuf,
    pub port_start: u16,
    pub port_end: u16,
    pub worker_id: String,
    pub cov_data_file: Option<PathBuf>,
}

impl WorkerSandbox {
    pub fn create(
        parent: &Path,
        worker_slot: usize,
        worker_id: &str,
        cov_shard_dir: Option<&Path>,
    ) -> Result<Self> {
        let mut rnd = [0u8; 2];
        let _ = getrandom::fill(&mut rnd);
        let hex = format!("{:02x}{:02x}", rnd[0], rnd[1]);
        // Keep path super short (< 48 chars total) for Windows MAX_PATH safety.
        let tmp_dir = parent.join(format!("w{worker_slot}-{hex}"));
        fs::create_dir_all(&tmp_dir)
            .with_context(|| format!("create worker tmp_dir {}", tmp_dir.display()))?;

        // Deterministic disjoint port block of 100 ports per worker slot in [20000..60000).
        let base_port = 20000u16.saturating_add(((worker_slot % 350) as u16) * 100);
        let port_start = base_port;
        let port_end = base_port.saturating_add(99);

        let cov_data_file = if let Some(dir) = cov_shard_dir {
            fs::create_dir_all(dir)?;
            Some(dir.join(format!(".coverage.{worker_id}-{hex}")))
        } else {
            None
        };

        Ok(Self {
            worker_id: worker_id.to_owned(),
            tmp_dir,
            port_start,
            port_end,
            cov_data_file,
        })
    }

    /// Apply isolated environment variables to a Tokio child command.
    pub fn apply_env(&self, cmd: &mut tokio::process::Command, cov_sysmon: bool) {
        self.apply_env_with_cov_branch(cmd, cov_sysmon, false);
    }

    /// Apply isolated environment variables to a Tokio child command, selecting an appropriate
    /// `COVERAGE_CORE` when coverage capture is active (respecting explicit caller `COVERAGE_CORE`
    /// and letting `coverage.py` choose its branch-capable default core under `--cov-branch`).
    pub fn apply_env_with_cov_branch(
        &self,
        cmd: &mut tokio::process::Command,
        cov_sysmon: bool,
        cov_branch: bool,
    ) {
        self.apply_env_with_options(cmd, cov_sysmon, cov_branch, false);
    }

    /// Apply isolated environment variables to a Tokio child command with optional deterministic
    /// `PYTHONHASHSEED=0` stabilization (only when the caller did not set `PYTHONHASHSEED`).
    pub fn apply_env_with_options(
        &self,
        cmd: &mut tokio::process::Command,
        cov_sysmon: bool,
        cov_branch: bool,
        stable_hash_seed: bool,
    ) {
        let explicit_cov_core = std::env::var("COVERAGE_CORE")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        for key in STRIPPED_ENV_KEYS {
            cmd.env_remove(key);
        }
        cmd.env("TMPDIR", &self.tmp_dir);
        cmd.env("TEMP", &self.tmp_dir);
        cmd.env("TMP", &self.tmp_dir);
        cmd.env("PYTHONDONTWRITEBYTECODE", "1");
        cmd.env("PYTHONFAULTHANDLER", "1");
        cmd.env("PYTHONUNBUFFERED", "1");
        cmd.env("PYTHONUTF8", "1");
        if stable_hash_seed && std::env::var_os("PYTHONHASHSEED").is_none() {
            cmd.env("PYTHONHASHSEED", "0");
        }
        cmd.env("PYRN_WORKER_ID", &self.worker_id);
        cmd.env("PYRN_PORT_START", self.port_start.to_string());
        cmd.env("PYRN_PORT_END", self.port_end.to_string());
        cmd.env(
            "DJANGO_LIVE_TEST_SERVER_ADDRESS",
            format!("127.0.0.1:{}-{}", self.port_start, self.port_end),
        );
        if cov_sysmon {
            if let Some(core) = explicit_cov_core {
                cmd.env("COVERAGE_CORE", core);
            } else if !cov_branch {
                cmd.env("COVERAGE_CORE", "sysmon");
            }
            if let Some(ref cov_file) = self.cov_data_file {
                cmd.env("COVERAGE_FILE", cov_file);
            }
        }
    }
}

impl Drop for WorkerSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.tmp_dir);
    }
}

/// Return `true` when any coverage filter list contains a non-blank entry.
#[must_use]
pub fn has_non_empty_cov_filters(
    cov_source: &[String],
    cov_include: &[String],
    cov_omit: &[String],
) -> bool {
    cov_source
        .iter()
        .chain(cov_include.iter())
        .chain(cov_omit.iter())
        .any(|s| !s.trim().is_empty())
}

/// Validate per-invocation coverage filter combinations before spawning workers.
pub fn validate_cov_filters(cov_source: &[String], cov_include: &[String]) -> Result<()> {
    let has_source = cov_source.iter().any(|s| !s.trim().is_empty());
    let has_include = cov_include.iter().any(|s| !s.trim().is_empty());
    if has_source && has_include {
        bail!(
            "--cov-source and --cov-include are mutually exclusive in coverage.py; use --cov-source (optionally with --cov-omit) or --cov-include"
        );
    }
    Ok(())
}

/// Resolve an optional `--cov-config` path against `project_root` and verify it exists as a file.
pub fn resolve_cov_config(
    project_root: &Path,
    cov_config: Option<&Path>,
) -> Result<Option<PathBuf>> {
    let Some(raw) = cov_config else {
        return Ok(None);
    };
    let resolved = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        project_root.join(raw)
    };
    if !resolved.is_file() {
        bail!(
            "--cov-config file '{}' does not exist or is not a regular file",
            resolved.display()
        );
    }
    Ok(Some(clean_canonical_path(
        fs::canonicalize(&resolved).unwrap_or(resolved),
    )))
}

/// Merge per-worker `.coverage.*` shards cleanly into `target_cov_file` using `<python> -m coverage combine`.
/// Never writes inside `project_root` unless `target_cov_file` explicitly points there.
pub async fn merge_coverage_shards(
    python_exe: &str,
    project_root: &Path,
    shard_dir: &Path,
    target_cov_file: &Path,
) -> Result<Option<PathBuf>> {
    merge_coverage_shards_with_config(python_exe, project_root, shard_dir, target_cov_file, None)
        .await
}

/// Like [`merge_coverage_shards`], forwarding `--rcfile <cov_config>` when an explicit config file
/// was selected for the run.
pub async fn merge_coverage_shards_with_config(
    python_exe: &str,
    project_root: &Path,
    shard_dir: &Path,
    target_cov_file: &Path,
    cov_config: Option<&Path>,
) -> Result<Option<PathBuf>> {
    merge_coverage_shards_with_options(
        python_exe,
        project_root,
        shard_dir,
        target_cov_file,
        cov_config,
        false,
    )
    .await
}

/// Merge per-worker `.coverage.*` shards into `target_cov_file`, optionally forwarding
/// `--rcfile <cov_config>` and appending into an existing coverage data file (`cov_append`).
pub async fn merge_coverage_shards_with_options(
    python_exe: &str,
    project_root: &Path,
    shard_dir: &Path,
    target_cov_file: &Path,
    cov_config: Option<&Path>,
    cov_append: bool,
) -> Result<Option<PathBuf>> {
    let mut shards = Vec::new();
    if let Ok(entries) = fs::read_dir(shard_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".coverage."))
            {
                shards.push(p);
            }
        }
    }

    let resolved_target = if target_cov_file.is_absolute() {
        target_cov_file.to_path_buf()
    } else {
        project_root.join(target_cov_file)
    };

    if shards.is_empty() {
        let _ = fs::remove_dir_all(shard_dir);
        if cov_append && resolved_target.is_file() {
            return Ok(Some(resolved_target));
        }
        return Ok(None);
    }

    if let Some(parent) = resolved_target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let appending_existing = cov_append && resolved_target.is_file();
    if !cov_append {
        let _ = fs::remove_file(&resolved_target);
    }

    let mut cmd = tokio::process::Command::new(python_exe);
    cmd.arg("-m").arg("coverage").arg("combine");
    if appending_existing {
        cmd.arg("--append");
    }
    if let Some(rcfile) = cov_config {
        let resolved_rc = if rcfile.is_absolute() {
            rcfile.to_path_buf()
        } else {
            project_root.join(rcfile)
        };
        cmd.arg("--rcfile").arg(&resolved_rc);
    }
    cmd.arg("--data-file").arg(&resolved_target);
    for s in &shards {
        cmd.arg(s);
    }
    cmd.current_dir(project_root)
        .env("COVERAGE_FILE", &resolved_target)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let output = cmd
        .output()
        .await
        .with_context(|| format!("invoke `{python_exe} -m coverage combine`"));
    // Always clean up ephemeral shard directory after combine finishes.
    let _ = fs::remove_dir_all(shard_dir);
    let output = output?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        let out = String::from_utf8_lossy(&output.stdout);
        bail!("coverage combine failed: {} {}", err.trim(), out.trim());
    }

    Ok(Some(resolved_target))
}

/// Parsed `--cov-report` output specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoverageReportKind {
    /// Suppress default terminal coverage table (`--cov-report=` or `--cov-report=none`).
    None,
    Term {
        show_missing: bool,
        skip_covered: bool,
    },
    Xml {
        output: Option<PathBuf>,
    },
    Json {
        output: Option<PathBuf>,
    },
    Html {
        directory: Option<PathBuf>,
    },
}

/// Result of invoking `python -m coverage` post-merge reporting and threshold checks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoverageReportOutcome {
    pub term_report: Option<String>,
    pub generated_reports: Vec<String>,
    pub threshold_error: Option<String>,
}

/// Parse a single `--cov-report <SPEC>` argument (`""`/`none`, `term`, `term-missing`,
/// `xml[:PATH]`, `json[:PATH]`, `html[:DIR]`, plus optional `:skip-covered` on terminal reports).
pub fn parse_cov_report_spec(raw: &str) -> Result<CoverageReportKind> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(CoverageReportKind::None);
    }
    let (head, tail) = match trimmed.split_once(':') {
        Some((k, rest)) => (k.trim().to_ascii_lowercase(), Some(rest.trim())),
        None => (trimmed.to_ascii_lowercase(), None),
    };
    match head.as_str() {
        "term" | "term-missing" => {
            let show_missing = head == "term-missing";
            let skip_covered = match tail {
                None => false,
                Some(opt) if opt.eq_ignore_ascii_case("skip-covered") => true,
                Some(other) => bail!(
                    "invalid --cov-report modifier '{other}' for '{head}'; only ':skip-covered' is supported"
                ),
            };
            Ok(CoverageReportKind::Term {
                show_missing,
                skip_covered,
            })
        }
        "xml" => match tail {
            None => Ok(CoverageReportKind::Xml { output: None }),
            Some("") => {
                bail!("invalid --cov-report spec '{raw}': missing output path after 'xml:'")
            }
            Some(path) => Ok(CoverageReportKind::Xml {
                output: Some(PathBuf::from(path)),
            }),
        },
        "json" => match tail {
            None => Ok(CoverageReportKind::Json { output: None }),
            Some("") => {
                bail!("invalid --cov-report spec '{raw}': missing output path after 'json:'")
            }
            Some(path) => Ok(CoverageReportKind::Json {
                output: Some(PathBuf::from(path)),
            }),
        },
        "html" => match tail {
            None => Ok(CoverageReportKind::Html { directory: None }),
            Some("") => {
                bail!("invalid --cov-report spec '{raw}': missing output directory after 'html:'")
            }
            Some(dir) => Ok(CoverageReportKind::Html {
                directory: Some(PathBuf::from(dir)),
            }),
        },
        _ => bail!(
            "unsupported --cov-report format '{trimmed}'; expected term, term-missing, xml[:PATH], json[:PATH], or html[:DIR]"
        ),
    }
}

/// Validate and parse all `--cov-report` arguments before executing tests.
pub fn validate_cov_report_specs(specs: &[String]) -> Result<Vec<CoverageReportKind>> {
    let mut parsed = Vec::with_capacity(specs.len());
    for raw in specs {
        parsed.push(parse_cov_report_spec(raw)?);
    }
    Ok(parsed)
}

/// Validate `--cov-fail-under <PCT>` lies in `[0, 100]` and is finite.
pub fn validate_cov_fail_under(fail_under: Option<f64>) -> Result<Option<f64>> {
    let Some(pct) = fail_under else {
        return Ok(None);
    };
    if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
        bail!("--cov-fail-under must be a finite percentage between 0 and 100 (got {pct})");
    }
    Ok(Some(pct))
}

fn extract_cov_threshold_message(stdout: &str, stderr: &str, fail_under: Option<f64>) -> String {
    for src in [stderr, stdout] {
        for line in src.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("Coverage failure")
                || trimmed.to_ascii_lowercase().contains("fail-under")
            {
                return trimmed.to_owned();
            }
        }
    }
    if let Some(pct) = fail_under {
        format!("Coverage failure: total coverage is less than fail-under={pct}")
    } else {
        "Coverage failure: total coverage is less than configured fail_under threshold".to_owned()
    }
}

fn strip_cov_failure_lines(stdout: &str) -> String {
    stdout
        .lines()
        .filter(|line| !line.trim().starts_with("Coverage failure"))
        .collect::<Vec<_>>()
        .join("\n")
        .trim_end()
        .to_owned()
}

/// Execute requested post-merge coverage reports (`term`, `term-missing`, `xml`, `json`, `html`)
/// and enforce `--cov-fail-under` (plus any `fail_under` configured in `.coveragerc`/`pyproject.toml`).
#[allow(clippy::too_many_arguments)]
pub async fn generate_coverage_reports(
    python_exe: &str,
    project_root: &Path,
    data_file: &Path,
    cov_config: Option<&Path>,
    cov_source: &[String],
    cov_include: &[String],
    cov_omit: &[String],
    specs: &[CoverageReportKind],
    fail_under: Option<f64>,
) -> Result<CoverageReportOutcome> {
    let suppress_default_term = specs.iter().any(|s| matches!(s, CoverageReportKind::None));
    let concrete_specs: Vec<&CoverageReportKind> = specs
        .iter()
        .filter(|s| !matches!(s, CoverageReportKind::None))
        .collect();
    if concrete_specs.is_empty() && fail_under.is_none() {
        return Ok(CoverageReportOutcome::default());
    }

    let fallback_term = CoverageReportKind::Term {
        show_missing: false,
        skip_covered: false,
    };
    let effective_specs: Vec<&CoverageReportKind> = if concrete_specs.is_empty() {
        vec![&fallback_term]
    } else {
        concrete_specs
    };
    let store_term_report =
        !(specs.iter().all(|s| matches!(s, CoverageReportKind::None)) && suppress_default_term);

    let resolved_rc = cov_config.map(|rc| {
        if rc.is_absolute() {
            rc.to_path_buf()
        } else {
            project_root.join(rc)
        }
    });
    let has_source = cov_source.iter().any(|s| !s.trim().is_empty());
    let include_csv = if !has_source {
        let items: Vec<&str> = cov_include
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        (!items.is_empty()).then(|| items.join(","))
    } else {
        None
    };
    let omit_csv = {
        let items: Vec<&str> = cov_omit
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        (!items.is_empty()).then(|| items.join(","))
    };

    let mut outcome = CoverageReportOutcome::default();

    for spec in effective_specs {
        let mut cmd = tokio::process::Command::new(python_exe);
        cmd.arg("-m").arg("coverage");

        let (subcmd, artifact_label) = match spec {
            CoverageReportKind::None => continue,
            CoverageReportKind::Term {
                show_missing,
                skip_covered,
            } => {
                cmd.arg("report");
                if *show_missing {
                    cmd.arg("--show-missing");
                }
                if *skip_covered {
                    cmd.arg("--skip-covered");
                }
                ("report", None)
            }
            CoverageReportKind::Xml { output } => {
                let explicit = output.as_deref().map(|raw| {
                    if raw.is_absolute() {
                        raw.to_path_buf()
                    } else {
                        project_root.join(raw)
                    }
                });
                cmd.arg("xml");
                if let Some(ref target) = explicit {
                    if let Some(parent) = target.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        fs::create_dir_all(parent)?;
                    }
                    cmd.arg("-o").arg(target);
                }
                (
                    "xml",
                    Some((
                        "xml",
                        explicit.unwrap_or_else(|| project_root.join("coverage.xml")),
                    )),
                )
            }
            CoverageReportKind::Json { output } => {
                let explicit = output.as_deref().map(|raw| {
                    if raw.is_absolute() {
                        raw.to_path_buf()
                    } else {
                        project_root.join(raw)
                    }
                });
                cmd.arg("json");
                if let Some(ref target) = explicit {
                    if let Some(parent) = target.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        fs::create_dir_all(parent)?;
                    }
                    cmd.arg("-o").arg(target);
                }
                (
                    "json",
                    Some((
                        "json",
                        explicit.unwrap_or_else(|| project_root.join("coverage.json")),
                    )),
                )
            }
            CoverageReportKind::Html { directory } => {
                let explicit = directory.as_deref().map(|raw| {
                    if raw.is_absolute() {
                        raw.to_path_buf()
                    } else {
                        project_root.join(raw)
                    }
                });
                cmd.arg("html");
                if let Some(ref target) = explicit {
                    fs::create_dir_all(target)?;
                    cmd.arg("-d").arg(target);
                }
                (
                    "html",
                    Some((
                        "html",
                        explicit.unwrap_or_else(|| project_root.join("htmlcov")),
                    )),
                )
            }
        };

        cmd.arg("--data-file").arg(data_file);
        if let Some(ref rc) = resolved_rc {
            cmd.arg("--rcfile").arg(rc);
        }
        if let Some(ref inc) = include_csv {
            cmd.arg(format!("--include={inc}"));
        }
        if let Some(ref om) = omit_csv {
            cmd.arg(format!("--omit={om}"));
        }
        if let Some(pct) = fail_under {
            cmd.arg(format!("--fail-under={pct}"));
        }
        cmd.current_dir(project_root)
            .env("COVERAGE_FILE", data_file)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        let output = cmd
            .output()
            .await
            .with_context(|| format!("invoke `{python_exe} -m coverage {subcmd}`"))?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

        match output.status.code() {
            Some(0) => {}
            Some(2) => {
                if outcome.threshold_error.is_none() {
                    outcome.threshold_error =
                        Some(extract_cov_threshold_message(&stdout, &stderr, fail_under));
                }
            }
            other => {
                bail!(
                    "coverage {subcmd} failed (exit {}): {} {}",
                    other.map_or_else(|| "signal".to_owned(), |c| c.to_string()),
                    stderr.trim(),
                    stdout.trim()
                );
            }
        }

        if matches!(spec, CoverageReportKind::Term { .. }) && store_term_report {
            let cleaned = strip_cov_failure_lines(&stdout);
            if !cleaned.is_empty() {
                outcome.term_report = Some(cleaned);
            }
        }
        if let Some((kind, default_path)) = artifact_label {
            let reported = stdout
                .lines()
                .find_map(|line| {
                    let t = line.trim();
                    t.split_once(" report to ")
                        .map(|(_, path)| path.trim().to_owned())
                })
                .unwrap_or_else(|| default_path.display().to_string());
            outcome
                .generated_reports
                .push(format!("{kind} -> {reported}"));
        }
    }

    Ok(outcome)
}

/// Generate a random 128-bit hex session auth token for loopback TCP handshakes.
#[must_use]
pub fn generate_auth_token() -> String {
    let mut buf = [0u8; 16];
    let _ = getrandom::fill(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cov_report_spec_and_fail_under_validation() {
        assert_eq!(
            parse_cov_report_spec("term").unwrap(),
            CoverageReportKind::Term {
                show_missing: false,
                skip_covered: false
            }
        );
        assert_eq!(
            parse_cov_report_spec("term-missing").unwrap(),
            CoverageReportKind::Term {
                show_missing: true,
                skip_covered: false
            }
        );
        assert_eq!(
            parse_cov_report_spec("term-missing:skip-covered").unwrap(),
            CoverageReportKind::Term {
                show_missing: true,
                skip_covered: true
            }
        );
        assert_eq!(
            parse_cov_report_spec("xml").unwrap(),
            CoverageReportKind::Xml { output: None }
        );
        assert_eq!(
            parse_cov_report_spec("xml:reports/cov.xml").unwrap(),
            CoverageReportKind::Xml {
                output: Some(PathBuf::from("reports/cov.xml"))
            }
        );
        assert_eq!(
            parse_cov_report_spec("json:out/cov.json").unwrap(),
            CoverageReportKind::Json {
                output: Some(PathBuf::from("out/cov.json"))
            }
        );
        assert_eq!(
            parse_cov_report_spec("html:build/htmlcov").unwrap(),
            CoverageReportKind::Html {
                directory: Some(PathBuf::from("build/htmlcov"))
            }
        );
        // Preserves Windows drive-letter colons after the first delimiter.
        assert_eq!(
            parse_cov_report_spec(r"xml:C:\tmp\cov.xml").unwrap(),
            CoverageReportKind::Xml {
                output: Some(PathBuf::from(r"C:\tmp\cov.xml"))
            }
        );

        assert_eq!(parse_cov_report_spec("").unwrap(), CoverageReportKind::None);
        assert_eq!(
            parse_cov_report_spec("none").unwrap(),
            CoverageReportKind::None
        );
        assert_eq!(
            parse_cov_report_spec("NONE").unwrap(),
            CoverageReportKind::None
        );
        assert!(parse_cov_report_spec("xml:").is_err());
        assert!(parse_cov_report_spec("lcov:out.info").is_err());
        assert!(parse_cov_report_spec("term:bogus").is_err());

        assert_eq!(validate_cov_fail_under(None).unwrap(), None);
        assert_eq!(validate_cov_fail_under(Some(0.0)).unwrap(), Some(0.0));
        assert_eq!(validate_cov_fail_under(Some(92.5)).unwrap(), Some(92.5));
        assert_eq!(validate_cov_fail_under(Some(100.0)).unwrap(), Some(100.0));
        assert!(validate_cov_fail_under(Some(-0.1)).is_err());
        assert!(validate_cov_fail_under(Some(100.1)).is_err());
        assert!(validate_cov_fail_under(Some(f64::NAN)).is_err());
        assert!(validate_cov_fail_under(Some(f64::INFINITY)).is_err());
    }

    #[test]
    fn daemon_state_path_stable_across_migration_hash_and_segregated_by_role() {
        let base = tempfile::tempdir().expect("tempdir");
        let proj = base.path().join("example-proj");
        let l1 = CacheLayout::prepare(
            Some(base.path()),
            SlotRole::Agent,
            &proj,
            "python",
            "aaaa1111aaaa1111",
        )
        .expect("layout 1");
        let l2 = CacheLayout::prepare(
            Some(base.path()),
            SlotRole::Agent,
            &proj,
            "python",
            "bbbb2222bbbb2222",
        )
        .expect("layout 2");
        let lv = CacheLayout::prepare(
            Some(base.path()),
            SlotRole::Verify,
            &proj,
            "python",
            "aaaa1111aaaa1111",
        )
        .expect("layout verify");

        assert_eq!(l1.daemon_state_path, l2.daemon_state_path);
        assert_ne!(l1.sqlite_template_path, l2.sqlite_template_path);
        assert_ne!(l1.daemon_state_path, lv.daemon_state_path);
        assert_ne!(l1.cas_db_path, lv.cas_db_path);
    }
}
