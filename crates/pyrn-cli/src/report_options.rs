//! Resolve supervisor-owned pytest options before worker sanitization.
//! A coverage threshold applies to the merged execution, never to one shard.

use crate::RunArgs;
use anyhow::{Context, Result, bail};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

// Clap needs a distinct default for a missing optional value. NUL cannot
// appear in argv, whereas an explicit --cov= passes a real empty string.
pub(super) const BARE_COV: &str = "\0";

/// Accept pytest-cov's separate source argument, while retaining PyRN's bare
/// flag before an explicit test file, node ID or tests directory. A target
/// before the flag and a source joined with '=' are always unambiguous.
pub(super) fn normalize_coverage_args(args: &mut Vec<OsString>) {
    let Some(cmd) = args
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, a)| *a != "--plain")
    else {
        return;
    };
    if cmd.1 != "run" {
        return;
    }
    let mut i = cmd.0 + 1;
    let mut last_reset = None;
    while i < args.len() && args[i] != "--" {
        if args[i] == "--cov-reset" {
            last_reset = Some(i);
        } else if matches!(args[i].to_str(), Some("--cov" | "--cov-source"))
            && let Some(value) = args.get(i + 1).and_then(|s| s.to_str())
        {
            let path = Path::new(value);
            let is_target = value.contains("::")
                || value.ends_with(".py")
                || value.ends_with(".txt")
                || path.components().any(|c| c.as_os_str() == "tests");
            if !value.starts_with('-') && (!is_target || args[i] == "--cov-source") {
                args[i] = format!("{}={value}", args[i].to_string_lossy()).into();
                args.remove(i + 1);
            }
        }
        i += 1;
    }
    // Clap collects repeatable options separately. Keep only sources after
    // the last reset while their original ordering is still available.
    if let Some(reset) = last_reset {
        let mut index = 0;
        args.retain(|arg| {
            let before = index < reset;
            index += 1;
            !before
                || !arg.to_str().is_some_and(|s| {
                    s == "--cov"
                        || s == "--cov-reset"
                        || s.starts_with("--cov=")
                        || s.starts_with("--cov-source=")
                })
        });
    }
}

#[derive(Default)]
struct ReportOptions {
    // Only a genuinely bare --cov (None) requests unfiltered measurement.
    sources: Vec<Option<String>>,
    native_sources: Vec<String>,
    sources_reset: bool,
    reports: Vec<String>,
    config: Option<PathBuf>,
    threshold: Option<f64>,
    branch: bool,
    append: bool,
    disabled: bool,
    unsupported_cov: Option<String>,
    pytest_output: bool,
    junit: Option<PathBuf>,
}

impl ReportOptions {
    fn reset_sources(&mut self) {
        self.sources.clear();
        self.native_sources.clear();
        self.sources_reset = true;
        self.pytest_output = false;
    }

    fn add_report(&mut self, report: String) {
        // Like pytest-cov, keep a single destination per report format.
        fn format_name(spec: &str) -> &str {
            spec.split_once(':').map_or(spec, |(kind, _)| kind).trim()
        }
        if let Some(existing) = self
            .reports
            .iter_mut()
            .find(|existing| format_name(existing).eq_ignore_ascii_case(format_name(&report)))
        {
            *existing = report;
        } else {
            self.reports.push(report);
        }
    }

    /// Parse each source separately. Only unowned arguments from the
    /// passthrough may reach workers, especially with shared report paths.
    fn read(&mut self, tokens: Vec<String>, report_dir: &Path) -> Result<Vec<String>> {
        let mut remaining = Vec::new();
        let mut args = tokens.into_iter().peekable();
        while let Some(token) = args.next() {
            let (flag, inline) = token
                .split_once('=')
                .map_or((token.as_str(), None), |(key, val)| (key, Some(val)));
            let mut value = || {
                inline
                    .map(str::to_owned)
                    .or_else(|| args.next_if(|v| !v.starts_with('-')))
                    .with_context(|| format!("missing value for {flag} in pytest arguments"))
            };
            match flag {
                "--" => {
                    remaining.push(token);
                    remaining.extend(args);
                    break;
                }
                "--cov-reset" | "--no-cov" | "--cov-append" | "--cov-branch"
                | "--no-cov-on-fail"
                    if inline.is_some() =>
                {
                    bail!("{flag} does not accept a value")
                }
                "--cov" => {
                    self.pytest_output = true;
                    self.sources.push(
                        inline
                            .map(str::to_owned)
                            .or_else(|| args.next_if(|v| !v.starts_with('-'))),
                    );
                }
                "--cov-reset" => self.reset_sources(),
                "--no-cov" => self.disabled = true,
                "--cov-append" => self.append = true,
                "--cov-branch" => self.branch = true,
                "--cov-config" => self.config = Some(value()?.into()),
                "--cov-report" => self.add_report(value()?),
                "--cov-fail-under" => {
                    self.threshold = Some(
                        value()?
                            .parse()
                            .context("invalid --cov-fail-under in pytest arguments")?,
                    );
                }
                "--junitxml" | "--junit-xml" => self.junit = Some(report_dir.join(value()?)),
                "--junit-prefix" | "--junitprefix" => {
                    bail!(
                        "unsupported {flag} in pytest arguments. Override addopts with -o or use pytest for this run"
                    )
                }
                "--cov-context" | "--cov-precision" | "--no-cov-on-fail" => {
                    if flag != "--no-cov-on-fail" {
                        value()?;
                    }
                    self.unsupported_cov = Some(flag.to_owned());
                }
                _ => remaining.push(token),
            }
        }
        Ok(remaining)
    }

    fn read_cli(&mut self, args: &mut RunArgs) {
        if args.cov_reset {
            self.reset_sources();
        }
        self.sources.extend(
            args.cov
                .drain(..)
                .map(|source| (source != BARE_COV).then_some(source)),
        );
        self.native_sources.append(&mut args.cov_source);
        for report in args.cov_report.drain(..) {
            self.add_report(report);
        }
        self.junit = args.junitxml.take().or(self.junit.take());
        self.config = args.cov_config.take().or(self.config.take());
        self.threshold = args.cov_fail_under.or(self.threshold);
        self.disabled |= args.no_cov;
        self.branch |= args.cov_branch;
        self.append |= args.cov_append;
    }

    fn apply(self, args: &mut RunArgs, root: &Path) -> Result<()> {
        args.junitxml = self.junit;
        let has_sources = !self.sources.is_empty() || !self.native_sources.is_empty();
        // After a final reset, pytest-cov leaves reports and thresholds
        // dormant. Explicit PyRN capture options still enable measurement.
        let reset_only = self.sources_reset
            && !has_sources
            && !args.cov_sysmon
            && args.cov_out.is_none()
            && args.cov_include.is_empty()
            && args.cov_omit.is_empty();
        args.no_cov = self.disabled || reset_only;
        if args.no_cov {
            return Ok(());
        }
        if let Some(flag) = self.unsupported_cov {
            bail!(
                "unsupported {flag} in pytest arguments. Disable coverage with --no-cov or use pytest for this run"
            );
        }
        if self.pytest_output
            && args.cov_out.is_none()
            && std::env::var_os("COVERAGE_FILE").is_none_or(|s| s.is_empty())
        {
            args.cov_out = Some(root.join(".coverage"));
        }
        // A bare --cov removes pytest-cov's filter. The independent PyRN
        // --cov-source option still applies when explicitly requested.
        args.cov = if self.sources.iter().any(Option::is_none) {
            vec![String::new()]
        } else {
            self.sources
                .into_iter()
                .flatten()
                .filter(|s| !s.trim().is_empty())
                .collect()
        };
        args.cov_source = self
            .native_sources
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .collect();
        if has_sources && args.cov.is_empty() && args.cov_source.is_empty() {
            bail!(
                "empty coverage source. Specify --cov=PACKAGE or use bare --cov to measure all sources"
            );
        }
        args.cov_report = self.reports;
        args.cov_config = self.config;
        args.cov_fail_under = self.threshold;
        args.cov_branch = self.branch;
        args.cov_append = self.append;
        Ok(())
    }
}

pub(super) fn apply_configured_reports(
    args: &mut RunArgs,
    root: &Path,
    report_dir: &Path,
    env_addopts: Option<&str>,
) -> Result<()> {
    let overrides: Vec<_> = args
        .override_ini
        .iter()
        .flat_map(|v| ["-o".to_owned(), v.clone()])
        .chain(args.extra_pytest_args.iter().cloned())
        .collect();
    let (config, env) = pyrn_runner::discovery::configured_pytest_args(
        root,
        args.config_file.as_deref(),
        &overrides,
        env_addopts,
    );
    // pytest handles these during its command-line phase. Sending them to
    // an isolated worker would either run tests or try to read closed stdin.
    for (tokens, explicit) in [
        (&config, false),
        (&env, false),
        (&args.extra_pytest_args, true),
    ] {
        for flag in tokens.iter().take_while(|flag| flag.as_str() != "--") {
            match flag.as_str() {
                "--markers" if explicit => args.list_pytest_markers = true,
                "--markers" => bail!(
                    "--markers lists markers without running tests. Remove it from addopts and pass it explicitly on the command line"
                ),
                "--fixtures" if explicit => args.list_pytest_fixtures = true,
                "--fixtures-per-test" if explicit => args.list_pytest_fixtures_per_test = true,
                "--fixtures" | "--fixtures-per-test" => bail!(
                    "{flag} lists fixtures without running tests. Remove it from addopts and pass it explicitly on the command line"
                ),
                "--pdb" | "--trace" => args.pytest_interactive_debug = true,
                _ => {}
            }
        }
    }
    let mut options = ReportOptions::default();
    options.read(config, report_dir)?;
    options.read(env, report_dir)?;
    options.read_cli(args);
    args.extra_pytest_args =
        options.read(std::mem::take(&mut args.extra_pytest_args), report_dir)?;
    options.apply(args, report_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Commands};
    use clap::Parser;

    fn parse(args: &[&str]) -> Box<RunArgs> {
        let mut raw: Vec<OsString> = ["pyrn", "run"]
            .iter()
            .chain(args)
            .map(OsString::from)
            .collect();
        normalize_coverage_args(&mut raw);
        let Commands::Run(parsed) = Cli::try_parse_from(raw).unwrap().command else {
            unreachable!()
        };
        parsed
    }

    #[test]
    fn configured_options_cannot_select_information_only_mode() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        for env in [None, Some("--markers")] {
            let config = if env.is_some() { "" } else { "--markers" };
            std::fs::write(
                root.join("pytest.ini"),
                format!("[pytest]\naddopts = {config}\n"),
            )
            .unwrap();
            let mut args = parse(&["--tia", "--base", "HEAD", "--fail-on-empty"]);
            let err = apply_configured_reports(&mut args, root, root, env).unwrap_err();
            assert!(err.to_string().contains("pass it explicitly"));
            assert!(!args.list_pytest_markers);
        }
    }

    #[test]
    fn coverage_source_does_not_swallow_test_targets() {
        let args = parse(&["--cov", "src", "tests/test_cli.py"]);
        assert_eq!(args.cov, ["src"]);
        assert_eq!(args.targets, ["tests/test_cli.py"]);
        for target in ["tests", "tests/test_api.py::test_a", "test_api.py"] {
            let args = parse(&["--cov", target]);
            assert_eq!(args.cov, [BARE_COV]);
            assert_eq!(args.targets, [target]);
        }
        for source in [".", "test", "src/test"] {
            let args = parse(&["--cov", source]);
            assert_eq!(args.cov, [source]);
            assert!(args.targets.is_empty());
        }
    }

    #[test]
    fn reports_use_independent_cli_env_and_config_precedence() {
        let repo = tempfile::tempdir().unwrap();
        std::fs::write(repo.path().join("pytest.ini"),
            "\u{feff}[pytest]\naddopts: --cov src --cov-fail-under 75 --cov-branch --junitxml=from-config.xml\n").unwrap();
        let mut args = parse(&["--cov", "app", "--junitxml", "report.xml"]);
        apply_configured_reports(
            &mut args,
            repo.path(),
            repo.path(),
            Some("--cov-fail-under=92.5 --cov-report term"),
        )
        .unwrap();
        assert_eq!(args.cov, ["src", "app"]);
        assert_eq!(args.cov_fail_under, Some(92.5));
        assert_eq!(args.cov_report, ["term"]);
        assert!(args.cov_branch);
        assert_eq!(args.junitxml, Some(PathBuf::from("report.xml")));
        let mut disabled = parse(&["--no-cov"]);
        apply_configured_reports(&mut disabled, repo.path(), repo.path(), None).unwrap();
        assert!(disabled.no_cov && disabled.cov.is_empty());
        assert_eq!(disabled.junitxml, Some(repo.path().join("from-config.xml")));
        let mut reset = parse(&["-o", "addopts="]);
        apply_configured_reports(&mut reset, repo.path(), repo.path(), None).unwrap();
        assert!(reset.cov.is_empty() && reset.junitxml.is_none());
    }

    #[test]
    fn report_sources_accumulate_and_reset_in_argument_order() {
        let repo = tempfile::tempdir().unwrap();
        std::fs::write(
            repo.path().join("pytest.ini"),
            "[pytest]\naddopts = --cov=config --cov-fail-under 75 --junitxml=config.xml\n",
        )
        .unwrap();
        let resolve = |flags: &[&str]| {
            let mut args = parse(flags);
            apply_configured_reports(
                &mut args,
                repo.path(),
                repo.path(),
                Some("--cov env --cov-fail-under=80 --cov-report=xml:old.xml"),
            )
            .unwrap();
            args
        };
        let args = resolve(&[
            "--cov",
            "cli",
            "--cov-source=lib",
            "--cov-fail-under",
            "92",
            "--",
            "-k",
            "keep",
            "--cov",
            "extra",
            "--junit-xml",
            "extra.xml",
            "--cov-fail-under=99",
            "--cov-report",
            "xml:merged.xml",
            "tests",
        ]);
        assert_eq!(args.cov, ["config", "env", "cli", "extra"]);
        assert_eq!(args.cov_source, ["lib"]);
        assert_eq!(args.cov_report, ["xml:merged.xml"]);
        assert_eq!(args.cov_fail_under, Some(99.0));
        assert_eq!(args.junitxml, Some(repo.path().join("extra.xml")));
        assert_eq!(args.extra_pytest_args, ["-k", "keep", "tests"]);

        let reset = resolve(&[
            "--cov=first",
            "--cov-source",
            "also",
            "--cov-reset",
            "--cov",
            "last",
        ]);
        assert_eq!(reset.cov, ["last"]);
        assert!(reset.cov_source.is_empty());
        assert_eq!(reset.cov_fail_under, Some(80.0));
        let extra_reset = resolve(&["--cov=cli", "--", "--cov-reset", "--cov=last"]);
        assert_eq!(extra_reset.cov, ["last"]);
        assert!(extra_reset.extra_pytest_args.is_empty());
        let bare = resolve(&["--cov", "--cov-source=lib"]);
        assert_eq!(bare.cov, [""]);
        assert_eq!(bare.cov_source, ["lib"]);
    }

    #[test]
    fn explicit_empty_sources_never_remove_coverage_filters() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        let resolve = |config: &str, env: &str, flags: &[&str]| {
            std::fs::write(
                root.join("pytest.ini"),
                format!("[pytest]\naddopts = {config}\n"),
            )
            .unwrap();
            let mut args = parse(flags);
            apply_configured_reports(&mut args, root, root, Some(env)).map(|()| args)
        };
        for (config, env, flags) in [
            ("--cov=lib --cov=", "", &[][..]),
            ("--cov=lib", "--cov ''", &[]),
            ("--cov=lib", "", &["--cov="]),
            ("--cov=lib", "", &["--cov", ""]),
            ("--cov=lib", "", &["--", "--cov="]),
            ("--cov=lib", "", &["--", "--cov", ""]),
            ("", "", &["--cov=lib,"]),
        ] {
            let args = resolve(config, env, flags).unwrap();
            assert_eq!(args.cov, ["lib"]);
        }
        for (config, env, flags) in [
            ("--cov=", "", &[][..]),
            ("", "--cov=", &[]),
            ("", "", &["--cov="]),
            ("", "", &["--", "--cov", ""]),
            ("", "", &["--cov-source= "]),
        ] {
            let error = resolve(config, env, flags).unwrap_err();
            assert!(error.to_string().contains("empty coverage source"));
        }
        for (config, env, flags) in [
            ("--cov=lib --cov", "", &[][..]),
            ("--cov=lib", "--cov", &[]),
            ("--cov=lib", "", &["--cov"]),
            ("--cov=lib", "", &["--", "--cov"]),
        ] {
            assert_eq!(resolve(config, env, flags).unwrap().cov, [""]);
        }
        assert!(resolve("--cov=", "", &["--no-cov"]).unwrap().no_cov);
    }

    #[test]
    fn final_reset_disables_pytest_coverage_unless_capture_is_requested_again() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        std::fs::write(root.join("pytest.ini"),
            "[pytest]\naddopts = --cov=lib --cov-report=json:out.json --cov-fail-under=99 --junitxml=run.xml\n",
        ).unwrap();
        let resolve = |env: &str, flags: &[&str]| {
            let mut args = parse(flags);
            apply_configured_reports(&mut args, root, root, Some(env)).unwrap();
            args
        };
        for args in [
            resolve("--cov-reset", &[]),
            resolve("--cov-context=test", &["--cov-reset"]),
            resolve("", &["--cov=app", "--", "--cov-reset"]),
        ] {
            assert!(args.no_cov);
            assert_eq!(args.junitxml, Some(root.join("run.xml")));
        }
        for flags in [
            &["--cov-sysmon"][..],
            &["--cov"],
            &["--cov=app"],
            &["--cov-source=app"],
        ] {
            let args = resolve("--cov-reset", flags);
            assert!(!args.no_cov);
            assert_eq!(args.cov_fail_under, Some(99.0));
            assert_eq!(args.cov_report, ["json:out.json"]);
        }
    }

    #[test]
    fn disabling_coverage_does_not_drop_junit_or_reject_unused_cov_options() {
        let repo = tempfile::tempdir().unwrap();
        for flags in [&["--no-cov"][..], &["--", "--no-cov"]] {
            let mut args = parse(flags);
            apply_configured_reports(&mut args, repo.path(), repo.path(), Some(
                "--cov=src --cov-precision 2 --cov-context=test --no-cov-on-fail --junitxml=out.xml",
            )).unwrap();
            assert!(args.no_cov && args.extra_pytest_args.is_empty());
            assert_eq!(args.junitxml, Some(repo.path().join("out.xml")));
        }
        for flags in [
            &["--", "--no-cov=false"][..],
            &["--", "--junitxml"],
            &["--no-cov", "--", "--junit-prefix=unsafe"],
            &["--", "--cov-fail-under=no"],
        ] {
            let mut args = parse(flags);
            assert!(
                apply_configured_reports(&mut args, repo.path(), repo.path(), None).is_err(),
                "{flags:?}"
            );
        }
    }

    #[test]
    fn explicit_config_and_unsupported_report_options_are_not_dropped() {
        let repo = tempfile::tempdir().unwrap();
        std::fs::write(
            repo.path().join("local.ini"),
            "[pytest]\naddopts = --junit-xml 'my report.xml'\n",
        )
        .unwrap();
        let mut args = parse(&["--config-file", "local.ini"]);
        apply_configured_reports(&mut args, repo.path(), repo.path(), None).unwrap();
        assert_eq!(args.junitxml, Some(repo.path().join("my report.xml")));
        let error = apply_configured_reports(
            &mut args,
            repo.path(),
            repo.path(),
            Some("--cov-precision 2"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("--cov-precision"));
    }
}
