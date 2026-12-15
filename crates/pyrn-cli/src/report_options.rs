//! Resolve supervisor-owned pytest options before worker sanitization.
//! A coverage threshold applies to the merged execution, never to one shard.

use crate::RunArgs;
use anyhow::{Context, Result, bail};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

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
    while i + 1 < args.len() && args[i] != "--" {
        if args[i] == "--cov"
            && let Some(value) = args[i + 1].to_str()
        {
            let path = Path::new(value);
            let is_target = value.contains("::")
                || value.ends_with(".py")
                || value.ends_with(".txt")
                || value == "."
                || path
                    .components()
                    .any(|c| matches!(c.as_os_str().to_str(), Some("test" | "tests")));
            if !value.starts_with('-') && !is_target {
                args[i] = format!("--cov={value}").into();
                args.remove(i + 1);
            }
        }
        i += 1;
    }
}

#[derive(Default)]
struct ReportOptions {
    sources: Vec<String>,
    reports: Vec<String>,
    config: Option<PathBuf>,
    threshold: Option<f64>,
    branch: bool,
    append: bool,
    disabled: bool,
    junit: Option<PathBuf>,
}

impl ReportOptions {
    fn read(&mut self, tokens: &[String]) -> Result<()> {
        let mut args = tokens.iter().map(String::as_str).peekable();
        while let Some(token) = args.next() {
            let (flag, inline) = token
                .split_once('=')
                .map_or((token, None), |(key, val)| (key, Some(val)));
            let mut value = || {
                inline
                    .or_else(|| args.next_if(|v| !v.starts_with('-')))
                    .with_context(|| format!("missing value for {flag} in pytest addopts"))
            };
            match flag {
                "--" => break,
                "--cov" => {
                    let source = inline.or_else(|| args.next_if(|v| !v.starts_with('-')));
                    self.sources.push(source.unwrap_or_default().to_owned());
                }
                "--cov-reset" => self.sources.clear(),
                "--no-cov" => self.disabled = true,
                "--cov-append" => self.append = true,
                "--cov-branch" => self.branch = true,
                "--cov-config" => self.config = Some(value()?.into()),
                "--cov-report" => self.reports.push(value()?.to_owned()),
                "--cov-fail-under" => {
                    self.threshold = Some(
                        value()?
                            .parse()
                            .context("invalid --cov-fail-under in pytest addopts")?,
                    );
                }
                "--junitxml" | "--junit-xml" => self.junit = Some(value()?.into()),
                "--junit-prefix" | "--junitprefix" | "--cov-context" | "--cov-precision"
                | "--no-cov-on-fail" => {
                    bail!(
                        "unsupported {flag} in pytest addopts. Override addopts with -o or use pytest for this run"
                    )
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn apply(self, args: &mut RunArgs, root: &Path) {
        if args.junitxml.is_none() {
            args.junitxml = self.junit.map(|p| root.join(p));
        }
        args.no_cov |= self.disabled;
        if args.no_cov {
            return;
        }
        // Each explicit CLI setting wins independently. In particular, supplying
        // a report or a source must never implicitly disable a configured gate.
        if !self.sources.is_empty()
            && args.cov_out.is_none()
            && std::env::var_os("COVERAGE_FILE").is_none_or(|s| s.is_empty())
        {
            args.cov_out = Some(root.join(".coverage"));
        }
        if args.cov.is_empty() && args.cov_source.is_empty() {
            args.cov = self.sources;
        }
        if args.cov_report.is_empty() {
            args.cov_report = self.reports;
        }
        args.cov_config = args.cov_config.take().or(self.config);
        args.cov_fail_under = args.cov_fail_under.or(self.threshold);
        args.cov_branch |= self.branch;
        args.cov_append |= self.append;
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
    let mut options = ReportOptions::default();
    options.read(&config)?;
    options.read(&env)?;
    options.apply(args, report_dir);
    Ok(())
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
    fn coverage_source_does_not_swallow_test_targets() {
        let args = parse(&["--cov", "src", "tests/test_cli.py"]);
        assert_eq!(args.cov, ["src"]);
        assert_eq!(args.targets, ["tests/test_cli.py"]);
        for target in ["tests", "tests/test_api.py::test_a", "test_api.py", "."] {
            let args = parse(&["--cov", target]);
            assert_eq!(args.cov, [""]);
            assert_eq!(args.targets, [target]);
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
        assert_eq!(args.cov, ["app"]);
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
