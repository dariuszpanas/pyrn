//! Read-only adapters from outgoing Git revisions to the existing test runner.

use anyhow::{Context, Result, bail};
use clap::{Args, ValueHint};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Args, Debug)]
pub struct PrePushArgs {
    /// Repository containing the checked-out commit to validate.
    #[arg(long, default_value = ".", value_hint = ValueHint::DirPath)]
    repo: PathBuf,

    /// Test interpreter (auto-detects the repository environment when omitted).
    #[arg(long, env = "PYRN_PYTHON", value_hint = ValueHint::ExecutablePath)]
    python: Option<String>,

    /// Worker count: auto or a positive integer.
    #[arg(short = 'w', long, default_value = "auto")]
    workers: String,

    /// Emit the delegated run's structured JSON result.
    #[arg(long)]
    json: bool,

    /// Read every native Git pre-push update from stdin, instead of pre-commit metadata.
    #[arg(long)]
    git_hook: bool,

    /// Native Git hook arguments, supplied by `git push` (REMOTE URL).
    #[arg(requires = "git_hook", num_args = 2)]
    remote: Vec<String>,
}

#[derive(Debug)]
struct Update {
    candidate: String,
    base: Option<String>,
}

fn git_output(repo: &Path, args: &[&str]) -> Result<std::process::Output> {
    Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .context("invoke Git for pre-push validation")
}

fn resolve_commit(repo: &Path, revision: &str) -> Result<Option<String>> {
    let revision = format!("{revision}^{{commit}}");
    let output = git_output(
        repo,
        &["rev-parse", "--verify", "--end-of-options", &revision],
    )?;
    Ok(output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned()))
}

fn is_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_zero_oid(value: &str) -> bool {
    is_oid(value) && value.bytes().all(|b| b == b'0')
}

fn native_updates(input: &str) -> Result<Vec<Update>> {
    let mut updates = Vec::new();
    for line in input.lines().filter(|line| !line.trim().is_empty()) {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() != 4 || !is_oid(fields[1]) || !is_oid(fields[3]) {
            bail!(
                "malformed Git pre-push update; expected LOCAL_REF LOCAL_OID REMOTE_REF REMOTE_OID"
            );
        }
        if !is_zero_oid(fields[1]) {
            updates.push(Update {
                candidate: fields[1].to_owned(),
                base: (!is_zero_oid(fields[3])).then(|| fields[3].to_owned()),
            });
        }
    }
    Ok(updates)
}

fn env_revision(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// Prepare one invocation only after every visible candidate has been verified.
///
/// The native adapter sees all push updates. pre-commit only exposes its selected
/// FROM_REF/TO_REF pair; it does not forward the rest of Git's update stream.
pub fn run_arguments(args: PrePushArgs) -> Result<Option<Vec<OsString>>> {
    let updates = if args.git_hook {
        let mut input = String::new();
        std::io::stdin()
            .read_to_string(&mut input)
            .context("read Git pre-push updates")?;
        native_updates(&input)?
    } else {
        let candidate =
            env_revision("PRE_COMMIT_TO_REF").or_else(|| env_revision("PRE_COMMIT_LOCAL_BRANCH"));
        let base = candidate
            .as_ref()
            .and_then(|_| env_revision("PRE_COMMIT_FROM_REF"));
        vec![Update {
            candidate: candidate.unwrap_or_else(|| "HEAD".to_owned()),
            base,
        }]
    };
    if updates.is_empty() {
        eprintln!("pyrn pre-push: no outgoing commits (only deletions or no updates)");
        return Ok(None);
    }

    let head = resolve_commit(&args.repo, "HEAD")?
        .context("pre-push requires a repository with a committed HEAD")?;
    let prefix = git_output(&args.repo, &["rev-parse", "--show-prefix"])?;
    if !prefix.status.success() || !String::from_utf8_lossy(&prefix.stdout).trim().is_empty() {
        bail!("pre-push --repo must name the Git repository root, not a subdirectory");
    }
    for update in &updates {
        let candidate = resolve_commit(&args.repo, &update.candidate)?
            .with_context(|| format!("cannot resolve outgoing commit '{}'", update.candidate))?;
        if candidate != head {
            bail!(
                "outgoing commit '{}' is not the checked-out HEAD; check out and validate each outgoing commit, then push its ref separately",
                update.candidate
            );
        }
    }

    let status = git_output(
        &args.repo,
        &["status", "--porcelain=v1", "--untracked-files=all"],
    )?;
    if !status.status.success() {
        bail!("cannot verify checkout cleanliness for pre-push");
    }
    if !status.stdout.is_empty() {
        bail!(
            "pre-push requires a clean checkout matching the outgoing commit; commit or stash tracked and untracked changes first"
        );
    }

    let mut bases = BTreeSet::new();
    let mut missing_base = false;
    for update in &updates {
        let resolved = match &update.base {
            Some(base) if !is_zero_oid(base) => resolve_commit(&args.repo, base)?,
            _ => None,
        };
        if let Some(base) = resolved {
            // TIA compares against merge-base. It is safe for this push only if
            // the advertised remote tip is an ancestor of the outgoing commit.
            // A rollback or divergent force push must execute the full suite.
            let ancestor = git_output(&args.repo, &["merge-base", "--is-ancestor", &base, &head]);
            if ancestor.is_ok_and(|output| output.status.success()) {
                bases.insert(base);
            } else {
                missing_base = true;
            }
        } else {
            missing_base = true;
        }
    }

    let mut command: Vec<OsString> = ["pyrn", "run", "--repo"]
        .into_iter()
        .map(OsString::from)
        .collect();
    command.push(args.repo.into_os_string());
    command.extend(["--role", "agent", "--workers"].map(OsString::from));
    command.push(args.workers.into());
    if let Some(python) = args.python {
        command.extend([OsString::from("--python"), python.into()]);
    }
    if args.json {
        command.push("--json".into());
    }
    if !missing_base && bases.len() == 1 {
        let base = bases.into_iter().next().expect("one verified base");
        eprintln!("pyrn pre-push: comparing outgoing HEAD with {base}");
        command.extend([
            OsString::from("--base"),
            base.into(),
            OsString::from("--cache"),
        ]);
    } else {
        eprintln!(
            "pyrn pre-push: no single verified ancestor base; running the full suite without CAS reads"
        );
        command.extend(["--tier", "full"].map(OsString::from));
    }
    Ok(Some(command))
}
