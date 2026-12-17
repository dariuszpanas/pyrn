//! Keep the caller's selection when a nested invocation inherits a project root.

use super::{RunArgs, resolve_repo_root};
use anyhow::{Context, Result};
use pyrn_core::PyrnConfig;
use std::path::{Path, PathBuf};

fn project_root(cwd: &Path) -> &Path {
    let mut fallback = None;
    for dir in cwd.ancestors() {
        if dir.join(".pyrn.toml").is_file()
            || dir.join("pyrn.toml").is_file()
            || PyrnConfig::detect_pytest_config_in_dir(dir).is_some()
        {
            return dir;
        }
        // A pyproject without pytest options is a fallback when no pytest
        // configuration applies. Never inherit one from outside this checkout.
        if dir.join("pyproject.toml").is_file() || dir.join("setup.py").is_file() {
            fallback.get_or_insert(dir);
        }
        if dir.join(".git").exists() || dir.join(".hg").exists() {
            return fallback.unwrap_or(dir);
        }
    }
    fallback.unwrap_or(cwd)
}

/// Resolve omitted roots consistently. An explicit --repo . never walks up.
pub(super) fn command_root(repo: Option<&Path>) -> Result<PathBuf> {
    if let Some(root) = repo {
        return resolve_repo_root(root);
    }
    let cwd = std::env::current_dir()?;
    resolve_repo_root(project_root(&cwd))
}

/// Discovery uses the project root. Only an implicit ancestor changes the
/// invocation directory relative to that root, including for daemon clients.
pub(super) fn resolve(args: &mut RunArgs) -> Result<(PathBuf, Option<String>)> {
    resolve_paths(
        args.repo.as_deref(),
        &mut args.config_file,
        &mut args.python,
        &mut args.targets,
        &mut args.ignore,
        &mut args.ignore_glob,
        &mut args.pytest_files,
    )
}

pub(super) fn resolve_paths(
    repo: Option<&Path>,
    config_file: &mut Option<PathBuf>,
    python: &mut Option<String>,
    targets: &mut [String],
    ignore: &mut [String],
    ignore_glob: &mut [String],
    pytest_files: &mut [String],
) -> Result<(PathBuf, Option<String>)> {
    if let Some(repo) = repo {
        return Ok((resolve_repo_root(repo)?, None));
    }
    // Search the path through which the caller entered the checkout. Windows
    // can preserve a junction in cwd even if its target has unrelated parents.
    let cwd = std::env::current_dir()?;
    let root = if let Some(file) = config_file.as_ref() {
        let directory = std::path::absolute(cwd.join(file))?
            .parent()
            .context("missing config directory")?
            .to_owned();
        if cfg!(windows) {
            directory
        } else {
            resolve_repo_root(&directory)?
        }
    } else {
        project_root(&cwd).to_owned()
    };
    // An external config file must not move collection outside the project.
    let Ok(relative) = cwd.strip_prefix(&root) else {
        return Ok((resolve_repo_root(&cwd)?, None));
    };
    if relative.as_os_str().is_empty() {
        return Ok((resolve_repo_root(&cwd)?, None));
    }

    // Explicit paths were supplied from the caller's directory. A bare Python
    // command still follows PATH, just as when no ancestor was found.
    if let Some(file) = config_file {
        *file = cwd.join(&*file);
    }
    if let Some(py) = python
        && py.contains(['/', '\\'])
        && Path::new(py).is_relative()
    {
        *py = cwd.join(py.trim()).to_string_lossy().into_owned();
    }

    // Pytest only uses configured testpaths when invoked from the root.
    let prefix = relative
        .to_str()
        .context("non-UTF-8 test directory")?
        .replace('\\', "/");
    // Leave the implicit cwd fallback to the runner. Positional addopts can
    // supply the entire selection even when the CLI has no explicit targets.
    for target in targets {
        let path = target
            .split_once("::")
            .map_or(target.as_str(), |(path, _)| path);
        if !path.trim().is_empty() && Path::new(path).is_relative() {
            *target = format!("{prefix}/{target}");
        }
    }
    for entry in ignore.iter_mut().chain(ignore_glob.iter_mut()) {
        if Path::new(entry).is_relative() {
            *entry = format!("{prefix}/{entry}");
        }
    }
    for pat in pytest_files {
        let trimmed = pat.trim();
        if !trimmed.is_empty()
            && Path::new(trimmed).is_relative()
            && !trimmed.starts_with("**/")
            && !trimmed.starts_with("**\\")
            && (trimmed.contains(['/', '\\']) || !trimmed.contains(['*', '?', '[']))
        {
            *pat = format!("{prefix}/{trimmed}");
        }
    }
    Ok((resolve_repo_root(&root)?, Some(prefix)))
}

#[cfg(test)]
mod tests {
    use super::project_root;
    use std::fs;

    #[test]
    fn nearest_configuration_wins_and_search_stops_at_nested_checkouts() {
        let tmp = tempfile::tempdir().unwrap();
        let outer = tmp.path();
        let project = outer.join("project");
        let tests = project.join("pkg/tests");
        fs::create_dir_all(&tests).unwrap();
        fs::write(outer.join("pytest.ini"), "[pytest]\n").unwrap();
        fs::write(project.join(".git"), "gitdir: ../worktrees/project\n").unwrap();
        assert_eq!(project_root(&tests), project);
        fs::write(project.join("pkg/pyproject.toml"), "[project]\n").unwrap();
        assert_eq!(project_root(&tests), project.join("pkg"));
        fs::write(project.join("pytest.toml"), "[pytest]\n").unwrap();
        assert_eq!(project_root(&tests), project);
        fs::write(tests.join("setup.cfg"), "[tool:pytest]\n").unwrap();
        assert_eq!(project_root(&tests), tests);
    }
}
