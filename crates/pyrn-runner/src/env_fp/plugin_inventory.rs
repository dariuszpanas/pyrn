//! Prove absence of pytest11 entry points without starting the interpreter.
//! Unlike best-effort plugin discovery, an incomplete walk is never evidence
//! for a narrower plan. Check paths again on each plan and warm run.
use super::{
    collect_base_prefixes, discover_site_dirs_under_prefix, discover_stdlib_targets_under_prefix,
    env_get, env_is_non_empty, has_embedded_pth_override, is_known_inactive_coverage_pth_line,
    locate_pyvenv_cfg, resolve_python_exe_for_project,
};
use crate::isolation::clean_canonical_path;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Return true only for an isolated CPython environment with no discovered
/// external pytest plugins. Explicit plugin and fixture options still apply.
#[must_use]
pub fn verified_empty_pytest_plugins(
    root: &Path,
    python: &str,
    env: &BTreeMap<String, String>,
    extra_pythonpath: &[String],
) -> bool {
    inventory(root, python, env, extra_pythonpath).is_some()
}

fn checked_text(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 1024 * 1024 {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn inventory(
    root: &Path,
    python: &str,
    env: &BTreeMap<String, String>,
    extra_pythonpath: &[String],
) -> Option<()> {
    if [
        "PYTHONHOME",
        "PYTHONPLATLIBDIR",
        "__PYVENV_LAUNCHER__",
        "PYTEST_PLUGINS",
        "PYTEST_ADDOPTS",
    ]
    .iter()
    .any(|k| env_is_non_empty(env, k))
    {
        return None;
    }
    let root = clean_canonical_path(fs::canonicalize(root).ok()?);
    let exe = resolve_python_exe_for_project(python, &root, env)?;
    let canon = clean_canonical_path(fs::canonicalize(&exe).ok()?);
    let venv = locate_pyvenv_cfg(&exe)??;
    let cfg = &venv.cfg;
    let version = cfg.version?;
    let settings = checked_text(&venv.raw_root.join("pyvenv.cfg"))?;
    let mut isolated = false;
    for line in settings.lines() {
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "include-system-site-packages" => {
                if isolated || !val.trim().eq_ignore_ascii_case("false") {
                    return None;
                }
                isolated = true;
            }
            "implementation" if !val.trim().eq_ignore_ascii_case("cpython") => return None,
            _ => {}
        }
    }
    if !isolated || version.major != 3 || !cfg.home.as_ref()?.is_dir() {
        return None;
    }
    let prefixes = collect_base_prefixes(&exe, &canon, Some(cfg));
    if has_embedded_pth_override(&exe, &canon, &prefixes)? {
        return None;
    }
    let mut dirs = BTreeSet::new();
    let mut libraries = Vec::new();
    let mut archives = Vec::new();
    let mut seen_archives = BTreeSet::new();
    for prefix in prefixes {
        discover_stdlib_targets_under_prefix(
            &prefix,
            Some(version),
            &mut libraries,
            &mut dirs,
            &mut archives,
            &mut seen_archives,
        )?;
        if cfg!(windows) {
            dirs.insert(prefix);
        }
    }
    if libraries.is_empty() || !archives.is_empty() {
        return None;
    }
    for (_, lib) in libraries {
        let extensions = lib.join("lib-dynload");
        if extensions.try_exists().ok()? {
            dirs.insert(extensions);
        }
    }
    let sites = discover_site_dirs_under_prefix(&venv.canon_root, Some(version), false);
    // A missing site, an archive or a guessed user/global installation cannot
    // establish the set of distributions that pytest will actually load.
    if !sites
        .iter()
        .any(|site| site.join("pytest/__init__.py").is_file())
    {
        return None;
    }
    for site in &sites {
        scan(site, Some(&mut dirs), env)?;
    }
    dirs.insert(venv.canon_root);
    dirs.insert(root.clone());
    if let Some(path) = env_get(env, "PYTHONPATH") {
        dirs.extend(std::env::split_paths(path).map(|p| root.join(p)));
    }
    dirs.extend(extra_pythonpath.iter().map(|p| root.join(p)));
    for dir in dirs {
        if !sites.contains(&dir) {
            scan(&dir, None, env)?;
        }
    }
    Some(())
}

fn scan(
    dir: &Path,
    mut pth_targets: Option<&mut BTreeSet<PathBuf>>,
    env: &BTreeMap<String, String>,
) -> Option<()> {
    for entry in fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name().into_string().ok()?.to_ascii_lowercase();
        let stem = name.split('.').next()?;
        // pytest.ini and pytest.toml configure discovery without shadowing pytest.
        let importable = name == stem
            || [".py", ".pyc", ".pyd", ".so"]
                .iter()
                .any(|suffix| name.ends_with(suffix));
        if (importable
            && (matches!(stem, "sitecustomize" | "usercustomize")
                || (pth_targets.is_none() && matches!(stem, "pytest" | "_pytest" | "pluggy"))))
            || name.ends_with(".egg-link")
            || name.ends_with("._pth")
        {
            return None;
        }
        if pyrn_core::graph::is_root_metadata_candidate_path(&name) {
            if !entry.file_type().ok()?.is_dir() {
                return None;
            }
            let path = entry.path().join("entry_points.txt");
            match fs::symlink_metadata(&path) {
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Ok(_)
                    if !checked_text(&path)?
                        .to_ascii_lowercase()
                        .contains("pytest11") => {}
                _ => return None,
            }
        } else if name.ends_with(".pth")
            && let Some(targets) = pth_targets.as_mut()
        {
            for line in checked_text(&entry.path())?.lines() {
                let line = line.trim_end();
                if line.is_empty()
                    || line.starts_with('#')
                    || is_known_inactive_coverage_pth_line(line, env)
                {
                    continue;
                }
                if line.starts_with("import ") || line.starts_with("import\t") {
                    return None;
                }
                targets.insert(dir.join(line));
            }
        }
    }
    Some(())
}
