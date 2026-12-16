//! Tests for `env_fp` WindowsApps/probe discovery (M-14), non-source-root `pythonpath`
//! coverage soundness (M-07), and persistent stat-cached BLAKE3 fingerprinting (M-33).

use pyrn_core::TestOutcome;
use pyrn_runner::env_fp::{
    compute_interpreter_env_fingerprint, compute_interpreter_env_fingerprint_with_cache_dir,
};
use pyrn_runner::{
    ConfidenceTier, ENV_REMOVE_SENTINEL, RunConfig, SlotRole, UnifiedRunOptions,
    execute_unified_run, execute_unified_run_with_env,
};
use std::collections::BTreeMap;
use std::fs::{self, File, FileTimes};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

fn write_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn backdate_file(path: &Path, age_secs: u64) {
    let target_time = SystemTime::now()
        .checked_sub(Duration::from_secs(age_secs))
        .expect("backdate timestamp");
    let f = File::options().write(true).open(path).unwrap();
    f.set_modified(target_time).unwrap();
}

fn backdate_tree(root: &Path, age_secs: u64) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() {
                backdate_file(&p, age_secs);
            }
        }
    }
}

fn make_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn create_mock_venv(
    venv_root: &Path,
    base_dir: &Path,
    project_root: &Path,
    version: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let base_bin = if cfg!(windows) {
        let exe = base_dir.join("python.exe");
        write_file(&exe, format!("base-python-{version}").as_bytes());
        write_file(
            &base_dir.join("python312.dll"),
            format!("base-dll-{version}").as_bytes(),
        );
        exe
    } else {
        let exe = base_dir.join("bin").join("python3.12");
        write_file(&exe, format!("base-python-{version}").as_bytes());
        make_executable(&exe);
        exe
    };

    let base_stdlib = if cfg!(windows) {
        base_dir.join("Lib")
    } else {
        base_dir.join("lib").join("python3.12")
    };
    write_file(
        &base_stdlib.join("colorsys.py"),
        format!("def rgb_to_yiq(r, g, b): return (r, g, b)  # {version}\n").as_bytes(),
    );
    write_file(&base_stdlib.join("json").join("__init__.py"), b"V = 1\n");
    let base_site = base_stdlib.join("site-packages");
    fs::create_dir_all(&base_site).unwrap();

    let (exe_path, venv_site) = if cfg!(windows) {
        let exe = venv_root.join("Scripts").join("python.exe");
        write_file(&exe, b"venv-launcher");
        (exe, venv_root.join("Lib").join("site-packages"))
    } else {
        let exe = venv_root.join("bin").join("python");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&base_bin, &exe).unwrap();
        (
            exe,
            venv_root
                .join("lib")
                .join("python3.12")
                .join("site-packages"),
        )
    };
    fs::create_dir_all(&venv_site).unwrap();

    let home_dir = base_bin.parent().unwrap();
    let pyvenv_cfg = format!(
        "home = {}\nimplementation = CPython\nversion_info = {}\ninclude-system-site-packages = false\n",
        home_dir.display(),
        version,
    );
    write_file(&venv_root.join("pyvenv.cfg"), pyvenv_cfg.as_bytes());

    write_file(
        &venv_site.join("_editable_proj.pth"),
        format!("{}\n", project_root.join("src").display()).as_bytes(),
    );
    write_file(
        &venv_site.join("pkg-1.0.0.dist-info").join("METADATA"),
        b"Name: pkg\nVersion: 1.0.0\n",
    );
    write_file(
        &venv_site.join("pkg-1.0.0.dist-info").join("RECORD"),
        b"pkg/__init__.py,sha256=abc,10\npkg/core.py,sha256=def,10\n",
    );
    write_file(&venv_site.join("pkg").join("__init__.py"), b"VER = '1.0'\n");
    write_file(&venv_site.join("pkg").join("core.py"), b"VAL = 1\n");
    write_file(&venv_site.join("pkg").join("native.dll"), b"dll-v1");

    (exe_path, venv_site, base_stdlib)
}

fn find_test_python() -> Option<String> {
    if let Ok(p) = std::env::var("PYRN_TEST_PYTHON")
        && !p.is_empty()
    {
        return Some(p);
    }
    for cand in ["python", "python3"] {
        let ok = std::process::Command::new(cand)
            .args(["-c", "import pytest"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return Some(cand.to_owned());
        }
    }
    None
}

#[test]
fn stat_cache_is_bit_identical_to_uncached_and_invalidates_all_mutations() {
    let tmp = tempfile::tempdir().unwrap();
    let base_dir = tmp.path().join("base-py312");
    let repo = tmp.path().join("repo");
    let cache_dir = tmp.path().join("stat-cache");
    fs::create_dir_all(repo.join("src")).unwrap();

    let (exe, venv_site, base_stdlib) =
        create_mock_venv(&repo.join(".venv"), &base_dir, &repo, "3.12.10");
    // Backdate files past the 2-second mtime recency guard; on Unix also wait >2s so kernel
    // `ctime` clears the recency guard and the stat cache persists entries to disk.
    backdate_tree(&base_dir, 60);
    backdate_tree(&repo.join(".venv"), 60);
    #[cfg(unix)]
    std::thread::sleep(Duration::from_millis(2100));

    let env = BTreeMap::new();
    let exe_str = exe.to_string_lossy().into_owned();

    let fp_uncached =
        compute_interpreter_env_fingerprint_with_cache_dir(&repo, &exe_str, &env, None, None)
            .expect("uncached fp");
    let fp_cold = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .expect("cold cached fp");
    let fp_warm = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .expect("warm cached fp");

    assert_eq!(fp_uncached.fingerprint, fp_cold.fingerprint);
    assert_eq!(fp_uncached.fingerprint, fp_warm.fingerprint);

    #[cfg(unix)]
    {
        let cache_files: Vec<PathBuf> = fs::read_dir(&cache_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
            .collect();
        assert!(
            cache_files.len() >= 3,
            "expected stat cache files for bins, stdlib, and site-packages on Unix, got {cache_files:?}"
        );
    }

    // 1. Modify site-packages file with different size (backdated to newer timestamp).
    write_file(&venv_site.join("pkg").join("core.py"), b"VAL = 123456\n");
    backdate_file(&venv_site.join("pkg").join("core.py"), 30);
    let fp_edit_size = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .unwrap();
    let fp_edit_size_ref =
        compute_interpreter_env_fingerprint_with_cache_dir(&repo, &exe_str, &env, None, None)
            .unwrap();
    assert_ne!(fp_warm.fingerprint, fp_edit_size.fingerprint);
    assert_eq!(fp_edit_size.fingerprint, fp_edit_size_ref.fingerprint);

    // 2. Modify site-packages file with same size and a different backdated mtime.
    write_file(&venv_site.join("pkg").join("core.py"), b"VAL = 654321\n");
    backdate_file(&venv_site.join("pkg").join("core.py"), 15);
    let fp_edit_mtime = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .unwrap();
    let fp_edit_mtime_ref =
        compute_interpreter_env_fingerprint_with_cache_dir(&repo, &exe_str, &env, None, None)
            .unwrap();
    assert_ne!(fp_edit_size.fingerprint, fp_edit_mtime.fingerprint);
    assert_eq!(fp_edit_mtime.fingerprint, fp_edit_mtime_ref.fingerprint);

    // 3. Add a new file to site-packages -> must invalidate immediately.
    write_file(&venv_site.join("pkg").join("added.py"), b"NEW = 1\n");
    backdate_file(&venv_site.join("pkg").join("added.py"), 20);
    let fp_added = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .unwrap();
    let fp_added_ref =
        compute_interpreter_env_fingerprint_with_cache_dir(&repo, &exe_str, &env, None, None)
            .unwrap();
    assert_ne!(fp_edit_mtime.fingerprint, fp_added.fingerprint);
    assert_eq!(fp_added.fingerprint, fp_added_ref.fingerprint);

    // 4. Delete the added file -> must return to exact prior digest!
    fs::remove_file(venv_site.join("pkg").join("added.py")).unwrap();
    let fp_deleted = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .unwrap();
    assert_eq!(fp_deleted.fingerprint, fp_edit_mtime.fingerprint);

    // 5. Add and remove an empty directory -> must invalidate and restore cleanly.
    let empty_sub = venv_site.join("pkg").join("empty_ns");
    fs::create_dir_all(&empty_sub).unwrap();
    let fp_dir_added = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .unwrap();
    assert_ne!(fp_deleted.fingerprint, fp_dir_added.fingerprint);
    fs::remove_dir(&empty_sub).unwrap();

    // 6. Modify a stdlib file -> must invalidate and match uncached.
    let stdlib_mod = base_stdlib.join("json").join("__init__.py");
    write_file(&stdlib_mod, b"V = 2\n");
    backdate_file(&stdlib_mod, 10);
    let fp_stdlib_edit = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .unwrap();
    let fp_stdlib_ref =
        compute_interpreter_env_fingerprint_with_cache_dir(&repo, &exe_str, &env, None, None)
            .unwrap();
    assert_ne!(fp_deleted.fingerprint, fp_stdlib_edit.fingerprint);
    assert_eq!(fp_stdlib_edit.fingerprint, fp_stdlib_ref.fingerprint);
}

#[test]
fn stat_cache_two_second_recency_guard_prevents_same_second_same_size_aliasing() {
    let tmp = tempfile::tempdir().unwrap();
    let base_dir = tmp.path().join("base-py312");
    let repo = tmp.path().join("repo");
    let cache_dir = tmp.path().join("stat-cache");
    fs::create_dir_all(repo.join("src")).unwrap();

    let (exe, venv_site, _) = create_mock_venv(&repo.join(".venv"), &base_dir, &repo, "3.12.10");
    backdate_tree(&base_dir, 60);
    backdate_tree(&repo.join(".venv"), 60);

    // Write a fresh file with mtime within the last 2 seconds.
    let fresh_file = venv_site.join("pkg").join("racy.py");
    write_file(&fresh_file, b"TOKEN = '1111'\n");
    let original_mtime = fs::metadata(&fresh_file).unwrap().modified().unwrap();

    let env = BTreeMap::new();
    let exe_str = exe.to_string_lossy().into_owned();

    let fp1 = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .expect("fp1");

    // Overwrite with IDENTICAL byte length AND pin mtime back to the exact original timestamp.
    write_file(&fresh_file, b"TOKEN = '2222'\n");
    let f = File::options().write(true).open(&fresh_file).unwrap();
    f.set_modified(original_mtime).unwrap();
    drop(f);

    let fp2 = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .expect("fp2");
    let fp2_uncached =
        compute_interpreter_env_fingerprint_with_cache_dir(&repo, &exe_str, &env, None, None)
            .expect("fp2 uncached");

    assert_ne!(
        fp1.fingerprint, fp2.fingerprint,
        "2-second mtime recency guard must re-hash fresh files even with identical size and pinned mtime"
    );
    assert_eq!(fp2.fingerprint, fp2_uncached.fingerprint);
}

#[test]
fn stat_cache_normalizer_tag_isolates_different_projects_sharing_venv() {
    let tmp = tempfile::tempdir().unwrap();
    let base_dir = tmp.path().join("base-py312");
    let shared_venv = tmp.path().join("shared-venv");
    let proj_a = tmp.path().join("project-alpha");
    let proj_b = tmp.path().join("project-beta");
    let cache_dir = tmp.path().join("shared-stat-cache");
    fs::create_dir_all(proj_a.join("src")).unwrap();
    fs::create_dir_all(proj_b.join("src")).unwrap();

    let (exe, venv_site, _) = create_mock_venv(&shared_venv, &base_dir, &proj_a, "3.12.10");
    // Top-level `.py` files in site-packages have `normalize_text = true` and normalize project paths.
    let top_mod = venv_site.join("_editable_hook.py");
    write_file(
        &top_mod,
        format!("ROOT = r'{}'\n", proj_a.display()).as_bytes(),
    );
    backdate_tree(&base_dir, 60);
    backdate_tree(&shared_venv, 60);

    let env = BTreeMap::new();
    let exe_str = exe.to_string_lossy().into_owned();

    let fp_a_cached = compute_interpreter_env_fingerprint_with_cache_dir(
        &proj_a,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .expect("fp_a cached");
    let fp_a_ref =
        compute_interpreter_env_fingerprint_with_cache_dir(&proj_a, &exe_str, &env, None, None)
            .expect("fp_a ref");
    let fp_b_cached = compute_interpreter_env_fingerprint_with_cache_dir(
        &proj_b,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .expect("fp_b cached");
    let fp_b_ref =
        compute_interpreter_env_fingerprint_with_cache_dir(&proj_b, &exe_str, &env, None, None)
            .expect("fp_b ref");

    assert_eq!(fp_a_cached.fingerprint, fp_a_ref.fingerprint);
    assert_eq!(fp_b_cached.fingerprint, fp_b_ref.fingerprint);
    assert_ne!(
        fp_a_cached.fingerprint, fp_b_cached.fingerprint,
        "top-level editable hook referencing proj_a must normalize differently for proj_a vs proj_b"
    );
}

#[test]
fn stat_cache_recovers_from_corrupt_or_truncated_files_and_handles_concurrency() {
    let tmp = tempfile::tempdir().unwrap();
    let base_dir = tmp.path().join("base-py312");
    let repo = tmp.path().join("repo");
    let cache_dir = tmp.path().join("stat-cache");
    fs::create_dir_all(repo.join("src")).unwrap();

    let (exe, _, _) = create_mock_venv(&repo.join(".venv"), &base_dir, &repo, "3.12.10");
    backdate_tree(&base_dir, 60);
    backdate_tree(&repo.join(".venv"), 60);

    let env = BTreeMap::new();
    let exe_str = exe.to_string_lossy().into_owned();
    let expected =
        compute_interpreter_env_fingerprint_with_cache_dir(&repo, &exe_str, &env, None, None)
            .expect("expected uncached");

    // Seed cache, then corrupt any `.bin` files (half truncated, half bit-flipped).
    #[cfg(unix)]
    std::thread::sleep(Duration::from_millis(2100));
    let seeded = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .expect("seeded");
    assert_eq!(seeded.fingerprint, expected.fingerprint);

    fs::create_dir_all(&cache_dir).unwrap();
    let mut idx = 0usize;
    for entry in fs::read_dir(&cache_dir).unwrap().flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("bin") {
            let mut bytes = fs::read(&p).unwrap();
            if idx.is_multiple_of(2) {
                bytes.truncate(10);
            } else if let Some(b) = bytes.last_mut() {
                *b ^= 0xFF;
            }
            fs::write(&p, bytes).unwrap();
            idx += 1;
        }
    }
    #[cfg(unix)]
    assert!(idx > 0);
    #[cfg(not(unix))]
    let _ = idx;

    // Must recover transparently and still match uncached bit-for-bit.
    let recovered = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .expect("recovered after corruption");
    assert_eq!(recovered.fingerprint, expected.fingerprint);

    // Concurrent calls across 8 threads must all succeed with identical fingerprints and zero leftover temp files.
    let mut handles = Vec::new();
    for _ in 0..8 {
        let r = repo.clone();
        let e = exe_str.clone();
        let c = cache_dir.clone();
        let env_copy = env.clone();
        handles.push(std::thread::spawn(move || {
            compute_interpreter_env_fingerprint_with_cache_dir(&r, &e, &env_copy, None, Some(&c))
                .map(|fp| fp.fingerprint)
        }));
    }
    for h in handles {
        let got = h.join().unwrap().expect("concurrent fp");
        assert_eq!(got, expected.fingerprint);
    }
    let leftover_tmps: Vec<_> = fs::read_dir(&cache_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "atomic cache writes must not leave .tmp.* files behind: {leftover_tmps:?}"
    );
}

#[test]
fn non_source_root_pythonpath_subdir_is_hashed_while_src_stays_per_test() {
    let tmp = tempfile::tempdir().unwrap();
    let base_dir = tmp.path().join("base-py312");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    write_file(&repo.join("src/app.py"), b"APP = 1\n");
    write_file(&repo.join("lib/consts.py"), b"LIMIT = 10\n");

    let (exe, venv_site, _) = create_mock_venv(&repo.join(".venv"), &base_dir, &repo, "3.12.10");
    let exe_str = exe.to_string_lossy().into_owned();

    // `PYTHONPATH=lib` points to a tracked repo subdir that is NOT a known DependencyGraph source root.
    let mut env_pp = BTreeMap::new();
    env_pp.insert("PYTHONPATH".to_owned(), "lib".to_owned());

    let fp1 = compute_interpreter_env_fingerprint(&repo, &exe_str, &env_pp).expect("fp1");

    // Editing `src/app.py` (known source root `src`) must NOT invalidate the global env fingerprint.
    write_file(&repo.join("src/app.py"), b"APP = 2\n");
    let fp_src_edit =
        compute_interpreter_env_fingerprint(&repo, &exe_str, &env_pp).expect("fp src edit");
    assert_eq!(
        fp1.fingerprint, fp_src_edit.fingerprint,
        "editing tracked src/ files should keep global env_fp stable"
    );

    // Editing `lib/consts.py` MUST invalidate the env fingerprint because `lib` is not in source_roots!
    write_file(&repo.join("lib/consts.py"), b"LIMIT = 999\n");
    let fp_lib_edit =
        compute_interpreter_env_fingerprint(&repo, &exe_str, &env_pp).expect("fp lib edit");
    assert_ne!(
        fp1.fingerprint, fp_lib_edit.fingerprint,
        "editing a tracked .py file in an unregistered PYTHONPATH subdir must invalidate env_fp"
    );

    // Same check when referenced via a `.pth` file instead of `PYTHONPATH`.
    write_file(
        &venv_site.join("extra_lib.pth"),
        format!("{}\n", repo.join("lib").display()).as_bytes(),
    );
    let env_empty = BTreeMap::new();
    let fp_pth1 =
        compute_interpreter_env_fingerprint(&repo, &exe_str, &env_empty).expect("fp pth1");
    write_file(&repo.join("lib/consts.py"), b"LIMIT = 1000\n");
    let fp_pth2 =
        compute_interpreter_env_fingerprint(&repo, &exe_str, &env_empty).expect("fp pth2");
    assert_ne!(
        fp_pth1.fingerprint, fp_pth2.fingerprint,
        "editing a tracked .py file in an unregistered .pth subdir must invalidate env_fp"
    );
}

#[test]
fn missing_stdlib_with_unrunnable_interpreter_still_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_home = tmp.path().join("empty-windowsapps-like-home");
    let repo = tmp.path().join("repo");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&empty_home).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();

    let venv = repo.join(".venv");
    let (exe, venv_site) = if cfg!(windows) {
        let e = venv.join("Scripts").join("python.exe");
        write_file(&e, b"not-a-real-pe-executable");
        (e, venv.join("Lib").join("site-packages"))
    } else {
        let e = venv.join("bin").join("python");
        write_file(&e, b"not-a-real-elf-executable");
        make_executable(&e);
        (e, venv.join("lib").join("python3.12").join("site-packages"))
    };
    fs::create_dir_all(&venv_site).unwrap();
    write_file(&venv_site.join("mod.py"), b"X = 1\n");
    write_file(
        &venv.join("pyvenv.cfg"),
        format!(
            "home = {}\nimplementation = CPython\nversion_info = 3.12.10\ninclude-system-site-packages = false\n",
            empty_home.display()
        )
        .as_bytes(),
    );

    let env = BTreeMap::new();
    assert!(
        compute_interpreter_env_fingerprint_with_cache_dir(
            &repo,
            &exe.to_string_lossy(),
            &env,
            None,
            Some(&cache_dir),
        )
        .is_none(),
        "venv with missing stdlib and unprobeable interpreter must fail closed"
    );
}

#[tokio::test]
async fn interpreter_path_change_reruns_dependent_tests_and_preserves_portable_hits() {
    let Some(python) = find_test_python() else {
        return;
    };
    let check = std::process::Command::new(&python)
        .args([
            "-c",
            "import sys; raise SystemExit(sys.prefix == sys.base_prefix)",
        ])
        .status()
        .expect("check test interpreter");
    if !check.success() {
        return;
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let second_env = tmp.path().join("second_env");
    let copy = std::process::Command::new(&python)
        .args([
            "-c",
            r#"import json, shutil, sys
shutil.copytree(sys.prefix, sys.argv[1], symlinks=True, ignore=shutil.ignore_patterns('__pycache__'))
print(json.dumps(sys.prefix))"#,
        ])
        .arg(&second_env)
        .output()
        .expect("copy active virtual environment");
    assert!(
        copy.status.success(),
        "copy active virtual environment: {}",
        String::from_utf8_lossy(&copy.stderr),
    );
    let original_prefix: String = serde_json::from_slice(&copy.stdout).expect("original prefix");
    let prefix_literal = serde_json::to_string(&original_prefix).unwrap();
    let other_python = second_env.join(if cfg!(windows) {
        "Scripts/python.exe"
    } else {
        "bin/python"
    });

    write_file(
        &repo.join("test_prefix.py"),
        format!("import sys\n\ndef test_prefix():\n    assert sys.prefix == {prefix_literal}\n")
            .as_bytes(),
    );
    let prefix_dependency = repo.join("expected_prefix.py");
    write_file(
        &prefix_dependency,
        format!("EXPECTED = {prefix_literal}\n").as_bytes(),
    );
    write_file(
        &repo.join("paths.py"),
        b"import os\nimport sys\n\ndef active_prefix():\n    path = os.path.abspath(sys.prefix)\n    return path\n",
    );
    write_file(
        &repo.join("test_normalized_prefix.py"),
        b"from expected_prefix import EXPECTED\nfrom paths import active_prefix\n\ndef test_normalized():\n    assert active_prefix() == EXPECTED\n",
    );
    let dependency = repo.join("dependency.py");
    write_file(&dependency, b"VALUE = 42\n");
    write_file(
        &repo.join("test_portable.py"),
        b"from dependency import VALUE\n\ndef test_portable():\n    assert VALUE == 42\n",
    );

    let env = BTreeMap::from([
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned()),
        ("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned()),
        ("PYTEST_ADDOPTS".to_owned(), ENV_REMOVE_SENTINEL.to_owned()),
    ]);
    let make_opts = |python_exe| UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe,
            cache_dir: Some(tmp.path().join("state")),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let original = make_opts(python);
    let cold = execute_unified_run_with_env(&original, Some(&env))
        .await
        .unwrap();
    assert_eq!(cold.report.passed, 3, "{:?}", cold.report.results);
    let warm = execute_unified_run_with_env(&original, Some(&env))
        .await
        .unwrap();
    // Both direct and normalized sys.prefix reads are interpreter-specific.
    // Only the result that depends on neither may travel to another venv.
    let assert_portable_hit = |report: &pyrn_runner::protocol::RunReport, dependent| {
        assert_eq!(report.tests_cached, 1, "{:?}", report.results);
        assert_eq!(report.results.len(), 3);
        for (nodeid, outcome) in [
            ("test_prefix.py::test_prefix", dependent),
            ("test_normalized_prefix.py::test_normalized", dependent),
            ("test_portable.py::test_portable", TestOutcome::Cached),
        ] {
            assert!(
                report
                    .results
                    .iter()
                    .any(|r| r.nodeid == nodeid && r.outcome == outcome),
                "{nodeid}: {:?}",
                report.results
            );
        }
    };
    assert_portable_hit(&warm.report, TestOutcome::Passed);

    let relocated = make_opts(other_python.to_string_lossy().into_owned());
    let changed = execute_unified_run_with_env(&relocated, Some(&env))
        .await
        .unwrap();
    assert_eq!(changed.report.failed, 2, "{:?}", changed.report.results);
    assert_portable_hit(&changed.report, TestOutcome::Failed);
    let changed_again = execute_unified_run_with_env(&relocated, Some(&env))
        .await
        .unwrap();
    assert_eq!(
        changed_again.report.failed, 2,
        "{:?}",
        changed_again.report.results
    );
    assert_portable_hit(&changed_again.report, TestOutcome::Failed);

    let returned = execute_unified_run_with_env(&original, Some(&env))
        .await
        .unwrap();
    assert_eq!(returned.report.failed, 0, "{:?}", returned.report.results);
    let rewarmed = execute_unified_run_with_env(&original, Some(&env))
        .await
        .unwrap();
    assert_portable_hit(&rewarmed.report, TestOutcome::Passed);

    write_file(&prefix_dependency, b"EXPECTED = 'a different prefix'\n");
    let prefix_edited = execute_unified_run_with_env(&original, Some(&env))
        .await
        .unwrap();
    assert_eq!(
        prefix_edited.report.tests_cached, 1,
        "{:?}",
        prefix_edited.report.results
    );
    assert!(prefix_edited.report.results.iter().any(|row| {
        row.nodeid == "test_normalized_prefix.py::test_normalized"
            && row.outcome == TestOutcome::Failed
    }));

    write_file(&dependency, b"VALUE = -1\n");
    let edited = execute_unified_run_with_env(&relocated, Some(&env))
        .await
        .unwrap();
    assert_eq!(edited.report.tests_cached, 0);
    assert_eq!(edited.report.failed, 3, "{:?}", edited.report.results);
}

#[tokio::test]
async fn active_python_venv_including_windowsapps_achieves_100pct_cas_hit_and_stat_cache_parity() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("cas_repo");
    let cas_cache = tmp.path().join("cas_cache");
    let fp_cache = tmp.path().join("fp_cache");
    write_file(
        &repo.join("pyproject.toml"),
        b"[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_file(
        &repo.join("tests/test_ok.py"),
        b"def test_add():\n    assert 2 + 2 == 4\n\ndef test_mul():\n    assert 3 * 4 == 12\n",
    );

    // 1. Direct fingerprint check: cached vs uncached must succeed and be bit-identical.
    let env: BTreeMap<String, String> = std::env::vars().collect();
    let fp_uncached =
        compute_interpreter_env_fingerprint_with_cache_dir(&repo, &python, &env, None, None)
            .expect("active test python (including WindowsApps venv) must produce a valid env_fp");
    let fp_cold = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &python,
        &env,
        None,
        Some(&fp_cache),
    )
    .expect("cold cached env_fp");
    let fp_warm = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &python,
        &env,
        None,
        Some(&fp_cache),
    )
    .expect("warm cached env_fp");
    assert_eq!(fp_uncached.fingerprint, fp_cold.fingerprint);
    assert_eq!(fp_uncached.fingerprint, fp_warm.fingerprint);
    assert!(!fp_warm.site_dirs.is_empty());

    // If a probe cache file was written (e.g. WindowsApps venv), corrupting it must recover cleanly.
    if let Ok(entries) = fs::read_dir(&fp_cache) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("json") {
                fs::write(&p, b"{corrupted-probe-json").unwrap();
            }
        }
    }
    let fp_after_corrupt_probe = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &python,
        &env,
        None,
        Some(&fp_cache),
    )
    .expect("recovered after corrupt probe cache");
    assert_eq!(fp_uncached.fingerprint, fp_after_corrupt_probe.fingerprint);

    // 2. End-to-end CAS test: Run 1 seeds all tests, Run 2 achieves 100% CAS hit rate (0 workers).
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            targets: vec!["tests".to_owned()],
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::FullVerified,
            cache_dir: Some(cas_cache),
            test_timeout_secs: 20,
            extra_pytest_args: vec!["-p".to_owned(), "no:locust".to_owned()],
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let run1 = execute_unified_run(&opts).await.expect("run 1");
    assert_eq!(run1.report.exit_code, 0, "{:?}", run1.report);
    assert_eq!(run1.report.passed, 2);
    assert_eq!(
        run1.cache_seeded, 2,
        "Run 1 must seed both passing tests into CAS (M-14 fix)"
    );

    let run2 = execute_unified_run(&opts).await.expect("run 2");
    assert_eq!(run2.report.exit_code, 0, "{:?}", run2.report);
    assert_eq!(
        run2.report.tests_cached, 2,
        "Run 2 must achieve 100% CAS hit rate (2/2 cached)"
    );
    assert_eq!(
        run2.report.workers_requested, 0,
        "100% CAS hit should spawn zero Python workers"
    );
}

#[tokio::test]
async fn cold_cache_tracks_pytest_option_order_and_rejects_invalid_config() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let config = repo.join("pyproject.toml");
    let project = "[project]\nname = 'widget'\n[tool.pytest.ini_options]\n";
    let valid = format!("{project}minversion = '8'\naddopts = '-q'\n");
    write_file(&config, valid.as_bytes());
    write_file(
        &repo.join("test_order.py"),
        b"def test_order(pytestconfig):\n    assert tuple(pytestconfig.inicfg)[:2] == ('minversion', 'addopts')\n",
    );
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(1),
            cache_dir: Some(tmp.path().join("cache")),
            env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let seed = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(seed.passed, 1, "{seed:?}");
    write_file(
        &config,
        format!("{valid}\n[tool.ruff]\nline-length = 88\n").as_bytes(),
    );
    let warm = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(warm.tests_cached, 1, "{warm:?}");

    // Both files have identical parsed options to Rust. Pytest exposes
    // declaration order, and refuses a BOM before the first table.
    write_file(
        &config,
        format!("{project}addopts = '-q'\nminversion = '8'\n").as_bytes(),
    );
    let changed = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(
        (changed.tests_cached, changed.failed),
        (0, 1),
        "{changed:?}"
    );
    write_file(&config, format!("\u{feff}{valid}").as_bytes());
    let err = execute_unified_run(&opts).await.unwrap_err();
    assert!(format!("{err:#}").contains("pyproject.toml"), "{err:#}");
}

#[tokio::test]
async fn editable_metadata_and_offline_tools_keep_raw_reader_dependencies() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let config = repo.join("pyproject.toml");
    let entry = repo.join("src/widget.egg-info/entry_points.txt");
    let project = "[project]\nname = 'widget'\nversion = '1.0'\n[tool.ruff]\nline-length = 80\n";
    write_file(&config, project.as_bytes());
    write_file(&repo.join(".ignore"), b"*.egg-info/\n");
    write_file(&entry, b"[console_scripts]\ncli = widget:first\n");
    write_file(
        &repo.join("tests/test_control.py"),
        b"def test_control(): pass\n",
    );
    write_file(
        &repo.join("tests/test_entry.py"),
        b"from pathlib import Path\ndef test_entry():\n    assert 'first' in Path('src/widget.egg-info/entry_points.txt').read_text()\n",
    );
    write_file(
        &repo.join("tests/test_tool.py"),
        b"from pathlib import Path\ndef test_tool():\n    assert '80' in Path('pyproject.toml').read_text()\n",
    );
    #[cfg(windows)]
    write_file(
        &repo.join("tests/test_registry.py"),
        b"import winreg\ndef test_registry():\n    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, 'Software'): pass\n",
    );
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            workers: Some(1),
            cache_dir: Some(tmp.path().join("cache")),
            env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let seed = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(seed.exit_code, 0, "{seed:?}");
    let warm = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(warm.tests_cached, 3, "{warm:?}");
    #[cfg(windows)]
    assert!(
        warm.results
            .iter()
            .any(|r| r.nodeid.ends_with("::test_registry") && r.outcome == TestOutcome::Passed)
    );

    write_file(&entry, b"[console_scripts]\ncli = widget:other\n");
    write_file(&config, project.replace("80", "88").as_bytes());
    let edited = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!((edited.exit_code, edited.failed), (1, 2), "{edited:?}");
    assert!(
        edited
            .results
            .iter()
            .any(|r| r.nodeid.ends_with("::test_control") && r.outcome == TestOutcome::Cached),
        "{edited:?}"
    );

    write_file(&config, project.replace("1.0", "2.0").as_bytes());
    let changed_project = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(changed_project.tests_cached, 0, "{changed_project:?}");
}

#[tokio::test]
async fn pythonpath_lib_invalidates_cas_and_empty_collection_cache_end_to_end() {
    let Some(python) = find_test_python() else {
        return;
    };

    // Case A (M-07 / C5.10): Normal `--cache` with `pythonpath = ["lib"]` constant edit.
    {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("c510_repo");
        let cache_dir = tmp.path().join("c510_cache");
        write_file(
            &repo.join("pyproject.toml"),
            b"[tool.pytest.ini_options]\npythonpath = [\"lib\"]\ntestpaths = [\"tests\"]\n",
        );
        write_file(&repo.join("lib/consts.py"), b"LIMIT = 10\n");
        write_file(
            &repo.join("tests/test_const.py"),
            b"from consts import LIMIT\n\ndef test_limit():\n    assert LIMIT == 10\n",
        );

        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: repo.clone(),
                python_exe: python.clone(),
                targets: vec!["tests".to_owned()],
                workers: Some(1),
                role: SlotRole::Verify,
                tier: ConfidenceTier::FullVerified,
                cache_dir: Some(cache_dir),
                test_timeout_secs: 20,
                extra_pytest_args: vec!["-p".to_owned(), "no:locust".to_owned()],
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };

        let r1 = execute_unified_run(&opts).await.expect("c510 run 1");
        assert_eq!(r1.report.exit_code, 0, "{:?}", r1.report);
        assert_eq!(r1.cache_seeded, 1);

        // Mutate `lib/consts.py`: MUST invalidate cache and fail (never serve stale pass!).
        write_file(&repo.join("lib/consts.py"), b"LIMIT = 999\n");
        let r2 = execute_unified_run(&opts).await.expect("c510 run 2");
        assert_eq!(
            r2.report.tests_cached, 0,
            "editing lib/consts.py under pythonpath=[\"lib\"] must invalidate CAS"
        );
        assert_eq!(r2.report.exit_code, 1, "{:?}", r2.report);
    }

    // Case B (M-07 / C5.9): Empty-collection cache with `pythonpath = ["lib"]` import crash.
    {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("c509_repo");
        let cache_dir = tmp.path().join("c509_cache");
        write_file(
            &repo.join("pyproject.toml"),
            b"[tool.pytest.ini_options]\npythonpath = [\"lib\"]\ntestpaths = [\"tests\"]\nmarkers = [\"slow: slow\", \"fast: fast\"]\n",
        );
        write_file(&repo.join("lib/helper.py"), b"VALUE = 1\n");
        write_file(
            &repo.join("tests/test_slow_only.py"),
            b"import pytest\nimport helper\n\n@pytest.mark.slow\ndef test_slow_val():\n    assert helper.VALUE == 1\n",
        );

        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: repo.clone(),
                python_exe: python,
                targets: vec!["tests/test_slow_only.py".to_owned()],
                markers: Some("fast".to_owned()),
                workers: Some(1),
                role: SlotRole::Verify,
                tier: ConfidenceTier::FullVerified,
                cache_dir: Some(cache_dir),
                test_timeout_secs: 20,
                extra_pytest_args: vec!["-p".to_owned(), "no:locust".to_owned()],
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };

        let r1 = execute_unified_run(&opts).await.expect("c509 run 1");
        assert_eq!(r1.report.exit_code, 0, "{:?}", r1.report);
        assert_eq!(r1.report.deselected, 1);

        // Confirm Run 2 hits empty_collection_cache while unchanged.
        let r2 = execute_unified_run(&opts).await.expect("c509 run 2");
        assert_eq!(r2.report.exit_code, 0, "{:?}", r2.report);
        assert_eq!(r2.report.empty_collection_cached, 1);

        // Break `lib/helper.py` at import time: MUST invalidate empty_collection_cache and fail!
        write_file(
            &repo.join("lib/helper.py"),
            b"raise RuntimeError('broken helper')\n",
        );
        let r3 = execute_unified_run(&opts).await.expect("c509 run 3");
        assert_eq!(
            r3.report.empty_collection_cached, 0,
            "breaking lib/helper.py under pythonpath=[\"lib\"] must invalidate empty_collection_cache"
        );
        assert_ne!(
            r3.report.exit_code, 0,
            "broken import in lib/helper.py must fail collection instead of serving stale empty pass"
        );
    }
}

#[cfg(windows)]
#[test]
fn direct_windowsapps_app_exec_alias_fingerprints_cleanly_when_present() {
    let Some(python) = find_test_python() else {
        return;
    };
    let exe_path = PathBuf::from(&python);
    let Some(venv_root) = exe_path.parent().and_then(Path::parent) else {
        return;
    };
    let Ok(cfg_text) = fs::read_to_string(venv_root.join("pyvenv.cfg")) else {
        return;
    };
    let home_dir = cfg_text.lines().find_map(|line| {
        let (k, v) = line.split_once('=')?;
        if k.trim().eq_ignore_ascii_case("home") {
            Some(PathBuf::from(v.trim()))
        } else {
            None
        }
    });
    let Some(home) = home_dir else {
        return;
    };
    let alias_exe = home.join("python.exe");
    if !home.to_string_lossy().contains("WindowsApps") || !alias_exe.exists() {
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let fp_cache = tmp.path().join("fp_cache");
    fs::create_dir_all(&repo).unwrap();

    let env: BTreeMap<String, String> = std::env::vars().collect();
    let alias_str = alias_exe.to_string_lossy().into_owned();
    let fp_uncached =
        compute_interpreter_env_fingerprint_with_cache_dir(&repo, &alias_str, &env, None, None)
            .expect("direct WindowsApps AppExecAlias python.exe must fingerprint cleanly");
    let fp_cached = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &alias_str,
        &env,
        None,
        Some(&fp_cache),
    )
    .expect("cached direct WindowsApps python.exe fingerprint");
    assert!(!fp_uncached.is_venv);
    assert_eq!(fp_uncached.fingerprint, fp_cached.fingerprint);
    assert!(!fp_cached.site_dirs.is_empty());
}

#[test]
fn timestamp_preserving_same_size_overwrite_with_old_mtime_invalidates_fingerprint() {
    let tmp = tempfile::tempdir().unwrap();
    let base_dir = tmp.path().join("base-py312");
    let repo = tmp.path().join("repo");
    let cache_dir = tmp.path().join("stat-cache");
    fs::create_dir_all(repo.join("src")).unwrap();

    let (exe, venv_site, _) = create_mock_venv(&repo.join(".venv"), &base_dir, &repo, "3.12.10");
    let target_file = venv_site.join("pkg").join("core.py");
    write_file(&target_file, b"VAL = 1\n");
    backdate_tree(&base_dir, 120);
    backdate_tree(&repo.join(".venv"), 120);
    let old_meta = fs::metadata(&target_file).unwrap();
    let old_mtime = old_meta.modified().unwrap();
    let old_atime = old_meta.accessed().unwrap_or(old_mtime);

    // On Unix, wait past the 2-second ctime recency guard so the stat cache genuinely persists
    // the entry before the in-place timestamp-preserving overwrite.
    #[cfg(unix)]
    std::thread::sleep(Duration::from_millis(2100));

    let env = BTreeMap::new();
    let exe_str = exe.to_string_lossy().into_owned();
    let fp_before = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .expect("fp_before");

    // Overwrite the file IN PLACE with identical byte length and restore its exact old mtime/atime
    // (>2s old), simulating a timestamp-preserving copy (`shutil.copy2` / `SetFileTime` / `cp -p`).
    {
        let mut f = File::options()
            .write(true)
            .truncate(true)
            .open(&target_file)
            .unwrap();
        f.write_all(b"VAL = 9\n").unwrap();
        f.flush().unwrap();
        let times = FileTimes::new()
            .set_accessed(old_atime)
            .set_modified(old_mtime);
        f.set_times(times).unwrap();
    }
    assert_eq!(fs::metadata(&target_file).unwrap().len(), old_meta.len());
    assert_eq!(
        fs::metadata(&target_file).unwrap().modified().unwrap(),
        old_mtime
    );

    let fp_after = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &exe_str,
        &env,
        None,
        Some(&cache_dir),
    )
    .expect("fp_after");
    let fp_after_uncached =
        compute_interpreter_env_fingerprint_with_cache_dir(&repo, &exe_str, &env, None, None)
            .expect("fp_after_uncached");

    assert_ne!(
        fp_before.fingerprint, fp_after.fingerprint,
        "in-place same-length overwrite preserving an old mtime must invalidate the env fingerprint"
    );
    assert_eq!(fp_after.fingerprint, fp_after_uncached.fingerprint);
}

#[test]
fn interpreter_probe_handles_non_ascii_project_paths_under_isolated_mode() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp
        .path()
        .join("proj_unicode_\u{00e9}_\u{65e5}\u{672c}\u{8a9e}");
    let fp_cache = tmp.path().join("fp_cache_unicode_\u{00e9}");
    fs::create_dir_all(repo.join("tests")).unwrap();

    let env: BTreeMap<String, String> = std::env::vars().collect();
    let fp_uncached =
        compute_interpreter_env_fingerprint_with_cache_dir(&repo, &python, &env, None, None)
            .expect("uncached fp under non-ASCII repo path");
    let fp_cached = compute_interpreter_env_fingerprint_with_cache_dir(
        &repo,
        &python,
        &env,
        None,
        Some(&fp_cache),
    )
    .expect("cached fp under non-ASCII repo path");
    assert_eq!(fp_uncached.fingerprint, fp_cached.fingerprint);
    assert!(!fp_cached.site_dirs.is_empty());
}
