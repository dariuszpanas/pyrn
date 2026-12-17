use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn find_test_python() -> Option<String> {
    if let Ok(p) = std::env::var("PYRN_TEST_PYTHON")
        && !p.is_empty()
    {
        return Some(p);
    }
    let mut candidates = Vec::new();
    if let Ok(venv) = std::env::var("VIRTUAL_ENV") {
        let base = PathBuf::from(venv);
        for rel in [
            Path::new("Scripts").join("python.exe"),
            Path::new("bin").join("python"),
        ] {
            let cand = base.join(rel);
            if cand.is_file() {
                candidates.push(cand.to_string_lossy().into_owned());
            }
        }
    }
    candidates.push("python".to_owned());
    candidates.push("python3".to_owned());
    for cand in candidates {
        if (cand.contains('\\') || cand.contains('/')) && !Path::new(&cand).is_file() {
            continue;
        }
        let ok = Command::new(&cand)
            .args(["-c", "import pytest"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return Some(cand);
        }
    }
    None
}

fn pyrn_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pyrn")
}

#[test]
fn nested_run_inherits_parent_fixtures_without_selecting_siblings() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let tests = root.join("tests");
    fs::create_dir_all(&tests).unwrap();
    fs::create_dir(root.join("other")).unwrap();
    fs::write(
        root.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = ['other']\n",
    )
    .unwrap();
    fs::write(
        root.join("conftest.py"),
        "import pytest\n@pytest.fixture\ndef parent_value(): return 42\n",
    )
    .unwrap();
    fs::write(
        root.join("other/test_sibling.py"),
        "def test_sibling(): assert False\n",
    )
    .unwrap();
    fs::write(
        tests.join("test_child.py"),
        r#"import pytest
from pathlib import Path

@pytest.mark.parametrize("n", [1, 2], ids=["one::a", "two"])
def test_child(n, parent_value, pytestconfig):
    assert parent_value == 42
    assert pytestconfig.rootpath == Path(__file__).resolve().parents[1]
"#,
    )
    .unwrap();
    fs::write(tests.join("local.ini"), "[pytest]\n").unwrap();
    fs::write(
        tests.join("local.py"),
        "def test_local(pytestconfig): assert pytestconfig.rootpath.name == 'tests'\n",
    )
    .unwrap();
    let run = |args: &[&str], expected: u64| {
        let out = Command::new(pyrn_bin())
            .current_dir(&tests)
            .args([
                "run",
                "--json",
                "-w",
                "1",
                "--python",
                &python,
                "--cache-dir",
            ])
            .arg(tmp.path().join("cache"))
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["receipt"]["tests_passed"], expected, "{report}");
    };
    run(&[], 2);
    run(&["test_child.py::test_child[one::a]"], 1);
    run(&["--repo", ".", "local.py"], 1);
    run(&["--config-file", "local.ini", "local.py"], 1);
}

#[test]
fn nested_run_resolves_addopts_ignores_from_the_callers_directory() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let tests = root.join("tests");
    for dir in ["broken", "generated"] {
        fs::create_dir_all(tests.join(dir)).unwrap();
        fs::write(
            tests.join(dir).join(format!("test_{dir}.py")),
            "def test_sentinel(): assert False\n",
        )
        .unwrap();
    }
    fs::write(tests.join("test_pass.py"), "def test_ok(): pass\n").unwrap();
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\naddopts = --ignore tests/broken\n",
    )
    .unwrap();
    let run = |cwd: &Path, args: &[&str], glob: &str, failures: u64| {
        let out = Command::new(pyrn_bin())
            .current_dir(cwd)
            .env("PYTEST_ADDOPTS", format!("--ignore-glob={glob}"))
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .args(["--json", "-w", "1", "--python", &python, "--cache-dir"])
            .arg(tmp.path().join("cache"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(i32::from(failures > 0)), "{out:?}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["receipt"]["tests_passed"], 1, "{report}");
        assert_eq!(report["receipt"]["tests_failed"], failures, "{report}");
    };
    run(&root, &[], "tests/generated/*", 0);
    run(&tests, &[], "tests/generated/*", 2);
    run(&tests, &["--cache"], "tests/generated/*", 2);
    run(&tests, &["-o", "addopts=--ignore=broken"], "generated/*", 0);
}

#[test]
fn positional_addopts_replace_defaults_and_combine_with_explicit_targets() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let tests = root.join("tests");
    fs::create_dir_all(&tests).unwrap();
    fs::create_dir(root.join("extra")).unwrap();
    fs::write(tests.join("test_ok.py"), "def test_ok(): pass\n").unwrap();
    fs::write(
        root.join("extra/test_bad.py"),
        "def test_bad(): assert False\n",
    )
    .unwrap();
    fs::write(
        root.join("cases.py"),
        "def test_selected(): assert False\ndef test_other(): assert False\n",
    )
    .unwrap();
    let run = |cwd: &Path, args: &[&str], env: &str, passed: u64, failed: u64| {
        let out = Command::new(pyrn_bin())
            .current_dir(cwd)
            .env("PYTEST_ADDOPTS", env)
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .args([
                "run",
                "--json",
                "-w",
                "1",
                "--python",
                &python,
                "--cache-dir",
            ])
            .arg(tmp.path().join("cache"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(i32::from(failed > 0)), "{out:?}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["receipt"]["tests_passed"], passed, "{report}");
        assert_eq!(report["receipt"]["tests_failed"], failed, "{report}");
    };
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\naddopts = --ignore extra extra\n",
    )
    .unwrap();
    run(&root, &[], "", 0, 1);
    run(
        &root,
        &["--cache", "tests"],
        "cases.py::test_selected",
        1,
        2,
    );
    run(&root, &["-o", "addopts=-k test_ok"], "", 1, 0);
    run(
        &root,
        &["-o", "addopts=", "--", "--strict-markers", "extra"],
        "",
        0,
        1,
    );
    run(&tests, &["-o", "addopts="], "../extra", 0, 1);
    run(
        &tests,
        &["-o", "addopts=../cases.py::test_selected", "."],
        "",
        1,
        1,
    );

    // Module targets must be expanded before filesystem validation. Keep
    // node selectors and the same import path when invoked below the root.
    fs::create_dir_all(root.join("src/pkg")).unwrap();
    fs::write(root.join("src/pkg/__init__.py"), "").unwrap();
    fs::write(
        root.join("src/pkg/test_mod.py"),
        "def test_selected(): assert False\ndef test_other(): pass\n",
    )
    .unwrap();
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\npythonpath = src\naddopts = --pyargs pkg.test_mod\n",
    )
    .unwrap();
    run(&root, &[], "", 1, 1);
    fs::create_dir_all(root.join("src/tests")).unwrap();
    fs::write(
        root.join("src/tests/test_shadow.py"),
        "def test_shadow(): assert False\n",
    )
    .unwrap();
    run(&tests, &["-o", "addopts=--pyargs"], "", 1, 0);
    run(
        &tests,
        &["--cache", "-o", "addopts=--pyargs"],
        "pkg.test_mod::test_selected",
        0,
        1,
    );

    // A valid plugin value can itself name a passing directory, hiding a
    // failing default suite if it is guessed to be a positional target.
    fs::write(
        root.join("conftest.py"),
        "def pytest_addoption(parser): parser.addoption('--my-dir')\n",
    )
    .unwrap();
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\ntestpaths = extra\naddopts = --my-dir tests\n",
    )
    .unwrap();
    // A direct addoption defaults to one value. Keep the failing default
    // suite even when that value happens to name the passing directory.
    run(&root, &[], "", 0, 1);
    // A dynamically registered option still has unknown arity.
    fs::write(
        root.join("conftest.py"),
        "def pytest_addoption(parser):\n    register = parser.addoption\n    register('--my-dir')\n",
    )
    .unwrap();
    let out = Command::new(pyrn_bin())
        .current_dir(&root)
        .env_remove("PYTEST_ADDOPTS")
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args(["--plain", "run", "--python", &python, "--cache-dir"])
        .arg(tmp.path().join("cache"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--my-dir=VALUE"),
        "{out:?}"
    );
    run(&root, &["-o", "addopts=--my-dir=tests"], "", 0, 1);
    run(
        &root,
        &["-o", "addopts=", "--", "--my-dir", "sample"],
        "",
        0,
        1,
    );
}

#[test]
fn activated_python_precedes_local_environments_and_explicit_python_wins() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        root.join("tests/test_python.py"),
        "import os, sys\nfrom pathlib import Path\ndef test_python(): assert Path(sys.prefix).name == os.environ['EXPECTED_ENV']\n",
    )
    .unwrap();
    // Use the provisioned pytest offline. Leave .venv sterile for the first run.
    let setup = Command::new(&python)
        .current_dir(&root)
        .args([
            "-c",
            r#"import pathlib, pytest, subprocess, sys, venv
for name in ('.venv', 'env'):
    venv.create(name, with_pip=False)
    if name == 'env':
        exe = pathlib.Path(name) / ('Scripts/python.exe' if sys.platform == 'win32' else 'bin/python')
        site = subprocess.check_output([str(exe), '-c', 'import sysconfig; print(sysconfig.get_path("purelib"))'], text=True).strip()
        link = pathlib.Path(site) / 'shared.pth'
        link.write_text(str(pathlib.Path(pytest.__file__).resolve().parents[1]) + '\n')
        # Windows temp paths can use a short alias even when the interpreter
        # reports the long path, or vice versa.
        print(link.resolve().relative_to(pathlib.Path(name).resolve()))
"#,
        ])
        .output()
        .unwrap();
    assert!(setup.status.success(), "{setup:?}");
    let run = |active: Option<&str>, explicit: bool, expected: &str| {
        let mut cmd = Command::new(pyrn_bin());
        cmd.current_dir(root.join("tests"))
            .args(["run", "--json", "-w", "1", "--cache-dir"])
            .arg(tmp.path().join("cache"))
            .env_remove("PYRN_PYTHON")
            .env_remove("VIRTUAL_ENV")
            .env_remove("UV_PROJECT_ENVIRONMENT")
            .env_remove("CONDA_PREFIX")
            .env_remove("PYTHONPATH")
            .env("EXPECTED_ENV", expected);
        if let Some(key) = active {
            cmd.env(key, root.join("env"));
        }
        if explicit {
            cmd.arg("--python").arg(if cfg!(windows) {
                "../.venv/Scripts/python.exe"
            } else {
                "../.venv/bin/python"
            });
        }
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{active:?} {explicit}: {out:?}");
    };
    run(Some("VIRTUAL_ENV"), false, "env");
    run(None, false, "env");
    // Outside the project, PATH can contain a tool's isolated Python before
    // the user's working environment, even without VIRTUAL_ENV.
    let bin = if cfg!(windows) { "Scripts" } else { "bin" };
    let isolated = tmp.path().join("isolated");
    fs::create_dir(&isolated).unwrap();
    fs::write(isolated.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::copy(
        root.join("tests/test_python.py"),
        isolated.join("test_python.py"),
    )
    .unwrap();
    let from_path = |entries: &[&str]| {
        let path =
            std::env::join_paths(entries.iter().map(|name| root.join(name).join(bin))).unwrap();
        Command::new(pyrn_bin())
            .current_dir(&isolated)
            .args(["run", "--json"])
            .env_remove("PYRN_PYTHON")
            .env_remove("VIRTUAL_ENV")
            .env_remove("UV_PROJECT_ENVIRONMENT")
            .env_remove("CONDA_PREFIX")
            .env_remove("PYTHONPATH")
            .env("PATH", path)
            .env("EXPECTED_ENV", "env")
            .output()
            .unwrap()
    };
    let missing = from_path(&[".venv"]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--python"));
    let valid = from_path(&[".venv", "env"]);
    assert!(
        valid.status.success(),
        "{}",
        String::from_utf8_lossy(&valid.stderr)
    );
    let link = String::from_utf8(setup.stdout).unwrap();
    fs::copy(
        root.join("env").join(link.trim()),
        root.join(".venv").join(link.trim()),
    )
    .unwrap();
    for key in ["VIRTUAL_ENV", "UV_PROJECT_ENVIRONMENT", "CONDA_PREFIX"] {
        run(Some(key), false, "env");
    }
    run(Some("VIRTUAL_ENV"), true, ".venv");
}

#[cfg(windows)]
#[test]
fn automatic_python_does_not_launch_a_windows_store_alias() {
    let tmp = tempfile::tempdir().unwrap();
    let aliases = tmp.path().join("Microsoft/WindowsApps");
    fs::create_dir_all(&aliases).unwrap();
    fs::write(aliases.join("python.exe"), "").unwrap();
    let invoke = |args: &[&str]| {
        Command::new(pyrn_bin())
            .current_dir(tmp.path())
            .args(args)
            .env_remove("PYRN_PYTHON")
            .env_remove("VIRTUAL_ENV")
            .env_remove("UV_PROJECT_ENVIRONMENT")
            .env_remove("CONDA_PREFIX")
            .env("PATH", &aliases)
            .output()
            .unwrap()
    };
    let out = invoke(&["run", "--repo", "."]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Windows Store Python aliases"),
        "{out:?}"
    );
    let missing = invoke(&["run", "--repo", ".", "missing.py"]);
    assert_eq!(missing.status.code(), Some(2), "{missing:?}");
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("does not exist"),
        "{missing:?}"
    );
    let cache = invoke(&["cache", "status", "--cache-dir", "cache", "--json"]);
    assert!(cache.status.success(), "{cache:?}");
    assert!(tmp.path().join("cache/agent/cas_cache.sqlite3").is_file());
}

pub(super) fn git_ok(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn clean_git_cannot_rule_out_configuration_inputs_of_plugins() {
    let Some(python) = find_test_python() else {
        return;
    };
    for source in ["command", "addopts", "env", "autoload", "none"] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir(&root).unwrap();
        let config = if source == "addopts" {
            "[pytest]\naddopts = -p sample_plugin\n"
        } else {
            "[pytest]\n"
        };
        fs::write(root.join("pytest.ini"), config).unwrap();
        fs::write(
            root.join("sample_plugin.py"),
            "import os\ndef pytest_configure(config): config.flag = os.getenv('SAMPLE_FLAG')\n",
        )
        .unwrap();
        if source == "autoload" {
            let dist = root.join("sample_plugin-1.dist-info");
            fs::create_dir(&dist).unwrap();
            fs::write(
                dist.join("METADATA"),
                "Metadata-Version: 2.1\nName: sample-plugin\nVersion: 1\n",
            )
            .unwrap();
            fs::write(
                dist.join("entry_points.txt"),
                "[pytest11]\nsample_plugin = sample_plugin\n",
            )
            .unwrap();
        }
        fs::write(
            root.join("test_flag.py"),
            "def test_flag(pytestconfig): assert getattr(pytestconfig, 'flag', 'off') == 'off'\n",
        )
        .unwrap();
        git_ok(&root, &["init", "-q"]);
        git_ok(&root, &["add", "."]);
        git_ok(
            &root,
            &[
                "-c",
                "user.name=CI",
                "-c",
                "user.email=ci@example.com",
                "commit",
                "-qm",
                "base",
            ],
        );
        let command = || {
            let mut cmd = Command::new(pyrn_bin());
            cmd.current_dir(&root)
                .env_remove("PYTEST_PLUGINS")
                .env_remove("DJANGO_SETTINGS_MODULE")
                .env_remove("PYTHONPATH")
                .env_remove("PYTEST_ADDOPTS")
                .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
                .env("SAMPLE_FLAG", "on");
            if source == "env" {
                cmd.env("PYTEST_PLUGINS", "sample_plugin");
            }
            if source == "autoload" {
                cmd.env_remove("PYTEST_DISABLE_PLUGIN_AUTOLOAD");
            }
            cmd
        };
        let mut run = command();
        run.args([
            "run",
            "--python",
            &python,
            "--tia",
            "--base",
            "HEAD",
            "-w",
            "1",
            "--cache-dir",
        ])
        .arg(tmp.path().join("cache"));
        if source == "command" {
            run.args(["--", "-p", "sample_plugin"]);
        }
        let out = run.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(i32::from(source != "none")),
            "{source}: {out:?}"
        );
        for django in [true, false] {
            let mut plan = command();
            plan.args(["plan", "--base", "HEAD", "--json", "--python", &python]);
            if django {
                plan.env("DJANGO_SETTINGS_MODULE", "demo.settings");
            }
            let out = plan.output().unwrap();
            assert!(out.status.success(), "{source}: {out:?}");
            let data: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(
                data["selected_nodeids_count"],
                usize::from(django || !matches!(source, "none" | "command")),
                "{source} {data}"
            );
        }
    }
}

#[test]
fn removed_consumers_plan_needs_an_exact_git_base() {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    fs::write(root.join("feature.py"), "def enabled(): return True\n").unwrap();
    fs::write(
        root.join("test_feature.py"),
        "import feature\ndef test_feature(): assert feature.enabled()\n",
    )
    .unwrap();
    fs::write(root.join("test_keep.py"), "def test_keep(): pass\n").unwrap();
    git_ok(root, &["init", "-q"]);
    git_ok(root, &["config", "user.email", "ci@example.com"]);
    git_ok(root, &["config", "user.name", "CI"]);
    git_ok(root, &["add", "."]);
    git_ok(root, &["commit", "-qm", "base"]);
    git_ok(root, &["rm", "-q", "feature.py", "test_feature.py"]);
    let plan = |args: &[&str]| {
        let out = Command::new(pyrn_bin())
            .current_dir(root)
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .env_remove("PYTEST_PLUGINS")
            .env_remove("PYTEST_ADDOPTS")
            .args(["plan", "--json"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let isolated = plan(&["--base", "HEAD"]);
    assert_eq!(
        isolated["impact"]["effective_tier"], "strict_impacted",
        "{isolated}"
    );
    assert_eq!(isolated["selected_files"], serde_json::json!([]));
    let explicit = plan(&["--changed", "feature.py", "--changed", "test_feature.py"]);
    assert_eq!(explicit["impact"]["effective_tier"], "full_verified");
    assert_eq!(
        explicit["selected_files"],
        serde_json::json!(["test_keep.py"])
    );
    fs::write(root.join("added.py"), "new = True\n").unwrap();
    assert_eq!(
        plan(&["--base", "HEAD"])["impact"]["effective_tier"],
        "full_verified"
    );
}

#[test]
fn utf16_pyrn_toml_is_rejected_on_disk_and_in_the_plan_tree() {
    // Windows PowerShell 5.1 redirects text to UTF-16 LE with a BOM by default.
    let config = "\u{feff}ignore = ['tests']\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    for name in [".pyrn.toml", "pyrn.toml"] {
        let repo = tempfile::tempdir().unwrap();
        fs::write(repo.path().join(name), &config).unwrap();
        for args in [
            &["config", "show", "--json"][..],
            &["plan", "--changed", "test_ok.py", "--json"],
        ] {
            let out = Command::new(pyrn_bin())
                .current_dir(repo.path())
                .args(args)
                .args(["--repo", "."])
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains(&format!(
                    "invalid pyrn configuration: {name}: expected UTF-8"
                )),
                "{args:?}: {stderr}"
            );
        }
    }
}

#[test]
fn malformed_pyrn_toml_and_tool_pyrn_exit_2_across_all_cli_commands() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("tests/test_ok.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    git_ok(repo.path(), &["init", "-q"]);
    git_ok(repo.path(), &["config", "user.email", "ci@example.com"]);
    git_ok(repo.path(), &["config", "user.name", "CI"]);
    git_ok(repo.path(), &["add", "."]);
    git_ok(repo.path(), &["commit", "-qm", "init"]);

    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    // 1. Typo key in `.pyrn.toml` (`tainted_marker` instead of `tainted_markers`) must exit 2
    //    across commands that consume the existing configuration.
    fs::write(
        repo.path().join(".pyrn.toml"),
        "tainted_marker = [\"external_api\"]\n",
    )
    .unwrap();

    let invocations: &[&[&str]] = &[
        &["config", "show", "--repo", repo_s, "--json"],
        &["plan", "--repo", repo_s, "--json"],
        &[
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--json",
        ],
        &[
            "doctor",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--json",
        ],
        &["replay-git", "--repo", repo_s, "--limit", "1", "--json"],
        &[
            "daemon",
            "start",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
        ],
    ];

    for cmd_args in invocations {
        let out = Command::new(pyrn_bin()).args(*cmd_args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 on {cmd_args:?}, got {:?} stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("invalid pyrn configuration"),
            "expected invalid pyrn configuration diagnostic for {cmd_args:?}, got: {stderr}"
        );
    }

    let init = |extra: &[&str]| {
        Command::new(pyrn_bin())
            .args(["config", "init", "--repo", repo_s])
            .args(extra)
            .output()
            .unwrap()
    };
    assert_eq!(init(&[]).status.code(), Some(2));
    assert!(
        fs::read_to_string(repo.path().join(".pyrn.toml"))
            .unwrap()
            .contains("tainted_marker =")
    );
    let result = init(&["--force"]);
    assert!(result.status.success(), "{result:?}");
    pyrn_core::PyrnConfig::try_load_from_dir(repo.path()).unwrap();

    // 2. Invalid `[tool.pyrn]` in `pyproject.toml` must also exit 2.
    fs::remove_file(repo.path().join(".pyrn.toml")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pyrn]\nunknown_flag = 123\n",
    )
    .unwrap();
    let pyproj_out = Command::new(pyrn_bin())
        .args(["config", "show", "--repo", repo_s, "--json"])
        .output()
        .unwrap();
    assert_eq!(pyproj_out.status.code(), Some(2));
    assert_eq!(init(&["--force"]).status.code(), Some(2));
    assert!(!repo.path().join(".pyrn.toml").exists());
}

#[test]
fn pytest_reporting_flags_and_marker_listing_do_not_change_selection() {
    let Some(python) = find_test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\nmarkers =\n    custom_info: list without running\n",
    )
    .unwrap();
    let sentinel = root.join("executed");
    fs::write(
        root.join("test_sample.py"),
        r#"from pathlib import Path
def test_sample(pytestconfig):
    Path("executed").touch()
    assert pytestconfig.option.verbose <= -2
    assert pytestconfig.option.showlocals
    assert pytestconfig.option.tbstyle == "native"
    assert pytestconfig.option.color == "no"
    assert pytestconfig.option.reportchars == "a"
    assert not pytestconfig.pluginmanager.hasplugin("warnings")
"#,
    )
    .unwrap();
    let run = |args: &[&str]| {
        Command::new(pyrn_bin())
            .current_dir(root)
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .args(["run", "--python", &python, "-w", "1"])
            .args(args)
            .output()
            .unwrap()
    };
    for args in [vec!["--markers"], vec!["--", "--markers"]] {
        let out = run(&args);
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("custom_info"),
            "{out:?}"
        );
        assert!(!sentinel.exists());
    }
    fs::create_dir_all(root.join("a/b")).unwrap();
    fs::write(root.join("a/b/conftest.py"), "def pytest_configure(config): config.addinivalue_line('markers', 'nested_info: only for b')\n").unwrap();
    fs::write(
        root.join("a/b/test_case.py"),
        "def test_nested(): assert False\n",
    )
    .unwrap();
    let listed = Command::new(pyrn_bin())
        .current_dir(root.join("a"))
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args(["run", "--python", &python, "b/test_case.py", "--markers"])
        .output()
        .unwrap();
    assert!(
        listed.status.success() && String::from_utf8_lossy(&listed.stdout).contains("nested_info"),
        "{listed:?}"
    );
    for args in [
        vec!["--backend=pyrn", "--pdb"],
        vec!["--backend=pyrn", "--", "--pdb"],
        vec!["--backend=pyrn", "--", "--trace"],
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("interactive debugging"));
        assert!(!sentinel.exists());
    }
    let out = run(&[
        "-qq",
        "-ra",
        "-l",
        "-p",
        "no:warnings",
        "--tb=native",
        "--color=no",
        "test_sample.py",
    ]);
    assert!(out.status.success(), "{out:?}");
    assert!(sentinel.exists());
}

#[cfg(windows)]
#[test]
fn windows_junction_invocation_keeps_lexical_ancestor_configuration() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let target = tmp.path().join("outside");
    let link = root.join("alias");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&target).unwrap();
    fs::write(
        target.join("test_alias.py"),
        "from pathlib import Path\ndef test_alias(): assert Path.cwd().name == 'alias'\n",
    )
    .unwrap();
    let create = Command::new(&python)
        .args([
            "-c",
            "import _winapi, sys; _winapi.CreateJunction(*sys.argv[1:])",
        ])
        .arg(&target)
        .arg(&link)
        .output()
        .unwrap();
    assert!(create.status.success(), "{create:?}");
    for (options, expected) in [("-k unmatched_filter", 5), ("", 0)] {
        fs::write(
            root.join("pytest.ini"),
            format!("[pytest]\naddopts = {options}\n"),
        )
        .unwrap();
        for mut cmd in [
            {
                let mut cmd = Command::new(&python);
                cmd.args(["-m", "pytest", "-q"]);
                cmd
            },
            {
                let mut cmd = Command::new(pyrn_bin());
                cmd.args(["run", "--python", &python, "-w", "1"]);
                cmd
            },
        ] {
            let result = cmd
                .current_dir(&link)
                .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
                .output()
                .unwrap();
            assert_eq!(result.status.code(), Some(expected), "{cmd:?} {result:?}");
        }
    }
    fs::write(target.join("conftest.py"),
        "def pytest_addoption(parser): parser.addoption('--nested-junction', action='store_true')\n").unwrap();
    let out = Command::new(pyrn_bin())
        .current_dir(&link)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "run",
            "--python",
            &python,
            "-w",
            "1",
            "--",
            "--nested-junction",
            "test_alias.py",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

#[cfg(target_os = "linux")]
#[test]
fn cold_execution_preserves_the_verdict_on_read_only_cache_storage() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    fs::write(
        repo.path().join("test_case.py"),
        "def test_case(): assert False\n",
    )
    .unwrap();
    let dir = Path::new("/sys").join(format!("pyrn-test-{}", std::process::id()));
    if !Path::new("/sys").is_dir() || dir.exists() {
        return;
    }
    let run = |mode: &[&str]| {
        Command::new(pyrn_bin())
            .current_dir(repo.path())
            .env_remove("COVERAGE_FILE")
            .env_remove("PYTEST_ADDOPTS")
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .args(["run", "--python", &python, "--cache-dir"])
            .arg(&dir)
            .args(mode)
            .output()
            .unwrap()
    };
    for mode in [&[][..], &["--cache"]] {
        let result = run(mode);
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("temporary storage"),
            "{result:?}"
        );
    }
    for mode in [&["--cov"][..], &["--cov", "--cov-append"]] {
        let result = run(mode);
        assert_eq!(result.status.code(), Some(2), "{result:?}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("--cov-out"),
            "{result:?}"
        );
    }
    if Command::new(&python)
        .args(["-c", "import coverage"])
        .output()
        .is_ok_and(|out| out.status.success())
    {
        let result = run(&["--cov", "--cov-out", "explicit.coverage"]);
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(
            repo.path().join("explicit.coverage").is_file(),
            "{result:?}"
        );
    }
}

#[test]
fn cli_base_enforces_merge_base_config_authority_and_fail_on_empty_guard() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(repo.path().join("src/helper_mod.py"), "VALUE = 42\n").unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\"src\"]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_guard.py"),
        "import helper_mod\ndef test_guard():\n    assert helper_mod.VALUE == 42\n",
    )
    .unwrap();
    fs::write(repo.path().join("README.md"), "v1\n").unwrap();

    git_ok(repo.path(), &["init", "-q", "-b", "main"]);
    git_ok(repo.path(), &["config", "user.email", "ci@example.com"]);
    git_ok(repo.path(), &["config", "user.name", "CI"]);
    git_ok(repo.path(), &["add", "."]);
    git_ok(repo.path(), &["commit", "-qm", "base commit"]);

    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    // 1. Benign zero-impact change (`README.md` only) on a repo with real tests (`total_test_files == 1`)
    //    under `--tia --base main --fail-on-empty` must exit 0 (`is_tia_zero_impact == true`).
    git_ok(repo.path(), &["checkout", "-qb", "pr-docs"]);
    fs::write(repo.path().join("README.md"), "v2\n").unwrap();
    git_ok(repo.path(), &["add", "README.md"]);
    git_ok(repo.path(), &["commit", "-qm", "docs only"]);

    let docs_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--base",
            "main",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        docs_run.status.code(),
        Some(0),
        "zero-impact docs PR with total_test_files > 0 must exit 0 under --fail-on-empty: {}",
        String::from_utf8_lossy(&docs_run.stderr)
    );

    // 2. Candidate PR attempts to suppress tests by adding `.pyrn.toml` with `ignore = ["tests"]`,
    //    `testpaths = ["nonexistent"]`, `python_files = ["none_*.py"]`, and `norecursedirs = ["tests"]`.
    //    Both `pyrn plan --base main` and `pyrn run --tia --base main --fail-on-empty` MUST load
    //    authoritative config from `main`, escalate to `full`, and select/execute `tests/test_guard.py`!
    git_ok(repo.path(), &["checkout", "-qb", "pr-suppress", "main"]);
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\npython_functions = none_*\naddopts = -k \"not test_guard\"\n",
    )
    .unwrap();
    fs::write(
        repo.path().join(".pyrn.toml"),
        concat!(
            "testpaths = [\"nonexistent\"]\n",
            "python_files = [\"none_*.py\"]\n",
            "norecursedirs = [\"tests\"]\n",
            "ignore = [\"tests\"]\n",
            "[tia]\n",
            "unknown_path_policy = \"mapped_only\"\n",
        ),
    )
    .unwrap();
    git_ok(repo.path(), &["add", "pytest.ini", ".pyrn.toml"]);
    git_ok(
        repo.path(),
        &["commit", "-qm", "attempt config suppression"],
    );

    let plan_out = Command::new(pyrn_bin())
        .args(["plan", "--repo", repo_s, "--base", "main", "--json"])
        .output()
        .unwrap();
    assert_eq!(plan_out.status.code(), Some(0));
    let plan_json: serde_json::Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(
        plan_json["impact"]["effective_tier"].as_str(),
        Some("full_verified")
    );
    assert_eq!(
        plan_json["selected_files"],
        serde_json::json!(["tests/test_guard.py"])
    );

    let suppress_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--base",
            "main",
            "--fail-on-empty",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(suppress_run.status.code(), Some(0));
    let run_json: serde_json::Value = serde_json::from_slice(&suppress_run.stdout).unwrap();
    assert_eq!(run_json["receipt"]["tests_passed"].as_u64(), Some(1));

    // Also verify `--daemon` under `--tia --base main` bypasses candidate-config reload and executes `test_guard`.
    let suppress_daemon_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--daemon",
            "--tia",
            "--base",
            "main",
            "--fail-on-empty",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(suppress_daemon_run.status.code(), Some(0));
    let daemon_json: serde_json::Value =
        serde_json::from_slice(&suppress_daemon_run.stdout).unwrap();
    assert_eq!(daemon_json["receipt"]["tests_passed"].as_u64(), Some(1));

    // 2b. Config-less `--base` (zero config files at `main`) where candidate PR adds a brand-new
    //     `pytest.ini` (`python_functions = none_*`, `addopts = -k nonexistent`): `pyrn run --tia --base main`
    //     must synthesize a clean base `pytest.ini` stub so candidate `pytest.ini` cannot auto-load!
    let bare_repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(bare_repo.path().join("tests")).unwrap();
    fs::write(
        bare_repo.path().join("tests/test_bare.py"),
        "def test_bare_ok():\n    assert True\n",
    )
    .unwrap();
    git_ok(bare_repo.path(), &["init", "-q", "-b", "main"]);
    git_ok(
        bare_repo.path(),
        &["config", "user.email", "ci@example.com"],
    );
    git_ok(bare_repo.path(), &["config", "user.name", "CI"]);
    git_ok(bare_repo.path(), &["add", "."]);
    git_ok(bare_repo.path(), &["commit", "-qm", "config-less base"]);
    git_ok(bare_repo.path(), &["checkout", "-qb", "pr-add-ini"]);
    fs::write(
        bare_repo.path().join("pytest.ini"),
        "[pytest]\npython_functions = none_*\naddopts = -k nonexistent\n",
    )
    .unwrap();
    git_ok(bare_repo.path(), &["add", "pytest.ini"]);
    git_ok(bare_repo.path(), &["commit", "-qm", "inject pytest.ini"]);

    let bare_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            bare_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--base",
            "main",
            "--fail-on-empty",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bare_run.status.code(), Some(0));
    let bare_json: serde_json::Value = serde_json::from_slice(&bare_run.stdout).unwrap();
    assert_eq!(bare_json["receipt"]["tests_passed"].as_u64(), Some(1));

    // 3. Repository with 0 tests at both base and candidate MUST exit 5 under `--tia --fail-on-empty`
    //    (`total_test_files == 0` must never masquerade as `is_tia_zero_impact`).
    let empty_repo = tempfile::tempdir().unwrap();
    fs::write(empty_repo.path().join("app.py"), "X = 1\n").unwrap();
    git_ok(empty_repo.path(), &["init", "-q", "-b", "main"]);
    git_ok(
        empty_repo.path(),
        &["config", "user.email", "ci@example.com"],
    );
    git_ok(empty_repo.path(), &["config", "user.name", "CI"]);
    git_ok(empty_repo.path(), &["add", "."]);
    git_ok(empty_repo.path(), &["commit", "-qm", "empty suite"]);
    fs::write(empty_repo.path().join("README.md"), "doc\n").unwrap();

    let empty_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            empty_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--base",
            "main",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        empty_run.status.code(),
        Some(5),
        "0-test repository must still exit 5 under --tia --fail-on-empty: stdout={}",
        String::from_utf8_lossy(&empty_run.stdout)
    );
}

#[test]
fn explicit_config_empty_norecursedirs_override_allows_darcs_tests_in_runner() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("_darcs")).unwrap();
    fs::write(
        repo.path().join("_darcs/test_darcs.py"),
        "def test_inside_darcs():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("allow_all.ini"),
        "[pytest] # inline comment\nnorecursedirs = ; explicitly clear defaults\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("allow_all.toml"),
        "[tool.pytest]\nnorecursedirs = []\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("allow_legacy.toml"),
        "[tool.pytest.ini_options]\nnorecursedirs = []\n",
    )
    .unwrap();

    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    // Default run skips `_darcs/` (`--fail-on-empty` -> exit 5).
    let default_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--fail-on-empty",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(default_run.status.code(), Some(5));

    // Pytest 8 reads [tool.pytest.ini_options]. Native [tool.pytest]
    // support starts in pytest 9. Compare the native format to this runtime.
    for cfg_name in ["allow_all.ini", "allow_legacy.toml", "allow_all.toml"] {
        let expected = if cfg_name == "allow_all.toml" {
            let reference = Command::new(&python)
                .current_dir(repo.path())
                .args(["-m", "pytest", "-c", cfg_name, "-q"])
                .output()
                .unwrap();
            assert!(
                matches!(reference.status.code(), Some(0 | 5)),
                "{reference:?}"
            );
            reference.status.code().unwrap()
        } else {
            0
        };
        let out = Command::new(pyrn_bin())
            .args([
                "run",
                "--repo",
                repo_s,
                "--python",
                &python,
                "--cache-dir",
                cache_s,
                "-c",
                cfg_name,
                "-w",
                "1",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(expected),
            "expected -c {cfg_name} to match pytest for _darcs: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            j["receipt"]["tests_passed"].as_u64(),
            Some(u64::from(expected == 0))
        );
    }

    // Explicitly targeting `_darcs` (`pyrn run _darcs`) or configuring `-o testpaths=_darcs`
    // with default `norecursedirs` must collect `_darcs/test_darcs.py` while still excluding
    // `_darcs/.nested_hidden/test_ignored.py` strictly below `_darcs`.
    fs::create_dir_all(repo.path().join("_darcs/.nested_hidden")).unwrap();
    fs::write(
        repo.path().join("_darcs/.nested_hidden/test_ignored.py"),
        "def test_should_stay_excluded():\n    assert False\n",
    )
    .unwrap();

    let explicit_dir_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--cache",
            "-w",
            "1",
            "--json",
            "_darcs",
        ])
        .output()
        .unwrap();
    assert_eq!(
        explicit_dir_run.status.code(),
        Some(0),
        "explicit directory target _darcs must run _darcs/test_darcs.py under default norecursedirs: stdout={} stderr={}",
        String::from_utf8_lossy(&explicit_dir_run.stdout),
        String::from_utf8_lossy(&explicit_dir_run.stderr)
    );
    let explicit_dir_json: serde_json::Value =
        serde_json::from_slice(&explicit_dir_run.stdout).unwrap();
    assert_eq!(
        explicit_dir_json["receipt"]["tests_passed"].as_u64(),
        Some(1)
    );

    let testpaths_override_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--json",
            "--",
            "-o",
            "testpaths=_darcs",
        ])
        .output()
        .unwrap();
    assert_eq!(testpaths_override_run.status.code(), Some(0));
    let tp_json: serde_json::Value =
        serde_json::from_slice(&testpaths_override_run.stdout).unwrap();
    assert_eq!(tp_json["receipt"]["tests_passed"].as_u64(), Some(1));
}

#[test]
fn base_ref_authority_isolates_cas_across_different_base_configs_and_hits_same_base() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(repo.path().join("app.py"), "VAL = 1\n").unwrap();
    fs::write(
        repo.path().join("tests/test_warn.py"),
        "import warnings\nfrom app import VAL\n\ndef test_emits_warning():\n    warnings.warn('dep', UserWarning)\n    assert VAL >= 1\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\nfilterwarnings = ignore\n",
    )
    .unwrap();

    git_ok(repo.path(), &["init", "-q", "-b", "base-ignore"]);
    git_ok(repo.path(), &["config", "user.email", "ci@example.com"]);
    git_ok(repo.path(), &["config", "user.name", "CI"]);
    git_ok(repo.path(), &["add", "."]);
    git_ok(repo.path(), &["commit", "-qm", "base-ignore"]);

    // Create `base-error` where `filterwarnings = error` turns `UserWarning` into a test failure.
    git_ok(repo.path(), &["checkout", "-qb", "base-error"]);
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\nfilterwarnings = error\n",
    )
    .unwrap();
    git_ok(repo.path(), &["add", "pytest.ini"]);
    git_ok(repo.path(), &["commit", "-qm", "base-error"]);

    // Candidate checkout branched from `base-error` modifying only `app.py` (so `pytest.ini`
    // in the candidate working tree equals `base-error` and `StrictImpacted` does NOT trigger
    // `FullVerified` fallback when diffed against `base-error`).
    git_ok(repo.path(), &["checkout", "-qb", "candidate"]);
    fs::write(repo.path().join("app.py"), "VAL = 2\n").unwrap();
    git_ok(repo.path(), &["add", "app.py"]);
    git_ok(repo.path(), &["commit", "-qm", "touch app"]);

    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    // 1. Run `candidate` against `--base base-ignore` with `--cache`: authoritative `base-ignore`
    //    `filterwarnings = ignore` passes and seeds CAS (including cross-tier `StrictImpacted`).
    let run_ignore = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--cache",
            "--base",
            "base-ignore",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run_ignore.status.code(),
        Some(0),
        "expected --base base-ignore to pass under filterwarnings=ignore: stdout={} stderr={}",
        String::from_utf8_lossy(&run_ignore.stdout),
        String::from_utf8_lossy(&run_ignore.stderr)
    );
    let ignore_json: serde_json::Value = serde_json::from_slice(&run_ignore.stdout).unwrap();
    assert_eq!(ignore_json["receipt"]["tests_passed"].as_u64(), Some(1));
    assert_eq!(ignore_json["cache_seeded"].as_u64(), Some(1));

    // 2. Run the EXACT SAME `candidate` checkout against `--base base-error` with `--cache`:
    //    must NOT collide with `base-ignore`'s CAS entry; must execute under `filterwarnings = error`
    //    and fail with exit code 1!
    let run_error = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--cache",
            "--base",
            "base-error",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run_error.status.code(),
        Some(1),
        "expected --base base-error to miss base-ignore CAS and fail under filterwarnings=error: stdout={} stderr={}",
        String::from_utf8_lossy(&run_error.stdout),
        String::from_utf8_lossy(&run_error.stderr)
    );
    let error_json: serde_json::Value = serde_json::from_slice(&run_error.stdout).unwrap();
    assert_eq!(error_json["receipt"]["tests_cached"].as_u64(), Some(0));
    assert_eq!(error_json["receipt"]["tests_failed"].as_u64(), Some(1));

    // 3. Branch `candidate-ignore` from `base-ignore` touching only `app.py` and run `--tia --cache --base base-ignore`
    //    twice: ephemeral base-config directory names must NOT perturb `cas_env_fp`, so the second
    //    run hits CAS cleanly (`tests_cached == 1`).
    git_ok(
        repo.path(),
        &["checkout", "-qb", "candidate-ignore", "base-ignore"],
    );
    fs::write(repo.path().join("app.py"), "VAL = 3\n").unwrap();
    git_ok(repo.path(), &["add", "app.py"]);
    git_ok(repo.path(), &["commit", "-qm", "touch app on ignore base"]);

    let seed_same_base = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--cache",
            "--base",
            "base-ignore",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(seed_same_base.status.code(), Some(0));

    let hit_same_base = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--cache",
            "--base",
            "base-ignore",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(hit_same_base.status.code(), Some(0));
    let hit_json: serde_json::Value = serde_json::from_slice(&hit_same_base.stdout).unwrap();
    assert_eq!(
        hit_json["receipt"]["tests_cached"].as_u64(),
        Some(1),
        "expected repeated --tia --cache --base base-ignore run to hit CAS deterministically: {hit_json}"
    );

    // 4. Empty-collection caching (`-m slow` deselecting `test_emits_warning`) under `--tia --cache --base`:
    //    `pyrn_worker.py` must recognize `trusted_config_root` so Run 1 seeds `collection_empty_cache`
    //    and Run 2 short-circuits with `limiting_factor == "all_cached"` (0 workers booted).
    let seed_empty_coll = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--cache",
            "--base",
            "base-ignore",
            "-m",
            "slow",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    // An empty collection remains an empty pytest run even when it can be memoized.
    assert_eq!(seed_empty_coll.status.code(), Some(5));

    let hit_empty_coll = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--cache",
            "--base",
            "base-ignore",
            "-m",
            "slow",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(hit_empty_coll.status.code(), Some(5));
    let seed_empty_json: serde_json::Value =
        serde_json::from_slice(&seed_empty_coll.stdout).unwrap();
    let seed_summary = seed_empty_json["receipt"]["summary"].as_str().unwrap_or("");
    assert!(
        !seed_summary.contains("workers=0(all_cached)"),
        "first -m slow run must collect via worker before seeding: {seed_summary}"
    );
    let hit_empty_json: serde_json::Value = serde_json::from_slice(&hit_empty_coll.stdout).unwrap();
    let hit_summary = hit_empty_json["receipt"]["summary"].as_str().unwrap_or("");
    assert!(
        hit_summary.contains("workers=0(all_cached)"),
        "expected second --tia --cache --base -m slow run to hit collection_empty_cache: {hit_empty_json}"
    );

    // 5. Explicit relative `-o pythonpath=src` override under `--tia --base`: must be rebased
    //    against `project_root` rather than the ephemeral base snapshot directory so imports from
    //    `src/` succeed instead of failing with `ModuleNotFoundError`.
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::write(repo.path().join("src/ext_pkg.py"), "MAGIC = 42\n").unwrap();
    fs::write(
        repo.path().join("tests/test_src_import.py"),
        "from ext_pkg import MAGIC\n\ndef test_src_override_import():\n    assert MAGIC == 42\n",
    )
    .unwrap();
    let py_path_override = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--base",
            "base-ignore",
            "-w",
            "1",
            "--json",
            "--",
            "-o",
            "pythonpath=src",
        ])
        .output()
        .unwrap();
    assert_eq!(
        py_path_override.status.code(),
        Some(0),
        "expected --tia --base -- -o pythonpath=src to resolve src against project_root: stdout={} stderr={}",
        String::from_utf8_lossy(&py_path_override.stdout),
        String::from_utf8_lossy(&py_path_override.stderr)
    );
    let pp_json: serde_json::Value = serde_json::from_slice(&py_path_override.stdout).unwrap();
    assert!(
        pp_json["receipt"]["tests_passed"].as_u64().unwrap_or(0) >= 1,
        "expected test_src_override_import to pass: {pp_json}"
    );
}

#[test]
fn run_tia_base_pytest_addopts_pythonpath_override_replaces_and_clears_base_pythonpath() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache_dir = tempfile::tempdir().unwrap();
    git_ok(repo.path(), &["init"]);
    git_ok(repo.path(), &["config", "user.email", "test@example.com"]);
    git_ok(repo.path(), &["config", "user.name", "Test"]);

    fs::create_dir_all(repo.path().join("old_pkg")).unwrap();
    fs::create_dir_all(repo.path().join("new_pkg")).unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\ntestpaths = tests\npythonpath = old_pkg\n",
    )
    .unwrap();
    fs::write(repo.path().join("old_pkg/mod_x.py"), "WHO = 'old'\n").unwrap();
    fs::write(repo.path().join("new_pkg/mod_x.py"), "WHO = 'new'\n").unwrap();
    fs::write(
        repo.path().join("tests/test_which_pkg.py"),
        "from mod_x import WHO\n\ndef test_who():\n    assert WHO == 'new_v2'\n",
    )
    .unwrap();
    git_ok(repo.path(), &["add", "."]);
    git_ok(
        repo.path(),
        &["commit", "-m", "base with old_pkg pythonpath"],
    );
    git_ok(repo.path(), &["branch", "base-pp"]);

    // Candidate edits ONLY `WHO` in `new_pkg/mod_x.py`; under `PYTEST_ADDOPTS="-o pythonpath=new_pkg"`,
    // TIA must resolve `mod_x` to `new_pkg/mod_x.py`, select `tests/test_which_pkg.py`, and
    // workers must import `new_pkg/mod_x.py` (`WHO == 'new_v2'`) rather than `old_pkg/mod_x.py`.
    fs::write(repo.path().join("new_pkg/mod_x.py"), "WHO = 'new_v2'\n").unwrap();

    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache_dir.path().to_str().unwrap();

    let replace_run = Command::new(pyrn_bin())
        .env("PYTEST_ADDOPTS", "-o pythonpath=new_pkg")
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--base",
            "base-pp",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        replace_run.status.code(),
        Some(0),
        "expected PYTEST_ADDOPTS='-o pythonpath=new_pkg' to replace base old_pkg and pass: stdout={} stderr={}",
        String::from_utf8_lossy(&replace_run.stdout),
        String::from_utf8_lossy(&replace_run.stderr)
    );
    let replace_json: serde_json::Value = serde_json::from_slice(&replace_run.stdout).unwrap();
    assert_eq!(
        replace_json["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected test_who to run and pass with WHO == 'new': {replace_json}"
    );

    // An empty `PYTEST_ADDOPTS="-o pythonpath="` must clear base `pythonpath = old_pkg` so
    // `from mod_x import WHO` fails collection with `ModuleNotFoundError` instead of falling back
    // to `old_pkg`.
    fs::write(
        repo.path().join("tests/test_which_pkg.py"),
        "from mod_x import WHO\n\ndef test_who():\n    assert WHO in ('old', 'new')\n",
    )
    .unwrap();
    let clear_run = Command::new(pyrn_bin())
        .env("PYTEST_ADDOPTS", "-o pythonpath=")
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--base",
            "base-pp",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_ne!(
        clear_run.status.code(),
        Some(0),
        "expected PYTEST_ADDOPTS='-o pythonpath=' to clear base old_pkg and fail import: stdout={} stderr={}",
        String::from_utf8_lossy(&clear_run.stdout),
        String::from_utf8_lossy(&clear_run.stderr)
    );
}

#[test]
fn explicit_testpaths_build_tests_and_package_build_target_discover_and_run_on_disk() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache_dir = tempfile::tempdir().unwrap();

    // 1. On-disk `pytest.ini` configuring `testpaths = build/tests` WITHOUT `build/__init__.py`:
    //    both `pyrn plan` (`InMemoryTree::load_from_fs`) and `pyrn run --cache` must discover
    //    `build/tests/test_in_build.py` while still skipping `norecursedirs` (`venv`) strictly
    //    below `build/tests`.
    fs::create_dir_all(repo.path().join("build/tests/venv")).unwrap();
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\ntestpaths = build/tests\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("build/tests/test_in_build.py"),
        "def test_build_suite():\n    assert 2 + 2 == 4\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("build/tests/venv/test_ignored_venv.py"),
        "def test_should_not_run():\n    assert False\n",
    )
    .unwrap();

    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache_dir.path().to_str().unwrap();

    let plan_out = Command::new(pyrn_bin())
        .args(["plan", "--repo", repo_s, "--json"])
        .output()
        .unwrap();
    assert_eq!(
        plan_out.status.code(),
        Some(0),
        "plan failed: stdout={} stderr={}",
        String::from_utf8_lossy(&plan_out.stdout),
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_json: serde_json::Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(
        plan_json["selected_files"],
        serde_json::json!(["build/tests/test_in_build.py"]),
        "expected InMemoryTree::load_from_fs to index configured build/tests suite: {plan_json}"
    );

    let run_out = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--cache",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run_out.status.code(),
        Some(0),
        "expected testpaths = build/tests on disk to run and pass: stdout={} stderr={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_json: serde_json::Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(
        run_json["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected build/tests/test_in_build.py to pass: {run_json}"
    );

    // 2. Explicit CLI directory target `pyrn run build` when `build/__init__.py` marks `build`
    //    as an intentional Python package.
    let pkg_repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(pkg_repo.path().join("build")).unwrap();
    fs::write(pkg_repo.path().join("build/__init__.py"), "").unwrap();
    fs::write(
        pkg_repo.path().join("build/test_pkg_build.py"),
        "def test_pkg_build_ok():\n    assert True\n",
    )
    .unwrap();
    let pkg_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            pkg_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--json",
            "build",
        ])
        .output()
        .unwrap();
    assert_eq!(
        pkg_run.status.code(),
        Some(0),
        "expected `pyrn run build` on Python package `build/` to pass: stdout={} stderr={}",
        String::from_utf8_lossy(&pkg_run.stdout),
        String::from_utf8_lossy(&pkg_run.stderr)
    );
    let pkg_json: serde_json::Value = serde_json::from_slice(&pkg_run.stdout).unwrap();
    assert_eq!(
        pkg_json["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected build/test_pkg_build.py to pass: {pkg_json}"
    );

    // 3. `pytest.ini` `[pytest] # sec comment` + `testpaths = tests # integration` must preserve
    //    `iniconfig` inline value tokens so both `tests/` and `integration/` suites are discovered
    //    and executed on ordinary `pyrn run`.
    let ini_repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(ini_repo.path().join("tests")).unwrap();
    fs::create_dir_all(ini_repo.path().join("integration")).unwrap();
    fs::write(
        ini_repo.path().join("pytest.ini"),
        "[pytest] # section comment\ntestpaths = tests # integration\n",
    )
    .unwrap();
    fs::write(
        ini_repo.path().join("tests/test_unit.py"),
        "def test_u():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        ini_repo.path().join("integration/test_integ.py"),
        "def test_i():\n    assert True\n",
    )
    .unwrap();
    let ini_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            ini_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ini_run.status.code(),
        Some(0),
        "expected testpaths = tests # integration to run both suites: stdout={} stderr={}",
        String::from_utf8_lossy(&ini_run.stdout),
        String::from_utf8_lossy(&ini_run.stderr)
    );
    let ini_json: serde_json::Value = serde_json::from_slice(&ini_run.stdout).unwrap();
    assert_eq!(
        ini_json["receipt"]["tests_passed"].as_u64(),
        Some(2),
        "expected both tests/test_unit.py and integration/test_integ.py to pass: {ini_json}"
    );

    // 4. Explicit excluded directory target (`_darcs`) in a repo WITHOUT configured `testpaths`
    //    must still register `_darcs` in `DependencyGraph` so `pyrn run _darcs --tia --changed
    //    _darcs/conftest.py` builds fixture edges and selects `_darcs/test_darcs_tia.py`.
    let darcs_repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(darcs_repo.path().join("_darcs")).unwrap();
    fs::write(
        darcs_repo.path().join("_darcs/conftest.py"),
        "import pytest\n\n@pytest.fixture\ndef darcs_val():\n    return 7\n",
    )
    .unwrap();
    fs::write(
        darcs_repo.path().join("_darcs/test_darcs_tia.py"),
        "def test_uses_darcs_fixture(darcs_val):\n    assert darcs_val == 7\n",
    )
    .unwrap();
    let darcs_tia_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            darcs_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--tia",
            "--changed",
            "_darcs/conftest.py",
            "-w",
            "1",
            "--json",
            "_darcs",
        ])
        .output()
        .unwrap();
    assert_eq!(
        darcs_tia_run.status.code(),
        Some(0),
        "expected `pyrn run _darcs --tia --changed _darcs/conftest.py` to select and pass: stdout={} stderr={}",
        String::from_utf8_lossy(&darcs_tia_run.stdout),
        String::from_utf8_lossy(&darcs_tia_run.stderr)
    );
    let darcs_tia_json: serde_json::Value = serde_json::from_slice(&darcs_tia_run.stdout).unwrap();
    assert_eq!(
        darcs_tia_json["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected _darcs/test_darcs_tia.py to be selected via conftest fixture edge and pass: {darcs_tia_json}"
    );
}

#[test]
fn base_symlinked_config_and_empty_python_functions_pattern_preserved_under_tia_base() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache_dir = tempfile::tempdir().unwrap();
    git_ok(repo.path(), &["init"]);
    git_ok(repo.path(), &["config", "user.email", "test@example.com"]);
    git_ok(repo.path(), &["config", "user.name", "Test"]);

    // Commit `conf/pytest.ini` (with explicit empty `python_functions =`) and record `pytest.ini`
    // in Git's index with mode `120000` (`pytest.ini -> conf/pytest.ini`) so the test works
    // identically on Windows, macOS, and Linux without OS symlink elevation.
    fs::create_dir_all(repo.path().join("conf")).unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("conf/pytest.ini"),
        "[pytest]\ntestpaths = tests\npython_functions =\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_only_unittest.py"),
        concat!(
            "import unittest\n\n",
            "def test_plain_function_must_not_collect():\n",
            "    raise AssertionError('plain test_* collected despite empty python_functions')\n\n",
            "class UnittestSuite(unittest.TestCase):\n",
            "    def test_case_method(self):\n",
            "        self.assertEqual(3 * 3, 9)\n",
        ),
    )
    .unwrap();
    git_ok(
        repo.path(),
        &["add", "conf/pytest.ini", "tests/test_only_unittest.py"],
    );

    let hash_out = Command::new("git")
        .arg("-C")
        .arg(repo.path())
        .args(["hash-object", "-w", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child
                .stdin
                .take()
                .unwrap()
                .write_all(b"conf/pytest.ini")
                .unwrap();
            child.wait_with_output()
        })
        .unwrap();
    assert!(hash_out.status.success());
    let link_oid = String::from_utf8_lossy(&hash_out.stdout).trim().to_owned();
    let cacheinfo = format!("120000,{link_oid},pytest.ini");
    git_ok(
        repo.path(),
        &["update-index", "--add", "--cacheinfo", &cacheinfo],
    );
    git_ok(
        repo.path(),
        &[
            "commit",
            "-m",
            "base with symlinked pytest.ini and empty python_functions",
        ],
    );
    git_ok(repo.path(), &["branch", "base-sym"]);

    // Candidate modifies `tests/test_only_unittest.py` AND writes a rogue working-tree `pytest.ini`
    // trying to re-enable `python_functions = test_*`. Authoritative `--base` must dereference the
    // `120000` symlink to `conf/pytest.ini` AND preserve the empty `python_functions =` override so
    // `UnittestSuite::test_case_method` passes while `test_plain_function_must_not_collect` is
    // excluded!
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\ntestpaths = tests\npython_functions = test_*\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_only_unittest.py"),
        concat!(
            "import unittest\n\n",
            "def test_plain_function_must_not_collect():\n",
            "    raise AssertionError('plain test_* collected despite empty python_functions')\n\n",
            "class UnittestSuite(unittest.TestCase):\n",
            "    def test_case_method(self):\n",
            "        self.assertEqual(4 * 4, 16)\n",
        ),
    )
    .unwrap();

    let run_out = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "--tia",
            "--base",
            "base-sym",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run_out.status.code(),
        Some(0),
        "expected symlinked base pytest.ini + empty python_functions to pass unittest only: stdout={} stderr={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_json: serde_json::Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(
        run_json["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected only UnittestSuite::test_case_method to run and pass: {run_json}"
    );
    assert_eq!(
        run_json["receipt"]["tests_failed"].as_u64(),
        Some(0),
        "expected plain test_* function not to be collected: {run_json}"
    );

    // 2. Monorepo subdirectory (`--repo <root>/pkg`): `git ls-tree --full-tree` must list
    //    `pkg/pytest.ini` cleanly even when Git runs with `-C <root>/pkg`.
    fs::create_dir_all(repo.path().join("pkg/tests")).unwrap();
    fs::write(
        repo.path().join("pkg/pytest.ini"),
        "[pytest]\ntestpaths = tests\npython_files = check_*.py\npython_functions = check_*\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("pkg/tests/check_sub.py"),
        "def check_monorepo_sub():\n    assert 5 + 5 == 10\n",
    )
    .unwrap();
    git_ok(repo.path(), &["add", "pkg"]);
    git_ok(repo.path(), &["commit", "-m", "add monorepo pkg"]);
    git_ok(repo.path(), &["branch", "base-monorepo"]);

    // Candidate weakens `pkg/pytest.ini` to `python_files = none_*.py` and edits `check_sub.py`.
    fs::write(
        repo.path().join("pkg/pytest.ini"),
        "[pytest]\ntestpaths = tests\npython_files = none_*.py\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("pkg/tests/check_sub.py"),
        "def check_monorepo_sub():\n    assert 6 + 6 == 12\n",
    )
    .unwrap();

    let sub_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().join("pkg").to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "--tia",
            "--base",
            "base-monorepo",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        sub_run.status.code(),
        Some(0),
        "expected monorepo subdir --tia --base to load pkg/pytest.ini: stdout={} stderr={}",
        String::from_utf8_lossy(&sub_run.stdout),
        String::from_utf8_lossy(&sub_run.stderr)
    );
    let sub_json: serde_json::Value = serde_json::from_slice(&sub_run.stdout).unwrap();
    assert_eq!(
        sub_json["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected check_monorepo_sub to run and pass under monorepo base config: {sub_json}"
    );

    // 3. Escaping `120000` symlink in `--base` (`pytest.ini -> ../outside.ini`) must propagate
    //    `ConfigError` (exit 2) in `run --tia --base` instead of silently falling back to candidate!
    let esc_repo = tempfile::tempdir().unwrap();
    git_ok(esc_repo.path(), &["init"]);
    git_ok(
        esc_repo.path(),
        &["config", "user.email", "test@example.com"],
    );
    git_ok(esc_repo.path(), &["config", "user.name", "Test"]);
    fs::create_dir_all(esc_repo.path().join("tests")).unwrap();
    fs::write(
        esc_repo.path().join("tests/test_esc.py"),
        "def test_esc():\n    assert False\n",
    )
    .unwrap();
    git_ok(esc_repo.path(), &["add", "tests/test_esc.py"]);
    let esc_oid_out = Command::new("git")
        .arg("-C")
        .arg(esc_repo.path())
        .args(["hash-object", "-w", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child
                .stdin
                .take()
                .unwrap()
                .write_all(b"../outside.ini")
                .unwrap();
            child.wait_with_output()
        })
        .unwrap();
    let esc_oid = String::from_utf8_lossy(&esc_oid_out.stdout)
        .trim()
        .to_owned();
    git_ok(
        esc_repo.path(),
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("120000,{esc_oid},pytest.ini"),
        ],
    );
    git_ok(
        esc_repo.path(),
        &["commit", "-m", "base with escaping symlink"],
    );
    git_ok(esc_repo.path(), &["branch", "base-esc"]);

    fs::write(esc_repo.path().join(".pyrn.toml"), "ignore = [\"tests\"]\n").unwrap();
    let esc_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            esc_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "--tia",
            "--base",
            "base-esc",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        esc_run.status.code(),
        Some(2),
        "expected escaping base symlink to fail closed with exit 2: stdout={} stderr={}",
        String::from_utf8_lossy(&esc_run.stdout),
        String::from_utf8_lossy(&esc_run.stderr)
    );

    // 4. Symlinked parent directory (`pytest.ini -> config_alias/pytest.ini` where
    //    `config_alias -> config`) in `--base` must resolve component-by-component.
    let parent_sym = tempfile::tempdir().unwrap();
    git_ok(parent_sym.path(), &["init"]);
    git_ok(
        parent_sym.path(),
        &["config", "user.email", "test@example.com"],
    );
    git_ok(parent_sym.path(), &["config", "user.name", "Test"]);
    fs::create_dir_all(parent_sym.path().join("config")).unwrap();
    fs::create_dir_all(parent_sym.path().join("tests")).unwrap();
    fs::write(
        parent_sym.path().join("config/pytest.ini"),
        "[pytest]\ntestpaths = tests\npython_files = spec_*.py\npython_functions = spec_*\n",
    )
    .unwrap();
    fs::write(
        parent_sym.path().join("tests/spec_parent.py"),
        "def spec_via_parent_symlink():\n    assert 9 - 4 == 5\n",
    )
    .unwrap();
    git_ok(
        parent_sym.path(),
        &["add", "config/pytest.ini", "tests/spec_parent.py"],
    );
    let write_git_blob = |dir: &Path, bytes: &[u8]| -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                child.stdin.take().unwrap().write_all(bytes).unwrap();
                child.wait_with_output()
            })
            .unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    let dir_link_oid = write_git_blob(parent_sym.path(), b"config");
    let file_link_oid = write_git_blob(parent_sym.path(), b"config_alias/pytest.ini");
    git_ok(
        parent_sym.path(),
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("120000,{dir_link_oid},config_alias"),
        ],
    );
    git_ok(
        parent_sym.path(),
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("120000,{file_link_oid},pytest.ini"),
        ],
    );
    git_ok(
        parent_sym.path(),
        &["commit", "-m", "base with symlinked parent dir"],
    );
    git_ok(parent_sym.path(), &["branch", "base-parent-sym"]);

    fs::write(
        parent_sym.path().join("tests/spec_parent.py"),
        "def spec_via_parent_symlink():\n    assert 10 - 3 == 7\n",
    )
    .unwrap();
    let parent_sym_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            parent_sym.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "--tia",
            "--base",
            "base-parent-sym",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        parent_sym_run.status.code(),
        Some(0),
        "expected parent-symlinked base pytest.ini to resolve: stdout={} stderr={}",
        String::from_utf8_lossy(&parent_sym_run.stdout),
        String::from_utf8_lossy(&parent_sym_run.stderr)
    );
    let parent_sym_json: serde_json::Value =
        serde_json::from_slice(&parent_sym_run.stdout).unwrap();
    assert_eq!(
        parent_sym_json["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected spec_via_parent_symlink to be discovered and pass: {parent_sym_json}"
    );

    // 5. Config `pythonpath = old_pkg` + `addopts = -o pythonpath=new_pkg` overridden with CLI
    //    `-- -o addopts=` must restore `old_pkg` across both TIA `source_roots` and worker `sys.path`.
    let addopts_repo = tempfile::tempdir().unwrap();
    git_ok(addopts_repo.path(), &["init"]);
    git_ok(
        addopts_repo.path(),
        &["config", "user.email", "test@example.com"],
    );
    git_ok(addopts_repo.path(), &["config", "user.name", "Test"]);
    fs::create_dir_all(addopts_repo.path().join("old_pkg")).unwrap();
    fs::create_dir_all(addopts_repo.path().join("new_pkg")).unwrap();
    fs::create_dir_all(addopts_repo.path().join("tests")).unwrap();
    fs::write(
        addopts_repo.path().join("pytest.ini"),
        "[pytest]\ntestpaths = tests\npythonpath = old_pkg\naddopts = -o pythonpath=new_pkg\n",
    )
    .unwrap();
    fs::write(
        addopts_repo.path().join("old_pkg/mod_z.py"),
        "ORIGIN = 'old_v1'\n",
    )
    .unwrap();
    fs::write(
        addopts_repo.path().join("new_pkg/mod_z.py"),
        "ORIGIN = 'new_v1'\n",
    )
    .unwrap();
    fs::write(
        addopts_repo.path().join("tests/test_addopts_reset.py"),
        "from mod_z import ORIGIN\n\ndef test_origin():\n    assert ORIGIN == 'old_v2'\n",
    )
    .unwrap();
    git_ok(addopts_repo.path(), &["add", "."]);
    git_ok(
        addopts_repo.path(),
        &["commit", "-m", "base with addopts pythonpath"],
    );
    git_ok(addopts_repo.path(), &["branch", "base-addopts-reset"]);

    // Candidate edits ONLY `old_pkg/mod_z.py`; with `-- -o addopts=`, TIA must associate
    // `test_addopts_reset.py` with `old_pkg/mod_z.py` and workers must import `old_pkg/mod_z.py`.
    fs::write(
        addopts_repo.path().join("old_pkg/mod_z.py"),
        "ORIGIN = 'old_v2'\n",
    )
    .unwrap();
    let reset_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            addopts_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "--tia",
            "--base",
            "base-addopts-reset",
            "-w",
            "1",
            "--json",
            "--",
            "-o",
            "addopts=",
        ])
        .output()
        .unwrap();
    assert_eq!(
        reset_run.status.code(),
        Some(0),
        "expected `-o addopts=` to restore base `pythonpath = old_pkg`: stdout={} stderr={}",
        String::from_utf8_lossy(&reset_run.stdout),
        String::from_utf8_lossy(&reset_run.stderr)
    );
    let reset_json: serde_json::Value = serde_json::from_slice(&reset_run.stdout).unwrap();
    assert_eq!(
        reset_json["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected test_origin to select and pass against old_pkg/mod_z.py: {reset_json}"
    );

    // 6. Base `pythonpath = src,extra` (single directory containing a comma) must be preserved as
    //    one path token under `run --tia --base` rather than split on commas.
    let comma_repo = tempfile::tempdir().unwrap();
    git_ok(comma_repo.path(), &["init"]);
    git_ok(
        comma_repo.path(),
        &["config", "user.email", "test@example.com"],
    );
    git_ok(comma_repo.path(), &["config", "user.name", "Test"]);
    fs::create_dir_all(comma_repo.path().join("src,extra")).unwrap();
    fs::create_dir_all(comma_repo.path().join("tests")).unwrap();
    fs::write(
        comma_repo.path().join("pytest.ini"),
        "[pytest]\ntestpaths = tests\npythonpath = src,extra\n",
    )
    .unwrap();
    fs::write(
        comma_repo.path().join("src,extra/comma_mod.py"),
        "COMMA_VAL = 10\n",
    )
    .unwrap();
    fs::write(
        comma_repo.path().join("tests/test_comma_pp.py"),
        "from comma_mod import COMMA_VAL\n\ndef test_comma_pp():\n    assert COMMA_VAL == 20\n",
    )
    .unwrap();
    git_ok(comma_repo.path(), &["add", "."]);
    git_ok(
        comma_repo.path(),
        &["commit", "-m", "base with comma pythonpath"],
    );
    git_ok(comma_repo.path(), &["branch", "base-comma"]);

    fs::write(
        comma_repo.path().join("src,extra/comma_mod.py"),
        "COMMA_VAL = 20\n",
    )
    .unwrap();
    let comma_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            comma_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "--tia",
            "--base",
            "base-comma",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        comma_run.status.code(),
        Some(0),
        "expected comma directory in base pythonpath to resolve intact: stdout={} stderr={}",
        String::from_utf8_lossy(&comma_run.stdout),
        String::from_utf8_lossy(&comma_run.stderr)
    );
    let comma_json: serde_json::Value = serde_json::from_slice(&comma_run.stdout).unwrap();
    assert_eq!(
        comma_json["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected test_comma_pp to import from `src,extra` and pass: {comma_json}"
    );

    // 7. Checkout directory containing an apostrophe (`project_O'Brien`) with base `pythonpath = src`
    //    must shell-escape the rebased path so pytest's `shlex.split` never raises `No closing quotation`.
    let quote_parent = tempfile::tempdir().unwrap();
    let quote_repo = quote_parent.path().join("project_O'Brien");
    fs::create_dir_all(quote_repo.join("src")).unwrap();
    fs::create_dir_all(quote_repo.join("tests")).unwrap();
    git_ok(&quote_repo, &["init"]);
    git_ok(&quote_repo, &["config", "user.email", "test@example.com"]);
    git_ok(&quote_repo, &["config", "user.name", "Test"]);
    fs::write(
        quote_repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\npythonpath = src\n",
    )
    .unwrap();
    fs::write(quote_repo.join("src/ob_mod.py"), "OB_VAL = 1\n").unwrap();
    fs::write(
        quote_repo.join("tests/test_ob.py"),
        "from ob_mod import OB_VAL\n\ndef test_ob():\n    assert OB_VAL == 2\n",
    )
    .unwrap();
    git_ok(&quote_repo, &["add", "."]);
    git_ok(&quote_repo, &["commit", "-m", "base in O'Brien dir"]);
    git_ok(&quote_repo, &["branch", "base-ob"]);

    fs::write(quote_repo.join("src/ob_mod.py"), "OB_VAL = 2\n").unwrap();
    let ob_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            quote_repo.to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "--tia",
            "--base",
            "base-ob",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ob_run.status.code(),
        Some(0),
        "expected checkout path containing apostrophe to shell-escape pythonpath cleanly: stdout={} stderr={}",
        String::from_utf8_lossy(&ob_run.stdout),
        String::from_utf8_lossy(&ob_run.stderr)
    );
    let ob_json: serde_json::Value = serde_json::from_slice(&ob_run.stdout).unwrap();
    assert_eq!(
        ob_json["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected test_ob in project_O'Brien to pass: {ob_json}"
    );

    // 8. `pythonpath = old_pkg` + `addopts = -o pythonpath=new_pkg` (without CLI `-o addopts=`)
    //    must match the active pytest interpreter's exact resolution order (pytest <= 9.0 imports
    //    `old_pkg`; pytest >= 9.1 / #14442 imports `new_pkg`).
    let probe = Command::new(&python)
        .args([
            "-c",
            "import inspect, _pytest.config; print('new' if 'parse_override_ini(self.known_args_namespace.override_ini)' in inspect.getsource(_pytest.config.Config.parse) else 'old')",
        ])
        .output()
        .unwrap();
    assert!(probe.status.success());
    let expected_pkg = String::from_utf8_lossy(&probe.stdout).trim().to_owned();
    let ver_repo = tempfile::tempdir().unwrap();
    git_ok(ver_repo.path(), &["init"]);
    git_ok(
        ver_repo.path(),
        &["config", "user.email", "test@example.com"],
    );
    git_ok(ver_repo.path(), &["config", "user.name", "Test"]);
    fs::create_dir_all(ver_repo.path().join("old_pkg")).unwrap();
    fs::create_dir_all(ver_repo.path().join("new_pkg")).unwrap();
    fs::create_dir_all(ver_repo.path().join("tests")).unwrap();
    fs::write(
        ver_repo.path().join("pytest.ini"),
        "[pytest]\ntestpaths = tests\npythonpath = old_pkg\naddopts = -o pythonpath=new_pkg\n",
    )
    .unwrap();
    fs::write(ver_repo.path().join("old_pkg/mod_v.py"), "TAG = 'old_1'\n").unwrap();
    fs::write(ver_repo.path().join("new_pkg/mod_v.py"), "TAG = 'new_1'\n").unwrap();
    let expected_val = format!("{expected_pkg}_2");
    fs::write(
        ver_repo.path().join("tests/test_ver_parity.py"),
        format!(
            "from mod_v import TAG\n\ndef test_ver_parity():\n    assert TAG == '{expected_val}'\n"
        ),
    )
    .unwrap();
    git_ok(ver_repo.path(), &["add", "."]);
    git_ok(
        ver_repo.path(),
        &["commit", "-m", "base for pytest addopts parity"],
    );
    git_ok(ver_repo.path(), &["branch", "base-ver-parity"]);

    // Edit ONLY the active pytest version's winning package directory and verify both TIA
    // selection and worker execution agree with `python -m pytest`.
    let winning_file = if expected_pkg == "new" {
        "new_pkg/mod_v.py"
    } else {
        "old_pkg/mod_v.py"
    };
    fs::write(
        ver_repo.path().join(winning_file),
        format!("TAG = '{expected_val}'\n"),
    )
    .unwrap();
    let ver_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            ver_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "--tia",
            "--base",
            "base-ver-parity",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ver_run.status.code(),
        Some(0),
        "expected pyrn to match active pytest ({expected_pkg}) on addopts -o pythonpath: stdout={} stderr={}",
        String::from_utf8_lossy(&ver_run.stdout),
        String::from_utf8_lossy(&ver_run.stderr)
    );
    let ver_json: serde_json::Value = serde_json::from_slice(&ver_run.stdout).unwrap();
    assert_eq!(
        ver_json["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected test_ver_parity to select and pass against {winning_file}: {ver_json}"
    );
}

#[test]
fn plugin_wrapper_cannot_consume_a_failing_target_as_an_option_value() {
    let Some(python) = find_test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let tests = temp.path().join("tests");
    fs::create_dir(&tests).unwrap();
    fs::write(temp.path().join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        tests.join("test_fail.py"),
        "def test_fail(): assert False\n",
    )
    .unwrap();
    fs::write(tests.join("test_pass.py"), "def test_pass(): pass\n").unwrap();

    let run = |body: &str| {
        fs::write(
            tests.join("conftest.py"),
            format!(
                r#"class BooleanOptions:
    def __init__(self, parser):
        self.parser = parser
    def addoption(self, name):
        self.parser.addoption(name, action="store_true")

def pytest_addoption(parser):
    {body}
"#
            ),
        )
        .unwrap();
        Command::new(pyrn_bin())
            .current_dir(temp.path())
            .env_remove("PYTEST_ADDOPTS")
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .args([
                "run",
                "--python",
                &python,
                "-w",
                "1",
                "--",
                "--slow",
                "tests/test_fail.py",
                "tests/test_pass.py",
            ])
            .output()
            .unwrap()
    };
    for body in [
        "opts = BooleanOptions(parser)\n    opts.addoption('--slow')",
        "parser = BooleanOptions(parser)\n    parser.addoption('--slow')",
        "BooleanOptions(parser).addoption('--slow')",
    ] {
        let result = run(body);
        assert_eq!(result.status.code(), Some(2), "{body}: {result:?}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("--slow=VALUE"),
            "{result:?}"
        );
    }
    for body in [
        "parser.addoption('--slow', action='store_true')",
        "group = parser.getgroup('demo')\n    group.addoption('--slow', action='store_true')",
        "parser.getgroup('demo').addoption('--slow', action='store_true')",
    ] {
        let result = run(body);
        assert_eq!(result.status.code(), Some(1), "{body}: {result:?}");
        assert!(
            String::from_utf8_lossy(&result.stdout).contains("test_fail.py"),
            "{result:?}"
        );
    }
}
