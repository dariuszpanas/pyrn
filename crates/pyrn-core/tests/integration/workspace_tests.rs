use std::collections::BTreeMap;

use pyrn_core::{
    ChangedFileSpec, ConfidenceTier, DependencyGraph, GraphConfig, InMemoryTree, PlanOptions,
    TestPlan, TreeSource, plan_python_tests,
};

const A: &str = "packages/a/tests/test_a.py";
const B: &str = "packages/b/tests/test_b.py";

fn fixture() -> InMemoryTree {
    let mut tree = InMemoryTree::default();
    for (path, value) in [
        (A, "def test_a(): assert True\n"),
        (B, "def test_b(): assert True\n"),
        (
            "packages/a/pyproject.toml",
            "[project]\nname='a'\nversion='1'\n",
        ),
        (
            "packages/b/pyproject.toml",
            "[project]\nname='b'\nversion='1'\n",
        ),
        (
            ".pyrn.toml",
            r#"[workspace]
isolated = true
[workspace.members]
"packages/a" = ["cli"]
"packages/b" = []
"#,
        ),
        (
            "pyproject.toml",
            r#"[tool.uv.workspace]
members = ["packages/*"]
[dependency-groups]
cli = [{include-group = "tools"}]
tools = ["click>=8"]
"#,
        ),
        (
            "uv.lock",
            r#"version = 1
revision = 5
requires-python = ">=3.12"
[manifest]
members = ["a", "b"]
[manifest.dependency-groups]
cli = [{name = "click", specifier = ">=8"}]
tools = [{name = "click", specifier = ">=8"}]
[[package]]
name = "a"
version = "1"
source = {virtual = "packages/a"}
[[package]]
name = "b"
version = "1"
source = {virtual = "packages/b"}
[[package]]
name = "click"
version = "8.1"
source = {registry = "https://pypi.org/simple"}
dependencies = [{name = "colorama"}]
[[package]]
name = "colorama"
version = "0.4"
source = {registry = "https://pypi.org/simple"}
"#,
        ),
    ] {
        tree.insert(path, value.as_bytes().to_vec());
    }
    tree
}

fn replace(tree: &mut InMemoryTree, path: &str, from: &str, to: &str) {
    let original = std::str::from_utf8(tree.get(path).unwrap()).unwrap();
    assert!(original.contains(from), "{from:?} missing from {path}");
    tree.insert(path, original.replace(from, to).into_bytes());
}

fn plan(base: &InMemoryTree, next: &InMemoryTree) -> TestPlan {
    plan_python_tests(Some(base), next, None, &PlanOptions::default())
}

fn key<'a>(plan: &'a TestPlan, file: &str) -> &'a str {
    &plan
        .cache_keys
        .iter()
        .find(|k| k.file_path == file)
        .unwrap()
        .cache_key
}

fn collection(tree: &InMemoryTree, file: &str) -> String {
    DependencyGraph::build(tree, None, GraphConfig::default())
        .compute_file_collection_key_for_path(
            file,
            &BTreeMap::new(),
            ConfidenceTier::StrictImpacted,
        )
        .cache_key
}

fn isolated(base: &InMemoryTree, next: &InMemoryTree) {
    let initial = plan(base, base);
    let result = plan(base, next);
    assert_eq!(
        result.impact.effective_tier,
        ConfidenceTier::StrictImpacted,
        "{:?}",
        result.impact
    );
    assert_eq!(result.selected_files, [A]);
    assert_eq!(result.env_fingerprint, initial.env_fingerprint);
    assert_eq!(result.project_fingerprint, initial.project_fingerprint);
    assert_ne!(key(&result, A), key(&initial, A));
    assert_eq!(key(&result, B), key(&initial, B));
    assert_ne!(collection(base, A), collection(next, A));
    assert_eq!(collection(base, B), collection(next, B));
}

fn global(base: &InMemoryTree, next: &InMemoryTree) {
    let initial = plan(base, base);
    let result = plan(base, next);
    assert_eq!(
        result.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "{:?}",
        result.impact
    );
    assert_eq!(result.selected_files, [A, B]);
    assert_ne!(result.env_fingerprint, initial.env_fingerprint);
    for file in [A, B] {
        assert_ne!(key(&result, file), key(&initial, file));
        assert_ne!(collection(base, file), collection(next, file));
    }
}

fn installed_members(root_project: bool) -> InMemoryTree {
    let mut base = fixture();
    replace(
        &mut base,
        "pyproject.toml",
        "[dependency-groups]",
        r#"[tool.uv.sources]
a = {workspace = true}
b = {workspace = true}
[dependency-groups]
dev = ["a", "b", "quality-tool"]"#,
    );
    replace(
        &mut base,
        "packages/a/pyproject.toml",
        "version='1'",
        "version='1'\ndependencies=['click']",
    );
    replace(
        &mut base,
        "uv.lock",
        "source = {virtual = \"packages/a\"}",
        r#"source = {editable = "packages/a"}
dependencies = [{name = "click"}]
[[package]]
name = "quality-tool"
version = "3"
source = {registry = "https://pypi.org/simple"}"#,
    );
    replace(
        &mut base,
        "uv.lock",
        "[manifest.dependency-groups]",
        r#"[manifest.dependency-groups]
dev = [{name="a", editable="packages/a"}, {name="b", virtual="packages/b"}, {name="quality-tool"}]"#,
    );
    if root_project {
        replace(
            &mut base,
            "pyproject.toml",
            "[tool.uv.workspace]",
            "[project]\nname='root'\nversion='1'\n[tool.uv.workspace]",
        );
        replace(
            &mut base,
            "uv.lock",
            "members = [\"a\", \"b\"]\n[manifest.dependency-groups]",
            r#"members = ["a", "b", "root"]
[[package]]
name = "root"
version = "1"
source = {virtual = "."}
[package.dev-dependencies]
dev = [{name="a"}, {name="b"}, {name="quality-tool"}]
cli = [{name="click"}]
tools = [{name="click"}]
[package.metadata.requires-dev]"#,
        );
    }
    base
}

#[test]
fn default_dev_installs_do_not_make_member_dependencies_global() {
    for root_project in [false, true] {
        let base = installed_members(root_project);
        let mut next = base.clone();
        replace(&mut next, "uv.lock", "0.4", "0.5");
        isolated(&base, &next);
        isolated(&next, &base);
        let mut next = base.clone();
        replace(&mut next, "pyproject.toml", ">=8", ">=8.1");
        replace(&mut next, "uv.lock", ">=8", ">=8.1");
        isolated(&base, &next);
        let mut tool = base.clone();
        replace(&mut tool, "uv.lock", "version = \"3\"", "version = \"4\"");
        global(&base, &tool);
    }
}

#[test]
fn default_dev_install_requires_unambiguous_member_ownership() {
    for (file, from, to) in [
        ("pyproject.toml", "a = {workspace = true}", ""),
        (
            "pyproject.toml",
            "a = {workspace = true}",
            "a = {path = 'packages/a'}",
        ),
        ("pyproject.toml", "dev = [\"a\"", "dev = [\"a[extra]\""),
        ("pyproject.toml", "dev = [\"a\"", "dev = [\"a>=1\""),
        ("pyproject.toml", "dev = [\"a\"", "dev = [\"a\", \"a\""),
        (
            "pyproject.toml",
            "dev = [\"a\"",
            "dev = [\"a\", \"a; python_version > '3.12'\"",
        ),
        (
            "uv.lock",
            "editable=\"packages/a\"",
            "editable=\"packages/b\"",
        ),
        (
            "uv.lock",
            "editable=\"packages/a\"",
            "virtual=\"packages/a\"",
        ),
        ("uv.lock", "editable=\"packages/a\"", "unknown=true"),
        (
            "uv.lock",
            "source = {virtual = \"packages/b\"}",
            "source = {virtual = \"packages/b\"}\ndependencies = [{name='colorama'}]",
        ),
        (
            "uv.lock",
            "source = {virtual = \".\"}",
            "source = {virtual = \".\"}\ndependencies = [{name='a'}]",
        ),
        ("uv.lock", "colorama", "pytest-extra"),
        (
            ".pyrn.toml",
            "isolated = true",
            "isolated = true\nshared_packages=['a']",
        ),
        (
            ".pyrn.toml",
            "\"packages/b\" = []",
            "\"packages/b\" = ['dev']",
        ),
    ] {
        let mut base = installed_members(true);
        replace(&mut base, file, from, to);
        let mut next = base.clone();
        replace(&mut next, "uv.lock", "0.4", "0.5");
        global(&base, &next);
    }
}

#[test]
fn private_transitive_package_and_nested_groups_use_the_same_partition() {
    let base = fixture();
    let mut next = base.clone();
    replace(&mut next, "uv.lock", "0.4", "0.5");
    isolated(&base, &next);
    let mut next = base.clone();
    replace(&mut next, "pyproject.toml", ">=8", ">=8.1");
    replace(&mut next, "uv.lock", ">=8", ">=8.1");
    isolated(&base, &next);
    isolated(&next, &base);
}

#[test]
fn crlf_checkout_keeps_unchanged_members_out_of_the_git_diff() {
    let base = fixture();
    let mut next = base.clone();
    for path in [
        "packages/a/pyproject.toml",
        "packages/b/pyproject.toml",
        "uv.lock",
        "pyproject.toml",
    ] {
        replace(&mut next, path, "\n", "\r\n");
    }
    replace(&mut next, "uv.lock", "0.4", "0.5");
    // Git's text normalization removes the checkout-only line ending changes.
    let options = PlanOptions {
        explicit_changed: Some(vec![ChangedFileSpec::all("uv.lock")]),
        ..PlanOptions::default()
    };
    let result = plan_python_tests(Some(&base), &next, None, &options);
    assert_eq!(result.selected_files, [A]);
    assert_eq!(key(&result, B), key(&plan(&base, &base), B));
    assert_eq!(collection(&base, B), collection(&next, B));
}

#[test]
fn root_project_groups_and_project_sources() {
    let mut base = fixture();
    replace(
        &mut base,
        "pyproject.toml",
        "[tool.uv.workspace]",
        "[project]\nname='root'\nversion='1'\n[tool.uv.sources]\nclick={path='libs/click'}\n[tool.uv.workspace]",
    );
    replace(
        &mut base,
        "uv.lock",
        "members = [\"a\", \"b\"]\n[manifest.dependency-groups]",
        r#"members = ["a", "b", "root"]
[[package]]
name = "root"
version = "1"
source = {virtual = "."}
[package.dev-dependencies]
cli = [{name = "click"}]
tools = [{name = "click"}]
[package.metadata.requires-dev]"#,
    );
    replace(
        &mut base,
        "uv.lock",
        "source = {registry = \"https://pypi.org/simple\"}\ndependencies",
        "source = {directory = 'libs/click'}\ndependencies",
    );
    let mut next = base.clone();
    replace(&mut next, "uv.lock", ">=8", ">=8.1");
    replace(&mut next, "pyproject.toml", ">=8", ">=8.1");
    isolated(&base, &next);
    let mut next = base.clone();
    replace(&mut next, "pyproject.toml", "libs/click", "libs/fork");
    global(&base, &next);
}

#[test]
fn private_package_addition_removal_and_member_runtime_dependency() {
    let base = fixture();
    let mut next = base.clone();
    replace(
        &mut next,
        "uv.lock",
        "source = {virtual = \"packages/a\"}",
        "source = {virtual = \"packages/a\"}\ndependencies = [{name = 'my-helper'}]",
    );
    replace(
        &mut next,
        "uv.lock",
        "version = \"0.4\"",
        "version = \"0.4\"\nsource = {registry = 'https://pypi.org/simple'}\n[[package]]\nname='my_helper'\nversion='1.3'",
    );
    isolated(&base, &next);
    isolated(&next, &base);
}

#[test]
fn manifest_readers_foreign_imports_and_unowned_tests_are_never_pruned() {
    for source in [
        "def test_b(): return open('uv.lock').read()\n",
        "def test_b(): return open('pyproject.toml').read()\n",
        "import click\ndef test_b(): assert click\n",
        "def test_b(path): return open(path).read()\n",
    ] {
        let mut base = fixture();
        base.insert(B, source.as_bytes().to_vec());
        base.insert(
            "tests/test_shared.py",
            b"def test_shared(): pass\n".to_vec(),
        );
        let mut next = base.clone();
        replace(&mut next, "uv.lock", "0.4", "0.5");
        let result = plan(&base, &next);
        assert_eq!(
            result.selected_files,
            [A, B, "tests/test_shared.py"],
            "{source}"
        );
        assert_ne!(collection(&base, B), collection(&next, B));
        assert_ne!(key(&result, B), key(&plan(&base, &base), B));
    }
}

#[test]
fn workspace_directory_readers_and_module_probes_use_both_raw_manifests() {
    for source in [
        "from pathlib import Path\ndef test_b(): assert any('0.4' in f.read_text() for f in Path.cwd().glob('*.lock'))\n",
        "from pathlib import Path\ndef test_b(): assert any('click>=8' in f.read_text() for f in Path().iterdir() if f.suffix == '.toml')\n",
        "from pathlib import Path\ndef test_b(): assert list(Path('docs').glob('../*.lock'))\n",
        "from os import scandir as scan\ndef test_b(): assert list(scan())\n",
        "from importlib import import_module\ndef test_b(): assert import_module('click')\n",
        "def test_b(): assert __import__('colorama')\n",
        "from importlib.util import find_spec as probe\ndef test_b(): assert probe('click')\n",
    ] {
        let mut base = installed_members(false);
        base.insert(B, source.as_bytes().to_vec());
        let initial = plan(&base, &base);
        for config in [false, true] {
            let mut next = base.clone();
            if config {
                // The normalized requirement is unchanged, so the lock stays current.
                replace(&mut next, "pyproject.toml", "click>=8", "Click>=8");
            } else {
                replace(&mut next, "uv.lock", "0.4", "0.5");
            }
            let result = plan(&base, &next);
            assert_eq!(result.impact.effective_tier, ConfidenceTier::StrictImpacted);
            assert_eq!(result.selected_files, [A, B], "{source} {config}");
            assert_ne!(key(&result, B), key(&initial, B), "{source} {config}");
            assert_ne!(
                collection(&base, B),
                collection(&next, B),
                "{source} {config}"
            );
        }
    }
    let mut base = installed_members(false);
    base.insert(
        B,
        b"from pathlib import Path\nfrom importlib.util import find_spec\ndef test_b(): return find_spec('unrelated'), list(Path('docs').glob('*.md'))\n".to_vec(),
    );
    base.insert("docs/guide.md", b"hi".to_vec());
    let mut next = base.clone();
    replace(&mut next, "uv.lock", "0.4", "0.5");
    isolated(&base, &next);
}

#[test]
fn shared_dependency_plugin_environment_marker_or_default_group_is_global() {
    for (path, from, to) in [
        (
            "uv.lock",
            "source = {virtual = \"packages/b\"}",
            "source = {virtual = \"packages/b\"}\ndependencies = [{name='colorama'}]",
        ),
        ("uv.lock", "colorama", "pytest-extra"),
        (
            "packages/a/pyproject.toml",
            "version='1'",
            "version='1'\n[project.entry-points.pytest11]\nhooks='a.hooks'",
        ),
        (
            "uv.lock",
            "name = \"colorama\"}",
            "name = \"colorama\", marker=\"sys_platform == 'win32'\"}",
        ),
        (
            ".pyrn.toml",
            "isolated = true",
            "isolated = true\nshared_packages=['colorama']",
        ),
        (
            ".pyrn.toml",
            "\"packages/b\" = []",
            "\"packages/b\" = ['tools']",
        ),
        (
            "pyproject.toml",
            "[tool.uv.workspace]",
            "[tool.uv]\ndefault-groups=['cli']\n[tool.uv.workspace]",
        ),
        (
            ".pyrn.toml",
            "[workspace]",
            "extra_full_triggers=['uv.lock']\n[workspace]",
        ),
        (".pyrn.toml", "isolated = true", "isolated = false"),
    ] {
        let mut base = fixture();
        replace(&mut base, path, from, to);
        let mut next = base.clone();
        replace(&mut next, "uv.lock", "0.4", "0.5");
        global(&base, &next);
    }
}

#[test]
fn incomplete_or_ambiguous_lock_and_shared_config_fall_back_in_both_directions() {
    for (path, from, to) in [
        ("uv.lock", "revision = 5", "revision = 99"),
        (
            "uv.lock",
            "revision = 5",
            "resolution-markers=['sys_platform == 1']\nrevision=5",
        ),
        ("uv.lock", "name = \"colorama\"}", "name = \"missing\"}"),
        (
            "uv.lock",
            "name = \"colorama\"}",
            "name = \"colorama\", version = '3'}",
        ),
        (
            "uv.lock",
            "name = \"colorama\"\nversion",
            "name = \"Click\"\nversion",
        ),
        (
            "uv.lock",
            "members = [\"a\", \"b\"]",
            "members = ['a', 'unknown']",
        ),
        ("uv.lock", "version = 1", "not valid toml"),
        ("pyproject.toml", "click>=8", "other>=8"),
        (
            "pyproject.toml",
            "tools = [\"click>=8\"]",
            "tools = [{include-group='cli'}]",
        ),
        (
            "pyproject.toml",
            "[tool.uv.workspace]",
            "[tool.pytest.ini_options]\naddopts='-p extra'\n[tool.uv.workspace]",
        ),
        (
            "pyproject.toml",
            "[tool.uv.workspace]",
            "[build-system]\nrequires=['setuptools']\n[tool.uv.workspace]",
        ),
    ] {
        let base = fixture();
        let mut next = base.clone();
        replace(&mut next, path, from, to);
        global(&base, &next);
        global(&next, &base);
    }
}

#[test]
fn missing_preimage_or_external_collection_control_keeps_full_selection() {
    let base = fixture();
    let mut next = base.clone();
    replace(&mut next, "uv.lock", "0.4", "0.5");
    let mut options = PlanOptions {
        explicit_changed: Some(vec![ChangedFileSpec::all("uv.lock")]),
        ..PlanOptions::default()
    };
    let plan = plan_python_tests(None, &next, None, &options);
    assert_eq!(plan.impact.effective_tier, ConfidenceTier::FullVerified);
    options
        .env_values
        .insert("PYTEST_PLUGINS".into(), "extra".into());
    let plan = plan_python_tests(Some(&base), &next, None, &options);
    assert_eq!(plan.impact.effective_tier, ConfidenceTier::FullVerified);
}
