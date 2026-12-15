//! Regression and soundness test suite for Flask TIA gaps (#1, #2, #3),
//! GitHub issues #64/#65, and TIA graph / config / fixture / side-effect fixes.
//!
//! Runs cleanly under both `--no-default-features` and `--all-features`.

use std::collections::{BTreeMap, BTreeSet};

use pyrn_core::{
    CacheSafety, ChangedFileSpec, ConfidenceTier, DependencyGraph, DynamicTestTrace,
    DynamicTraceFile, DynamicTraceIndex, GraphConfig, InMemoryTree, PlanOptions, PyrnConfig,
    UnknownPathPolicy, plan_python_tests,
};

fn build_root_asset_repo() -> InMemoryTree {
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        b"[project]\nname = \"flask-assets\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    tree.insert("README.md", b"# Demo\n".to_vec());
    tree.insert("CHANGELOG.md", b"## 1.0.0\n".to_vec());
    tree.insert("requirements.txt", b"flask>=3.0\n".to_vec());
    tree.insert("VERSION", b"1.0.0\n".to_vec());
    tree.insert("config.ini", b"[app]\nmode = testing\n".to_vec());
    tree.insert("schema.sql", b"CREATE TABLE items (id INT);\n".to_vec());
    tree.insert(".env.example", b"SECRET_KEY=changeme\n".to_vec());
    tree.insert("alembic.ini", b"[alembic]\n".to_vec());
    tree.insert("data.json", b"{\"enabled\": true}\n".to_vec());
    tree.insert("flask_settings.cfg", b"CUSTOM_FLAG = 'on'\n".to_vec());
    tree.insert("wsgi.py", b"APP = 'wsgi'\n".to_vec());
    tree.insert("templates/index.html", b"<h1>Hello</h1>\n".to_vec());
    tree.insert("myapp/__init__.py", b"".to_vec());
    tree.insert("myapp/data/rules.json", b"{\"allow\": true}\n".to_vec());
    tree.insert("tests/fixtures/expected.txt", b"hello world\n".to_vec());
    tree.insert("tests/fixtures/query.sql", b"SELECT 1;\n".to_vec());
    tree.insert("tests/fixtures/my data.json", b"{\"v\": 1}\n".to_vec());
    tree.insert(
        "tests/fixtures/img.png",
        vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a],
    );

    tree.insert(
        "webapp.py",
        br#"
from pathlib import Path

ROOT = Path(__file__).resolve().parent
IMPORT_VERSION = (ROOT / "VERSION").read_text().strip()

def load_app():
    cfg = str(ROOT / "flask_settings.cfg")
    return cfg, render_template("index.html")
"#
        .to_vec(),
    );

    tree.insert(
        "tests/test_readme.py",
        b"def test_r():\n    assert open('README.md').read()\n".to_vec(),
    );
    tree.insert(
        "tests/test_changelog.py",
        b"from pathlib import Path\ndef test_c():\n    assert '1.0.0' in Path('CHANGELOG.md').read_text()\n".to_vec(),
    );
    tree.insert(
        "tests/test_requirements.py",
        b"def test_req():\n    assert 'flask' in open('requirements.txt').read()\n".to_vec(),
    );
    tree.insert(
        "tests/test_version.py",
        b"from pathlib import Path\ndef test_v():\n    assert Path('VERSION').read_text().strip() == '1.0.0'\n".to_vec(),
    );
    // TRAP GUARD: bare "VERSION" in a dict/header MUST NOT couple this test to root `VERSION`!
    tree.insert(
        "tests/test_header_dict_no_fp.py",
        b"def test_hdr():\n    headers = {'VERSION': '2', 'STATUS': 'ok'}\n    assert headers['VERSION'] == '2'\n".to_vec(),
    );
    tree.insert(
        "tests/test_config_ini.py",
        b"from pathlib import Path\ndef test_cfg():\n    assert (Path(__file__).parents[1] / 'config.ini').read_text()\n".to_vec(),
    );
    tree.insert(
        "tests/test_schema_sql.py",
        b"def test_sql():\n    assert open('schema.sql').read()\n".to_vec(),
    );
    tree.insert(
        "tests/test_env_example.py",
        b"def test_env():\n    assert open('.env.example').read()\n".to_vec(),
    );
    tree.insert(
        "tests/test_alembic_ini.py",
        b"def test_alembic():\n    assert open('alembic.ini').read()\n".to_vec(),
    );
    tree.insert(
        "tests/test_data_json.py",
        b"def test_data():\n    assert open('data.json').read()\n".to_vec(),
    );
    tree.insert(
        "tests/test_wsgi_open.py",
        b"def test_wsgi():\n    assert open('wsgi.py').read()\n".to_vec(),
    );
    tree.insert(
        "tests/test_webapp.py",
        b"from webapp import load_app\ndef test_web():\n    assert load_app()\n".to_vec(),
    );
    tree.insert(
        "tests/test_fixtures.py",
        br#"
from pathlib import Path
def test_golden():
    t1 = (Path(__file__).parent / 'fixtures' / 'expected.txt').read_text()
    t2 = (Path(__file__).parent / 'fixtures' / 'query.sql').read_text()
    t3 = Path('tests/fixtures/my data.json').read_text()
    assert t1 and t2 and t3
"#
        .to_vec(),
    );
    tree.insert(
        "tests/test_unrelated.py",
        b"def test_ok():\n    assert 1 + 1 == 2\n".to_vec(),
    );
    tree
}

#[test]
fn root_level_and_fixture_assets_link_precisely_without_bare_word_false_positives() {
    let base = build_root_asset_repo();
    let g = DependencyGraph::build(&base, None, GraphConfig::default());

    let expected_links: &[(&str, &[&str])] = &[
        ("README.md", &["tests/test_readme.py"]),
        ("CHANGELOG.md", &["tests/test_changelog.py"]),
        (
            "VERSION",
            &["tests/test_version.py", "tests/test_webapp.py"],
        ),
        ("config.ini", &["tests/test_config_ini.py"]),
        ("schema.sql", &["tests/test_schema_sql.py"]),
        (".env.example", &["tests/test_env_example.py"]),
        ("alembic.ini", &["tests/test_alembic_ini.py"]),
        ("data.json", &["tests/test_data_json.py"]),
        ("wsgi.py", &["tests/test_wsgi_open.py"]),
        ("flask_settings.cfg", &["tests/test_webapp.py"]),
        ("templates/index.html", &["tests/test_webapp.py"]),
        ("tests/fixtures/expected.txt", &["tests/test_fixtures.py"]),
        ("tests/fixtures/query.sql", &["tests/test_fixtures.py"]),
        ("tests/fixtures/my data.json", &["tests/test_fixtures.py"]),
    ];

    for &(asset, expected) in expected_links {
        let imp = g.compute_impact_with_symbols(
            &[ChangedFileSpec::all(asset)],
            ConfidenceTier::StrictImpacted,
        );
        assert_eq!(
            imp.effective_tier,
            ConfidenceTier::StrictImpacted,
            "editing {asset} must not fall back to full_verified: {:?}",
            imp.full_fallback_reasons
        );
        let got: BTreeSet<&str> = imp.impacted.iter().map(|i| i.test_file.as_str()).collect();
        let exp: BTreeSet<&str> = expected.iter().copied().collect();
        assert_eq!(got, exp, "wrong impacted set for {asset}");
        assert!(
            !got.contains("tests/test_header_dict_no_fp.py"),
            "bare dict key 'VERSION' must not couple test_header_dict_no_fp.py to {asset}"
        );
    }

    // `requirements.txt` still keeps its explicit asset dependency edge, AND fails closed to
    // `FullVerified` as a global dependency manifest trigger (e.g. bumping a pinned library).
    assert!(
        g.forward_deps
            .get("tests/test_requirements.py")
            .is_some_and(|deps| deps.contains_key("requirements.txt")),
        "expected tests/test_requirements.py -> requirements.txt asset edge to remain linked"
    );
    let imp_req = g.compute_impact_with_symbols(
        &[ChangedFileSpec::all("requirements.txt")],
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(
        imp_req.effective_tier,
        ConfidenceTier::FullVerified,
        "editing requirements.txt must fail closed to FullVerified"
    );
    assert!(
        imp_req
            .full_fallback_reasons
            .iter()
            .any(|r| r.contains("global trigger modified: requirements.txt")),
        "expected global trigger fallback reason for requirements.txt, got {:?}",
        imp_req.full_fallback_reasons
    );

    // Deleting read `README.md` MUST still select `tests/test_readme.py` (never skipped as safe doc!).
    let mut cand_del_readme = base.clone();
    cand_del_readme.remove("README.md");
    let plan_del = plan_python_tests(Some(&base), &cand_del_readme, None, &PlanOptions::default());
    assert_eq!(
        plan_del.selected_files,
        vec!["tests/test_readme.py".to_owned()],
        "deleting read README.md must select tests/test_readme.py"
    );
}

#[test]
fn dynamic_read_assets_invalidate_cas_and_taint_unindexed_assets_and_guard_broad_listed_dirs() {
    let base = build_root_asset_repo();
    let trace = DynamicTraceFile {
        schema_version: 1,
        python_version: "3.12".to_owned(),
        monitoring_backend: "pep669".to_owned(),
        total_wall_ms: 10.0,
        tests: vec![
            DynamicTestTrace {
                nodeid: "tests/test_unrelated.py::test_ok".to_owned(),
                file_path: "tests/test_unrelated.py".to_owned(),
                outcome: "passed".to_owned(),
                duration_ms: 1.0,
                read_assets: vec![
                    "myapp/data/rules.json".to_owned(),
                    "tests/fixtures/img.png".to_owned(),
                ],
                listed_dirs: vec!["tests".to_owned()],
                ..DynamicTestTrace::default()
            },
            DynamicTestTrace {
                nodeid: "tests/test_data_json.py::test_data".to_owned(),
                file_path: "tests/test_data_json.py".to_owned(),
                outcome: "passed".to_owned(),
                duration_ms: 1.0,
                // Asset NOT indexed in `raw_hashes` (e.g., > MAX_INDEXED_ASSET_BYTES) -> MUST taint!
                read_assets: vec!["huge_model.bin".to_owned()],
                ..DynamicTestTrace::default()
            },
        ],
        ..Default::default()
    };
    let dyn_idx = DynamicTraceIndex::from_trace_file(trace);
    let g_base = DependencyGraph::build(&base, Some(&dyn_idx), GraphConfig::default());

    // 1. Dynamic `listed_dirs = ["tests"]` must NOT leak `README.md -> test_readme.py -> tests/ -> test_unrelated.py`.
    let imp_readme = g_base.compute_impact_with_symbols(
        &[ChangedFileSpec::all("README.md")],
        ConfidenceTier::StrictImpacted,
    );
    let readme_sel: Vec<&str> = imp_readme
        .impacted
        .iter()
        .map(|i| i.test_file.as_str())
        .collect();
    assert_eq!(readme_sel, vec!["tests/test_readme.py"]);

    // 2. Mutating dynamically read `myapp/data/rules.json` or `tests/fixtures/img.png` invalidates CAS key.
    let env = BTreeMap::new();
    let k_base: BTreeMap<String, _> = g_base
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();

    // 3. Unindexed dynamically read asset (`huge_model.bin`) MUST be tainted uncacheable (#64).
    assert!(
        matches!(
            &k_base["tests/test_data_json.py::test_data"].safety,
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r.contains("huge_model.bin"))
        ),
        "test dynamically reading unindexed asset must be tainted uncacheable: {:?}",
        k_base["tests/test_data_json.py::test_data"].safety
    );

    let mut edited = base.clone();
    edited.insert("tests/fixtures/img.png", vec![0x89, b'P', b'N', b'G', 0xFF]);
    let g_edit = DependencyGraph::build(&edited, Some(&dyn_idx), GraphConfig::default());
    let k_edit: BTreeMap<String, _> = g_edit
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    assert_ne!(
        k_base["tests/test_unrelated.py::test_ok"].cache_key,
        k_edit["tests/test_unrelated.py::test_ok"].cache_key,
        "mutating dynamically traced binary fixture must invalidate CAS cache key"
    );

    // 4. Even under `mapped_only`, dynamically traced `myapp/data/rules.json` selects `test_unrelated.py`.
    let mut mapped_cfg = GraphConfig::from_project(PyrnConfig::from_tree(&base));
    mapped_cfg.unknown_path_policy = UnknownPathPolicy::MappedOnly;
    let g_mapped = DependencyGraph::build(&base, Some(&dyn_idx), mapped_cfg);
    let imp_rules = g_mapped.compute_impact_with_symbols(
        &[ChangedFileSpec::all("myapp/data/rules.json")],
        ConfidenceTier::StrictImpacted,
    );
    let rules_sel: Vec<&str> = imp_rules
        .impacted
        .iter()
        .map(|i| i.test_file.as_str())
        .collect();
    assert_eq!(rules_sel, vec!["tests/test_unrelated.py"]);
}

#[cfg(feature = "fs")]
#[test]
fn load_from_fs_indexes_root_flat_and_binary_assets_and_enforces_size_cap() {
    use pyrn_core::{TreeSource, tree::MAX_INDEXED_ASSET_BYTES};

    let dir = tempfile::tempdir().expect("temp repo");
    let root = dir.path();
    let write_bytes = |rel: &str, data: &[u8]| {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, data).unwrap();
    };

    write_bytes("VERSION", b"1.0.0\n");
    write_bytes("config.ini", b"[app]\n");
    write_bytes("schema.sql", b"SELECT 1;\n");
    write_bytes(".env.example", b"K=V\n");
    write_bytes("templates/index.html", b"<h1>hi</h1>\n");
    write_bytes("myapp/data/rules.json", b"{}\n");
    write_bytes("tests/fixtures/img.png", b"\x89PNG\r\n");
    write_bytes("tests/fixtures/case(1).json", b"{\"v\": 1}\n");
    write_bytes("tests/fixtures/input.tmp", b"tmp-v1\n");
    write_bytes("src/native/lib.so", b"\x7fELFnative-v1");
    write_bytes("tests/test_a.py", b"def test_a(): pass\n");
    write_bytes(
        "tests/test_punct.py",
        b"def test_punct():\n    assert open('tests/fixtures/case(1).json').read()\n",
    );
    write_bytes(
        "tests/test_tmp_fixture.py",
        b"def test_tmp_fix():\n    assert open('tests/fixtures/input.tmp').read()\n",
    );
    write_bytes(
        "tests/test_native.py",
        b"import ctypes\ndef test_native():\n    assert ctypes.CDLL('src/native/lib.so')\n",
    );
    write_bytes(
        "tests/test_big.py",
        b"def test_big():\n    assert open('tests/fixtures/big_expected.json').read(1)\n",
    );
    // Noise that MUST remain skipped:
    write_bytes("tests/junk.pyc", b"bytecode");
    write_bytes("tests/junk.pyo", b"opt-bytecode");
    write_bytes(".coverage", b"cov");
    let mut big_fixture = vec![b'a'; (MAX_INDEXED_ASSET_BYTES + 16) as usize];
    write_bytes("tests/fixtures/big_expected.json", &big_fixture);

    let tree = InMemoryTree::load_from_fs(root).expect("load_from_fs");
    for expected in [
        "VERSION",
        "config.ini",
        "schema.sql",
        ".env.example",
        "templates/index.html",
        "myapp/data/rules.json",
        "tests/fixtures/img.png",
        "tests/fixtures/case(1).json",
        "tests/fixtures/input.tmp",
        "src/native/lib.so",
        "tests/test_a.py",
        "tests/test_punct.py",
        "tests/test_tmp_fixture.py",
        "tests/test_native.py",
        "tests/test_big.py",
        "tests/fixtures/big_expected.json",
    ] {
        assert!(tree.contains(expected), "expected {expected} to be indexed");
    }
    for skipped in ["tests/junk.pyc", "tests/junk.pyo", ".coverage"] {
        assert!(!tree.contains(skipped), "expected {skipped} to be skipped");
    }
    // Oversized asset AND native binary library are streaming-hashed (zero raw bytes retained in
    // RAM) while preserving exact BLAKE3 digests for TIA and CAS!
    for streamed in ["tests/fixtures/big_expected.json", "src/native/lib.so"] {
        assert!(
            tree.get(streamed).is_none(),
            "{streamed} must not hold raw bytes in RAM"
        );
        assert!(
            tree.raw_blob_hash(streamed).is_some(),
            "{streamed} must retain its streaming BLAKE3 raw_blob_hash"
        );
    }

    let env = BTreeMap::new();
    let g_base = DependencyGraph::build(&tree, None, GraphConfig::default());
    let k_base: BTreeMap<String, _> = g_base
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();

    // Mutate `tests/fixtures/case(1).json` -> explicit IO path with punctuation links TIA + CAS!
    write_bytes("tests/fixtures/case(1).json", b"{\"v\": 2}\n");
    let tree_punct = InMemoryTree::load_from_fs(root).expect("load_from_fs after case(1) edit");
    let plan_punct = plan_python_tests(Some(&tree), &tree_punct, None, &PlanOptions::default());
    assert_eq!(
        plan_punct.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        plan_punct.selected_files,
        vec!["tests/test_punct.py".to_owned()],
        "editing tests/fixtures/case(1).json must select tests/test_punct.py"
    );
    let g_punct = DependencyGraph::build(&tree_punct, None, GraphConfig::default());
    let k_punct: BTreeMap<String, _> = g_punct
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    assert_ne!(
        k_base["tests/test_punct.py::test_punct"].cache_key,
        k_punct["tests/test_punct.py::test_punct"].cache_key,
        "editing tests/fixtures/case(1).json must invalidate test_punct CAS key"
    );
    write_bytes("tests/fixtures/case(1).json", b"{\"v\": 1}\n");

    // Mutate `tests/fixtures/input.tmp` -> non-ignored `.tmp` fixture invalidates TIA + CAS!
    write_bytes("tests/fixtures/input.tmp", b"tmp-v2\n");
    let tree_tmp = InMemoryTree::load_from_fs(root).expect("load_from_fs after .tmp edit");
    let plan_tmp = plan_python_tests(Some(&tree), &tree_tmp, None, &PlanOptions::default());
    assert_eq!(
        plan_tmp.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        plan_tmp.selected_files,
        vec!["tests/test_tmp_fixture.py".to_owned()],
        "editing non-ignored tests/fixtures/input.tmp must select tests/test_tmp_fixture.py"
    );
    let g_tmp = DependencyGraph::build(&tree_tmp, None, GraphConfig::default());
    let k_tmp: BTreeMap<String, _> = g_tmp
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    assert_ne!(
        k_base["tests/test_tmp_fixture.py::test_tmp_fix"].cache_key,
        k_tmp["tests/test_tmp_fixture.py::test_tmp_fix"].cache_key,
        "editing tests/fixtures/input.tmp must invalidate test_tmp_fix CAS key"
    );
    write_bytes("tests/fixtures/input.tmp", b"tmp-v1\n");

    // Mutate `src/native/lib.so` on disk -> fs-tree diff + TIA + CAS MUST catch `test_native.py`!
    write_bytes("src/native/lib.so", b"\x7fELFnative-v2");
    let tree_native_edit = InMemoryTree::load_from_fs(root).expect("load_from_fs after .so edit");
    let plan_native = plan_python_tests(
        Some(&tree),
        &tree_native_edit,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        plan_native.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        plan_native.selected_files,
        vec!["tests/test_native.py".to_owned()],
        "editing ctypes.CDLL('src/native/lib.so') must select tests/test_native.py"
    );
    let g_native = DependencyGraph::build(&tree_native_edit, None, GraphConfig::default());
    let k_native: BTreeMap<String, _> = g_native
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    assert_ne!(
        k_base["tests/test_native.py::test_native"].cache_key,
        k_native["tests/test_native.py::test_native"].cache_key,
        "editing src/native/lib.so must invalidate test_native CAS key"
    );
    assert_eq!(
        k_base["tests/test_a.py::test_a"].cache_key, k_native["tests/test_a.py::test_a"].cache_key,
        "editing src/native/lib.so must not invalidate unrelated test_a CAS key"
    );
    // Restore original `src/native/lib.so` before testing big fixture mutation independently.
    write_bytes("src/native/lib.so", b"\x7fELFnative-v1");

    // Mutate 1 byte of the >4 MiB fixture on disk -> fs-tree diff + TIA + CAS MUST detect it!
    big_fixture[0] = b'z';
    write_bytes("tests/fixtures/big_expected.json", &big_fixture);
    let tree_edit = InMemoryTree::load_from_fs(root).expect("load_from_fs after edit");
    let plan_edit = plan_python_tests(Some(&tree), &tree_edit, None, &PlanOptions::default());
    assert_eq!(
        plan_edit.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        plan_edit.selected_files,
        vec!["tests/test_big.py".to_owned()],
        "editing >4 MiB statically read fixture must select its static dependent test"
    );
    let g_edit = DependencyGraph::build(&tree_edit, None, GraphConfig::default());
    let k_edit: BTreeMap<String, _> = g_edit
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    assert_ne!(
        k_base["tests/test_big.py::test_big"].cache_key,
        k_edit["tests/test_big.py::test_big"].cache_key,
        "editing >4 MiB statically read fixture must invalidate CAS cache key"
    );
}

#[test]
fn dotted_strings_require_full_paths_while_explicit_import_and_patch_calls_resolve() {
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        br#"
[project]
name = "flask-dotted"
[tool.hatch.build.targets.wheel]
packages = ["src/app"]
[tool.pytest.ini_options]
testpaths = ["tests"]
"#
        .to_vec(),
    );
    tree.insert("auth.py", b"AUTH_REALM = 'default'\n".to_vec());
    tree.insert("admin.py", b"ADMIN_ROLE = 'root'\n".to_vec());
    tree.insert("public.py", b"PUBLIC_BANNER = 'hi'\n".to_vec());
    tree.insert("config.py", b"DEFAULT_TIMEOUT = 30\n".to_vec());
    tree.insert("wsgi.py", b"WSGI_MARKER = 'prod'\n".to_vec());
    tree.insert("flatmod.py", b"ANSWER = 42\n".to_vec());
    tree.insert(
        "src/app/__init__.py",
        br#"
APP_BANNER = "demo"

def create_app():
    app = object()
    app.config.from_object("app.config.ProdConfig")
    return app
"#
        .to_vec(),
    );
    tree.insert(
        "src/app/config.py",
        b"class ProdConfig:\n    SECRET_KEY = 'prod'\n".to_vec(),
    );
    tree.insert(
        "src/app/views.py",
        b"def index():\n    return 'hi'\n".to_vec(),
    );
    tree.insert("src/app/ext.py", b"EXT_NAME = 'redis'\n".to_vec());
    tree.insert("src/app/services/__init__.py", b"".to_vec());
    tree.insert(
        "src/app/services/billing.py",
        b"def charge(x):\n    return x * 100\n\ndef unrelated_helper():\n    return 0\n".to_vec(),
    );
    tree.insert("plugins/__init__.py", b"".to_vec());
    tree.insert("plugins/p1.py", b"def run(): return 'p1'\n".to_vec());
    tree.insert("plugins/p2.py", b"def run(): return 'p2'\n".to_vec());

    // False-positive traps (none import the colliding modules!)
    tree.insert(
        "tests/test_fp_strings.py",
        br#"
import logging

def test_non_module_strings(caplog):
    ep = url_for("auth.login")
    tpl = "admin.index.html"
    cfg_file = "config.ini"
    tbl = "public.users"
    host = "app.example.com"
    key = "app.secret.key"
    bad = "app.nonexistent.thing"
    ver = "1.2.3"
    lg = logging.getLogger("app.views")
    with caplog.at_level(logging.INFO, logger="app.ext"):
        assert ep and tpl and cfg_file and tbl and host and key and bad and ver and lg
"#
        .to_vec(),
    );

    // Legitimate explicit refs
    tree.insert(
        "tests/test_patch.py",
        b"from unittest.mock import patch\ndef test_p():\n    with patch('app.services.billing.charge'):\n        pass\n".to_vec(),
    );
    tree.insert(
        "tests/test_monkeypatch.py",
        b"def test_mp(monkeypatch):\n    monkeypatch.setattr('app.services.billing.charge', lambda x: x)\n".to_vec(),
    );
    tree.insert(
        "tests/test_import_colon.py",
        b"from werkzeug.utils import import_string\ndef test_c():\n    assert import_string('app.views:index')()\n".to_vec(),
    );
    tree.insert(
        "tests/test_from_object_init.py",
        b"from app import create_app\ndef test_from_obj():\n    assert create_app()\n".to_vec(),
    );
    tree.insert(
        "tests/test_importlib_rel.py",
        b"import importlib\ndef test_r():\n    assert importlib.import_module('.ext', package='app').EXT_NAME\n".to_vec(),
    );
    tree.insert(
        "tests/test_importlib_single.py",
        b"import importlib\ndef test_s():\n    assert importlib.import_module('wsgi').WSGI_MARKER\n".to_vec(),
    );
    tree.insert(
        "tests/test_dunder_import.py",
        b"def test_d():\n    assert __import__('flatmod').ANSWER == 42\n".to_vec(),
    );
    tree.insert(
        "tests/test_pkgutil.py",
        br#"
import pkgutil, plugins
def test_pu():
    mods = list(pkgutil.iter_modules(plugins.__path__))
    assert mods is not None
"#
        .to_vec(),
    );
    tree.insert(
        "tests/test_bare_valid_symbol.py",
        b"HANDLER = 'app.services.billing.charge'\ndef test_h():\n    assert HANDLER\n".to_vec(),
    );

    let g = DependencyGraph::build(&tree, None, GraphConfig::default());

    // 1. None of the non-module dotted strings couple `test_fp_strings.py`.
    for changed in [
        "auth.py",
        "admin.py",
        "public.py",
        "config.py",
        "src/app/__init__.py",
        "src/app/views.py",
        "src/app/ext.py",
    ] {
        let mut cfg = GraphConfig::from_project(PyrnConfig::from_tree(&tree));
        cfg.unknown_path_policy = UnknownPathPolicy::MappedOnly;
        let gm = DependencyGraph::build(&tree, None, cfg);
        let imp = gm.compute_impact_with_symbols(
            &[ChangedFileSpec::all(changed)],
            ConfidenceTier::StrictImpacted,
        );
        let sel: BTreeSet<&str> = imp.impacted.iter().map(|i| i.test_file.as_str()).collect();
        assert!(
            !sel.contains("tests/test_fp_strings.py"),
            "non-module dotted string must NOT couple test_fp_strings.py to {changed}: {sel:?}"
        );
    }

    // 2. Every legitimate dynamic/patch/config/colon/relative/1-segment/pkgutil call resolves cleanly.
    let legit_cases: &[(&str, &[&str])] = &[
        (
            "src/app/services/billing.py",
            &[
                "tests/test_patch.py",
                "tests/test_monkeypatch.py",
                "tests/test_bare_valid_symbol.py",
            ],
        ),
        ("src/app/views.py", &["tests/test_import_colon.py"]),
        ("src/app/config.py", &["tests/test_from_object_init.py"]),
        ("src/app/ext.py", &["tests/test_importlib_rel.py"]),
        ("wsgi.py", &["tests/test_importlib_single.py"]),
        ("flatmod.py", &["tests/test_dunder_import.py"]),
        ("plugins/p2.py", &["tests/test_pkgutil.py"]),
    ];
    for &(changed, expected) in legit_cases {
        let imp = g.compute_impact_with_symbols(
            &[ChangedFileSpec::all(changed)],
            ConfidenceTier::StrictImpacted,
        );
        assert_eq!(
            imp.effective_tier,
            ConfidenceTier::StrictImpacted,
            "{changed} should not fall back to full_verified: {:?}",
            imp.full_fallback_reasons
        );
        let got: BTreeSet<&str> = imp.impacted.iter().map(|i| i.test_file.as_str()).collect();
        let exp: BTreeSet<&str> = expected.iter().copied().collect();
        assert_eq!(got, exp, "wrong impacted tests for {changed}");
    }

    // 3. Symbol-level precision: editing `unrelated_helper` in `billing.py` prunes `charge` callers!
    let mut edit_unrelated = tree.clone();
    edit_unrelated.insert(
        "src/app/services/billing.py",
        b"def charge(x):\n    return x * 100\n\ndef unrelated_helper():\n    return 999\n".to_vec(),
    );
    let plan_sym = plan_python_tests(Some(&tree), &edit_unrelated, None, &PlanOptions::default());
    assert_eq!(
        plan_sym.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert!(
        plan_sym.selected_files.is_empty(),
        "editing unrelated_helper must prune Named(charge) callers, got {:?}",
        plan_sym.selected_files
    );
}

#[test]
fn removed_consumers_require_a_complete_isolated_base_closure() {
    const OLD: &str = "from retired import value\ndef test_old(): assert value() == 1\n";
    const HELPER: &str = "def value(): return 1\n";
    let mut candidate = InMemoryTree::default();
    candidate.insert("tests/test_keep.py", b"def test_keep(): pass\n".to_vec());
    let before = |candidate: &InMemoryTree, helper: &str, test: &str| {
        let mut base = candidate.clone();
        base.insert("tests/test_old.py", test.as_bytes().to_vec());
        base.insert("retired.py", helper.as_bytes().to_vec());
        base
    };
    let plan = |b: &InMemoryTree, c: &InMemoryTree| {
        plan_python_tests(Some(b), c, None, &PlanOptions::default())
    };
    let base = before(&candidate, HELPER, OLD);
    let result = plan(&base, &candidate);
    assert_eq!(
        result.impact.effective_tier,
        ConfidenceTier::StrictImpacted,
        "{:?}",
        result.impact
    );
    assert!(result.selected_files.is_empty());
    assert_eq!(
        result.impact.semantic_changed_files,
        ["retired.py", "tests/test_old.py"]
    );
    let mut transitive = before(&candidate, "from leaf import value\n", OLD);
    transitive.insert("leaf.py", HELPER.as_bytes().to_vec());
    assert!(plan(&transitive, &candidate).selected_files.is_empty());
    let mut package = candidate.clone();
    package.insert("src/pkg/__init__.py", Vec::new());
    let mut with_feature = package.clone();
    with_feature.insert("src/pkg/feature.py", HELPER.as_bytes().to_vec());
    with_feature.insert(
        "tests/test_feature.py",
        b"from pkg.feature import value\ndef test_feature(): assert value() == 1\n".to_vec(),
    );
    assert!(plan(&with_feature, &package).selected_files.is_empty());

    let full = |b: &InMemoryTree, c: &InMemoryTree| {
        let result = plan(b, c);
        assert_eq!(
            result.impact.effective_tier,
            ConfidenceTier::FullVerified,
            "{:?}",
            result.impact
        );
        assert!(
            result
                .selected_files
                .iter()
                .any(|f| f == "tests/test_keep.py")
        );
    };
    for (helper, test) in [
        (HELPER, "def test_old(): pass\n"),
        (HELPER, "import retired\n"),
        ("install()\ndef value(): return 1\n", OLD),
        ("def value(:\n", OLD),
        ("def value(): return __import__(name)\n", OLD),
        (HELPER, "import retired\nsetup()\ndef test_old(): pass\n"),
        (
            HELPER,
            "import retired\npytest_plugins = ['extra']\ndef test_old(): pass\n",
        ),
        (
            HELPER,
            "import retired\nimport unknown_extension\ndef test_old(): pass\n",
        ),
    ] {
        full(&before(&candidate, helper, test), &candidate);
    }
    for (path, text) in [
        ("consumer.py", "import retired\n"),
        (
            "tests/test_survives.py",
            "import retired\ndef test_still(): pass\n",
        ),
        (
            "tests/test_dynamic.py",
            "import importlib\ndef test_lazy(): importlib.import_module(name)\n",
        ),
        (
            "tests/test_reader.py",
            "def test_reader(): open('retired.py')\n",
        ),
        ("tests/test_incomplete.py", "def test_lost(:\n"),
        ("tests/test_setup.py", "install()\ndef test_other(): pass\n"),
        ("tests/conftest.py", "setup()\n"),
        ("tests/__init__.py", "import external_plugin\n"),
        (
            "tests/conftest.py",
            "def pytest_collection_modifyitems(items): items.clear()\n",
        ),
        ("retired/__init__.py", "def replacement(): pass\n"),
    ] {
        let mut current = candidate.clone();
        current.insert(path, text.as_bytes().to_vec());
        full(&before(&current, HELPER, OLD), &current);
    }
    let mut unrelated = base.clone();
    unrelated.insert("unused.py", HELPER.as_bytes().to_vec());
    full(&unrelated, &candidate);
    let mut missing = base.clone();
    missing.insert_streamed_hash("retired.py", "unavailable".to_owned());
    full(&missing, &candidate);
    let trace = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        tests: vec![DynamicTestTrace {
            nodeid: "tests/test_keep.py::test_keep".to_owned(),
            file_path: "tests/test_keep.py".to_owned(),
            executed_py_files: vec!["retired.py".to_owned()],
            ..Default::default()
        }],
        ..Default::default()
    });
    let observed = plan_python_tests(
        Some(&base),
        &candidate,
        Some(&trace),
        &PlanOptions::default(),
    );
    assert_eq!(observed.impact.effective_tier, ConfidenceTier::FullVerified);
    // An old root listing survives even when the directory no longer has an
    // edge to the removed file in the candidate graph.
    let scan = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        tests: vec![DynamicTestTrace {
            nodeid: "tests/test_keep.py::test_keep".to_owned(),
            file_path: "tests/test_keep.py".to_owned(),
            listed_dirs: vec![".".to_owned()],
            ..Default::default()
        }],
        ..Default::default()
    });
    let listed = plan_python_tests(
        Some(&base),
        &candidate,
        Some(&scan),
        &PlanOptions::default(),
    );
    assert_eq!(listed.impact.effective_tier, ConfidenceTier::FullVerified);
    let mut mixed = candidate.clone();
    mixed.insert("new.py", b"x = 1\n".to_vec());
    full(&base, &mixed);
    let opts = PlanOptions {
        explicit_changed: Some(vec![
            ChangedFileSpec::deleted("retired.py"),
            ChangedFileSpec::deleted("tests/test_old.py"),
        ]),
        ..PlanOptions::default()
    };
    assert_eq!(
        plan_python_tests(None, &candidate, None, &opts)
            .impact
            .effective_tier,
        ConfidenceTier::FullVerified
    );
    // A supplied path list must not hide an additional surviving edit.
    assert_eq!(
        plan_python_tests(Some(&base), &mixed, None, &opts)
            .impact
            .effective_tier,
        ConfidenceTier::FullVerified
    );
}

#[test]
fn removed_consumers_preserve_surviving_module_probes_and_directory_scans() {
    let mut current = InMemoryTree::default();
    current.insert("active.py", b"def active(): return 2\n".to_vec());
    current.insert(
        "test_active.py",
        b"from active import active\ndef test_active(): assert active()\n".to_vec(),
    );
    let before = |tree: &InMemoryTree| {
        let mut old = tree.clone();
        old.insert("active.py", b"def active(): return 1\n".to_vec());
        old.insert("retired.py", b"def value(): return 1\n".to_vec());
        old.insert(
            "tests/test_old.py",
            b"from retired import value\ndef test_old(): assert value()\n".to_vec(),
        );
        old
    };
    let plan = |base: &InMemoryTree, candidate: &InMemoryTree| {
        plan_python_tests(Some(base), candidate, None, &PlanOptions::default())
    };
    for source in [
        "from importlib.util import find_spec\ndef test_live(): assert find_spec('retired')\n",
        "from importlib.util import find_spec as probe\ndef test_live(): assert probe(name='retired')\n",
        "import pytest\ndef test_live(): pytest.importorskip('retired')\n",
        "import pkgutil\ndef test_live(): assert pkgutil.get_loader('retired')\n",
        "import importlib.util\ndef test_live():\n    name = 'retired'\n    assert importlib.util.find_spec(name)\n",
        "import os\ndef test_live(): assert len([n for n in os.listdir() if n.endswith('.py')]) == 4\n",
        "from pathlib import Path\ndef test_live(): assert len(list(Path().glob('*.py'))) == 4\n",
        "from pathlib import Path\ndef test_live(): assert len(list(Path('tests').glob('*.py'))) == 1\n",
    ] {
        current.insert("test_live.py", source.as_bytes().to_vec());
        let old = before(&current);
        let result = plan(&old, &current);
        assert_eq!(
            result.impact.effective_tier,
            ConfidenceTier::FullVerified,
            "{source}"
        );
        assert_eq!(
            result.selected_files,
            ["test_active.py", "test_live.py"],
            "{source}"
        );
        if source.contains("find_spec(name)") {
            assert!(
                result
                    .cache_keys
                    .iter()
                    .any(|key| { key.file_path == "test_live.py" && key.safety.is_tainted() })
            );
        } else if source.contains("'retired'") {
            let key = |tree: &InMemoryTree| {
                DependencyGraph::build(tree, None, GraphConfig::default())
                    .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
                    .into_iter()
                    .find(|k| k.file_path == "test_live.py")
                    .unwrap()
                    .cache_key
            };
            assert_ne!(key(&old), key(&current), "{source}");
        }
    }
    current.insert(
        "test_live.py",
        b"from importlib.util import find_spec\nfrom pathlib import Path\ndef test_live(): return find_spec('unrelated'), list(Path('docs').iterdir())\n".to_vec(),
    );
    current.insert("docs/guide.md", b"hello".to_vec());
    let result = plan(&before(&current), &current);
    assert_eq!(
        result.selected_files,
        ["test_active.py"],
        "{:?}",
        result.impact
    );
}

#[test]
fn removed_consumers_preserve_other_edits_and_check_both_versions() {
    let mut base = InMemoryTree::default();
    base.insert("retired.py", b"def old(): return 1\n".to_vec());
    base.insert(
        "test_retired.py",
        b"from retired import old\ndef test_old(): assert old()\n".to_vec(),
    );
    base.insert("active.py", b"def current(): return 1\n".to_vec());
    base.insert(
        "test_active.py",
        b"from active import current\ndef test_active(): assert current()\n".to_vec(),
    );
    base.insert("test_keep.py", b"def test_keep(): pass\n".to_vec());
    base.insert("README.md", b"old\n".to_vec());
    let mut candidate = base.clone();
    candidate.remove("retired.py");
    candidate.remove("test_retired.py");
    candidate.insert("README.md", b"updated\n".to_vec());
    let plan = |before: &InMemoryTree, after: &InMemoryTree| {
        plan_python_tests(Some(before), after, None, &PlanOptions::default())
    };
    let docs = plan(&base, &candidate);
    assert_eq!(docs.impact.effective_tier, ConfidenceTier::StrictImpacted);
    assert!(docs.selected_files.is_empty());
    candidate.insert("active.py", b"def current(): return 2\n".to_vec());
    let active = plan(&base, &candidate);
    assert_eq!(
        active.impact.effective_tier,
        ConfidenceTier::StrictImpacted,
        "{:?}",
        active.impact
    );
    assert_eq!(active.selected_files, ["test_active.py"]);
    candidate.insert("fresh.py", b"def extra(): return True\n".to_vec());
    candidate.insert(
        "test_new.py",
        b"import fresh\ndef test_new(): assert fresh.extra()\n".to_vec(),
    );
    let combined = plan(&base, &candidate);
    assert_eq!(
        combined.impact.effective_tier,
        ConfidenceTier::StrictImpacted,
        "{:?}",
        combined.impact
    );
    assert_eq!(combined.selected_files, ["test_active.py", "test_new.py"]);

    let full = |before: &InMemoryTree, after: &InMemoryTree| {
        let result = plan(before, after);
        assert_eq!(
            result.impact.effective_tier,
            ConfidenceTier::FullVerified,
            "{:?}",
            result.impact
        );
    };
    for text in [
        "from retired import old\ndef current(): return old()\n",
        "register()\ndef current(): return 1\n",
        "def current(): return __import__(name)\n",
        "import external_plugin\ndef current(): return 1\n",
    ] {
        let mut before = base.clone();
        before.insert("active.py", text.as_bytes().to_vec());
        full(&before, &candidate);
        let mut after = candidate.clone();
        after.insert("active.py", text.as_bytes().to_vec());
        full(&base, &after);
    }
    let mut reintroduced = candidate.clone();
    reintroduced.insert(
        "fresh.py",
        b"import retired\ndef extra(): return True\n".to_vec(),
    );
    full(&base, &reintroduced);
    let mut shadowed = base.clone();
    shadowed.insert(
        "test_keep.py",
        b"import fresh\ndef test_keep(): pass\n".to_vec(),
    );
    let mut current = candidate.clone();
    current.insert(
        "test_keep.py",
        b"import fresh\ndef test_keep(): pass\n".to_vec(),
    );
    full(&shadowed, &current);
    let mut namespace = base.clone();
    namespace.insert("fresh/names.py", b"NAME = 'ok'\n".to_vec());
    let mut current = candidate.clone();
    current.insert("fresh/names.py", b"NAME = 'ok'\n".to_vec());
    full(&namespace, &current);

    // A caller cannot drop a surviving edit from its supplied changes, or
    // label an executable change as formatting-only.
    let mut specs = pyrn_core::diff_trees_with_symbols(&base, &candidate, &PyrnConfig::default());
    let graph = DependencyGraph::build(&candidate, None, GraphConfig::default());
    for omit in [false, true] {
        if omit {
            specs.retain(|s| s.path != "active.py");
        } else {
            specs
                .iter_mut()
                .find(|s| s.path == "active.py")
                .unwrap()
                .symbols = pyrn_core::ChangedSymbols::None;
        }
        let impact =
            graph.compute_impact_with_base(&specs, ConfidenceTier::StrictImpacted, Some(&base));
        assert_eq!(
            impact.effective_tier,
            ConfidenceTier::FullVerified,
            "{impact:?}"
        );
    }
}

#[cfg(all(feature = "process", feature = "fs"))]
#[test]
fn removed_consumers_git_base_overlays_edits_and_hides_new_files() {
    use pyrn_core::TreeSource;
    use pyrn_core::git_replay::git_changed_specs_with_deletion_base;
    use std::{fs, process::Command};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
    };
    let write = |path: &str, text: &str| fs::write(root.join(path), text).unwrap();
    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Tester"]);
    git(&["config", "core.autocrlf", "false"]);
    write("retired.py", "def old(): return 1\n");
    write(
        "test_retired.py",
        "from retired import old\ndef test_old(): assert old()\n",
    );
    write("test_keep.py", "def test_keep(): pass\n");
    write("test_edit.py", "def test_edit(): pass\n");
    write("README.md", "initial\n");
    git(&["add", "."]);
    git(&["commit", "-qm", "base"]);
    git(&["rm", "-q", "retired.py", "test_retired.py"]);
    write("test_edit.py", "def test_edit(): assert True\n");
    write("test_added.py", "def test_added(): assert 1\n");
    write("README.md", "updated\n");
    let plan = |rev: &str| {
        let tree = InMemoryTree::load_from_fs(root).unwrap();
        let cfg = PyrnConfig::from_tree(&tree);
        let (diff, previous) =
            git_changed_specs_with_deletion_base(root, rev, &cfg, &tree).unwrap();
        let before = previous.expect("complete Git base for a mixed deletion");
        assert!(before.contains("retired.py"));
        assert_eq!(before.get("README.md").unwrap(), b"initial\n");
        assert!(!before.contains("test_added.py"));
        assert!(before.get("test_added.py").is_none());
        assert!(before.raw_blob_hash("test_added.py").is_none());
        let graph = DependencyGraph::build(&tree, None, GraphConfig::from_project(cfg));
        graph.compute_impact_with_base(&diff.specs, ConfidenceTier::StrictImpacted, Some(&before))
    };
    let check = |rev: &str| {
        let impact = plan(rev);
        assert_eq!(
            impact.effective_tier,
            ConfidenceTier::StrictImpacted,
            "{impact:?}"
        );
        let files: Vec<_> = impact
            .impacted
            .iter()
            .map(|i| i.test_file.as_str())
            .collect();
        assert_eq!(files, ["test_added.py", "test_edit.py"]);
    };
    check("HEAD");
    git(&["add", "."]);
    git(&["commit", "-qm", "mixed"]);
    check("HEAD^");
    write("test_edit.py", "import retired\ndef test_edit(): pass\n");
    assert_eq!(plan("HEAD^").effective_tier, ConfidenceTier::FullVerified);
    git(&["update-index", "--chmod=+x", "README.md"]);
    let tree = InMemoryTree::load_from_fs(root).unwrap();
    let (_, previous) =
        git_changed_specs_with_deletion_base(root, "HEAD^", &PyrnConfig::from_tree(&tree), &tree)
            .unwrap();
    assert!(previous.is_none(), "a mode change is not an ordinary edit");
}

#[test]
fn deleted_unimported_test_and_renames_avoid_full_fallback_while_imported_deletions_are_caught() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"del-demo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("src/pkg/__init__.py", b"".to_vec());
    base.insert(
        "src/pkg/helper.py",
        b"def add(a, b): return a + b\n".to_vec(),
    );
    base.insert("tests/__init__.py", b"".to_vec());
    base.insert("tests/unused_helper.py", b"def dead(): return 0\n".to_vec());
    base.insert(
        "tests/test_legacy.py",
        b"def test_old(): assert True\n".to_vec(),
    );
    base.insert(
        "tests/test_shared.py",
        b"def make_payload(): return 1\ndef test_s(): assert make_payload() == 1\n".to_vec(),
    );
    base.insert(
        "tests/test_consumer.py",
        b"from tests.test_shared import make_payload\ndef test_c(): assert make_payload() == 1\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_helper.py",
        b"from pkg.helper import add\ndef test_h(): assert add(1, 2) == 3\n".to_vec(),
    );
    base.insert(
        "tests/test_unrelated.py",
        b"def test_u(): assert True\n".to_vec(),
    );

    // 1. Delete unimported `tests/test_legacy.py` -> 0 tests, StrictImpacted (NO FullVerified!).
    let mut cand_del_legacy = base.clone();
    cand_del_legacy.remove("tests/test_legacy.py");
    let plan_legacy =
        plan_python_tests(Some(&base), &cand_del_legacy, None, &PlanOptions::default());
    assert_eq!(
        plan_legacy.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert!(plan_legacy.selected_files.is_empty());

    // 2. Delete unreferenced non-test helper `tests/unused_helper.py` -> fails closed (`FullVerified`)
    //    under `unknown_path_policy=full` so dynamically loaded non-test modules are never missed.
    let mut cand_del_unused = base.clone();
    cand_del_unused.remove("tests/unused_helper.py");
    let plan_unused =
        plan_python_tests(Some(&base), &cand_del_unused, None, &PlanOptions::default());
    assert_eq!(
        plan_unused.impact.effective_tier,
        ConfidenceTier::FullVerified
    );

    // 3. Delete IMPORTED `tests/test_shared.py` -> MUST select `tests/test_consumer.py` (under BOTH full & mapped_only!).
    let mut cand_del_shared = base.clone();
    cand_del_shared.remove("tests/test_shared.py");
    let plan_shared =
        plan_python_tests(Some(&base), &cand_del_shared, None, &PlanOptions::default());
    assert_eq!(
        plan_shared.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        plan_shared.selected_files,
        vec!["tests/test_consumer.py".to_owned()]
    );

    // 4. Delete IMPORTED `src/pkg/helper.py` under `mapped_only` -> MUST select `tests/test_helper.py`!
    let mut base_mo = base.clone();
    base_mo.insert(
        ".pyrn.toml",
        b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    let mut cand_del_helper = base_mo.clone();
    cand_del_helper.remove("src/pkg/helper.py");
    let plan_helper = plan_python_tests(
        Some(&base_mo),
        &cand_del_helper,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        plan_helper.selected_files,
        vec!["tests/test_helper.py".to_owned()]
    );

    // 5. Rename `tests/test_legacy.py` -> `tests/test_renamed.py`: runs ONLY `tests/test_renamed.py`!
    let mut cand_rename = base.clone();
    let bytes = cand_rename.remove("tests/test_legacy.py").unwrap();
    cand_rename.insert("tests/test_renamed.py", bytes);
    let plan_rename = plan_python_tests(Some(&base), &cand_rename, None, &PlanOptions::default());
    assert_eq!(
        plan_rename.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        plan_rename.selected_files,
        vec!["tests/test_renamed.py".to_owned()]
    );
}

#[cfg(feature = "process")]
#[test]
fn git_replay_handles_quotepath_relative_subdir_nested_git_and_root_commit() {
    use std::process::Command;

    use pyrn_core::{git_changed_specs_against_base, replay_git_history};

    let dir = tempfile::tempdir().expect("temp git repo");
    let root = dir.path();
    let git = |cwd: &std::path::Path, args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(cwd)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let write = |rel: &str, body: &str| {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, body).unwrap();
    };

    write("pkg_a/src/a/__init__.py", "");
    write("pkg_a/src/a/calc.py", "def val(): return 1\n");
    write(
        "pkg_a/tests/test_a.py",
        "from a.calc import val\ndef test_a(): assert val() == 1\n",
    );
    write(
        "pkg_a/tests/test_caf\u{00e9}.py",
        "def test_u(): assert True\n",
    );
    write("pkg_a/docs/caf\u{00e9}.md", "# v1\n");

    git(root, &["init", "-q"]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "user.name", "Tester"]);
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "initial"]);

    let sub = root.join("pkg_a");
    let tree = InMemoryTree::load_from_fs(&sub).unwrap();
    let cfg = PyrnConfig::from_tree(&tree);
    let graph = DependencyGraph::build(&tree, None, GraphConfig::from_project(cfg.clone()));

    // 1. Single-commit `replay_git_history` analyzes the root commit (`--root`).
    let replay = replay_git_history(&sub, &graph, 5, ConfidenceTier::StrictImpacted).unwrap();
    assert_eq!(replay.commits_analyzed, 1);

    // 2. Edit in monorepo subdir + Unicode filename + untracked nested `.git` repo.
    write("pkg_a/docs/caf\u{00e9}.md", "# v2\n");
    let nested = sub.join("vendor_clone");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(nested.join("hello.txt"), "hi\n").unwrap();
    git(&nested, &["init", "-q"]);
    git(&nested, &["config", "user.email", "test@example.com"]);
    git(&nested, &["config", "user.name", "Tester"]);
    git(&nested, &["add", "."]);
    git(&nested, &["commit", "-q", "-m", "nested"]);

    let specs = git_changed_specs_against_base(&sub, "HEAD", &cfg).unwrap();
    let paths: Vec<&str> = specs.iter().map(|s| s.path.as_str()).collect();
    assert_eq!(
        paths,
        vec!["docs/caf\u{00e9}.md"],
        "expected unquoted subdir-relative path without nested git dir noise: {paths:?}"
    );
    let imp = graph.compute_impact_with_symbols(&specs, ConfidenceTier::StrictImpacted);
    assert_eq!(imp.effective_tier, ConfidenceTier::StrictImpacted);
    assert!(imp.impacted.is_empty());
}

#[test]
fn systemic_matched_any_fails_closed_when_only_non_test_module_imports_changed_file() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"fail-closed\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("src/app/__init__.py", b"".to_vec());
    base.insert(
        "src/app/leaf.py",
        b"def used_by_mid(): return 1\ndef unused_fn(): return 2\n".to_vec(),
    );
    // `mid.py` imports `leaf.py`, but NO test statically links to `mid.py`!
    base.insert(
        "src/app/mid.py",
        b"from app.leaf import used_by_mid\ndef run(): return used_by_mid()\n".to_vec(),
    );
    base.insert(
        "tests/test_unrelated.py",
        b"def test_ok(): assert True\n".to_vec(),
    );

    // 1. Editing `used_by_mid` reaches non-test `mid.py` and ZERO tests -> MUST fail closed!
    let mut edit_used = base.clone();
    edit_used.insert(
        "src/app/leaf.py",
        b"def used_by_mid(): return 99\ndef unused_fn(): return 2\n".to_vec(),
    );
    let plan_used = plan_python_tests(Some(&base), &edit_used, None, &PlanOptions::default());
    assert_eq!(
        plan_used.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "non-test dependent with no reachable test must fail closed, not return 0 tests"
    );
    assert_eq!(
        plan_used.selected_files,
        vec!["tests/test_unrelated.py".to_owned()]
    );

    // 2. Editing `unused_fn` prunes edge `mid.py -> leaf.py`, but `mid.py` has NO reachable test ->
    //    must STILL fail closed (cannot let orphaned non-test pruning suppress fallback!).
    let mut edit_unused = base.clone();
    edit_unused.insert(
        "src/app/leaf.py",
        b"def used_by_mid(): return 1\ndef unused_fn(): return 99\n".to_vec(),
    );
    let plan_unused = plan_python_tests(Some(&base), &edit_unused, None, &PlanOptions::default());
    assert_eq!(
        plan_unused.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "symbol pruning on orphaned non-test module must not suppress fail-closed fallback"
    );
}

#[test]
fn pep263_latin1_python_files_parse_imports_and_tests_cleanly() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"latin1-demo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("src/pkg/__init__.py", b"".to_vec());
    // Latin-1 encoded non-UTF-8 byte 0xE9 / 0xC9
    base.insert(
        "src/pkg/latin.py",
        b"# -*- coding: latin-1 -*-\ndef greet():\n    return 'hello\xe9'\n".to_vec(),
    );
    base.insert(
        "tests/test_latin.py",
        b"# coding=iso-8859-1\nfrom pkg.latin import greet\ndef test_greet():\n    assert greet() == 'hello\xe9'\n".to_vec(),
    );
    base.insert(
        "tests/test_other.py",
        b"def test_other(): assert True\n".to_vec(),
    );

    let g = DependencyGraph::build(&base, None, GraphConfig::default());
    assert!(
        !g.py_files["src/pkg/latin.py"].parse_fallback,
        "PEP 263 latin-1 source module must parse without parse_fallback"
    );
    assert!(
        !g.py_files["tests/test_latin.py"].parse_fallback,
        "PEP 263 latin-1 test file must parse without parse_fallback"
    );

    let mut edit = base.clone();
    edit.insert(
        "src/pkg/latin.py",
        b"# -*- coding: latin-1 -*-\ndef greet():\n    return 'HELLO\xc9'\n".to_vec(),
    );
    let plan = plan_python_tests(Some(&base), &edit, None, &PlanOptions::default());
    assert_eq!(plan.impact.effective_tier, ConfidenceTier::StrictImpacted);
    assert_eq!(plan.selected_files, vec!["tests/test_latin.py".to_owned()]);
}

#[test]
fn pythonpath_setuptools_poetry_pep420_pytest9_and_default_testpaths_resolve() {
    // 1. `pythonpath = ["lib"]` + setuptools `where` + poetry `from`
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        br#"
[project]
name = "multi-root"

[tool.pytest.ini_options]
pythonpath = ["lib"]
testpaths = ["tests"]

[tool.setuptools.packages.find]
where = ["packages/alpha"]

[tool.poetry]
packages = [{ include = "beta", from = "packages/beta" }]
"#
        .to_vec(),
    );
    tree.insert("lib/mylib.py", b"VAL = 1\n".to_vec());
    tree.insert("packages/alpha/alpha_pkg/__init__.py", b"".to_vec());
    tree.insert(
        "packages/alpha/alpha_pkg/core.py",
        b"def a(): return 1\n".to_vec(),
    );
    tree.insert("packages/beta/beta/__init__.py", b"".to_vec());
    tree.insert(
        "packages/beta/beta/core.py",
        b"def b(): return 2\n".to_vec(),
    );
    tree.insert(
        "tests/test_lib.py",
        b"from mylib import VAL\ndef test_l(): assert VAL == 1\n".to_vec(),
    );
    tree.insert(
        "tests/test_alpha.py",
        b"from alpha_pkg.core import a\ndef test_a(): assert a() == 1\n".to_vec(),
    );
    tree.insert(
        "tests/test_beta.py",
        b"from beta.core import b\ndef test_b(): assert b() == 2\n".to_vec(),
    );
    tree.insert(
        "tests/test_unrelated.py",
        b"def test_u(): assert True\n".to_vec(),
    );

    let g = DependencyGraph::build(&tree, None, GraphConfig::default());
    for (changed, expected_tf) in [
        ("lib/mylib.py", "tests/test_lib.py"),
        ("packages/alpha/alpha_pkg/core.py", "tests/test_alpha.py"),
        ("packages/beta/beta/core.py", "tests/test_beta.py"),
    ] {
        let imp = g.compute_impact_with_symbols(
            &[ChangedFileSpec::all(changed)],
            ConfidenceTier::StrictImpacted,
        );
        assert_eq!(
            imp.effective_tier,
            ConfidenceTier::StrictImpacted,
            "failed on {changed}: {:?}",
            imp.full_fallback_reasons
        );
        let sel: Vec<&str> = imp.impacted.iter().map(|i| i.test_file.as_str()).collect();
        assert_eq!(sel, vec![expected_tf], "wrong selection for {changed}");
    }
    let (pure, closure) = g.collection_import_closure("tests/test_lib.py");
    assert!(pure);
    assert!(
        closure.contains("lib/mylib.py"),
        "collection closure must include pythonpath module lib/mylib.py: {closure:?}"
    );

    // 2. PEP 420 namespace package inside `src/` without any `__init__.py`
    let mut pep420 = InMemoryTree::default();
    pep420.insert("src/ns_pkg/mod_a.py", b"def fn_a(): return 1\n".to_vec());
    pep420.insert(
        "tests/test_ns.py",
        b"from ns_pkg.mod_a import fn_a\ndef test_ns(): assert fn_a() == 1\n".to_vec(),
    );
    pep420.insert("tests/test_u.py", b"def test_u(): assert True\n".to_vec());
    let g_ns = DependencyGraph::build(&pep420, None, GraphConfig::default());
    let imp_ns = g_ns.compute_impact_with_symbols(
        &[ChangedFileSpec::all("src/ns_pkg/mod_a.py")],
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(imp_ns.effective_tier, ConfidenceTier::StrictImpacted);
    let ns_sel: Vec<&str> = imp_ns
        .impacted
        .iter()
        .map(|i| i.test_file.as_str())
        .collect();
    assert_eq!(ns_sel, vec!["tests/test_ns.py"]);

    // 3. Pytest 9 native `pytest.toml` + default `testpaths = ["."]` when root `tests/` is absent
    let mut p9 = InMemoryTree::default();
    p9.insert(
        "pytest.toml",
        b"[pytest]\npythonpath = [\"custom_src\"]\n".to_vec(),
    );
    p9.insert("custom_src/app_mod.py", b"X = 1\n".to_vec());
    p9.insert(
        "pkg/tests/test_nested.py",
        b"from app_mod import X\ndef test_n(): assert X == 1\n".to_vec(),
    );
    let cfg_p9 = PyrnConfig::from_tree(&p9);
    assert_eq!(cfg_p9.testpaths, vec![".".to_owned()]);
    assert!(cfg_p9.source_roots.contains(&"custom_src".to_owned()));
    let g_p9 = DependencyGraph::build(&p9, None, GraphConfig::from_project(cfg_p9));
    assert!(
        g_p9.tests_by_file.contains_key("pkg/tests/test_nested.py"),
        "nested pkg/tests must be discovered when root tests/ does not exist"
    );
    let imp_p9 = g_p9.compute_impact_with_symbols(
        &[ChangedFileSpec::all("custom_src/app_mod.py")],
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(imp_p9.effective_tier, ConfidenceTier::StrictImpacted);
    let p9_sel: Vec<&str> = imp_p9
        .impacted
        .iter()
        .map(|i| i.test_file.as_str())
        .collect();
    assert_eq!(p9_sel, vec!["pkg/tests/test_nested.py"]);
}

#[test]
fn decorators_init_subclass_and_class_body_side_effects_invalidate_tia_and_cas() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"side-fx\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("src/app/__init__.py", b"".to_vec());
    base.insert(
        "src/app/registry.py",
        br#"
PLUGINS = {}
FUNCS = []

def register(fn):
    FUNCS.append(fn)
    return fn

class BasePlugin:
    def __init_subclass__(cls, name=None, **kwargs):
        super().__init_subclass__(**kwargs)
        if name:
            PLUGINS[name] = cls
"#
        .to_vec(),
    );
    let handlers_src = r#"
from app.registry import BasePlugin, FUNCS, register

SENTINEL = 1

@register
def on_event():
    return "v1"

class JsonPlugin(BasePlugin, name="json"):
    tag = "v1"

class BodyEffect:
    FUNCS.append("body_v1")

def pure_unused():
    return 0
"#;
    base.insert("src/app/handlers.py", handlers_src.as_bytes().to_vec());
    // Test imports only `SENTINEL` from `app.handlers` (forcing `app.handlers` import preamble to execute!)
    base.insert(
        "tests/test_registry.py",
        br#"
from app.handlers import SENTINEL
from app.registry import FUNCS, PLUGINS

def test_reg():
    assert SENTINEL == 1 and "json" in PLUGINS and len(FUNCS) >= 2
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_other.py",
        b"def test_other(): assert True\n".to_vec(),
    );

    let env = BTreeMap::new();
    let g_base = DependencyGraph::build(&base, None, GraphConfig::default());
    let k_base: BTreeMap<String, _> = g_base
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();

    // 1. Mutate `@register`-decorated function -> MUST impact TIA AND invalidate CAS!
    let mut edit_dec = base.clone();
    edit_dec.insert(
        "src/app/handlers.py",
        handlers_src
            .replace("return \"v1\"", "return \"v2\"")
            .into_bytes(),
    );
    let plan_dec = plan_python_tests(Some(&base), &edit_dec, None, &PlanOptions::default());
    assert_eq!(
        plan_dec.selected_files,
        vec!["tests/test_registry.py".to_owned()],
        "editing @register decorated function must impact importers"
    );
    let g_dec = DependencyGraph::build(&edit_dec, None, GraphConfig::default());
    let k_dec: BTreeMap<String, _> = g_dec
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    assert_ne!(
        k_base["tests/test_registry.py::test_reg"].cache_key,
        k_dec["tests/test_registry.py::test_reg"].cache_key
    );

    // 2. Mutate `__init_subclass__` class `JsonPlugin` -> MUST impact TIA AND invalidate CAS!
    let mut edit_sub = base.clone();
    edit_sub.insert(
        "src/app/handlers.py",
        handlers_src
            .replace("tag = \"v1\"", "tag = \"v2\"")
            .into_bytes(),
    );
    let plan_sub = plan_python_tests(Some(&base), &edit_sub, None, &PlanOptions::default());
    assert_eq!(
        plan_sub.selected_files,
        vec!["tests/test_registry.py".to_owned()],
        "editing __init_subclass__ subclass must impact importers"
    );
    let g_sub = DependencyGraph::build(&edit_sub, None, GraphConfig::default());
    let k_sub: BTreeMap<String, _> = g_sub
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    assert_ne!(
        k_base["tests/test_registry.py::test_reg"].cache_key,
        k_sub["tests/test_registry.py::test_reg"].cache_key
    );

    // 3. Mutate class-body side effect `BodyEffect` -> MUST impact TIA AND invalidate CAS!
    let mut edit_body = base.clone();
    edit_body.insert(
        "src/app/handlers.py",
        handlers_src.replace("body_v1", "body_v2").into_bytes(),
    );
    let plan_body = plan_python_tests(Some(&base), &edit_body, None, &PlanOptions::default());
    assert_eq!(
        plan_body.selected_files,
        vec!["tests/test_registry.py".to_owned()],
        "editing class-body call side effect must impact importers"
    );

    // 4. Mutate pure undecorated `pure_unused` -> STILL cleanly symbol-pruned!
    let mut edit_pure = base.clone();
    edit_pure.insert(
        "src/app/handlers.py",
        handlers_src.replace("return 0", "return 999").into_bytes(),
    );
    let plan_pure = plan_python_tests(Some(&base), &edit_pure, None, &PlanOptions::default());
    assert_eq!(
        plan_pure.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert!(
        plan_pure.selected_files.is_empty(),
        "pure undecorated unused helper should still be symbol-pruned: {:?}",
        plan_pure.selected_files
    );
}

#[test]
fn transitive_env_reads_invalidate_cas_cache_keys() {
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        b"[project]\nname = \"env-cas\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    tree.insert("src/app/__init__.py", b"".to_vec());
    tree.insert(
        "src/app/settings.py",
        b"import os\nAPI_MODE = os.environ.get('API_MODE', 'dev')\n".to_vec(),
    );
    tree.insert(
        "tests/conftest.py",
        b"import os\nCONFTEST_FLAG = os.getenv('CONFTEST_FLAG', '0')\n".to_vec(),
    );
    tree.insert(
        "tests/test_app.py",
        b"from app.settings import API_MODE\ndef test_mode(): assert API_MODE\n".to_vec(),
    );

    let g = DependencyGraph::build(&tree, None, GraphConfig::default());
    let mut env1 = BTreeMap::new();
    env1.insert("API_MODE".to_owned(), "dev".to_owned());
    env1.insert("CONFTEST_FLAG".to_owned(), "0".to_owned());

    let mut env2 = env1.clone();
    env2.insert("API_MODE".to_owned(), "prod".to_owned());

    let mut env3 = env1.clone();
    env3.insert("CONFTEST_FLAG".to_owned(), "1".to_owned());

    let key_of = |env: &BTreeMap<String, String>| {
        g.compute_all_cache_keys(env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .find(|r| r.nodeid == "tests/test_app.py::test_mode")
            .unwrap()
            .cache_key
    };
    assert_ne!(
        key_of(&env1),
        key_of(&env2),
        "transitive source module os.environ.get must invalidate CAS cache key"
    );
    assert_ne!(
        key_of(&env1),
        key_of(&env3),
        "conftest.py os.getenv must invalidate CAS cache key"
    );
}

#[test]
fn conftest_smart_fixture_scoped_handles_transitive_renamed_submodule_and_usefixtures() {
    use pyrn_core::ConftestPolicy;

    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        b"[project]\nname = \"fx-scoped\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    tree.insert("src/app/__init__.py", b"".to_vec());
    tree.insert("src/app/db.py", b"DB = 'v1'\n".to_vec());
    tree.insert("src/app/http_client.py", b"UA = 'v1'\n".to_vec());
    tree.insert("src/app/helper_mod.py", b"HELP = 'v1'\n".to_vec());
    tree.insert("src/app/seed.py", b"SEED = 'v1'\n".to_vec());
    tree.insert("tests/local_fx_helper.py", b"LOCAL = 'v1'\n".to_vec());
    tree.insert(
        "tests/conftest.py",
        br#"
import pytest

@pytest.fixture
def db_conn():
    from app import db
    return db.DB

@pytest.fixture
def user_svc(db_conn):
    return f"svc:{db_conn}"

@pytest.fixture(name="client")
def _make_client():
    from app import http_client
    return http_client.UA

@pytest.fixture
def helper_fx():
    from app import helper_mod
    import local_fx_helper
    return (helper_mod.HELP, local_fx_helper.LOCAL)

@pytest.fixture
def seed_env():
    from app import seed
    return seed.SEED
"#
        .to_vec(),
    );
    tree.insert(
        "tests/test_user.py",
        b"def test_u(user_svc): assert user_svc\n".to_vec(),
    );
    tree.insert(
        "tests/test_client.py",
        b"def test_c(client): assert client\n".to_vec(),
    );
    tree.insert(
        "tests/test_helper.py",
        b"def test_h(helper_fx): assert helper_fx\n".to_vec(),
    );
    tree.insert(
        "tests/test_usefixtures_fn.py",
        b"import pytest\n@pytest.mark.usefixtures('seed_env')\ndef test_uf(): assert True\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_usefixtures_cls.py",
        b"import pytest\n@pytest.mark.usefixtures('seed_env')\nclass TestUF:\n    def test_m(self): assert True\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_usefixtures_mod.py",
        b"import pytest\npytestmark = pytest.mark.usefixtures('seed_env')\ndef test_mod(): assert True\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_plain.py",
        b"def test_plain(): assert 1 == 1\n".to_vec(),
    );

    let mut cfg = GraphConfig::from_project(PyrnConfig::from_tree(&tree));
    cfg.conftest_policy = ConftestPolicy::SmartFixtureScoped;
    let g = DependencyGraph::build(&tree, None, cfg);

    let cases: &[(&str, &[&str])] = &[
        ("src/app/db.py", &["tests/test_user.py"]),
        ("src/app/http_client.py", &["tests/test_client.py"]),
        ("src/app/helper_mod.py", &["tests/test_helper.py"]),
        ("tests/local_fx_helper.py", &["tests/test_helper.py"]),
        (
            "src/app/seed.py",
            &[
                "tests/test_usefixtures_fn.py",
                "tests/test_usefixtures_cls.py",
                "tests/test_usefixtures_mod.py",
            ],
        ),
    ];
    for &(changed, expected) in cases {
        let imp = g.compute_impact_with_symbols(
            &[ChangedFileSpec::all(changed)],
            ConfidenceTier::StrictImpacted,
        );
        assert_eq!(
            imp.effective_tier,
            ConfidenceTier::StrictImpacted,
            "failed on {changed}: {:?}",
            imp.full_fallback_reasons
        );
        let got: BTreeSet<&str> = imp.impacted.iter().map(|i| i.test_file.as_str()).collect();
        let exp: BTreeSet<&str> = expected.iter().copied().collect();
        assert_eq!(got, exp, "wrong scoped fixture selection for {changed}");
        assert!(
            !got.contains("tests/test_plain.py"),
            "unrelated plain test must not be selected for {changed}"
        );
    }
}

#[test]
fn sibling_imports_annassign_plugins_aliased_swaps_helper_names_ruff_config_and_type_checking() {
    let mut base = InMemoryTree::default();
    let pyproject_src = r#"
[project]
name = "soundness-pack"

[tool.pytest.ini_options]
testpaths = ["tests"]

[tool.ruff]
line-length = 100
"#;
    base.insert("pyproject.toml", pyproject_src.as_bytes().to_vec());
    base.insert("setup.cfg", b"[flake8]\nmax-line-length = 100\n".to_vec());
    base.insert("src/app/__init__.py", b"".to_vec());
    base.insert("src/app/a.py", b"def foo(): return 'a_foo'\n".to_vec());
    base.insert("src/app/b.py", b"def bar(): return 'b_bar'\n".to_vec());
    // Aliased re-export swap: local `bar` comes from `app.a.foo`, local `foo` comes from `app.b.bar`!
    base.insert(
        "src/app/reexport.py",
        b"from app.a import foo as bar\nfrom app.b import bar as foo\n".to_vec(),
    );
    // TYPE_CHECKING-only module
    base.insert(
        "src/app/types_only.py",
        b"class UserProto:\n    id: int\n".to_vec(),
    );
    base.insert(
        "src/app/typed_consumer.py",
        br#"
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from app.types_only import UserProto

def make_id():
    return 1
"#
        .to_vec(),
    );
    // Plugin loaded via annotated `pytest_plugins: list[str] = [...]`
    base.insert("my_plugins/__init__.py", b"".to_vec());
    base.insert(
        "my_plugins/db.py",
        b"import pytest\n@pytest.fixture\ndef plug_db(): return 'v1'\n".to_vec(),
    );
    base.insert(
        "tests/conftest.py",
        b"pytest_plugins: list[str] = ['my_plugins.db']\n".to_vec(),
    );
    // Non-package `tests/` sibling helper (`M-22`) & non-test file with `def test_*` (`M-28`)
    base.insert(
        "tests/helpers.py",
        b"def test_factory(seed):\n    return seed + 1\n".to_vec(),
    );
    base.insert(
        "tests/test_sibling.py",
        b"from helpers import test_factory\ndef test_s(): assert test_factory(1) == 2\n".to_vec(),
    );
    base.insert(
        "tests/test_swap.py",
        b"from app.reexport import bar\ndef test_sw(): assert bar() == 'a_foo'\n".to_vec(),
    );
    base.insert(
        "tests/test_typed.py",
        b"from app.typed_consumer import make_id\ndef test_t(): assert make_id() == 1\n".to_vec(),
    );

    let g_base = DependencyGraph::build(&base, None, GraphConfig::default());

    // M-28: `tests/helpers.py` MUST NOT be registered as a test file!
    assert!(
        !g_base.tests_by_file.contains_key("tests/helpers.py"),
        "tests/helpers.py does not match python_files and must not be in tests_by_file"
    );

    // M-22: Non-package `tests/` sibling bare import `from helpers import test_factory`
    let imp_sib = g_base.compute_impact_with_symbols(
        &[ChangedFileSpec::all("tests/helpers.py")],
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(imp_sib.effective_tier, ConfidenceTier::StrictImpacted);
    let sib_sel: Vec<&str> = imp_sib
        .impacted
        .iter()
        .map(|i| i.test_file.as_str())
        .collect();
    assert_eq!(sib_sel, vec!["tests/test_sibling.py"]);

    // M-23: `pytest_plugins: list[str] = ['my_plugins.db']` links `my_plugins/db.py` to tests
    let imp_plug = g_base.compute_impact_with_symbols(
        &[ChangedFileSpec::all("my_plugins/db.py")],
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(imp_plug.effective_tier, ConfidenceTier::StrictImpacted);
    assert!(
        !imp_plug.impacted.is_empty(),
        "annotated pytest_plugins must link plugin module to tests"
    );

    // M-24: Aliased re-export swap: editing `app/a.py::foo` MUST select `tests/test_swap.py`
    // AND invalidate its CAS key; editing `app/b.py::bar` MUST NOT select `tests/test_swap.py`!
    let mut edit_a = base.clone();
    edit_a.insert("src/app/a.py", b"def foo(): return 'a_foo_v2'\n".to_vec());
    let plan_a = plan_python_tests(Some(&base), &edit_a, None, &PlanOptions::default());
    assert_eq!(plan_a.impact.effective_tier, ConfidenceTier::StrictImpacted);
    assert_eq!(
        plan_a.selected_files,
        vec!["tests/test_swap.py".to_owned()],
        "editing aliased re-export source app/a.py::foo must select test_swap.py"
    );
    let env = BTreeMap::new();
    let k_base: BTreeMap<String, _> = g_base
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    let g_a = DependencyGraph::build(&edit_a, None, GraphConfig::default());
    let k_a: BTreeMap<String, _> = g_a
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    assert_ne!(
        k_base["tests/test_swap.py::test_sw"].cache_key,
        k_a["tests/test_swap.py::test_sw"].cache_key,
        "editing aliased re-export source must invalidate CAS key"
    );

    let mut edit_b = base.clone();
    edit_b.insert("src/app/b.py", b"def bar(): return 'b_bar_v2'\n".to_vec());
    let plan_b = plan_python_tests(Some(&base), &edit_b, None, &PlanOptions::default());
    assert_eq!(plan_b.impact.effective_tier, ConfidenceTier::StrictImpacted);
    assert!(
        plan_b.selected_files.is_empty(),
        "editing unused aliased symbol app/b.py::bar should prune test_swap.py: {:?}",
        plan_b.selected_files
    );

    // M-51: Editing ONLY `[tool.ruff]` in `pyproject.toml` or `[flake8]` in inactive `setup.cfg` -> 0 impact!
    let mut edit_ruff = base.clone();
    edit_ruff.insert(
        "pyproject.toml",
        pyproject_src
            .replace("line-length = 100", "line-length = 120")
            .into_bytes(),
    );
    let plan_ruff = plan_python_tests(Some(&base), &edit_ruff, None, &PlanOptions::default());
    assert_eq!(
        plan_ruff.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert!(
        plan_ruff.selected_files.is_empty(),
        "editing only [tool.ruff] must not trigger full fallback"
    );

    let mut edit_flake8 = base.clone();
    edit_flake8.insert("setup.cfg", b"[flake8]\nmax-line-length = 120\n".to_vec());
    let plan_flake8 = plan_python_tests(Some(&base), &edit_flake8, None, &PlanOptions::default());
    assert_eq!(
        plan_flake8.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert!(
        plan_flake8.selected_files.is_empty(),
        "editing only [flake8] in inactive setup.cfg must not trigger full fallback"
    );

    // Editing `[tool.pytest.ini_options]` MUST still trigger FullVerified!
    let mut edit_pytest_cfg = base.clone();
    edit_pytest_cfg.insert(
        "pyproject.toml",
        pyproject_src
            .replace(
                "testpaths = [\"tests\"]",
                "testpaths = [\"tests\"]\naddopts = \"-q\"",
            )
            .into_bytes(),
    );
    let plan_ptcfg =
        plan_python_tests(Some(&base), &edit_pytest_cfg, None, &PlanOptions::default());
    assert_eq!(
        plan_ptcfg.impact.effective_tier,
        ConfidenceTier::FullVerified
    );

    // M-52: Editing a module imported ONLY inside `if TYPE_CHECKING:` -> 0 impact (no FullVerified!)
    let mut edit_tc = base.clone();
    edit_tc.insert(
        "src/app/types_only.py",
        b"class UserProto:\n    id: int\n    name: str\n".to_vec(),
    );
    let plan_tc = plan_python_tests(Some(&base), &edit_tc, None, &PlanOptions::default());
    assert_eq!(
        plan_tc.impact.effective_tier,
        ConfidenceTier::StrictImpacted,
        "TYPE_CHECKING-only module edit must not trigger FullVerified: {:?}",
        plan_tc.impact.full_fallback_reasons
    );
    assert!(plan_tc.selected_files.is_empty());
}

#[test]
fn tox_ini_without_pytest_section_falls_through_to_setup_cfg() {
    let mut tree = InMemoryTree::default();
    // `tox.ini` exists for tox/flake8 only (NO `[pytest]` section)
    tree.insert(
        "tox.ini",
        b"[tox]\nenvlist = py312\n[flake8]\nmax-line-length = 100\n".to_vec(),
    );
    // `setup.cfg` carries `[tool:pytest]`
    tree.insert(
        "setup.cfg",
        b"[tool:pytest]\ntestpaths = custom_tests\npython_files = spec_*.py\npythonpath = extra_src\n"
            .to_vec(),
    );
    tree.insert("extra_src/core_mod.py", b"VAL = 1\n".to_vec());
    tree.insert(
        "custom_tests/spec_core.py",
        b"from core_mod import VAL\ndef test_v(): assert VAL == 1\n".to_vec(),
    );

    let cfg = PyrnConfig::from_tree(&tree);
    assert_eq!(
        cfg.pytest_config_source.as_deref(),
        Some("setup.cfg"),
        "tox.ini without [pytest] must fall through to setup.cfg [tool:pytest]"
    );
    assert_eq!(cfg.testpaths, vec!["custom_tests".to_owned()]);
    assert_eq!(cfg.python_files, vec!["spec_*.py".to_owned()]);
    assert!(cfg.source_roots.contains(&"extra_src".to_owned()));

    let g = DependencyGraph::build(&tree, None, GraphConfig::from_project(cfg));
    assert!(g.tests_by_file.contains_key("custom_tests/spec_core.py"));
    let imp = g.compute_impact_with_symbols(
        &[ChangedFileSpec::all("extra_src/core_mod.py")],
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(imp.effective_tier, ConfidenceTier::StrictImpacted);
    let sel: Vec<&str> = imp.impacted.iter().map(|i| i.test_file.as_str()).collect();
    assert_eq!(sel, vec!["custom_tests/spec_core.py"]);
}

#[test]
fn explicit_import_and_patch_calls_accept_extension_named_modules_like_io_and_net() {
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        b"[project]\nname = \"ext-mods\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    tree.insert("src/app/__init__.py", b"".to_vec());
    tree.insert(
        "src/app/io.py",
        b"def read_stream(): return 'ok'\n".to_vec(),
    );
    tree.insert("src/app/net.py", b"def fetch(): return 200\n".to_vec());
    tree.insert("src/app/log.py", b"def emit(): return True\n".to_vec());
    tree.insert(
        "src/app/env.py",
        b"class Settings:\n    DEBUG = False\n".to_vec(),
    );

    tree.insert(
        "tests/test_io.py",
        b"import importlib\ndef test_io(): assert importlib.import_module('app.io').read_stream() == 'ok'\n".to_vec(),
    );
    tree.insert(
        "tests/test_net.py",
        b"from unittest.mock import patch\ndef test_net():\n    with patch('app.net.fetch'):\n        pass\n".to_vec(),
    );
    tree.insert(
        "tests/test_net_mod.py",
        b"from unittest.mock import patch\ndef test_nm():\n    with patch('app.net'):\n        pass\n".to_vec(),
    );
    tree.insert(
        "tests/test_log.py",
        b"from werkzeug.utils import import_string\ndef test_log(): assert import_string('app.log:emit')()\n".to_vec(),
    );
    tree.insert(
        "tests/test_env.py",
        b"def test_env(app):\n    app.config.from_object('app.env.Settings')\n".to_vec(),
    );
    tree.insert(
        "tests/test_bare_tld_not_coupled.py",
        b"def test_url(): assert 'app.io' and 'app.net'\n".to_vec(),
    );

    let g = DependencyGraph::build(&tree, None, GraphConfig::default());
    let cases: &[(&str, &[&str])] = &[
        ("src/app/io.py", &["tests/test_io.py"]),
        (
            "src/app/net.py",
            &["tests/test_net.py", "tests/test_net_mod.py"],
        ),
        ("src/app/log.py", &["tests/test_log.py"]),
        ("src/app/env.py", &["tests/test_env.py"]),
    ];
    for &(changed, expected) in cases {
        let imp = g.compute_impact_with_symbols(
            &[ChangedFileSpec::all(changed)],
            ConfidenceTier::StrictImpacted,
        );
        assert_eq!(
            imp.effective_tier,
            ConfidenceTier::StrictImpacted,
            "{changed} should not fall back: {:?}",
            imp.full_fallback_reasons
        );
        let got: BTreeSet<&str> = imp.impacted.iter().map(|i| i.test_file.as_str()).collect();
        let exp: BTreeSet<&str> = expected.iter().copied().collect();
        assert_eq!(got, exp, "wrong selection for explicit module {changed}");
        assert!(
            !got.contains("tests/test_bare_tld_not_coupled.py"),
            "bare TLD string must not couple test_bare_tld_not_coupled.py to {changed}"
        );
    }
}

#[test]
fn dynamic_listed_dirs_retains_observed_broad_source_roots_without_transitive_leak() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"dyn-listdir\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("README.md", b"# v1\n".to_vec());
    base.insert("src/pkg/__init__.py", b"".to_vec());
    base.insert("src/pkg/alpha.py", b"A = 1\n".to_vec());
    base.insert(
        "tests/test_list_pkg.py",
        b"import os\ndef test_list(): assert 'alpha.py' in os.listdir('src/pkg')\n".to_vec(),
    );
    base.insert(
        "tests/test_list_tests.py",
        b"import os\ndef test_list_t(): assert 'test_readme.py' in os.listdir('tests')\n".to_vec(),
    );
    base.insert(
        "tests/test_readme.py",
        b"def test_r(): assert open('README.md').read()\n".to_vec(),
    );
    base.insert(
        "tests/test_unrelated.py",
        b"def test_u(): assert True\n".to_vec(),
    );

    let trace = DynamicTraceFile {
        schema_version: 1,
        python_version: "3.12".to_owned(),
        monitoring_backend: "pep669".to_owned(),
        total_wall_ms: 5.0,
        tests: vec![
            DynamicTestTrace {
                nodeid: "tests/test_list_pkg.py::test_list".to_owned(),
                file_path: "tests/test_list_pkg.py".to_owned(),
                outcome: "passed".to_owned(),
                duration_ms: 1.0,
                listed_dirs: vec!["src/pkg".to_owned()],
                ..DynamicTestTrace::default()
            },
            DynamicTestTrace {
                nodeid: "tests/test_list_tests.py::test_list_t".to_owned(),
                file_path: "tests/test_list_tests.py".to_owned(),
                outcome: "passed".to_owned(),
                duration_ms: 1.0,
                listed_dirs: vec!["tests".to_owned()],
                ..DynamicTestTrace::default()
            },
        ],
        ..Default::default()
    };
    let dyn_idx = DynamicTraceIndex::from_trace_file(trace);
    let g_base = DependencyGraph::build(&base, Some(&dyn_idx), GraphConfig::default());

    // 1. Adding a new file under dynamically listed broad root `src/pkg` MUST select `test_list_pkg.py`!
    let mut added = base.clone();
    added.insert("src/pkg/beta.py", b"B = 2\n".to_vec());
    let plan_add = plan_python_tests(Some(&base), &added, Some(&dyn_idx), &PlanOptions::default());
    assert_eq!(
        plan_add.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        plan_add.selected_files,
        vec!["tests/test_list_pkg.py".to_owned()],
        "adding a file in dynamically listed src/pkg must select test_list_pkg.py"
    );

    // 2. Editing an existing file in dynamically listed `src/pkg` MUST select `test_list_pkg.py`
    //    AND invalidate its CAS key!
    let mut edited = base.clone();
    edited.insert("src/pkg/alpha.py", b"A = 99\n".to_vec());
    let plan_edit = plan_python_tests(
        Some(&base),
        &edited,
        Some(&dyn_idx),
        &PlanOptions::default(),
    );
    assert_eq!(
        plan_edit.selected_files,
        vec!["tests/test_list_pkg.py".to_owned()]
    );
    let env = BTreeMap::new();
    let k_base: BTreeMap<String, _> = g_base
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    let g_edit = DependencyGraph::build(&edited, Some(&dyn_idx), GraphConfig::default());
    let k_edit: BTreeMap<String, _> = g_edit
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    assert_ne!(
        k_base["tests/test_list_pkg.py::test_list"].cache_key,
        k_edit["tests/test_list_pkg.py::test_list"].cache_key
    );

    // 3. Direct file addition/deletion in dynamically listed `tests/` selects `test_list_tests.py`,
    //    while transitive asset edits (`README.md` -> `test_readme.py`) still do NOT leak into it!
    let imp_readme = g_base.compute_impact_with_symbols(
        &[ChangedFileSpec::all("README.md")],
        ConfidenceTier::StrictImpacted,
    );
    let readme_sel: Vec<&str> = imp_readme
        .impacted
        .iter()
        .map(|i| i.test_file.as_str())
        .collect();
    assert_eq!(readme_sel, vec!["tests/test_readme.py"]);
}

#[test]
fn streamed_oversized_asset_hash_invalidates_static_tia_and_cas_without_ram_blob() {
    use pyrn_core::TreeSource;

    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"big-asset\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert_streamed_hash(
        "tests/fixtures/expected.json",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
    );
    base.insert(
        "tests/test_big.py",
        b"def test_big():\n    assert open('tests/fixtures/expected.json').read()\n".to_vec(),
    );
    base.insert(
        "tests/test_other.py",
        b"def test_other(): assert True\n".to_vec(),
    );

    assert!(base.contains("tests/fixtures/expected.json"));
    assert!(base.get("tests/fixtures/expected.json").is_none());

    let mut edited = base.clone();
    edited.insert_streamed_hash(
        "tests/fixtures/expected.json",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
    );

    let plan = plan_python_tests(Some(&base), &edited, None, &PlanOptions::default());
    assert_eq!(plan.impact.effective_tier, ConfidenceTier::StrictImpacted);
    assert_eq!(plan.selected_files, vec!["tests/test_big.py".to_owned()]);

    let env = BTreeMap::new();
    let g_base = DependencyGraph::build(&base, None, GraphConfig::default());
    let g_edit = DependencyGraph::build(&edited, None, GraphConfig::default());
    let k_base: BTreeMap<String, _> = g_base
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    let k_edit: BTreeMap<String, _> = g_edit
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    assert_ne!(
        k_base["tests/test_big.py::test_big"].cache_key,
        k_edit["tests/test_big.py::test_big"].cache_key
    );
    assert_eq!(
        k_base["tests/test_other.py::test_other"].cache_key,
        k_edit["tests/test_other.py::test_other"].cache_key
    );
}

#[test]
fn indented_setup_cfg_options_trigger_global_invalidation_while_linter_only_stays_ignored() {
    let mut base = InMemoryTree::default();
    base.insert("pytest.ini", b"[pytest]\ntestpaths = tests\n".to_vec());
    let setup_cfg = "\
[metadata]
    name = demo
    version = 1.0
    description =
        line one
        line two

[flake8]
    max-line-length = 100
";
    base.insert("setup.cfg", setup_cfg.as_bytes().to_vec());
    base.insert("tests/test_a.py", b"def test_a(): assert True\n".to_vec());

    // 1. Editing an indented option under `[metadata]` MUST trigger global invalidation!
    let mut edit_meta = base.clone();
    edit_meta.insert(
        "setup.cfg",
        setup_cfg
            .replace("version = 1.0", "version = 2.0")
            .into_bytes(),
    );
    let plan_meta = plan_python_tests(Some(&base), &edit_meta, None, &PlanOptions::default());
    assert_eq!(
        plan_meta.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "editing indented [metadata] version in setup.cfg must trigger FullVerified"
    );
    assert_eq!(plan_meta.selected_files, vec!["tests/test_a.py".to_owned()]);

    // 2. Editing an indented continuation under `[metadata]` MUST also trigger global invalidation!
    let mut edit_cont = base.clone();
    edit_cont.insert(
        "setup.cfg",
        setup_cfg
            .replace("line two", "line two changed")
            .into_bytes(),
    );
    let plan_cont = plan_python_tests(Some(&base), &edit_cont, None, &PlanOptions::default());
    assert_eq!(
        plan_cont.impact.effective_tier,
        ConfidenceTier::FullVerified
    );

    // 3. Editing ONLY indented `[flake8]` option in inactive `setup.cfg` stays 0-impact!
    let mut edit_flake = base.clone();
    edit_flake.insert(
        "setup.cfg",
        setup_cfg
            .replace("max-line-length = 100", "max-line-length = 120")
            .into_bytes(),
    );
    let plan_flake = plan_python_tests(Some(&base), &edit_flake, None, &PlanOptions::default());
    assert_eq!(
        plan_flake.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert!(plan_flake.selected_files.is_empty());

    // 4. Malformed line in `setup.cfg` fails closed to `FullVerified`!
    let mut edit_weird = base.clone();
    edit_weird.insert(
        "setup.cfg",
        format!("{setup_cfg}\n[options]\n    flag_without_delimiter\n").into_bytes(),
    );
    let plan_weird = plan_python_tests(Some(&base), &edit_weird, None, &PlanOptions::default());
    assert_eq!(
        plan_weird.impact.effective_tier,
        ConfidenceTier::FullVerified
    );
}

#[test]
fn ambiguous_asset_basename_retains_all_ancestor_and_suffix_matches_for_tia_and_cas() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"multi-cfg\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert(
        ".pyrn.toml",
        b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    // Same basename at multiple ancestor levels (plus an extensionless root/ancestor file)
    base.insert("config.json", b"{\"scope\": \"root\"}\n".to_vec());
    base.insert("tests/config.json", b"{\"scope\": \"tests\"}\n".to_vec());
    base.insert("tests/sub/config.json", b"{\"scope\": \"sub\"}\n".to_vec());
    base.insert("VERSION", b"1.0.0\n".to_vec());
    base.insert("tests/sub/VERSION", b"0.0.1\n".to_vec());
    base.insert(
        "tests/sub/test_config.py",
        br#"
from pathlib import Path

def test_parent_config():
    cfg = (Path(__file__).parents[1] / "config.json").read_text()
    ver = (Path(__file__).parents[2] / "VERSION").read_text()
    assert cfg and ver
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_unrelated.py",
        b"def test_u(): assert True\n".to_vec(),
    );

    let env = BTreeMap::new();
    let g_base = DependencyGraph::build(&base, None, GraphConfig::default());
    let k_base: BTreeMap<String, _> = g_base
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();

    // Editing `tests/config.json` (when closer `tests/sub/config.json` AND root `config.json`
    // also exist!) MUST still select `tests/sub/test_config.py` under `mapped_only` AND
    // invalidate its CAS cache key!
    for target in ["tests/config.json", "config.json", "VERSION"] {
        let mut edited = base.clone();
        edited.insert(target, b"{\"changed\": true}\n".to_vec());
        let plan = plan_python_tests(Some(&base), &edited, None, &PlanOptions::default());
        assert_eq!(
            plan.selected_files,
            vec!["tests/sub/test_config.py".to_owned()],
            "editing {target} must still select tests/sub/test_config.py under mapped_only"
        );

        let g_edit = DependencyGraph::build(&edited, None, GraphConfig::default());
        let k_edit: BTreeMap<String, _> = g_edit
            .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .map(|r| (r.nodeid.clone(), r))
            .collect();
        assert_ne!(
            k_base["tests/sub/test_config.py::test_parent_config"].cache_key,
            k_edit["tests/sub/test_config.py::test_parent_config"].cache_key,
            "editing {target} must invalidate CAS cache key for tests/sub/test_config.py"
        );
    }
}

#[test]
fn combined_unaliased_and_aliased_import_preserves_both_bindings_for_tia_and_cas() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"dual-alias\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("src/app/__init__.py", b"".to_vec());
    base.insert(
        "src/app/base.py",
        b"def value(): return 1\ndef unused(): return 0\n".to_vec(),
    );
    // Same statement imports `value` both unaliased AND as `alias`!
    base.insert(
        "src/app/reexport.py",
        b"from app.base import value, value as alias\n".to_vec(),
    );
    base.insert(
        "tests/test_orig.py",
        b"from app.reexport import value\ndef test_o(): assert value() == 1\n".to_vec(),
    );
    base.insert(
        "tests/test_alias.py",
        b"from app.reexport import alias\ndef test_a(): assert alias() == 1\n".to_vec(),
    );
    base.insert(
        "tests/test_unrelated.py",
        b"def test_u(): assert True\n".to_vec(),
    );

    let env = BTreeMap::new();
    let g_base = DependencyGraph::build(&base, None, GraphConfig::default());
    let k_base: BTreeMap<String, _> = g_base
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();

    // Editing `app.base.value` MUST select BOTH `test_orig.py` and `test_alias.py` AND
    // invalidate BOTH CAS keys!
    let mut edit_val = base.clone();
    edit_val.insert(
        "src/app/base.py",
        b"def value(): return 2\ndef unused(): return 0\n".to_vec(),
    );
    let plan = plan_python_tests(Some(&base), &edit_val, None, &PlanOptions::default());
    assert_eq!(plan.impact.effective_tier, ConfidenceTier::StrictImpacted);
    assert_eq!(
        plan.selected_files,
        vec![
            "tests/test_alias.py".to_owned(),
            "tests/test_orig.py".to_owned(),
        ],
        "editing value must impact both unaliased and aliased consumers"
    );

    let g_edit = DependencyGraph::build(&edit_val, None, GraphConfig::default());
    let k_edit: BTreeMap<String, _> = g_edit
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    assert_ne!(
        k_base["tests/test_orig.py::test_o"].cache_key,
        k_edit["tests/test_orig.py::test_o"].cache_key,
        "editing value must invalidate unaliased consumer CAS key"
    );
    assert_ne!(
        k_base["tests/test_alias.py::test_a"].cache_key,
        k_edit["tests/test_alias.py::test_a"].cache_key,
        "editing value must invalidate aliased consumer CAS key"
    );
}

#[test]
fn linter_only_config_edit_retains_explicit_asset_dependents_without_global_fallback() {
    let mut base = InMemoryTree::default();
    let pyproject = "\
[project]
name = \"lint-dep\"

[tool.pytest.ini_options]
testpaths = [\"tests\"]

[tool.ruff]
line-length = 100
";
    let setup_cfg = "\
[flake8]
max-line-length = 100
";
    base.insert("pyproject.toml", pyproject.as_bytes().to_vec());
    base.insert("setup.cfg", setup_cfg.as_bytes().to_vec());
    base.insert(
        "tests/test_lint_pyproject.py",
        b"def test_ruff_cfg():\n    assert 'line-length = 100' in open('pyproject.toml').read()\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_lint_setup_cfg.py",
        b"def test_flake_cfg():\n    assert 'max-line-length' in open('setup.cfg').read()\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_dynamic_cfg.py",
        b"def test_dyn():\n    assert True\n".to_vec(),
    );
    base.insert(
        "tests/test_unrelated.py",
        b"def test_u():\n    assert 1 + 1 == 2\n".to_vec(),
    );

    let trace = DynamicTraceFile {
        schema_version: 1,
        python_version: "3.12".to_owned(),
        monitoring_backend: "pep669".to_owned(),
        total_wall_ms: 2.0,
        tests: vec![DynamicTestTrace {
            nodeid: "tests/test_dynamic_cfg.py::test_dyn".to_owned(),
            file_path: "tests/test_dynamic_cfg.py".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 1.0,
            read_assets: vec!["pyproject.toml".to_owned()],
            ..DynamicTestTrace::default()
        }],
        ..Default::default()
    };
    let dyn_idx = DynamicTraceIndex::from_trace_file(trace);

    // 1. Editing `[tool.ruff]` in `pyproject.toml`: selects BOTH static & dynamic readers of
    //    `pyproject.toml`, does NOT select unrelated tests, and does NOT trigger `FullVerified`!
    let mut edit_ruff = base.clone();
    edit_ruff.insert(
        "pyproject.toml",
        pyproject
            .replace("line-length = 100", "line-length = 120")
            .into_bytes(),
    );
    let plan_ruff = plan_python_tests(
        Some(&base),
        &edit_ruff,
        Some(&dyn_idx),
        &PlanOptions::default(),
    );
    assert_eq!(
        plan_ruff.impact.effective_tier,
        ConfidenceTier::StrictImpacted,
        "ruff-only pyproject.toml edit must not trigger FullVerified: {:?}",
        plan_ruff.impact.full_fallback_reasons
    );
    assert_eq!(
        plan_ruff.selected_files,
        vec![
            "tests/test_dynamic_cfg.py".to_owned(),
            "tests/test_lint_pyproject.py".to_owned(),
        ],
        "explicit static and dynamic readers of pyproject.toml must still be selected"
    );

    // 2. Editing `[flake8]` in inactive `setup.cfg`: selects ONLY the test reading `setup.cfg`!
    let mut edit_flake = base.clone();
    edit_flake.insert(
        "setup.cfg",
        setup_cfg
            .replace("max-line-length = 100", "max-line-length = 120")
            .into_bytes(),
    );
    let plan_flake = plan_python_tests(Some(&base), &edit_flake, None, &PlanOptions::default());
    assert_eq!(
        plan_flake.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        plan_flake.selected_files,
        vec!["tests/test_lint_setup_cfg.py".to_owned()]
    );
}

#[test]
fn deleted_django_models_file_retains_synthetic_db_test_dependents() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"dj-del\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("shop/__init__.py", b"".to_vec());
    // Sole `models.py` in the repository!
    base.insert("shop/models.py", b"class Order:\n    pass\n".to_vec());
    // Test uses `@pytest.mark.django_db` + `apps.get_model("shop", "Order")` with NO static import!
    base.insert(
        "tests/test_db_dynamic.py",
        br#"
import pytest
from django.apps import apps

@pytest.mark.django_db
def test_order_model():
    assert apps.get_model("shop", "Order") is not None
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_pure_unit.py",
        b"def test_math(): assert 1 + 1 == 2\n".to_vec(),
    );

    let mut cand = base.clone();
    cand.remove("shop/models.py");

    let plan = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
    assert_eq!(plan.impact.effective_tier, ConfidenceTier::StrictImpacted);
    assert_eq!(
        plan.selected_files,
        vec!["tests/test_db_dynamic.py".to_owned()],
        "deleting sole shop/models.py must still select @pytest.mark.django_db tests"
    );
}

#[test]
fn cp1252_decodes_distinctly_from_latin1_and_fails_closed_on_undefined_bytes() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"cp1252-demo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("src/pkg/__init__.py", b"".to_vec());
    // Raw byte 0x80: U+0080 under latin-1 vs U+20AC (EURO SIGN) under cp1252!
    base.insert(
        "src/pkg/currency.py",
        b"# -*- coding: latin-1 -*-\nSYMBOL = '\x80'\n".to_vec(),
    );
    base.insert(
        "tests/test_currency.py",
        b"from pkg.currency import SYMBOL\ndef test_sym(): assert SYMBOL\n".to_vec(),
    );
    base.insert(
        "tests/test_other.py",
        b"def test_other(): assert True\n".to_vec(),
    );

    let mut cp1252_tree = base.clone();
    cp1252_tree.insert(
        "src/pkg/currency.py",
        b"# -*- coding: cp1252 -*-\nSYMBOL = '\x80'\n".to_vec(),
    );

    // Changing only the coding cookie from `latin-1` to `cp1252` changes the decoded string value
    // of `SYMBOL` and MUST trigger TIA selection AND invalidate the CAS key!
    let plan = plan_python_tests(Some(&base), &cp1252_tree, None, &PlanOptions::default());
    assert_eq!(plan.impact.effective_tier, ConfidenceTier::StrictImpacted);
    assert_eq!(
        plan.selected_files,
        vec!["tests/test_currency.py".to_owned()],
        "changing coding cookie latin-1 -> cp1252 on 0x80 must invalidate SYMBOL in TIA"
    );

    let env = BTreeMap::new();
    let g_latin1 = DependencyGraph::build(&base, None, GraphConfig::default());
    let g_cp1252 = DependencyGraph::build(&cp1252_tree, None, GraphConfig::default());
    assert!(!g_latin1.py_files["src/pkg/currency.py"].parse_fallback);
    assert!(!g_cp1252.py_files["src/pkg/currency.py"].parse_fallback);
    let k_latin1: BTreeMap<String, _> = g_latin1
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    let k_cp1252: BTreeMap<String, _> = g_cp1252
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    assert_ne!(
        k_latin1["tests/test_currency.py::test_sym"].cache_key,
        k_cp1252["tests/test_currency.py::test_sym"].cache_key,
        "changing coding cookie latin-1 -> cp1252 on 0x80 must invalidate CAS cache key"
    );

    // Undefined cp1252 byte 0x81 MUST fail closed to `parse_fallback = true`!
    let mut undef_tree = base.clone();
    undef_tree.insert(
        "src/pkg/currency.py",
        b"# -*- coding: windows-1252 -*-\nSYMBOL = '\x81'\n".to_vec(),
    );
    let g_undef = DependencyGraph::build(&undef_tree, None, GraphConfig::default());
    assert!(
        g_undef.py_files["src/pkg/currency.py"].parse_fallback,
        "undefined cp1252 byte 0x81 must fail closed to parse_fallback"
    );
}

#[test]
fn literal_path_helper_reads_match_inline_selection_and_cache_keys() {
    for body in [
        r#"    assert (Path("docs") / "guide.md").read_text() == "start"
    assert (Path("docs") / "logo.svg").read_bytes()"#,
        r#"    def root():
        return Path("docs")
    assert (root() / "guide.md").read_text() == "start"
    assert (root() / "logo.svg").read_bytes()"#,
        r#"    def root() -> Path:
        return Path("docs")
    assert (root() / "guide.md").read_text(encoding="utf-8") == "start"
    assert (root() / "logo.svg").read_bytes()"#,
    ] {
        let mut base = InMemoryTree::default();
        base.insert(
            ".pyrn.toml",
            b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
        );
        let test = "tests/test_assets.py";
        base.insert(
            test,
            format!("from pathlib import Path\n\ndef test_docs():\n{body}\n").into_bytes(),
        );
        for path in [
            "docs/guide.md",
            "docs/logo.svg",
            "docs/other.md",
            "archive/guide.md",
        ] {
            base.insert(path, b"start".to_vec());
        }
        let graph = DependencyGraph::build(&base, None, GraphConfig::default());
        assert_eq!(
            graph.py_files[test].asset_path_refs,
            ["docs/guide.md", "docs/logo.svg"],
            "{body}"
        );
        let key = |g: &DependencyGraph| {
            let keys = g.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted);
            assert_eq!(keys.len(), 1);
            keys[0].cache_key.clone()
        };
        let before = key(&graph);
        for (path, affected) in [
            ("docs/guide.md", true),
            ("docs/logo.svg", true),
            ("docs/other.md", false),
            ("archive/guide.md", false),
        ] {
            let mut edited = base.clone();
            edited.insert(path, b"changed".to_vec());
            let plan = plan_python_tests(Some(&base), &edited, None, &PlanOptions::default());
            assert_eq!(!plan.selected_files.is_empty(), affected, "{body}, {path}");
            let after = DependencyGraph::build(&edited, None, GraphConfig::default());
            assert_eq!(before != key(&after), affected, "{body}, {path}");
        }
        let mut removed = base.clone();
        removed.remove("docs/guide.md");
        let deleted = plan_python_tests(Some(&base), &removed, None, &PlanOptions::default());
        assert_eq!(deleted.selected_files, [test]);
    }
}

#[test]
fn literal_path_helper_preserves_unproven_and_independent_directory_reads() {
    let source = r#"from pathlib import Path

def test_docs():
    def root():
        return Path("docs")
    assert (root() / "guide.md").read_text()
"#;
    let cases = [
        format!("{source}    assert list(root().iterdir())\n"),
        format!("{source}    inspect(root())\n"),
        format!("{source}    return root\n"),
        format!("{source}    root = other\n"),
        source.replace("\"guide.md\"", "filename"),
        source.replace("\"guide.md\"", "\"../guide.md\""),
        source.replace("def root():", "@wrap\n    def root():"),
        source.replace("def test_docs():", "Path = custom\n\ndef test_docs():"),
        format!("{source}\ndef listing():\n    return list(Path('docs').iterdir())\n"),
        source.replace("def test_docs():", "files = list(Path('docs').iterdir())\n\ndef test_docs():"),
        "from pathlib import Path\ndef root():\n    return Path('docs')\ndef test_docs():\n    assert (root() / 'guide.md').read_text()\n    return root\n".to_owned(),
    ];
    for module in cases {
        let mut tree = InMemoryTree::default();
        tree.insert("tests/test_assets.py", module.as_bytes().to_vec());
        tree.insert("docs/other.md", b"other".to_vec());
        let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
        let parsed = &graph.py_files["tests/test_assets.py"];
        assert!(!parsed.parse_fallback, "{module}");
        assert!(
            parsed.asset_path_refs.iter().any(|s| s == "docs"),
            "{module}"
        );
        let impact = graph.compute_impact_with_symbols(
            &[ChangedFileSpec::all("docs/other.md")],
            ConfidenceTier::StrictImpacted,
        );
        assert!(
            impact
                .impacted
                .iter()
                .any(|f| f.test_file == "tests/test_assets.py"),
            "{module}"
        );
    }
}

#[test]
fn literal_path_helper_reuse_tracks_only_the_read_files_for_all_change_kinds() {
    let test = "tests/test_assets.py";
    let mut base = InMemoryTree::default();
    base.insert(
        test,
        br#"from pathlib import Path

def docs_dir() -> Path:
    return Path("docs")

def test_intro() -> None:
    assert (docs_dir() / "intro.md").read_text(encoding="utf-8") == "Hello"
    assert (docs_dir() / "docs" / "intro.md").read_bytes()

def test_image():
    assert (docs_dir() / "logo.svg").read_bytes()
    assert (docs_dir() / "nested/graphic.svg").read_bytes()
"#
        .to_vec(),
    );
    let paths = [
        ("docs/intro.md", true),
        ("docs/docs/intro.md", true),
        ("docs/logo.svg", true),
        ("docs/nested/graphic.svg", true),
        ("docs/nested/other.svg", false),
        ("docs/other.md", false),
        ("docs/docs/other.md", false),
        ("archive/intro.md", false),
    ];
    for (path, _) in paths {
        base.insert(path, b"Hello".to_vec());
    }
    let keys = |tree: &InMemoryTree| {
        let graph = DependencyGraph::build(tree, None, GraphConfig::default());
        assert_eq!(
            graph.py_files[test].asset_path_refs,
            [
                "docs/docs/intro.md",
                "docs/intro.md",
                "docs/logo.svg",
                "docs/nested/graphic.svg"
            ]
        );
        let keys = graph.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted);
        assert_eq!(keys.len(), 2);
        keys.into_iter()
            .map(|row| (row.nodeid, row.cache_key))
            .collect::<BTreeMap<_, _>>()
    };
    let before = keys(&base);
    for (path, affected) in paths {
        let mut edited = base.clone();
        edited.insert(path, b"updated".to_vec());
        let mut missing = base.clone();
        missing.remove(path);
        for (from, to, change) in [
            (&base, &edited, "edit"),
            (&base, &missing, "delete"),
            (&missing, &base, "add"),
        ] {
            let plan = plan_python_tests(Some(from), to, None, &PlanOptions::default());
            assert_eq!(
                plan.impact.effective_tier,
                ConfidenceTier::StrictImpacted,
                "{change} {path}"
            );
            assert_eq!(
                plan.selected_files.iter().any(|p| p == test),
                affected,
                "{change} {path}"
            );
        }
        assert_eq!(before != keys(&edited), affected, "edit {path}");
        assert_eq!(before != keys(&missing), affected, "remove/restore {path}");
    }
}

#[test]
fn literal_path_helper_keeps_broad_plan_and_keys_when_the_directory_can_escape() {
    let test = "tests/test_assets.py";
    let source = r#"from pathlib import Path
def docs_dir():
    return Path("docs")
def test_docs():
    assert (docs_dir() / "guide.md").read_text()
"#;
    let check = |module: &str, other: Option<(&str, &str)>| {
        let mut base = InMemoryTree::default();
        base.insert(test, module.as_bytes().to_vec());
        if let Some((file, body)) = other {
            base.insert(file, body.as_bytes().to_vec());
        }
        base.insert("docs/guide.md", b"Hello".to_vec());
        base.insert("docs/other.md", b"other".to_vec());
        let key = |tree: &InMemoryTree| {
            let graph = DependencyGraph::build(tree, None, GraphConfig::default());
            assert!(
                graph.py_files[test]
                    .asset_path_refs
                    .iter()
                    .any(|s| s == "docs"),
                "{module} {other:?}"
            );
            graph
                .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
                .into_iter()
                .find(|row| row.file_path == test)
                .unwrap()
                .cache_key
        };
        let mut edited = base.clone();
        edited.insert("docs/other.md", b"updated".to_vec());
        assert_ne!(key(&base), key(&edited), "{module} {other:?}");
        let plan = plan_python_tests(Some(&base), &edited, None, &PlanOptions::default());
        assert!(
            plan.selected_files.iter().any(|file| file == test),
            "{module} {other:?}"
        );
    };
    for extra in [
        "    assert list(docs_dir().iterdir())",
        "    assert list(docs_dir().glob('*.md'))",
        "    (docs_dir() / 'other.md').write_text('value')",
        "    assert (docs_dir() / name).read_text()",
        "    assert (docs_dir() / '..' / 'other.md').read_text()",
        "    assert (docs_dir() / 'nested/../other.md').read_text()",
        "    assert list(Path('docs').iterdir())",
        "    return docs_dir()",
        "alias = docs_dir",
        "docs_dir = lambda: Path('elsewhere')",
    ] {
        check(&format!("{source}{extra}\n"), None);
    }
    for other in [
        (
            "helper.py",
            "from tests.test_assets import docs_dir as root\n",
        ),
        ("helper.py", "from tests import test_assets\n"),
        ("pytest.ini", "[pytest]\naddopts = -p outside_hook\n"),
        (
            "helper.py",
            "import tests\nfiles = tests.test_assets.docs_dir().iterdir()\n",
        ),
        (
            "tests/conftest.py",
            "import pytest\n@pytest.fixture(autouse=True)\ndef files(request):\n    return list(request.module.docs_dir().iterdir())\n",
        ),
        ("tests/other.py", "import test_assets as suite\n"),
        (
            "tests/conftest.py",
            "pytest_plugins = ['external_plugin']\n",
        ),
        (
            "helper.py",
            "import importlib\nimportlib.import_module(name)\n",
        ),
        ("helper.py", "def broken(: pass\n"),
        ("pathlib.py", "class Path: pass\n"),
    ] {
        check(source, Some(other));
    }
    let mut tree = InMemoryTree::default();
    tree.insert(test, source.as_bytes().to_vec());
    tree.insert("docs/other.md", b"other".to_vec());
    let mut traces = DynamicTraceIndex::default();
    traces
        .by_test_file
        .entry("tests/test_observer.py".to_owned())
        .or_default()
        .executed_py_files
        .insert(test.to_owned());
    let graph = DependencyGraph::build(&tree, Some(&traces), GraphConfig::default());
    assert!(
        graph.py_files[test]
            .asset_path_refs
            .iter()
            .any(|s| s == "docs")
    );
}

#[test]
fn parent_dotdot_path_div_chains_resolve_and_invalidate_tia_and_cas() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"dotdot-assets\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert(
        ".pyrn.toml",
        b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    base.insert("VERSION", b"1.0.0\n".to_vec());
    base.insert("tests/fixtures/expected.yaml", b"status: ok\n".to_vec());
    base.insert(
        "tests/unit/test_yaml.py",
        br#"
from pathlib import Path

def test_expected():
    data = (Path(__file__).parent / ".." / "fixtures" / "expected.yaml").read_text()
    ver = (Path(__file__).parent / ".." / ".." / "VERSION").read_text()
    assert data and ver
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_unrelated.py",
        b"def test_u(): assert True\n".to_vec(),
    );

    let env = BTreeMap::new();
    let g_base = DependencyGraph::build(&base, None, GraphConfig::default());
    let k_base: BTreeMap<String, _> = g_base
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();

    // 1. Editing `tests/fixtures/expected.yaml` or root `VERSION` selects `tests/unit/test_yaml.py`
    //    even under `mapped_only` AND invalidates its CAS cache key!
    for target in ["tests/fixtures/expected.yaml", "VERSION"] {
        let mut edited = base.clone();
        edited.insert(target, b"changed\n".to_vec());
        let plan = plan_python_tests(Some(&base), &edited, None, &PlanOptions::default());
        assert_eq!(
            plan.selected_files,
            vec!["tests/unit/test_yaml.py".to_owned()],
            "editing {target} must select tests/unit/test_yaml.py via `..` path normalization"
        );
        let g_edit = DependencyGraph::build(&edited, None, GraphConfig::default());
        let k_edit: BTreeMap<String, _> = g_edit
            .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .map(|r| (r.nodeid.clone(), r))
            .collect();
        assert_ne!(
            k_base["tests/unit/test_yaml.py::test_expected"].cache_key,
            k_edit["tests/unit/test_yaml.py::test_expected"].cache_key,
            "editing {target} must invalidate CAS cache key"
        );
    }

    // 2. Deleting `tests/fixtures/expected.yaml` ALSO selects `tests/unit/test_yaml.py`!
    let mut deleted = base.clone();
    deleted.remove("tests/fixtures/expected.yaml");
    let plan_del = plan_python_tests(Some(&base), &deleted, None, &PlanOptions::default());
    assert_eq!(
        plan_del.selected_files,
        vec!["tests/unit/test_yaml.py".to_owned()],
        "deleting tests/fixtures/expected.yaml must select tests/unit/test_yaml.py"
    );
}

#[test]
fn deleting_submodule_retains_wildcard_import_dependents() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"star-del\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("src/pkg/__init__.py", b"__all__ = ['sub']\n".to_vec());
    base.insert("src/pkg/sub.py", b"VALUE = 1\n".to_vec());
    base.insert(
        "tests/test_star.py",
        b"from pkg import *\ndef test_s(): assert sub.VALUE == 1\n".to_vec(),
    );
    base.insert(
        "tests/test_unrelated.py",
        b"def test_u(): assert True\n".to_vec(),
    );

    let mut cand = base.clone();
    cand.remove("src/pkg/sub.py");

    let plan = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
    assert_eq!(plan.impact.effective_tier, ConfidenceTier::StrictImpacted);
    assert_eq!(
        plan.selected_files,
        vec!["tests/test_star.py".to_owned()],
        "deleting pkg/sub.py must select tests using `from pkg import *`"
    );
}

#[test]
fn type_checking_guard_requires_verified_typing_provenance() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"tc-prov\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("src/app/__init__.py", b"".to_vec());
    base.insert("src/app/impl_rebound.py", b"VAL = 1\n".to_vec());
    base.insert("src/app/impl_shadow.py", b"VAL = 2\n".to_vec());
    base.insert("src/app/impl_attr.py", b"VAL = 3\n".to_vec());
    base.insert("src/app/impl_cond.py", b"VAL = 4\n".to_vec());
    base.insert("src/app/types_a.py", b"class A: pass\n".to_vec());
    base.insert("src/app/types_b.py", b"class B: pass\n".to_vec());
    base.insert("src/app/types_c.py", b"class C: pass\n".to_vec());

    // 1. Rebound `TYPE_CHECKING = True` -> MUST traverse `if TYPE_CHECKING:` as runtime!
    base.insert(
        "tests/test_rebound.py",
        b"TYPE_CHECKING = True\nif TYPE_CHECKING:\n    from app.impl_rebound import VAL\ndef test_r(): assert VAL == 1\n".to_vec(),
    );
    // 2. Imported then shadowed `TYPE_CHECKING = True` -> MUST traverse as runtime!
    base.insert(
        "tests/test_shadow.py",
        b"from typing import TYPE_CHECKING\nTYPE_CHECKING = True\nif TYPE_CHECKING:\n    from app.impl_shadow import VAL\ndef test_s(): assert VAL == 2\n".to_vec(),
    );
    // 3. Custom object attribute `if custom_obj.TYPE_CHECKING:` -> MUST traverse as runtime!
    base.insert(
        "tests/test_custom_attr.py",
        b"class Obj:\n    TYPE_CHECKING = True\ncustom_obj = Obj()\nif custom_obj.TYPE_CHECKING:\n    from app.impl_attr import VAL\ndef test_a(): assert VAL == 3\n".to_vec(),
    );
    // 4. Conditional rebinding inside nested `if`: MUST traverse as runtime!
    base.insert(
        "tests/test_cond_rebind.py",
        b"from typing import TYPE_CHECKING\nif True:\n    TYPE_CHECKING = True\nif TYPE_CHECKING:\n    from app.impl_cond import VAL\ndef test_c(): assert VAL == 4\n".to_vec(),
    );
    // 5. Verified `typing` / `typing_extensions` imports -> MUST stay excluded (0-impact)!
    base.insert(
        "tests/test_verified_tc.py",
        br#"
import typing as t
from typing import TYPE_CHECKING
from typing_extensions import TYPE_CHECKING as TC

if TYPE_CHECKING:
    from app.types_a import A
if t.TYPE_CHECKING:
    from app.types_b import B
if TC:
    from app.types_c import C

def test_ok():
    assert True
"#
        .to_vec(),
    );

    let g = DependencyGraph::build(&base, None, GraphConfig::default());

    for (changed, expected_tf) in [
        ("src/app/impl_rebound.py", "tests/test_rebound.py"),
        ("src/app/impl_shadow.py", "tests/test_shadow.py"),
        ("src/app/impl_attr.py", "tests/test_custom_attr.py"),
        ("src/app/impl_cond.py", "tests/test_cond_rebind.py"),
    ] {
        let imp = g.compute_impact_with_symbols(
            &[ChangedFileSpec::all(changed)],
            ConfidenceTier::StrictImpacted,
        );
        assert_eq!(imp.effective_tier, ConfidenceTier::StrictImpacted);
        let sel: Vec<&str> = imp.impacted.iter().map(|i| i.test_file.as_str()).collect();
        assert_eq!(
            sel,
            vec![expected_tf],
            "unverified/rebound TYPE_CHECKING guard must retain runtime dep on {changed}"
        );
    }

    for types_mod in [
        "src/app/types_a.py",
        "src/app/types_b.py",
        "src/app/types_c.py",
    ] {
        let imp = g.compute_impact_with_symbols(
            &[ChangedFileSpec::all(types_mod)],
            ConfidenceTier::StrictImpacted,
        );
        assert_eq!(
            imp.effective_tier,
            ConfidenceTier::StrictImpacted,
            "verified TYPE_CHECKING-only module {types_mod} must not trigger FullVerified: {:?}",
            imp.full_fallback_reasons
        );
        assert!(
            imp.impacted.is_empty(),
            "verified TYPE_CHECKING-only module {types_mod} should have 0 runtime impact"
        );
    }
}

#[test]
fn eager_annotation_and_default_side_effects_invalidate_module_preamble_for_tia_and_cas() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"eager-ann\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("src/app/__init__.py", b"".to_vec());
    let mod_src = "\
SEEN = []

def register(tag):
    SEEN.append(tag)
    return int

flag: register(\"old\") = 1

def annotated_fn(x: register(\"fn_old\")):
    return x

def other():
    return SEEN
";
    base.insert("src/app/eager.py", mod_src.as_bytes().to_vec());
    // Deferred annotations (`from __future__ import annotations`): `flag`'s annotation is NOT
    // evaluated at import time, so editing it stays symbol-pruned for `other()` importers!
    let deferred_src = "\
from __future__ import annotations

def register(tag):
    return int

flag: register(\"old\") = 1

def other():
    return 42
";
    base.insert("src/app/deferred.py", deferred_src.as_bytes().to_vec());
    base.insert(
        "tests/test_eager.py",
        b"from app.eager import other\ndef test_e(): assert other()\n".to_vec(),
    );
    base.insert(
        "tests/test_deferred.py",
        b"from app.deferred import other\ndef test_d(): assert other() == 42\n".to_vec(),
    );
    base.insert(
        "tests/test_unrelated.py",
        b"def test_u(): assert True\n".to_vec(),
    );

    let env = BTreeMap::new();
    let g_base = DependencyGraph::build(&base, None, GraphConfig::default());
    let k_base: BTreeMap<String, _> = g_base
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();

    // 1. Mutate eager module-level AnnAssign annotation `flag: register("old")` -> `"new"`
    let mut edit_ann = base.clone();
    edit_ann.insert(
        "src/app/eager.py",
        mod_src
            .replace("register(\"old\")", "register(\"new\")")
            .into_bytes(),
    );
    let plan_ann = plan_python_tests(Some(&base), &edit_ann, None, &PlanOptions::default());
    assert_eq!(
        plan_ann.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        plan_ann.selected_files,
        vec!["tests/test_eager.py".to_owned()],
        "editing eager AnnAssign annotation without future annotations must impact importers"
    );
    let g_ann = DependencyGraph::build(&edit_ann, None, GraphConfig::default());
    let k_ann: BTreeMap<String, _> = g_ann
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    assert_ne!(
        k_base["tests/test_eager.py::test_e"].cache_key,
        k_ann["tests/test_eager.py::test_e"].cache_key
    );

    // 2. Mutate eager function parameter annotation `register("fn_old")` -> `"fn_new"`
    let mut edit_fn_ann = base.clone();
    edit_fn_ann.insert(
        "src/app/eager.py",
        mod_src
            .replace("register(\"fn_old\")", "register(\"fn_new\")")
            .into_bytes(),
    );
    let plan_fn_ann = plan_python_tests(Some(&base), &edit_fn_ann, None, &PlanOptions::default());
    assert_eq!(
        plan_fn_ann.selected_files,
        vec!["tests/test_eager.py".to_owned()],
        "editing eager function annotation without future annotations must impact importers"
    );

    // 3. With `from __future__ import annotations`, editing `flag`'s annotation stays pruned!
    let mut edit_def = base.clone();
    edit_def.insert(
        "src/app/deferred.py",
        deferred_src
            .replace("register(\"old\")", "register(\"new\")")
            .into_bytes(),
    );
    let plan_def = plan_python_tests(Some(&base), &edit_def, None, &PlanOptions::default());
    assert_eq!(
        plan_def.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert!(
        plan_def.selected_files.is_empty(),
        "with future annotations, editing unused flag annotation should stay pruned: {:?}",
        plan_def.selected_files
    );
}

#[test]
fn deleting_unimported_source_module_fails_closed_and_selects_dynamic_importers() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"dyn-del\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("plugin_1.py", b"VALUE = 1\n".to_vec());
    base.insert(
        "src/cli.py",
        b"import importlib\ndef load(name):\n    return importlib.import_module(name)\n".to_vec(),
    );
    base.insert(
        "tests/test_dyn.py",
        b"import importlib\ndef test_load():\n    mod = importlib.import_module(f'plugin_{1}')\n    assert mod.VALUE == 1\n".to_vec(),
    );
    base.insert(
        "tests/test_plain.py",
        b"def test_ok(): assert True\n".to_vec(),
    );
    base.insert(
        "tests/test_unused.py",
        b"def test_unused(): assert True\n".to_vec(),
    );

    // 1. Deleting `plugin_1.py` when `tests/test_dyn.py` calls `import_module(f"plugin_{1}")`
    //    MUST fail closed (`FullVerified`) under `unknown_path_policy=full` and include `tests/test_dyn.py`.
    let mut cand = base.clone();
    cand.remove("plugin_1.py");
    let plan = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
    assert_eq!(
        plan.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "deleting unmapped non-test source module plugin_1.py must fail closed under policy=full"
    );
    assert!(
        plan.selected_files
            .contains(&"tests/test_dyn.py".to_owned()),
        "deleting dynamically imported plugin_1.py must select tests/test_dyn.py, got {:?}",
        plan.selected_files
    );

    // 2. Even under `unknown_path_policy=mapped_only`, deleting non-test `plugin_1.py` still
    //    selects tests performing unresolvable dynamic imports (`tests/test_dyn.py`).
    let mut base_mo = base.clone();
    base_mo.insert(
        ".pyrn.toml",
        b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    let mut cand_mo = base_mo.clone();
    cand_mo.remove("plugin_1.py");
    let plan_mo = plan_python_tests(Some(&base_mo), &cand_mo, None, &PlanOptions::default());
    assert_eq!(
        plan_mo.selected_files,
        vec!["tests/test_dyn.py".to_owned()],
        "mapped_only must still select dynamic-import test on deleted non-test module"
    );

    // 3. Deleting a TEST file (`tests/test_plugin.py`) when a remaining test performs an
    //    unresolvable dynamic import (`importlib.import_module(f"tests.test_{name}")`) MUST
    //    fail closed (`FullVerified`) under `full` and select that dynamic-importer test under
    //    `mapped_only`!
    let mut dyn_test_base = InMemoryTree::default();
    dyn_test_base.insert(
        "pyproject.toml",
        b"[project]\nname = \"dyn-test-del\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    dyn_test_base.insert(
        "tests/test_plugin.py",
        b"PLUGIN_FLAG = True\ndef test_p(): assert PLUGIN_FLAG\n".to_vec(),
    );
    dyn_test_base.insert(
        "tests/test_loader.py",
        b"import importlib\ndef test_load():\n    name = 'plugin'\n    assert importlib.import_module(f'tests.test_{name}').PLUGIN_FLAG\n".to_vec(),
    );
    dyn_test_base.insert(
        "tests/test_plain.py",
        b"def test_ok(): assert True\n".to_vec(),
    );
    let mut dyn_test_cand = dyn_test_base.clone();
    dyn_test_cand.remove("tests/test_plugin.py");
    let plan_dyn_test_full = plan_python_tests(
        Some(&dyn_test_base),
        &dyn_test_cand,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        plan_dyn_test_full.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "deleting test file when dynamic importer reaches tests must fail closed under policy=full"
    );
    assert!(
        plan_dyn_test_full
            .selected_files
            .contains(&"tests/test_loader.py".to_owned()),
        "FullVerified fallback must include tests/test_loader.py, got {:?}",
        plan_dyn_test_full.selected_files
    );

    let mut dyn_test_mo_base = dyn_test_base.clone();
    dyn_test_mo_base.insert(
        ".pyrn.toml",
        b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    let mut dyn_test_mo_cand = dyn_test_mo_base.clone();
    dyn_test_mo_cand.remove("tests/test_plugin.py");
    let plan_dyn_test_mo = plan_python_tests(
        Some(&dyn_test_mo_base),
        &dyn_test_mo_cand,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        plan_dyn_test_mo.selected_files,
        vec!["tests/test_loader.py".to_owned()],
        "mapped_only must select dynamic-import test on deleted test file"
    );

    // 4. When dynamic importers do NOT reach any test (e.g. only an unreachable script `src/cli.py`),
    //    deleting an unimported TEST file (`tests/test_unused.py`) stays 0-impact!
    let mut clean_base = base.clone();
    clean_base.remove("tests/test_dyn.py");
    let mut clean_cand = clean_base.clone();
    clean_cand.remove("tests/test_unused.py");
    let plan_del_test = plan_python_tests(
        Some(&clean_base),
        &clean_cand,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        plan_del_test.impact.effective_tier,
        ConfidenceTier::StrictImpacted,
        "deleting unimported test file with no test-reachable dynamic importers must stay StrictImpacted: {:?}",
        plan_del_test.impact.full_fallback_reasons
    );
    assert!(
        plan_del_test.selected_files.is_empty(),
        "deleting unimported test file with no test-reachable dynamic importers must select 0 tests, got {:?}",
        plan_del_test.selected_files
    );

    // 5. Deleting an unreferenced non-test source module in a repo WITHOUT visible `importlib`
    //    calls still fails closed (`FullVerified`) under `unknown_path_policy=full`.
    let mut plain_base = InMemoryTree::default();
    plain_base.insert(
        "pyproject.toml",
        b"[project]\nname = \"orphan-del\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    plain_base.insert("orphan.py", b"X = 1\n".to_vec());
    plain_base.insert(
        "tests/test_plain.py",
        b"def test_ok(): assert True\n".to_vec(),
    );
    let mut plain_cand = plain_base.clone();
    plain_cand.remove("orphan.py");
    let plan_orphan = plan_python_tests(
        Some(&plain_base),
        &plain_cand,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        plan_orphan.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "deleting unreferenced non-test source module must fail closed under policy=full"
    );
    assert_eq!(
        plan_orphan.selected_files,
        vec!["tests/test_plain.py".to_owned()]
    );

    // 6. Deleting `plugins/plugin.py` when BOTH a static importer (`tests/test_static.py`) AND
    //    an unresolved dynamic importer (`tests/test_dyn.py` calling `import_module(f"plugins.{name}")`)
    //    exist MUST select BOTH `tests/test_static.py` AND `tests/test_dyn.py`!
    let mut mixed_base = InMemoryTree::default();
    mixed_base.insert(
        "pyproject.toml",
        b"[project]\nname = \"mixed-del\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    mixed_base.insert("plugins/__init__.py", b"".to_vec());
    mixed_base.insert("plugins/plugin.py", b"VALUE = 1\n".to_vec());
    mixed_base.insert(
        "tests/test_static.py",
        b"from plugins.plugin import VALUE\ndef test_s(): assert VALUE == 1\n".to_vec(),
    );
    mixed_base.insert(
        "tests/test_dyn.py",
        b"import importlib\ndef test_d():\n    name = 'plugin'\n    assert importlib.import_module(f'plugins.{name}').VALUE == 1\n".to_vec(),
    );
    mixed_base.insert(
        "tests/test_plain.py",
        b"def test_ok(): assert True\n".to_vec(),
    );
    let mut mixed_cand = mixed_base.clone();
    mixed_cand.remove("plugins/plugin.py");
    let plan_mixed = plan_python_tests(
        Some(&mixed_base),
        &mixed_cand,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        plan_mixed.selected_files,
        vec![
            "tests/test_dyn.py".to_owned(),
            "tests/test_static.py".to_owned(),
        ],
        "deleting statically+dynamically imported plugins/plugin.py must select BOTH tests"
    );
}

#[test]
fn setup_cfg_section_rename_case_change_triggers_global_invalidation() {
    let mut base = InMemoryTree::default();
    base.insert("pytest.ini", b"[pytest]\ntestpaths = tests\n".to_vec());
    base.insert(
        "setup.cfg",
        b"[options]\nzip_safe = False\n[flake8]\nmax-line-length = 100\n".to_vec(),
    );
    base.insert("tests/test_a.py", b"def test_a(): assert True\n".to_vec());

    // 1. Renaming `[options]` -> `[OPTIONS]` changes the case-sensitive ConfigParser section name
    //    and MUST trigger global invalidation (`FullVerified`)!
    let mut edit_case = base.clone();
    edit_case.insert(
        "setup.cfg",
        b"[OPTIONS]\nzip_safe = False\n[flake8]\nmax-line-length = 100\n".to_vec(),
    );
    let plan_case = plan_python_tests(Some(&base), &edit_case, None, &PlanOptions::default());
    assert_eq!(
        plan_case.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "case-only section header rename [options] -> [OPTIONS] must trigger FullVerified"
    );
    assert_eq!(plan_case.selected_files, vec!["tests/test_a.py".to_owned()]);

    // 2. Uppercase `[FLAKE8]` is NOT matched as lowercase `[flake8]` and fails closed (`FullVerified`).
    let mut edit_upper_linter = base.clone();
    edit_upper_linter.insert(
        "setup.cfg",
        b"[options]\nzip_safe = False\n[FLAKE8]\nmax-line-length = 120\n".to_vec(),
    );
    let plan_upper = plan_python_tests(
        Some(&base),
        &edit_upper_linter,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        plan_upper.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "uppercase [FLAKE8] must not be treated as lowercase linter section [flake8]"
    );

    // 3. Whitespace inside section brackets (`[options]` -> `[ options ]`) changes the raw
    //    ConfigParser section name and MUST trigger global invalidation (`FullVerified`).
    let mut edit_ws = base.clone();
    edit_ws.insert(
        "setup.cfg",
        b"[ options ]\nzip_safe = False\n[flake8]\nmax-line-length = 100\n".to_vec(),
    );
    let plan_ws = plan_python_tests(Some(&base), &edit_ws, None, &PlanOptions::default());
    assert_eq!(
        plan_ws.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "whitespace inside section header [options] -> [ options ] must trigger FullVerified"
    );
    assert_eq!(plan_ws.selected_files, vec!["tests/test_a.py".to_owned()]);

    // 4. Whitespace inside linter section header (`[ flake8 ]`) fails closed (`FullVerified`).
    let mut edit_ws_linter = base.clone();
    edit_ws_linter.insert(
        "setup.cfg",
        b"[options]\nzip_safe = False\n[ flake8 ]\nmax-line-length = 120\n".to_vec(),
    );
    let plan_ws_linter =
        plan_python_tests(Some(&base), &edit_ws_linter, None, &PlanOptions::default());
    assert_eq!(
        plan_ws_linter.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "whitespace inside linter section header [ flake8 ] must not match [flake8]"
    );

    // 5. Removing an embedded blank line inside a multiline INI value (`first\n\n    second` ->
    //    `first\n    second`) changes the ConfigParser value and MUST trigger `FullVerified`.
    let mut blank_base = InMemoryTree::default();
    blank_base.insert("pytest.ini", b"[pytest]\ntestpaths = tests\n".to_vec());
    blank_base.insert(
        "setup.cfg",
        b"[metadata]\nlong_description = first\n\n    second\n\n[flake8]\nmax-line-length = 100\n"
            .to_vec(),
    );
    blank_base.insert("tests/test_a.py", b"def test_a(): assert True\n".to_vec());
    let mut blank_removed = blank_base.clone();
    blank_removed.insert(
        "setup.cfg",
        b"[metadata]\nlong_description = first\n    second\n\n[flake8]\nmax-line-length = 100\n"
            .to_vec(),
    );
    let plan_blank = plan_python_tests(
        Some(&blank_base),
        &blank_removed,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        plan_blank.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "removing embedded blank line in multiline setup.cfg value must trigger FullVerified"
    );
    assert_eq!(
        plan_blank.selected_files,
        vec!["tests/test_a.py".to_owned()]
    );

    // Editing only `[flake8]` (or removing `[flake8]` along with section-separator blank line)
    // while keeping `[metadata]` multiline value intact still stays 0-impact!
    let mut blank_flake_only = blank_base.clone();
    blank_flake_only.insert(
        "setup.cfg",
        b"[metadata]\nlong_description = first\n\n    second\n".to_vec(),
    );
    let plan_blank_flake = plan_python_tests(
        Some(&blank_base),
        &blank_flake_only,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        plan_blank_flake.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert!(plan_blank_flake.selected_files.is_empty());

    // 6. Editing exact lowercase `[flake8]` still stays 0-impact.
    let mut edit_flake = base.clone();
    edit_flake.insert(
        "setup.cfg",
        b"[options]\nzip_safe = False\n[flake8]\nmax-line-length = 120\n".to_vec(),
    );
    let plan_flake = plan_python_tests(Some(&base), &edit_flake, None, &PlanOptions::default());
    assert_eq!(
        plan_flake.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert!(plan_flake.selected_files.is_empty());
}

#[test]
fn type_checking_only_target_fails_closed_when_dynamic_importer_reaches_tests() {
    // 1. Direct dynamic importer in test file: `plugin_a` imported under verified `if TYPE_CHECKING:`
    //    AND loaded at runtime via `importlib.import_module(f"plugin_{'a'}")`.
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"tc-dyn\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("plugin_a.py", b"VALUE = 1\n".to_vec());
    base.insert(
        "tests/test_dyn.py",
        br#"
from typing import TYPE_CHECKING
import importlib

if TYPE_CHECKING:
    import plugin_a

def test_load():
    mod = importlib.import_module(f"plugin_{'a'}")
    assert mod.VALUE == 1
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_plain.py",
        b"def test_ok(): assert True\n".to_vec(),
    );

    let mut edit = base.clone();
    edit.insert("plugin_a.py", b"VALUE = 2\n".to_vec());

    // Under `unknown_path_policy=full`: MUST NOT exempt `plugin_a.py` -> fails closed (`FullVerified`)!
    let plan_full = plan_python_tests(Some(&base), &edit, None, &PlanOptions::default());
    assert_eq!(
        plan_full.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "editing TYPE_CHECKING-imported module with test-reachable dynamic importer must fail closed"
    );
    assert!(
        plan_full
            .selected_files
            .contains(&"tests/test_dyn.py".to_owned()),
        "FullVerified fallback must include tests/test_dyn.py, got {:?}",
        plan_full.selected_files
    );

    // Under `unknown_path_policy=mapped_only`: still selects `tests/test_dyn.py` (not `test_plain.py`).
    let mut base_mo = base.clone();
    base_mo.insert(
        ".pyrn.toml",
        b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    let mut edit_mo = base_mo.clone();
    edit_mo.insert("plugin_a.py", b"VALUE = 2\n".to_vec());
    let plan_mo = plan_python_tests(Some(&base_mo), &edit_mo, None, &PlanOptions::default());
    assert_eq!(
        plan_mo.selected_files,
        vec!["tests/test_dyn.py".to_owned()],
        "mapped_only must still select dynamic-import test when TYPE_CHECKING target changes"
    );

    // 2. Transitive dynamic importer in source module imported by a separate test file:
    let mut trans_base = InMemoryTree::default();
    trans_base.insert(
        "pyproject.toml",
        b"[project]\nname = \"tc-trans\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    trans_base.insert("plugin_a.py", b"VALUE = 1\n".to_vec());
    trans_base.insert(
        "loader.py",
        b"import importlib\ndef load(name):\n    return importlib.import_module(name)\n".to_vec(),
    );
    trans_base.insert(
        "tests/test_typed.py",
        b"from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import plugin_a\ndef test_t(): assert True\n".to_vec(),
    );
    trans_base.insert(
        "tests/test_loader.py",
        b"from loader import load\ndef test_l():\n    assert load('plugin_' + 'a').VALUE == 1\n"
            .to_vec(),
    );
    let mut trans_edit = trans_base.clone();
    trans_edit.insert("plugin_a.py", b"VALUE = 99\n".to_vec());
    let plan_trans = plan_python_tests(
        Some(&trans_base),
        &trans_edit,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        plan_trans.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "transitive test-reachable dynamic importer must prevent TYPE_CHECKING exemption"
    );

    // 3. Unreachable non-test script calling `importlib.import_module(name)` does NOT block
    //    `TYPE_CHECKING`-only exemption when no test can reach that script!
    let mut safe_base = InMemoryTree::default();
    safe_base.insert(
        "pyproject.toml",
        b"[project]\nname = \"tc-safe\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    safe_base.insert("types_only.py", b"class UserProto:\n    id: int\n".to_vec());
    safe_base.insert(
        "scripts/cli_tool.py",
        b"import importlib\ndef run(name):\n    return importlib.import_module(name)\n".to_vec(),
    );
    safe_base.insert(
        "tests/test_typed.py",
        b"from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from types_only import UserProto\ndef test_t(): assert True\n".to_vec(),
    );
    let mut safe_edit = safe_base.clone();
    safe_edit.insert(
        "types_only.py",
        b"class UserProto:\n    id: int\n    email: str\n".to_vec(),
    );
    let plan_safe = plan_python_tests(Some(&safe_base), &safe_edit, None, &PlanOptions::default());
    assert_eq!(
        plan_safe.impact.effective_tier,
        ConfidenceTier::StrictImpacted,
        "unreachable script dynamic importer must not cause false FullVerified: {:?}",
        plan_safe.impact.full_fallback_reasons
    );
    assert!(
        plan_safe.selected_files.is_empty(),
        "TYPE_CHECKING-only module edit with no test-reachable dynamic importers stays 0-impact"
    );
}

#[test]
fn graph_config_from_project_preserves_explicit_discovery_overrides_against_root_pytest_ini() {
    // 1. Root `pytest.ini` specifies non-default `testpaths`, `python_files`, and `norecursedirs`,
    //    while an explicit `-c custom.ini` config resolves to default `python_files` (`test_*.py`)
    //    and `testpaths = ["tests"]`. `GraphConfig::from_project` must NOT let `DependencyGraph::build`
    //    clobber those resolved discovery fields with root `pytest.ini`!
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pytest.ini",
        b"[pytest]\ntestpaths = other_tests\npython_files = check_*.py\nnorecursedirs = tests\n"
            .to_vec(),
    );
    tree.insert(
        "other_tests/check_other.py",
        b"def test_other(): assert False\n".to_vec(),
    );
    tree.insert(
        "tests/test_custom.py",
        b"def test_custom(): assert True\n".to_vec(),
    );

    let explicit_cfg = PyrnConfig {
        testpaths: vec!["tests".to_owned()],
        ..PyrnConfig::default()
    };
    let graph = DependencyGraph::build(&tree, None, GraphConfig::from_project(explicit_cfg));
    assert!(
        graph.tests_by_file.contains_key("tests/test_custom.py"),
        "GraphConfig::from_project must keep explicit default python_files/testpaths/norecursedirs: {:?}",
        graph.tests_by_file.keys().collect::<Vec<_>>()
    );
    assert!(
        !graph
            .tests_by_file
            .contains_key("other_tests/check_other.py"),
        "root pytest.ini testpaths must not leak into explicit GraphConfig::from_project"
    );

    // 2. Policy authority in `plan_python_tests`: an untrusted candidate PR editing `pytest.ini`
    //    cannot overwrite `base_tree`'s authoritative `python_files`/`testpaths`/`norecursedirs`!
    let mut base = InMemoryTree::default();
    base.insert(
        "tests/test_guard.py",
        b"def test_guard(): assert True\n".to_vec(),
    );
    let mut cand = base.clone();
    cand.insert(
        "pytest.ini",
        b"[pytest]\ntestpaths = nonexistent\npython_files = never_*.py\nnorecursedirs = tests\n"
            .to_vec(),
    );
    let plan = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
    assert_eq!(plan.impact.effective_tier, ConfidenceTier::FullVerified);
    assert_eq!(
        plan.selected_files,
        vec!["tests/test_guard.py".to_owned()],
        "candidate pytest.ini must not suppress base_tree's authoritative tests"
    );
}

#[test]
fn runtime_initialized_module_attrs_resolve_via_resolve_name_and_bare_dotted_strings() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"resolve-name-demo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert(
        ".pyrn.toml",
        b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    base.insert(
        "webapp.py",
        b"def make_app(ver):\n    return {'version': ver}\n\napp = make_app('v1')\n".to_vec(),
    );
    base.insert(
        "tests/test_resolve_name.py",
        b"import pkgutil\ndef test_rn():\n    assert pkgutil.resolve_name('webapp.app')['version'] == 'v1'\n".to_vec(),
    );
    base.insert(
        "tests/test_resolve_colon.py",
        b"import pkgutil\ndef test_rc():\n    assert pkgutil.resolve_name('webapp:app')['version'] == 'v1'\n".to_vec(),
    );
    base.insert(
        "tests/test_bare_ref.py",
        b"TARGET = 'webapp.app'\ndef test_bare():\n    assert TARGET\n".to_vec(),
    );
    base.insert(
        "tests/test_unrelated_string.py",
        b"def test_u():\n    assert 'webapp.nonexistent' != ''\n".to_vec(),
    );

    let env = BTreeMap::new();
    let g_base = DependencyGraph::build(&base, None, GraphConfig::default());
    let k_base: BTreeMap<String, _> = g_base
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();

    // Edit ONLY the runtime-initialized preamble assignment `app = make_app('v2')`!
    let mut edit = base.clone();
    edit.insert(
        "webapp.py",
        b"def make_app(ver):\n    return {'version': ver}\n\napp = make_app('v2')\n".to_vec(),
    );

    let plan = plan_python_tests(Some(&base), &edit, None, &PlanOptions::default());
    assert_eq!(plan.impact.effective_tier, ConfidenceTier::StrictImpacted);
    assert_eq!(
        plan.selected_files,
        vec![
            "tests/test_bare_ref.py".to_owned(),
            "tests/test_resolve_colon.py".to_owned(),
            "tests/test_resolve_name.py".to_owned(),
        ],
        "editing runtime-initialized webapp.app must select resolve_name and bare dotted-string tests under mapped_only without coupling webapp.nonexistent"
    );

    let g_edit = DependencyGraph::build(&edit, None, GraphConfig::default());
    let k_edit: BTreeMap<String, _> = g_edit
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    for nid in [
        "tests/test_resolve_name.py::test_rn",
        "tests/test_resolve_colon.py::test_rc",
        "tests/test_bare_ref.py::test_bare",
    ] {
        assert_ne!(
            k_base[nid].cache_key, k_edit[nid].cache_key,
            "editing webapp.app initialization must invalidate CAS key for {nid}"
        );
    }
    assert_eq!(
        k_base["tests/test_unrelated_string.py::test_u"].cache_key,
        k_edit["tests/test_unrelated_string.py::test_u"].cache_key,
        "webapp.nonexistent must remain uncoupled"
    );
}

#[test]
fn pytest_plugins_and_reexported_conftest_fixtures_remain_in_scope_across_dirs() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"plugin-fx-scope\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert(
        ".pyrn.toml",
        b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    base.insert("service.py", b"def get_val():\n    return 'v1'\n".to_vec());
    base.insert("extra_dep.py", b"EXTRA = 'e1'\n".to_vec());
    base.insert("support/__init__.py", b"".to_vec());
    base.insert(
        "support/conftest.py",
        br#"
import pytest

@pytest.fixture
def svc():
    from service import get_val
    return get_val()
"#
        .to_vec(),
    );
    base.insert(
        "shared_fx.py",
        br#"
import pytest

@pytest.fixture
def shared_val():
    from extra_dep import EXTRA
    return EXTRA
"#
        .to_vec(),
    );
    base.insert(
        "conftest.py",
        b"pytest_plugins = ['support.conftest']\nfrom shared_fx import shared_val\n".to_vec(),
    );
    base.insert(
        "tests/test_use.py",
        b"def test_uses_plugin_fx(svc):\n    assert svc == 'v1'\n".to_vec(),
    );
    base.insert(
        "tests/test_reexport.py",
        b"def test_uses_reexport_fx(shared_val):\n    assert shared_val == 'e1'\n".to_vec(),
    );
    base.insert(
        "tests/test_unrelated.py",
        b"def test_plain():\n    assert True\n".to_vec(),
    );

    let env = BTreeMap::new();
    let g_base = DependencyGraph::build(&base, None, GraphConfig::default());
    let k_base: BTreeMap<String, _> = g_base
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();

    // 1. Editing `service.py` (imported locally inside `support/conftest.py`'s `svc` fixture,
    //    registered via root `conftest.py`'s `pytest_plugins = ["support.conftest"]`) MUST select
    //    `tests/test_use.py` under `mapped_only` AND invalidate its CAS cache key!
    let mut edit_svc = base.clone();
    edit_svc.insert("service.py", b"def get_val():\n    return 'v2'\n".to_vec());
    let plan_svc = plan_python_tests(Some(&base), &edit_svc, None, &PlanOptions::default());
    assert_eq!(
        plan_svc.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        plan_svc.selected_files,
        vec!["tests/test_use.py".to_owned()],
        "editing service.py used by pytest_plugins support.conftest fixture must select tests/test_use.py"
    );
    let g_svc = DependencyGraph::build(&edit_svc, None, GraphConfig::default());
    let k_svc: BTreeMap<String, _> = g_svc
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    assert_ne!(
        k_base["tests/test_use.py::test_uses_plugin_fx"].cache_key,
        k_svc["tests/test_use.py::test_uses_plugin_fx"].cache_key,
        "editing service.py must invalidate tests/test_use.py CAS key"
    );
    assert_eq!(
        k_base["tests/test_unrelated.py::test_plain"].cache_key,
        k_svc["tests/test_unrelated.py::test_plain"].cache_key,
        "unrelated test must not be invalidated under SmartFixtureScoped"
    );

    // 2. Editing `extra_dep.py` (used by re-exported `shared_val` fixture in `shared_fx.py`)
    //    MUST select `tests/test_reexport.py` AND invalidate its CAS key!
    let mut edit_extra = base.clone();
    edit_extra.insert("extra_dep.py", b"EXTRA = 'e2'\n".to_vec());
    let plan_extra = plan_python_tests(Some(&base), &edit_extra, None, &PlanOptions::default());
    assert!(
        plan_extra
            .selected_files
            .contains(&"tests/test_reexport.py".to_owned()),
        "editing extra_dep.py used by re-exported fixture must select tests/test_reexport.py, got {:?}",
        plan_extra.selected_files
    );

    // 3. Editing `support/conftest.py` itself MUST also select tests depending on root `conftest.py`!
    let mut edit_cf = base.clone();
    edit_cf.insert(
        "support/conftest.py",
        br#"
import pytest

@pytest.fixture
def svc():
    from service import get_val
    return get_val() + "!"
"#
        .to_vec(),
    );
    let plan_cf = plan_python_tests(Some(&base), &edit_cf, None, &PlanOptions::default());
    assert!(
        plan_cf
            .selected_files
            .contains(&"tests/test_use.py".to_owned()),
        "editing plugin-registered support/conftest.py must select tests/test_use.py, got {:?}",
        plan_cf.selected_files
    );
}

#[test]
fn aliased_dynamic_loaders_resolve_literals_and_guard_type_checking_exemption() {
    // Part 1: Literal calls through aliased dynamic loaders resolve directly to `models.py`
    // (removing `models.py` from `type_checking_only_files`, selecting under `mapped_only`,
    // and invalidating CAS cache keys!).
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"alias-loaders\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert(
        ".pyrn.toml",
        b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    base.insert("models.py", b"VAL = 1\n".to_vec());
    base.insert(
        "tests/test_from_alias.py",
        br#"
from typing import TYPE_CHECKING
from importlib import import_module as load

if TYPE_CHECKING:
    import models

def test_a():
    assert load('models').VAL == 1
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_mod_alias.py",
        br#"
import importlib as il

def test_b():
    assert il.import_module('models').VAL == 1
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_resolve_alias.py",
        br#"
from pkgutil import resolve_name as res

def test_c():
    assert res('models.VAL') == 1
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_assign_alias.py",
        br#"
import importlib
load = importlib.import_module

def test_d():
    assert load('models').VAL == 1
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_builtin_alias.py",
        br#"
from builtins import __import__ as imp

def test_e():
    assert imp('models').VAL == 1
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_plain.py",
        b"def test_plain():\n    assert True\n".to_vec(),
    );

    let env = BTreeMap::new();
    let g_base = DependencyGraph::build(&base, None, GraphConfig::default());
    let k_base: BTreeMap<String, _> = g_base
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();

    let mut edit = base.clone();
    edit.insert("models.py", b"VAL = 2\n".to_vec());
    let plan = plan_python_tests(Some(&base), &edit, None, &PlanOptions::default());
    assert_eq!(plan.impact.effective_tier, ConfidenceTier::StrictImpacted);
    assert_eq!(
        plan.selected_files,
        vec![
            "tests/test_assign_alias.py".to_owned(),
            "tests/test_builtin_alias.py".to_owned(),
            "tests/test_from_alias.py".to_owned(),
            "tests/test_mod_alias.py".to_owned(),
            "tests/test_resolve_alias.py".to_owned(),
        ],
        "all 5 aliased dynamic-loader literal forms must select on models.py edit under mapped_only"
    );
    let g_edit = DependencyGraph::build(&edit, None, GraphConfig::default());
    let k_edit: BTreeMap<String, _> = g_edit
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    for nid in [
        "tests/test_from_alias.py::test_a",
        "tests/test_mod_alias.py::test_b",
        "tests/test_resolve_alias.py::test_c",
        "tests/test_assign_alias.py::test_d",
        "tests/test_builtin_alias.py::test_e",
    ] {
        assert_ne!(
            k_base[nid].cache_key, k_edit[nid].cache_key,
            "editing models.py must invalidate CAS key for {nid}"
        );
    }

    // Part 2: Non-literal call through aliased loader, star-import of loader module, and
    // passing a loader callable around MUST disable `type_checking_only_files` exemption!
    let unresolvable_cases: &[(&str, &str)] = &[
        (
            "non_literal_alias",
            "from typing import TYPE_CHECKING\nfrom importlib import import_module as load\nif TYPE_CHECKING:\n    import target_mod\ndef test_x():\n    suffix = 'mod'\n    assert load(f'target_{suffix}').VAL == 1\n",
        ),
        (
            "star_import_importlib",
            "from typing import TYPE_CHECKING\nfrom importlib import *\nif TYPE_CHECKING:\n    import target_mod\ndef test_x():\n    assert import_module('target_' + 'mod').VAL == 1\n",
        ),
        (
            "passed_loader_callable",
            "from typing import TYPE_CHECKING\nfrom importlib import import_module as load\nif TYPE_CHECKING:\n    import target_mod\ndef invoke(fn, name):\n    return fn(name)\ndef test_x():\n    assert invoke(load, 'target_mod').VAL == 1\n",
        ),
    ];
    for &(label, test_src) in unresolvable_cases {
        let mut tbase = InMemoryTree::default();
        tbase.insert(
            "pyproject.toml",
            b"[project]\nname = \"alias-guard\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
                .to_vec(),
        );
        tbase.insert("target_mod.py", b"VAL = 1\n".to_vec());
        tbase.insert("tests/test_case.py", test_src.as_bytes().to_vec());
        tbase.insert(
            "tests/test_other.py",
            b"def test_o(): assert True\n".to_vec(),
        );

        let mut tedit = tbase.clone();
        tedit.insert("target_mod.py", b"VAL = 2\n".to_vec());

        // Under `full`: MUST fail closed (`FullVerified`)!
        let p_full = plan_python_tests(Some(&tbase), &tedit, None, &PlanOptions::default());
        assert_eq!(
            p_full.impact.effective_tier,
            ConfidenceTier::FullVerified,
            "{label}: must prevent TYPE_CHECKING-only exemption and fail closed under policy=full"
        );
        assert!(
            p_full
                .selected_files
                .contains(&"tests/test_case.py".to_owned())
        );

        // Under `mapped_only`: MUST still select `tests/test_case.py`!
        let mut tbase_mo = tbase.clone();
        tbase_mo.insert(
            ".pyrn.toml",
            b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
        );
        let mut tedit_mo = tbase_mo.clone();
        tedit_mo.insert("target_mod.py", b"VAL = 2\n".to_vec());
        let p_mo = plan_python_tests(Some(&tbase_mo), &tedit_mo, None, &PlanOptions::default());
        assert_eq!(
            p_mo.selected_files,
            vec!["tests/test_case.py".to_owned()],
            "{label}: mapped_only must still select dynamic-loader test"
        );
    }
}

#[test]
fn non_django_repo_helm_templates_list_reverse_and_db_fixture_do_not_trigger_django() {
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        b"[project]\nname = \"helm-app\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    tree.insert(
        ".pyrn.toml",
        b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    tree.insert(
        "charts/myservice/Chart.yaml",
        b"apiVersion: v2\nname: myservice\nversion: 0.1.0\n".to_vec(),
    );
    tree.insert(
        "charts/myservice/templates/deployment.yaml",
        b"apiVersion: apps/v1\nkind: Deployment\n".to_vec(),
    );
    tree.insert(
        "charts/myservice/templates/_helpers.tpl",
        b"{{- define \"myservice.name\" -}}myservice{{- end -}}\n".to_vec(),
    );
    tree.insert("src/app/__init__.py", b"".to_vec());
    tree.insert("src/app/models.py", b"class User:\n    pass\n".to_vec());
    tree.insert(
        "src/app/api.py",
        b"def endpoint():\n    return 1\n".to_vec(),
    );
    tree.insert(
        "src/app/api_boundary.py",
        b"def guard():\n    return True\n".to_vec(),
    );
    tree.insert("src/app/route_policy.py", b"POLICY = 'strict'\n".to_vec());
    tree.insert("src/app/conf/settings.py", b"DEBUG = False\n".to_vec());
    tree.insert(
        "tests/test_list_and_db.py",
        br#"
from unittest import TestCase

def test_reverse_list():
    items = [1, 2, 3]
    items.reverse()
    assert items == [3, 2, 1]

def test_custom_db_and_client(db, client):
    assert db is not None and client is not None

def test_local_helper_not_tainted():
    def init_local_ray():
        return 1
    assert init_local_ray() == 1

class TestPureUnit(TestCase):
    def test_math(self):
        self.assertEqual(2 + 2, 4)
"#
        .to_vec(),
    );

    let g = DependencyGraph::build(&tree, None, GraphConfig::default());
    assert!(
        !g.is_django_project,
        "non-Django repo must not set is_django_project"
    );
    assert_eq!(
        PyrnConfig::default().env_allowlist_prefixes,
        vec!["DJANGO_".to_owned()],
        "default env_allowlist_prefixes must not contain hardcoded RAY_"
    );

    let parsed = g.py_files.get("tests/test_list_and_db.py").unwrap();
    assert!(
        !parsed.uses_django_client_or_url,
        "list.reverse() must not set uses_django_client_or_url"
    );
    assert!(
        parsed
            .tests
            .iter()
            .find(|t| t.symbol_name == "test_local_helper_not_tainted")
            .unwrap()
            .taint_reasons
            .is_empty(),
        "init_local_ray must not be a hardcoded taint"
    );
    assert!(
        !parsed
            .tests
            .iter()
            .find(|t| t.symbol_name == "test_math")
            .unwrap()
            .uses_django_db,
        "from unittest import TestCase must not set uses_django_db"
    );

    // Editing Helm templates or generic models/api/conf files must NOT wire to non-Django tests.
    for path in [
        "charts/myservice/templates/deployment.yaml",
        "charts/myservice/templates/_helpers.tpl",
        "src/app/models.py",
        "src/app/api.py",
        "src/app/api_boundary.py",
        "src/app/route_policy.py",
        "src/app/conf/settings.py",
    ] {
        let mut cand = tree.clone();
        cand.insert(path, b"# edited\n".to_vec());
        let plan = plan_python_tests(Some(&tree), &cand, None, &PlanOptions::default());
        assert!(
            plan.selected_files.is_empty(),
            "non-Django repo editing {path} should select 0 tests under mapped_only, got {:?}",
            plan.selected_files
        );
    }

    // Deleting a Helm chart template must NOT report django_template_deleted.
    let mut del_cand = tree.clone();
    del_cand.remove("charts/myservice/templates/deployment.yaml");
    let del_plan = plan_python_tests(Some(&tree), &del_cand, None, &PlanOptions::default());
    assert!(
        del_plan.selected_files.is_empty(),
        "deleting Helm template in non-Django repo must not match django_template_deleted: {:?}",
        del_plan.impact.impacted
    );
}

#[test]
fn admin_user_fixture_needs_django_evidence_for_model_and_admin_dependencies() {
    let mut base = InMemoryTree::default();
    base.insert(
        ".pyrn.toml",
        b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    base.insert("app/models.py", b"VERSION = 1\n".to_vec());
    base.insert("app/admin.py", b"VERSION = 1\n".to_vec());
    base.insert(
        "tests/conftest.py",
        b"import pytest\n@pytest.fixture\ndef admin_user():\n    return {'role': 'admin'}\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_access.py",
        b"def test_access(admin_user):\n    assert admin_user\n".to_vec(),
    );
    base.insert(
        "tests/test_session.py",
        b"import pytest\n@pytest.fixture\ndef session(admin_user):\n    return admin_user\n\ndef test_session(session):\n    assert session\n".to_vec(),
    );
    let mut django = base.clone();
    django.remove("tests/conftest.py");
    django.insert(
        "pytest.ini",
        b"[pytest]\nDJANGO_SETTINGS_MODULE = app.settings\n".to_vec(),
    );

    for (tree, is_django) in [(&base, false), (&django, true)] {
        let graph = DependencyGraph::build(tree, None, GraphConfig::default());
        assert_eq!(graph.is_django_project, is_django);
        for path in ["app/models.py", "app/admin.py"] {
            let mut candidate = tree.clone();
            candidate.insert(path, b"VERSION = 2\n".to_vec());
            let plan = plan_python_tests(Some(tree), &candidate, None, &PlanOptions::default());
            let expected = if is_django {
                vec!["tests/test_access.py", "tests/test_session.py"]
            } else {
                vec![]
            };
            assert_eq!(plan.selected_files, expected, "{path}, Django={is_django}");
        }
    }
}

#[test]
fn django_monorepo_excludes_helm_templates_while_preserving_django_templates() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"dj-helm\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert(
        ".pyrn.toml",
        b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    base.insert(
        "charts/api/Chart.yaml",
        b"apiVersion: v2\nname: api\nversion: 1.0.0\n".to_vec(),
    );
    base.insert(
        "charts/api/templates/deployment.yaml",
        b"kind: Deployment\n".to_vec(),
    );
    base.insert(
        "charts/api/templates/_helpers.tpl",
        b"{{- define \"api.name\" -}}api{{- end -}}\n".to_vec(),
    );
    base.insert(
        "webapp/templates/index.html",
        b"<h1>Welcome</h1>\n".to_vec(),
    );
    // A Django app named `chart` with `.html` templates and NO Chart.yaml must still be treated as Django!
    base.insert(
        "apps/chart/templates/chart/bar.html",
        b"<svg></svg>\n".to_vec(),
    );
    base.insert(
        "tests/test_views.py",
        br#"
from django.urls import reverse

def test_home(client):
    assert reverse("home") or client is not None
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_pure_reverse.py",
        br#"
def test_sort_reverse():
    xs = [3, 1, 2]
    xs.reverse()
    assert xs == [2, 1, 3]
"#
        .to_vec(),
    );

    let g = DependencyGraph::build(&base, None, GraphConfig::default());
    assert!(
        g.is_django_project,
        "Django repo must set is_django_project"
    );

    // Real Django templates MUST still select `tests/test_views.py` and NOT `tests/test_pure_reverse.py`.
    for dj_tpl in [
        "webapp/templates/index.html",
        "apps/chart/templates/chart/bar.html",
    ] {
        let mut cand = base.clone();
        cand.insert(dj_tpl, b"<h1>Updated</h1>\n".to_vec());
        let plan = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
        assert_eq!(
            plan.selected_files,
            vec!["tests/test_views.py".to_owned()],
            "editing real Django template {dj_tpl} must select only tests/test_views.py"
        );
    }

    // Helm chart templates in the same Django monorepo must NEVER wire to Django URL/template tests!
    for helm_tpl in [
        "charts/api/templates/deployment.yaml",
        "charts/api/templates/_helpers.tpl",
    ] {
        let mut cand = base.clone();
        cand.insert(helm_tpl, b"# modified helm template\n".to_vec());
        let plan = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
        assert!(
            plan.selected_files.is_empty(),
            "editing Helm template {helm_tpl} in Django monorepo must not select Django view tests, got {:?}",
            plan.selected_files
        );

        let mut del_cand = base.clone();
        del_cand.remove(helm_tpl);
        let del_plan = plan_python_tests(Some(&base), &del_cand, None, &PlanOptions::default());
        assert!(
            del_plan.selected_files.is_empty(),
            "deleting Helm template {helm_tpl} in Django monorepo must not trigger django_template_deleted: {:?}",
            del_plan.impact.impacted
        );
    }

    // Deleting a real Django template MUST still select `tests/test_views.py`.
    let mut del_dj = base.clone();
    del_dj.remove("webapp/templates/index.html");
    let del_dj_plan = plan_python_tests(Some(&base), &del_dj, None, &PlanOptions::default());
    assert_eq!(
        del_dj_plan.selected_files,
        vec!["tests/test_views.py".to_owned()],
        "deleting real Django template must still select Django URL/template tests"
    );

    // Non-Helm `.tpl` Django templates (e.g. `webapp/templates/email.tpl`) must still be tracked!
    let mut tpl_base = base.clone();
    tpl_base.insert("webapp/templates/email.tpl", b"Hello {{ user }}\n".to_vec());
    let mut tpl_edit = tpl_base.clone();
    tpl_edit.insert("webapp/templates/email.tpl", b"Hi {{ user }}\n".to_vec());
    let tpl_plan = plan_python_tests(Some(&tpl_base), &tpl_edit, None, &PlanOptions::default());
    assert_eq!(
        tpl_plan.selected_files,
        vec!["tests/test_views.py".to_owned()],
        "Django .tpl template outside Helm context must still select Django URL/template tests"
    );

    // Re-exported Django `TestCase` (imported from a local helper module without direct django import
    // in the test file) must remain classified as a DB test in a detected Django project!
    let mut reexp_base = base.clone();
    reexp_base.insert("webapp/__init__.py", b"".to_vec());
    reexp_base.insert(
        "webapp/models.py",
        b"from django.db import models\nclass Item(models.Model):\n    pass\n".to_vec(),
    );
    reexp_base.insert(
        "tests/testing_helpers.py",
        b"from django.test import TestCase\n".to_vec(),
    );
    reexp_base.insert(
        "tests/test_reexported_tc.py",
        b"from tests.testing_helpers import TestCase\nclass ItemTests(TestCase):\n    def test_item(self):\n        self.assertTrue(True)\n".to_vec(),
    );
    let mut reexp_edit = reexp_base.clone();
    reexp_edit.insert(
        "webapp/models.py",
        b"from django.db import models\nclass Item(models.Model):\n    name = models.CharField(max_length=10)\n".to_vec(),
    );
    let reexp_plan = plan_python_tests(
        Some(&reexp_base),
        &reexp_edit,
        None,
        &PlanOptions::default(),
    );
    assert!(
        reexp_plan
            .selected_files
            .contains(&"tests/test_reexported_tc.py".to_owned()),
        "re-exported Django TestCase must remain DB-tracked on models.py edit, got {:?}",
        reexp_plan.selected_files
    );

    // Aliased Django management imports (`from django.core import management as mgmt` and
    // `from django.core.management import call_command as run_cmd`) must preserve management
    // command dependency tracking on edits and deletions!
    let mut cmd_base = base.clone();
    cmd_base.insert("webapp/__init__.py", b"".to_vec());
    cmd_base.insert(
        "webapp/management/commands/cleanup.py",
        b"def handle():\n    return 1\n".to_vec(),
    );
    cmd_base.insert(
        "tests/test_mgmt_alias.py",
        b"from django.core import management as mgmt\ndef test_c():\n    mgmt.call_command('cleanup')\n".to_vec(),
    );
    cmd_base.insert(
        "tests/test_cmd_alias.py",
        b"from django.core.management import call_command as run_cmd\ndef test_c():\n    run_cmd('cleanup')\n".to_vec(),
    );
    let mut cmd_edit = cmd_base.clone();
    cmd_edit.insert(
        "webapp/management/commands/cleanup.py",
        b"def handle():\n    return 2\n".to_vec(),
    );
    let cmd_plan = plan_python_tests(Some(&cmd_base), &cmd_edit, None, &PlanOptions::default());
    assert!(
        cmd_plan
            .selected_files
            .contains(&"tests/test_mgmt_alias.py".to_owned())
            && cmd_plan
                .selected_files
                .contains(&"tests/test_cmd_alias.py".to_owned()),
        "aliased call_command invocations must track management commands, got {:?}",
        cmd_plan.selected_files
    );

    // Re-exported bare `reverse(...)`, aliased `reverse as rev`, and namespaced helper
    // `from tests import url_helpers as routing; routing.reverse('home')` without a direct
    // `django` import in the test file must still track Django `urls.py` edits in a detected
    // Django project (while `xs.reverse()` in `test_pure_reverse.py` stays untracked).
    let mut rev_base = base.clone();
    rev_base.insert("webapp/__init__.py", b"".to_vec());
    rev_base.insert("webapp/urls.py", b"urlpatterns = []\n".to_vec());
    rev_base.insert(
        "tests/url_helpers.py",
        b"from django.urls import reverse\n".to_vec(),
    );
    rev_base.insert(
        "tests/test_reexported_reverse.py",
        b"from tests.url_helpers import reverse\ndef test_home_url():\n    assert reverse('home')\n".to_vec(),
    );
    rev_base.insert(
        "tests/test_namespaced_reverse.py",
        b"from tests import url_helpers as routing\ndef test_home_url():\n    assert routing.reverse('home')\n".to_vec(),
    );
    rev_base.insert(
        "tests/test_aliased_reverse.py",
        b"from tests.url_helpers import reverse as rev\ndef test_home_url():\n    assert rev('home')\n".to_vec(),
    );
    rev_base.insert(
        "tests/conftest.py",
        b"import django.urls\nimport pytest\n@pytest.fixture\ndef routing():\n    return django.urls\n".to_vec(),
    );
    rev_base.insert(
        "tests/test_fixture_reverse.py",
        b"def test_home_url(routing):\n    assert routing.reverse('home')\n".to_vec(),
    );
    let mut rev_edit = rev_base.clone();
    rev_edit.insert("webapp/urls.py", b"urlpatterns = ['home']\n".to_vec());
    let rev_plan = plan_python_tests(Some(&rev_base), &rev_edit, None, &PlanOptions::default());
    for expected in [
        "tests/test_reexported_reverse.py",
        "tests/test_namespaced_reverse.py",
        "tests/test_aliased_reverse.py",
        "tests/test_fixture_reverse.py",
    ] {
        assert!(
            rev_plan.selected_files.contains(&expected.to_owned()),
            "{expected} must still track urls.py in Django projects, got {:?}",
            rev_plan.selected_files
        );
    }
    assert!(
        !rev_plan
            .selected_files
            .contains(&"tests/test_pure_reverse.py".to_owned()),
        "list.reverse() must NOT track urls.py, got {:?}",
        rev_plan.selected_files
    );

    // `SimpleTestCase` subclasses that explicitly opt into database access via `databases = ...`
    // must keep synthetic Django DB/model dependencies, while plain `SimpleTestCase` without
    // `databases` (or with `databases = set()`) stays non-DB.
    let mut stc_base = base.clone();
    stc_base.insert("webapp/__init__.py", b"".to_vec());
    stc_base.insert(
        "webapp/models.py",
        b"from django.db import models\nclass Item(models.Model):\n    pass\n".to_vec(),
    );
    stc_base.insert(
        "tests/test_simple_db_set.py",
        b"from django.test import SimpleTestCase\nclass DbSimpleTests(SimpleTestCase):\n    databases = {'default'}\n    def test_db(self):\n        assert True\n".to_vec(),
    );
    stc_base.insert(
        "tests/test_simple_db_all.py",
        b"from django.test import SimpleTestCase\nclass AllDbSimpleTests(SimpleTestCase):\n    databases = '__all__'\n    def test_db(self):\n        assert True\n".to_vec(),
    );
    stc_base.insert(
        "tests/test_simple_no_db.py",
        b"from django.test import SimpleTestCase\nclass PlainSimpleTests(SimpleTestCase):\n    databases = set()\n    def test_plain(self):\n        assert True\n".to_vec(),
    );
    let mut stc_edit = stc_base.clone();
    stc_edit.insert(
        "webapp/models.py",
        b"from django.db import models\nclass Item(models.Model):\n    title = models.CharField(max_length=20)\n".to_vec(),
    );
    let stc_plan = plan_python_tests(Some(&stc_base), &stc_edit, None, &PlanOptions::default());
    assert!(
        stc_plan
            .selected_files
            .contains(&"tests/test_simple_db_set.py".to_owned())
            && stc_plan
                .selected_files
                .contains(&"tests/test_simple_db_all.py".to_owned()),
        "database-enabled SimpleTestCase subclasses must remain DB-tracked, got {:?}",
        stc_plan.selected_files
    );
    assert!(
        !stc_plan
            .selected_files
            .contains(&"tests/test_simple_no_db.py".to_owned()),
        "SimpleTestCase with empty databases=set() must not be DB-tracked, got {:?}",
        stc_plan.selected_files
    );

    // Security: under trusted `unknown_path_policy = "mapped_only"`, an untrusted candidate PR
    // that adds `webapp/Chart.yaml` beside an existing Django `webapp/templates/` directory while
    // editing `webapp/templates/index.html` must NEVER drop Django template edges!
    let mut sec_base = base.clone();
    sec_base.insert(
        ".pyrn.toml",
        b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    let mut sec_cand = sec_base.clone();
    sec_cand.insert(
        "webapp/Chart.yaml",
        b"apiVersion: v2\nname: spoof\n".to_vec(),
    );
    sec_cand.insert(
        "webapp/templates/index.html",
        b"<h1>Tampered</h1>\n".to_vec(),
    );
    let sec_plan = plan_python_tests(Some(&sec_base), &sec_cand, None, &PlanOptions::default());
    assert!(
        sec_plan
            .selected_files
            .contains(&"tests/test_views.py".to_owned()),
        "candidate-added Chart.yaml beside Django templates/ must not drop Django template edges: {:?}",
        sec_plan.selected_files
    );

    // Single-tree mode (no trusted base Helm roots): modifying/adding `webapp/Chart.yaml` in a
    // Django project must fail closed to `FullVerified` even under `mapped_only`.
    let mut single_cfg = GraphConfig::from_project(PyrnConfig::from_tree(&sec_base));
    single_cfg.unknown_path_policy = UnknownPathPolicy::MappedOnly;
    let single_graph = DependencyGraph::build(&sec_cand, None, single_cfg);
    let single_impact = single_graph.compute_impact_with_symbols(
        &[
            ChangedFileSpec::all("webapp/Chart.yaml"),
            ChangedFileSpec::all("webapp/templates/index.html"),
        ],
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(
        single_impact.effective_tier,
        ConfidenceTier::FullVerified,
        "single-tree Django plan must fail closed when a Chart.yaml marker changes"
    );

    // Security: under trusted `unknown_path_policy = "mapped_only"` in a Django repo without
    // `manage.py` or `DJANGO_SETTINGS_MODULE` in config files, removing/replacing the last
    // `django`-importing module in the candidate tree must NOT drop Django classification or
    // omit unchanged `db` tests.
    let mut asym_base = InMemoryTree::default();
    asym_base.insert(
        ".pyrn.toml",
        b"[tia]\nunknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    asym_base.insert("webapp/__init__.py", b"".to_vec());
    asym_base.insert(
        "webapp/models.py",
        b"from django.db import models\nclass Widget(models.Model):\n    pass\n".to_vec(),
    );
    asym_base.insert(
        "tests/test_db_only.py",
        b"def test_uses_db(db):\n    assert db is not None\n".to_vec(),
    );
    let mut asym_cand = asym_base.clone();
    asym_cand.insert("webapp/models.py", b"WIDGET = 1\n".to_vec());
    let asym_plan = plan_python_tests(Some(&asym_base), &asym_cand, None, &PlanOptions::default());
    assert!(
        asym_plan
            .selected_files
            .contains(&"tests/test_db_only.py".to_owned()),
        "removing the last django import in candidate must preserve base-derived Django edges: {:?}",
        asym_plan.selected_files
    );
}

#[test]
fn dynamic_import_diagnostics_exemptions_exclusions_and_safe_deletions_work() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"fanout-demo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("src/__init__.py", b"".to_vec());
    base.insert(
        "src/math_utils.py",
        b"def add(a, b):\n    return a + b\n".to_vec(),
    );
    base.insert(
        "src/str_utils.py",
        b"def shout(s):\n    return s.upper()\n".to_vec(),
    );
    base.insert(
        "tests/test_math.py",
        b"from src.math_utils import add\n\ndef test_add():\n    assert add(1, 2) == 3\n".to_vec(),
    );
    base.insert(
        "tests/test_str.py",
        b"from src.str_utils import shout\n\ndef test_shout():\n    assert shout('a') == 'A'\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_old.py",
        b"def test_old():\n    assert True\n".to_vec(),
    );

    // 1. Subprocess helpers in `tests/conftest.py` stay fail-closed by default, surface
    //    `tests/conftest.py` + `subprocess.check_output` in `dynamic_import_sources`, and stop
    //    speculative fan-out when explicitly exempted via `exempt_dynamic_imports` while still
    //    selecting all scoped tests when `tests/conftest.py` itself is edited.
    let mut sub_conftest_base = base.clone();
    sub_conftest_base.insert(
        "tests/conftest.py",
        b"import subprocess\n\ndef git_rev():\n    return subprocess.check_output(['git', 'rev-parse', 'HEAD'])\n"
            .to_vec(),
    );
    let mut sub_edit_math = sub_conftest_base.clone();
    sub_edit_math.insert(
        "src/math_utils.py",
        b"def add(a, b):\n    return a + b + 0\n".to_vec(),
    );
    let sub_default_plan = plan_python_tests(
        Some(&sub_conftest_base),
        &sub_edit_math,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        sub_default_plan.selected_files,
        vec![
            "tests/test_math.py".to_owned(),
            "tests/test_old.py".to_owned(),
            "tests/test_str.py".to_owned(),
        ],
        "subprocess conftest stays fail-closed by default"
    );
    assert_eq!(sub_default_plan.impact.dynamic_import_sources.len(), 1);
    assert_eq!(
        sub_default_plan.impact.dynamic_import_sources[0].module,
        "tests/conftest.py"
    );
    assert_eq!(
        sub_default_plan.impact.dynamic_import_sources[0].affected_test_count,
        3
    );
    assert!(
        sub_default_plan.impact.dynamic_import_sources[0]
            .reasons
            .iter()
            .any(|r| r == "subprocess.check_output"),
        "expected subprocess.check_output reason, got {:?}",
        sub_default_plan.impact.dynamic_import_sources[0].reasons
    );

    let exempt_conftest_opts = PlanOptions {
        extra_exempt_dynamic_imports: vec!["tests/conftest.py".to_owned()],
        ..PlanOptions::default()
    };
    let sub_exempt_plan = plan_python_tests(
        Some(&sub_conftest_base),
        &sub_edit_math,
        None,
        &exempt_conftest_opts,
    );
    assert_eq!(
        sub_exempt_plan.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        sub_exempt_plan.selected_files,
        vec!["tests/test_math.py".to_owned()],
        "exempting tests/conftest.py suppresses speculative fan-out"
    );
    assert!(sub_exempt_plan.impact.dynamic_import_sources.is_empty());

    let mut edit_conftest = sub_conftest_base.clone();
    edit_conftest.insert(
        "tests/conftest.py",
        b"import subprocess\n\ndef git_rev():\n    return subprocess.check_output(['git', 'rev-parse', '--short', 'HEAD'])\n"
            .to_vec(),
    );
    let direct_conftest_plan = plan_python_tests(
        Some(&sub_conftest_base),
        &edit_conftest,
        None,
        &exempt_conftest_opts,
    );
    assert_eq!(
        direct_conftest_plan.selected_files,
        vec![
            "tests/test_math.py".to_owned(),
            "tests/test_old.py".to_owned(),
            "tests/test_str.py".to_owned(),
        ],
        "direct edit to exempted conftest.py must still select all scoped tests"
    );

    // 2. Deleting an unreferenced test file (`tests/test_old.py`) with no unexempted dynamic
    //    importers must NOT fail closed to `FullVerified` and must select 0 tests.
    let mut del_old = base.clone();
    del_old.remove("tests/test_old.py");
    let plan_del_old = plan_python_tests(Some(&base), &del_old, None, &PlanOptions::default());
    assert_eq!(
        plan_del_old.impact.effective_tier,
        ConfidenceTier::StrictImpacted,
        "deleting unreferenced test file must not fail closed: {:?}",
        plan_del_old.impact.full_fallback_reasons
    );
    assert!(plan_del_old.selected_files.is_empty());

    // 3. Real dynamic importer (`src/plugins.py` calling `importlib.import_module(name)`) names
    //    the offending module & reason in `dynamic_import_sources` and per-test reasons, AND
    //    can be exempted via config or `PlanOptions::extra_exempt_dynamic_imports`!
    let mut dyn_base = base.clone();
    dyn_base.insert(
        "src/plugins.py",
        b"import importlib\n\ndef load_plugin(name):\n    return importlib.import_module(name)\n"
            .to_vec(),
    );
    dyn_base.insert(
        "tests/test_plugins.py",
        b"from src.plugins import load_plugin\n\ndef test_load():\n    assert callable(load_plugin)\n"
            .to_vec(),
    );
    let mut dyn_edit_math = dyn_base.clone();
    dyn_edit_math.insert(
        "src/math_utils.py",
        b"def add(a, b):\n    return a + b + 0\n".to_vec(),
    );
    let dyn_plan = plan_python_tests(
        Some(&dyn_base),
        &dyn_edit_math,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        dyn_plan.selected_files,
        vec![
            "tests/test_math.py".to_owned(),
            "tests/test_plugins.py".to_owned(),
        ]
    );
    assert_eq!(dyn_plan.impact.dynamic_import_sources.len(), 1);
    assert_eq!(
        dyn_plan.impact.dynamic_import_sources[0].module,
        "src/plugins.py"
    );
    assert_eq!(
        dyn_plan.impact.dynamic_import_sources[0].affected_test_count,
        1
    );
    assert!(
        dyn_plan.impact.dynamic_import_sources[0]
            .reasons
            .iter()
            .any(|r| r.contains("import_module")),
        "expected import_module reason, got {:?}",
        dyn_plan.impact.dynamic_import_sources[0].reasons
    );
    let plug_impact = dyn_plan
        .impact
        .impacted
        .iter()
        .find(|i| i.test_file == "tests/test_plugins.py")
        .expect("test_plugins.py impacted");
    assert!(
        plug_impact
            .reasons
            .iter()
            .any(|r| r == "dynamic_import_suspect:src/math_utils.py via src/plugins.py"),
        "expected importer module in dynamic_import_suspect reason, got {:?}",
        plug_impact.reasons
    );

    // Exempting `src/plugins.py` via PlanOptions (by path OR dotted module name) stops
    // speculative fan-out while preserving direct static edges when `src/plugins.py` itself changes!
    for exempt_val in ["src/plugins.py", "src.plugins"] {
        let exempt_plan = plan_python_tests(
            Some(&dyn_base),
            &dyn_edit_math,
            None,
            &PlanOptions {
                extra_exempt_dynamic_imports: vec![exempt_val.to_owned()],
                ..PlanOptions::default()
            },
        );
        assert_eq!(
            exempt_plan.selected_files,
            vec!["tests/test_math.py".to_owned()],
            "exempt_dynamic_imports={exempt_val} must suppress speculative fan-out"
        );
        assert!(exempt_plan.impact.dynamic_import_sources.is_empty());

        // Direct edit to `src/plugins.py` MUST still select `tests/test_plugins.py`!
        let mut edit_plugins = dyn_base.clone();
        edit_plugins.insert(
            "src/plugins.py",
            b"import importlib\n\ndef load_plugin(name):\n    return importlib.import_module(name.strip())\n"
                .to_vec(),
        );
        let direct_plan = plan_python_tests(
            Some(&dyn_base),
            &edit_plugins,
            None,
            &PlanOptions {
                extra_exempt_dynamic_imports: vec![exempt_val.to_owned()],
                ..PlanOptions::default()
            },
        );
        assert_eq!(
            direct_plan.selected_files,
            vec!["tests/test_plugins.py".to_owned()],
            "exempting dynamic fan-out must preserve direct static imports of src/plugins.py"
        );
    }

    // 4. `tia_exclude` skips edits and deletions (and records them in `excluded_changed_files`)
    //    without failing closed, while candidate `.pyrn.toml` edits cannot weaken base policy!
    let mut excl_base = dyn_base.clone();
    excl_base.insert(
        ".pyrn.toml",
        b"[tia]\ntia_exclude = [\"deploy/**\", \"scripts/legacy.py\"]\nexempt_dynamic_imports = [\"src/plugins.py\"]\n"
            .to_vec(),
    );
    excl_base.insert("deploy/custom.cfg", b"key = 1\n".to_vec());
    excl_base.insert("scripts/legacy.py", b"OLD = 1\n".to_vec());
    let mut excl_cand = excl_base.clone();
    excl_cand.remove("deploy/custom.cfg");
    excl_cand.remove("scripts/legacy.py");
    let excl_plan = plan_python_tests(Some(&excl_base), &excl_cand, None, &PlanOptions::default());
    assert_eq!(
        excl_plan.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert!(excl_plan.selected_files.is_empty());
    assert_eq!(
        excl_plan.impact.excluded_changed_files,
        vec![
            "deploy/custom.cfg".to_owned(),
            "scripts/legacy.py".to_owned(),
        ]
    );

    // Security: untrusted candidate PR adding `tia_exclude` or `exempt_dynamic_imports` in
    // `.pyrn.toml` must NOT weaken `base_tree` policy!
    let mut sec_cand = dyn_base.clone();
    sec_cand.insert(
        ".pyrn.toml",
        b"[tia]\ntia_exclude = [\"src/**\"]\nexempt_dynamic_imports = [\"src/plugins.py\"]\n"
            .to_vec(),
    );
    sec_cand.insert(
        "src/math_utils.py",
        b"def add(a, b):\n    return a - b\n".to_vec(),
    );
    let sec_plan = plan_python_tests(Some(&dyn_base), &sec_cand, None, &PlanOptions::default());
    assert_eq!(
        sec_plan.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "candidate edit to .pyrn.toml must still trigger FullVerified"
    );
    assert!(sec_plan.impact.excluded_changed_files.is_empty());

    // 5. Unreferenced Helm chart & repo metadata deletions stay `StrictImpacted` with 0 tests,
    //    while unknown `deploy/mystery.cfg` still fails closed and referenced assets still select!
    let mut ops_base = base.clone();
    ops_base.insert(
        "charts/api/Chart.yaml",
        b"apiVersion: v2\nname: api\nversion: 1.0.0\n".to_vec(),
    );
    ops_base.insert("charts/api/values.yaml", b"replicas: 1\n".to_vec());
    ops_base.insert("charts/api/values.prod.yaml", b"replicas: 3\n".to_vec());
    ops_base.insert(
        "charts/api/templates/deployment.yaml",
        b"kind: Deployment\n".to_vec(),
    );
    ops_base.insert("charts/api/.helmignore", b"*.swp\n".to_vec());
    ops_base.insert(".github/dependabot.yml", b"version: 2\n".to_vec());
    ops_base.insert("CODEOWNERS", b"* @maintainers\n".to_vec());
    ops_base.insert("mkdocs.yml", b"site_name: demo\n".to_vec());
    ops_base.insert("deploy/mystery.cfg", b"secret_knob = 1\n".to_vec());

    // Delete entire Helm chart + dependabot + CODEOWNERS + mkdocs.yml -> 0 tests, StrictImpacted!
    let mut del_ops = ops_base.clone();
    for p in [
        "charts/api/Chart.yaml",
        "charts/api/values.yaml",
        "charts/api/values.prod.yaml",
        "charts/api/templates/deployment.yaml",
        "charts/api/.helmignore",
        ".github/dependabot.yml",
        "CODEOWNERS",
        "mkdocs.yml",
    ] {
        del_ops.remove(p);
    }
    let del_ops_plan = plan_python_tests(Some(&ops_base), &del_ops, None, &PlanOptions::default());
    assert_eq!(
        del_ops_plan.impact.effective_tier,
        ConfidenceTier::StrictImpacted,
        "deleting unreferenced Helm chart and repo metadata must not fail closed: {:?}",
        del_ops_plan.impact.full_fallback_reasons
    );
    assert!(del_ops_plan.selected_files.is_empty());

    // Deleting unknown `deploy/mystery.cfg` MUST still fail closed under default `unknown_path_policy=full`!
    let mut del_mystery = ops_base.clone();
    del_mystery.remove("deploy/mystery.cfg");
    let mystery_plan =
        plan_python_tests(Some(&ops_base), &del_mystery, None, &PlanOptions::default());
    assert_eq!(
        mystery_plan.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "deleting unknown unmapped deploy/mystery.cfg must still fail closed"
    );

    // Deleting a Helm file that IS explicitly read by a test MUST still select that test!
    let mut ref_base = ops_base.clone();
    ref_base.insert(
        "tests/test_chart.py",
        b"from pathlib import Path\ndef test_vals():\n    assert 'replicas' in Path('charts/api/values.yaml').read_text()\n"
            .to_vec(),
    );
    let mut del_ref_vals = ref_base.clone();
    del_ref_vals.remove("charts/api/values.yaml");
    let ref_plan = plan_python_tests(
        Some(&ref_base),
        &del_ref_vals,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        ref_plan.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        ref_plan.selected_files,
        vec!["tests/test_chart.py".to_owned()],
        "deleting a Helm file explicitly referenced by a test must still select that test"
    );

    // 6. Deleting an unreferenced file under `ignore` stays StrictImpacted with 0 tests, while
    //    editing an `ignore`d helper statically imported by an active test still selects that test!
    let mut ign_base = base.clone();
    ign_base.insert(".pyrn.toml", b"ignore = [\"tests/vendor\"]\n".to_vec());
    ign_base.insert(
        "tests/vendor/test_vendored.py",
        b"def test_v(): assert True\n".to_vec(),
    );
    ign_base.insert("tests/vendor/helper.py", b"VAL = 1\n".to_vec());
    ign_base.insert(
        "tests/test_uses_vendor_helper.py",
        b"from tests.vendor.helper import VAL\ndef test_h(): assert VAL == 1\n".to_vec(),
    );
    let mut del_ign = ign_base.clone();
    del_ign.remove("tests/vendor/test_vendored.py");
    let del_ign_plan = plan_python_tests(Some(&ign_base), &del_ign, None, &PlanOptions::default());
    assert_eq!(
        del_ign_plan.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert!(del_ign_plan.selected_files.is_empty());

    let mut edit_ign_helper = ign_base.clone();
    edit_ign_helper.insert("tests/vendor/helper.py", b"VAL = 2\n".to_vec());
    let edit_ign_plan = plan_python_tests(
        Some(&ign_base),
        &edit_ign_helper,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        edit_ign_plan.selected_files,
        vec!["tests/test_uses_vendor_helper.py".to_owned()]
    );

    // Security: untrusted candidate PR adding a fake `deploy/Chart.yaml` alongside editing
    // `deploy/values.yaml` (not a Helm chart in `base_tree`) MUST fail closed to `FullVerified`!
    let mut spoof_base = base.clone();
    spoof_base.insert("deploy/values.yaml", b"replicas: 1\n".to_vec());
    let mut spoof_cand = spoof_base.clone();
    spoof_cand.insert(
        "deploy/Chart.yaml",
        b"apiVersion: v2\nname: spoof\n".to_vec(),
    );
    spoof_cand.insert("deploy/values.yaml", b"replicas: 99\n".to_vec());
    let spoof_plan = plan_python_tests(
        Some(&spoof_base),
        &spoof_cand,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        spoof_plan.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "candidate-added Chart.yaml must not mark non-Helm deploy/values.yaml as safe"
    );

    // Security: `charts/templates/rules.yaml` in a repo with NO trusted Helm chart root
    // (no `Chart.yaml`) MUST fail closed to `FullVerified` rather than relying on directory names!
    let mut no_chart_base = base.clone();
    no_chart_base.insert("charts/templates/rules.yaml", b"rule: 1\n".to_vec());
    let mut no_chart_edit = no_chart_base.clone();
    no_chart_edit.insert("charts/templates/rules.yaml", b"rule: 2\n".to_vec());
    let no_chart_plan = plan_python_tests(
        Some(&no_chart_base),
        &no_chart_edit,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        no_chart_plan.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "charts/templates/rules.yaml without a trusted Chart.yaml root must fail closed"
    );

    // 7. Code files sharing metadata stems (`app/security.py`, `app/changes.py`, `app/history.py`)
    //    MUST NOT be classified as safe non-code metadata!
    for code_path in ["app/security.py", "app/changes.py", "app/history.py"] {
        let mut code_base = base.clone();
        code_base.insert(code_path, b"TOKEN = 'a'\n".to_vec());
        let mut code_edit = code_base.clone();
        code_edit.insert(code_path, b"TOKEN = 'b'\n".to_vec());
        let code_plan =
            plan_python_tests(Some(&code_base), &code_edit, None, &PlanOptions::default());
        assert_eq!(
            code_plan.impact.effective_tier,
            ConfidenceTier::FullVerified,
            "unmapped Python module {code_path} must fail closed, not be treated as safe metadata"
        );
    }

    // 8. `tia_exclude` MUST also suppress `raw_source_dependency` propagation when a test calls
    //    `open('data.json')` on an excluded file!
    let mut raw_base = InMemoryTree::default();
    raw_base.insert(
        ".pyrn.toml",
        b"[tia]\ntia_exclude = [\"data.json\"]\n".to_vec(),
    );
    raw_base.insert("data.json", b"{\"v\": 1}\n".to_vec());
    raw_base.insert(
        "tests/test_reads_data.py",
        b"def test_data():\n    assert open('data.json').read()\n".to_vec(),
    );
    let mut raw_edit = raw_base.clone();
    raw_edit.insert("data.json", b"{\"v\": 2}\n".to_vec());
    let raw_plan = plan_python_tests(Some(&raw_base), &raw_edit, None, &PlanOptions::default());
    assert_eq!(
        raw_plan.impact.excluded_changed_files,
        vec!["data.json".to_owned()]
    );
    assert!(
        raw_plan.selected_files.is_empty(),
        "tia_exclude must also suppress raw_source_dependency propagation, got {:?}",
        raw_plan.selected_files
    );

    // 9. All subprocess/exec calls (including `git bisect run`, mocked `os.environ`, and aliased
    //    `from subprocess import run`) remain fail-closed by default and surface explicit reasons
    //    in `dynamic_import_sources`.
    let mut sub_base = InMemoryTree::default();
    sub_base.insert(
        "pyproject.toml",
        b"[project]\nname = \"sub-fail-closed\"\n".to_vec(),
    );
    sub_base.insert("cli.py", b"def main():\n    return 'v1'\n".to_vec());
    sub_base.insert(
        "tests/test_cli_static.py",
        b"import cli\ndef test_static():\n    assert cli.main() == 'v1'\n".to_vec(),
    );
    sub_base.insert(
        "tests/test_git_bisect.py",
        b"import subprocess, sys\ndef test_bisect():\n    subprocess.run(['git', 'bisect', 'run', sys.executable, '-m', 'cli'], check=True)\n".to_vec(),
    );
    sub_base.insert(
        "tests/test_alias_subproc.py",
        b"from subprocess import run\nimport sys\ndef test_alias():\n    run([sys.executable, '-m', 'cli'], check=True)\n".to_vec(),
    );
    let mut sub_edit = sub_base.clone();
    sub_edit.insert("cli.py", b"def main():\n    return 'v2'\n".to_vec());
    let sub_plan = plan_python_tests(Some(&sub_base), &sub_edit, None, &PlanOptions::default());
    assert_eq!(
        sub_plan.selected_files,
        vec![
            "tests/test_alias_subproc.py".to_owned(),
            "tests/test_cli_static.py".to_owned(),
            "tests/test_git_bisect.py".to_owned(),
        ],
        "all subprocess invocations must stay fail-closed by default"
    );
    assert!(
        sub_plan
            .impact
            .dynamic_import_sources
            .iter()
            .any(|s| s.module == "tests/test_git_bisect.py"
                && s.reasons.iter().any(|r| r == "subprocess.run")),
        "expected subprocess.run reason in dynamic_import_sources: {:?}",
        sub_plan.impact.dynamic_import_sources
    );
}

#[test]
fn non_python_asset_edits_and_deletions_select_subprocess_and_parse_fallback_callers() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"asset-exec-fallback\"\n[tool.pytest.ini_options]\npythonpath = [\".\"]\ntestpaths = [\"tests\"]\n".to_vec(),
    );
    base.insert("data/expected.txt", b"42".to_vec());
    base.insert("README.md", b"version=42\n".to_vec());
    base.insert("src/__init__.py", Vec::new());
    base.insert("src/subpkg/__init__.py", Vec::new());
    base.insert(
        "src/subpkg/inner_read.py",
        b"from pathlib import Path\ndef read_val(rel: str) -> str:\n    return Path(rel).read_text().strip()\n"
            .to_vec(),
    );
    // An unsupported PEP 263 coding cookie with a non-ASCII comment byte (`iso-8859-15` `0xA4`)
    // triggers conservative `parse_fallback`, combined with PEP 701 nested quotes and a multi-line
    // parenthesized `from ... import (...)`.
    base.insert(
        "src/modern_helper.py",
        b"# -*- coding: iso-8859-15 -*-\n# \xa4\nfrom src.subpkg import (\n    inner_read,\n)\n\ndef read_expected() -> str:\n    _tag = f\"{'-'.join([\"a\", \"b\"])}\"\n    return inner_read.read_val('data' + '/' + 'expected.txt')\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_reader_ok.py",
        b"from pathlib import Path\ndef test_len():\n    assert len(Path('data/expected.txt').read_text().strip()) == 2\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_subprocess.py",
        b"import subprocess, sys\ndef test_subproc():\n    subprocess.run([sys.executable, '-c', \"assert open('data/expected.txt').read().strip() == '42'\"], check=True)\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_reader_modern.py",
        b"from src.modern_helper import read_expected\ndef test_modern():\n    assert read_expected() == '42'\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_unrelated.py",
        b"def test_pure():\n    assert 1 + 1 == 2\n".to_vec(),
    );

    let g = DependencyGraph::build(&base, None, GraphConfig::default());
    assert!(
        g.py_files["src/modern_helper.py"].parse_fallback,
        "unsupported PEP 263 iso-8859-15 header must trigger parse_fallback"
    );

    // Transitive `parse_fallback` dependency must mark `tests/test_reader_modern.py` as
    // `TaintedAlwaysRun` so stale passing CAS results can never hide asset/env changes.
    let keys: BTreeMap<String, _> = g
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    match &keys["tests/test_reader_modern.py::test_modern"].safety {
        CacheSafety::TaintedAlwaysRun { reasons } => {
            assert!(
                reasons
                    .iter()
                    .any(|r| r == "parse_fallback:src/modern_helper.py"),
                "expected parse_fallback:src/modern_helper.py taint, got {reasons:?}"
            );
        }
        other => panic!("expected TaintedAlwaysRun for test_modern, got {other:?}"),
    }

    // Multi-line parenthesized import inside `src/modern_helper.py` must be extracted by
    // `fallback_parsed` so editing `src/subpkg/inner_read.py` selects `tests/test_reader_modern.py`.
    let mut sub_edit = base.clone();
    sub_edit.insert(
        "src/subpkg/inner_read.py",
        b"from pathlib import Path\ndef read_val(rel: str) -> str:\n    return Path(rel).read_text()\n"
            .to_vec(),
    );
    let sub_plan = plan_python_tests(Some(&base), &sub_edit, None, &PlanOptions::default());
    assert_eq!(
        sub_plan.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert!(
        sub_plan
            .selected_files
            .contains(&"tests/test_reader_modern.py".to_owned()),
        "editing multi-line imported module of parse_fallback helper must select test_reader_modern.py: {:?}",
        sub_plan.selected_files
    );

    // 1. Modifying `data/expected.txt` (even when `test_reader_ok.py` sets `matched_any = true`
    //    and suppresses `FullVerified`) MUST select `test_reader_ok.py`, `test_reader_modern.py`,
    //    and `test_subprocess.py`, while skipping `test_unrelated.py`.
    let mut asset_edit = base.clone();
    asset_edit.insert("data/expected.txt", b"99".to_vec());
    let edit_plan = plan_python_tests(Some(&base), &asset_edit, None, &PlanOptions::default());
    assert_eq!(
        edit_plan.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        edit_plan.selected_files,
        vec![
            "tests/test_reader_modern.py".to_owned(),
            "tests/test_reader_ok.py".to_owned(),
            "tests/test_subprocess.py".to_owned(),
        ]
    );
    assert!(
        edit_plan
            .impact
            .dynamic_import_sources
            .iter()
            .any(|s| s.module == "src/modern_helper.py"
                && s.reasons.iter().any(|r| r == "parse_fallback")),
        "expected src/modern_helper.py in dynamic_import_sources: {:?}",
        edit_plan.impact.dynamic_import_sources
    );
    assert!(
        edit_plan
            .impact
            .dynamic_import_sources
            .iter()
            .any(|s| s.module == "tests/test_subprocess.py"),
        "expected tests/test_subprocess.py in dynamic_import_sources: {:?}",
        edit_plan.impact.dynamic_import_sources
    );

    // 2. Deleting `data/expected.txt` MUST also select all three readers under `StrictImpacted`.
    let mut asset_del = base.clone();
    asset_del.remove("data/expected.txt");
    let del_plan = plan_python_tests(Some(&base), &asset_del, None, &PlanOptions::default());
    assert_eq!(
        del_plan.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert_eq!(
        del_plan.selected_files,
        vec![
            "tests/test_reader_modern.py".to_owned(),
            "tests/test_reader_ok.py".to_owned(),
            "tests/test_subprocess.py".to_owned(),
        ]
    );

    // 3. Modifying or deleting `README.md` (which otherwise hits `is_known_unreferenced_safe_file`)
    //    MUST still select subprocess and `parse_fallback` tests rather than silently returning 0 tests.
    let mut doc_edit = base.clone();
    doc_edit.insert("README.md", b"version=99\n".to_vec());
    let doc_plan = plan_python_tests(Some(&base), &doc_edit, None, &PlanOptions::default());
    assert_eq!(
        doc_plan.selected_files,
        vec![
            "tests/test_reader_modern.py".to_owned(),
            "tests/test_subprocess.py".to_owned(),
        ]
    );

    let mut doc_del = base.clone();
    doc_del.remove("README.md");
    let doc_del_plan = plan_python_tests(Some(&base), &doc_del, None, &PlanOptions::default());
    assert_eq!(
        doc_del_plan.selected_files,
        vec![
            "tests/test_reader_modern.py".to_owned(),
            "tests/test_subprocess.py".to_owned(),
        ]
    );

    // 4. `exempt_dynamic_imports` can exempt `uses_dynamic_file_exec` (`tests/test_subprocess.py`),
    //    yet MUST NEVER suppress `parse_fallback` (`src/modern_helper.py`)!
    let exempt_opts = PlanOptions {
        extra_exempt_dynamic_imports: vec![
            "tests/test_subprocess.py".to_owned(),
            "src/modern_helper.py".to_owned(),
        ],
        ..PlanOptions::default()
    };
    let exempt_plan = plan_python_tests(Some(&base), &asset_edit, None, &exempt_opts);
    assert_eq!(
        exempt_plan.selected_files,
        vec![
            "tests/test_reader_modern.py".to_owned(),
            "tests/test_reader_ok.py".to_owned(),
        ],
        "exempt_dynamic_imports must never suppress parse_fallback safety"
    );
}

#[test]
fn fallback_parsed_extracts_multiline_imports_async_defs_classes_and_type_params() {
    use pyrn_core::config::PyrnConfig;
    use pyrn_core::parser::parse_python_file;

    let mut src = b"# -*- coding: iso-8859-15 -*-\n# \xa4\n".to_vec();
    src.extend_from_slice(
        r#"# Exercise fallback_parsed across PEP 695/696 generics and PEP 701 f-strings:
def helper_generic[T = str](val: T) -> T:
    return val

ESCAPED_UTF8 = r"\é" + "\é; import fake_utf8"; import real_after_escaped_utf8
EMBEDDED_TRIPLE = """embedded \"\"\" marker"""
EMBEDDED_TRIPLE_SINGLE = '''embedded \''' marker'''
TRAILING_ESCAPED_BACKSLASH_TRIPLE = """escaped backslash before close \\"""
PEP701_TRIPLE = f"{ """hello; import fake_pep701_triple""" }"
PEP701_NESTED = f"{ f'''{ {'k': """v"""} }''' }"
PEP701_FORMAT_FILL = f'{1:"<5}' + f"{1:>{2 + 1}}"
PEP701_MULTILINE_COMMENT = f"{
    1 +  # comment with """ unclosed triple inside replacement field
    2
}"; import real_after_pep701

"""
import fake_docstring_mod
from fake_docstring_pkg import nope
def test_fake_in_docstring():
    pass
"""

from pkg.alpha import (
    one,
    two as alias_two,  # inline comment inside parens
)
from pkg.beta import(three, four)
from ..gamma import (
    rel_a,
)
import delta.mod as d_mod, \
    epsilon.mod

LABEL = "a; import fake_in_quotes"; import real_after_semicolon

async def test_top_async():
    assert True

def test_generic[T = int](val: T):
    def test_nested_ignored():
        pass
    assert val is not None

class TestModernSuite[T = str]:
    def test_sync_method(self):
        assert True

    async def test_async_method(self):
        assert True

class BillingChecks(unittest.TestCase):
    def test_case_method(self):
        self.assertTrue(True)
"#
        .as_bytes(),
    );

    let parsed = parse_python_file(
        "pkg/sub/test_fb.py",
        &src,
        "raw-digest-placeholder",
        &PyrnConfig::default(),
    );
    assert!(
        parsed.parse_fallback,
        "PEP 696 `[T = str]` must hit fallback_parsed"
    );

    let has_from = |m: Option<&str>, lvl: usize, expected: &[&str]| {
        parsed.imports.iter().any(|imp| {
            imp.module.as_deref() == m
                && imp.level == lvl
                && expected.iter().all(|e| imp.names.iter().any(|n| n == e))
        })
    };
    assert!(
        has_from(Some("pkg.alpha"), 0, &["one", "two"]),
        "missing multi-line from pkg.alpha import: {:?}",
        parsed.imports
    );
    assert!(
        parsed
            .imports
            .iter()
            .any(|i| i.module.as_deref() == Some("pkg.alpha")
                && i.aliases
                    .get("two")
                    .is_some_and(|v| v == &vec!["alias_two".to_owned()])),
        "missing `two as alias_two` alias in fallback imports: {:?}",
        parsed.imports
    );
    assert!(
        has_from(Some("pkg.beta"), 0, &["three", "four"]),
        "missing no-space `from pkg.beta import(three, four)`: {:?}",
        parsed.imports
    );
    assert!(
        has_from(Some("gamma"), 2, &["rel_a"]),
        "missing multi-line relative import `from ..gamma import (rel_a)`: {:?}",
        parsed.imports
    );
    assert!(
        parsed.imports.iter().any(|i| i.module.is_none()
            && i.names.iter().any(|n| n == "delta.mod")
            && i.names.iter().any(|n| n == "epsilon.mod")),
        "missing backslash-continued import: {:?}",
        parsed.imports
    );
    assert!(
        parsed
            .imports
            .iter()
            .any(|i| i.module.is_none() && i.names.iter().any(|n| n == "real_after_escaped_utf8")),
        "missing import after escaped UTF-8 literal: {:?}",
        parsed.imports
    );
    assert!(
        parsed
            .imports
            .iter()
            .any(|i| i.module.is_none() && i.names.iter().any(|n| n == "real_after_pep701")),
        "missing import after PEP 701 f-strings: {:?}",
        parsed.imports
    );
    assert!(
        parsed
            .imports
            .iter()
            .any(|i| i.module.is_none() && i.names.iter().any(|n| n == "real_after_semicolon")),
        "missing semicolon-separated import: {:?}",
        parsed.imports
    );
    assert!(
        !parsed.imports.iter().any(|i| {
            i.names.iter().any(|n| {
                n.contains("fake_docstring")
                    || n.contains("fake_in_quotes")
                    || n.contains("fake_utf8")
                    || n.contains("fake_pep701_triple")
            }) || i
                .module
                .as_deref()
                .is_some_and(|m| m.contains("fake_docstring"))
        }),
        "docstring or quoted text must not leak into fallback imports: {:?}",
        parsed.imports
    );

    let nodeids: Vec<&str> = parsed.tests.iter().map(|t| t.nodeid.as_str()).collect();
    assert_eq!(
        nodeids,
        vec![
            "pkg/sub/test_fb.py::test_top_async",
            "pkg/sub/test_fb.py::test_generic",
            "pkg/sub/test_fb.py::TestModernSuite::test_sync_method",
            "pkg/sub/test_fb.py::TestModernSuite::test_async_method",
            "pkg/sub/test_fb.py::BillingChecks::test_case_method",
        ]
    );
}

#[test]
fn dependency_manifests_and_lockfiles_trigger_full_verified_while_plain_txt_docs_stay_safe() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"dep-triggers\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("requirements.txt", b"trio==0.30.0\n".to_vec());
    base.insert("requirements-dev.txt", b"pytest==8.3.0\n".to_vec());
    base.insert("requirements/base.txt", b"anyio==4.8.0\n".to_vec());
    base.insert("requirements/ci/py312.txt", b"mypy==1.15.0\n".to_vec());
    base.insert("requirements/README.md", b"# Requirements notes\n".to_vec());
    base.insert("poetry.lock", b"package = []\n".to_vec());
    base.insert("pdm.lock", b"package = []\n".to_vec());
    base.insert("Pipfile", b"[packages]\ntrio = \"*\"\n".to_vec());
    base.insert("Pipfile.lock", b"{\"_meta\": {}}\n".to_vec());
    base.insert("pylock.toml", b"lock-version = \"1.0\"\n".to_vec());
    base.insert("pylock.dev.toml", b"lock-version = \"1.0\"\n".to_vec());
    base.insert("packages/api/requirements.txt", b"httpx==0.28.0\n".to_vec());
    base.insert(
        "packages/api/requirements/test.txt",
        b"respx==0.22.0\n".to_vec(),
    );
    base.insert("docs/notes.txt", b"architecture notes\n".to_vec());
    base.insert(
        "docs/design_requirements.txt",
        b"prose specification document\n".to_vec(),
    );
    base.insert("LICENSE.txt", b"MIT License\n".to_vec());
    base.insert("notes.txt", b"scratch doc\n".to_vec());
    base.insert(
        "tests/fixtures/requirements.txt",
        b"fixture==1.0\n".to_vec(),
    );
    base.insert(
        "tests/test_alpha.py",
        b"def test_alpha():\n    assert True\n".to_vec(),
    );
    base.insert(
        "tests/test_beta.py",
        b"def test_beta():\n    assert True\n".to_vec(),
    );
    base.insert(
        "tests/test_fixture_reader.py",
        b"from pathlib import Path\ndef test_read():\n    assert 'fixture' in Path('tests/fixtures/requirements.txt').read_text()\n"
            .to_vec(),
    );

    let g = DependencyGraph::build(&base, None, GraphConfig::default());
    for indexed_trigger in [
        "requirements.txt",
        "requirements-dev.txt",
        "requirements/base.txt",
        "requirements/ci/py312.txt",
        "poetry.lock",
        "pdm.lock",
        "Pipfile",
        "Pipfile.lock",
        "pylock.toml",
        "pylock.dev.toml",
    ] {
        assert!(
            g.global_trigger_files.contains(indexed_trigger),
            "expected {indexed_trigger} in global_trigger_files"
        );
    }

    // Modifying any root dependency manifest or lockfile triggers `FullVerified` fail-closed
    // under both default `UnknownPathPolicy::Full` and `UnknownPathPolicy::MappedOnly`, and
    // cannot be suppressed by `tia_exclude`.
    let mut mapped_only_cfg = PyrnConfig {
        unknown_path_policy: UnknownPathPolicy::MappedOnly,
        tia_exclude: vec![
            "requirements*.txt".to_owned(),
            "requirements/*.txt".to_owned(),
            "poetry.lock".to_owned(),
        ],
        ..PyrnConfig::default()
    };
    mapped_only_cfg.testpaths = vec!["tests".to_owned()];
    let g_mapped = DependencyGraph::build(
        &base,
        None,
        GraphConfig {
            project: mapped_only_cfg.clone(),
            unknown_path_policy: UnknownPathPolicy::MappedOnly,
            ..GraphConfig::default()
        },
    );

    for manifest in [
        "requirements.txt",
        "requirements-dev.txt",
        "requirements_test.txt",
        "requirements.in",
        "requirements/base.txt",
        "requirements/ci/py312.txt",
        "requirements/new_extra.txt",
        "requirements/dev.in",
        "poetry.lock",
        "pdm.lock",
        "Pipfile",
        "Pipfile.lock",
        "pylock.toml",
        "pylock.dev.toml",
        "Requirements.TXT",
    ] {
        for (label, graph) in [("full", &g), ("mapped_only", &g_mapped)] {
            let imp = graph.compute_impact_with_symbols(
                &[ChangedFileSpec::all(manifest)],
                ConfidenceTier::StrictImpacted,
            );
            assert_eq!(
                imp.effective_tier,
                ConfidenceTier::FullVerified,
                "[{label}] editing {manifest} must fail closed to FullVerified"
            );
            assert!(
                imp.full_fallback_reasons
                    .iter()
                    .any(|r| r.contains("global trigger modified:") && r.contains(manifest)),
                "[{label}] missing global trigger reason for {manifest}: {:?}",
                imp.full_fallback_reasons
            );
        }
    }

    // End-to-end `plan_python_tests`: bumping `trio==0.30.0 -> 0.31.0` selects ALL tests and
    // changes `env_fingerprint` so CAS does not serve stale entries.
    let mut cand_bump = base.clone();
    cand_bump.insert("requirements.txt", b"trio==0.31.0\n".to_vec());
    let plan_base = plan_python_tests(Some(&base), &base, None, &PlanOptions::default());
    let plan_bump = plan_python_tests(Some(&base), &cand_bump, None, &PlanOptions::default());
    assert_eq!(
        plan_bump.impact.effective_tier,
        ConfidenceTier::FullVerified
    );
    assert_eq!(plan_bump.selected_files.len(), 3);
    assert_ne!(
        plan_base.env_fingerprint, plan_bump.env_fingerprint,
        "bumping requirements.txt must invalidate env_fingerprint"
    );

    // Deleting a root pattern-matched manifest still fails closed under `MappedOnly`.
    let mut cand_del = base.clone();
    cand_del.remove("requirements-dev.txt");
    let mapped_opts = PlanOptions {
        authoritative_config: Some(mapped_only_cfg),
        ..PlanOptions::default()
    };
    let plan_del = plan_python_tests(Some(&base), &cand_del, None, &mapped_opts);
    assert_eq!(plan_del.impact.effective_tier, ConfidenceTier::FullVerified);
    assert_ne!(
        plan_base.env_fingerprint, plan_del.env_fingerprint,
        "deleting requirements-dev.txt must invalidate env_fingerprint"
    );

    // Adding a brand-new `requirements/testing.txt` also fails closed under `MappedOnly`.
    let mut cand_add = base.clone();
    cand_add.insert("requirements/testing.txt", b"coverage==7.8.0\n".to_vec());
    let plan_add = plan_python_tests(Some(&base), &cand_add, None, &mapped_opts);
    assert_eq!(plan_add.impact.effective_tier, ConfidenceTier::FullVerified);
    assert_ne!(plan_base.env_fingerprint, plan_add.env_fingerprint);

    // Nested monorepo requirements files are NOT treated as safe doc `.txt` files under default
    // fail-closed `UnknownPathPolicy::Full`.
    for nested in [
        "packages/api/requirements.txt",
        "packages/api/requirements/test.txt",
    ] {
        let imp = g.compute_impact_with_symbols(
            &[ChangedFileSpec::all(nested)],
            ConfidenceTier::StrictImpacted,
        );
        assert_eq!(
            imp.effective_tier,
            ConfidenceTier::FullVerified,
            "unreferenced nested manifest {nested} must fail closed under UnknownPathPolicy::Full"
        );
    }

    // Referenced test fixture named `requirements.txt` inside `tests/` maps precisely to its reader.
    let imp_fixture = g.compute_impact_with_symbols(
        &[ChangedFileSpec::all("tests/fixtures/requirements.txt")],
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(imp_fixture.effective_tier, ConfidenceTier::StrictImpacted);
    let fixture_selected: Vec<&str> = imp_fixture
        .impacted
        .iter()
        .map(|i| i.test_file.as_str())
        .collect();
    assert_eq!(fixture_selected, vec!["tests/test_fixture_reader.py"]);

    // Plain unreferenced documentation `.txt` files (and `requirements/README.md`) stay safe!
    for safe_doc in [
        "docs/notes.txt",
        "docs/design_requirements.txt",
        "LICENSE.txt",
        "notes.txt",
        "requirements/README.md",
    ] {
        let imp = g.compute_impact_with_symbols(
            &[ChangedFileSpec::all(safe_doc)],
            ConfidenceTier::StrictImpacted,
        );
        assert_eq!(
            imp.effective_tier,
            ConfidenceTier::StrictImpacted,
            "plain doc {safe_doc} must stay StrictImpacted: {:?}",
            imp.full_fallback_reasons
        );
        assert!(
            imp.impacted.is_empty(),
            "plain doc {safe_doc} must select 0 tests, got {:?}",
            imp.impacted
        );
    }

    // Editing a plain `.txt` doc must not perturb `env_fingerprint`.
    let mut cand_doc = base.clone();
    cand_doc.insert("docs/notes.txt", b"updated notes\n".to_vec());
    let plan_doc = plan_python_tests(Some(&base), &cand_doc, None, &PlanOptions::default());
    assert_eq!(plan_base.env_fingerprint, plan_doc.env_fingerprint);
}
