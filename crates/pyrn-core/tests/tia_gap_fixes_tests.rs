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
        ("requirements.txt", &["tests/test_requirements.py"]),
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
    write_bytes("tests/test_a.py", b"def test_a(): pass\n");
    // Noise that MUST remain skipped:
    write_bytes("tests/junk.pyc", b"bytecode");
    write_bytes(".coverage", b"cov");
    write_bytes(
        "oversized.bin",
        &vec![0u8; (MAX_INDEXED_ASSET_BYTES + 16) as usize],
    );

    let tree = InMemoryTree::load_from_fs(root).expect("load_from_fs");
    for expected in [
        "VERSION",
        "config.ini",
        "schema.sql",
        ".env.example",
        "templates/index.html",
        "myapp/data/rules.json",
        "tests/fixtures/img.png",
        "tests/test_a.py",
    ] {
        assert!(tree.contains(expected), "expected {expected} to be indexed");
    }
    for skipped in ["tests/junk.pyc", ".coverage", "oversized.bin"] {
        assert!(!tree.contains(skipped), "expected {skipped} to be skipped");
    }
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

    // 2. Delete unused helper `tests/unused_helper.py` -> 0 tests, StrictImpacted.
    let mut cand_del_unused = base.clone();
    cand_del_unused.remove("tests/unused_helper.py");
    let plan_unused =
        plan_python_tests(Some(&base), &cand_del_unused, None, &PlanOptions::default());
    assert_eq!(
        plan_unused.impact.effective_tier,
        ConfidenceTier::StrictImpacted
    );
    assert!(plan_unused.selected_files.is_empty());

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
