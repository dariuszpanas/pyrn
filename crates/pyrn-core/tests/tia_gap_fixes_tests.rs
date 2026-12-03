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
