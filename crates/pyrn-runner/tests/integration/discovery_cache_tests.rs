//! Integration tests for #194 discovery caching:
//! - D1: shared thread-safe module fixture, module resolution, canonicalize, and inherited
//!   stateful-class caches across parallel `classify_one` threads (cycles, depth >= 8, symlinks,
//!   non-`__init__.py` leaf modules vs packages).
//! - D2: content-verified on-disk + in-process `pyrn.plugin-summary.v1` cache for `pytest11`
//!   entry points and external plugin `ConftestFixtureSummary` (hits, edits, transitive edits,
//!   shadowing negative probes, `-p`/`PYTEST_PLUGINS`/`PYTEST_DISABLE_PLUGIN_AUTOLOAD`/`PYTHONPATH`,
//!   bypass flag, corrupt/tampered/symlinked cache files, and read-only/unwritable cache dirs).
//! - D3: lazy `GitIgnoreMatcher::for_repo` initialization preserving explicit-file vs directory
//!   target parity (including tracked & untracked files inside gitignored dirs).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use pyrn_core::config::PyrnConfig;
use pyrn_runner::discovery::{
    DiscoveredFile, DiscoveryOptions, ExplicitDiscoveryEnv, discover_test_files_with_cache_report,
};
use pyrn_runner::protocol::ResourceLane;

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileSnapshot {
    rel_path: String,
    lane: ResourceLane,
    estimated_tests: usize,
    line_count: usize,
    has_module_fixture: bool,
    package_fixture_roots: Vec<String>,
    speculative_custom_file: bool,
}

fn snapshot_files(files: &[DiscoveredFile]) -> Vec<FileSnapshot> {
    let mut out: Vec<FileSnapshot> = files
        .iter()
        .map(|f| FileSnapshot {
            rel_path: f.rel_path.clone(),
            lane: f.lane,
            estimated_tests: f.estimated_tests,
            line_count: f.line_count,
            has_module_fixture: f.has_module_fixture,
            package_fixture_roots: f.package_fixture_roots.clone(),
            speculative_custom_file: f.speculative_custom_file,
        })
        .collect();
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    out
}

fn join_pythonpath(dirs: &[&Path]) -> String {
    std::env::join_paths(dirs)
        .expect("join PYTHONPATH dirs")
        .to_string_lossy()
        .into_owned()
}

fn list_plugin_cache_files(cache_dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let sub = cache_dir.join("plugin-summary-v1");
    let Ok(rd) = fs::read_dir(&sub) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(prefix) && n.ends_with(".json"))
        })
        .collect();
    out.sort();
    out
}

#[test]
fn d1_shared_cache_matches_unshared_parallel_cycles_depth_submodules_and_symlinks() {
    let tmp = tempfile::tempdir().expect("tempdir d1");
    let repo = tmp.path().join("repo");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(repo.join("helpers/pkg_mod")).unwrap();
    fs::create_dir_all(repo.join("helpers/dual")).unwrap();
    fs::create_dir_all(repo.join("helpers/depth")).unwrap();
    fs::create_dir_all(repo.join("helpers/shared_sym")).unwrap();
    fs::create_dir_all(repo.join("helpers/sym_clean")).unwrap();
    fs::create_dir_all(repo.join("helpers/sym_dirty")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();

    fs::write(repo.join("helpers/__init__.py"), "").unwrap();

    // Non-`__init__.py` leaf module with plain constants/functions (no submodule children).
    fs::write(
        repo.join("helpers/leaf_mod.py"),
        "import pytest\nVAL_A = 1\nVAL_B = 2\n@pytest.fixture\ndef fn_fx():\n    return 1\n",
    )
    .unwrap();
    // Stray directory without `__init__.py` next to `leaf_mod.py` must NOT be treated as a package.
    fs::create_dir_all(repo.join("helpers/leaf_mod")).unwrap();
    fs::write(
        repo.join("helpers/leaf_mod/VAL_A.py"),
        "import pytest\n@pytest.fixture(scope='module', autouse=True)\ndef bogus():\n    return 9\n",
    )
    .unwrap();

    // Real package submodule.
    fs::write(repo.join("helpers/pkg_mod/__init__.py"), "").unwrap();
    fs::write(
        repo.join("helpers/pkg_mod/sub.py"),
        "import pytest\n@pytest.fixture(scope='module')\ndef pkg_sub_mod_fx():\n    return 1\n",
    )
    .unwrap();

    // Rare dual case: both `dual.py` AND `dual/__init__.py` + `dual/child.py` exist.
    fs::write(repo.join("helpers/dual.py"), "X = 1\n").unwrap();
    fs::write(repo.join("helpers/dual/__init__.py"), "").unwrap();
    fs::write(
        repo.join("helpers/dual/child.py"),
        "import pytest\n@pytest.fixture(scope='module')\ndef dual_mod_fx():\n    return 2\n",
    )
    .unwrap();

    // Overlapping import cycles: `cyc_a <-> cyc_b` where `cyc_a` defines a module-scoped autouse
    // fixture and `cyc_b` re-imports from `cyc_a`, plus 3-cycle `cyc_x -> cyc_a -> cyc_b -> cyc_x`.
    fs::write(
        repo.join("helpers/cyc_a.py"),
        "import pytest\nfrom .cyc_b import B_CONST\n@pytest.fixture(scope='module', autouse=True)\ndef cyc_autouse():\n    return B_CONST\n",
    )
    .unwrap();
    fs::write(
        repo.join("helpers/cyc_b.py"),
        "from .cyc_a import cyc_autouse\nB_CONST = 42\n",
    )
    .unwrap();
    fs::write(
        repo.join("helpers/cyc_clean_1.py"),
        "from .cyc_clean_2 import Y\nX = 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("helpers/cyc_clean_2.py"),
        "from .cyc_clean_1 import X\nY = 2\n",
    )
    .unwrap();

    // Depth >= 8 acyclic import chain: `d0 -> d1 -> ... -> d9` (all clean leaves at bottom).
    fs::write(repo.join("helpers/depth/__init__.py"), "").unwrap();
    for i in 0..9 {
        let next = i + 1;
        fs::write(
            repo.join(format!("helpers/depth/d{i}.py")),
            format!("from .d{next} import LEAF\n"),
        )
        .unwrap();
    }
    fs::write(repo.join("helpers/depth/d9.py"), "LEAF = 7\n").unwrap();

    // Inherited stateful vs stateless class bases.
    fs::write(
        repo.join("helpers/bases.py"),
        "class StatelessBase:\n    pass\nclass StatefulBase:\n    @classmethod\n    def setup_class(cls):\n        pass\n",
    )
    .unwrap();

    // Symlinked helper in two different directories resolving distinct relative `.local_dep`.
    let real_sym = repo.join("helpers/shared_sym/real.py");
    fs::write(&real_sym, "from .local_dep import dep_fx\n").unwrap();
    fs::write(repo.join("helpers/sym_clean/__init__.py"), "").unwrap();
    fs::write(
        repo.join("helpers/sym_clean/local_dep.py"),
        "import pytest\n@pytest.fixture\ndef dep_fx():\n    return 1\n",
    )
    .unwrap();
    fs::write(repo.join("helpers/sym_dirty/__init__.py"), "").unwrap();
    fs::write(
        repo.join("helpers/sym_dirty/local_dep.py"),
        "import pytest\n@pytest.fixture(scope='module', autouse=True)\ndef dep_fx():\n    return 1\n",
    )
    .unwrap();
    let link_clean = repo.join("helpers/sym_clean/alias.py");
    let link_dirty = repo.join("helpers/sym_dirty/alias.py");
    #[cfg(unix)]
    let syms_ok = std::os::unix::fs::symlink(&real_sym, &link_clean).is_ok()
        && std::os::unix::fs::symlink(&real_sym, &link_dirty).is_ok();
    #[cfg(windows)]
    let syms_ok = std::os::windows::fs::symlink_file(&real_sym, &link_clean).is_ok()
        && std::os::windows::fs::symlink_file(&real_sym, &link_dirty).is_ok();

    // Root conftest importing leaf helper so conftest pre-warm shares the cache too.
    fs::write(
        repo.join("tests/conftest.py"),
        "from helpers.leaf_mod import fn_fx\n",
    )
    .unwrap();

    // Generate 72 test files (>= 64 triggers multi-threaded `thread::scope` classification).
    for idx in 0..72 {
        let body = match idx % 9 {
            0 => {
                "from helpers.leaf_mod import VAL_A, VAL_B, fn_fx\ndef test_leaf(fn_fx): assert VAL_A + VAL_B == 3\n"
            }
            1 => {
                "from helpers.pkg_mod import sub\nfx = sub.pkg_sub_mod_fx\ndef test_pkg(fx): pass\n"
            }
            2 => {
                "from helpers.dual import child\nfx = child.dual_mod_fx\ndef test_dual(fx): pass\n"
            }
            3 => "from helpers.cyc_a import cyc_autouse\ndef test_ca(): pass\n",
            4 => "from helpers.cyc_b import cyc_autouse\ndef test_cb(): pass\n",
            5 => "from helpers.cyc_clean_1 import X\ndef test_cc(): assert X == 1\n",
            6 => "from helpers.depth.d0 import LEAF\ndef test_deep(): assert LEAF == 7\n",
            7 => "from helpers.depth.d4 import LEAF\ndef test_shallow(): assert LEAF == 7\n",
            _ => {
                if idx % 2 == 0 {
                    "from helpers.bases import StatelessBase\nclass TestPure(StatelessBase):\n    def test_ok(self): pass\n"
                } else {
                    "from helpers.bases import StatefulBase\nclass TestState(StatefulBase):\n    def test_ok(self): pass\n"
                }
            }
        };
        fs::write(repo.join(format!("tests/test_case_{idx:02}.py")), body).unwrap();
    }
    if syms_ok {
        fs::write(
            repo.join("tests/test_sym_clean.py"),
            "from helpers.sym_clean.alias import dep_fx\ndef test_sc(dep_fx): pass\n",
        )
        .unwrap();
        fs::write(
            repo.join("tests/test_sym_dirty.py"),
            "from helpers.sym_dirty.alias import dep_fx\ndef test_sd(dep_fx): pass\n",
        )
        .unwrap();
    }

    let cfg = PyrnConfig::load_from_dir(&repo);
    let run_once = |disable_shared: bool| {
        discover_test_files_with_cache_report(
            &repo,
            &[],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &ExplicitDiscoveryEnv {
                disable_plugin_autoload: true,
                cache_dir: Some(&cache_dir),
                disable_plugin_cache: true,
                disable_shared_discovery_cache: disable_shared,
                ..ExplicitDiscoveryEnv::default()
            },
        )
        .expect("discover d1")
    };

    let unshared = snapshot_files(&run_once(true).files);
    for iter in 0..3 {
        let shared = snapshot_files(&run_once(false).files);
        assert_eq!(
            shared, unshared,
            "shared discovery cache diverged from unshared baseline on iteration {iter}"
        );
    }

    let find = |rel: &str| {
        unshared
            .iter()
            .find(|f| f.rel_path == rel)
            .unwrap_or_else(|| panic!("missing {rel}"))
    };
    assert!(
        !find("tests/test_case_00.py").has_module_fixture,
        "leaf_mod stray dir ignored"
    );
    assert!(
        find("tests/test_case_01.py").has_module_fixture,
        "pkg_mod.sub module fixture"
    );
    assert!(
        find("tests/test_case_02.py").has_module_fixture,
        "dual.child module fixture"
    );
    assert!(
        find("tests/test_case_03.py").has_module_fixture,
        "cyc_a autouse module fixture"
    );
    assert!(
        find("tests/test_case_04.py").has_module_fixture,
        "cyc_b re-imports cyc_a autouse fixture and must not be poisoned by cycle placeholder"
    );
    assert!(
        !find("tests/test_case_05.py").has_module_fixture,
        "clean cycle stays parallel"
    );
    assert!(
        find("tests/test_case_06.py").has_module_fixture,
        "depth >= 8 chain fails closed"
    );
    assert!(
        !find("tests/test_case_07.py").has_module_fixture,
        "shallower entry into depth chain must not be poisoned by deep cutoff"
    );
    if syms_ok {
        assert!(
            !find("tests/test_sym_clean.py").has_module_fixture,
            "symlink in clean dir resolves clean relative .local_dep"
        );
        assert!(
            find("tests/test_sym_dirty.py").has_module_fixture,
            "symlink in dirty dir resolves dirty relative .local_dep"
        );
    }
}

#[test]
fn d2_plugin_summary_cache_hits_and_invalidates_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir d2");
    let repo = tmp.path().join("repo");
    let site_a = tmp.path().join("site_a/site-packages");
    let site_b = tmp.path().join("site_b/site-packages");
    let site_c = tmp.path().join("site_c/site-packages");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(&site_a).unwrap();
    fs::create_dir_all(site_b.join("myplug-1.0.dist-info")).unwrap();
    fs::create_dir_all(site_b.join("empty-1.0.dist-info")).unwrap();
    fs::create_dir_all(&site_c).unwrap();

    fs::write(
        repo.join("tests/test_use.py"),
        "def test_ok(fx_ext):\n    assert fx_ext == 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_plain.py"),
        "def test_plain():\n    assert True\n",
    )
    .unwrap();
    let is_mod = |files: &[DiscoveredFile], rel: &str| {
        files
            .iter()
            .find(|f| f.rel_path == rel)
            .unwrap_or_else(|| panic!("missing {rel}"))
            .has_module_fixture
    };
    fs::write(
        site_b.join("myplug-1.0.dist-info/entry_points.txt"),
        "[pytest11]\nmyplug = myplug\n",
    )
    .unwrap();
    let helper_fn_src =
        "import pytest\n@pytest.fixture(scope='function')\ndef fx_ext():\n    return 1\n";
    let helper_mod_src =
        "import pytest\n@pytest.fixture(scope='module'  )\ndef fx_ext():\n    return 1\n";
    assert_eq!(
        helper_fn_src.len(),
        helper_mod_src.len(),
        "test specifically exercises identical-length same-second transitive plugin edits"
    );
    fs::write(site_c.join("myplug_helper.py"), helper_fn_src).unwrap();
    fs::write(
        site_b.join("myplug.py"),
        "from myplug_helper import fx_ext\n",
    )
    .unwrap();

    let cfg = PyrnConfig::load_from_dir(&repo);
    let pp_ab = join_pythonpath(&[&site_a, &site_b, &site_c]);
    let pp_b_only = join_pythonpath(&[&site_b, &site_c]);

    let run = |pp: &str,
               extra_args: &[String],
               env_plugins: Option<&str>,
               disable_autoload: bool,
               cd: &Path,
               disable_cache: bool| {
        discover_test_files_with_cache_report(
            &repo,
            &[],
            None,
            &cfg,
            &DiscoveryOptions {
                config_file: None,
                extra_pytest_args: extra_args,
                doctest_modules: false,
            },
            &ExplicitDiscoveryEnv {
                plugins: env_plugins,
                disable_plugin_autoload: disable_autoload,
                pythonpath: Some(pp),
                cache_dir: Some(cd),
                disable_plugin_cache: disable_cache,
                ..ExplicitDiscoveryEnv::default()
            },
        )
        .expect("discover d2")
    };

    // 1. Cold run populates entry-point and plugin caches (`pyrn.plugin-summary.v1`).
    let r1 = run(&pp_ab, &[], None, false, &cache_dir, false);
    assert_eq!(r1.cache_counters.ep_misses, 1);
    assert_eq!(r1.cache_counters.ep_hits, 0);
    assert_eq!(r1.cache_counters.plugin_misses, 1);
    assert_eq!(r1.cache_counters.plugin_hits, 0);
    assert!(!is_mod(&r1.files, "tests/test_use.py"));

    let ep_files = list_plugin_cache_files(&cache_dir, "ep-");
    let plug_files = list_plugin_cache_files(&cache_dir, "plug-");
    assert_eq!(ep_files.len(), 1);
    assert_eq!(plug_files.len(), 1);
    let raw_plug = fs::read_to_string(&plug_files[0]).unwrap();
    assert!(raw_plug.contains("pyrn.plugin-summary.v1"));

    // 2. Warm run hits both entry-point and plugin caches.
    let r2 = run(&pp_ab, &[], None, false, &cache_dir, false);
    assert_eq!(r2.cache_counters.ep_hits, 1);
    assert_eq!(r2.cache_counters.ep_misses, 0);
    assert_eq!(r2.cache_counters.plugin_hits, 1);
    assert_eq!(r2.cache_counters.plugin_misses, 0);
    assert!(!is_mod(&r2.files, "tests/test_use.py"));

    // Two cold recordings can share the same import graph. Each must retain
    // both the source proof and the missing higher-precedence candidates.
    let separate = tmp.path().join("paired");
    fs::write(
        site_b.join("otherplug.py"),
        "from myplug_helper import fx_ext as other_fx\n",
    )
    .unwrap();
    let pair = || run(&pp_ab, &[], Some("otherplug"), false, &separate, false);
    assert_eq!(pair().cache_counters.plugin_misses, 2);
    assert_eq!(pair().cache_counters.plugin_hits, 2);

    // 3. Same-length edit to transitive imported `site_c/myplug_helper.py` invalidates plugin cache.
    fs::write(site_c.join("myplug_helper.py"), helper_mod_src).unwrap();
    assert_eq!(pair().cache_counters.plugin_misses, 2);
    let r3 = run(&pp_ab, &[], None, false, &cache_dir, false);
    assert_eq!(r3.cache_counters.ep_hits, 1);
    assert_eq!(r3.cache_counters.plugin_misses, 1);
    assert_eq!(r3.cache_counters.plugin_hits, 0);
    assert!(is_mod(&r3.files, "tests/test_use.py"));

    // 4. Shadowing transitive helper appearing earlier on search path (`site_a/myplug_helper.py`)
    //    invalidates cached negative probe immediately.
    fs::write(site_a.join("myplug_helper.py"), helper_fn_src).unwrap();
    assert_eq!(pair().cache_counters.plugin_misses, 2);
    let r4 = run(&pp_ab, &[], None, false, &cache_dir, false);
    assert_eq!(r4.cache_counters.plugin_misses, 1);
    assert!(!is_mod(&r4.files, "tests/test_use.py"));
    fs::remove_file(site_a.join("myplug_helper.py")).unwrap();

    // 5. Direct edit to `myplug.py` invalidates plugin cache.
    fs::write(site_b.join("myplug.py"), helper_fn_src).unwrap();
    let r5 = run(&pp_ab, &[], None, false, &cache_dir, false);
    assert_eq!(r5.cache_counters.plugin_misses, 1);
    assert!(!is_mod(&r5.files, "tests/test_use.py"));
    let r5_warm = run(&pp_ab, &[], None, false, &cache_dir, false);
    assert_eq!(r5_warm.cache_counters.plugin_hits, 1);

    // 6. Shadowing top-level plugin appearing earlier in `site_a/myplug.py` invalidates cache.
    fs::write(site_a.join("myplug.py"), helper_mod_src).unwrap();
    let r6 = run(&pp_ab, &[], None, false, &cache_dir, false);
    assert_eq!(r6.cache_counters.plugin_misses, 1);
    assert!(is_mod(&r6.files, "tests/test_use.py"));

    // 7. Changing `PYTHONPATH` to omit `site_a` isolates cache key cleanly.
    let r7 = run(&pp_b_only, &[], None, false, &cache_dir, false);
    assert!(!is_mod(&r7.files, "tests/test_use.py"));
    fs::remove_file(site_a.join("myplug.py")).unwrap();

    // 8. Editing `entry_points.txt` invalidates entry-point cache and selects new plugin module.
    fs::write(
        site_b.join("myplug_v2.py"),
        "import pytest\n@pytest.fixture(scope='module', autouse=True)\ndef auto_mod():\n    return 1\n",
    )
    .unwrap();
    fs::write(
        site_b.join("myplug-1.0.dist-info/entry_points.txt"),
        "[pytest11]\nmyplug = myplug_v2\n",
    )
    .unwrap();
    let r8 = run(&pp_ab, &[], None, false, &cache_dir, false);
    assert_eq!(r8.cache_counters.ep_misses, 1);
    assert!(is_mod(&r8.files, "tests/test_plain.py"));

    // 9. `-p no:myplug` and `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` and `PYTEST_PLUGINS` flags.
    let disable_arg = vec!["-p".to_owned(), "no:myplug".to_owned()];
    let r_disabled = run(&pp_ab, &disable_arg, None, false, &cache_dir, false);
    assert!(!is_mod(&r_disabled.files, "tests/test_plain.py"));

    let r_no_auto = run(&pp_ab, &[], None, true, &cache_dir, false);
    assert!(!is_mod(&r_no_auto.files, "tests/test_plain.py"));

    let r_env_plug = run(&pp_ab, &[], Some("myplug_v2"), true, &cache_dir, false);
    assert!(is_mod(&r_env_plug.files, "tests/test_plain.py"));

    // Restore clean `myplug` then test adding `entry_points.txt` inside a previously empty `.dist-info`.
    fs::write(
        site_b.join("myplug-1.0.dist-info/entry_points.txt"),
        "[pytest11]\nmyplug = myplug\n",
    )
    .unwrap();
    let _ = run(&pp_ab, &[], None, false, &cache_dir, false);
    let r_clean_warm = run(&pp_ab, &[], None, false, &cache_dir, false);
    assert_eq!(r_clean_warm.cache_counters.ep_hits, 1);
    assert!(!is_mod(&r_clean_warm.files, "tests/test_plain.py"));

    fs::write(
        site_b.join("empty-1.0.dist-info/entry_points.txt"),
        "[pytest11]\nlate = myplug_v2\n",
    )
    .unwrap();
    let r_late = run(&pp_ab, &[], None, false, &cache_dir, false);
    assert_eq!(r_late.cache_counters.ep_misses, 1);
    assert!(is_mod(&r_late.files, "tests/test_plain.py"));
    fs::remove_file(site_b.join("empty-1.0.dist-info/entry_points.txt")).unwrap();

    // 10. New `.dist-info` directory added and later removed invalidates entry-point cache.
    let extra_dist = site_a.join("extra-1.0.dist-info");
    fs::create_dir_all(&extra_dist).unwrap();
    fs::write(
        extra_dist.join("entry_points.txt"),
        "[pytest11]\nextra = myplug_v2\n",
    )
    .unwrap();
    let r_add = run(&pp_ab, &[], None, false, &cache_dir, false);
    assert_eq!(r_add.cache_counters.ep_misses, 1);
    assert!(is_mod(&r_add.files, "tests/test_plain.py"));
    fs::remove_dir_all(&extra_dist).unwrap();
    let r_del = run(&pp_ab, &[], None, false, &cache_dir, false);
    assert_eq!(r_del.cache_counters.ep_misses, 1);
    assert!(!is_mod(&r_del.files, "tests/test_plain.py"));

    // 11. In-repo `.venv/lib/site-packages` external plugins are cached (`plug-*.json`) and
    // invalidate fail-closed on edit (real projects commonly place `.venv` under repo root).
    let in_repo_site = repo.join(".venv/lib/site-packages");
    fs::create_dir_all(in_repo_site.join("venvplug-1.0.dist-info")).unwrap();
    fs::write(
        in_repo_site.join("venvplug-1.0.dist-info/entry_points.txt"),
        "[pytest11]\nvenvplug = venvplug\n",
    )
    .unwrap();
    fs::write(
        in_repo_site.join("venvplug.py"),
        "import pytest\n@pytest.fixture(scope='function')\ndef vp_fx():\n    return 1\n",
    )
    .unwrap();
    let pp_venv = join_pythonpath(&[&in_repo_site]);
    let venv_cache = tmp.path().join("venv_cache");
    let rv_cold = run(&pp_venv, &[], None, false, &venv_cache, false);
    assert_eq!(rv_cold.cache_counters.ep_misses, 1);
    assert_eq!(rv_cold.cache_counters.plugin_misses, 1);
    assert!(!is_mod(&rv_cold.files, "tests/test_plain.py"));
    let rv_warm = run(&pp_venv, &[], None, false, &venv_cache, false);
    assert_eq!(rv_warm.cache_counters.ep_hits, 1);
    assert_eq!(rv_warm.cache_counters.plugin_hits, 1);
    assert!(!is_mod(&rv_warm.files, "tests/test_plain.py"));
    fs::write(
        in_repo_site.join("venvplug.py"),
        "import pytest\n@pytest.fixture(scope='module', autouse=True)\ndef vp_fx():\n    return 1\n",
    )
    .unwrap();
    let rv_edit = run(&pp_venv, &[], None, false, &venv_cache, false);
    assert_eq!(rv_edit.cache_counters.plugin_misses, 1);
    assert!(is_mod(&rv_edit.files, "tests/test_plain.py"));

    // 12. `disable_plugin_cache: true` bypasses reads and creates no cache directory.
    let fresh_no_cache = tmp.path().join("no_cache_dir");
    let r_bypass = run(&pp_ab, &[], None, false, &fresh_no_cache, true);
    assert_eq!(r_bypass.cache_counters.ep_hits, 0);
    assert_eq!(r_bypass.cache_counters.ep_misses, 0);
    assert_eq!(r_bypass.cache_counters.plugin_hits, 0);
    assert_eq!(r_bypass.cache_counters.plugin_misses, 0);
    assert!(!fresh_no_cache.join("plugin-summary-v1").exists());
    assert!(!is_mod(&r_bypass.files, "tests/test_use.py"));
}

#[test]
fn d2_plugin_summary_cache_corrupt_tampered_symlink_and_readonly_resilience() {
    let tmp = tempfile::tempdir().expect("tempdir d2 resilience");
    let repo = tmp.path().join("repo");
    let site = tmp.path().join("site/site-packages");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(site.join("plug-1.0.dist-info")).unwrap();
    fs::write(repo.join("tests/test_ok.py"), "def test_a(): pass\n").unwrap();
    fs::write(
        site.join("plug-1.0.dist-info/entry_points.txt"),
        "[pytest11]\nplug = plug_mod\n",
    )
    .unwrap();
    fs::write(
        site.join("plug_mod.py"),
        "import pytest\n@pytest.fixture(scope='module', autouse=True)\ndef p_auto():\n    return 1\n",
    )
    .unwrap();

    let cfg = PyrnConfig::load_from_dir(&repo);
    let pp = join_pythonpath(&[&site]);
    let run = |cd: &Path| {
        discover_test_files_with_cache_report(
            &repo,
            &[],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &ExplicitDiscoveryEnv {
                pythonpath: Some(&pp),
                cache_dir: Some(cd),
                ..ExplicitDiscoveryEnv::default()
            },
        )
        .expect("resilient discovery")
    };

    let cold = run(&cache_dir);
    assert!(cold.files[0].has_module_fixture);
    assert_eq!(cold.cache_counters.ep_misses, 1);
    assert_eq!(cold.cache_counters.plugin_misses, 1);

    // Corrupt both cache files with truncated/invalid JSON -> silent fallback & clean heal.
    let ep_file = list_plugin_cache_files(&cache_dir, "ep-")[0].clone();
    let plug_file = list_plugin_cache_files(&cache_dir, "plug-")[0].clone();
    fs::write(&ep_file, b"{truncated json").unwrap();
    fs::write(&plug_file, b"not json at all").unwrap();
    let healed = run(&cache_dir);
    assert!(healed.files[0].has_module_fixture);
    assert_eq!(healed.cache_counters.ep_misses, 1);
    assert_eq!(healed.cache_counters.plugin_misses, 1);

    // Tamper `payload_blake3` inside valid JSON -> rejected via digest verification.
    let mut env_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&plug_file).unwrap()).unwrap();
    env_json["payload_blake3"] = serde_json::Value::String("0".repeat(64));
    fs::write(&plug_file, serde_json::to_vec(&env_json).unwrap()).unwrap();
    let bad_digest = run(&cache_dir);
    assert!(bad_digest.files[0].has_module_fixture);
    assert_eq!(bad_digest.cache_counters.plugin_misses, 1);

    // Tamper schema version -> rejected cleanly.
    let mut env_schema: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&plug_file).unwrap()).unwrap();
    env_schema["schema"] = serde_json::Value::String("pyrn.plugin-summary.v0".to_owned());
    fs::write(&plug_file, serde_json::to_vec(&env_schema).unwrap()).unwrap();
    let bad_schema = run(&cache_dir);
    assert!(bad_schema.files[0].has_module_fixture);
    assert_eq!(bad_schema.cache_counters.plugin_misses, 1);

    // Symlinked cache file must neither be trusted nor overwritten through the symlink.
    let decoy = tmp.path().join("decoy.json");
    fs::write(&decoy, b"DO_NOT_OVERWRITE").unwrap();
    fs::remove_file(&plug_file).unwrap();
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&decoy, &plug_file).is_ok();
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_file(&decoy, &plug_file).is_ok();
    if linked {
        let sym_run = run(&cache_dir);
        assert!(sym_run.files[0].has_module_fixture);
        assert_eq!(sym_run.cache_counters.plugin_misses, 1);
        assert_eq!(fs::read(&decoy).unwrap(), b"DO_NOT_OVERWRITE");
    }

    // Symlinked `plugin-summary-v1` parent directory must neither be trusted on disk nor populate
    // the in-process memory cache (`disk_stamp: None`) across consecutive calls.
    let sym_cache_root = tmp.path().join("sym_parent_cache");
    let sym_target_dir = tmp.path().join("sym_parent_target");
    fs::create_dir_all(&sym_cache_root).unwrap();
    fs::create_dir_all(&sym_target_dir).unwrap();
    let sym_subdir = sym_cache_root.join("plugin-summary-v1");
    #[cfg(unix)]
    let dir_linked = std::os::unix::fs::symlink(&sym_target_dir, &sym_subdir).is_ok();
    #[cfg(windows)]
    let dir_linked = std::os::windows::fs::symlink_dir(&sym_target_dir, &sym_subdir).is_ok();
    if dir_linked {
        let s1 = run(&sym_cache_root);
        let s2 = run(&sym_cache_root);
        assert!(s1.files[0].has_module_fixture);
        assert!(s2.files[0].has_module_fixture);
        assert_eq!(s1.cache_counters.plugin_misses, 1);
        assert_eq!(s2.cache_counters.plugin_misses, 1);
        assert_eq!(s2.cache_counters.plugin_hits, 0);
        assert!(fs::read_dir(&sym_target_dir).unwrap().next().is_none());
    }

    // Unwritable `cache_dir` (regular file blocking `create_dir_all` on all platforms).
    let file_blocker = tmp.path().join("cache_is_a_file");
    fs::write(&file_blocker, b"block").unwrap();
    let ro_run = run(&file_blocker);
    assert!(ro_run.files[0].has_module_fixture);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Widened group-readable cache file (`0o640`, failing `mode & 0o077 == 0`) is rejected.
        let perm_cache = tmp.path().join("perm_cache");
        let p_cold = run(&perm_cache);
        assert_eq!(p_cold.cache_counters.plugin_misses, 1);
        let p_file = list_plugin_cache_files(&perm_cache, "plug-")[0].clone();
        fs::set_permissions(&p_file, fs::Permissions::from_mode(0o640)).unwrap();
        let p_wide = run(&perm_cache);
        assert!(p_wide.files[0].has_module_fixture);
        assert_eq!(p_wide.cache_counters.plugin_misses, 1);
        assert_eq!(p_wide.cache_counters.plugin_hits, 0);

        let ro_dir = tmp.path().join("readonly_cache");
        fs::create_dir_all(&ro_dir).unwrap();
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let unix_ro = run(&ro_dir);
        assert!(unix_ro.files[0].has_module_fixture);
        let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700));
    }
}

#[test]
fn d3_gitignored_explicit_file_and_directory_target_parity() {
    let tmp = tempfile::tempdir().expect("tempdir d3");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(repo.join("ignored_dir")).unwrap();
    fs::create_dir_all(repo.join("pyrn_ignored")).unwrap();

    fs::write(repo.join(".gitignore"), "ignored_dir/\n").unwrap();
    fs::write(repo.join(".pyrn.toml"), "ignore = [\"pyrn_ignored\"]\n").unwrap();
    fs::write(repo.join("tests/test_ok.py"), "def test_ok(): pass\n").unwrap();
    fs::write(
        repo.join("ignored_dir/test_tracked.py"),
        "def test_tracked(): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("ignored_dir/test_untracked.py"),
        "def test_untracked(): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("pyrn_ignored/test_skip.py"),
        "def test_skip(): pass\n",
    )
    .unwrap();

    let git_init = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status();
    let Ok(st) = git_init else {
        return;
    };
    if !st.success() {
        return;
    }
    let add_ok = Command::new("git")
        .args([
            "add",
            "-f",
            ".gitignore",
            "tests/test_ok.py",
            "ignored_dir/test_tracked.py",
        ])
        .current_dir(&repo)
        .status()
        .is_ok_and(|s| s.success());
    assert!(add_ok, "git add failed");

    let cfg = PyrnConfig::load_from_dir(&repo);
    let discover = |targets: &[&str]| -> Vec<String> {
        let t: Vec<String> = targets.iter().map(|s| (*s).to_owned()).collect();
        let rep = discover_test_files_with_cache_report(
            &repo,
            &t,
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &ExplicitDiscoveryEnv {
                disable_plugin_autoload: true,
                disable_plugin_cache: true,
                ..ExplicitDiscoveryEnv::default()
            },
        )
        .expect("discover d3");
        let mut names: Vec<String> = rep.files.into_iter().map(|f| f.rel_path).collect();
        names.sort();
        names
    };

    // Both Git-ignored tests are collected. The PyRN exclusion still applies.
    assert_eq!(
        discover(&[]),
        vec![
            "ignored_dir/test_tracked.py",
            "ignored_dir/test_untracked.py",
            "tests/test_ok.py",
        ]
    );

    // Explicit file target inside a gitignored directory is accepted.
    assert_eq!(
        discover(&["ignored_dir/test_untracked.py"]),
        vec!["ignored_dir/test_untracked.py"]
    );

    // Explicit file target excluded by `.pyrn.toml` `ignore` stays excluded.
    assert!(discover(&["pyrn_ignored/test_skip.py"]).is_empty());

    // Explicit directory excluded by `.pyrn.toml` `ignore` stays excluded.
    assert!(discover(&["pyrn_ignored"]).is_empty());

    // Mixed explicit file (inside gitignored dir) + directory target preserves both semantics.
    assert_eq!(
        discover(&["ignored_dir/test_untracked.py", "."]),
        vec![
            "ignored_dir/test_tracked.py",
            "ignored_dir/test_untracked.py",
            "tests/test_ok.py",
        ]
    );
}

#[test]
fn d1_cross_root_submodules_regular_and_pep420_and_d2_negative_dir_invalidation() {
    let tmp = tempfile::tempdir().expect("tempdir cross-root submodules");
    let repo = tmp.path().join("repo");
    let pp_first = tmp.path().join("pp_first");
    let pp_second = tmp.path().join("pp_second");
    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::create_dir_all(repo.join("ns_pkg")).unwrap();
    fs::create_dir_all(repo.join("tests/sub")).unwrap();
    fs::create_dir_all(&pp_first).unwrap();
    fs::create_dir_all(pp_second.join("pp_pkg")).unwrap();

    // Regular package `pkg/` at repo root shadowed by leaf sibling `tests/sub/pkg.py`.
    fs::write(repo.join("pkg/__init__.py"), "").unwrap();
    fs::write(
        repo.join("pkg/fixtures.py"),
        "import pytest\n@pytest.fixture(scope='module')\ndef mod_fx():\n    return 1\n",
    )
    .unwrap();
    fs::write(repo.join("tests/sub/pkg.py"), "VALUE = 1\n").unwrap();
    fs::write(
        repo.join("tests/sub/test_reg_from.py"),
        "from pkg import fixtures\nfx = fixtures.mod_fx\ndef test_a(fx): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/sub/test_reg_import.py"),
        "import pkg\nfx = pkg.fixtures.mod_fx\ndef test_b(fx): pass\n",
    )
    .unwrap();

    // PEP 420 namespace package `ns_pkg/` (no `__init__.py`) shadowed by `tests/sub/ns_pkg.py`.
    fs::write(
        repo.join("ns_pkg/fixtures.py"),
        "import pytest\n@pytest.fixture(scope='module')\ndef ns_fx():\n    return 1\n",
    )
    .unwrap();
    fs::write(repo.join("tests/sub/ns_pkg.py"), "VALUE = 1\n").unwrap();
    fs::write(
        repo.join("tests/sub/test_ns_from.py"),
        "from ns_pkg import fixtures\nfx = fixtures.ns_fx\ndef test_c(fx): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/sub/test_ns_import.py"),
        "import ns_pkg\nfx = ns_pkg.fixtures.ns_fx\ndef test_d(fx): pass\n",
    )
    .unwrap();

    // Earlier `PYTHONPATH` root has leaf `pp_pkg.py`, later root has PEP 420 `pp_pkg/fixtures.py`.
    fs::write(pp_first.join("pp_pkg.py"), "VALUE = 1\n").unwrap();
    fs::write(
        pp_second.join("pp_pkg/fixtures.py"),
        "import pytest\n@pytest.fixture(scope='module')\ndef pp_fx():\n    return 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pp_from.py"),
        "from pp_pkg import fixtures\nfx = fixtures.pp_fx\ndef test_e(fx): pass\n",
    )
    .unwrap();
    fs::write(repo.join("tests/test_plain.py"), "def test_plain(): pass\n").unwrap();

    let cfg = PyrnConfig::load_from_dir(&repo);
    let pp = join_pythonpath(&[&pp_first, &pp_second]);
    let shared = discover_test_files_with_cache_report(
        &repo,
        &[],
        None,
        &cfg,
        &DiscoveryOptions::default(),
        &ExplicitDiscoveryEnv {
            pythonpath: Some(&pp),
            disable_plugin_autoload: true,
            disable_plugin_cache: true,
            disable_shared_discovery_cache: false,
            ..ExplicitDiscoveryEnv::default()
        },
    )
    .expect("shared cross-root");
    let unshared = discover_test_files_with_cache_report(
        &repo,
        &[],
        None,
        &cfg,
        &DiscoveryOptions::default(),
        &ExplicitDiscoveryEnv {
            pythonpath: Some(&pp),
            disable_plugin_autoload: true,
            disable_plugin_cache: true,
            disable_shared_discovery_cache: true,
            ..ExplicitDiscoveryEnv::default()
        },
    )
    .expect("unshared cross-root");

    assert_eq!(
        snapshot_files(&shared.files),
        snapshot_files(&unshared.files)
    );
    let is_mod = |rel: &str| {
        shared
            .files
            .iter()
            .find(|f| f.rel_path == rel)
            .unwrap_or_else(|| panic!("missing {rel}"))
            .has_module_fixture
    };
    assert!(is_mod("tests/sub/test_reg_from.py"));
    assert!(is_mod("tests/sub/test_reg_import.py"));
    assert!(is_mod("tests/sub/test_ns_from.py"));
    assert!(is_mod("tests/sub/test_ns_import.py"));
    assert!(is_mod("tests/test_pp_from.py"));
    assert!(!is_mod("tests/test_plain.py"));

    // D2 negative-directory probe invalidation: plugin initially resolves `subleaf` to leaf
    // `site_b/subleaf.py` with no `subleaf/` dir in any root (`negative_dir_probes` recorded);
    // creating a PEP 420 `site_a/subleaf/ext_sub.py` later must invalidate the cached summary.
    let d2_repo = tmp.path().join("d2_repo");
    let site_a = tmp.path().join("site_a");
    let site_b = tmp.path().join("site_b");
    let cache_dir = tmp.path().join("d2_cache");
    fs::create_dir_all(d2_repo.join("tests")).unwrap();
    fs::create_dir_all(&site_a).unwrap();
    fs::create_dir_all(site_b.join("dirplug-1.0.dist-info")).unwrap();
    fs::write(d2_repo.join("tests/test_plain.py"), "def test_p(): pass\n").unwrap();
    fs::write(
        site_b.join("dirplug-1.0.dist-info/entry_points.txt"),
        "[pytest11]\ndirplug = dirplug\n",
    )
    .unwrap();
    fs::write(site_b.join("subleaf.py"), "ext_sub = 1\n").unwrap();
    fs::write(
        site_b.join("dirplug.py"),
        "from subleaf import ext_sub\nfx = ext_sub.mod_fx\n",
    )
    .unwrap();
    let d2_cfg = PyrnConfig::load_from_dir(&d2_repo);
    let d2_pp = join_pythonpath(&[&site_a, &site_b]);
    let run_d2 = || {
        discover_test_files_with_cache_report(
            &d2_repo,
            &[],
            None,
            &d2_cfg,
            &DiscoveryOptions::default(),
            &ExplicitDiscoveryEnv {
                pythonpath: Some(&d2_pp),
                cache_dir: Some(&cache_dir),
                ..ExplicitDiscoveryEnv::default()
            },
        )
        .expect("d2 neg dir")
    };
    let cold = run_d2();
    assert_eq!(cold.cache_counters.plugin_misses, 1);
    assert!(!cold.files[0].has_module_fixture);
    let plug_files = list_plugin_cache_files(&cache_dir, "plug-");
    assert_eq!(plug_files.len(), 1);
    let env_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&plug_files[0]).unwrap()).unwrap();
    let payload_val: serde_json::Value =
        serde_json::from_str(env_val["payload_json"].as_str().unwrap()).unwrap();
    let neg_dirs = payload_val["negative_dir_probes"].as_array().unwrap();
    assert!(
        neg_dirs
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.ends_with("subleaf"))),
        "expected negative_dir_probes to record missing subleaf dir, got {neg_dirs:?}"
    );
    let warm = run_d2();
    assert_eq!(warm.cache_counters.plugin_hits, 1);
    assert!(!warm.files[0].has_module_fixture);

    // Create PEP 420 `site_a/subleaf/ext_sub.py` (no `__init__.py`) and verify cache invalidates.
    fs::create_dir_all(site_a.join("subleaf")).unwrap();
    fs::write(
        site_a.join("subleaf/ext_sub.py"),
        "import pytest\n@pytest.fixture(scope='module', autouse=True)\ndef mod_fx():\n    return 1\n",
    )
    .unwrap();
    let after = run_d2();
    assert_eq!(after.cache_counters.plugin_misses, 1);
    assert_eq!(after.cache_counters.plugin_hits, 0);
    assert!(after.files[0].has_module_fixture);
}

#[test]
fn d1_depth_cutoff_cycle_intersection_matches_unshared_parity() {
    // 6-node clean cycle B -> C -> D -> E -> F -> X -> B, plus A -> B.
    // Entering via A hits `depth >= 8` at B(8) before `active_stack.contains(&B)` (`dynamic = true`).
    // Entering via X hits `active_stack.contains(&X)` at X(7) (`dynamic = false`).
    // Shared/local caches for `(B, depth=2)` must NOT reuse A's cutoff entry when X is active.
    let tmp = tempfile::tempdir().expect("tempdir depth cutoff cycle");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();

    let edges = [
        ("cyc_a", "cyc_b"),
        ("cyc_b", "cyc_c"),
        ("cyc_c", "cyc_d"),
        ("cyc_d", "cyc_e"),
        ("cyc_e", "cyc_f"),
        ("cyc_f", "cyc_x"),
        ("cyc_x", "cyc_b"),
    ];
    for (src, dst) in edges {
        fs::write(
            repo.join(format!("{src}.py")),
            format!("from {dst} import VALUE\nVALUE = 1\n"),
        )
        .unwrap();
    }

    fs::write(
        repo.join("tests/test_00_a.py"),
        "from cyc_a import VALUE\ndef test_a(): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_01_x.py"),
        "from cyc_x import VALUE\ndef test_x(): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_02_both_ax.py"),
        "from cyc_a import VALUE as VA\nfrom cyc_x import VALUE as VX\ndef test_ax(): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_03_both_xa.py"),
        "from cyc_x import VALUE as VX\nfrom cyc_a import VALUE as VA\ndef test_xa(): pass\n",
    )
    .unwrap();

    let cfg = PyrnConfig::load_from_dir(&repo);
    let run_mode = |targets: &[&str], disable_shared: bool| {
        let t: Vec<String> = targets.iter().map(|s| (*s).to_owned()).collect();
        snapshot_files(
            &discover_test_files_with_cache_report(
                &repo,
                &t,
                None,
                &cfg,
                &DiscoveryOptions::default(),
                &ExplicitDiscoveryEnv {
                    disable_plugin_autoload: true,
                    disable_plugin_cache: true,
                    disable_shared_discovery_cache: disable_shared,
                    ..ExplicitDiscoveryEnv::default()
                },
            )
            .expect("depth cutoff cycle discover")
            .files,
        )
    };

    // Sequential check in both orders (`a` then `x`, and `x` then `a`).
    let seq_unshared = run_mode(&[], true);
    let seq_shared_ax = run_mode(
        &[
            "tests/test_00_a.py",
            "tests/test_01_x.py",
            "tests/test_02_both_ax.py",
            "tests/test_03_both_xa.py",
        ],
        false,
    );
    let seq_shared_xa = run_mode(
        &[
            "tests/test_01_x.py",
            "tests/test_00_a.py",
            "tests/test_03_both_xa.py",
            "tests/test_02_both_ax.py",
        ],
        false,
    );
    assert_eq!(seq_shared_ax, seq_unshared);
    assert_eq!(seq_shared_xa, seq_unshared);
    let flag = |snaps: &[FileSnapshot], rel: &str| {
        snaps
            .iter()
            .find(|s| s.rel_path == rel)
            .unwrap()
            .has_module_fixture
    };
    assert!(
        flag(&seq_unshared, "tests/test_00_a.py"),
        "A -> B(2) -> ... -> X(7) -> B(8) must hit depth >= 8 cutoff"
    );
    assert!(
        !flag(&seq_unshared, "tests/test_01_x.py"),
        "X -> B(2) -> ... -> X(7) must terminate on active_stack cycle without cutoff"
    );

    // Parallel (`>= 64` files) deterministic parity over 5 iterations.
    for i in 0..70 {
        let (mod_name, fn_name) = if i % 2 == 0 {
            ("cyc_a", "test_pa")
        } else {
            ("cyc_x", "test_px")
        };
        fs::write(
            repo.join(format!("tests/test_par_{i:02}.py")),
            format!("from {mod_name} import VALUE\ndef {fn_name}(): pass\n"),
        )
        .unwrap();
    }
    let par_unshared = run_mode(&[], true);
    for iter in 0..5 {
        let par_shared = run_mode(&[], false);
        assert_eq!(
            par_shared, par_unshared,
            "parallel shared vs unshared diverged on iter {iter}"
        );
    }
}

/// Regression test for #214: dense mutually-recursive package graphs with repeated single-symbol
/// relative imports (`from .m0 import sym_i`) and `depth >= 8` cutoffs must reuse `LocalFixtureMemo`
/// and `SharedDiscoveryCache` entries instead of hanging at 100% CPU, while keeping fail-closed
/// invariants intact for cyclic packages and `has_conftest_plugin_registration` helpers.
#[test]
fn dense_cyclic_package_with_repeated_imports_completes_fast_and_fails_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    fs::create_dir_all(repo.join("lib/dense_pkg")).unwrap();
    fs::create_dir_all(repo.join("lib/tiny_clean")).unwrap();
    fs::create_dir_all(repo.join("lib/tiny_mut")).unwrap();
    fs::create_dir_all(repo.join("tests/plain")).unwrap();
    fs::create_dir_all(repo.join("tests/pkg_cyc")).unwrap();
    fs::create_dir_all(repo.join("tests/pkg_mut_named")).unwrap();
    fs::create_dir_all(repo.join("tests/pkg_mut_star")).unwrap();
    fs::create_dir_all(repo.join("tests/pkg_mut_attr")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\"lib\"]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();

    // 1. Dense 12-module mutually-recursive package with 30 repeated single-symbol imports in
    //    `__init__.py` (matching the `sqlalchemy.testing` / `sqlalchemy` layout).
    let mut init_src = String::new();
    for i in 0..30 {
        init_src.push_str(&format!("from .m0 import sym_{i}\n"));
    }
    for j in 1..12 {
        init_src.push_str(&format!("from .m{j} import sym_0 as m{j}_sym\n"));
    }
    fs::write(repo.join("lib/dense_pkg/__init__.py"), init_src).unwrap();
    for i in 0..12 {
        let mut src = String::from("from __future__ import annotations\n");
        src.push_str("from . import m0\n");
        for off in 1..=6 {
            let tgt = (i + off) % 12;
            if tgt != i {
                src.push_str(&format!("from .m{tgt} import sym_0 as ref_{off}\n"));
            }
        }
        src.push_str("import dense_pkg\n");
        for k in 0..30 {
            src.push_str(&format!("sym_{k} = {k}\n"));
        }
        src.push_str("def helper():\n");
        src.push_str(&format!("    from .m{} import sym_1\n", (i + 7) % 12));
        src.push_str("    return sym_1\n");
        fs::write(repo.join(format!("lib/dense_pkg/m{i}.py")), src).unwrap();
    }

    // 2. Clean 2-node cycle with 25 repeated single-symbol imports: must memoize cleanly without
    //    tripping the dense-cycle cutoff or falsely flagging `has_module_fixture`.
    fs::write(repo.join("lib/tiny_clean/__init__.py"), "").unwrap();
    let mut clean_a = String::new();
    for i in 0..25 {
        clean_a.push_str(&format!("from .b import val_{i}\n"));
    }
    clean_a.push_str("ANCHOR = 1\n");
    let mut clean_b = String::from("from .a import ANCHOR\n");
    for i in 0..25 {
        clean_b.push_str(&format!("val_{i} = {i}\n"));
    }
    fs::write(repo.join("lib/tiny_clean/a.py"), clean_a).unwrap();
    fs::write(repo.join("lib/tiny_clean/b.py"), clean_b).unwrap();

    // 3. Helper module whose module-level execution already sets `has_conftest_plugin_registration`:
    //    skipping Step 2 must still fail closed for named, wildcard, and attribute-binding callers
    //    invoked from a pre-collection hook (`pytest_collect_file`).
    fs::write(repo.join("lib/tiny_mut/__init__.py"), "").unwrap();
    fs::write(
        repo.join("lib/tiny_mut/mod_reg.py"),
        concat!(
            "def _side_effect():\n",
            "    globals()['x'] = 1\n",
            "_side_effect()\n",
            "def helper():\n",
            "    return None\n",
        ),
    )
    .unwrap();

    // Test files outside package conftests.
    fs::write(
        repo.join("tests/plain/test_dense_init.py"),
        "from dense_pkg import sym_0\nfrom dense_pkg.m3 import sym_1\ndef test_dense(): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/plain/test_dense_sub.py"),
        "from dense_pkg.m5 import sym_2\nfrom dense_pkg.m9 import sym_3\ndef test_sub(): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/plain/test_tiny_clean.py"),
        "from tiny_clean.a import ANCHOR\ndef test_clean(): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/plain/test_isolated.py"),
        "def test_iso(): pass\n",
    )
    .unwrap();

    // Package conftest importing the dense cycle: must promote `tests/pkg_cyc`.
    fs::write(repo.join("tests/pkg_cyc/__init__.py"), "").unwrap();
    fs::write(
        repo.join("tests/pkg_cyc/conftest.py"),
        "from dense_pkg import sym_0\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/pkg_cyc/test_in_pkg.py"),
        "def test_pkg(): pass\n",
    )
    .unwrap();

    // Package conftests consuming `tiny_mut.mod_reg` via named, wildcard, and attribute bindings
    // inside a pre-collection hook.
    for (dir, import_line, call_expr) in [
        (
            "tests/pkg_mut_named",
            "from tiny_mut.mod_reg import helper",
            "helper()",
        ),
        (
            "tests/pkg_mut_star",
            "from tiny_mut.mod_reg import *",
            "helper()",
        ),
        (
            "tests/pkg_mut_attr",
            "import tiny_mut.mod_reg as mr\nh = mr.helper",
            "h()",
        ),
    ] {
        fs::write(repo.join(dir).join("__init__.py"), "").unwrap();
        fs::write(
            repo.join(dir).join("conftest.py"),
            format!("{import_line}\ndef pytest_collect_file(file_path, parent):\n    return {call_expr}\n"),
        )
        .unwrap();
        fs::write(repo.join(dir).join("test_hook.py"), "def test_h(): pass\n").unwrap();
    }

    let cfg = PyrnConfig::load_from_dir(repo);
    let run = |disable_shared: bool| {
        let start = std::time::Instant::now();
        let report = discover_test_files_with_cache_report(
            repo,
            &[],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &ExplicitDiscoveryEnv {
                disable_plugin_autoload: true,
                disable_plugin_cache: true,
                disable_shared_discovery_cache: disable_shared,
                ..ExplicitDiscoveryEnv::default()
            },
        )
        .expect("discover dense cyclic package");
        (report.files, start.elapsed())
    };

    let (shared_files, shared_elapsed) = run(false);
    let (unshared_files, unshared_elapsed) = run(true);
    assert!(
        shared_elapsed < std::time::Duration::from_secs(5),
        "shared dense-cycle discovery took too long: {shared_elapsed:?}"
    );
    assert!(
        unshared_elapsed < std::time::Duration::from_secs(5),
        "unshared dense-cycle discovery took too long: {unshared_elapsed:?}"
    );

    for (mode, files) in [("shared", &shared_files), ("unshared", &unshared_files)] {
        let by_rel = |rel: &str| {
            files
                .iter()
                .find(|f| f.rel_path == rel)
                .unwrap_or_else(|| panic!("{mode}: missing {rel}"))
        };
        assert!(
            by_rel("tests/plain/test_dense_init.py").has_module_fixture,
            "{mode}: dense cyclic import must fail closed"
        );
        assert!(
            by_rel("tests/plain/test_dense_sub.py").has_module_fixture,
            "{mode}: dense cyclic submodule import must fail closed"
        );
        assert!(
            !by_rel("tests/plain/test_tiny_clean.py").has_module_fixture,
            "{mode}: clean 2-node repeated cycle must remain parallel-safe"
        );
        assert!(
            !by_rel("tests/plain/test_isolated.py").has_module_fixture,
            "{mode}: unrelated sibling must remain parallel-safe"
        );
        assert_eq!(
            by_rel("tests/pkg_cyc/test_in_pkg.py").package_fixture_roots,
            vec!["tests/pkg_cyc".to_owned()],
            "{mode}: package conftest importing dense cycle must fail closed on package root"
        );
        for pkg in [
            "tests/pkg_mut_named",
            "tests/pkg_mut_star",
            "tests/pkg_mut_attr",
        ] {
            let f = by_rel(&format!("{pkg}/test_hook.py"));
            assert_eq!(
                f.package_fixture_roots,
                vec![pkg.to_owned()],
                "{mode}: {pkg} must preserve fail-closed package root"
            );
            assert!(
                f.has_module_fixture,
                "{mode}: {pkg} pre-collection hook calling mod_reg helper must fail closed"
            );
        }
    }
    assert_eq!(
        snapshot_files(&shared_files),
        snapshot_files(&unshared_files),
        "shared vs unshared discovery snapshots must match"
    );
}

/// Regression test for #215: deep diamond in-repo DAGs with lazy function-body import cycles
/// stay bounded, share parsed module lines across depths without leaking non-conftest cache
/// entries into `conftest.py` scans, preserve fail-closed `pytest_collect_file` hook detection,
/// and reuse persistent `pytest11` entry-point / plugin caches across identical repeated runs.
#[test]
fn test_file_imports_skip_conftest_reg_and_reuse_caches_across_runs() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let site_dir = tmp.path().join("site_packages");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(repo.join("src/app_pkg")).unwrap();
    fs::create_dir_all(repo.join("tests/plain")).unwrap();
    fs::create_dir_all(repo.join("tests/pkg_conftest")).unwrap();
    fs::create_dir_all(site_dir.join("demo_ext-1.0.dist-info")).unwrap();

    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\"src\"]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();

    // External pytest11 plugin for verifying warm cross-run cache hits on identical inputs.
    fs::write(
        site_dir.join("demo_ext-1.0.dist-info/entry_points.txt"),
        "[pytest11]\ndemo_ext = demo_ext_plugin\n",
    )
    .unwrap();
    fs::write(
        site_dir.join("demo_ext_plugin.py"),
        "import pytest\n@pytest.fixture\ndef ext_fn_fixture():\n    return 1\n",
    )
    .unwrap();

    // Acyclic 10-layer top-level diamond DAG with lazy function-body back-edges + mutation.
    fs::write(repo.join("src/app_pkg/__init__.py"), "").unwrap();
    for i in 0..10 {
        let mut src = String::from("\"\"\"Module scope helper docstring.\"\"\"\n");
        if i + 1 < 10 {
            src.push_str(&format!("from app_pkg.layer{} import VAL as V1\n", i + 1));
        }
        if i + 2 < 10 {
            src.push_str(&format!("from app_pkg.layer{} import VAL as V2\n", i + 2));
        }
        src.push_str(&format!("VAL = {i}\n"));
        src.push_str(&format!(
            "def lazy_fn_{i}():\n    from app_pkg.layer0 import VAL as root_v\n    return root_v\n"
        ));
        if i == 3 {
            src.push_str(
                "def lazy_mut():\n    from app_pkg.layer9 import do_mut\n    return do_mut()\n",
            );
        }
        if i == 9 {
            src.push_str("def do_mut():\n    globals()['injected'] = 1\n");
        }
        fs::write(repo.join(format!("src/app_pkg/layer{i}.py")), src).unwrap();
    }

    // Helper with a pre-collection hook calling an imported pure function: even under
    // `track_conftest_registration = false`, Step 1 must fail closed instead of marking
    // un-scanned imported helpers clean.
    fs::write(
        repo.join("src/app_pkg/pure_helper.py"),
        "def pure_fn():\n    return None\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/app_pkg/hook_mod.py"),
        concat!(
            "from app_pkg.pure_helper import pure_fn\n",
            "def pytest_collect_file(file_path, parent):\n",
            "    return pure_fn()\n",
        ),
    )
    .unwrap();

    // Clean module with same-file base-class inheritance (must remain parallel-safe).
    fs::write(
        repo.join("src/app_pkg/clean_bases.py"),
        concat!(
            "import unittest\n",
            "class Base(unittest.TestCase):\n",
            "    pass\n",
            "class Mid(Base):\n",
            "    flag = True\n",
            "class Stateless(unittest.TestCase):\n",
            "    def val(self):\n",
            "        return 7\n",
        ),
    )
    .unwrap();

    // Class-body imports inside modules imported by test files: `scan_class_body_import_part`
    // uses `scan_imported_module_for_conftest_reg` to set `dynamic_module_scope`, so transitive
    // `import leaf` and Step-1b module-level helper mutations must still fail closed while clean
    // class-body imports stay parallel-safe.
    fs::write(repo.join("src/app_pkg/leaf_mut.py"), "globals()['x'] = 1\n").unwrap();
    fs::write(
        repo.join("src/app_pkg/mid_imp.py"),
        "import app_pkg.leaf_mut\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/app_pkg/holder_chain.py"),
        "class Holder:\n    import app_pkg.mid_imp\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/app_pkg/mut_step1b.py"),
        "def _inj():\n    globals()['x'] = 1\n_inj()\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/app_pkg/holder_step1b.py"),
        "class Holder:\n    import app_pkg.mut_step1b\n",
    )
    .unwrap();
    fs::write(repo.join("src/app_pkg/clean_leaf.py"), "CONST = 42\n").unwrap();
    fs::write(
        repo.join("src/app_pkg/holder_clean.py"),
        "class Holder:\n    import app_pkg.clean_leaf\n",
    )
    .unwrap();

    fs::write(
        repo.join("tests/plain/test_00_dag_a.py"),
        "from app_pkg.layer0 import VAL\nfrom app_pkg.layer3 import lazy_mut\ndef test_a(): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/plain/test_01_dag_b.py"),
        "from app_pkg.layer1 import VAL\nfrom app_pkg.layer2 import VAL as V\ndef test_b(): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/plain/test_02_hook_mod.py"),
        "from app_pkg.hook_mod import pytest_collect_file\ndef test_hm(): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/plain/test_03_clean.py"),
        "from app_pkg.clean_bases import Stateless\nclass TestClean(Stateless):\n    def test_c(self): pass\n",
    )
    .unwrap();
    // Seed `SharedDiscoveryCache` with `track_conftest_registration = false` entries for
    // `mid_imp` and `mut_step1b` before the `holder_*` class-body import tests run.
    fs::write(
        repo.join("tests/plain/test_03b_seed_false.py"),
        "from app_pkg.mid_imp import leaf_mut\nfrom app_pkg.mut_step1b import _inj\ndef test_sf(): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/plain/test_04_cls_chain.py"),
        "from app_pkg.holder_chain import *\ndef test_cc(): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/plain/test_05_cls_step1b.py"),
        "from app_pkg.holder_step1b import *\ndef test_cs(): pass\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/plain/test_06_cls_clean.py"),
        "from app_pkg.holder_clean import *\ndef test_cl(): pass\n",
    )
    .unwrap();

    // Package conftest importing `lazy_mut` from `layer3`: `SharedDiscoveryCache` entry created
    // with `track_conftest_registration = false` must never bleed into `conftest.py` (`true`).
    fs::write(repo.join("tests/pkg_conftest/__init__.py"), "").unwrap();
    fs::write(
        repo.join("tests/pkg_conftest/conftest.py"),
        "from app_pkg.layer3 import lazy_mut\ndef pytest_configure(config):\n    lazy_mut()\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/pkg_conftest/test_pkg.py"),
        "def test_p(): pass\n",
    )
    .unwrap();

    let cfg = PyrnConfig::load_from_dir(&repo);
    let pp = join_pythonpath(&[&site_dir]);
    let run = |disable_shared: bool| {
        let start = std::time::Instant::now();
        let report = discover_test_files_with_cache_report(
            &repo,
            &[],
            None,
            &cfg,
            &DiscoveryOptions::default(),
            &ExplicitDiscoveryEnv {
                pythonpath: Some(&pp),
                cache_dir: Some(&cache_dir),
                disable_plugin_autoload: false,
                disable_plugin_cache: false,
                disable_shared_discovery_cache: disable_shared,
                ..ExplicitDiscoveryEnv::default()
            },
        )
        .expect("discover #215 fixture");
        (report, start.elapsed())
    };

    let (cold, cold_elapsed) = run(false);
    let (warm, warm_elapsed) = run(false);
    let (unshared, unshared_elapsed) = run(true);
    for (label, elapsed) in [
        ("cold", cold_elapsed),
        ("warm", warm_elapsed),
        ("unshared", unshared_elapsed),
    ] {
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "{label} discovery exceeded bound: {elapsed:?}"
        );
    }

    assert_eq!(cold.cache_counters.ep_misses, 1);
    assert_eq!(cold.cache_counters.ep_hits, 0);
    assert_eq!(cold.cache_counters.plugin_misses, 1);
    assert_eq!(cold.cache_counters.plugin_hits, 0);
    assert_eq!(warm.cache_counters.ep_hits, 1);
    assert_eq!(warm.cache_counters.ep_misses, 0);
    assert_eq!(warm.cache_counters.plugin_hits, 1);
    assert_eq!(warm.cache_counters.plugin_misses, 0);

    assert_eq!(snapshot_files(&cold.files), snapshot_files(&warm.files));
    assert_eq!(snapshot_files(&cold.files), snapshot_files(&unshared.files));

    let by_rel = |rel: &str| {
        cold.files
            .iter()
            .find(|f| f.rel_path == rel)
            .unwrap_or_else(|| panic!("missing {rel}"))
    };
    assert!(
        by_rel("tests/plain/test_00_dag_a.py").has_module_fixture,
        "10-layer DAG hits depth >= 8 cutoff and must fail closed"
    );
    assert!(
        by_rel("tests/plain/test_02_hook_mod.py").has_module_fixture,
        "imported module with pytest_collect_file calling un-scanned helper must fail closed"
    );
    assert!(
        !by_rel("tests/plain/test_03_clean.py").has_module_fixture,
        "same-file unittest base classes must stay parallel-safe"
    );
    assert!(
        by_rel("tests/plain/test_04_cls_chain.py").has_module_fixture,
        "class-body import of transitive `import leaf_mut` must fail closed"
    );
    assert!(
        by_rel("tests/plain/test_05_cls_step1b.py").has_module_fixture,
        "class-body import of Step-1b mutating helper must fail closed"
    );
    assert!(
        !by_rel("tests/plain/test_06_cls_clean.py").has_module_fixture,
        "class-body import of clean module must stay parallel-safe"
    );
    assert_eq!(
        by_rel("tests/pkg_conftest/test_pkg.py").package_fixture_roots,
        vec!["tests/pkg_conftest".to_owned()],
        "conftest.py lazy-import mutation via layer3 must still fail closed on package root"
    );
}
