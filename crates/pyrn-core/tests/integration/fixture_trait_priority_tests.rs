//! Regression tests for transitive fixture traits/taints, `SmartFixtureScoped` fail-closed
//! `autouse` & `@pytest_asyncio.fixture` chains, `module_to_path` `source_roots` priority &
//! collision safety, static module/helper/fixture taint propagation, aliased `pytest.mark`,
//! indirect `TestCase` base classes, and safe-doc `unresolved_namespace` suppression (#155).

use std::collections::BTreeMap;

use pyrn_core::{
    CacheSafety, ChangedFileSpec, ChangedSymbols, ConfidenceTier, DependencyGraph,
    DynamicTestTrace, DynamicTraceFile, DynamicTraceIndex, GraphConfig, InMemoryTree, PlanOptions,
    base_nodeid, plan_python_tests,
};

fn cache_key_record(
    tree: &InMemoryTree,
    dynamic: Option<&DynamicTraceIndex>,
    nodeid: &str,
    tier: ConfidenceTier,
) -> pyrn_core::TestCacheKeyRecord {
    let cfg = GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(tree));
    let graph = DependencyGraph::build(tree, dynamic, cfg);
    graph
        .compute_all_cache_keys(&BTreeMap::new(), tier)
        .into_iter()
        .find(|entry| entry.nodeid == nodeid)
        .unwrap_or_else(|| panic!("missing cache key for {nodeid}"))
}

fn assert_selects_and_invalidates(
    label: &str,
    before: &InMemoryTree,
    after: &InMemoryTree,
    dynamic: Option<&DynamicTraceIndex>,
    expected_file: &str,
    expected_nodeid: &str,
) {
    let plan = plan_python_tests(Some(before), after, dynamic, &PlanOptions::default());
    assert!(
        plan.selected_files.iter().any(|f| f == expected_file),
        "{label}: expected {expected_file} in selected_files, got {:?}",
        plan.selected_files
    );
    for tier in [
        ConfidenceTier::StrictImpacted,
        ConfidenceTier::TransitiveImpacted,
        ConfidenceTier::FullVerified,
    ] {
        let k_before = cache_key_record(before, dynamic, expected_nodeid, tier).cache_key;
        let k_after = cache_key_record(after, dynamic, expected_nodeid, tier).cache_key;
        assert_ne!(
            k_before, k_after,
            "{label}: expected CAS cache key invalidation under {tier:?}"
        );
    }
}

#[test]
fn transitive_fixture_django_traits_db_conditional_autouse_and_taints_propagate() {
    let mut base = InMemoryTree::default();
    base.insert(
        ".pyrn.toml",
        b"tainted_fixtures = [\"external_redis\"]\ntainted_markers = [\"live_stripe\"]\n".to_vec(),
    );
    base.insert("manage.py", b"# django marker\n".to_vec());
    base.insert("myproj/__init__.py", Vec::new());
    base.insert("myproj/settings.py", b"SECRET_KEY = 'v1'\n".to_vec());
    base.insert("myapp/__init__.py", Vec::new());
    base.insert("myapp/models.py", b"class User:\n    VER = 1\n".to_vec());
    base.insert(
        "myapp/migrations/0001_initial.py",
        b"class Migration:\n    VER = 1\n".to_vec(),
    );
    base.insert("myapp/admin.py", b"ADMIN_VER = 1\n".to_vec());
    base.insert("myapp/urls.py", b"URLS_VER = 1\n".to_vec());
    base.insert("myapp/tenant_seed.py", b"SEED_VER = 1\n".to_vec());
    base.insert("templates/profile.html", b"<h1>v1</h1>\n".to_vec());
    base.insert(
        "templates/admin/user_change.html",
        b"<h1>admin v1</h1>\n".to_vec(),
    );
    base.insert(
        "tests/conftest.py",
        br#"import pytest

@pytest.fixture
def sample_user(db):
    return "alice"

@pytest.fixture
def authed_client(client):
    return client

@pytest.fixture
def admin_session(admin_client):
    return admin_client

@pytest.fixture
def external_redis():
    return "redis://localhost"

@pytest.fixture
def redis_session(external_redis):
    return external_redis

@pytest.fixture(autouse=True)
def _seed_db_tenants(request):
    markers = {"django_db", "transactional_db"}
    if not any(m in request.keywords for m in markers):
        return
    import myapp.tenant_seed
    return myapp.tenant_seed.SEED_VER
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_profile.py",
        b"def test_p(sample_user, authed_client):\n    assert sample_user == 'alice'\n".to_vec(),
    );
    base.insert(
        "tests/test_admin_panel.py",
        b"def test_adm(admin_session):\n    assert admin_session is not None\n".to_vec(),
    );
    base.insert(
        "tests/test_mixed.py",
        br#"def test_pure():
    assert 1 + 1 == 2

def test_impure(redis_session):
    assert redis_session is not None
"#
        .to_vec(),
    );

    // 1. Transitive `sample_user(db)` and `authed_client(client)` propagate Django DB, settings,
    //    URLs/templates, AND unlock the DB-conditional `_seed_db_tenants` autouse fixture!
    for (label, target_path, new_bytes, expected_test, expected_nodeid) in [
        (
            "transitive db -> models.py",
            "myapp/models.py",
            b"class User:\n    VER = 2\n".as_slice(),
            "tests/test_profile.py",
            "tests/test_profile.py::test_p",
        ),
        (
            "transitive db -> migrations",
            "myapp/migrations/0001_initial.py",
            b"class Migration:\n    VER = 2\n".as_slice(),
            "tests/test_profile.py",
            "tests/test_profile.py::test_p",
        ),
        (
            "transitive db -> settings.py",
            "myproj/settings.py",
            b"SECRET_KEY = 'v2'\n".as_slice(),
            "tests/test_profile.py",
            "tests/test_profile.py::test_p",
        ),
        (
            "transitive client -> urls.py",
            "myapp/urls.py",
            b"URLS_VER = 2\n".as_slice(),
            "tests/test_profile.py",
            "tests/test_profile.py::test_p",
        ),
        (
            "transitive client -> templates/profile.html",
            "templates/profile.html",
            b"<h1>v2</h1>\n".as_slice(),
            "tests/test_profile.py",
            "tests/test_profile.py::test_p",
        ),
        (
            "transitive db unlocks DB-conditional autouse local import",
            "myapp/tenant_seed.py",
            b"SEED_VER = 2\n".as_slice(),
            "tests/test_profile.py",
            "tests/test_profile.py::test_p",
        ),
        (
            "transitive admin_client -> admin.py",
            "myapp/admin.py",
            b"ADMIN_VER = 2\n".as_slice(),
            "tests/test_admin_panel.py",
            "tests/test_admin_panel.py::test_adm",
        ),
    ] {
        let mut after = base.clone();
        after.insert(target_path, new_bytes.to_vec());
        assert_selects_and_invalidates(label, &base, &after, None, expected_test, expected_nodeid);
        let plan = plan_python_tests(Some(&base), &after, None, &PlanOptions::default());
        assert!(
            !plan
                .selected_files
                .iter()
                .any(|f| f == "tests/test_mixed.py"),
            "{label}: non-DB test_mixed.py must stay pruned, got {:?}",
            plan.selected_files
        );
    }

    // 2. Deleting sole Django category files (`find_deleted_django_dependents`) also selects
    //    transitive fixture consumers!
    for (deleted_path, expected_test) in [
        ("myapp/models.py", "tests/test_profile.py"),
        ("myapp/urls.py", "tests/test_profile.py"),
        ("myapp/admin.py", "tests/test_admin_panel.py"),
    ] {
        let mut after_del = base.clone();
        after_del.remove(deleted_path);
        let del_plan = plan_python_tests(Some(&base), &after_del, None, &PlanOptions::default());
        assert!(
            del_plan.selected_files.iter().any(|f| f == expected_test),
            "deleting {deleted_path} must select {expected_test}, got {:?}",
            del_plan.selected_files
        );
    }

    // 3. Per-test transitive `tainted_fixtures`: `test_impure(redis_session)` is `TaintedAlwaysRun`
    //    with `fixture:external_redis`, while `test_pure` in the SAME file remains cacheable!
    let pure_rec = cache_key_record(
        &base,
        None,
        "tests/test_mixed.py::test_pure",
        ConfidenceTier::StrictImpacted,
    );
    let impure_rec = cache_key_record(
        &base,
        None,
        "tests/test_mixed.py::test_impure",
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(pure_rec.safety, CacheSafety::DeterministicCacheable);
    assert!(
        matches!(
            &impure_rec.safety,
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r == "fixture:external_redis")
        ),
        "expected fixture:external_redis taint, got {:?}",
        impure_rec.safety
    );
}

#[test]
fn dynamic_trace_index_retains_fixtures_and_markers_and_enforces_traits_and_taints() {
    assert_eq!(
        base_nodeid("tests/routes/[id]/test_route.py::TestRoute::test_get[case-1]"),
        "tests/routes/[id]/test_route.py::TestRoute::test_get"
    );

    let mut base = InMemoryTree::default();
    base.insert(
        ".pyrn.toml",
        b"tainted_fixtures = [\"ext_broker\"]\ntainted_markers = [\"live_gateway\"]\n".to_vec(),
    );
    base.insert("manage.py", b"# django\n".to_vec());
    base.insert("myapp/__init__.py", Vec::new());
    base.insert("myapp/models.py", b"MODEL_V = 1\n".to_vec());
    base.insert("myapp/dyn_helper.py", b"HELPER_V = 1\n".to_vec());
    base.insert(
        "tests/conftest.py",
        br#"import pytest

@pytest.fixture
def dyn_db_fixture(db):
    import myapp.dyn_helper
    return myapp.dyn_helper.HELPER_V

@pytest.fixture
def ext_broker():
    return "amqp://localhost"

@pytest.fixture
def broker_client(ext_broker):
    return ext_broker
"#
        .to_vec(),
    );
    base.insert(
        "tests/routes/[id]/test_route.py",
        br#"def test_dynamic_req(request):
    assert request is not None

def test_marked():
    assert True
"#
        .to_vec(),
    );

    let trace = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        tests: vec![
            DynamicTestTrace {
                nodeid: "tests/routes/[id]/test_route.py::test_dynamic_req[v1]".to_owned(),
                file_path: "tests/routes/[id]/test_route.py".to_owned(),
                outcome: "passed".to_owned(),
                fixtures: vec!["dyn_db_fixture".to_owned(), "broker_client".to_owned()],
                ..DynamicTestTrace::default()
            },
            DynamicTestTrace {
                nodeid: "tests/routes/[id]/test_route.py::test_marked".to_owned(),
                file_path: "tests/routes/[id]/test_route.py".to_owned(),
                outcome: "passed".to_owned(),
                markers: vec!["live_gateway".to_owned()],
                ..DynamicTestTrace::default()
            },
        ],
        ..DynamicTraceFile::default()
    });

    let base_agg = &trace.by_base_nodeid["tests/routes/[id]/test_route.py::test_dynamic_req"];
    assert!(base_agg.fixtures.contains("dyn_db_fixture"));
    assert!(base_agg.fixtures.contains("broker_client"));
    assert!(
        trace.by_test_file["tests/routes/[id]/test_route.py"]
            .markers
            .contains("live_gateway")
    );

    // Dynamically requested `dyn_db_fixture` wires both `myapp/models.py` (via transitive `db`)
    // and `myapp/dyn_helper.py` (via fixture local import)!
    let mut after_models = base.clone();
    after_models.insert("myapp/models.py", b"MODEL_V = 2\n".to_vec());
    assert_selects_and_invalidates(
        "dynamic getfixturevalue -> db -> models.py",
        &base,
        &after_models,
        Some(&trace),
        "tests/routes/[id]/test_route.py",
        "tests/routes/[id]/test_route.py::test_dynamic_req",
    );

    let mut after_helper = base.clone();
    after_helper.insert("myapp/dyn_helper.py", b"HELPER_V = 2\n".to_vec());
    assert_selects_and_invalidates(
        "dynamic getfixturevalue -> local import",
        &base,
        &after_helper,
        Some(&trace),
        "tests/routes/[id]/test_route.py",
        "tests/routes/[id]/test_route.py::test_dynamic_req",
    );

    let dyn_req_rec = cache_key_record(
        &base,
        Some(&trace),
        "tests/routes/[id]/test_route.py::test_dynamic_req",
        ConfidenceTier::StrictImpacted,
    );
    assert!(
        matches!(
            &dyn_req_rec.safety,
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r == "fixture:ext_broker")
        ),
        "expected transitive dynamic fixture taint, got {:?}",
        dyn_req_rec.safety
    );

    let marked_rec = cache_key_record(
        &base,
        Some(&trace),
        "tests/routes/[id]/test_route.py::test_marked",
        ConfidenceTier::StrictImpacted,
    );
    assert!(
        matches!(
            &marked_rec.safety,
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r == "marker:live_gateway")
        ),
        "expected dynamic marker taint, got {:?}",
        marked_rec.safety
    );
}

#[test]
fn smart_fixture_scoped_fails_closed_on_dynamic_autouse_async_fixtures_and_pre_guard_imports() {
    // 1. Non-literal `autouse=ENABLE_TENANCY` and `**FIXTURE_OPTS` fail closed (`autouse = true`).
    for dec_line in [
        "@pytest.fixture(autouse=ENABLE_TENANCY)",
        "@pytest.fixture(**FIXTURE_OPTS)",
        "@pytest.fixture(*FIXTURE_ARGS)",
    ] {
        let mut base = InMemoryTree::default();
        base.insert("src/__init__.py", Vec::new());
        base.insert("src/tenancy.py", b"TENANT = 'v1'\n".to_vec());
        base.insert(
            "tests/sub/conftest.py",
            format!(
                "import pytest\nENABLE_TENANCY = True\nFIXTURE_OPTS = {{'autouse': True}}\nFIXTURE_ARGS = ('function',)\n{dec_line}\ndef _auto_tenant():\n    import src.tenancy\n    return src.tenancy.TENANT\n"
            )
            .into_bytes(),
        );
        base.insert(
            "tests/sub/test_api.py",
            b"def test_ok():\n    assert True\n".to_vec(),
        );
        base.insert(
            "tests/sub/test_explicit.py",
            b"def test_exp(_auto_tenant):\n    assert _auto_tenant is not None\n".to_vec(),
        );
        let mut after = base.clone();
        after.insert("src/tenancy.py", b"TENANT = 'v2'\n".to_vec());
        let plan = plan_python_tests(Some(&base), &after, None, &PlanOptions::default());
        assert_eq!(
            plan.impact.effective_tier,
            ConfidenceTier::StrictImpacted,
            "{dec_line}: expected StrictImpacted without FullVerified fallback"
        );
        assert_selects_and_invalidates(
            dec_line,
            &base,
            &after,
            None,
            "tests/sub/test_api.py",
            "tests/sub/test_api.py::test_ok",
        );
    }

    // 2. `@pytest_asyncio.fixture` (direct, module-aliased, and from-imported) preserves fixture
    //    chains across `SmartFixtureScoped`.
    for (imports, async_dec) in [
        (
            "import pytest\nimport pytest_asyncio\n",
            "@pytest_asyncio.fixture",
        ),
        (
            "import pytest\nimport pytest_asyncio as pa\n",
            "@pa.fixture(scope='function')",
        ),
        (
            "import pytest\nfrom pytest_asyncio import fixture as async_fx\n",
            "@async_fx",
        ),
    ] {
        let mut base = InMemoryTree::default();
        base.insert("src/__init__.py", Vec::new());
        base.insert("src/pool.py", b"POOL_SIZE = 4\n".to_vec());
        base.insert(
            "tests/sub/conftest.py",
            format!(
                "{imports}@pytest.fixture\ndef db_pool():\n    import src.pool\n    return src.pool.POOL_SIZE\n\n{async_dec}\nasync def async_client(db_pool):\n    return db_pool\n"
            )
            .into_bytes(),
        );
        base.insert(
            "tests/sub/test_async.py",
            b"async def test_endpoint(async_client):\n    assert async_client == 4\n".to_vec(),
        );
        base.insert(
            "tests/sub/test_unrelated.py",
            b"def test_u():\n    assert True\n".to_vec(),
        );

        let mut after = base.clone();
        after.insert("src/pool.py", b"POOL_SIZE = 8\n".to_vec());
        assert_selects_and_invalidates(
            async_dec,
            &base,
            &after,
            None,
            "tests/sub/test_async.py",
            "tests/sub/test_async.py::test_endpoint",
        );
        let plan = plan_python_tests(Some(&base), &after, None, &PlanOptions::default());
        assert_eq!(plan.selected_files, vec!["tests/sub/test_async.py"]);
    }

    // 2b. Unrelated imported decorators named `fixture` (`from src.bootstrap import fixture` or
    //     stacked unknown decorators alongside `@pytest.fixture`) are NOT treated as pytest
    //     fixtures and retain their dependency edges under `SmartFixtureScoped`.
    for (label, conftest_src) in [
        (
            "non-pytest from-imported fixture decorator",
            "from src.bootstrap import fixture\n\n@fixture\ndef _boot():\n    import src.data\n",
        ),
        (
            "stacked eager decorator alongside @pytest.fixture",
            "import pytest\nfrom src.bootstrap import eager_run\n\n@eager_run\n@pytest.fixture\ndef _boot():\n    import src.data\n",
        ),
    ] {
        let mut base = InMemoryTree::default();
        base.insert("src/__init__.py", Vec::new());
        base.insert(
            "src/bootstrap.py",
            b"def fixture(fn):\n    fn()\n    return fn\n\ndef eager_run(fn):\n    fn()\n    return fn\n"
                .to_vec(),
        );
        base.insert("src/data.py", b"DATA = 1\n".to_vec());
        base.insert("tests/sub/conftest.py", conftest_src.as_bytes().to_vec());
        base.insert(
            "tests/sub/test_consumer.py",
            b"def test_c():\n    assert True\n".to_vec(),
        );
        let mut after = base.clone();
        after.insert("src/data.py", b"DATA = 2\n".to_vec());
        let plan = plan_python_tests(Some(&base), &after, None, &PlanOptions::default());
        assert_eq!(
            plan.impact.effective_tier,
            ConfidenceTier::StrictImpacted,
            "{label}: expected StrictImpacted"
        );
        assert_selects_and_invalidates(
            label,
            &base,
            &after,
            None,
            "tests/sub/test_consumer.py",
            "tests/sub/test_consumer.py::test_c",
        );
    }

    // 3. `is_db_conditional_fixture_body`: pre-guard imports, positive/inverted DB polarity
    //    (`if request.node.get_closest_marker("django_db"): return`), double negation, and
    //    unused `markers` bindings with unrelated `if` conditions MUST all fail closed (`false`)
    //    so non-DB tests still observe edits to their local imports!
    for (label, fixture_body) in [
        (
            "import preceding DB early-return guard",
            "    import src.eager_hook\n    markers = {'django_db', 'transactional_db'}\n    if not any(m in request.keywords for m in markers):\n        return\n",
        ),
        (
            "positive DB marker polarity skips DB tests and runs import on non-DB tests",
            "    if request.node.get_closest_marker('django_db'):\n        return\n    import src.eager_hook\n",
        ),
        (
            "double-negated DB marker polarity runs import on non-DB tests",
            "    if not not request.node.get_closest_marker('django_db'):\n        return\n    import src.eager_hook\n",
        ),
        (
            "unused db markers variable with unrelated early-return condition",
            "    markers = {'django_db', 'transactional_db'}\n    if False:\n        return\n    import src.eager_hook\n",
        ),
        (
            "mixed non-DB marker in markers set can fail early-return on non-DB test",
            "    markers = {'django_db', 'custom_non_db_mark'}\n    if not any(m in request.keywords for m in markers):\n        return\n    import src.eager_hook\n",
        ),
        (
            "attribute mutation preceding DB early-return guard",
            "    request.flag = True\n    if not request.node.get_closest_marker('django_db'):\n        return\n    import src.eager_hook\n",
        ),
        (
            "impure call assignment preceding DB early-return guard",
            "    _x = id(request)\n    if not request.node.get_closest_marker('django_db'):\n        return\n    import src.eager_hook\n",
        ),
    ] {
        let mut base = InMemoryTree::default();
        base.insert("src/__init__.py", Vec::new());
        base.insert("src/eager_hook.py", b"HOOK = 1\n".to_vec());
        base.insert(
            "tests/sub/conftest.py",
            format!(
                "import pytest\n\n@pytest.fixture(autouse=True)\ndef _leaky_db_guard(request):\n{fixture_body}"
            )
            .into_bytes(),
        );
        base.insert(
            "tests/sub/test_plain.py",
            b"def test_plain():\n    assert True\n".to_vec(),
        );
        base.insert(
            "tests/sub/test_db.py",
            b"import pytest\n\n@pytest.mark.django_db\ndef test_with_db(db):\n    assert db is not None\n".to_vec(),
        );
        let mut after = base.clone();
        after.insert("src/eager_hook.py", b"HOOK = 2\n".to_vec());
        let plan = plan_python_tests(Some(&base), &after, None, &PlanOptions::default());
        assert_eq!(
            plan.impact.effective_tier,
            ConfidenceTier::StrictImpacted,
            "{label}: expected StrictImpacted without FullVerified fallback"
        );
        assert_selects_and_invalidates(
            label,
            &base,
            &after,
            None,
            "tests/sub/test_plain.py",
            "tests/sub/test_plain.py::test_plain",
        );
    }

    // Conversely, verified negative/absence DB guards (`is None`, `not in`, `.isdisjoint`)
    // cleanly prune local imports for non-DB tests while still selecting DB tests!
    for valid_guard in [
        "    if request.node.get_closest_marker('django_db') is None:\n        return\n    import src.db_only\n",
        "    if 'django_db' not in request.keywords and 'db' not in request.fixturenames:\n        return\n    import src.db_only\n",
        "    markers = {'django_db', 'transactional_db'}\n    if markers.isdisjoint(request.keywords):\n        return\n    import src.db_only\n",
    ] {
        let mut base = InMemoryTree::default();
        base.insert("src/__init__.py", Vec::new());
        base.insert("src/db_only.py", b"VAL = 1\n".to_vec());
        base.insert(
            "tests/sub/conftest.py",
            format!(
                "import pytest\n\n@pytest.fixture(autouse=True)\ndef _valid_db_guard(request):\n{valid_guard}"
            )
            .into_bytes(),
        );
        base.insert(
            "tests/sub/test_plain.py",
            b"def test_plain():\n    assert True\n".to_vec(),
        );
        base.insert(
            "tests/sub/test_db.py",
            b"import pytest\n\n@pytest.mark.django_db\ndef test_with_db(db):\n    assert db is not None\n".to_vec(),
        );
        let mut after = base.clone();
        after.insert("src/db_only.py", b"VAL = 2\n".to_vec());
        let plan = plan_python_tests(Some(&base), &after, None, &PlanOptions::default());
        assert_eq!(
            plan.impact.effective_tier,
            ConfidenceTier::StrictImpacted,
            "expected StrictImpacted for valid guard:\n{valid_guard}"
        );
        assert_eq!(
            plan.selected_files,
            vec!["tests/sub/test_db.py"],
            "verified negative DB guard should prune non-DB test while selecting DB test for:\n{valid_guard}",
        );
        let plain_before = cache_key_record(
            &base,
            None,
            "tests/sub/test_plain.py::test_plain",
            ConfidenceTier::StrictImpacted,
        )
        .cache_key;
        let plain_after = cache_key_record(
            &after,
            None,
            "tests/sub/test_plain.py::test_plain",
            ConfidenceTier::StrictImpacted,
        )
        .cache_key;
        assert_eq!(
            plain_before, plain_after,
            "verified negative DB guard should preserve CAS cache key for non-DB test"
        );
        assert_selects_and_invalidates(
            "valid DB guard still selects DB test",
            &base,
            &after,
            None,
            "tests/sub/test_db.py",
            "tests/sub/test_db.py::test_with_db",
        );
    }
}

#[test]
fn module_to_path_ranks_source_roots_ahead_of_alphabetical_root_and_wires_collisions() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"prio\"\n[tool.pytest.ini_options]\npythonpath = [\"src\"]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    // Root `"app/calc.py"` sorts lexicographically before `"src/app/calc.py"` (`'a' < 's'`).
    base.insert("app/__init__.py", Vec::new());
    base.insert("app/calc.py", b"def compute():\n    return 1\n".to_vec());
    base.insert("src/app/__init__.py", Vec::new());
    base.insert(
        "src/app/calc.py",
        b"def compute():\n    return 10\n".to_vec(),
    );
    base.insert(
        "tests/helper_bare.py",
        b"def unused():\n    return 0\n".to_vec(),
    );
    base.insert(
        "tests/local_helper.py",
        b"def fetch():\n    return 'v1'\n".to_vec(),
    );
    base.insert(
        "tests/test_calc.py",
        b"from app.calc import compute\ndef test_c():\n    assert compute() == 10\n".to_vec(),
    );
    base.insert(
        "tests/test_legacy.py",
        b"import src.app.calc\ndef test_leg():\n    assert src.app.calc.compute() == 10\n".to_vec(),
    );
    base.insert(
        "tests/test_mock_sibling.py",
        b"from unittest import mock\ndef test_m():\n    with mock.patch('local_helper.fetch', return_value='v2'):\n        assert True\n"
            .to_vec(),
    );

    let cfg = GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&base));
    let graph = DependencyGraph::build(&base, None, cfg);
    assert_eq!(
        graph.module_to_path.get("app.calc").map(String::as_str),
        Some("src/app/calc.py"),
        "`src/` source root must win `module_to_path[\"app.calc\"]` over alphabetical `app/calc.py`"
    );
    assert!(
        !graph.has_pure_static_import_closure("tests/test_calc.py"),
        "colliding module paths must fail closed for pure static import closure"
    );

    // Editing `src/app/calc.py` MUST select `tests/test_calc.py` (`from app.calc import compute`)!
    let mut edit_src = base.clone();
    edit_src.insert(
        "src/app/calc.py",
        b"def compute():\n    return 20\n".to_vec(),
    );
    assert_selects_and_invalidates(
        "edit primary src/app/calc.py",
        &base,
        &edit_src,
        None,
        "tests/test_calc.py",
        "tests/test_calc.py::test_c",
    );

    // Editing colliding `app/calc.py` ALSO selects `tests/test_calc.py` fail-closed!
    let mut edit_root = base.clone();
    edit_root.insert("app/calc.py", b"def compute():\n    return 2\n".to_vec());
    assert_selects_and_invalidates(
        "edit colliding root app/calc.py",
        &base,
        &edit_root,
        None,
        "tests/test_calc.py",
        "tests/test_calc.py::test_c",
    );

    // Editing bare sibling `tests/local_helper.py` selects `tests/test_mock_sibling.py` via
    // `resolve_explicit_module_ref` sibling fallback!
    let mut edit_sib = base.clone();
    edit_sib.insert(
        "tests/local_helper.py",
        b"def fetch():\n    return 'v2'\n".to_vec(),
    );
    assert_selects_and_invalidates(
        "mock.patch bare sibling in non-package tests/",
        &base,
        &edit_sib,
        None,
        "tests/test_mock_sibling.py",
        "tests/test_mock_sibling.py::test_m",
    );
}

#[test]
fn module_and_helper_taints_aliased_pytest_mark_indirect_testcase_and_safe_doc_namespace() {
    let mut base = InMemoryTree::default();
    base.insert(".pyrn.toml", b"tainted_markers = [\"live_net\"]\n".to_vec());
    base.insert("README.md", b"# Docs v1\n".to_vec());
    base.insert(".gitignore", b"*.pyc\n".to_vec());
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"demo\"\n[tool.ruff]\nline-length = 88\n".to_vec(),
    );
    base.insert("manage.py", b"# django\n".to_vec());
    base.insert("myapp/__init__.py", Vec::new());
    base.insert("myapp/models.py", b"M = 1\n".to_vec());
    base.insert(
        "myapp/eager_boot.py",
        b"import subprocess\nsubprocess.run(['echo', 'boot'])\nVAL = 1\n".to_vec(),
    );
    base.insert(
        "myapp/hub.py",
        br#"import subprocess

def pure_add(a, b):
    return a + b

def run_deploy():
    subprocess.run(["echo", "deploy"])
    return True

if __name__ == "__main__":
    subprocess.run(["echo", "cli"])
"#
        .to_vec(),
    );
    base.insert(
        "myapp/reflector.py",
        b"def get_dyn(obj, name):\n    return getattr(obj, name)\n".to_vec(),
    );
    base.insert(
        "tests/base_cases.py",
        br#"import subprocess
from pytest import mark
import django.test as dt

@mark.live_net
class ApiSuiteBase(dt.TestCase):
    def setUp(self):
        subprocess.run(["echo", "setup"])
"#
        .to_vec(),
    );
    // Class name `UserEndpointSuite` does NOT start with `Test*`, yet inherits transitively from
    // `ApiSuiteBase(django.test.TestCase)`!
    base.insert(
        "tests/test_endpoints.py",
        br#"from tests.base_cases import ApiSuiteBase

class MidSuite(ApiSuiteBase):
    pass

class UserEndpointSuite(MidSuite):
    def test_list_users(self):
        assert True
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_aliased_mark.py",
        br#"from pytest import mark as m

@m.django_db
def test_db_via_alias():
    assert True
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_taints.py",
        br#"from myapp.eager_boot import VAL
from myapp.hub import pure_add, run_deploy

def test_eager_import_tainted():
    assert VAL == 1

def test_called_helper_tainted():
    assert run_deploy()

def test_hub_pure_untainted():
    assert pure_add(2, 3) == 5
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_pure_hub_only.py",
        b"from myapp.hub import pure_add\ndef test_only_pure():\n    assert pure_add(1, 2) == 3\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_reflect.py",
        b"from myapp.reflector import get_dyn\ndef test_ref():\n    assert get_dyn(object(), '__class__') is not None\n"
            .to_vec(),
    );

    // 1. Indirect `UserEndpointSuite` (no `Test*` prefix) is discovered AND inherits `django_db`,
    //    `live_net` marker taint, and `ApiSuiteBase.setUp`'s `call:subprocess.run` taint!
    let endpoint_rec = cache_key_record(
        &base,
        None,
        "tests/test_endpoints.py::UserEndpointSuite::test_list_users",
        ConfidenceTier::StrictImpacted,
    );
    assert!(
        matches!(
            &endpoint_rec.safety,
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r == "marker:live_net")
                    && reasons.iter().any(|r| r == "call:subprocess.run")
        ),
        "expected inherited marker:live_net and call:subprocess.run taints, got {:?}",
        endpoint_rec.safety
    );

    // 2. Editing `myapp/models.py` selects BOTH `tests/test_endpoints.py` (indirect `dt.TestCase`)
    //    AND `tests/test_aliased_mark.py` (`@m.django_db`)!
    let mut after_models = base.clone();
    after_models.insert("myapp/models.py", b"M = 2\n".to_vec());
    assert_selects_and_invalidates(
        "indirect Django TestCase -> models.py",
        &base,
        &after_models,
        None,
        "tests/test_endpoints.py",
        "tests/test_endpoints.py::UserEndpointSuite::test_list_users",
    );
    assert_selects_and_invalidates(
        "aliased @m.django_db -> models.py",
        &base,
        &after_models,
        None,
        "tests/test_aliased_mark.py",
        "tests/test_aliased_mark.py::test_db_via_alias",
    );

    // 3. Module-scope `eager_boot.py` and imported `run_deploy` taint `test_taints.py`, while
    //    `test_pure_hub_only.py` (`from myapp.hub import pure_add`, where `hub.py` also has an
    //    uncalled `run_deploy` and `if __name__ == "__main__": subprocess.run(...)`) stays
    //    `DeterministicCacheable`!
    let eager_rec = cache_key_record(
        &base,
        None,
        "tests/test_taints.py::test_eager_import_tainted",
        ConfidenceTier::StrictImpacted,
    );
    assert!(matches!(
        &eager_rec.safety,
        CacheSafety::TaintedAlwaysRun { reasons }
            if reasons.iter().any(|r| r == "call:subprocess.run")
    ));
    let pure_hub_rec = cache_key_record(
        &base,
        None,
        "tests/test_pure_hub_only.py::test_only_pure",
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(pure_hub_rec.safety, CacheSafety::DeterministicCacheable);

    // 4. Editing/deleting unreferenced `README.md`, `.gitignore`, or `[tool.ruff]` in
    //    `pyproject.toml` (`NonGlobalAssetOnly`) suppresses `unresolved_namespace` selection on
    //    `tests/test_reflect.py`!
    let mut edit_readme = base.clone();
    edit_readme.insert("README.md", b"# Docs v2\n".to_vec());
    let readme_plan = plan_python_tests(Some(&base), &edit_readme, None, &PlanOptions::default());
    assert!(
        !readme_plan
            .selected_files
            .iter()
            .any(|f| f == "tests/test_reflect.py"),
        "unreferenced README.md edit must not select unresolved_namespace test: {:?}",
        readme_plan.impact
    );

    let mut del_readme = base.clone();
    del_readme.remove("README.md");
    let del_readme_plan =
        plan_python_tests(Some(&base), &del_readme, None, &PlanOptions::default());
    assert!(
        !del_readme_plan
            .selected_files
            .iter()
            .any(|f| f == "tests/test_reflect.py"),
        "unreferenced README.md deletion must not select unresolved_namespace test: {:?}",
        del_readme_plan.impact
    );

    let mut edit_ruff = base.clone();
    edit_ruff.insert(
        "pyproject.toml",
        b"[project]\nname = \"demo\"\n[tool.ruff]\nline-length = 100\n".to_vec(),
    );
    let ruff_plan = plan_python_tests(Some(&base), &edit_ruff, None, &PlanOptions::default());
    assert!(
        ruff_plan.selected_files.is_empty(),
        "linter-only pyproject.toml edit must not select unresolved_namespace test: {:?}",
        ruff_plan.impact
    );

    // Unrelated `.py` comment-only edits outside `tests/test_reflect.py`'s executable closure
    // do NOT globally fan out to `tests/test_reflect.py` (#188 closure-scoped reflection).
    let cfg = GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&base));
    let graph = DependencyGraph::build(&base, None, cfg);
    let py_comment_impact = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::with_symbols(
            "myapp/hub.py",
            ChangedSymbols::None,
        )],
        ConfidenceTier::StrictImpacted,
    );
    assert!(
        !py_comment_impact
            .impacted
            .iter()
            .any(|i| i.test_file == "tests/test_reflect.py"),
        "unrelated .py ChangedSymbols::None must not globally fan out to tests/test_reflect.py"
    );
}

#[test]
fn unused_conftest_helpers_do_not_taint_subtree_while_active_fixtures_hooks_and_preambles_do() {
    let mut base = InMemoryTree::default();
    base.insert("myapp/__init__.py", Vec::new());
    base.insert(
        "myapp/net_helpers.py",
        br#"import subprocess

def run_remote_cmd():
    return subprocess.run(["echo", "remote"], check=False)

def pure_calc(x):
    return x * 2
"#
        .to_vec(),
    );
    base.insert(
        "tests/conftest.py",
        br#"import socket
import pytest
from myapp.net_helpers import pure_calc, run_remote_cmd

def _open_stripe():
    return socket.create_connection(("api.stripe.com", 443))

@pytest.fixture(name="stripe_conn")
def _build_stripe():
    return _open_stripe()

@pytest.fixture
def remote_runner():
    return run_remote_cmd()

@pytest.fixture
def sample_cfg():
    return {"doubled": pure_calc(21)}
"#
        .to_vec(),
    );
    base.insert(
        "tests/sub/test_subtree.py",
        br#"def test_completely_pure():
    assert 1 + 1 == 2

def test_uses_pure_fixture(sample_cfg):
    assert sample_cfg["doubled"] == 42

def test_uses_stripe(stripe_conn):
    assert stripe_conn is not None

def test_uses_remote(remote_runner):
    assert remote_runner is not None
"#
        .to_vec(),
    );

    // Simulate a warm file-granularity trace (`--cache` default without `--trace-symbols`)
    // where `tests/conftest.py` was recorded in `executed_py_files`.
    let warm_trace = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        tests: vec![DynamicTestTrace {
            nodeid: "tests/sub/test_subtree.py::test_uses_pure_fixture".to_string(),
            file_path: "tests/sub/test_subtree.py".to_string(),
            outcome: "passed".to_string(),
            executed_py_files: vec![
                "tests/sub/test_subtree.py".to_string(),
                "tests/conftest.py".to_string(),
            ],
            fixtures: vec!["sample_cfg".to_string()],
            ..DynamicTestTrace::default()
        }],
        ..DynamicTraceFile::default()
    });

    for dyn_opt in [None, Some(&warm_trace)] {
        for tier in [
            ConfidenceTier::StrictImpacted,
            ConfidenceTier::TransitiveImpacted,
            ConfidenceTier::FullVerified,
        ] {
            let pure_rec = cache_key_record(
                &base,
                dyn_opt,
                "tests/sub/test_subtree.py::test_completely_pure",
                tier,
            );
            assert_eq!(
                pure_rec.safety,
                CacheSafety::DeterministicCacheable,
                "unused conftest helper must not taint pure test under {tier:?} (dyn={})",
                dyn_opt.is_some()
            );

            let pure_fx_rec = cache_key_record(
                &base,
                dyn_opt,
                "tests/sub/test_subtree.py::test_uses_pure_fixture",
                tier,
            );
            assert_eq!(
                pure_fx_rec.safety,
                CacheSafety::DeterministicCacheable,
                "unused conftest helper must not taint sibling pure-fixture test under {tier:?} (dyn={})",
                dyn_opt.is_some()
            );

            let stripe_rec = cache_key_record(
                &base,
                dyn_opt,
                "tests/sub/test_subtree.py::test_uses_stripe",
                tier,
            );
            assert!(
                matches!(
                    &stripe_rec.safety,
                    CacheSafety::TaintedAlwaysRun { reasons }
                        if reasons.iter().any(|r| r == "network:socket.create_connection")
                ),
                "expected network taint on test requesting stripe_conn under {tier:?}, got {:?}",
                stripe_rec.safety
            );

            let remote_rec = cache_key_record(
                &base,
                dyn_opt,
                "tests/sub/test_subtree.py::test_uses_remote",
                tier,
            );
            assert!(
                matches!(
                    &remote_rec.safety,
                    CacheSafety::TaintedAlwaysRun { reasons }
                        if reasons.iter().any(|r| r == "call:subprocess.run")
                ),
                "expected subprocess taint on test requesting remote_runner under {tier:?}, got {:?}",
                remote_rec.safety
            );
        }
    }

    // Conversely, a `pytest_runtest_setup` hook or module-preamble call in `conftest.py` executes
    // for every subtree test and MUST taint `test_completely_pure`!
    for conftest_global_taint in [
        "import socket\ndef _open():\n    return socket.create_connection(('example.com', 443))\ndef pytest_runtest_setup(item):\n    _open()\n",
        "import socket\ndef _open():\n    return socket.create_connection(('example.com', 443))\n_EAGER = _open()\n",
    ] {
        let mut hooked = base.clone();
        hooked.insert(
            "tests/conftest.py",
            conftest_global_taint.as_bytes().to_vec(),
        );
        let rec = cache_key_record(
            &hooked,
            None,
            "tests/sub/test_subtree.py::test_completely_pure",
            ConfidenceTier::StrictImpacted,
        );
        assert!(
            matches!(
                &rec.safety,
                CacheSafety::TaintedAlwaysRun { reasons }
                    if reasons.iter().any(|r| r == "network:socket.create_connection")
            ),
            "expected conftest hook/preamble taint on subtree test, got {:?}",
            rec.safety
        );
    }
}

#[test]
fn class_owned_autouse_and_named_fixtures_scope_strictly_to_owning_classes_and_subclasses() {
    let mut base = InMemoryTree::default();
    base.insert(
        ".pyrn.toml",
        b"tainted_fixtures = [\"live_server\"]\n".to_vec(),
    );
    base.insert("tests/__init__.py", Vec::new());
    base.insert(
        "tests/conftest.py",
        br#"import pytest

@pytest.fixture
def live_server():
    return "http://127.0.0.1:8001"

@pytest.fixture
def helper():
    return "pure-conftest-helper"
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_class_scope.py",
        br#"import socket
import pytest

def _open_live_sock():
    return socket.create_connection(("example.com", 443))

def test_module_pure():
    assert 1 + 1 == 2

def test_module_with_helper(helper):
    assert helper == "pure-conftest-helper"

class TestSiblingPure:
    def test_sib(self, helper):
        assert helper == "pure-conftest-helper"

class TestLive:
    @pytest.fixture(autouse=True)
    def _server(self, live_server):
        return live_server

    @pytest.fixture
    def helper(self):
        return _open_live_sock()

    def test_live(self):
        assert True

class TestSubLive(TestLive):
    def test_sub_live(self):
        assert True
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_cross_sub.py",
        br#"from tests.test_class_scope import TestLive

def test_unrelated_in_cross_file():
    assert True

class TestCrossSub(TestLive):
    def test_cross(self):
        assert True
"#
        .to_vec(),
    );

    for tier in [
        ConfidenceTier::StrictImpacted,
        ConfidenceTier::TransitiveImpacted,
        ConfidenceTier::FullVerified,
    ] {
        for pure_nodeid in [
            "tests/test_class_scope.py::test_module_pure",
            "tests/test_class_scope.py::test_module_with_helper",
            "tests/test_class_scope.py::TestSiblingPure::test_sib",
            "tests/test_cross_sub.py::test_unrelated_in_cross_file",
        ] {
            let rec = cache_key_record(&base, None, pure_nodeid, tier);
            assert_eq!(
                rec.safety,
                CacheSafety::DeterministicCacheable,
                "class-owned TestLive fixtures must not leak to {pure_nodeid} under {tier:?}, got {:?}",
                rec.safety
            );
        }

        for live_nodeid in [
            "tests/test_class_scope.py::TestLive::test_live",
            "tests/test_class_scope.py::TestSubLive::test_sub_live",
            "tests/test_cross_sub.py::TestCrossSub::test_cross",
        ] {
            let rec = cache_key_record(&base, None, live_nodeid, tier);
            assert!(
                matches!(
                    &rec.safety,
                    CacheSafety::TaintedAlwaysRun { reasons }
                        if reasons.iter().any(|r| r == "fixture:live_server")
                ),
                "expected class-owned _server(live_server) taint on {live_nodeid} under {tier:?}, got {:?}",
                rec.safety
            );
        }
    }
}
