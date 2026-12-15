use pyrn_core::{
    ConfidenceTier, DynamicTestTrace, DynamicTraceFile, DynamicTraceIndex, InMemoryTree,
    PlanOptions, TestPlan, plan_python_tests,
};

const TEST: &str = "tests/test_mixed.py";
const CLIENT: &str = "tests/test_mixed.py::test_client";
const PLAIN: &str = "tests/test_mixed.py::test_plain";
const CONF: &str = "tests/conftest.py";
const FIXTURES: &str = r#"import pytest

@pytest.fixture
def value():
    from provider import number
    return number()

@pytest.fixture
def client(value):
    return value

@pytest.fixture(autouse=True)
def guard():
    from checks import valid
    assert valid()
"#;

fn suite(eager: bool) -> InMemoryTree {
    let mut tree = InMemoryTree::default();
    let contents = if eager {
        format!(
            "from provider import number\n{}",
            FIXTURES.replace("    from provider import number\n", "")
        )
    } else {
        FIXTURES.to_owned()
    };
    tree.insert(CONF, contents.into_bytes());
    tree.insert("provider.py", b"def number():\n    return 42\n".to_vec());
    tree.insert("checks.py", b"def valid():\n    return True\n".to_vec());
    tree.insert(TEST, b"def test_client(client):\n    assert client == 42\n\ndef test_plain():\n    assert True\n".to_vec());
    tree
}

fn key<'a>(plan: &'a TestPlan, id: &str) -> &'a str {
    &plan
        .cache_keys
        .iter()
        .find(|k| k.nodeid == id)
        .unwrap()
        .cache_key
}

#[test]
fn fixture_provider_follows_transitive_consumers_through_plans_and_keys() {
    for eager in [false, true] {
        let mut base = suite(eager);
        base.insert(
            "tests/test_other.py",
            b"def test_other():\n    assert True\n".to_vec(),
        );
        let mut edited = base.clone();
        edited.insert("provider.py", b"def number():\n    return 43\n".to_vec());
        let opts = PlanOptions::default();
        let old = plan_python_tests(Some(&base), &base, None, &opts);
        let changed = plan_python_tests(Some(&base), &edited, None, &opts);
        assert_eq!(changed.selected_files, [TEST], "eager={eager} {changed:?}");
        assert_eq!(
            changed.selected_nodeids,
            [CLIENT],
            "eager={eager} {changed:?}"
        );
        assert_eq!(changed.metrics.tests_selected, 1);
        assert_eq!(changed.impact.impacted[0].test_count, 1);
        assert_ne!(key(&old, CLIENT), key(&changed, CLIENT));
        for id in [PLAIN, "tests/test_other.py::test_other"] {
            assert_eq!(key(&old, id), key(&changed, id), "eager={eager} {id}");
        }

        edited.insert("checks.py", b"def valid():\n    return False\n".to_vec());
        let shared = plan_python_tests(Some(&base), &edited, None, &opts);
        assert_eq!(shared.selected_nodeids.len(), 3);
        assert_ne!(key(&changed, PLAIN), key(&shared, PLAIN));
        assert!(shared.impact.selected_nodeids_by_file.is_empty());
    }
}

#[test]
fn fixture_uncertainty_keeps_shared_selection_and_invalidation() {
    for (path, source) in [
        (CONF, FIXTURES.replace("@pytest.fixture\ndef value", "@pytest.fixture(scope='session')\ndef value")),
        (CONF, format!("{FIXTURES}\ndef pytest_configure(config):\n    pass\n")),
        (CONF, format!("{FIXTURES}\n@pytest.fixture\ndef value():\n    return 'override'\n")),
        (TEST, "import pytest\n@pytest.mark.parametrize('arg', [1, 2])\ndef test_client(client, arg):\n    assert client\n\ndef test_plain():\n    assert True\n".to_owned()),
        (TEST, "def test_client(client):\n    assert client\n\ndef test_plain(request):\n    assert request.getfixturevalue('client')\n".to_owned()),
        (TEST, "def test_client(client):\n    assert client\n\ndef test_plain():\n    exec('pass')\n".to_owned()),
        (TEST, "import provider\ndef test_client(client):\n    assert client\n\ndef test_plain():\n    assert provider.number()\n".to_owned()),
        ("pytest.ini", "[pytest]\nusefixtures = client\n".to_owned()),
        (CONF, FIXTURES.replace("@pytest.fixture\ndef client", "@custom\n@pytest.fixture\ndef client")),
        (CONF, format!("{FIXTURES}\nfrom checks import client\n")),
        (CONF, format!("{FIXTURES}\nfrom checks import pytest\n")),
        ("pytest.py", "def fixture():\n    return 42\n".to_owned()),
    ] {
        let mut base = suite(false);
        base.insert(path, source.as_bytes().to_vec());
        let mut edited = base.clone();
        edited.insert("provider.py", b"def number():\n    return 43\n".to_vec());
        let opts = PlanOptions::default();
        let before = plan_python_tests(Some(&base), &base, None, &opts);
        let after = plan_python_tests(Some(&base), &edited, None, &opts);
        assert_eq!(after.selected_nodeids, [CLIENT, PLAIN], "{source}");
        assert_ne!(key(&before, PLAIN), key(&after, PLAIN), "{source}");
    }
}

#[test]
fn eager_import_errors_and_incomplete_traces_never_hide_siblings() {
    let base = suite(true);
    for src in [
        "raise RuntimeError('failed during collection')\n",
        "def renamed():\n    return 42\n",
    ] {
        let mut broken = base.clone();
        broken.insert("provider.py", src.as_bytes().to_vec());
        let plan = plan_python_tests(Some(&base), &broken, None, &PlanOptions::default());
        assert_eq!(plan.selected_nodeids, [CLIENT, PLAIN]);
        let repaired = plan_python_tests(Some(&broken), &base, None, &PlanOptions::default());
        assert_eq!(repaired.selected_nodeids, [CLIENT, PLAIN], "repair {src}");
    }
    let changed_only = PlanOptions {
        explicit_changed: Some(vec![pyrn_core::ChangedFileSpec::all("provider.py")]),
        ..PlanOptions::default()
    };
    assert_eq!(
        plan_python_tests(None, &base, None, &changed_only).selected_nodeids,
        [CLIENT, PLAIN]
    );
    let mut edited = base.clone();
    edited.insert("provider.py", b"def number():\n    return 43\n".to_vec());
    let partial = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        tests: vec![DynamicTestTrace {
            nodeid: CLIENT.to_owned(),
            file_path: TEST.to_owned(),
            outcome: "passed".to_owned(),
            ..DynamicTestTrace::default()
        }],
        ..DynamicTraceFile::default()
    });
    for (tier, trace) in [
        (ConfidenceTier::StrictImpacted, Some(&partial)),
        (ConfidenceTier::TransitiveImpacted, None),
        (ConfidenceTier::FullVerified, None),
    ] {
        let opts = PlanOptions {
            tier,
            ..PlanOptions::default()
        };
        let plan = plan_python_tests(Some(&base), &edited, trace, &opts);
        assert_eq!(plan.selected_nodeids, [CLIENT, PLAIN]);
    }
}
#[test]
fn fixture_selection_respects_runtime_requests_and_observed_siblings() {
    let mut base = suite(false);
    base.insert(
        "tests/test_other.py",
        b"def test_other():\n    assert True\n".to_vec(),
    );
    let mut edited = base.clone();
    edited.insert("provider.py", b"def number():\n    return 7\n".to_vec());
    for (key, val, n) in [
        ("PYTEST_ADDOPTS", "-o usefixtures=client", 3),
        ("PYTEST_PLUGINS", "plugin", 3),
        ("UNRELATED", "1", 1),
    ] {
        let mut opts = PlanOptions::default();
        opts.env_values.insert(key.into(), val.into());
        let plan = plan_python_tests(Some(&base), &edited, None, &opts);
        assert_eq!(plan.selected_nodeids.len(), n, "{key} {plan:?}");
    }

    let mut traces = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        monitoring_backend: "sys.monitoring+audit+environ+symbols".into(),
        tests: [CLIENT, PLAIN]
            .iter()
            .map(|id| DynamicTestTrace {
                nodeid: (*id).to_owned(),
                file_path: TEST.to_owned(),
                outcome: "passed".to_owned(),
                read_assets: vec!["provider.py".into()],
                ..DynamicTestTrace::default()
            })
            .collect(),
        ..DynamicTraceFile::default()
    });
    let plan = plan_python_tests(Some(&base), &edited, Some(&traces), &PlanOptions::default());
    assert_eq!(plan.selected_nodeids, [CLIENT, PLAIN]);
    traces.by_base_nodeid.remove(PLAIN);
    let stale = plan_python_tests(Some(&base), &edited, Some(&traces), &PlanOptions::default());
    assert_eq!(stale.selected_nodeids, [CLIENT, PLAIN]);
    for tree in [&mut base, &mut edited] {
        tree.insert("pytest.ini", b"[pytest]\nusefixtures = client\n".to_vec());
    }
    let shared = plan_python_tests(Some(&base), &edited, None, &PlanOptions::default());
    assert_eq!(shared.selected_nodeids.len(), 3);
}

#[test]
fn provider_chains_keep_startup_changes_and_unresolved_imports_shared() {
    for eager in [false, true] {
        let mut base = suite(eager);
        base.insert(
            "provider.py",
            b"from helpers.wrapper import number\n".to_vec(),
        );
        base.insert("helpers/__init__.py", Vec::new());
        base.insert(
            "helpers/wrapper.py",
            b"from .values import add\ndef number():\n    return add(2)\n".to_vec(),
        );
        base.insert(
            "helpers/values.py",
            b"OFFSET = 40\ndef add(x):\n    return x + OFFSET\n".to_vec(),
        );
        let mut changed = base.clone();
        changed.insert(
            "helpers/values.py",
            b"OFFSET = 41\ndef add(x):\n    return x + OFFSET\n".to_vec(),
        );
        let opts = PlanOptions::default();
        let plan = plan_python_tests(Some(&base), &changed, None, &opts);
        assert_eq!(plan.selected_nodeids, [CLIENT], "eager={eager} {plan:?}");
        let before = plan_python_tests(Some(&base), &base, None, &opts);
        assert_eq!(key(&plan, PLAIN), key(&before, PLAIN));
        assert_ne!(key(&plan, CLIENT), key(&before, CLIENT));
        for (path, source) in [
            ("helpers/__init__.py", "print('initializing package')\n"),
            (
                "helpers/wrapper.py",
                "from .missing import add\ndef number(): return add(2)\n",
            ),
            (
                "helpers/values.py",
                "OFFSET = int('40')\ndef add(x): return x + OFFSET\n",
            ),
            (
                "helpers/values.py",
                "from provider import number\ndef add(x): return x\n",
            ),
            ("helpers/values.py", "def renamed(x): return x + 40\n"),
            ("helpers/values.py", "raise ValueError('oops')\n"),
        ] {
            let mut bad = base.clone();
            bad.insert(path, source.as_bytes().to_vec());
            let plan = plan_python_tests(Some(&bad), &changed, None, &opts);
            assert_eq!(
                plan.selected_nodeids,
                [CLIENT, PLAIN],
                "repair {path} {source}"
            );
            let plan = plan_python_tests(Some(&changed), &bad, None, &opts);
            assert_eq!(
                plan.selected_nodeids,
                [CLIENT, PLAIN],
                "introduce {path} {source}"
            );
        }
    }
}

#[test]
fn implicit_plugin_requests_cover_files_without_static_parameters() {
    for (path, source) in [
        (
            CONF,
            format!("{FIXTURES}\npytest_plugins = ['external_plugin']\n"),
        ),
        (
            CONF,
            format!("{FIXTURES}\ndef pytest_collection_modifyitems(items):\n    pass\n"),
        ),
        ("pytest.ini", "[pytest]\npythonpath = ../extra\n".to_owned()),
        ("pytest.ini", "[pytest]\nusefixtures = client\n".to_owned()),
    ] {
        let mut base = suite(false);
        base.insert(path, source.as_bytes().to_vec());
        base.insert(
            "tests/test_other.py",
            b"def test_other(): assert True\n".to_vec(),
        );
        let graph =
            pyrn_core::DependencyGraph::build(&base, None, pyrn_core::GraphConfig::default());
        assert!(graph.config.project.implicit_fixture_requests, "{source}");
        let mut edited = base.clone();
        edited.insert("provider.py", b"def number(): return 20\n".to_vec());
        let opts = PlanOptions::default();
        let before = plan_python_tests(Some(&base), &base, None, &opts);
        let after = plan_python_tests(Some(&base), &edited, None, &opts);
        assert_eq!(after.selected_nodeids.len(), 3, "{source}");
        let sibling = "tests/test_other.py::test_other";
        assert_ne!(key(&after, sibling), key(&before, sibling), "{source}");
    }
}

#[test]
fn eager_import_evidence_does_not_override_actual_calls_or_incomplete_traces() {
    let before = suite(true);
    let mut after = before.clone();
    after.insert("provider.py", b"def number(): return 20\n".to_vec());
    for case in ["loader", "legacy", "call", "no-body", "failed"] {
        let trace = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            monitoring_backend: "sys.monitoring+audit+environ+symbols".to_owned(),
            tests: [CLIENT, PLAIN]
                .into_iter()
                .map(|id| {
                    let mut record = DynamicTestTrace {
                        nodeid: id.to_owned(),
                        file_path: TEST.to_owned(),
                        outcome: "passed".to_owned(),
                        executed_py_files: vec![TEST.to_owned()],
                        executed_symbols: vec![id.to_owned(), "provider.py::<module>".to_owned()],
                        read_assets: vec!["provider.py".to_owned()],
                        ..DynamicTestTrace::default()
                    };
                    if id == PLAIN {
                        if case != "legacy" {
                            record
                                .verified_fixture_imports
                                .insert("provider.py".to_owned());
                        }
                        match case {
                            "call" => record
                                .executed_symbols
                                .push("provider.py::number".to_owned()),
                            "no-body" => record.executed_py_files.clear(),
                            "failed" => record.outcome = "failed".to_owned(),
                            _ => {}
                        }
                    }
                    record
                })
                .collect(),
            ..DynamicTraceFile::default()
        });
        let opts = PlanOptions::default();
        let plan = plan_python_tests(Some(&before), &after, Some(&trace), &opts);
        if case == "loader" {
            assert_eq!(plan.selected_nodeids, [CLIENT], "{plan:?}");
        } else {
            assert_eq!(plan.selected_nodeids, [CLIENT, PLAIN], "{case}");
        }
    }
}
