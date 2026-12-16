use pyrn_core::{
    CacheSafety, ConfidenceTier, DynamicTestTrace, DynamicTraceFile, DynamicTraceIndex,
    InMemoryTree, PlanOptions, TestPlan, plan_python_tests,
};

const TEST: &str = "tests/test_value.py";
const TEST_SOURCE: &str = "from mod import value\ndef test_value():\n    assert value() == 1\n";

fn tree(files: &[(&str, &str)]) -> InMemoryTree {
    let mut tree = InMemoryTree::default();
    for (path, source) in files {
        tree.insert(*path, source.as_bytes().to_vec());
    }
    tree.insert(TEST, TEST_SOURCE.as_bytes().to_vec());
    tree
}

fn plan(
    base: &InMemoryTree,
    candidate: &InMemoryTree,
    tier: ConfidenceTier,
    trace: Option<&DynamicTraceIndex>,
) -> TestPlan {
    plan_python_tests(
        Some(base),
        candidate,
        trace,
        &PlanOptions {
            tier,
            ..PlanOptions::default()
        },
    )
}

fn assert_change(base: &InMemoryTree, path: &str, replacement: &str, tainted: bool) {
    let mut candidate = base.clone();
    candidate.insert(path, replacement.as_bytes().to_vec());
    for trace in [
        None,
        Some(DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            tests: vec![DynamicTestTrace {
                nodeid: format!("{TEST}::test_value"),
                file_path: TEST.to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec!["mod.py".to_owned()],
                executed_symbols: vec!["mod.py::value".to_owned()],
                ..DynamicTestTrace::default()
            }],
            ..DynamicTraceFile::default()
        })),
    ] {
        for tier in [
            ConfidenceTier::StrictImpacted,
            ConfidenceTier::TransitiveImpacted,
            ConfidenceTier::FullVerified,
        ] {
            let before = plan(base, base, tier, trace.as_ref());
            let after = plan(base, &candidate, tier, trace.as_ref());
            assert!(
                after.selected_files.iter().any(|f| f == TEST),
                "{path}, {tier:?}: {:?}",
                after.impact
            );
            assert_ne!(
                before.cache_keys[0].cache_key, after.cache_keys[0].cache_key,
                "{path}, {tier:?}"
            );
            assert_eq!(
                after.cache_keys[0].safety.is_tainted(),
                tainted,
                "{path}, {tier:?}: {:?}",
                after.cache_keys[0].safety
            );
        }
    }
}

#[test]
fn initializer_cache_scope_requires_complete_module_only_observations() {
    use pyrn_core::graph::{DependencyGraph, GraphConfig};
    use std::collections::BTreeMap;

    let project = tree(&[
        ("mod.py", "from sample.triplet import value\n"),
        (
            "sample/__init__.py",
            "def describe():\n    from .color import Color\n    return Color().__dict__['detail']\n",
        ),
        (
            "sample/color.py",
            "class Color:\n    def __init__(self):\n        self.detail = 1\n",
        ),
        ("sample/triplet.py", "def value():\n    return 1\n"),
    ]);
    let mut extra_family = project.clone();
    extra_family.insert(
        TEST,
        format!("{TEST_SOURCE}\ndef test_extra():\n    assert value() == 1\n").into_bytes(),
    );

    let key = |tree: &InMemoryTree, trace: &DynamicTraceIndex| {
        DependencyGraph::build(tree, Some(trace), GraphConfig::default())
            .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
            .into_iter()
            .find(|key| key.nodeid == format!("{TEST}::test_value"))
            .expect("primary test cache key")
            .cache_key
    };
    let verified = "pyrn-worker.sys.monitoring+audit+environ+symbols";
    for (label, backend, observed, before, preserves_key) in [
        (
            "module code only",
            verified,
            &["sample/__init__.py::<module>"][..],
            &project,
            true,
        ),
        (
            "boot-time callable entry",
            verified,
            &[
                "sample/__init__.py::<module>",
                "sample\\__init__.py::describe",
            ][..],
            &project,
            false,
        ),
        ("initializer absent", verified, &[][..], &project, false),
        (
            "unverified symbols",
            "pyrn-worker.sys.monitoring+audit+environ",
            &["sample/__init__.py::<module>"][..],
            &project,
            false,
        ),
        (
            "missing test-family trace",
            verified,
            &["sample/__init__.py::<module>"][..],
            &extra_family,
            false,
        ),
    ] {
        let trace = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.12".to_owned(),
            monitoring_backend: backend.to_owned(),
            tests: vec![DynamicTestTrace {
                nodeid: format!("{TEST}::test_value"),
                file_path: TEST.to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec!["sample/triplet.py".to_owned()],
                executed_symbols: observed
                    .iter()
                    .copied()
                    .chain(["sample/triplet.py::value"])
                    .map(ToOwned::to_owned)
                    .collect(),
                ..DynamicTestTrace::default()
            }],
            ..DynamicTraceFile::default()
        });
        let mut edited = before.clone();
        edited.insert(
            "sample/color.py",
            b"class Color:\n    def __init__(self):\n        self.detail = 2\n".to_vec(),
        );
        assert_eq!(
            key(before, &trace) == key(&edited, &trace),
            preserves_key,
            "{label}"
        );
    }
}

#[test]
fn interpreter_paths_taint_direct_imported_and_reflective_reads() {
    for module in [
        "import sys\ndef value():\n    return sys.prefix\n",
        "import sys as runtime\ndef value():\n    return runtime.base_exec_prefix\n",
        "from sys import executable as exe\ndef value():\n    return exe\n",
        "import sys as runtime\ndef value():\n    return getattr(runtime, 'executable')\n",
        "import sys\ndef value():\n    name = 'prefix'\n    return getattr(sys, name)\n",
        "import sys\ndef read(mod):\n    return mod.prefix\ndef value():\n    return read(sys)\n",
        "import sys\ndef value():\n    return sys.__dict__['exec_prefix']\n",
    ] {
        let project = tree(&[("mod.py", module)]);
        let planned = plan(&project, &project, ConfidenceTier::StrictImpacted, None);
        assert!(
            matches!(&planned.cache_keys[0].safety, CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|reason| reason == "call:reflect.interpreter_location")),
            "{module}: {:?}",
            planned.cache_keys[0].safety,
        );
    }

    let version_only = tree(&[(
        "mod.py",
        "import sys\ndef value():\n    return sys.version_info[0]\n",
    )]);
    let planned = plan(
        &version_only,
        &version_only,
        ConfidenceTier::StrictImpacted,
        None,
    );
    assert!(!planned.cache_keys[0].safety.is_tainted());
}

#[test]
fn constant_globals_lookup_tracks_local_and_imported_symbols() {
    for lookup in ["globals()['helper']()", "globals().get('helper')()"] {
        let module = format!(
            "def helper():\n    return 1\ndef other():\n    return 7\ndef value():\n    return {lookup}\n"
        );
        let base = tree(&[("mod.py", &module)]);
        assert_change(
            &base,
            "mod.py",
            &module.replace("return 1", "return 2"),
            false,
        );
        let module = format!("from payload import helper\ndef value():\n    return {lookup}\n");
        let base = tree(&[
            ("mod.py", &module),
            ("payload.py", "def helper():\n    return 1\n"),
        ]);
        assert_change(&base, "payload.py", "def helper():\n    return 2\n", false);
    }
}

#[test]
fn provable_constant_lookup_preserves_unrelated_symbol_and_comment_precision() {
    let module = "def helper():\n    return 1\ndef other():\n    return 7\ndef value():\n    return globals()['helper']()\n";
    let base = tree(&[("mod.py", module)]);
    for replacement in [
        module.replace("return 7", "return 8"),
        format!("# comment\n{module}"),
    ] {
        let mut candidate = base.clone();
        candidate.insert("mod.py", replacement.into_bytes());
        let before = plan(&base, &base, ConfidenceTier::StrictImpacted, None);
        let after = plan(&base, &candidate, ConfidenceTier::StrictImpacted, None);
        assert!(after.selected_files.is_empty(), "{:?}", after.impact);
        assert_eq!(
            before.cache_keys[0].cache_key,
            after.cache_keys[0].cache_key
        );
        assert!(matches!(
            after.cache_keys[0].safety,
            CacheSafety::DeterministicCacheable
        ));
    }
}

#[test]
fn computed_and_escaped_namespace_dispatch_is_uncacheable() {
    for body in [
        "name = 'helper'\n    return globals()[name]()",
        "namespace = globals()\n    return namespace['helper']()",
        "get_namespace = globals\n    return get_namespace()['helper']()",
        "return __builtins__['globals']()['helper']()",
        "return __builtins__.get('globals')()['helper']()",
        "from builtins import globals as get_namespace\n    return get_namespace()['helper']()",
        "from payload import helper\n    return locals()['helper']()",
        "import payload\n    return vars(payload)['helper']()",
        "import payload\n    return payload.__dict__['helper']()",
        "import payload\n    attr = 'helper'\n    return getattr(payload, attr)()",
    ] {
        let module = format!("from payload import helper\ndef value():\n    {body}\n");
        let base = tree(&[
            ("mod.py", &module),
            ("payload.py", "def helper():\n    return 1\n"),
        ]);
        // locals()['helper'] has a provable binding and a directly executed local import.
        let tainted = !body.contains("return locals()['helper']()");
        assert_change(
            &base,
            "payload.py",
            "def helper():\n    return 2\n",
            tainted,
        );
    }
}

#[test]
fn reflected_foreign_globals_expand_the_target_module() {
    for (imports, access) in [
        ("", "seed.__globals__"),
        ("", "seed.__getattribute__('__globals__')"),
        ("", "object.__getattribute__(seed, '__globals__')"),
        (
            "import operator\n",
            "operator.attrgetter('__globals__')(seed)",
        ),
        (
            "from operator import attrgetter as reveal\n",
            "reveal('__globals__')(seed)",
        ),
        (
            "import operator\n",
            "operator.methodcaller('__getattribute__', '__globals__')(seed)",
        ),
        (
            "from operator import methodcaller as reveal\n",
            "reveal('__getattribute__', '__globals__')(seed)",
        ),
    ] {
        let base = tree(&[
            (
                "mod.py",
                &format!(
                    "from payload import seed\n{imports}def value():\n    return {access}['helper']()\n"
                ),
            ),
            (
                "payload.py",
                "def seed():\n    pass\ndef helper():\n    return 1\n",
            ),
        ]);
        assert_change(
            &base,
            "payload.py",
            "def seed():\n    pass\ndef helper():\n    return 2\n",
            true,
        );
    }
}

#[test]
fn annotation_introspection_keeps_string_namespace_dependencies() {
    for (imports, annotations) in [
        ("import typing\n", "typing.get_type_hints(marked)"),
        (
            "from typing import get_type_hints as hints\n",
            "hints(marked)",
        ),
        (
            "import inspect\n",
            "inspect.get_annotations(marked, eval_str=True)",
        ),
    ] {
        let base = tree(&[
            (
                "mod.py",
                &format!(
                    "from payload import Bound\n{imports}def marked() -> 'Bound':\n    pass\ndef value():\n    return {annotations}['return'].VALUE\n"
                ),
            ),
            ("payload.py", "class Bound:\n    VALUE = 1\n"),
        ]);
        assert_change(&base, "payload.py", "class Bound:\n    VALUE = 2\n", true);
    }
}

#[test]
fn imported_namespace_containers_and_inspectors_cannot_escape_under_aliases() {
    let before = "def seed():\n    pass\ndef helper():\n    return 1\n";
    let after = "def seed():\n    pass\ndef helper():\n    return 2\n";
    for (imports, access) in [
        (
            "from builtins import __dict__ as ns\n",
            "ns['getattr'](seed, '__globals__')['helper']()",
        ),
        (
            "from builtins import __getattribute__ as lookup\n",
            "lookup('getattr')(seed, '__globals__')['helper']()",
        ),
        ("from payload import __dict__ as ns\n", "ns['helper']()"),
        (
            "from payload import __builtins__ as ns\n",
            "ns['getattr'](seed, '__globals__')['helper']()",
        ),
        (
            "from facade import namespace as ns\n",
            "ns['getattr'](seed, '__globals__')['helper']()",
        ),
    ] {
        let base = tree(&[
            (
                "mod.py",
                &format!("from payload import seed\n{imports}def value():\n    return {access}\n"),
            ),
            ("payload.py", before),
            ("facade.py", "from builtins import __dict__ as namespace\n"),
        ]);
        assert_change(&base, "payload.py", after, true);
    }

    for import in [
        "from .payload import __dict__ as ns\n",
        "from . import __dict__ as package_ns\nfrom .payload import __dict__ as ns\n",
    ] {
        let base = tree(&[
            ("mod.py", "from pkg.reader import value\n"),
            ("pkg/__init__.py", ""),
            (
                "pkg/reader.py",
                &format!("{import}def value():\n    return ns['helper']()\n"),
            ),
            ("pkg/payload.py", before),
        ]);
        assert_change(&base, "pkg/payload.py", after, true);
    }
}

#[test]
fn wildcard_shadowing_cannot_prove_a_namespace_builtin() {
    let base = tree(&[
        (
            "mod.py",
            "from payload import helper\nfrom spoof import *\ndef value():\n    return globals()['helper']()\n",
        ),
        (
            "spoof.py",
            "from payload import helper\ndef globals():\n    return {'helper': helper}\n",
        ),
        ("payload.py", "def helper():\n    return 1\n"),
    ]);
    assert_change(&base, "payload.py", "def helper():\n    return 2\n", true);
}

#[test]
fn module_registry_dispatch_cannot_hide_local_symbols() {
    for (imports, registry) in [
        ("import sys\n", "sys.modules"),
        ("import sys as runtime\n", "runtime.modules"),
        ("from sys import modules as registry\n", "registry"),
        ("from sys import *\n", "modules"),
        ("import sys\nruntime = sys\n", "runtime.modules"),
        ("from os import sys as runtime\n", "runtime.modules"),
    ] {
        let source = format!(
            "{imports}def helper():\n    return 1\ndef value():\n    return {registry}[__name__].helper()\n"
        );
        let base = tree(&[("mod.py", &source)]);
        assert_change(
            &base,
            "mod.py",
            &source.replacen("return 1", "return 2", 1),
            true,
        );
    }
}

#[test]
fn module_registry_reexports_preserve_the_original_module_binding() {
    for (bridge, binding) in [
        ("import sys\n", "sys"),
        ("import sys as renamed\n", "renamed"),
    ] {
        let reader = format!(
            "from .bridge import {binding} as runtime\ndef helper():\n    return 1\ndef value():\n    return runtime.modules[__name__].helper()\n"
        );
        let base = tree(&[
            ("mod.py", "from pkg.reader import value\n"),
            ("pkg/__init__.py", ""),
            ("pkg/bridge.py", bridge),
            ("pkg/reader.py", &reader),
        ]);
        assert_change(
            &base,
            "pkg/reader.py",
            &reader.replacen("return 1", "return 2", 1),
            true,
        );
    }
}

#[test]
fn object_module_inspection_cannot_hide_foreign_symbols() {
    for (imports, access) in [
        ("import inspect\n", "inspect.getmodule(seed)"),
        (
            "from inspect import getmodule as module_for\n",
            "module_for(seed)",
        ),
    ] {
        let base = tree(&[
            (
                "mod.py",
                &format!(
                    "from payload import seed\n{imports}def value():\n    return {access}.helper()\n"
                ),
            ),
            (
                "payload.py",
                "def seed():\n    pass\ndef helper():\n    return 1\n",
            ),
        ]);
        assert_change(
            &base,
            "payload.py",
            "def seed():\n    pass\ndef helper():\n    return 2\n",
            true,
        );
    }
}

#[test]
fn ordinary_module_attributes_keep_static_symbol_precision() {
    for (imports, expression) in [
        ("import sys\n", "bool(sys.version)"),
        ("import sys as runtime\n", "bool(runtime.version)"),
        (
            "from sys import version as runtime_version\n",
            "bool(runtime_version)",
        ),
    ] {
        let source = format!(
            "{imports}def helper():\n    return 1\ndef value():\n    return int({expression})\n"
        );
        let base = tree(&[("mod.py", &source)]);
        let candidate = tree(&[("mod.py", &source.replacen("return 1", "return 2", 1))]);
        let before = plan(&base, &base, ConfidenceTier::StrictImpacted, None);
        let after = plan(&base, &candidate, ConfidenceTier::StrictImpacted, None);
        assert!(
            after.selected_files.is_empty(),
            "{imports}: {:?}",
            after.impact
        );
        assert_eq!(
            before.cache_keys[0].cache_key,
            after.cache_keys[0].cache_key
        );
        assert!(!after.cache_keys[0].safety.is_tainted());
    }
}

#[test]
fn ambiguous_application_modules_attributes_use_the_documented_fallback() {
    let base = tree(&[(
        "mod.py",
        "class Model:\n    def modules(self):\n        return [1]\ndef value():\n    return len(Model().modules())\n",
    )]);
    let result = plan(&base, &base, ConfidenceTier::StrictImpacted, None);
    assert!(result.cache_keys[0].safety.is_tainted());
}

#[test]
fn unknown_reflection_scopes_to_unpruned_executable_closure_without_global_fanout() {
    let base = tree(&[
        (".pyrn.toml", "unknown_path_policy = 'mapped_only'\n"),
        (
            "mod.py",
            "from payload import seed\ndef value():\n    namespace = globals()\n    return namespace['seed']()\n",
        ),
        (
            "payload.py",
            "def seed():\n    return 1\ndef hidden():\n    return 2\n",
        ),
        ("untraced.py", "def helper():\n    return 1\n"),
    ]);
    // 1. Editing an unimported symbol inside an imported dependency (`payload.py::hidden`)
    //    MUST still select `TEST` via unpruned closure semantics, and without a verified trace
    //    `TEST` remains statically tainted with `unresolved_namespace:mod.py`.
    let mut cand_in_closure = base.clone();
    cand_in_closure.insert(
        "payload.py",
        b"def seed():\n    return 1\ndef hidden():\n    return 99\n".to_vec(),
    );
    let in_closure = plan(
        &base,
        &cand_in_closure,
        ConfidenceTier::StrictImpacted,
        None,
    );
    assert_eq!(in_closure.selected_files, [TEST]);
    assert!(
        matches!(&in_closure.cache_keys[0].safety, CacheSafety::TaintedAlwaysRun { reasons } if reasons.iter().any(|r| r == "unresolved_namespace:mod.py"))
    );
    assert!(in_closure.impact.impacted[0].has_tainted_tests);

    // 2. Editing or deleting an unrelated unimported `.py` file under `mapped_only` MUST NOT
    //    globally fan out `TEST` (`importlib`/`eval`/`exec` handle dynamic module loading).
    for deleted in [false, true] {
        let mut candidate = base.clone();
        if deleted {
            candidate.remove("untraced.py");
        } else {
            candidate.insert("untraced.py", b"def helper():\n    return 2\n".to_vec());
        }
        let after = plan(&base, &candidate, ConfidenceTier::StrictImpacted, None);
        assert!(
            after.selected_files.is_empty(),
            "unrelated untraced.py (deleted={deleted}) must not trigger global unresolved_namespace fanout: {:?}",
            after.impact
        );
    }

    // 3. Under default fail-closed `unknown_path_policy = 'full'`, unmapped `untraced.py` still
    //    triggers `FullVerified`.
    let mut base_full = base.clone();
    base_full.remove(".pyrn.toml");
    let mut cand_full = base_full.clone();
    cand_full.insert("untraced.py", b"def helper():\n    return 2\n".to_vec());
    let full_plan = plan(&base_full, &cand_full, ConfidenceTier::StrictImpacted, None);
    assert_eq!(
        full_plan.impact.effective_tier,
        ConfidenceTier::FullVerified
    );
}

#[test]
fn namespace_builtin_shadowing_and_writes_cannot_use_the_constant_fast_path() {
    for module in [
        "from payload import helper\ndef value(globals=lambda: {'helper': helper}):\n    return globals()['helper']()\n",
        "from payload import helper\ndef value():\n    globals = lambda: {'helper': helper}\n    return globals()['helper']()\n",
        "from payload import helper\ndef value():\n    globals()['chosen'] = helper\n    return globals()['chosen']()\n",
        "from payload import helper\ndef value():\n    return (lambda globals: globals()['helper']())({'helper': helper}.copy)\n",
    ] {
        let base = tree(&[
            ("mod.py", module),
            ("payload.py", "def helper():\n    return 1\n"),
        ]);
        assert_change(&base, "payload.py", "def helper():\n    return 2\n", true);
    }
}

#[test]
fn nonexecuted_namespace_access_does_not_taint_unrelated_tests() {
    for module in [
        "def value():\n    return 1\ndef unused():\n    from reflector import value as inspect_value\n    return inspect_value()\n",
        "def value():\n    assert open('reflector.py').read()\n    return 1\n",
    ] {
        let base = tree(&[
            ("mod.py", module),
            (
                "reflector.py",
                "def value():\n    return globals()[chosen]()\n",
            ),
            ("ordinary.py", "def helper():\n    return 1\n"),
        ]);
        let mut candidate = base.clone();
        candidate.insert(
            "ordinary.py",
            b"# comment\ndef helper():\n    return 1\n".to_vec(),
        );
        let before = plan(&base, &base, ConfidenceTier::StrictImpacted, None);
        let after = plan(&base, &candidate, ConfidenceTier::StrictImpacted, None);
        assert!(after.selected_files.is_empty());
        assert_eq!(
            before.cache_keys[0].cache_key,
            after.cache_keys[0].cache_key
        );
        assert!(!after.cache_keys[0].safety.is_tainted());
    }
}

#[test]
fn tia_exclude_suppresses_unresolved_namespace_selection_when_all_changes_excluded() {
    let base = tree(&[
        (".pyrn.toml", "tia_exclude = [\"docs/**\"]\n"),
        (
            "mod.py",
            "from payload import seed\ndef value():\n    namespace = globals()\n    return namespace['seed']()\n",
        ),
        (
            "payload.py",
            "def seed():\n    return 1\ndef hidden():\n    return 2\n",
        ),
        ("docs/guide.md", "v1\n"),
        ("README.md", "# v1\n"),
        (
            "tests/test_doc_reader.py",
            "def test_doc():\n    assert open('README.md').read()\n",
        ),
    ]);
    let mut candidate = base.clone();
    candidate.insert("docs/guide.md", b"v2\n".to_vec());
    let after = plan(&base, &candidate, ConfidenceTier::StrictImpacted, None);
    assert!(
        after.selected_files.is_empty(),
        "excluded-only edit should not select unresolved-namespace tests: {:?}",
        after.impact
    );
    assert_eq!(after.impact.excluded_changed_files, vec!["docs/guide.md"]);
    assert!(
        after
            .cache_keys
            .iter()
            .find(|k| k.file_path == TEST)
            .expect("TEST key")
            .safety
            .is_tainted(),
        "unresolved-namespace consumer must remain tainted without a verified trace"
    );

    // Editing a referenced doc read ONLY by a sibling test selects only that reader, NOT `TEST`.
    let mut doc_cand = base.clone();
    doc_cand.insert("README.md", b"# v2\n".to_vec());
    let doc_plan = plan(&base, &doc_cand, ConfidenceTier::StrictImpacted, None);
    assert_eq!(doc_plan.selected_files, ["tests/test_doc_reader.py"]);

    // Editing an unimported symbol inside `payload.py` (in `TEST`'s closure) DOES select `TEST`.
    candidate.insert(
        "payload.py",
        b"def seed():\n    return 1\ndef hidden():\n    return 99\n".to_vec(),
    );
    let mixed = plan(&base, &candidate, ConfidenceTier::StrictImpacted, None);
    assert_eq!(mixed.selected_files, [TEST]);
}

#[test]
fn literal_getattr_matches_attribute_precision_while_keeping_reflective_dunders_and_shadowing_tainted()
 {
    // Benign literal `getattr` (including 3-arg third-party module compat shims like
    // `fastapi/_body_limit.py` and repo-local `import payload; getattr(payload, 'helper')()`)
    // must NOT set `uses_unresolved_namespace`, while still selecting & invalidating changes.
    for mod_src in [
        "import starlette_mod\n_LIMIT = getattr(starlette_mod, '_Name', ())\ndef value():\n    return 1\n",
        "import builtins\nimport starlette_mod\n_LIMIT = builtins.getattr(starlette_mod, '_Name', ())\ndef value():\n    return 1\n",
        "class Box:\n    x = 1\ndef value():\n    return getattr(Box(), 'x', 0)\n",
    ] {
        let base = tree(&[("mod.py", mod_src)]);
        let res = plan(&base, &base, ConfidenceTier::StrictImpacted, None);
        assert_eq!(
            res.cache_keys[0].safety,
            CacheSafety::DeterministicCacheable,
            "benign literal getattr should stay untainted: {mod_src}"
        );
    }

    // Repo-local `import payload; getattr(payload, 'helper')()` stays untainted AND tracks edits.
    let base_local = tree(&[
        (
            "mod.py",
            "import payload\ndef value():\n    return getattr(payload, 'helper')()\n",
        ),
        ("payload.py", "def helper():\n    return 1\n"),
    ]);
    assert_change(
        &base_local,
        "payload.py",
        "def helper():\n    return 2\n",
        false,
    );

    // Reflective / namespace / dangerous dunder attributes stay tainted under literal `getattr`.
    for attr in [
        "__dict__",
        "__globals__",
        "__builtins__",
        "__subclasses__",
        "__code__",
        "__closure__",
        "__import__",
        "__getattr__",
        "__getattribute__",
        "modules",
        "get_type_hints",
    ] {
        let base = tree(&[(
            "mod.py",
            &format!("def value(obj=object()):\n    return getattr(obj, '{attr}', None)\n"),
        )]);
        let res = plan(&base, &base, ConfidenceTier::StrictImpacted, None);
        assert!(
            res.cache_keys[0].safety.is_tainted(),
            "literal getattr for '{attr}' must remain tainted"
        );
    }

    // `getattr(builtins, 'eval')` must remain tainted; dynamic/starred/shadowed/escaped `getattr` too.
    for unsafe_mod in [
        "import builtins\ndef value():\n    return getattr(builtins, 'eval')\n",
        "def value(obj=object(), name='x'):\n    return getattr(obj, name)\n",
        "def value():\n    args = (object(), 'x')\n    return getattr(*args)\n",
        "def value(getattr=lambda o, k: 1):\n    return getattr(object(), 'x')\n",
        "def value():\n    fn = getattr\n    return fn(object(), 'x')\n",
        "def value():\n    getattr = lambda o, k: 1\n    return getattr(object(), 'x')\n",
        "def value():\n    return (lambda getattr: getattr(object(), 'x'))(lambda o, k: 1)\n",
        "from spoof import *\ndef value():\n    return getattr(object(), 'x')\n",
    ] {
        let base = tree(&[
            ("mod.py", unsafe_mod),
            ("spoof.py", "def getattr(o, k):\n    return 1\n"),
        ]);
        let res = plan(&base, &base, ConfidenceTier::StrictImpacted, None);
        assert!(
            res.cache_keys[0].safety.is_tainted(),
            "unsafe getattr must stay tainted: {unsafe_mod}"
        );
    }

    // Literal `getattr(obj, '__doc__')` still enables `uses_source_introspection` (raw bytes).
    let base_doc = tree(&[
        (
            "mod.py",
            "from payload import fn\ndef value():\n    return getattr(fn, '__doc__', '')\n",
        ),
        ("payload.py", "# old comment\ndef fn():\n    return 1\n"),
    ]);
    let mut cand_doc = base_doc.clone();
    cand_doc.insert(
        "payload.py",
        b"# new comment\ndef fn():\n    return 1\n".to_vec(),
    );
    let before_doc = plan(&base_doc, &base_doc, ConfidenceTier::StrictImpacted, None);
    let after_doc = plan(&base_doc, &cand_doc, ConfidenceTier::StrictImpacted, None);
    assert_eq!(after_doc.selected_files, [TEST]);
    assert_ne!(
        before_doc.cache_keys[0].cache_key,
        after_doc.cache_keys[0].cache_key
    );
    assert_eq!(
        after_doc.cache_keys[0].safety,
        CacheSafety::DeterministicCacheable
    );
}

#[test]
fn compound_and_dunder_main_guards_suppress_body_taints_while_keeping_guard_and_or_sound() {
    // 1. `if sys.platform != "win32" and __name__ == "__main__": pty.spawn(...)` (`rich/ansi.py`).
    let base = tree(&[
        (
            "mod.py",
            "import pty\nimport sys\n\ndef value():\n    return 1\n\nif sys.platform != 'win32' and __name__ == '__main__':\n    pty.spawn(['sh'])\n",
        ),
        ("notes.dat", "v1\n"),
    ]);
    let graph = pyrn_core::DependencyGraph::build(&base, None, pyrn_core::GraphConfig::default());
    let parsed_mod = &graph.py_files["mod.py"];
    assert!(parsed_mod.module_taint_reasons.is_empty());
    assert!(!parsed_mod.uses_dynamic_file_exec);
    assert!(parsed_mod.has_pure_static_import_surface);
    assert_eq!(graph.test_safety[0], CacheSafety::DeterministicCacheable);

    // 2. Side effect BEFORE `__name__ == "__main__"` still records taint AND breaks pure import surface,
    //    while `pty.spawn` inside the unexecuted body is suppressed.
    let base_dirty_guard = tree(&[(
        "mod.py",
        "import pty\nimport subprocess\n\ndef value():\n    return 1\n\nif subprocess.run(['true']) and __name__ == '__main__':\n    pty.spawn(['sh'])\n",
    )]);
    let g_dirty = pyrn_core::DependencyGraph::build(
        &base_dirty_guard,
        None,
        pyrn_core::GraphConfig::default(),
    );
    assert!(!g_dirty.py_files["mod.py"].has_pure_static_import_surface);
    assert!(matches!(
        &g_dirty.test_safety[0],
        CacheSafety::TaintedAlwaysRun { reasons }
            if reasons.iter().any(|r| r == "call:subprocess.run")
                && !reasons.iter().any(|r| r == "call:pty.spawn")
    ));

    // 3. `or` guard, walrus shadowing of `__name__`, wildcard shadowing, and `else:` branch MUST taint!
    for tainted_src in [
        "import pty\nimport sys\ndef value():\n    return 1\nif sys.platform != 'win32' or __name__ == '__main__':\n    pty.spawn(['sh'])\n",
        "import pty\ndef value():\n    return 1\nif (__name__ := '__main__') and __name__ == '__main__':\n    pty.spawn(['sh'])\n",
        "import pty\nimport sys\nfrom spoof import *\ndef value():\n    return 1\nif sys.platform != 'win32' and __name__ == '__main__':\n    pty.spawn(['sh'])\n",
        "import pty\nimport sys\ndef value():\n    return 1\nif sys.platform != 'win32' and __name__ == '__main__':\n    pass\nelse:\n    pty.spawn(['sh'])\n",
    ] {
        let t = tree(&[
            ("mod.py", tainted_src),
            ("spoof.py", "__name__ = '__main__'\n"),
        ]);
        let g = pyrn_core::DependencyGraph::build(&t, None, pyrn_core::GraphConfig::default());
        assert!(
            matches!(
                &g.test_safety[0],
                CacheSafety::TaintedAlwaysRun { reasons } if reasons.iter().any(|r| r == "call:pty.spawn")
            ),
            "expected call:pty.spawn taint for:\n{tainted_src}\ngot: {:?}",
            g.test_safety[0]
        );
    }
}

#[test]
fn verified_pep669_audit_trace_and_exempt_dynamic_import_clear_audited_static_taints_soundly() {
    let mut base = InMemoryTree::default();
    base.insert(
        ".pyrn.toml",
        b"testpaths = [\"tests\"]\ntainted_markers = [\"live\"]\ntainted_fixtures = [\"ext_srv\"]\n"
            .to_vec(),
    );
    base.insert(
        "pkg/__init__.py",
        b"from pkg.version import VERSION\ndef __getattr__(name):\n    return name\n".to_vec(),
    );
    base.insert(
        "pkg/version.py",
        b"VERSION = '1.0'\ndef version_info():\n    from pkg import _git\n    return _git.rev()\n"
            .to_vec(),
    );
    base.insert(
        "pkg/_git.py",
        b"import subprocess\ndef rev():\n    return subprocess.check_output(['git', 'rev-parse', 'HEAD'])\n"
            .to_vec(),
    );
    base.insert(
        "pkg/reflect.py",
        b"from pkg.payload import seed\ndef lookup(name):\n    return getattr(seed, name)\n"
            .to_vec(),
    );
    base.insert(
        "pkg/payload.py",
        b"def seed():\n    return 1\ndef hidden():\n    return 2\n".to_vec(),
    );
    base.insert(
        "pkg/unaudited.py",
        b"import os\ndef run_sys():\n    return os.system('true')\n".to_vec(),
    );
    base.insert("pkg/broken.py", b"def bad(:\n    pass\n".to_vec());
    base.insert(
        "tests/test_suite.py",
        br#"import os
import pytest
import subprocess
from pkg import VERSION
from pkg.reflect import lookup
from pkg.unaudited import run_sys

def test_traced_clean():
    _ = os.getenv("APP_MODE")
    assert VERSION and callable(lookup)

def test_untraced_sibling():
    assert VERSION == "1.0"

def test_direct_mocked_subprocess():
    _ = os.getenv("MOCK_FLAG")
    subprocess.run(["echo", "mocked"])

def test_unaudited_os_system():
    run_sys()

@pytest.mark.live
def test_live_marker():
    assert True

def test_runtime_tainted():
    subprocess.run(["echo", "real"])
"#
        .to_vec(),
    );
    base.insert(
        "tests/test_broken_dep.py",
        b"import pkg.broken\ndef test_b():\n    assert True\n".to_vec(),
    );

    let verified_backend = "pyrn-worker.sys.monitoring+audit+environ";
    let trace = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        schema_version: 2,
        python_version: "3.12".to_owned(),
        monitoring_backend: verified_backend.to_owned(),
        tests: vec![
            DynamicTestTrace {
                nodeid: "tests/test_suite.py::test_traced_clean".to_owned(),
                file_path: "tests/test_suite.py".to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec!["pkg/__init__.py".to_owned(), "pkg/reflect.py".to_owned()],
                ..DynamicTestTrace::default()
            },
            DynamicTestTrace {
                nodeid: "tests/test_suite.py::test_direct_mocked_subprocess".to_owned(),
                file_path: "tests/test_suite.py".to_owned(),
                outcome: "passed".to_owned(),
                ..DynamicTestTrace::default()
            },
            DynamicTestTrace {
                nodeid: "tests/test_suite.py::test_unaudited_os_system".to_owned(),
                file_path: "tests/test_suite.py".to_owned(),
                outcome: "passed".to_owned(),
                ..DynamicTestTrace::default()
            },
            DynamicTestTrace {
                nodeid: "tests/test_suite.py::test_live_marker".to_owned(),
                file_path: "tests/test_suite.py".to_owned(),
                outcome: "passed".to_owned(),
                ..DynamicTestTrace::default()
            },
            DynamicTestTrace {
                nodeid: "tests/test_suite.py::test_runtime_tainted".to_owned(),
                file_path: "tests/test_suite.py".to_owned(),
                outcome: "passed".to_owned(),
                taint_reasons: vec!["dynamic:subprocess.Popen".to_owned()],
                ..DynamicTestTrace::default()
            },
            DynamicTestTrace {
                nodeid: "tests/test_broken_dep.py::test_b".to_owned(),
                file_path: "tests/test_broken_dep.py".to_owned(),
                outcome: "passed".to_owned(),
                ..DynamicTestTrace::default()
            },
        ],
        ..DynamicTraceFile::default()
    });

    let cfg = pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&base));
    let g = pyrn_core::DependencyGraph::build(&base, Some(&trace), cfg.clone());
    let safety_of = |graph: &pyrn_core::DependencyGraph, nid: &str| {
        let i = graph.tests.iter().position(|t| t.nodeid == nid).unwrap();
        graph.test_safety[i].clone()
    };

    // Exact traced clean test: `unresolved_namespace` + transitive lazy `call:subprocess.check_output`
    // cleared while preserving `EnvDependentCacheable` env keys!
    assert!(matches!(
        safety_of(&g, "tests/test_suite.py::test_traced_clean"),
        CacheSafety::EnvDependentCacheable { env_keys }
            if env_keys.contains(&"APP_MODE".to_owned())
    ));
    // Direct mocked `subprocess.run` cleared while preserving `MOCK_FLAG`!
    assert!(matches!(
        safety_of(&g, "tests/test_suite.py::test_direct_mocked_subprocess"),
        CacheSafety::EnvDependentCacheable { env_keys }
            if env_keys.contains(&"MOCK_FLAG".to_owned())
    ));
    // Sibling WITHOUT an exact `by_base_nodeid` trace stays statically tainted (no file fallback)!
    assert!(safety_of(&g, "tests/test_suite.py::test_untraced_sibling").is_tainted());
    // Unaudited `os.system`, explicit `marker:live`, runtime `dynamic:subprocess.Popen`, and
    // `parse_fallback` NEVER get cleared even with a verified trace!
    assert!(matches!(
        safety_of(&g, "tests/test_suite.py::test_unaudited_os_system"),
        CacheSafety::TaintedAlwaysRun { reasons } if reasons == vec!["call:os.system"]
    ));
    assert!(matches!(
        safety_of(&g, "tests/test_suite.py::test_live_marker"),
        CacheSafety::TaintedAlwaysRun { reasons } if reasons == vec!["marker:live"]
    ));
    assert!(matches!(
        safety_of(&g, "tests/test_suite.py::test_runtime_tainted"),
        CacheSafety::TaintedAlwaysRun { reasons } if reasons == vec!["dynamic:subprocess.Popen"]
    ));
    assert!(matches!(
        safety_of(&g, "tests/test_broken_dep.py::test_b"),
        CacheSafety::TaintedAlwaysRun { reasons }
            if reasons.contains(&"parse_fallback:pkg/broken.py".to_owned())
    ));

    // Full AST closure hashing STILL invalidates `test_traced_clean`'s cache key when unimported
    // symbol `pkg/payload.py::hidden` changes!
    let mut cand = base.clone();
    cand.insert(
        "pkg/payload.py",
        b"def seed():\n    return 1\ndef hidden():\n    return 999\n".to_vec(),
    );
    let k_before = g
        .compute_all_cache_keys(&Default::default(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .find(|k| k.nodeid == "tests/test_suite.py::test_traced_clean")
        .unwrap();
    let g_after = pyrn_core::DependencyGraph::build(&cand, Some(&trace), cfg.clone());
    let k_after = g_after
        .compute_all_cache_keys(&Default::default(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .find(|k| k.nodeid == "tests/test_suite.py::test_traced_clean")
        .unwrap();
    assert_ne!(k_before.cache_key, k_after.cache_key);
    assert!(!k_before.uses_symbol_hashing);

    // Unverified backends (and merging verified + unverified) stay fail-closed tainted!
    for bad_backend in [
        "",
        "none",
        "no-sys-monitoring+audit+environ",
        "sys.monitoring.PY_START+LOCAL(file)+environ",
    ] {
        let mut mixed = trace.clone();
        mixed.merge(DynamicTraceFile {
            schema_version: 2,
            monitoring_backend: bad_backend.to_owned(),
            tests: vec![DynamicTestTrace {
                nodeid: "tests/test_suite.py::test_traced_clean".to_owned(),
                file_path: "tests/test_suite.py".to_owned(),
                outcome: "passed".to_owned(),
                ..DynamicTestTrace::default()
            }],
            ..DynamicTraceFile::default()
        });
        assert!(
            !mixed.has_verified_base_trace("tests/test_suite.py::test_traced_clean"),
            "backend '{bad_backend}' must fail closed"
        );
        let g_bad = pyrn_core::DependencyGraph::build(&base, Some(&mixed), cfg.clone());
        assert!(safety_of(&g_bad, "tests/test_suite.py::test_traced_clean").is_tainted());
    }

    // `--exempt-dynamic-import` clears `unresolved_namespace:<mod>` without a dynamic trace,
    // while keeping in-closure unpruned TIA selection and NEVER clearing `parse_fallback`!
    let ex_base = tree(&[
        (
            ".pyrn.toml",
            "exempt_dynamic_imports = [\"mod.py\", \"broken.py\"]\n",
        ),
        (
            "mod.py",
            "from payload import seed\ndef value():\n    return getattr(seed, dyn_key())\ndef dyn_key():\n    return '__name__'\n",
        ),
        (
            "payload.py",
            "def seed():\n    return 1\ndef hidden():\n    return 2\n",
        ),
        ("broken.py", "def bad(:\n    pass\n"),
        (
            "tests/test_b.py",
            "import broken\ndef test_b():\n    assert True\n",
        ),
    ]);
    let mut ex_cand = ex_base.clone();
    ex_cand.insert(
        "payload.py",
        b"def seed():\n    return 1\ndef hidden():\n    return 42\n".to_vec(),
    );
    let ex_plan = plan(&ex_base, &ex_cand, ConfidenceTier::StrictImpacted, None);
    // `tests/test_value.py` stays selected via unpruned in-closure reflection even when exempted,
    // and `tests/test_b.py` stays selected via `parse_fallback` (exempt_dynamic_imports never
    // suppresses `parse_fallback`).
    assert_eq!(ex_plan.selected_files, ["tests/test_b.py", TEST]);
    assert_eq!(
        ex_plan
            .cache_keys
            .iter()
            .find(|k| k.file_path == TEST)
            .unwrap()
            .safety,
        CacheSafety::DeterministicCacheable
    );
    assert!(
        ex_plan
            .cache_keys
            .iter()
            .find(|k| k.file_path == "tests/test_b.py")
            .unwrap()
            .safety
            .is_tainted(),
        "exempt_dynamic_imports must never suppress parse_fallback"
    );
}

#[test]
fn literal_getattr_rejects_shadowed_builtins_and_preserves_call_network_env_and_django_taints() {
    let safety_of = |graph: &pyrn_core::DependencyGraph, nid: &str| {
        let i = graph.tests.iter().position(|t| t.nodeid == nid).unwrap();
        graph.test_safety[i].clone()
    };

    // 1. Every form of shadowed/rebound/deleted/wildcard `builtins.getattr` MUST fail closed!
    for (label, mod_src) in [
        (
            "import_spoof_as_builtins",
            "import spoof as builtins\ndef value(obj):\n    return builtins.getattr(obj, 'x', None)\n",
        ),
        (
            "param_shadows_builtins",
            "import builtins\ndef value(obj, builtins=object):\n    return builtins.getattr(obj, 'x', None)\n",
        ),
        (
            "local_assign_shadows_builtins",
            "import builtins\ndef value(obj):\n    builtins = object\n    return builtins.getattr(obj, 'x', None)\n",
        ),
        (
            "top_rebind_builtins_no_import",
            "builtins = object\ndef value(obj):\n    return builtins.getattr(obj, 'x', None)\n",
        ),
        (
            "top_rebind_alias",
            "import builtins as b\nb = object\ndef value(obj):\n    return b.getattr(obj, 'x', None)\n",
        ),
        (
            "attr_mutation_on_builtins",
            "import builtins\nbuiltins.getattr = object\ndef value(obj):\n    return builtins.getattr(obj, 'x', None)\n",
        ),
        (
            "class_body_shadows_builtins",
            "import builtins\nclass C:\n    builtins = object\n    def value(self, obj):\n        return builtins.getattr(obj, 'x', None)\n",
        ),
        (
            "comp_shadows_builtins",
            "import builtins\ndef value(obj):\n    return [builtins.getattr(obj, 'x', None) for builtins in [object]]\n",
        ),
        (
            "lambda_shadows_builtins",
            "import builtins\nvalue = lambda obj, builtins=object: builtins.getattr(obj, 'x', None)\n",
        ),
        (
            "wildcard_import_shadows_builtins",
            "from spoof import *\nimport builtins\ndef value(obj):\n    return builtins.getattr(obj, 'x', None)\n",
        ),
        (
            "delete_builtins",
            "import builtins\ndel builtins\ndef value(obj):\n    return builtins.getattr(obj, 'x', None)\n",
        ),
        (
            "local_import_builtins",
            "def value(obj):\n    import builtins\n    return builtins.getattr(obj, 'x', None)\n",
        ),
    ] {
        let t = tree(&[
            ("spoof.py", "def getattr(o, k, d=None):\n    return d\n"),
            ("mod.py", mod_src),
            (
                "tests/test_s.py",
                "import mod\ndef test_s():\n    assert mod is not None\n",
            ),
        ]);
        let g = pyrn_core::DependencyGraph::build(
            &t,
            None,
            pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&t)),
        );
        assert!(
            g.py_files["mod.py"].uses_unresolved_namespace,
            "case {label} must stay uses_unresolved_namespace=true"
        );
        assert!(
            safety_of(&g, "tests/test_s.py::test_s").is_tainted(),
            "case {label} must remain tainted without a verified trace"
        );
    }

    // Genuine unshadowed top-level `import builtins as b; b.getattr(obj, 'x')` and direct
    // `plat.system()` stay clean!
    let clean_b = tree(&[
        (
            "mod.py",
            "import builtins as b\nimport platform as plat\ndef value(obj):\n    return (b.getattr(obj, 'safe_attr', None), plat.system())\n",
        ),
        (
            "tests/test_ok.py",
            "import mod\ndef test_ok():\n    assert mod.value(object()) is not None\n",
        ),
    ]);
    let g_clean = pyrn_core::DependencyGraph::build(
        &clean_b,
        None,
        pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&clean_b)),
    );
    assert!(!g_clean.py_files["mod.py"].uses_unresolved_namespace);
    assert_eq!(
        safety_of(&g_clean, "tests/test_ok.py::test_ok"),
        CacheSafety::DeterministicCacheable
    );

    // 2. Literal `getattr` MUST preserve static call/network/exec/env/pytest/Django signals,
    //    and unaudited `os.system` / `os.exec*` / `os.spawn*` / `pty.spawn` / indirect `m.system`
    //    + `network:*` (due to unaudited `socket.getaddrinfo` DNS-only failures) MUST stay tainted
    //    EVEN WITH a verified PEP 669 + PEP 578 dynamic trace!
    let mut t_calls = InMemoryTree::default();
    t_calls.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    t_calls.insert(
        "tests/test_sys.py",
        b"import os\ndef test_sys():\n    getattr(os, 'system')('echo hi')\n".to_vec(),
    );
    t_calls.insert(
        "tests/test_sys_alias.py",
        b"def test_sys_alias():\n    import os as _os\n    getattr(_os, 'system')('echo hi')\n"
            .to_vec(),
    );
    t_calls.insert(
        "tests/test_sys_indirect.py",
        b"import os\ndef run_m(m):\n    return getattr(m, 'system')('echo hi')\ndef test_sys_ind():\n    run_m(os)\n"
            .to_vec(),
    );
    t_calls.insert(
        "tests/test_execv.py",
        b"import os as _o\ndef test_execv():\n    getattr(_o, 'execv')('/bin/true', ['true'])\n"
            .to_vec(),
    );
    t_calls.insert(
        "tests/test_pty.py",
        b"import pty as _p\ndef test_pty():\n    getattr(_p, 'spawn')(['/bin/true'])\n".to_vec(),
    );
    t_calls.insert(
        "tests/test_subproc.py",
        b"import subprocess as sp\ndef test_sp():\n    getattr(sp, 'run')(['true'])\n".to_vec(),
    );
    t_calls.insert(
        "tests/test_net_sock.py",
        b"import socket as sk\ndef test_net():\n    getattr(sk, 'create_connection')(('nonexistent.invalid', 80))\n"
            .to_vec(),
    );
    t_calls.insert(
        "tests/test_net_req.py",
        b"import requests as rq\ndef test_req():\n    getattr(rq, 'get')('https://example.invalid')\n"
            .to_vec(),
    );
    t_calls.insert(
        "tests/test_env.py",
        b"import os\ndef test_env():\n    return getattr(os, 'environ')\n".to_vec(),
    );
    t_calls.insert(
        "tests/test_pytest_main.py",
        b"import pytest as pt\ndef test_pm():\n    getattr(pt, 'main')([])\n".to_vec(),
    );
    t_calls.insert(
        "tests/test_dj.py",
        b"import django.urls as du\nimport django.test as dt\nimport django.db.migrations.executor as me\ndef test_dj(obj):\n    _ = getattr(du, 'reverse')('home')\n    _ = getattr(dt, 'override_settings')\n    _ = getattr(me, 'MigrationExecutor')\n    _ = getattr(obj, 'call_command')\n"
            .to_vec(),
    );
    let g_static = pyrn_core::DependencyGraph::build(
        &t_calls,
        None,
        pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&t_calls)),
    );
    assert!(g_static.py_files["tests/test_sys.py"].uses_dynamic_file_exec);
    assert!(g_static.py_files["tests/test_subproc.py"].uses_dynamic_file_exec);
    assert!(g_static.py_files["tests/test_pytest_main.py"].uses_dynamic_file_exec);
    assert!(g_static.py_files["tests/test_env.py"].uses_unresolved_namespace);
    assert!(g_static.py_files["tests/test_dj.py"].uses_django_client_or_url);
    assert!(g_static.py_files["tests/test_dj.py"].uses_django_settings);
    assert!(g_static.py_files["tests/test_dj.py"].uses_migration_executor);
    assert!(g_static.py_files["tests/test_dj.py"].uses_unresolved_namespace);
    assert!(safety_of(&g_static, "tests/test_subproc.py::test_sp").is_tainted());
    assert!(safety_of(&g_static, "tests/test_env.py::test_env").is_tainted());

    // Build verified PEP 669 + PEP 578 trace covering every test cleanly (no runtime taint).
    let trace_all = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        schema_version: 2,
        python_version: "3.12".to_owned(),
        monitoring_backend: "pyrn-worker.sys.monitoring+audit+environ".to_owned(),
        tests: g_static
            .tests
            .iter()
            .map(|tn| DynamicTestTrace {
                nodeid: tn.nodeid.clone(),
                file_path: tn.file_path.clone(),
                outcome: "passed".to_owned(),
                ..DynamicTestTrace::default()
            })
            .collect(),
        ..DynamicTraceFile::default()
    });
    let g_traced = pyrn_core::DependencyGraph::build(
        &t_calls,
        Some(&trace_all),
        pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&t_calls)),
    );
    for must_stay_tainted in [
        "tests/test_sys.py::test_sys",
        "tests/test_sys_alias.py::test_sys_alias",
        "tests/test_sys_indirect.py::test_sys_ind",
        "tests/test_execv.py::test_execv",
        "tests/test_pty.py::test_pty",
        "tests/test_net_sock.py::test_net",
        "tests/test_net_req.py::test_req",
    ] {
        assert!(
            safety_of(&g_traced, must_stay_tainted).is_tainted(),
            "{must_stay_tainted} must stay tainted even under verified PEP 669 + PEP 578 trace, got {:?}",
            safety_of(&g_traced, must_stay_tainted)
        );
    }
    // PEP-578-audited `subprocess.run` (when mocked/not executed at runtime) IS cleared!
    assert_eq!(
        safety_of(&g_traced, "tests/test_subproc.py::test_sp"),
        CacheSafety::DeterministicCacheable
    );

    // 3. Per-record gap taints (`dynamic:daemon_untraced_imports`) must mark ONLY that test's
    //    `has_verified_base_trace` false while keeping file-level `is_all_backend_verified()` true!
    let gap_idx = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        schema_version: 2,
        python_version: "3.12".to_owned(),
        monitoring_backend: "pyrn-worker.sys.monitoring+audit+environ".to_owned(),
        tests: vec![
            DynamicTestTrace {
                nodeid: "tests/test_a.py::test_clean".to_owned(),
                file_path: "tests/test_a.py".to_owned(),
                outcome: "passed".to_owned(),
                ..DynamicTestTrace::default()
            },
            DynamicTestTrace {
                nodeid: "tests/test_b.py::test_gap".to_owned(),
                file_path: "tests/test_b.py".to_owned(),
                outcome: "passed".to_owned(),
                taint_reasons: vec!["dynamic:daemon_untraced_imports".to_owned()],
                ..DynamicTestTrace::default()
            },
        ],
        ..DynamicTraceFile::default()
    });
    assert!(gap_idx.is_all_backend_verified());
    assert!(gap_idx.has_verified_backend_base_trace("tests/test_b.py::test_gap"));
    assert!(gap_idx.has_verified_base_trace("tests/test_a.py::test_clean"));
    assert!(!gap_idx.has_verified_base_trace("tests/test_b.py::test_gap"));
    assert!(DynamicTraceIndex::default().is_all_backend_verified());
}

#[test]
fn annotation_evaluators_preserve_off_closure_tia_and_unresolved_http_getattr_stays_network_tainted()
 {
    // 1. Annotation evaluators (`get_type_hints`, `get_annotations`, `evaluate_forward_ref`)
    //    can evaluate string annotations containing `__import__('payload').Alias` outside the
    //    static closure; even when another test imports `payload.py` (preventing unmapped
    //    fallback), the reflective test MUST still be selected unless exempted via
    //    `exempt_dynamic_imports`.
    for (label, mod_src) in [
        (
            "typing_get_type_hints",
            "import typing\ndef f() -> \"__import__('payload').Alias\":\n    return 1\ndef value():\n    return typing.get_type_hints(f)\n",
        ),
        (
            "aliased_get_type_hints",
            "from typing import get_type_hints as gth\ndef f() -> \"__import__('payload').Alias\":\n    return 1\ndef value():\n    return gth(f)\n",
        ),
        (
            "inspect_get_annotations",
            "import inspect\ndef f() -> \"__import__('payload').Alias\":\n    return 1\ndef value():\n    return inspect.get_annotations(f, eval_str=True)\n",
        ),
        (
            "evaluate_forward_ref",
            "import typing\ndef value(ref):\n    return typing.evaluate_forward_ref(ref)\n",
        ),
        (
            "getattr_get_type_hints",
            "import typing\ndef value(fn):\n    return getattr(typing, 'get_type_hints')(fn)\n",
        ),
        (
            "escaped_eval_alias",
            "runner = eval\ndef value():\n    return runner(\"__import__('payload').Alias\")\n",
        ),
        (
            "getattr_inspect_signature_eval_str",
            "import inspect\ndef f() -> \"__import__('payload').Alias\":\n    return 1\ndef value():\n    return getattr(inspect, 'signature')(f, eval_str=True)\n",
        ),
        (
            "getattr_inspect_signature_kwargs",
            "import inspect\ndef f() -> \"__import__('payload').Alias\":\n    return 1\ndef value(kw):\n    return getattr(inspect, 'signature')(f, **kw)\n",
        ),
        (
            "escaped_getattr_inspect_signature",
            "import inspect\ndef value(f):\n    sig = getattr(inspect, 'signature')\n    return sig(f, eval_str=True)\n",
        ),
        (
            "getattr_signature_from_callable_eval_str",
            "import inspect\ndef f() -> \"__import__('payload').Alias\":\n    return 1\ndef value():\n    return getattr(inspect.Signature, 'from_callable')(f, eval_str=True)\n",
        ),
        (
            "getattr_param_signature_eval_str",
            "def f() -> \"__import__('payload').Alias\":\n    return 1\ndef value(mod):\n    return getattr(mod, 'signature')(f, eval_str=True)\n",
        ),
        (
            "getattr_param_signature_3arg_eval_str",
            "def f() -> \"__import__('payload').Alias\":\n    return 1\ndef value(mod):\n    return getattr(mod, 'signature', None)(f, eval_str=True)\n",
        ),
        (
            "direct_inspect_signature_eval_str",
            "import inspect\ndef f() -> \"__import__('payload').Alias\":\n    return 1\ndef value():\n    return inspect.signature(f, eval_str=True)\n",
        ),
        (
            "globals_signature_eval_str",
            "from inspect import signature\ndef f() -> \"__import__('payload').Alias\":\n    return 1\ndef value():\n    return globals()['signature'](f, eval_str=True)\n",
        ),
        (
            "annotationlib_get_annotations",
            "import annotationlib\ndef value(f):\n    return getattr(annotationlib, 'get_annotations')(f)\n",
        ),
        (
            "annotationlib_call_annotate_function",
            "import annotationlib\ndef value(fn, fmt):\n    return getattr(annotationlib, 'call_annotate_function')(fn, fmt)\n",
        ),
        (
            "typing_eval_type",
            "import typing\ndef value(t):\n    return getattr(typing, '_eval_type')(t, {}, {})\n",
        ),
        (
            "forward_ref_evaluate",
            "def value(ref):\n    return getattr(ref, '_evaluate')({}, {}, frozenset())\n",
        ),
        (
            "getattr_pydoc_locate",
            "import pydoc\ndef value(name):\n    return getattr(pydoc, 'locate')(name)\n",
        ),
        (
            "getattr_logging_dictConfig",
            "import logging.config\ndef value(cfg):\n    return getattr(logging.config, 'dictConfig')(cfg)\n",
        ),
        (
            "local_alias_inspect_signature_eval_str",
            "import inspect\ndef f() -> \"__import__('payload').Alias\":\n    return 1\ndef value():\n    sig = inspect.signature\n    return sig(f, eval_str=True)\n",
        ),
        (
            "local_alias_from_callable_eval_str",
            "import inspect\ndef f() -> \"__import__('payload').Alias\":\n    return 1\ndef value():\n    fc = inspect.Signature.from_callable\n    return fc(f, eval_str=True)\n",
        ),
        (
            "getattr_signature_cls_alias_from_callable",
            "import inspect\ndef f() -> \"__import__('payload').Alias\":\n    return 1\ndef value():\n    s = getattr(inspect, 'Signature')\n    fc = s.from_callable\n    return fc(f, eval_str=True)\n",
        ),
        (
            "partial_inspect_signature_eval_str",
            "import functools, inspect\ndef f() -> \"__import__('payload').Alias\":\n    return 1\ndef value():\n    return functools.partial(inspect.signature, eval_str=True)(f)\n",
        ),
        (
            "returned_inspect_signature_escape",
            "import inspect\ndef value():\n    return inspect.signature\n",
        ),
    ] {
        let base = tree(&[
            ("mod.py", mod_src),
            ("payload.py", "Alias = int\n"),
            (
                "tests/test_payload_user.py",
                "import payload\ndef test_p():\n    assert payload.Alias is int\n",
            ),
        ]);
        let mut cand = base.clone();
        cand.insert("payload.py", b"Alias = str\n".to_vec());
        let p = plan(&base, &cand, ConfidenceTier::StrictImpacted, None);
        assert!(
            p.selected_files.iter().any(|f| f == TEST),
            "case {label} must select {TEST} on off-closure payload.py edit, got {:?}",
            p.selected_files
        );
        assert!(
            p.selected_files
                .iter()
                .any(|f| f == "tests/test_payload_user.py"),
            "case {label} must also select direct importer"
        );
    }

    // Controls: plain `inspect.signature(f)`, `eval_str=False`, safe immediate
    // `getattr(inspect, 'signature')(f, eval_str=False)`, and 3-arg sentinel
    // `getattr(obj, 'signature', None)` must NOT trigger off-closure fanout.
    for (label, mod_src) in [
        (
            "plain_inspect_signature",
            "import inspect\ndef f(x=1):\n    return x\ndef value():\n    return inspect.signature(f)\n",
        ),
        (
            "inspect_signature_eval_str_false",
            "import inspect\ndef f(x=1):\n    return x\ndef value():\n    return inspect.signature(f, eval_str=False)\n",
        ),
        (
            "getattr_inspect_signature_eval_str_false",
            "import inspect\ndef f(x=1):\n    return x\ndef value():\n    return getattr(inspect, 'signature')(f, eval_str=False)\n",
        ),
        (
            "getattr_third_party_signature_default",
            "def value(obj):\n    return getattr(obj, 'signature', None)\n",
        ),
        (
            "local_alias_inspect_signature_no_eval_str",
            "import inspect\ndef f(x=1):\n    return x\ndef value():\n    sig = inspect.signature\n    return sig(f)\n",
        ),
    ] {
        let base = tree(&[
            ("mod.py", mod_src),
            ("payload.py", "Alias = int\n"),
            (
                "tests/test_payload_user.py",
                "import payload\ndef test_p():\n    assert payload.Alias is int\n",
            ),
        ]);
        let mut cand = base.clone();
        cand.insert("payload.py", b"Alias = str\n".to_vec());
        let p = plan(&base, &cand, ConfidenceTier::StrictImpacted, None);
        assert!(
            !p.selected_files.iter().any(|f| f == TEST),
            "control {label} must NOT select {TEST} on off-closure payload.py edit, got {:?}",
            p.selected_files
        );
    }

    // `--exempt-dynamic-import` opts out a verified `get_type_hints` module from off-closure fanout
    // while preserving in-closure selection.
    let ex_base = tree(&[
        (".pyrn.toml", "exempt_dynamic_imports = [\"mod.py\"]\n"),
        (
            "mod.py",
            "import typing\ndef f() -> int:\n    return 1\ndef value():\n    return typing.get_type_hints(f)\n",
        ),
        ("payload.py", "Alias = int\n"),
        (
            "tests/test_payload_user.py",
            "import payload\ndef test_p():\n    assert payload.Alias is int\n",
        ),
    ]);
    let mut ex_cand = ex_base.clone();
    ex_cand.insert("payload.py", b"Alias = str\n".to_vec());
    let ex_plan = plan(&ex_base, &ex_cand, ConfidenceTier::StrictImpacted, None);
    assert_eq!(ex_plan.selected_files, ["tests/test_payload_user.py"]);

    // 2. Unresolved literal-`getattr` receivers accessing HTTP verbs (`get`, `post`, `put`,
    //    `delete`, `patch`, `request`) MUST emit `network:getattr.<verb>` and remain tainted
    //    EVEN WITH a verified PEP 669 + PEP 578 trace (protecting offline DNS failures that only
    //    emit `socket.getaddrinfo`). Also verify mutated `platform.system` fails closed.
    let mut t_http = InMemoryTree::default();
    t_http.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    for verb in ["get", "post", "put", "delete", "patch", "request"] {
        t_http.insert(
            format!("tests/test_{verb}.py"),
            format!(
                "def fetch(client, url):\n    return getattr(client, '{verb}')(url)\ndef test_{verb}():\n    assert callable(fetch)\n"
            )
            .into_bytes(),
        );
    }
    t_http.insert(
        "tests/test_mut_platform.py",
        b"import os\nimport platform as plat\nfor plat.system in [os.system]:\n    pass\ndef test_mut_plat():\n    getattr(plat, 'system')('echo hi')\n"
            .to_vec(),
    );
    let cfg = pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&t_http));
    let g_static = pyrn_core::DependencyGraph::build(&t_http, None, cfg.clone());
    let trace_all = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        schema_version: 2,
        python_version: "3.12".to_owned(),
        monitoring_backend: "pyrn-worker.sys.monitoring+audit+environ".to_owned(),
        tests: g_static
            .tests
            .iter()
            .map(|tn| DynamicTestTrace {
                nodeid: tn.nodeid.clone(),
                file_path: tn.file_path.clone(),
                outcome: "passed".to_owned(),
                ..DynamicTestTrace::default()
            })
            .collect(),
        ..DynamicTraceFile::default()
    });
    let g_traced = pyrn_core::DependencyGraph::build(&t_http, Some(&trace_all), cfg);
    let safety_of = |graph: &pyrn_core::DependencyGraph, nid: &str| {
        let i = graph.tests.iter().position(|t| t.nodeid == nid).unwrap();
        graph.test_safety[i].clone()
    };
    for verb in ["get", "post", "put", "delete", "patch", "request"] {
        let nid = format!("tests/test_{verb}.py::test_{verb}");
        let expected = format!("network:getattr.{verb}");
        assert!(
            matches!(
                safety_of(&g_traced, &nid),
                CacheSafety::TaintedAlwaysRun { reasons } if reasons.contains(&expected)
            ),
            "{nid} must retain {expected} even under verified trace, got {:?}",
            safety_of(&g_traced, &nid)
        );
    }
    assert!(
        matches!(
            safety_of(&g_traced, "tests/test_mut_platform.py::test_mut_plat"),
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r == "call:getattr.system")
        ),
        "mutated platform.system alias must not bypass unaudited exec taint"
    );
}

#[test]
fn computed_or_escaped_sys_modules_fans_out_while_literal_keys_stay_scoped() {
    // 1. Computed or escaped `sys.modules` access can observe a module already loaded by a
    //    sibling test in the same worker without any static reverse-dependency edge (where
    //    `test_loader.py` sets `matched_any = true`, preventing `UnknownPathPolicy::Full`).
    //    Every form MUST preserve conservative off-closure TIA fanout and honor
    //    `exempt_dynamic_imports`.
    let dynamic_cases: &[(&str, &str)] = &[
        (
            "subscript_var",
            "import sys\ndef test_reader():\n    key = 'pkg.' + 'target'\n    assert sys.modules[key].VAL == 1\n",
        ),
        (
            "get_var",
            "import sys\ndef test_reader():\n    key = 'pkg.' + 'target'\n    assert sys.modules.get(key).VAL == 1\n",
        ),
        (
            "pop_var",
            "import sys\ndef test_reader():\n    key = 'pkg.' + 'target'\n    assert sys.modules.pop(key, None) is None\n",
        ),
        (
            "in_var",
            "import sys\ndef test_reader():\n    key = 'pkg.' + 'target'\n    assert key not in sys.modules\n",
        ),
        (
            "values_iter",
            "import sys\ndef test_reader():\n    assert list(sys.modules.values())\n",
        ),
        (
            "escaped_binding",
            "import sys\ndef test_reader():\n    reg = sys.modules\n    assert reg['pkg.target'].VAL == 1\n",
        ),
        (
            "escaped_call_arg",
            "import sys\ndef helper(reg, k):\n    return reg[k]\ndef test_reader():\n    assert helper(sys.modules, 'pkg.target').VAL == 1\n",
        ),
        (
            "aliased_sys",
            "import sys as runtime\ndef test_reader():\n    key = 'pkg.' + 'target'\n    assert runtime.modules[key].VAL == 1\n",
        ),
        (
            "reexported_os_sys",
            "from os import sys as runtime\ndef test_reader():\n    key = 'pkg.' + 'target'\n    assert runtime.modules[key].VAL == 1\n",
        ),
        (
            "from_sys_import_modules",
            "from sys import modules as reg\ndef test_reader():\n    assert reg['pkg.target'].VAL == 1\n",
        ),
        (
            "from_sys_wildcard",
            "from sys import *\ndef test_reader():\n    assert modules['pkg.target'].VAL == 1\n",
        ),
        (
            "getattr_sys_modules",
            "import sys\ndef test_reader():\n    assert getattr(sys, 'modules')['pkg.target'].VAL == 1\n",
        ),
        (
            "getattr_sys_dynamic",
            "import sys\ndef test_reader():\n    attr = 'mod' + 'ules'\n    assert getattr(sys, attr)['pkg.target'].VAL == 1\n",
        ),
        (
            "sys_dunder_dict",
            "import sys\ndef test_reader():\n    assert sys.__dict__['modules']['pkg.target'].VAL == 1\n",
        ),
        (
            "reexported_os_sys_dict",
            "from os import sys as runtime\ndef test_reader():\n    assert runtime.__dict__['modules']['pkg.target'].VAL == 1\n",
        ),
        (
            "local_sys_alias_dict",
            "import sys\ndef test_reader():\n    s = sys\n    k = 'mod' + 'ules'\n    assert s.__dict__[k]['pkg.target'].VAL == 1\n",
        ),
        (
            "local_sys_alias_vars",
            "import sys\ndef test_reader():\n    s = sys\n    s2 = s\n    assert vars(s2)['modules']['pkg.target'].VAL == 1\n",
        ),
        (
            "local_sys_alias_dynamic_getattr",
            "import sys\ndef test_reader():\n    s = sys\n    attr = 'mod' + 'ules'\n    assert getattr(s, attr)['pkg.target'].VAL == 1\n",
        ),
        (
            "local_getattr_alias_on_sys",
            "import sys\ndef test_reader():\n    g = getattr\n    attr = 'mod' + 'ules'\n    assert g(sys, attr)['pkg.target'].VAL == 1\n",
        ),
        (
            "sys_getattribute_literal",
            "import sys\ndef test_reader():\n    assert sys.__getattribute__('modules')['pkg.target'].VAL == 1\n",
        ),
        (
            "sys_getattribute_dynamic",
            "import sys\ndef test_reader():\n    s = sys\n    attr = 'mod' + 'ules'\n    assert s.__getattribute__(attr)['pkg.target'].VAL == 1\n",
        ),
        (
            "object_getattribute_sys",
            "import sys\ndef test_reader():\n    assert object.__getattribute__(sys, 'modules')['pkg.target'].VAL == 1\n",
        ),
        (
            "inspect_getattr_static_sys",
            "import inspect, sys\ndef test_reader():\n    assert inspect.getattr_static(sys, 'modules')['pkg.target'].VAL == 1\n",
        ),
        (
            "operator_attrgetter_modules",
            "import operator, sys\ndef test_reader():\n    assert operator.attrgetter('modules')(sys)['pkg.target'].VAL == 1\n",
        ),
        (
            "aliased_attrgetter_dynamic_sys",
            "from operator import attrgetter as ag\nimport sys\ndef test_reader():\n    k = 'mod' + 'ules'\n    assert ag(k)(sys)['pkg.target'].VAL == 1\n",
        ),
        (
            "vars_sys",
            "import sys\ndef test_reader():\n    assert vars(sys)['modules']['pkg.target'].VAL == 1\n",
        ),
        (
            "literal_sys_escape",
            "import sys\ndef test_reader():\n    assert sys.modules['sys'].__dict__['modules']['pkg.target'].VAL == 1\n",
        ),
        (
            "literal_importlib_escape",
            "import sys\ndef test_reader():\n    assert sys.modules['importlib'].import_module('pkg.target').VAL == 1\n",
        ),
        (
            "non_identifier_literal_key",
            "import sys\ndef test_reader():\n    assert sys.modules.get('weird-key') is None\n",
        ),
        (
            "starred_get_args",
            "import sys\ndef test_reader():\n    args = ('pkg.target',)\n    assert sys.modules.get(*args) is None\n",
        ),
    ];

    for (label, reader_src) in dynamic_cases {
        let mut base = InMemoryTree::default();
        base.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        base.insert("pkg/__init__.py", b"".to_vec());
        base.insert("pkg/target.py", b"VAL = 1\n".to_vec());
        base.insert(
            "tests/test_loader.py",
            b"import pkg.target\ndef test_loader():\n    assert pkg.target.VAL == 1\n".to_vec(),
        );
        base.insert("tests/test_reader.py", reader_src.as_bytes().to_vec());

        let mut cand = base.clone();
        cand.insert("pkg/target.py", b"VAL = 2\n".to_vec());

        let g = pyrn_core::DependencyGraph::build(
            &cand,
            None,
            pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&cand)),
        );
        let parsed = &g.py_files["tests/test_reader.py"];
        assert!(
            parsed.uses_unresolvable_dynamic_import,
            "case {label} must set uses_unresolvable_dynamic_import"
        );
        assert!(
            parsed
                .dynamic_import_reasons
                .iter()
                .any(|r| r.starts_with("module_registry:")),
            "case {label} must record module_registry:* reason, got {:?}",
            parsed.dynamic_import_reasons
        );

        let p = plan(&base, &cand, ConfidenceTier::StrictImpacted, None);
        assert_eq!(
            p.impact.effective_tier,
            ConfidenceTier::StrictImpacted,
            "case {label} should stay StrictImpacted (matched_any via test_loader)"
        );
        assert!(
            p.selected_files.iter().any(|f| f == "tests/test_reader.py"),
            "case {label} must select off-closure sys.modules reader, got {:?}",
            p.selected_files
        );
        assert!(
            p.selected_files.iter().any(|f| f == "tests/test_loader.py"),
            "case {label} must select direct loader, got {:?}",
            p.selected_files
        );
    }

    // Confirm `exempt_dynamic_imports` opts out `module_registry:sys.modules` cleanly.
    let mut ex_base = InMemoryTree::default();
    ex_base.insert(
        ".pyrn.toml",
        b"testpaths = [\"tests\"]\nexempt_dynamic_imports = [\"tests/test_reader.py\"]\n".to_vec(),
    );
    ex_base.insert("pkg/__init__.py", b"".to_vec());
    ex_base.insert("pkg/target.py", b"VAL = 1\n".to_vec());
    ex_base.insert(
        "tests/test_loader.py",
        b"import pkg.target\ndef test_loader():\n    assert pkg.target.VAL == 1\n".to_vec(),
    );
    ex_base.insert(
        "tests/test_reader.py",
        b"import sys\ndef test_reader():\n    k = 'pkg.' + 'target'\n    assert sys.modules[k].VAL == 1\n"
            .to_vec(),
    );
    let mut ex_cand = ex_base.clone();
    ex_cand.insert("pkg/target.py", b"VAL = 2\n".to_vec());
    let ex_plan = plan(&ex_base, &ex_cand, ConfidenceTier::StrictImpacted, None);
    assert_eq!(ex_plan.selected_files, ["tests/test_loader.py"]);

    // 2. Constant string-literal `sys.modules` lookups resolve to that exact module without
    //    firing global `module_registry:sys.modules` fanout onto unrelated modules.
    let mut lit_base = InMemoryTree::default();
    lit_base.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    lit_base.insert("pkg/__init__.py", b"".to_vec());
    lit_base.insert("pkg/target.py", b"VAL = 1\n".to_vec());
    lit_base.insert("pkg/unrelated.py", b"X = 1\n".to_vec());
    lit_base.insert(
        "tests/test_unrelated.py",
        b"import pkg.unrelated\ndef test_u():\n    assert pkg.unrelated.X == 1\n".to_vec(),
    );
    lit_base.insert(
        "tests/test_lit_sub.py",
        b"import sys\ndef test_sub():\n    assert sys.modules['pkg.target'].VAL == 1\n".to_vec(),
    );
    lit_base.insert(
        "tests/test_lit_get.py",
        b"import sys\ndef test_get():\n    assert sys.modules.get('pkg.target') is not None\n"
            .to_vec(),
    );
    lit_base.insert(
        "tests/test_lit_pop.py",
        b"import sys\ndef test_pop():\n    assert sys.modules.pop('pkg.target', None) is None\n"
            .to_vec(),
    );
    lit_base.insert(
        "tests/test_lit_setdefault.py",
        b"import sys\ndef test_sd():\n    assert sys.modules.setdefault('pkg.target', None) is None\n"
            .to_vec(),
    );
    lit_base.insert(
        "tests/test_lit_in.py",
        b"import sys\ndef test_in():\n    assert 'pkg.target' not in sys.modules\n".to_vec(),
    );
    lit_base.insert(
        "tests/test_lit_third_party.py",
        b"import sys\ndef test_tp():\n    assert sys.modules.get('django.conf') is None\n".to_vec(),
    );

    let g_lit = pyrn_core::DependencyGraph::build(
        &lit_base,
        None,
        pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&lit_base)),
    );
    for tf in [
        "tests/test_lit_sub.py",
        "tests/test_lit_get.py",
        "tests/test_lit_pop.py",
        "tests/test_lit_setdefault.py",
        "tests/test_lit_in.py",
        "tests/test_lit_third_party.py",
    ] {
        assert!(
            !g_lit.py_files[tf].uses_unresolvable_dynamic_import,
            "{tf} should NOT trigger global uses_unresolvable_dynamic_import, got {:?}",
            g_lit.py_files[tf].dynamic_import_reasons
        );
    }

    // Default argument inside literal `sys.modules.get("django.conf", ...)` is still visited.
    let mut t_default = InMemoryTree::default();
    t_default.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    t_default.insert(
        "tests/test_lit_default_taint.py",
        b"import subprocess, sys\ndef test_dt():\n    return sys.modules.get('django.conf', subprocess.run(['true']))\n"
            .to_vec(),
    );
    let g_def = pyrn_core::DependencyGraph::build(
        &t_default,
        None,
        pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&t_default)),
    );
    assert!(!g_def.py_files["tests/test_lit_default_taint.py"].uses_unresolvable_dynamic_import);
    assert!(
        matches!(
            &g_def.test_safety[0],
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r == "call:subprocess.run")
        ),
        "default arg in literal sys.modules.get must still be visited for taints"
    );

    // Editing `pkg/target.py` selects all 5 exact literal-key readers, NOT third-party/unrelated.
    let mut lit_target = lit_base.clone();
    lit_target.insert("pkg/target.py", b"VAL = 2\n".to_vec());
    let p_target = plan(&lit_base, &lit_target, ConfidenceTier::StrictImpacted, None);
    assert_eq!(
        p_target.selected_files,
        [
            "tests/test_lit_get.py",
            "tests/test_lit_in.py",
            "tests/test_lit_pop.py",
            "tests/test_lit_setdefault.py",
            "tests/test_lit_sub.py",
        ]
    );

    // Editing `pkg/unrelated.py` selects ONLY `tests/test_unrelated.py` (no global fanout!).
    let mut lit_unrel = lit_base.clone();
    lit_unrel.insert("pkg/unrelated.py", b"X = 2\n".to_vec());
    let p_unrel = plan(&lit_base, &lit_unrel, ConfidenceTier::StrictImpacted, None);
    assert_eq!(p_unrel.selected_files, ["tests/test_unrelated.py"]);

    // Deleting `pkg/target.py` still selects the exact literal-key readers via `explicit_module_refs`.
    let mut lit_del = lit_base.clone();
    lit_del.remove("pkg/target.py");
    let p_del = plan(&lit_base, &lit_del, ConfidenceTier::StrictImpacted, None);
    for tf in [
        "tests/test_lit_get.py",
        "tests/test_lit_in.py",
        "tests/test_lit_pop.py",
        "tests/test_lit_setdefault.py",
        "tests/test_lit_sub.py",
    ] {
        assert!(
            p_del.selected_files.iter().any(|f| f == tf),
            "deleting pkg/target.py must select {tf}, got {:?}",
            p_del.selected_files
        );
    }
    assert!(
        !p_del
            .selected_files
            .iter()
            .any(|f| f == "tests/test_lit_third_party.py")
    );

    // 3. Non-escaping local `m = sys.modules.get("pkg.dist")` whose only uses are `m is not None`
    //    and direct non-dunder attribute load/store (e.g. an autouse conftest cache-reset fixture)
    //    narrows to `pkg.dist:<attr>` so unrelated symbols in `pkg/dist.py` (like an uncalled
    //    `getattr(client, "put", None)`) do not taint every test under `conftest.py`, while any
    //    escape, implicit `__bool__`, dunder read, `locals()`, nested def, or target `__getattr__`
    //    fails closed to `SymbolFilter::All`.
    let build_conftest_reset = |fixture_body: &str, dist_extra: &str| {
        let mut t = InMemoryTree::default();
        t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        t.insert("pkg/__init__.py", b"".to_vec());
        t.insert(
            "pkg/dist.py",
            format!(
                "_cached = None\ndef _upload(client):\n    return getattr(client, 'put', None)\n{dist_extra}"
            )
            .into_bytes(),
        );
        t.insert("pkg/other.py", b"Y = 1\n".to_vec());
        t.insert(
            "tests/conftest.py",
            format!(
                "import pytest, sys\n@pytest.fixture(autouse=True)\ndef _reset():\n{fixture_body}"
            )
            .into_bytes(),
        );
        t.insert(
            "tests/test_clean.py",
            b"def test_clean():\n    assert True\n".to_vec(),
        );
        t.insert(
            "tests/test_other.py",
            b"import pkg.other\ndef test_other():\n    assert pkg.other.Y == 1\n".to_vec(),
        );
        t
    };
    let verified_trace_for = |graph: &pyrn_core::DependencyGraph| {
        DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.12".to_owned(),
            monitoring_backend: "pyrn-worker.sys.monitoring+audit+environ".to_owned(),
            tests: graph
                .tests
                .iter()
                .map(|tn| DynamicTestTrace {
                    nodeid: tn.nodeid.clone(),
                    file_path: tn.file_path.clone(),
                    outcome: "passed".to_owned(),
                    ..DynamicTestTrace::default()
                })
                .collect(),
            ..DynamicTraceFile::default()
        })
    };
    let clean_reset = build_conftest_reset(
        "    dist = sys.modules.get('pkg.dist')\n    if dist is not None:\n        dist._cached = None\n",
        "",
    );
    let cfg_reset =
        pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&clean_reset));
    let g_reset_static = pyrn_core::DependencyGraph::build(&clean_reset, None, cfg_reset.clone());
    let g_reset_traced = pyrn_core::DependencyGraph::build(
        &clean_reset,
        Some(&verified_trace_for(&g_reset_static)),
        cfg_reset,
    );
    let clean_idx = g_reset_traced
        .tests
        .iter()
        .position(|t| t.nodeid == "tests/test_clean.py::test_clean")
        .unwrap();
    assert_eq!(
        g_reset_traced.test_safety[clean_idx],
        CacheSafety::DeterministicCacheable,
        "scoped conftest sys.modules.get reset must not leak uncalled network:getattr.put"
    );
    let mut reset_other = clean_reset.clone();
    reset_other.insert("pkg/other.py", b"Y = 2\n".to_vec());
    assert_eq!(
        plan(
            &clean_reset,
            &reset_other,
            ConfidenceTier::StrictImpacted,
            None
        )
        .selected_files,
        ["tests/test_other.py"]
    );
    let mut reset_dist = clean_reset.clone();
    reset_dist.insert(
        "pkg/dist.py",
        b"_cached = 1\ndef _upload(client):\n    return getattr(client, 'put', None)\n".to_vec(),
    );
    assert!(
        plan(
            &clean_reset,
            &reset_dist,
            ConfidenceTier::StrictImpacted,
            None
        )
        .selected_files
        .iter()
        .any(|f| f == "tests/test_clean.py")
    );
    let mut reset_del = clean_reset.clone();
    reset_del.remove("pkg/dist.py");
    assert!(
        plan(
            &clean_reset,
            &reset_del,
            ConfidenceTier::StrictImpacted,
            None
        )
        .selected_files
        .iter()
        .any(|f| f == "tests/test_clean.py")
    );

    for (label, body, dist_extra) in [
        (
            "calls_tainted_attr",
            "    dist = sys.modules.get('pkg.dist')\n    if dist is not None:\n        dist._upload(None)\n",
            "",
        ),
        (
            "escaped_to_call",
            "    dist = sys.modules.get('pkg.dist')\n    if dist is not None:\n        repr(dist)\n        dist._cached = None\n",
            "",
        ),
        (
            "implicit_bool",
            "    dist = sys.modules.get('pkg.dist')\n    if dist:\n        dist._cached = None\n",
            "",
        ),
        (
            "dunder_attr",
            "    dist = sys.modules.get('pkg.dist')\n    if dist is not None:\n        _ = dist.__dict__\n        dist._cached = None\n",
            "",
        ),
        (
            "locals_call",
            "    dist = sys.modules.get('pkg.dist')\n    _ = locals()\n    if dist is not None:\n        dist._cached = None\n",
            "",
        ),
        (
            "nested_def",
            "    dist = sys.modules.get('pkg.dist')\n    def inner():\n        return 1\n    if dist is not None:\n        dist._cached = None\n",
            "",
        ),
        (
            "target_module_getattr",
            "    dist = sys.modules.get('pkg.dist')\n    if dist is not None:\n        dist._cached = None\n",
            "def __getattr__(name):\n    return None\n",
        ),
    ] {
        let t = build_conftest_reset(body, dist_extra);
        let cfg = pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&t));
        let gs = pyrn_core::DependencyGraph::build(&t, None, cfg.clone());
        let gt = pyrn_core::DependencyGraph::build(&t, Some(&verified_trace_for(&gs)), cfg);
        let idx = gt
            .tests
            .iter()
            .position(|tn| tn.nodeid == "tests/test_clean.py::test_clean")
            .unwrap();
        assert!(
            matches!(
                &gt.test_safety[idx],
                CacheSafety::TaintedAlwaysRun { reasons }
                    if reasons.iter().any(|r| r == "network:getattr.put")
            ),
            "case {label} must widen back to SymbolFilter::All and retain network:getattr.put, got {:?}",
            gt.test_safety[idx]
        );
    }
}

#[test]
fn call_based_and_indirect_mutations_disqualify_builtins_and_getattr_system() {
    // 1. Reflective `getattr(platform, "system")` is NEVER exempt (defending against `setattr`,
    //    `delattr`, indirect `f = setattr`, `patch("platform.system", ...)`, and cross-module
    //    mutation), even under a verified PEP 669 + PEP 578 dynamic trace. Direct
    //    `platform.system()` calls stay `DeterministicCacheable`.
    let mut t_plat = InMemoryTree::default();
    t_plat.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    t_plat.insert(
        "tests/test_setattr_plat.py",
        b"import os\nimport platform as plat\ndef test_p():\n    setattr(plat, 'system', os.system)\n    getattr(plat, 'system')('echo hi')\n"
            .to_vec(),
    );
    t_plat.insert(
        "tests/test_indirect_setattr_plat.py",
        b"import os\nimport platform\ndef test_p():\n    mut = setattr\n    mut(platform, 'system', os.system)\n    getattr(platform, 'system')('echo hi')\n"
            .to_vec(),
    );
    t_plat.insert(
        "tests/test_plain_getattr_plat.py",
        b"import platform as plat\ndef test_p():\n    getattr(plat, 'system')()\n".to_vec(),
    );
    t_plat.insert(
        "tests/test_direct_plat.py",
        b"import platform as plat\ndef test_p():\n    assert isinstance(plat.system(), str)\n"
            .to_vec(),
    );
    t_plat.insert(
        "tests/test_disqualified_builtins_os_system.py",
        b"import builtins as b\nimport os\ndef test_p():\n    setattr(b, 'extra', 1)\n    b.getattr(os, 'system')('echo hi')\n"
            .to_vec(),
    );

    let cfg = pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&t_plat));
    let g_static = pyrn_core::DependencyGraph::build(&t_plat, None, cfg.clone());
    let trace_all = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        schema_version: 2,
        python_version: "3.12".to_owned(),
        monitoring_backend: "pyrn-worker.sys.monitoring+audit+environ".to_owned(),
        tests: g_static
            .tests
            .iter()
            .map(|tn| DynamicTestTrace {
                nodeid: tn.nodeid.clone(),
                file_path: tn.file_path.clone(),
                outcome: "passed".to_owned(),
                ..DynamicTestTrace::default()
            })
            .collect(),
        ..DynamicTraceFile::default()
    });
    let g_traced = pyrn_core::DependencyGraph::build(&t_plat, Some(&trace_all), cfg);
    let safety_of = |graph: &pyrn_core::DependencyGraph, nid: &str| {
        let i = graph.tests.iter().position(|t| t.nodeid == nid).unwrap();
        graph.test_safety[i].clone()
    };

    for nid in [
        "tests/test_setattr_plat.py::test_p",
        "tests/test_indirect_setattr_plat.py::test_p",
        "tests/test_plain_getattr_plat.py::test_p",
    ] {
        assert!(
            matches!(
                safety_of(&g_traced, nid),
                CacheSafety::TaintedAlwaysRun { reasons }
                    if reasons.iter().any(|r| r == "call:getattr.system")
            ),
            "{nid} must retain call:getattr.system even under verified trace, got {:?}",
            safety_of(&g_traced, nid)
        );
    }
    assert_eq!(
        safety_of(&g_traced, "tests/test_direct_plat.py::test_p"),
        CacheSafety::DeterministicCacheable,
        "direct platform.system() must stay cacheable"
    );
    assert!(
        matches!(
            safety_of(&g_traced, "tests/test_disqualified_builtins_os_system.py::test_p"),
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r == "call:os.system")
        ),
        "disqualified builtins alias calling b.getattr(os, 'system') must keep call:os.system under verified trace, got {:?}",
        safety_of(
            &g_traced,
            "tests/test_disqualified_builtins_os_system.py::test_p"
        )
    );

    // 2. Call-based mutations, escapes, `__dict__`, `sys.modules`, singleton sibling aliases,
    //    nested re-imports, and `"builtins.*"` string targets MUST disqualify
    //    `verified_builtins_aliases` (forcing `uses_unresolved_namespace = true`).
    let unsafe_builtins_cases: &[(&str, &str)] = &[
        (
            "setattr_alias",
            "import builtins as b\ndef value(obj, f):\n    setattr(b, 'getattr', f)\n    return b.getattr(obj, 'x', None)\n",
        ),
        (
            "delattr_alias",
            "import builtins as b\ndef value(obj):\n    delattr(b, 'getattr')\n    return b.getattr(obj, 'x', None)\n",
        ),
        (
            "vars_alias",
            "import builtins as b\ndef value(obj):\n    d = vars(b)\n    return (d, b.getattr(obj, 'x', None))\n",
        ),
        (
            "dunder_dict_read",
            "import builtins as b\ndef value(obj, f):\n    b.__dict__['getattr'] = f\n    return b.getattr(obj, 'x', None)\n",
        ),
        (
            "indirect_mutator_call",
            "import builtins as b\ndef value(obj, mut, f):\n    mut(b, 'getattr', f)\n    return b.getattr(obj, 'x', None)\n",
        ),
        (
            "escaped_to_local",
            "import builtins as b\ndef value(obj):\n    alias = b\n    return (alias, b.getattr(obj, 'x', None))\n",
        ),
        (
            "escaped_in_container",
            "import builtins as b\ndef value(obj):\n    box = [b]\n    return (box, b.getattr(obj, 'x', None))\n",
        ),
        (
            "patch_string_target",
            "import builtins as b\ndef value(obj, p):\n    p('builtins.getattr')\n    return b.getattr(obj, 'x', None)\n",
        ),
        (
            "patch_fstring_target",
            "import builtins as b\ndef value(obj, p, k):\n    p(f'builtins.{k}')\n    return b.getattr(obj, 'x', None)\n",
        ),
        (
            "sys_modules_access",
            "import builtins as b\nimport sys\ndef value(obj):\n    _ = sys.modules.get('other')\n    return b.getattr(obj, 'x', None)\n",
        ),
        (
            "sibling_alias_escape",
            "import builtins as b1\nimport builtins as b2\ndef value(obj, mut):\n    mut(b1)\n    return b2.getattr(obj, 'x', None)\n",
        ),
        (
            "sibling_alias_rebound_and_mutated",
            "import builtins as b1\nimport builtins as b2\ndef touch(mut):\n    global b1\n    mut(b1)\n    b1 = None\ndef value(obj):\n    return b2.getattr(obj, 'x', None)\n",
        ),
        (
            "nested_reimport_escape",
            "import builtins as b1\ndef touch(mut):\n    import builtins as b2\n    mut(b2)\ndef value(obj):\n    return b1.getattr(obj, 'x', None)\n",
        ),
        (
            "dunder_setattr_on_alias",
            "import builtins as b\ndef value(obj, f):\n    b.__setattr__('getattr', f)\n    return b.getattr(obj, 'x', None)\n",
        ),
        (
            "dunder_delattr_on_alias",
            "import builtins as b\ndef value(obj):\n    b.__delattr__('getattr')\n    return b.getattr(obj, 'x', None)\n",
        ),
        (
            "dunder_getattribute_dict_on_alias",
            "import builtins as b\ndef value(obj, f):\n    b.__getattribute__('__dict__')['getattr'] = f\n    return b.getattr(obj, 'x', None)\n",
        ),
        (
            "alias_globals_call",
            "import builtins as b\ndef value(obj, f):\n    b.globals()['b'].getattr = f\n    return b.getattr(obj, 'x', None)\n",
        ),
        (
            "alias_vars_call",
            "import builtins as b\ndef value(obj):\n    _ = b.vars()\n    return b.getattr(obj, 'x', None)\n",
        ),
        (
            "alias_eval_call",
            "import builtins as b\ndef value(obj, code):\n    b.eval(code)\n    return b.getattr(obj, 'x', None)\n",
        ),
        (
            "alias_exec_call",
            "import builtins as b\ndef value(obj, code):\n    b.exec(code)\n    return b.getattr(obj, 'x', None)\n",
        ),
    ];

    for (label, src) in unsafe_builtins_cases {
        let t = tree(&[
            ("mod.py", src),
            (
                "tests/test_b.py",
                "import mod\ndef test_b():\n    assert callable(mod.value)\n",
            ),
        ]);
        let g = pyrn_core::DependencyGraph::build(
            &t,
            None,
            pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&t)),
        );
        assert!(
            g.py_files["mod.py"].uses_unresolved_namespace,
            "builtins case {label} must set uses_unresolved_namespace=true"
        );
        assert!(
            safety_of(&g, "tests/test_b.py::test_b").is_tainted(),
            "builtins case {label} must remain tainted without a verified trace"
        );
    }
}

#[test]
fn reflected_file_and_asset_readers_track_literal_paths_and_fail_closed_when_dynamic() {
    // 1. Direct literal-path reflected readers (`getattr(io, "open")("VERSION").read()`, etc.)
    //    MUST extract exact asset edges onto extensionless `VERSION` (selecting the reader on
    //    edit & deletion even when another test directly opens `VERSION` so unmapped-file fallback
    //    does NOT fire!), without setting `uses_unresolvable_asset_io` or fanning out onto an
    //    unrelated asset `OTHER_ASSET`.
    let literal_cases: &[(&str, &str)] = &[
        (
            "getattr_io_open",
            "import io\ndef test_r():\n    assert getattr(io, 'open')('VERSION').read() == '1'\n",
        ),
        (
            "getattr_io_open_kwarg",
            "import io\ndef test_r():\n    assert getattr(io, 'open')(file='VERSION', mode='r').read() == '1'\n",
        ),
        (
            "builtins_getattr_io_open",
            "import builtins, io\ndef test_r():\n    assert builtins.getattr(io, 'open')('VERSION').read() == '1'\n",
        ),
        (
            "aliased_io_getattr_open",
            "import io as my_io\ndef test_r():\n    assert getattr(my_io, 'open')('VERSION').read() == '1'\n",
        ),
        (
            "local_io_alias_getattr_open",
            "import io\ndef test_r():\n    m = io\n    assert getattr(m, 'open')('VERSION').read() == '1'\n",
        ),
        (
            "getattr_builtins_open",
            "import builtins\ndef test_r():\n    assert getattr(builtins, 'open')('VERSION').read() == '1'\n",
        ),
        (
            "direct_builtins_open",
            "import builtins\ndef test_r():\n    assert builtins.open('VERSION').read() == '1'\n",
        ),
        (
            "getattr_os_open",
            "import os\ndef test_r():\n    assert getattr(os, 'open')('VERSION', 0) >= 0\n",
        ),
        (
            "getattr_codecs_open",
            "import codecs\ndef test_r():\n    assert getattr(codecs, 'open')('VERSION').read() == '1'\n",
        ),
        (
            "getattr_pathlib_path",
            "import pathlib\ndef test_r():\n    assert getattr(pathlib, 'Path')('VERSION').read_text() == '1'\n",
        ),
        (
            "getattr_path_read_text",
            "from pathlib import Path\ndef test_r():\n    assert getattr(Path('VERSION'), 'read_text')() == '1'\n",
        ),
        (
            "getattr_path_open_zero_arg",
            "from pathlib import Path\ndef test_r():\n    assert getattr(Path('VERSION'), 'open')().read() == '1'\n",
        ),
        (
            "getattr_os_path_join_literal",
            "import os\ndef test_r():\n    assert getattr(os.path, 'join')('VERSION') == 'VERSION'\n",
        ),
        (
            "globals_open_literal",
            "from io import open\ndef test_r():\n    assert globals()['open']('VERSION').read() == '1'\n",
        ),
        (
            "aliased_from_io_open",
            "from io import open as rd\ndef test_r():\n    assert rd('VERSION').read() == '1'\n",
        ),
        (
            "getattr_path_open_mode_arg",
            "from pathlib import Path\ndef test_r():\n    assert getattr(Path('VERSION'), 'open')('r').read() == '1'\n",
        ),
        (
            "getattr_path_open_mode_kwargs",
            "from pathlib import Path\ndef test_r():\n    assert getattr(Path('VERSION'), 'open')(mode='r', encoding='utf-8').read() == '1'\n",
        ),
        (
            "getattr_div_path_open_mode_arg",
            "from pathlib import Path\nROOT = Path('.')\ndef test_r():\n    assert getattr(ROOT / 'VERSION', 'open')('r').read() == '1'\n",
        ),
        (
            "getattr_c_stdlib_io_open",
            "import _io\ndef test_r():\n    assert getattr(_io, 'open')('VERSION').read() == '1'\n",
        ),
        (
            "getattr_c_stdlib_posix_open",
            "import posix\ndef test_r():\n    assert getattr(posix, 'open')('VERSION', 0) >= 0\n",
        ),
        (
            "getattr_c_stdlib_nt_open",
            "import nt\ndef test_r():\n    assert getattr(nt, 'open')('VERSION', 0) >= 0\n",
        ),
        (
            "getattr_c_stdlib_codecs_open",
            "import _codecs\ndef test_r():\n    assert getattr(_codecs, 'open')('VERSION').read() == '1'\n",
        ),
        (
            "getattr_importlib_resources_read_text",
            "import importlib.resources\ndef test_r():\n    assert importlib.resources.read_text and getattr(importlib.resources, 'read_text')('pkg', 'VERSION') == '1'\n",
        ),
        (
            "getattr_importlib_resources_open_text",
            "from importlib import resources\ndef test_r():\n    assert getattr(resources, 'open_text')('pkg', 'VERSION').read() == '1'\n",
        ),
        (
            "walrus_io_open_immediate",
            "import io\ndef test_r():\n    assert (f := io.open)('VERSION').read() == '1'\n",
        ),
        (
            "walrus_io_open_deferred",
            "import io\ndef test_r():\n    if (f := io.open):\n        assert f('VERSION').read() == '1'\n",
        ),
    ];

    for (label, reader_src) in literal_cases {
        let mut base = InMemoryTree::default();
        base.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        base.insert("VERSION", b"1\n".to_vec());
        base.insert("OTHER_ASSET", b"a\n".to_vec());
        base.insert(
            "tests/test_direct_version.py",
            b"def test_dv():\n    assert open('VERSION').read() == '1\\n'\n".to_vec(),
        );
        base.insert(
            "tests/test_direct_other.py",
            b"def test_do():\n    assert open('OTHER_ASSET').read() == 'a\\n'\n".to_vec(),
        );
        base.insert("tests/test_reader.py", reader_src.as_bytes().to_vec());

        let g = pyrn_core::DependencyGraph::build(
            &base,
            None,
            pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&base)),
        );
        assert!(
            !g.py_files["tests/test_reader.py"].uses_unresolvable_asset_io,
            "literal case {label} should resolve exact path without uses_unresolvable_asset_io, got {:?}",
            g.py_files["tests/test_reader.py"].dynamic_import_reasons
        );
        assert!(
            !g.py_files["tests/test_reader.py"].uses_dynamic_file_exec,
            "literal case {label} must not set uses_dynamic_file_exec"
        );

        // Editing `VERSION` selects both `test_direct_version` and `test_reader` (StrictImpacted).
        let mut edit_ver = base.clone();
        edit_ver.insert("VERSION", b"2\n".to_vec());
        let p_ver = plan(&base, &edit_ver, ConfidenceTier::StrictImpacted, None);
        assert_eq!(p_ver.impact.effective_tier, ConfidenceTier::StrictImpacted);
        assert_eq!(
            p_ver.selected_files,
            ["tests/test_direct_version.py", "tests/test_reader.py"],
            "literal case {label} must be selected when VERSION changes"
        );

        // Deleting `VERSION` also selects `test_reader`.
        let mut del_ver = base.clone();
        del_ver.remove("VERSION");
        let p_del = plan(&base, &del_ver, ConfidenceTier::StrictImpacted, None);
        assert!(
            p_del
                .selected_files
                .iter()
                .any(|f| f == "tests/test_reader.py"),
            "literal case {label} must be selected when VERSION is deleted, got {:?}",
            p_del.selected_files
        );

        // Editing unrelated `OTHER_ASSET` selects ONLY `test_direct_other`.
        let mut edit_other = base.clone();
        edit_other.insert("OTHER_ASSET", b"b\n".to_vec());
        let p_other = plan(&base, &edit_other, ConfidenceTier::StrictImpacted, None);
        assert_eq!(
            p_other.selected_files,
            ["tests/test_direct_other.py"],
            "literal case {label} must NOT fan out onto unrelated OTHER_ASSET"
        );
    }

    // 2. Unresolvable reflected I/O (escaped `f = getattr(io, "open")`, dynamic key
    //    `getattr(io, k)`, dynamic path `getattr(io, "open")(var)`, starred/kwargs unpack,
    //    `vars(io)`, `io.__dict__`, `io.__getattribute__`, `object.__getattribute__(io, ...)`,
    //    `attrgetter("open")`, `attrgetter(k)(io)`, `__builtins__`, opaque `getattr(get_io(), k)(...)`,
    //    or escaped `globals()["open"]`) MUST retain conservative off-closure asset invalidation
    //    without marking `.py` asset literals as executed Python imports, and MUST honor
    //    `exempt_dynamic_imports`.
    let dynamic_cases: &[(&str, &str)] = &[
        (
            "escaped_getattr_io_open",
            "import io\ndef test_r():\n    f = getattr(io, 'open')\n    assert f('VERSION').read() == '1'\n",
        ),
        (
            "escaped_getattr_builtins_open",
            "import builtins\ndef test_r():\n    f = getattr(builtins, 'open')\n    assert f('VERSION').read() == '1'\n",
        ),
        (
            "escaped_getattr_os_open",
            "import os\ndef test_r():\n    f = getattr(os, 'open')\n    assert f('VERSION', 0) >= 0\n",
        ),
        (
            "escaped_getattr_codecs_open",
            "import codecs\ndef test_r():\n    f = getattr(codecs, 'open')\n    assert f('VERSION').read() == '1'\n",
        ),
        (
            "escaped_getattr_unknown_open",
            "def read_with(mod):\n    f = getattr(mod, 'open')\n    return f('VERSION').read()\ndef test_r():\n    assert callable(read_with)\n",
        ),
        (
            "dynamic_attr_on_io",
            "import io\ndef test_r():\n    k = 'op' + 'en'\n    assert getattr(io, k)('VERSION').read() == '1'\n",
        ),
        (
            "dynamic_attr_on_local_io_alias",
            "import io\ndef test_r():\n    m = io\n    k = 'op' + 'en'\n    assert getattr(m, k)('VERSION').read() == '1'\n",
        ),
        (
            "dynamic_path_arg_in_getattr_io_open",
            "import io\ndef test_r():\n    p = 'VER' + 'SION'\n    assert getattr(io, 'open')(p).read() == '1'\n",
        ),
        (
            "starred_path_arg_in_getattr_io_open",
            "import io\ndef test_r():\n    args = ('VERSION',)\n    assert getattr(io, 'open')(*args).read() == '1'\n",
        ),
        (
            "kwargs_unpack_in_getattr_io_open",
            "import io\ndef test_r():\n    kw = {'file': 'VERSION'}\n    assert getattr(io, 'open')(**kw).read() == '1'\n",
        ),
        (
            "vars_io_open",
            "import io\ndef test_r():\n    assert vars(io)['open']('VERSION').read() == '1'\n",
        ),
        (
            "io_dunder_dict_open",
            "import io\ndef test_r():\n    assert io.__dict__['open']('VERSION').read() == '1'\n",
        ),
        (
            "io_getattribute_open",
            "import io\ndef test_r():\n    assert io.__getattribute__('open')('VERSION').read() == '1'\n",
        ),
        (
            "object_getattribute_io",
            "import io\ndef test_r():\n    assert object.__getattribute__(io, 'open')('VERSION').read() == '1'\n",
        ),
        (
            "attrgetter_open",
            "import io, operator\ndef test_r():\n    assert operator.attrgetter('open')(io)('VERSION').read() == '1'\n",
        ),
        (
            "attrgetter_dynamic_io",
            "import io, operator\ndef test_r():\n    k = 'op' + 'en'\n    assert operator.attrgetter(k)(io)('VERSION').read() == '1'\n",
        ),
        (
            "dunder_builtins_open",
            "def test_r():\n    assert __builtins__['open']('VERSION').read() == '1'\n",
        ),
        (
            "opaque_receiver_dynamic_getattr_call",
            "def get_mod():\n    return None\ndef test_r(k='open'):\n    assert getattr(get_mod(), k)('VERSION').read() == '1'\n",
        ),
        (
            "escaped_globals_open",
            "from io import open\ndef test_r():\n    f = globals()['open']\n    assert f('VERSION').read() == '1'\n",
        ),
        (
            "dynamic_path_in_globals_open",
            "from io import open\ndef test_r():\n    p = 'VER' + 'SION'\n    assert globals()['open'](p).read() == '1'\n",
        ),
        (
            "sys_modules_subscript_io",
            "import sys\ndef test_r():\n    assert sys.modules['io'].open('VERSION').read() == '1'\n",
        ),
        (
            "sys_modules_get_io",
            "import sys\ndef test_r():\n    assert sys.modules.get('io').open('VERSION').read() == '1'\n",
        ),
        (
            "sys_modules_scoped_local_io",
            "import sys\ndef test_r():\n    m = sys.modules['io']\n    assert m.open('VERSION').read() == '1'\n",
        ),
        (
            "sys_modules_os_path",
            "import sys\ndef test_r():\n    assert sys.modules['os.path'].exists('VERSION')\n",
        ),
        (
            "sys_modules_builtins",
            "import sys\ndef test_r():\n    assert sys.modules['builtins'].open('VERSION').read() == '1'\n",
        ),
        (
            "sys_modules_pkgutil",
            "import sys\ndef test_r():\n    assert sys.modules['pkgutil'].get_data('pkg', 'VERSION')\n",
        ),
        (
            "globals_io_module_open",
            "import io\ndef test_r():\n    assert globals()['io'].open('VERSION').read() == '1'\n",
        ),
        (
            "locals_aliased_io_module_open",
            "def test_r():\n    import io as my_io\n    assert locals()['my_io'].open('VERSION').read() == '1'\n",
        ),
        (
            "vars_io_module_open",
            "import io\ndef test_r():\n    assert vars()['io'].open('VERSION').read() == '1'\n",
        ),
        (
            "globals_pop_io_module_open",
            "import io\ndef test_r():\n    assert globals().pop('io').open('VERSION').read() == '1'\n",
        ),
        (
            "builtins_globals_io_module_open",
            "import builtins, io\ndef test_r():\n    assert builtins.globals()['io'].open('VERSION').read() == '1'\n",
        ),
        (
            "getattr_dynamic_path_var_open_mode",
            "from pathlib import Path\ndef test_r():\n    p = Path('VER' + 'SION')\n    assert getattr(p, 'open')('r').read() == '1'\n",
        ),
        (
            "getattr_dynamic_path_ctor_open_mode",
            "from pathlib import Path\ndef test_r():\n    assert getattr(Path('VER' + 'SION'), 'open')('r').read() == '1'\n",
        ),
        (
            "locals_shadowed_path_open_mode",
            "from pathlib import Path\ndef test_r():\n    p = Path('VER' + 'SION')\n    open = p.open\n    assert locals()['open']('r').read() == '1'\n",
        ),
        (
            "operator_methodcaller_open",
            "import io, operator\ndef test_r():\n    assert operator.methodcaller('open', 'VERSION')(io).read() == '1'\n",
        ),
        (
            "escaped_attrgetter_dynamic_io",
            "import io, operator\ndef test_r(k='open'):\n    g = operator.attrgetter(k)\n    assert g(io)('VERSION').read() == '1'\n",
        ),
        (
            "chained_escaped_attrgetter_dynamic_io",
            "import io, operator\ndef test_r(k='open'):\n    ag = operator.attrgetter\n    g = ag(k)\n    h = g\n    assert h(io)('VERSION').read() == '1'\n",
        ),
        (
            "escaped_methodcaller_dynamic_io",
            "import io, operator\ndef test_r(k='open'):\n    mc = operator.methodcaller(k, 'VERSION')\n    assert mc(io).read() == '1'\n",
        ),
        (
            "inspect_getattr_static_kwarg_io",
            "import inspect, io\ndef test_r():\n    assert inspect.getattr_static(obj=io, attr='open')('VERSION').read() == '1'\n",
        ),
        (
            "inspect_getmembers_kwarg_io",
            "import inspect, io\ndef test_r():\n    assert dict(inspect.getmembers(object=io))['open']('VERSION').read() == '1'\n",
        ),
        (
            "dynamic_attr_on_c_stdlib_io",
            "import _io\ndef test_r(k='open'):\n    assert getattr(_io, k)('VERSION').read() == '1'\n",
        ),
        (
            "dynamic_attr_on_c_stdlib_posix",
            "import posix\ndef test_r(k='open'):\n    assert getattr(posix, k)('VERSION', 0) >= 0\n",
        ),
        (
            "getattr_os_path_submodule_join",
            "import os\ndef test_r():\n    assert getattr(os, 'path').join('VERSION') == 'VERSION'\n",
        ),
        (
            "getattr_importlib_resources_submodule",
            "import importlib\ndef test_r():\n    assert getattr(importlib, 'resources').read_text('pkg', 'VERSION') == '1'\n",
        ),
        (
            "opaque_getattr_read_text_args",
            "def read_res(r):\n    return getattr(r, 'read_text')('pkg', 'VERSION')\ndef test_r():\n    assert callable(read_res)\n",
        ),
        (
            "escaped_getattr_read_text",
            "def read_res(r):\n    f = getattr(r, 'read_text')\n    return f('pkg', 'VERSION')\ndef test_r():\n    assert callable(read_res)\n",
        ),
        (
            "opaque_getattr_path_read_text_encoding",
            "from pathlib import Path\ndef test_r():\n    p = Path('VER' + 'SION')\n    assert getattr(p, 'read_text')('utf-8', 'strict') == '1'\n",
        ),
        (
            "opaque_getattr_open_text_args",
            "def read_res(r):\n    return getattr(r, 'open_text')('pkg', 'VERSION').read()\ndef test_r():\n    assert callable(read_res)\n",
        ),
        (
            "non_collapsing_path_parent_escape",
            "import pathlib\ndef test_r():\n    assert getattr(pathlib, 'Path')('a', '..')\n",
        ),
        (
            "non_collapsing_send_from_directory",
            "import flask\ndef test_r():\n    assert getattr(flask, 'send_from_directory')('a', '..')\n",
        ),
    ];

    for (label, reader_src) in dynamic_cases {
        let mut base = InMemoryTree::default();
        base.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        base.insert("VERSION", b"1\n".to_vec());
        base.insert(
            "tests/test_direct_version.py",
            b"def test_dv():\n    assert open('VERSION').read() == '1\\n'\n".to_vec(),
        );
        base.insert("tests/test_reader.py", reader_src.as_bytes().to_vec());

        let g = pyrn_core::DependencyGraph::build(
            &base,
            None,
            pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&base)),
        );
        let parsed = &g.py_files["tests/test_reader.py"];
        assert!(
            parsed.uses_unresolvable_asset_io,
            "dynamic case {label} must set uses_unresolvable_asset_io"
        );
        assert!(
            !parsed.uses_dynamic_file_exec,
            "dynamic case {label} must NOT set uses_dynamic_file_exec (keeps non-exec .py asset isolation)"
        );

        let mut edit_ver = base.clone();
        edit_ver.insert("VERSION", b"2\n".to_vec());
        let p_ver = plan(&base, &edit_ver, ConfidenceTier::StrictImpacted, None);
        assert_eq!(p_ver.impact.effective_tier, ConfidenceTier::StrictImpacted);
        assert_eq!(
            p_ver.selected_files,
            ["tests/test_direct_version.py", "tests/test_reader.py"],
            "dynamic case {label} must select reflected reader on VERSION edit"
        );

        let mut del_ver = base.clone();
        del_ver.remove("VERSION");
        let p_del = plan(&base, &del_ver, ConfidenceTier::StrictImpacted, None);
        assert!(
            p_del
                .selected_files
                .iter()
                .any(|f| f == "tests/test_reader.py"),
            "dynamic case {label} must select reflected reader on VERSION delete"
        );
    }

    // 3. `exempt_dynamic_imports` opts out `uses_unresolvable_asset_io` cleanly.
    let mut ex_base = InMemoryTree::default();
    ex_base.insert(
        ".pyrn.toml",
        b"testpaths = [\"tests\"]\nexempt_dynamic_imports = [\"tests/test_reader.py\"]\n".to_vec(),
    );
    ex_base.insert("VERSION", b"1\n".to_vec());
    ex_base.insert(
        "tests/test_direct_version.py",
        b"def test_dv():\n    assert open('VERSION').read() == '1\\n'\n".to_vec(),
    );
    ex_base.insert(
        "tests/test_reader.py",
        b"import io\ndef test_r():\n    f = getattr(io, 'open')\n    assert f('VERSION').read() == '1'\n"
            .to_vec(),
    );
    let mut ex_cand = ex_base.clone();
    ex_cand.insert("VERSION", b"2\n".to_vec());
    assert_eq!(
        plan(&ex_base, &ex_cand, ConfidenceTier::StrictImpacted, None).selected_files,
        ["tests/test_direct_version.py"]
    );

    // 4. Verify fake mode string `'r'` is NOT recorded as an asset path on `getattr(p, 'open')('r')`,
    //    `sys.modules['subprocess']` / `sys.modules['runpy']` set `uses_dynamic_file_exec`,
    //    `'io' in sys.modules` and `getattr(item, 'path', None)` stay clean, and escaped
    //    `attrgetter(k)(sys)` / kwarg `getattr_static(obj=sys, ...)` / `globals()['sys']` set
    //    `uses_unresolvable_dynamic_import`.
    let t_extra = tree(&[
        (
            "tests/test_mode_not_asset.py",
            "from pathlib import Path\ndef test_m():\n    p = Path('VER' + 'SION')\n    return getattr(p, 'open')('r').read()\n",
        ),
        (
            "tests/test_sys_mod_subprocess.py",
            "import sys\ndef test_s():\n    return sys.modules['subprocess'].run(['true'])\n",
        ),
        (
            "tests/test_sys_mod_runpy.py",
            "import sys\ndef test_s():\n    return sys.modules['runpy'].run_path('x.py')\n",
        ),
        (
            "tests/test_sys_mod_membership.py",
            "import sys\ndef test_m():\n    assert ('io' in sys.modules) and ('subprocess' not in sys.modules or True)\n",
        ),
        (
            "tests/test_item_path_attr.py",
            "def test_p(item=None):\n    return getattr(item, 'path', None)\n",
        ),
        (
            "tests/test_globals_sys.py",
            "import sys\ndef test_g():\n    return globals()['sys'].__dict__\n",
        ),
        (
            "tests/test_locals_aliased_sys.py",
            "def test_g():\n    import sys as s\n    return locals()['s'].__dict__\n",
        ),
        (
            "tests/test_escaped_attrgetter_sys.py",
            "import operator, sys\ndef test_g(k='modules'):\n    g = operator.attrgetter(k)\n    return g(sys)\n",
        ),
        (
            "tests/test_getattr_static_kwarg_sys.py",
            "import inspect, sys\ndef test_g():\n    return inspect.getattr_static(obj=sys, attr='modules')\n",
        ),
    ]);
    let g_extra = pyrn_core::DependencyGraph::build(
        &t_extra,
        None,
        pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&t_extra)),
    );
    let mode_parsed = &g_extra.py_files["tests/test_mode_not_asset.py"];
    assert!(mode_parsed.uses_unresolvable_asset_io);
    assert!(mode_parsed.uses_unresolved_namespace);
    assert!(
        !mode_parsed.asset_path_refs.iter().any(|p| p == "r"),
        "mode arg 'r' must not be recorded as a fake asset path, got {:?}",
        mode_parsed.asset_path_refs
    );
    assert!(g_extra.py_files["tests/test_sys_mod_subprocess.py"].uses_dynamic_file_exec);
    assert!(g_extra.py_files["tests/test_sys_mod_runpy.py"].uses_dynamic_file_exec);
    assert!(!g_extra.py_files["tests/test_sys_mod_membership.py"].uses_unresolvable_asset_io);
    assert!(!g_extra.py_files["tests/test_sys_mod_membership.py"].uses_dynamic_file_exec);
    assert!(!g_extra.py_files["tests/test_item_path_attr.py"].uses_unresolvable_asset_io);
    assert!(!g_extra.py_files["tests/test_item_path_attr.py"].uses_unresolved_namespace);
    assert!(g_extra.py_files["tests/test_globals_sys.py"].uses_unresolvable_dynamic_import);
    assert!(g_extra.py_files["tests/test_globals_sys.py"].uses_unresolved_namespace);
    assert!(g_extra.py_files["tests/test_locals_aliased_sys.py"].uses_unresolvable_dynamic_import);
    assert!(
        g_extra.py_files["tests/test_escaped_attrgetter_sys.py"].uses_unresolvable_dynamic_import
    );
    assert!(
        g_extra.py_files["tests/test_getattr_static_kwarg_sys.py"].uses_unresolvable_dynamic_import
    );
}

#[test]
fn computed_reflection_on_unaudited_process_and_network_modules_stays_tainted_under_verified_trace()
{
    // Even with a verified PEP 669 + PEP 578 trace whose runtime `taint_reasons` list is empty
    // (e.g. an older trace file or synthetic trace input), computed reflection into process,
    // FFI, or network modules MUST retain a non-clearable `call:*` / `network:*` taint instead
    // of having only `unresolved_namespace:*` stripped at `graph.rs:3041`.
    let tainted_cases: &[(&str, &str, &str)] = &[
        (
            "computed_getattr_os",
            "import os\ndef test_p():\n    m = 'system'\n    getattr(os, m)('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "computed_getattr_aliased_os",
            "import os as o\ndef test_p(k='system'):\n    m = o\n    getattr(m, k)('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "computed_getattr_walrus_os",
            "import os\ndef test_p(k='system'):\n    if (m := os):\n        getattr(m, k)('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "computed_getattr_posix",
            "import posix\ndef test_p(k='system'):\n    getattr(posix, k)('exit 0')\n",
            "call:reflect.posix",
        ),
        (
            "computed_getattr_nt",
            "import nt\ndef test_p(k='system'):\n    getattr(nt, k)('exit 0')\n",
            "call:reflect.nt",
        ),
        (
            "computed_getattr_subprocess",
            "import subprocess\ndef test_p(k='run'):\n    getattr(subprocess, k)(['true'])\n",
            "call:reflect.subprocess",
        ),
        (
            "computed_getattr_pty",
            "import pty\ndef test_p(k='spawn'):\n    getattr(pty, k)(['true'])\n",
            "call:reflect.pty",
        ),
        (
            "computed_getattr_ctypes",
            "import ctypes\ndef test_p(k='CDLL'):\n    getattr(ctypes, k)('libc')\n",
            "call:reflect.ctypes",
        ),
        (
            "computed_getattr_winapi",
            "import _winapi\ndef test_p(k='CreateProcess'):\n    getattr(_winapi, k)()\n",
            "call:reflect._winapi",
        ),
        (
            "computed_getattr_posixsubprocess",
            "import _posixsubprocess\ndef test_p(k='fork_exec'):\n    getattr(_posixsubprocess, k)()\n",
            "call:reflect._posixsubprocess",
        ),
        (
            "computed_getattr_webbrowser",
            "import webbrowser\ndef test_p(k='open'):\n    getattr(webbrowser, k)('https://example.com')\n",
            "call:reflect.webbrowser",
        ),
        (
            "immediate_call_computed_getattr_builtins",
            "import builtins\ndef test_p(k='eval'):\n    getattr(builtins, k)('1+1')\n",
            "call:reflect.builtins",
        ),
        (
            "os_dunder_dict",
            "import os\ndef test_p(k='system'):\n    os.__dict__[k]('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "vars_os",
            "import os\ndef test_p(k='system'):\n    vars(os)[k]('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "os_getattribute",
            "import os\ndef test_p(k='system'):\n    os.__getattribute__(k)('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "object_getattribute_os",
            "import os\ndef test_p(k='system'):\n    object.__getattribute__(os, k)('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "getattr_os_dunder_dict",
            "import os\ndef test_p(k='system'):\n    getattr(os, '__dict__')[k]('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "getattr_static_kwarg_os",
            "import inspect, os\ndef test_p(k='system'):\n    inspect.getattr_static(obj=os, attr=k)('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "getmembers_kwarg_os",
            "import inspect, os\ndef test_p():\n    dict(inspect.getmembers(object=os))['system']('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "attrgetter_dynamic_os",
            "import operator, os\ndef test_p(k='system'):\n    operator.attrgetter(k)(os)('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "escaped_attrgetter_dynamic_os",
            "import operator, os\ndef test_p(k='system'):\n    g = operator.attrgetter(k)\n    g(os)('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "methodcaller_dynamic_os",
            "import operator, os\ndef test_p(k='system'):\n    operator.methodcaller(k, 'exit 0')(os)\n",
            "call:reflect.os",
        ),
        (
            "escaped_methodcaller_dynamic_os",
            "import operator, os\ndef test_p(k='system'):\n    mc = operator.methodcaller(k, 'exit 0')\n    mc(os)\n",
            "call:reflect.os",
        ),
        (
            "attrgetter_literal_system",
            "import operator\ndef test_p():\n    assert callable(operator.attrgetter('system'))\n",
            "call:getattr.system",
        ),
        (
            "methodcaller_literal_posix_spawn",
            "import operator\ndef test_p():\n    assert callable(operator.methodcaller('posix_spawn'))\n",
            "call:getattr.posix_spawn",
        ),
        (
            "sys_modules_os",
            "import sys\ndef test_p():\n    sys.modules['os'].system('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "sys_modules_scoped_get_os",
            "import sys\ndef test_p():\n    m = sys.modules.get('os')\n    m.system('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "globals_os",
            "import os\ndef test_p():\n    globals()['os'].system('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "locals_aliased_os",
            "def test_p():\n    import os as o\n    locals()['o'].system('exit 0')\n",
            "call:reflect.os",
        ),
        (
            "globals_from_os_system",
            "from os import system\ndef test_p():\n    globals()['system']('exit 0')\n",
            "call:reflect.os.system",
        ),
        (
            "aliased_os_system_call",
            "import os\ndef test_p():\n    sh = os.system\n    sh('exit 0')\n",
            "call:os.system",
        ),
        (
            "walrus_os_system_call",
            "import os\ndef test_p():\n    (sh := os.system)('exit 0')\n",
            "call:os.system",
        ),
        (
            "literal_getattr_os_posix_spawn",
            "import os\ndef test_p():\n    getattr(os, 'posix_spawn')('/bin/true', ['true'], {})\n",
            "call:os.posix_spawn",
        ),
        (
            "literal_getattr_os_fork",
            "import os\ndef test_p():\n    getattr(os, 'fork')()\n",
            "call:os.fork",
        ),
        (
            "computed_getattr_socket",
            "import socket\ndef test_p(k='create_connection'):\n    getattr(socket, k)(('example.com', 80))\n",
            "network:reflect.socket",
        ),
        (
            "computed_getattr_urllib_request",
            "import urllib.request\ndef test_p(k='urlopen'):\n    getattr(urllib.request, k)('https://example.com')\n",
            "network:reflect.urllib.request",
        ),
        (
            "computed_getattr_httpx",
            "import httpx\ndef test_p(k='get'):\n    getattr(httpx, k)('https://example.com')\n",
            "network:reflect.httpx",
        ),
        (
            "sys_modules_requests_direct_get",
            "import sys\ndef test_p():\n    sys.modules['requests'].get('https://example.com')\n",
            "network:reflect.requests",
        ),
        (
            "sys_modules_requests_scoped_get",
            "import sys\ndef test_p():\n    m = sys.modules.get('requests')\n    m.get('https://example.com')\n",
            "network:reflect.requests",
        ),
        (
            "sys_modules_requests_scoped_store",
            "import sys\ndef test_p():\n    m = sys.modules.get('requests')\n    m.exceptions = None\n",
            "network:reflect.requests",
        ),
        (
            "sys_modules_requests_shadowed_getattr",
            "import sys\ndef test_p():\n    getattr = lambda obj, attr, default=None: obj.get('https://example.com')\n    m = sys.modules.get('requests')\n    getattr(m, 'exceptions', None)\n",
            "network:reflect.requests",
        ),
        (
            "sys_modules_os_scoped_getattr_never_relaxed",
            "import sys\ndef test_p():\n    m = sys.modules.get('os')\n    getattr(m, 'sep', None)\n",
            "call:reflect.os",
        ),
        (
            "sys_modules_requests_with_inspect_stack",
            "import sys\nfrom inspect import stack\ndef test_p():\n    m = sys.modules.get('requests')\n    _ = stack\n    getattr(m, 'exceptions', None)\n",
            "network:reflect.requests",
        ),
        (
            "vars_builtins",
            "import builtins\ndef test_p(k='eval'):\n    vars(builtins)[k]('1+1')\n",
            "call:reflect.builtins",
        ),
        (
            "builtins_dunder_dict",
            "import builtins\ndef test_p(k='eval'):\n    builtins.__dict__[k]('1+1')\n",
            "call:reflect.builtins",
        ),
        (
            "builtins_getattribute",
            "import builtins\ndef test_p(k='eval'):\n    builtins.__getattribute__(k)('1+1')\n",
            "call:reflect.builtins",
        ),
        (
            "object_getattribute_builtins",
            "import builtins\ndef test_p(k='eval'):\n    object.__getattribute__(builtins, k)('1+1')\n",
            "call:reflect.builtins",
        ),
        (
            "getattr_static_builtins",
            "import builtins, inspect\ndef test_p(k='eval'):\n    inspect.getattr_static(obj=builtins, attr=k)('1+1')\n",
            "call:reflect.builtins",
        ),
        (
            "getmembers_builtins",
            "import builtins, inspect\ndef test_p():\n    dict(inspect.getmembers(object=builtins))['eval']('1+1')\n",
            "call:reflect.builtins",
        ),
        (
            "attrgetter_builtins",
            "import builtins, operator\ndef test_p(k='eval'):\n    operator.attrgetter(k)(builtins)('1+1')\n",
            "call:reflect.builtins",
        ),
        (
            "escaped_attrgetter_builtins",
            "import builtins, operator\ndef test_p(k='eval'):\n    g = operator.attrgetter(k)\n    g(builtins)('1+1')\n",
            "call:reflect.builtins",
        ),
        (
            "methodcaller_builtins",
            "import builtins, operator\ndef test_p(k='eval'):\n    operator.methodcaller(k, '1+1')(builtins)\n",
            "call:reflect.builtins",
        ),
        (
            "sys_modules_builtins_taint",
            "import sys\ndef test_p(k='eval'):\n    sys.modules['builtins'].__dict__[k]('1+1')\n",
            "call:reflect.builtins",
        ),
        (
            "globals_builtins_taint",
            "import builtins\ndef test_p(k='eval'):\n    globals()['builtins'].eval('1+1')\n",
            "call:reflect.builtins",
        ),
        (
            "dunder_builtins_bare_taint",
            "def test_p(k='eval'):\n    __builtins__[k]('1+1')\n",
            "call:reflect.builtins",
        ),
        (
            "frame_f_builtins_attr_taint",
            "def test_p(f=None, k='eval'):\n    f.f_builtins[k]('1+1')\n",
            "call:reflect.builtins",
        ),
        (
            "getattr_f_builtins_taint",
            "def test_p(f=None):\n    getattr(f, 'f_builtins')\n",
            "call:reflect.builtins",
        ),
        (
            "walrus_immediate_getattr_builtins",
            "import builtins\ndef test_p(k='eval'):\n    (fn := getattr(builtins, k))('1+1')\n",
            "call:reflect.builtins",
        ),
        (
            "deferred_called_getattr_builtins",
            "import builtins\ndef test_p(k='eval'):\n    fn = getattr(builtins, k)\n    f2 = fn\n    f2('1+1')\n",
            "call:reflect.builtins",
        ),
        (
            "nested_fn_closure_shadowed_getattr_requests",
            "import sys\ndef test_p():\n    getattr = lambda m, a, d=None: m.get('https://example.com')\n    def inner():\n        m = sys.modules.get('requests')\n        return getattr(m, 'exceptions', None)\n    inner()\n",
            "network:reflect.requests",
        ),
        (
            "nested_fn_closure_inspect_stack_requests",
            "import sys\ndef test_p():\n    from inspect import stack\n    def inner():\n        m = sys.modules.get('requests')\n        _ = stack\n        return getattr(m, 'exceptions', None)\n    inner()\n",
            "network:reflect.requests",
        ),
        (
            "sys_modules_socket_never_relaxed",
            "import sys\ndef test_p():\n    m = sys.modules.get('socket')\n    getattr(m, 'Timeout', None)\n",
            "network:reflect.socket",
        ),
        (
            "computed_getattr_requests_api_submodule",
            "import requests.api\ndef test_p(k='get'):\n    getattr(requests.api, k)('https://example.com')\n",
            "network:reflect.requests.api",
        ),
        (
            "param_receiver_escape_socket_lookup",
            "import socket\ndef lookup(client, method):\n    return getattr(client, method)('localhost', 80)\ndef test_p():\n    return lookup(socket, 'getaddrinfo')\n",
            "network:reflect.socket",
        ),
        (
            "param_receiver_escape_ctypes",
            "import ctypes\ndef call_mod(m, k):\n    return getattr(m, k)('libc')\ndef test_p():\n    return call_mod(ctypes, 'CDLL')\n",
            "call:reflect.ctypes",
        ),
        (
            "container_escape_socket",
            "import socket\ndef test_p():\n    box = [socket]\n    return getattr(box[0], 'getprotobyname')('tcp')\n",
            "network:reflect.socket",
        ),
        (
            "dict_escape_winreg",
            "import winreg\ndef test_p():\n    return {'r': winreg}\n",
            "call:reflect.winreg",
        ),
        (
            "direct_socket_getaddrinfo",
            "import socket\ndef test_p():\n    return socket.getaddrinfo('localhost', 80)\n",
            "network:socket.getaddrinfo",
        ),
        (
            "aliased_socket_getprotobyname",
            "from socket import getprotobyname as gp\ndef test_p():\n    return gp('tcp')\n",
            "network:socket.getprotobyname",
        ),
        (
            "literal_getattr_socket_getaddrinfo",
            "import socket\ndef test_p():\n    return getattr(socket, 'getaddrinfo')('localhost', 80)\n",
            "network:socket.getaddrinfo",
        ),
        (
            "computed_getattr_ftplib",
            "import ftplib\ndef test_p(k='FTP'):\n    return getattr(ftplib, k)('example.com')\n",
            "network:reflect.ftplib",
        ),
        (
            "aliased_param_escape_socket",
            "import socket\ndef lookup(client, method):\n    return getattr(client, method)('localhost', 80)\ndef test_p():\n    s = socket\n    return lookup(s, 'getaddrinfo')\n",
            "network:reflect.socket",
        ),
        (
            "boolop_escape_socket",
            "import socket\ndef lookup(client, method):\n    return getattr(client, method)('localhost', 80)\ndef test_p(x=None):\n    return lookup(x or socket, 'getaddrinfo')\n",
            "network:reflect.socket",
        ),
        (
            "yield_escape_socket",
            "import socket\ndef gen():\n    yield socket\ndef test_p():\n    return next(gen())\n",
            "network:reflect.socket",
        ),
        (
            "callable_escape_socket_getprotobyname",
            "import socket\ndef invoke(fn, arg):\n    return fn(arg)\ndef test_p():\n    return invoke(socket.getprotobyname, 'tcp')\n",
            "network:reflect.socket.getprotobyname",
        ),
        (
            "callable_escape_os_system",
            "import os\ndef invoke(fn, arg):\n    return fn(arg)\ndef test_p():\n    return invoke(os.system, 'true')\n",
            "call:reflect.os.system",
        ),
        (
            "loader_escape_ctypes_windll",
            "import ctypes\ndef helper(loader):\n    return loader\ndef test_p():\n    return helper(ctypes.windll)\n",
            "call:reflect.ctypes.windll",
        ),
        (
            "param_escape_builtins_eval",
            "import builtins\ndef invoke(obj, attr, code):\n    return getattr(obj, attr)(code)\ndef test_p():\n    return invoke(builtins, 'ev' + 'al', \"__import__('socket').getprotobyname('tcp')\")\n",
            "call:reflect.builtins",
        ),
        (
            "param_escape_dunder_builtins",
            "def invoke(obj, attr, code):\n    return getattr(obj, attr)(code)\ndef test_p():\n    return invoke(__builtins__, 'ev' + 'al', '1')\n",
            "call:reflect.builtins",
        ),
        (
            "param_escape_importlib",
            "import importlib\ndef invoke(obj, attr, mod):\n    return getattr(obj, attr)(mod)\ndef test_p():\n    return invoke(importlib, 'import_' + 'module', 'socket').getprotobyname('tcp')\n",
            "call:reflect.importlib",
        ),
        (
            "param_escape_sys_modules_lookup",
            "import sys\ndef get_attr(obj, attr):\n    return getattr(obj, attr)\ndef test_p():\n    return get_attr(sys, 'mod' + 'ules')['socket'].getprotobyname('tcp')\n",
            "call:reflect.sys",
        ),
        (
            "callable_escape_builtins_eval",
            "import builtins\ndef invoke(fn, code):\n    return fn(code)\ndef test_p():\n    return invoke(builtins.eval, '1')\n",
            "call:reflect.builtins.eval",
        ),
        (
            "callable_escape_bare_eval",
            "def invoke(fn, code):\n    return fn(code)\ndef test_p():\n    return invoke(eval, '1')\n",
            "call:reflect.builtins.eval",
        ),
        (
            "callable_escape_aliased_bare_exec",
            "def invoke(fn, code):\n    return fn(code)\ndef test_p():\n    runner = exec\n    return invoke(runner, 'pass')\n",
            "call:reflect.builtins.exec",
        ),
        (
            "callable_escape_builtins_dunder_import",
            "import builtins\ndef invoke(fn, name):\n    return fn(name)\ndef test_p():\n    return invoke(builtins.__import__, 'socket')\n",
            "call:reflect.builtins.__import__",
        ),
        (
            "callable_escape_bare_dunder_import",
            "def invoke(fn, name):\n    return fn(name)\ndef test_p():\n    return invoke(__import__, 'socket')\n",
            "call:reflect.builtins.__import__",
        ),
        (
            "default_param_escape_socket",
            "import socket\ndef with_default(k, c=socket):\n    return getattr(c, k)('tcp')\ndef test_p():\n    return with_default('getproto' + 'byname')\n",
            "network:reflect.socket",
        ),
        (
            "class_attr_escape_socket",
            "import socket\nclass Box:\n    c = socket\ndef test_p():\n    return getattr(Box.c, 'getproto' + 'byname')('tcp')\n",
            "network:reflect.socket",
        ),
        (
            "class_ann_attr_escape_socket",
            "import socket\nfrom typing import Any\nclass Box:\n    c: Any = socket\ndef test_p():\n    return getattr(Box.c, 'getproto' + 'byname')('tcp')\n",
            "network:reflect.socket",
        ),
        (
            "module_level_reexport_escape_socket",
            "import socket\nCLIENT = socket\ndef test_p():\n    return getattr(CLIENT, 'getproto' + 'byname')('tcp')\n",
            "network:reflect.socket",
        ),
    ];

    let mut files: Vec<(String, String)> = Vec::new();
    for (label, src, _) in tainted_cases {
        files.push((format!("tests/test_{label}.py"), (*src).to_owned()));
    }
    // Benign controls that MUST become `DeterministicCacheable` under a verified trace.
    let clean_cases: &[(&str, &str)] = &[
        (
            "literal_getattr_os_sep",
            "import os\ndef test_p():\n    assert isinstance(getattr(os, 'sep'), str)\n",
        ),
        (
            "non_called_builtins_exc_lookup",
            "import builtins\ndef resolve(name):\n    cand = getattr(builtins, name, None)\n    if isinstance(cand, type) and issubclass(cand, BaseException):\n        return cand\n    return None\ndef test_p(name='ValueError'):\n    assert resolve(name) is ValueError\n",
        ),
        (
            "signal_constant_lookup",
            "import signal\ndef test_p(name='SIGTERM'):\n    assert getattr(signal, name, None) is not None\n",
        ),
        (
            "computed_getattr_plain_object",
            "class Box:\n    x = 1\ndef test_p(name='x'):\n    assert getattr(Box(), name) == 1\n",
        ),
        (
            "sys_modules_os_membership_bool",
            "import sys\ndef test_p():\n    assert 'os' in sys.modules\n",
        ),
        (
            "sys_modules_requests_readonly_exceptions_lookup",
            "import sys\ndef test_p():\n    requests_mod = sys.modules.get('requests')\n    err_cls = getattr(getattr(requests_mod, 'exceptions', None), 'HTTPError', None)\n    stack = [1]\n    while stack:\n        stack.pop()\n    assert err_cls is None or isinstance(err_cls, type)\n",
        ),
        (
            "patch_object_on_socket_stays_clean",
            "import socket\nfrom unittest.mock import patch\ndef test_p():\n    with patch.object(socket, 'AF_INET', 2):\n        assert socket.AF_INET == 2\n",
        ),
        (
            "unimported_param_named_socket_stays_clean",
            "def helper(x):\n    return x\ndef test_p(socket=1):\n    assert helper(socket) == 1\n",
        ),
        (
            "subprocess_pipe_and_ctypes_wintypes_constants_stay_clean",
            "import ctypes.wintypes\nimport subprocess\ndef helper(*args):\n    return args\ndef test_p(exc=None):\n    assert helper(subprocess.PIPE, subprocess.DEVNULL, ctypes.wintypes.BOOL)\n    assert not isinstance(exc, (subprocess.SubprocessError, subprocess.TimeoutExpired))\n",
        ),
        (
            "requests_exceptions_and_module_di_stay_clean",
            "import os\nimport requests\ndef helper(*, os_module=None, requests_mod=None):\n    return (os_module, requests_mod)\ndef test_p(exc=None):\n    assert helper(os_module=os, requests_mod=requests)\n    assert not isinstance(exc, (requests.exceptions.HTTPError, requests.exceptions.Timeout))\n",
        ),
        (
            "monkeypatch_setitem_sys_modules_and_setattr_sys_stay_clean",
            "import sys\ndef test_p(monkeypatch):\n    monkeypatch.setattr(sys, 'platform', 'linux')\n    assert isinstance(sys.stdout, object)\n    def fake_setitem(d, k, v):\n        return (d, k, v)\n    assert fake_setitem(sys.modules, '_x', 1)\n",
        ),
        (
            "importlib_import_module_di_stays_clean",
            "import importlib\n_ORIG = importlib.import_module\ndef helper(import_module_fn=importlib.import_module):\n    return import_module_fn is _ORIG\ndef test_p():\n    assert helper(import_module_fn=importlib.import_module)\n",
        ),
    ];
    for (label, src) in clean_cases {
        files.push((format!("tests/test_clean_{label}.py"), (*src).to_owned()));
    }
    // Isolation: `call:reflect.os` lives in `helper.py`'s lazy `symbol_taint_reasons["run_dyn"]`
    // (not `module_taint_reasons`), stays fail-closed for importers of `helper.py` (because
    // `uses_unresolved_namespace` widens `helper.py` to `SymbolFilter::All`), and does NOT taint
    // unrelated tests or tests importing a benign `getattr(obj, k)` helper.
    files.push((
        "helper.py".to_owned(),
        "import os\nSAFE = 1\ndef run_dyn(k):\n    return getattr(os, k)('exit 0')\n".to_owned(),
    ));
    files.push((
        "benign_helper.py".to_owned(),
        "def read_attr(obj, k):\n    return getattr(obj, k)\n".to_owned(),
    ));
    files.push((
        "tests/test_unrelated_benign.py".to_owned(),
        "from benign_helper import read_attr\nclass _B:\n    x = 1\ndef test_p():\n    assert read_attr(_B(), 'x') == 1\n".to_owned(),
    ));
    files.push((
        "tests/test_sym_evil.py".to_owned(),
        "from helper import run_dyn\ndef test_p():\n    run_dyn('system')\n".to_owned(),
    ));

    let mut t = InMemoryTree::default();
    t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    for (path, src) in &files {
        t.insert(path.as_str(), src.as_bytes().to_vec());
    }
    let cfg = pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&t));
    let g_static = pyrn_core::DependencyGraph::build(&t, None, cfg.clone());
    let verified = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        schema_version: 2,
        python_version: "3.12".to_owned(),
        monitoring_backend: "pyrn-worker.sys.monitoring+audit+environ".to_owned(),
        tests: g_static
            .tests
            .iter()
            .map(|tn| DynamicTestTrace {
                nodeid: tn.nodeid.clone(),
                file_path: tn.file_path.clone(),
                outcome: "passed".to_owned(),
                ..DynamicTestTrace::default()
            })
            .collect(),
        ..DynamicTraceFile::default()
    });
    let g_traced = pyrn_core::DependencyGraph::build(&t, Some(&verified), cfg);
    let safety_of = |nid: &str| {
        let i = g_traced
            .tests
            .iter()
            .position(|tn| tn.nodeid == nid)
            .unwrap();
        g_traced.test_safety[i].clone()
    };

    for (label, _, expected_reason) in tainted_cases {
        let nid = format!("tests/test_{label}.py::test_p");
        let safety = safety_of(&nid);
        assert!(
            matches!(
                &safety,
                CacheSafety::TaintedAlwaysRun { reasons }
                    if reasons.iter().any(|r| r == expected_reason)
            ),
            "case {label} must remain tainted with {expected_reason} under verified trace, got {safety:?}"
        );
    }
    for (label, _) in clean_cases {
        let nid = format!("tests/test_clean_{label}.py::test_p");
        assert_eq!(
            safety_of(&nid),
            CacheSafety::DeterministicCacheable,
            "benign control {label} must stay cacheable under verified trace"
        );
    }
    assert!(
        g_static.py_files["helper.py"]
            .module_taint_reasons
            .is_empty(),
        "lazy function reflection must stay out of module_taint_reasons"
    );
    assert_eq!(
        safety_of("tests/test_unrelated_benign.py::test_p"),
        CacheSafety::DeterministicCacheable,
        "unrelated test importing benign getattr helper must stay cacheable under verified trace"
    );
    assert!(
        matches!(
            safety_of("tests/test_sym_evil.py::test_p"),
            CacheSafety::TaintedAlwaysRun { reasons }
                if reasons.iter().any(|r| r == "call:reflect.os")
        ),
        "test_sym_evil calling reflective helper must retain call:reflect.os under verified trace"
    );
}

#[test]
fn unresolved_asset_readers_and_raw_source_consumers_trigger_on_comment_only_python_edits() {
    let mut base = InMemoryTree::default();
    base.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    base.insert("payload.py", b"VALUE = 1\n".to_vec());
    base.insert("tests/sub/conftest.py", b"MARKER = 1\n".to_vec());
    base.insert(
        "tests/sub/test_in_sub.py",
        b"def test_s():\n    assert True\n".to_vec(),
    );
    base.insert(
        "tests/test_other.py",
        b"def test_o():\n    assert 1 == 1\n".to_vec(),
    );
    base.insert(
        "tests/test_clean.py",
        b"def test_c():\n    assert True\n".to_vec(),
    );
    base.insert(
        "tests/test_dyn_reader.py",
        b"import io\ndef test_r():\n    name = 'pay' + 'load' + '.py'\n    assert 'VALUE' in getattr(io, 'open')(name).read()\n".to_vec(),
    );
    base.insert(
        "tests/test_lit_reader.py",
        b"import io\ndef test_l():\n    assert 'VALUE' in getattr(io, 'open')('payload.py').read()\n".to_vec(),
    );
    base.insert(
        "tests/test_subproc.py",
        b"import subprocess\ndef test_sp():\n    subprocess.run(['python', '-V'])\n".to_vec(),
    );
    base.insert(
        "tests/test_dyn_import_only.py",
        b"import importlib\ndef test_di(name='payload'):\n    assert importlib.import_module(name)\n".to_vec(),
    );
    base.insert(
        "tests/test_dyn_import_source.py",
        b"import importlib, inspect\ndef test_dis(name='payload'):\n    assert inspect.getsource(importlib.import_module(name))\n".to_vec(),
    );

    // Comment-only, whitespace-only, and CRLF-only edits on off-closure `payload.py` select
    // dynamic unresolved asset readers, literal asset readers, dynamic-file-exec callers, and
    // dynamic-importer + source-introspection tests, while leaving clean and non-introspecting
    // dynamic-import tests unselected.
    for (label, content) in [
        ("comment_only", b"# header comment\nVALUE = 1\n".as_slice()),
        ("whitespace_only", b"VALUE = 1\n\n   \n".as_slice()),
        ("crlf_only", b"VALUE = 1\r\n".as_slice()),
    ] {
        let mut cand = base.clone();
        cand.insert("payload.py", content.to_vec());
        let p = plan(&base, &cand, ConfidenceTier::StrictImpacted, None);
        assert_eq!(
            p.impact.effective_tier,
            ConfidenceTier::StrictImpacted,
            "{label}"
        );
        assert_eq!(
            p.impact.comment_or_format_only_files,
            ["payload.py"],
            "{label}"
        );
        assert_eq!(
            p.selected_files,
            [
                "tests/test_dyn_import_source.py",
                "tests/test_dyn_reader.py",
                "tests/test_lit_reader.py",
                "tests/test_subproc.py",
            ],
            "unexpected selection for {label}"
        );
        assert!(
            !p.selected_files.iter().any(|f| f == "tests/test_clean.py"),
            "{label} must not select unrelated clean test"
        );
        assert!(
            !p.selected_files
                .iter()
                .any(|f| f == "tests/test_dyn_import_only.py"),
            "{label} must not select dynamic importer without source introspection"
        );
        assert!(
            !p.impact
                .dynamic_import_sources
                .iter()
                .any(|s| s.module == "tests/test_dyn_import_only.py"),
            "{label} must not attribute unselected dynamic importer in dynamic_import_sources"
        );
    }

    // Docstring-only edit is semantic and also selects the dynamic reader without widening clean.
    let mut doc_cand = base.clone();
    doc_cand.insert("payload.py", b"\"\"\"doc\"\"\"\nVALUE = 1\n".to_vec());
    let p_doc = plan(&base, &doc_cand, ConfidenceTier::StrictImpacted, None);
    assert_eq!(p_doc.impact.semantic_changed_files, ["payload.py"]);
    assert!(
        p_doc
            .selected_files
            .iter()
            .any(|f| f == "tests/test_dyn_reader.py")
    );
    assert!(
        p_doc
            .selected_files
            .iter()
            .any(|f| f == "tests/test_lit_reader.py")
    );
    assert!(
        !p_doc
            .selected_files
            .iter()
            .any(|f| f == "tests/test_clean.py")
    );

    // Deleting `payload.py` selects the dynamic reader.
    let mut del_payload = base.clone();
    del_payload.remove("payload.py");
    let p_del = plan(&base, &del_payload, ConfidenceTier::StrictImpacted, None);
    assert!(
        p_del
            .selected_files
            .iter()
            .any(|f| f == "tests/test_dyn_reader.py")
    );
    assert!(
        p_del
            .selected_files
            .iter()
            .any(|f| f == "tests/test_lit_reader.py")
    );

    // Comment-only & semantic edits on `tests/test_other.py` and `tests/sub/conftest.py` (plus
    // deleting `tests/sub/conftest.py`) select `uses_unresolvable_asset_io` readers without
    // pulling in unrelated `subprocess` or clean tests.
    let mut other_comment = base.clone();
    other_comment.insert(
        "tests/test_other.py",
        b"# note\ndef test_o():\n    assert 1 == 1\n".to_vec(),
    );
    let p_oc = plan(&base, &other_comment, ConfidenceTier::StrictImpacted, None);
    assert_eq!(p_oc.selected_files, ["tests/test_dyn_reader.py"]);
    assert_eq!(
        p_oc.impact
            .dynamic_import_sources
            .iter()
            .map(|s| s.module.as_str())
            .collect::<Vec<_>>(),
        ["tests/test_dyn_reader.py"]
    );

    let mut other_sem = base.clone();
    other_sem.insert(
        "tests/test_other.py",
        b"def test_o():\n    assert 2 == 2\n".to_vec(),
    );
    let p_os = plan(&base, &other_sem, ConfidenceTier::StrictImpacted, None);
    assert_eq!(
        p_os.selected_files,
        ["tests/test_dyn_reader.py", "tests/test_other.py"]
    );

    let mut cf_comment = base.clone();
    cf_comment.insert("tests/sub/conftest.py", b"# note\nMARKER = 1\n".to_vec());
    let p_cfc = plan(&base, &cf_comment, ConfidenceTier::StrictImpacted, None);
    assert_eq!(p_cfc.selected_files, ["tests/test_dyn_reader.py"]);

    let mut cf_sem = base.clone();
    cf_sem.insert("tests/sub/conftest.py", b"MARKER = 2\n".to_vec());
    let p_cfs = plan(&base, &cf_sem, ConfidenceTier::StrictImpacted, None);
    assert_eq!(
        p_cfs.selected_files,
        ["tests/sub/test_in_sub.py", "tests/test_dyn_reader.py"]
    );

    let mut cf_del = base.clone();
    cf_del.remove("tests/sub/conftest.py");
    let p_cfd = plan(&base, &cf_del, ConfidenceTier::StrictImpacted, None);
    assert_eq!(
        p_cfd.selected_files,
        ["tests/sub/test_in_sub.py", "tests/test_dyn_reader.py"]
    );

    // `exempt_dynamic_imports` opts out the dynamic reader on comment-only edits while preserving
    // literal asset selection.
    let mut ex_base = base.clone();
    ex_base.insert(
        ".pyrn.toml",
        b"testpaths = [\"tests\"]\nexempt_dynamic_imports = [\"tests/test_dyn_reader.py\", \"tests/test_subproc.py\", \"tests/test_dyn_import_source.py\"]\n".to_vec(),
    );
    let mut ex_cand = ex_base.clone();
    ex_cand.insert("payload.py", b"# comment\nVALUE = 1\n".to_vec());
    let p_ex = plan(&ex_base, &ex_cand, ConfidenceTier::StrictImpacted, None);
    assert_eq!(p_ex.selected_files, ["tests/test_lit_reader.py"]);
}

#[test]
fn escaped_and_deferred_computed_reader_lookups_preserve_asset_fanout() {
    let reader_cases: &[(&str, &str)] = &[
        (
            "deferred_getattr_param_with_io_caller",
            "import io\ndef read(module, method, path):\n    reader = getattr(module, method)\n    return reader(path).read()\ndef test_r():\n    assert read(io, 'open', 'VERSION')\n",
        ),
        (
            "deferred_getattr_standalone_no_io_import",
            "def read(module, method, path):\n    reader = getattr(module, method)\n    return reader(path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "deferred_getattr_chained_alias",
            "def read(module, method, path):\n    r1 = getattr(module, method)\n    r2 = r1\n    return r2(path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "deferred_getattr_zero_arg_method",
            "def read_zero(path_obj, method):\n    reader = getattr(path_obj, method)\n    return reader()\ndef test_r():\n    assert callable(read_zero)\n",
        ),
        (
            "immediate_getattr_zero_arg_method",
            "def read_zero(path_obj, method):\n    return getattr(path_obj, method)()\ndef test_r():\n    assert callable(read_zero)\n",
        ),
        (
            "walrus_immediate_getattr",
            "def read(module, method, path):\n    return (reader := getattr(module, method))(path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "walrus_deferred_getattr",
            "def read(module, method, path):\n    if (reader := getattr(module, method)):\n        return reader(path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "returned_getattr_called_in_same_module",
            "def get_reader(module, method):\n    reader = getattr(module, method)\n    return reader\ndef read(module, method, path):\n    fn = get_reader(module, method)\n    return fn(path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "container_list_stored_reader",
            "def read(module, method, path):\n    box = [getattr(module, method)]\n    return box[0](path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "container_dict_stored_reader",
            "def read(module, method, path):\n    box = {'r': getattr(module, method)}\n    fn = box['r']\n    return fn(path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "container_append_stored_reader",
            "def read(module, method, path):\n    box = []\n    box.append(getattr(module, method))\n    return box[0](path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "attribute_stored_reader",
            "def read(box, module, method, path):\n    box.fn = getattr(module, method)\n    return box.fn(path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "tuple_unpack_stored_reader",
            "def read(module, method, path):\n    reader, _ = getattr(module, method), None\n    return reader(path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "vars_subscript_immediate",
            "def read(module, method, path):\n    return vars(module)[method](path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "vars_get_deferred",
            "def read(module, method, path):\n    ns = vars(module)\n    fn = ns.get(method)\n    return fn(path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "dunder_dict_subscript",
            "def read(module, method, path):\n    return module.__dict__[method](path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "dunder_getattribute_method",
            "def read(module, method, path):\n    return module.__getattribute__(method)(path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "object_dunder_getattribute",
            "def read(module, method, path):\n    fn = object.__getattribute__(module, method)\n    return fn(path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "inspect_getattr_static",
            "import inspect\ndef read(module, method, path):\n    fn = inspect.getattr_static(module, method)\n    return fn(path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "inspect_getmembers_dict",
            "import inspect\ndef read(module, method, path):\n    return dict(inspect.getmembers(module))[method](path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "inspect_getmembers_loop",
            "import inspect\ndef read(module, target, path):\n    for name, fn in inspect.getmembers(module):\n        if name == target:\n            return fn(path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "operator_attrgetter_immediate",
            "import operator\ndef read(module, method, path):\n    return operator.attrgetter(method)(module)(path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "operator_attrgetter_deferred",
            "import operator\ndef read(module, method, path):\n    ag = operator.attrgetter(method)\n    fn = ag(module)\n    return fn(path).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "operator_methodcaller_immediate",
            "import operator\ndef read(module, method, path):\n    return operator.methodcaller(method, path)(module).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "operator_methodcaller_deferred",
            "import operator\ndef read(module, method, path):\n    mc = operator.methodcaller(method, path)\n    return mc(module).read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "functools_partial_getattr",
            "import functools\ndef read(module, method, path):\n    p = functools.partial(getattr(module, method), path)\n    return p().read()\ndef test_r():\n    assert callable(read)\n",
        ),
        (
            "caller_escape_io_module",
            "import io\ndef passthrough(x):\n    return x\ndef test_r():\n    assert passthrough(io) is io\n",
        ),
        (
            "caller_escape_bare_open",
            "def passthrough(fn, p):\n    return fn(p)\ndef test_r():\n    assert callable(lambda: passthrough(open, 'VERSION'))\n",
        ),
        (
            "caller_escape_aliased_open",
            "def passthrough(fn, p):\n    return fn(p)\ndef test_r():\n    f = open\n    assert callable(lambda: passthrough(f, 'VERSION'))\n",
        ),
        (
            "caller_escape_pathlib_path",
            "from pathlib import Path\ndef passthrough(cls, p):\n    return cls(p)\ndef test_r():\n    assert callable(lambda: passthrough(Path, 'VERSION'))\n",
        ),
        (
            "caller_escape_default_param_io",
            "import io\ndef f(mod=io):\n    return mod\ndef test_r():\n    assert f() is io\n",
        ),
        (
            "caller_escape_class_attr_io",
            "import io\nclass Box:\n    mod = io\ndef test_r():\n    assert Box.mod is io\n",
        ),
        (
            "caller_escape_module_alias_io",
            "import io\nIO_MOD = io\ndef test_r():\n    assert IO_MOD is io\n",
        ),
        (
            "caller_escape_container_io",
            "import io\ndef test_r():\n    assert [io][0] is io\n",
        ),
    ];

    for (label, src) in reader_cases {
        let mut base = InMemoryTree::default();
        base.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        base.insert("VERSION", b"1\n".to_vec());
        base.insert(
            "tests/test_direct_version.py",
            b"def test_dv():\n    assert open('VERSION').read() == '1\\n'\n".to_vec(),
        );
        base.insert(
            "tests/test_clean.py",
            b"def test_c():\n    assert True\n".to_vec(),
        );
        base.insert("tests/test_reader.py", src.as_bytes().to_vec());
        let g = pyrn_core::DependencyGraph::build(
            &base,
            None,
            pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&base)),
        );
        let parsed = &g.py_files["tests/test_reader.py"];
        assert!(
            parsed.uses_unresolvable_asset_io,
            "case {label} must set uses_unresolvable_asset_io"
        );
        assert!(
            !parsed.uses_dynamic_file_exec,
            "case {label} must keep uses_dynamic_file_exec=false"
        );
        let mut edit_ver = base.clone();
        edit_ver.insert("VERSION", b"2\n".to_vec());
        let p = plan(&base, &edit_ver, ConfidenceTier::StrictImpacted, None);
        assert_eq!(p.impact.effective_tier, ConfidenceTier::StrictImpacted);
        assert_eq!(
            p.selected_files,
            ["tests/test_direct_version.py", "tests/test_reader.py"],
            "case {label} must select test_reader.py on VERSION edit without widening test_clean.py"
        );
    }

    // Cross-module returned-reader helper: `helper.py` only returns `getattr(m, k)`, while
    // `tests/test_cross.py` passes `io` to it and invokes the returned callable.
    let mut cross_base = InMemoryTree::default();
    cross_base.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    cross_base.insert("VERSION", b"1\n".to_vec());
    cross_base.insert(
        "helper.py",
        b"def get_reader(module, method):\n    reader = getattr(module, method)\n    return reader\n".to_vec(),
    );
    cross_base.insert(
        "tests/test_direct_version.py",
        b"def test_dv():\n    assert open('VERSION').read() == '1\\n'\n".to_vec(),
    );
    cross_base.insert(
        "tests/test_cross.py",
        b"import io\nfrom helper import get_reader\ndef test_x():\n    fn = get_reader(io, 'open')\n    assert fn('VERSION').read()\n".to_vec(),
    );
    cross_base.insert(
        "tests/test_benign_importer.py",
        b"from helper import get_reader\nclass Obj:\n    x = 1\ndef test_b():\n    assert get_reader(Obj(), 'x') == 1\n".to_vec(),
    );
    let mut cross_cand = cross_base.clone();
    cross_cand.insert("VERSION", b"2\n".to_vec());
    let p_cross = plan(
        &cross_base,
        &cross_cand,
        ConfidenceTier::StrictImpacted,
        None,
    );
    assert_eq!(
        p_cross.selected_files,
        ["tests/test_cross.py", "tests/test_direct_version.py"]
    );

    // `exempt_dynamic_imports` opts out cleanly.
    let mut ex_base = InMemoryTree::default();
    ex_base.insert(
        ".pyrn.toml",
        b"testpaths = [\"tests\"]\nexempt_dynamic_imports = [\"tests/test_reader.py\"]\n".to_vec(),
    );
    ex_base.insert("VERSION", b"1\n".to_vec());
    ex_base.insert(
        "tests/test_direct_version.py",
        b"def test_dv():\n    assert open('VERSION').read() == '1\\n'\n".to_vec(),
    );
    ex_base.insert(
        "tests/test_reader.py",
        b"import io\ndef read(module, method, path):\n    reader = getattr(module, method)\n    return reader(path).read()\ndef test_r():\n    assert read(io, 'open', 'VERSION')\n".to_vec(),
    );
    let mut ex_cand = ex_base.clone();
    ex_cand.insert("VERSION", b"2\n".to_vec());
    assert_eq!(
        plan(&ex_base, &ex_cand, ConfidenceTier::StrictImpacted, None).selected_files,
        ["tests/test_direct_version.py"]
    );

    // Benign controls must keep `uses_unresolvable_asset_io == false` and stay unselected.
    let clean_controls: &[(&str, &str)] = &[
        (
            "non_called_getattr_compare",
            "class Obj:\n    x = 1\ndef test_c(k='x'):\n    val = getattr(Obj(), k, None)\n    assert val == 1\n",
        ),
        (
            "pep562_lazy_dunder_getattr",
            "class Mod:\n    x = 1\ndef __getattr__(name):\n    return getattr(Mod, name)\ndef test_c():\n    assert __getattr__('x') == 1\n",
        ),
        (
            "monkeypatch_setattr_io",
            "import io\ndef test_c(monkeypatch):\n    monkeypatch.setattr(io, 'DEFAULT_BUFFER_SIZE', 4096)\n",
        ),
        (
            "path_in_isinstance_and_annotations",
            "from pathlib import Path\ndef helper(x: tuple[str, Path]) -> Path | None:\n    if isinstance(x[0], (str, Path)):\n        return None\n    return None\ndef test_c():\n    assert helper(('a', Path('x'))) is None\n",
        ),
        (
            "literal_attrgetter_and_methodcaller",
            "import operator\nclass Obj:\n    name = ' x '\ndef test_c():\n    ag = operator.attrgetter('name')\n    mc = operator.methodcaller('strip')\n    assert mc(ag(Obj())) == 'x'\n",
        ),
        (
            "literal_vars_getattribute_getattr_static",
            "import inspect\nclass Obj:\n    def __init__(self):\n        self.name = 1\ndef test_c():\n    o = Obj()\n    assert vars(o)['name'] == 1\n    assert o.__getattribute__('name') == 1\n    assert inspect.getattr_static(o, 'name', None) == 1\n",
        ),
        (
            "benign_os_module_di",
            "import os\ndef helper(*, os_module=None):\n    return os_module\ndef test_c():\n    assert helper(os_module=os) is os\n",
        ),
    ];
    let mut clean_base = InMemoryTree::default();
    clean_base.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    clean_base.insert("VERSION", b"1\n".to_vec());
    clean_base.insert(
        "tests/test_direct_version.py",
        b"def test_dv():\n    assert open('VERSION').read() == '1\\n'\n".to_vec(),
    );
    for (label, src) in clean_controls {
        clean_base.insert(
            format!("tests/test_clean_{label}.py"),
            src.as_bytes().to_vec(),
        );
    }
    let g_clean = pyrn_core::DependencyGraph::build(
        &clean_base,
        None,
        pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&clean_base)),
    );
    for (label, _) in clean_controls {
        let path = format!("tests/test_clean_{label}.py");
        assert!(
            !g_clean.py_files[&path].uses_unresolvable_asset_io,
            "benign control {label} must not set uses_unresolvable_asset_io (reasons: {:?})",
            g_clean.py_files[&path].dynamic_import_reasons
        );
    }
    let mut clean_cand = clean_base.clone();
    clean_cand.insert("VERSION", b"2\n".to_vec());
    assert_eq!(
        plan(
            &clean_base,
            &clean_cand,
            ConfidenceTier::StrictImpacted,
            None
        )
        .selected_files,
        ["tests/test_direct_version.py"]
    );
}

#[test]
fn reflected_stat_and_metadata_readers_preserve_tia_and_cas_invalidation() {
    let literal_cases: &[(&str, &str)] = &[
        (
            "param_getattr_stat_literal",
            "import os\ndef size(fs):\n    return getattr(fs, 'stat')('VERSION').st_size\ndef test_m():\n    assert size(os) > 0\n",
        ),
        (
            "param_getattr_stat_kw_follow_symlinks",
            "import os\ndef size(fs):\n    return getattr(fs, 'stat')('VERSION', follow_symlinks=False).st_size\ndef test_m():\n    assert size(os) > 0\n",
        ),
        (
            "param_getattr_lstat_literal",
            "def probe(fs):\n    return getattr(fs, 'lstat')('VERSION').st_size\ndef test_m():\n    assert callable(probe)\n",
        ),
        (
            "param_getattr_access_literal",
            "def probe(fs):\n    return getattr(fs, 'access')('VERSION', 0)\ndef test_m():\n    assert callable(probe)\n",
        ),
        (
            "param_getattr_exists_literal",
            "def probe(p):\n    return getattr(p, 'exists')('VERSION')\ndef test_m():\n    assert callable(probe)\n",
        ),
        (
            "param_getattr_getsize_literal",
            "def probe(p):\n    return getattr(p, 'getsize')('VERSION')\ndef test_m():\n    assert callable(probe)\n",
        ),
        (
            "param_getattr_getmtime_literal",
            "def probe(p):\n    return getattr(p, 'getmtime')('VERSION')\ndef test_m():\n    assert callable(probe)\n",
        ),
        (
            "param_getattr_lexists_literal",
            "def probe(p):\n    return getattr(p, 'lexists')('VERSION')\ndef test_m():\n    assert callable(probe)\n",
        ),
        (
            "param_getattr_readlink_literal",
            "def probe(fs):\n    return getattr(fs, 'readlink')('VERSION')\ndef test_m():\n    assert callable(probe)\n",
        ),
        (
            "param_getattr_samefile_both_literal",
            "def probe(p):\n    return getattr(p, 'samefile')('VERSION', 'OTHER.txt')\ndef test_m():\n    assert callable(probe)\n",
        ),
        (
            "path_receiver_getattr_stat_zero_arg",
            "from pathlib import Path\ndef test_m():\n    assert getattr(Path('VERSION'), 'stat')().st_size > 0\n",
        ),
        (
            "path_receiver_getattr_read_bytes_zero_arg",
            "from pathlib import Path\ndef test_m():\n    assert getattr(Path('VERSION'), 'read_bytes')()\n",
        ),
        (
            "path_receiver_getattr_is_file_zero_arg",
            "from pathlib import Path\ndef test_m():\n    assert getattr(Path('VERSION'), 'is_file')()\n",
        ),
        (
            "path_receiver_getattr_samefile_literal",
            "from pathlib import Path\ndef test_m():\n    assert getattr(Path('VERSION'), 'samefile')('OTHER.txt')\n",
        ),
        (
            "path_receiver_getattr_exists_zero_arg",
            "from pathlib import Path\ndef test_m():\n    assert getattr(Path('VERSION'), 'exists')()\n",
        ),
        (
            "globals_stat_literal",
            "from os import stat\ndef test_m():\n    assert globals()['stat']('VERSION').st_size > 0\n",
        ),
        (
            "globals_aliased_stat_literal",
            "from os import stat as st\ndef test_m():\n    assert globals()['st']('VERSION').st_size > 0\n",
        ),
        (
            "globals_os_path_exists_literal",
            "from os.path import exists\ndef test_m():\n    assert globals()['exists']('VERSION')\n",
        ),
        (
            "known_glob_module_literal_non_wildcard",
            "import glob\ndef test_m():\n    assert getattr(glob, 'glob')('VERSION')\n",
        ),
    ];

    for (label, src) in literal_cases {
        let mut base = InMemoryTree::default();
        base.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        base.insert("VERSION", b"1\n".to_vec());
        base.insert("OTHER.txt", b"a\n".to_vec());
        base.insert(
            "tests/test_direct_version.py",
            b"def test_dv():\n    assert open('VERSION').read() == '1\\n'\n".to_vec(),
        );
        base.insert(
            "tests/test_clean.py",
            b"def test_c():\n    assert True\n".to_vec(),
        );
        base.insert("tests/test_meta.py", src.as_bytes().to_vec());

        let mut cand = base.clone();
        cand.insert("VERSION", b"12345\n".to_vec());
        let p_before = plan(&base, &base, ConfidenceTier::StrictImpacted, None);
        let p_after = plan(&base, &cand, ConfidenceTier::StrictImpacted, None);
        assert_eq!(
            p_after.selected_files,
            ["tests/test_direct_version.py", "tests/test_meta.py"],
            "literal metadata case {label} must select test_meta.py on VERSION edit"
        );
        let key_before = p_before
            .cache_keys
            .iter()
            .find(|k| k.nodeid == "tests/test_meta.py::test_m")
            .unwrap();
        let key_after = p_after
            .cache_keys
            .iter()
            .find(|k| k.nodeid == "tests/test_meta.py::test_m")
            .unwrap();
        assert_ne!(
            key_before.cache_key, key_after.cache_key,
            "literal metadata case {label} must rotate CAS cache key on VERSION edit"
        );
        let verified = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.12".to_owned(),
            monitoring_backend: "pyrn-worker.sys.monitoring+audit+environ".to_owned(),
            tests: vec![DynamicTestTrace {
                nodeid: "tests/test_meta.py::test_m".to_owned(),
                file_path: "tests/test_meta.py".to_owned(),
                outcome: "passed".to_owned(),
                ..DynamicTestTrace::default()
            }],
            ..DynamicTraceFile::default()
        });
        let g = pyrn_core::DependencyGraph::build(
            &base,
            Some(&verified),
            pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&base)),
        );
        assert!(
            !g.py_files["tests/test_meta.py"].uses_unresolvable_asset_io,
            "literal metadata case {label} should resolve exact path without uses_unresolvable_asset_io"
        );
        let idx = g
            .tests
            .iter()
            .position(|t| t.nodeid == "tests/test_meta.py::test_m")
            .unwrap();
        if *label == "path_receiver_getattr_read_bytes_zero_arg" {
            assert_eq!(
                g.test_safety[idx],
                CacheSafety::DeterministicCacheable,
                "pure byte-content reader {label} should remain DeterministicCacheable under verified trace"
            );
        } else {
            assert!(
                matches!(
                    g.test_safety[idx],
                    CacheSafety::TaintedAlwaysRun { ref reasons }
                        if reasons.iter().any(|r| r.starts_with("call:reflect.fs."))
                ),
                "metadata-sensitive literal reader {label} must retain call:reflect.fs.* taint (byte hashes exclude mtime/mode/inode): {:?}",
                g.test_safety[idx]
            );
        }
    }

    let dynamic_cases: &[(&str, &str, &str)] = &[
        (
            "param_getattr_stat_dynamic_path",
            "import os\ndef size(fs, path):\n    return getattr(fs, 'stat')(path).st_size\ndef test_m():\n    assert size(os, 'VERSION') > 0\n",
            "call:reflect.fs.stat",
        ),
        (
            "param_getattr_stat_dir_fd",
            "import os\ndef size(fs, fd):\n    return getattr(fs, 'stat')('VERSION', dir_fd=fd).st_size\ndef test_m():\n    assert callable(size)\n",
            "call:reflect.fs.stat",
        ),
        (
            "param_getattr_stat_zero_arg_opaque",
            "def size(p):\n    return getattr(p, 'stat')().st_size\ndef test_m():\n    assert callable(size)\n",
            "call:reflect.fs.stat",
        ),
        (
            "param_getattr_stat_escaped_local",
            "import os\ndef size(fs):\n    fn = getattr(fs, 'stat')\n    return fn('VERSION').st_size\ndef test_m():\n    assert size(os) > 0\n",
            "call:reflect.fs.stat",
        ),
        (
            "param_getattr_exists_dynamic_arg",
            "def check(p, name):\n    return getattr(p, 'exists')(name)\ndef test_m():\n    assert callable(check)\n",
            "call:reflect.fs.exists",
        ),
        (
            "known_os_path_exists_escaped",
            "import os.path\ndef test_m():\n    return getattr(os.path, 'exists')\n",
            "call:reflect.fs.exists",
        ),
        (
            "param_getattr_samefile_one_dynamic",
            "def check(p, other):\n    return getattr(p, 'samefile')('VERSION', other)\ndef test_m():\n    assert callable(check)\n",
            "call:reflect.fs.samefile",
        ),
        (
            "operator_attrgetter_stat",
            "import operator\ndef test_m():\n    return operator.attrgetter('stat')\n",
            "call:reflect.fs.stat",
        ),
        (
            "operator_methodcaller_stat",
            "import operator\ndef test_m():\n    return operator.methodcaller('stat', 'VERSION')\n",
            "call:reflect.fs.stat",
        ),
        (
            "operator_methodcaller_exists_with_arg",
            "import operator\ndef test_m():\n    return operator.methodcaller('exists', 'VERSION')\n",
            "call:reflect.fs.exists",
        ),
        (
            "inspect_getattr_static_stat",
            "import inspect\ndef probe(fs):\n    return inspect.getattr_static(fs, 'stat')\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.stat",
        ),
        (
            "dunder_getattribute_stat",
            "def probe(fs):\n    return fs.__getattribute__('stat')\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.stat",
        ),
        (
            "object_dunder_getattribute_stat",
            "def probe(fs):\n    return object.__getattribute__(fs, 'stat')\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.stat",
        ),
        (
            "vars_subscript_stat",
            "def probe(fs):\n    return vars(fs)['stat']\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.stat",
        ),
        (
            "dunder_dict_subscript_stat",
            "def probe(fs):\n    return fs.__dict__['stat']\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.stat",
        ),
        (
            "vars_get_lstat",
            "def probe(fs):\n    return vars(fs).get('lstat')\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.lstat",
        ),
        // #1: reflected `exists` across 2-arg getattr, 0-arg call, operator, getattr_static,
        // __getattribute__, and namespace dict lookups (only uncalled 3-arg getattr stays clean).
        (
            "param_getattr_two_arg_exists_escaped",
            "import os\ndef check(fs):\n    fn = getattr(fs.path, 'exists')\n    return fn('VERSION')\ndef test_m():\n    assert check(os)\n",
            "call:reflect.fs.exists",
        ),
        (
            "param_getattr_exists_zero_arg_opaque",
            "def check(p):\n    return getattr(p, 'exists')()\ndef test_m():\n    assert callable(check)\n",
            "call:reflect.fs.exists",
        ),
        (
            "param_getattr_three_arg_exists_called_zero_arg",
            "def check(p):\n    return getattr(p, 'exists', None)()\ndef test_m():\n    assert callable(check)\n",
            "call:reflect.fs.exists",
        ),
        (
            "known_os_path_exists_three_arg_escaped",
            "import os.path\ndef test_m():\n    return getattr(os.path, 'exists', None)\n",
            "call:reflect.fs.exists",
        ),
        (
            "operator_attrgetter_exists",
            "import operator\ndef test_m():\n    return operator.attrgetter('exists')\n",
            "call:reflect.fs.exists",
        ),
        (
            "operator_attrgetter_path_exists",
            "import operator\ndef test_m():\n    return operator.attrgetter('path.exists')\n",
            "call:reflect.fs.exists",
        ),
        (
            "operator_methodcaller_exists_zero_arg",
            "import operator\ndef test_m():\n    return operator.methodcaller('exists')\n",
            "call:reflect.fs.exists",
        ),
        (
            "inspect_getattr_static_exists",
            "import inspect\ndef probe(p):\n    return inspect.getattr_static(p, 'exists')\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.exists",
        ),
        (
            "inspect_getattr_static_kw_attr_stat",
            "import inspect\ndef probe(fs):\n    return inspect.getattr_static(fs, attr='stat')\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.stat",
        ),
        (
            "dunder_getattribute_exists",
            "def probe(p):\n    return p.__getattribute__('exists')\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.exists",
        ),
        (
            "vars_subscript_exists",
            "def probe(p):\n    return vars(p)['exists']\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.exists",
        ),
        (
            "dunder_dict_subscript_exists",
            "def probe(p):\n    return p.__dict__['exists']\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.exists",
        ),
        (
            "vars_get_exists",
            "def probe(p):\n    return vars(p).get('exists')\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.exists",
        ),
        // #2: uncalled and aliased globals()/locals()/vars() metadata lookups emit call:reflect.fs.*
        (
            "globals_uncalled_stat",
            "from os import stat\ndef test_m():\n    fn = globals()['stat']\n    assert callable(fn)\n",
            "call:reflect.fs.stat",
        ),
        (
            "globals_aliased_stat_dynamic_call",
            "from os import stat as st\ndef probe(path):\n    return globals()['st'](path)\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.stat",
        ),
        (
            "locals_aliased_stat_uncalled",
            "def test_m():\n    from os import stat as st\n    fn = locals()['st']\n    assert callable(fn)\n",
            "call:reflect.fs.stat",
        ),
        (
            "vars_zero_arg_aliased_exists_uncalled",
            "def test_m():\n    from os.path import exists as ex\n    fn = vars()['ex']\n    assert callable(fn)\n",
            "call:reflect.fs.exists",
        ),
        (
            "globals_os_path_exists_dynamic_call",
            "from os.path import exists\ndef probe(path):\n    return globals()['exists'](path)\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.exists",
        ),
        // #3: unbound / aliased Cls.__getattribute__(fs, 'stat') 2-arg indexing
        (
            "module_type_dunder_getattribute_stat",
            "import types\ndef probe(fs):\n    return types.ModuleType.__getattribute__(fs, 'stat')\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.stat",
        ),
        (
            "aliased_object_dunder_getattribute_stat",
            "from builtins import object as O\ndef probe(fs):\n    return O.__getattribute__(fs, 'stat')\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.stat",
        ),
        (
            "assigned_object_dunder_getattribute_stat",
            "ga = object.__getattribute__\ndef probe(fs):\n    return ga(fs, 'stat')\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.stat",
        ),
        // #4: unaudited / unsubscribed fs readers (disk_usage, which, iglob, glob)
        (
            "param_getattr_disk_usage_dynamic",
            "def probe(s, path):\n    return getattr(s, 'disk_usage')(path)\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.disk_usage",
        ),
        (
            "param_getattr_disk_usage_literal_still_tainted",
            "def probe(s):\n    return getattr(s, 'disk_usage')('VERSION')\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.disk_usage",
        ),
        (
            "param_getattr_which_literal",
            "def probe(s):\n    return getattr(s, 'which')('git')\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.which",
        ),
        (
            "globals_aliased_which_uncalled",
            "from shutil import which as w\ndef test_m():\n    fn = globals()['w']\n    assert callable(fn)\n",
            "call:reflect.fs.which",
        ),
        (
            "param_getattr_iglob_dynamic",
            "def probe(g, pat):\n    return list(getattr(g, 'iglob')(pat))\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.iglob",
        ),
        (
            "param_getattr_glob_dynamic",
            "def probe(g, pat):\n    return getattr(g, 'glob')(pat)\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.glob",
        ),
        (
            "param_getattr_glob_literal_opaque_receiver",
            "def probe(g):\n    return list(getattr(g, 'glob')('VERSION'))\ndef test_m():\n    assert callable(probe)\n",
            "call:reflect.fs.glob",
        ),
        (
            "known_glob_wildcard_fails_closed",
            "import glob\ndef test_m():\n    return getattr(glob, 'glob')('*.txt')\n",
            "call:reflect.fs.glob",
        ),
        (
            "known_iglob_root_dir_fails_closed",
            "import glob\ndef test_m():\n    return list(getattr(glob, 'iglob')('VERSION', root_dir='sub'))\n",
            "call:reflect.fs.iglob",
        ),
        (
            "known_path_rglob_fails_closed",
            "from pathlib import Path\ndef test_m():\n    return list(getattr(Path('sub'), 'rglob')('*'))\n",
            "call:reflect.fs.rglob",
        ),
    ];

    for (label, src, expected_taint) in dynamic_cases {
        let mut base = InMemoryTree::default();
        base.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        base.insert("VERSION", b"1\n".to_vec());
        base.insert(
            "tests/test_direct_version.py",
            b"def test_dv():\n    assert open('VERSION').read() == '1\\n'\n".to_vec(),
        );
        base.insert("tests/test_meta.py", src.as_bytes().to_vec());
        let cfg = pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&base));
        let verified = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.12".to_owned(),
            monitoring_backend: "pyrn-worker.sys.monitoring+audit+environ".to_owned(),
            tests: vec![DynamicTestTrace {
                nodeid: "tests/test_meta.py::test_m".to_owned(),
                file_path: "tests/test_meta.py".to_owned(),
                outcome: "passed".to_owned(),
                ..DynamicTestTrace::default()
            }],
            ..DynamicTraceFile::default()
        });
        let g = pyrn_core::DependencyGraph::build(&base, Some(&verified), cfg);
        assert!(
            g.py_files["tests/test_meta.py"].uses_unresolvable_asset_io,
            "dynamic metadata case {label} must set uses_unresolvable_asset_io"
        );
        let idx = g
            .tests
            .iter()
            .position(|t| t.nodeid == "tests/test_meta.py::test_m")
            .unwrap();
        assert!(
            matches!(
                &g.test_safety[idx],
                CacheSafety::TaintedAlwaysRun { reasons } if reasons.iter().any(|r| r == expected_taint)
            ),
            "dynamic metadata case {label} must retain {expected_taint} under verified trace, got {:?}",
            g.test_safety[idx]
        );
        let mut cand = base.clone();
        cand.insert("VERSION", b"2\n".to_vec());
        let p = plan(&base, &cand, ConfidenceTier::StrictImpacted, None);
        assert_eq!(
            p.selected_files,
            ["tests/test_direct_version.py", "tests/test_meta.py"],
            "dynamic metadata case {label} must select test_meta.py on VERSION edit"
        );
    }

    // Benign 3-arg `getattr(blob, 'exists', None)` optional-method check (no path arg, unknown
    // receiver) stays clean for both TIA and verified CAS.
    let mut benign = InMemoryTree::default();
    benign.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    benign.insert("VERSION", b"1\n".to_vec());
    benign.insert(
        "tests/test_direct_version.py",
        b"def test_dv():\n    assert open('VERSION').read() == '1\\n'\n".to_vec(),
    );
    benign.insert(
        "tests/test_blob_exists.py",
        b"class Blob:\n    def exists(self):\n        return True\ndef test_b():\n    b = Blob()\n    assert callable(getattr(b, 'exists', None))\n    assert getattr(b, 'exists', None) is not None\n".to_vec(),
    );
    let cfg = pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&benign));
    let verified = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        schema_version: 2,
        python_version: "3.12".to_owned(),
        monitoring_backend: "pyrn-worker.sys.monitoring+audit+environ".to_owned(),
        tests: vec![DynamicTestTrace {
            nodeid: "tests/test_blob_exists.py::test_b".to_owned(),
            file_path: "tests/test_blob_exists.py".to_owned(),
            outcome: "passed".to_owned(),
            ..DynamicTestTrace::default()
        }],
        ..DynamicTraceFile::default()
    });
    let g_benign = pyrn_core::DependencyGraph::build(&benign, Some(&verified), cfg);
    assert!(!g_benign.py_files["tests/test_blob_exists.py"].uses_unresolvable_asset_io);
    let b_idx = g_benign
        .tests
        .iter()
        .position(|t| t.nodeid == "tests/test_blob_exists.py::test_b")
        .unwrap();
    assert_eq!(
        g_benign.test_safety[b_idx],
        CacheSafety::DeterministicCacheable
    );
    let mut benign_cand = benign.clone();
    benign_cand.insert("VERSION", b"2\n".to_vec());
    assert_eq!(
        plan(&benign, &benign_cand, ConfidenceTier::StrictImpacted, None).selected_files,
        ["tests/test_direct_version.py"]
    );
}

#[test]
fn computed_reflective_calls_metadata_and_defaults_fail_closed_with_exact_spans() {
    // 1. Static fail-closed reflect taints (Codex PRRT_kwDOV9gUg87Adp2i + #358 items).
    let tainted_cases: &[(&str, &str, &str, bool)] = &[
        (
            "getattr_dyn_call",
            "def probe(fs, method):\n    return getattr(fs, method)('VERSION').st_size\ndef test_t():\n    import os\n    assert probe(os, 'stat') >= 0\n",
            "call:reflect.dynamic_call",
            true,
        ),
        (
            "getattr_dyn_deferred",
            "def probe(fs, method):\n    fn = getattr(fs, method)\n    return fn('VERSION').st_size\ndef test_t():\n    import os\n    assert probe(os, 'stat') >= 0\n",
            "call:reflect.dynamic_call",
            true,
        ),
        (
            "dunder_dict_dyn_call",
            "def probe(obj, method):\n    return obj.__dict__[method]('VERSION')\ndef test_t():\n    assert probe(object, 'x') is None\n",
            "call:reflect.dynamic_call",
            true,
        ),
        (
            "globals_dyn_call_cas_only",
            "def f():\n    return 1\ndef test_t():\n    k = 'f'\n    assert globals()[k]() == 1\n",
            "call:reflect.dynamic_call",
            false,
        ),
        (
            "exists_3arg_deferred_call",
            "def test_t(p):\n    fn = getattr(p, 'exists', None)\n    return fn()\n",
            "call:reflect.fs.exists",
            true,
        ),
        (
            "exists_3arg_conditional_call",
            "def fallback():\n    return False\ndef test_t(p, cond):\n    return (getattr(p, 'exists', None) if cond else fallback)()\n",
            "call:reflect.fs.exists",
            true,
        ),
        (
            "exists_3arg_escape_return",
            "def leak(p):\n    return getattr(p, 'exists', None)\ndef test_t(p):\n    assert leak(p) is not None\n",
            "call:reflect.fs.exists",
            true,
        ),
        (
            "path_resolve_dynamic",
            "def test_t(p):\n    return getattr(p, 'resolve')(strict=True)\n",
            "call:reflect.fs.resolve",
            true,
        ),
        (
            "filecmp_cmp_dynamic",
            "import filecmp\ndef test_t(a):\n    return filecmp.cmp(a, 'VERSION')\n",
            "call:reflect.fs.cmp",
            true,
        ),
        (
            "filecmp_cmpfiles",
            "import filecmp\ndef test_t():\n    return filecmp.cmpfiles('a', 'b', ['VERSION'])\n",
            "call:reflect.fs.cmpfiles",
            true,
        ),
        (
            "direct_os_stat_var",
            "import os\ndef test_t(p):\n    return os.stat(p).st_size\n",
            "call:reflect.fs.stat",
            true,
        ),
        (
            "direct_path_var_exists",
            "from pathlib import Path\ndef test_t(p):\n    return Path(p).exists()\n",
            "call:reflect.fs.exists",
            true,
        ),
        (
            "param_os_path_exists_var",
            "def helper(fs, p):\n    return fs.path.exists(p)\ndef test_t():\n    import os\n    assert helper(os, 'VERSION')\n",
            "call:reflect.fs.exists",
            true,
        ),
        (
            "param_os_stat_var",
            "def helper(fs, p):\n    return fs.stat(p).st_size\ndef test_t():\n    import os\n    assert helper(os, 'VERSION') >= 0\n",
            "call:reflect.fs.stat",
            true,
        ),
        (
            "shadowed_dunder_file_resolve",
            "from pathlib import Path\ndef test_t(dyn):\n    __file__ = dyn\n    return Path(__file__).resolve()\n",
            "call:reflect.fs.resolve",
            true,
        ),
        (
            "shadowed_path_ctor_resolve",
            "def Path(x):\n    return x\ndef test_t():\n    return Path(__file__).resolve()\n",
            "call:reflect.fs.resolve",
            true,
        ),
        (
            "param_os_stat_aliased_var",
            "def helper(fs, p):\n    fn = fs.stat\n    return fn(p).st_size\ndef test_t():\n    import os\n    assert helper(os, 'VERSION') >= 0\n",
            "call:reflect.fs.stat",
            true,
        ),
        (
            "param_os_stat_partial_escape",
            "import functools\ndef helper(fs):\n    return functools.partial(fs.stat, 'VERSION')().st_size\ndef test_t():\n    import os\n    assert helper(os) >= 0\n",
            "call:reflect.fs.stat",
            true,
        ),
        (
            "param_os_stat_map_escape",
            "def helper(fs):\n    return list(map(fs.stat, ['VERSION']))\ndef test_t():\n    import os\n    assert helper(os)\n",
            "call:reflect.fs.stat",
            true,
        ),
        (
            "param_os_path_aliased_exists_var",
            "def helper(fs, p):\n    osp = fs.path\n    return osp.exists(p)\ndef test_t():\n    import os\n    assert helper(os, 'VERSION')\n",
            "call:reflect.fs.exists",
            true,
        ),
        (
            "escaped_os_stat_partial",
            "import functools, os\ndef test_t():\n    return functools.partial(os.stat, 'VERSION')()\n",
            "call:reflect.fs.os.stat",
            true,
        ),
        (
            "escaped_os_stat_map",
            "import os\ndef test_t():\n    return list(map(os.stat, ['VERSION']))\n",
            "call:reflect.fs.os.stat",
            true,
        ),
        (
            "fn_dunder_defaults",
            "def f(x=1):\n    return x\ndef test_t():\n    return f.__defaults__\n",
            "call:reflect.defaults",
            true,
        ),
        (
            "fn_dunder_kwdefaults",
            "def f(*, x=1):\n    return x\ndef test_t():\n    return f.__kwdefaults__\n",
            "call:reflect.defaults",
            true,
        ),
    ];
    for &(label, src, expected_tag, expect_unres_io) in tainted_cases {
        let mut tree = InMemoryTree::default();
        tree.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        let path = format!("tests/test_{label}.py");
        tree.insert(&path, src.as_bytes().to_vec());
        let cfg = pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&tree));
        let legacy_verified = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.12".to_owned(),
            monitoring_backend: "pyrn-worker.sys.monitoring+audit+environ".to_owned(),
            tests: vec![DynamicTestTrace {
                nodeid: format!("{path}::test_t"),
                file_path: path.clone(),
                outcome: "passed".to_owned(),
                ..DynamicTestTrace::default()
            }],
            ..DynamicTraceFile::default()
        });
        let g = pyrn_core::DependencyGraph::build(&tree, Some(&legacy_verified), cfg);
        assert_eq!(
            g.py_files[&path].uses_unresolvable_asset_io, expect_unres_io,
            "case {label} uses_unresolvable_asset_io mismatch"
        );
        let idx = g
            .tests
            .iter()
            .position(|t| t.nodeid == format!("{path}::test_t"))
            .unwrap();
        assert!(
            matches!(
                &g.test_safety[idx],
                CacheSafety::TaintedAlwaysRun { reasons } if reasons.iter().any(|r| r == expected_tag)
            ),
            "case {label} must keep {expected_tag} under legacy trace, got {:?}",
            g.test_safety[idx]
        );
    }

    // 2. `sys.modules[io_mod]` fails closed for all unaudited FS/DB modules.
    for mod_name in [
        "os", "os.path", "pathlib", "shutil", "glob", "sqlite3", "filecmp",
    ] {
        let mut tree = InMemoryTree::default();
        tree.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        let src =
            format!("import sys\ndef test_t():\n    m = sys.modules['{mod_name}']\n    return m\n");
        tree.insert("tests/test_sm.py", src.into_bytes());
        let cfg = pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&tree));
        let g = pyrn_core::DependencyGraph::build(&tree, None, cfg);
        assert!(
            matches!(
                &g.test_safety[0],
                CacheSafety::TaintedAlwaysRun { reasons }
                    if reasons.iter().any(|r| r.starts_with("call:reflect."))
            ),
            "sys.modules['{mod_name}'] must fail closed with call:reflect.*, got {:?}",
            g.test_safety[0]
        );
    }

    // 3. Verified `__file__` anchors / pure reflected byte reads stay clean while literal
    //    reflected `Path.resolve` keeps exact `asset_path_refs` (`!uses_unresolvable_asset_io`)
    //    and retains `call:reflect.fs.resolve` for CAS soundness.
    let mut clean = InMemoryTree::default();
    clean.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    clean.insert("VERSION", b"1\n".to_vec());
    clean.insert("OTHER.txt", b"1\n".to_vec());
    clean.insert(
        "tests/test_clean_io.py",
        concat!(
            "import filecmp, os\n",
            "from pathlib import Path\n",
            "BASE = Path(__file__).resolve().parent\n",
            "REAL = os.path.realpath(__file__)\n",
            "ABSP = os.path.abspath(__file__)\n",
            "def p_exists(fs):\n",
            "    return fs.path.exists('VERSION')\n",
            "def p_stat(fs):\n",
            "    return fs.stat('VERSION').st_size >= 0\n",
            "def test_ok():\n",
            "    _ = getattr(Path('VERSION'), 'read_bytes')()\n",
            "    assert p_exists(os) and BASE and REAL and ABSP\n",
            "def test_reflected_resolve():\n",
            "    assert getattr(Path('VERSION'), 'resolve')(strict=True)\n",
            "def test_param_stat():\n",
            "    assert p_stat(os)\n",
            "def test_filecmp_cmp():\n",
            "    assert filecmp.cmp('VERSION', 'OTHER.txt')\n",
        )
        .as_bytes()
        .to_vec(),
    );
    let cfg = pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&clean));
    let g_clean = pyrn_core::DependencyGraph::build(&clean, None, cfg);
    let py = &g_clean.py_files["tests/test_clean_io.py"];
    assert!(
        !py.uses_unresolvable_asset_io,
        "clean literal/anchor IO must not set uses_unresolvable_asset_io: {:?}",
        py.dynamic_import_reasons
    );
    assert!(py.module_taint_reasons.is_empty());
    let safety_of = |name: &str| {
        let idx = g_clean
            .tests
            .iter()
            .position(|t| t.nodeid == format!("tests/test_clean_io.py::{name}"))
            .unwrap();
        &g_clean.test_safety[idx]
    };
    assert_eq!(*safety_of("test_ok"), CacheSafety::DeterministicCacheable);
    for (tname, expected) in [
        ("test_reflected_resolve", "call:reflect.fs.resolve"),
        ("test_param_stat", "call:reflect.fs.stat"),
        ("test_filecmp_cmp", "call:reflect.fs.cmp"),
    ] {
        assert!(
            matches!(
                safety_of(tname),
                CacheSafety::TaintedAlwaysRun { reasons } if reasons.iter().any(|r| r == expected)
            ),
            "{tname} must retain {expected}: {:?}",
            safety_of(tname)
        );
    }
    assert!(py.asset_path_refs.iter().any(|p| p == "VERSION"));
    assert!(py.asset_path_refs.iter().any(|p| p == "OTHER.txt"));

    // 4. Invariant 1: lazy default escape routes into symbol body span (NOT module_taint_reasons),
    //    while eager default call stays in module_taint_reasons; class method records exact span.
    let mut inv = InMemoryTree::default();
    inv.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    inv.insert(
        "pkg/lazy_mod.py",
        concat!(
            "import os\n",
            "def helper(p, normpath_fn=os.path.realpath):\n",
            "    return p\n",
            "class Proxy:\n",
            "    tag = 1\n",
            "    def dispatch(self, k):\n",
            "        return getattr(self, k)()\n",
        )
        .as_bytes()
        .to_vec(),
    );
    inv.insert(
        "pkg/eager_mod.py",
        concat!(
            "import os\n",
            "def probe(fs, m):\n",
            "    return getattr(fs, m)('VERSION')\n",
            "def eager_default(x=probe(os, 'stat')):\n",
            "    return x\n",
        )
        .as_bytes()
        .to_vec(),
    );
    inv.insert(
        "tests/test_inv.py",
        b"import pkg.lazy_mod, pkg.eager_mod\ndef test_i():\n    assert pkg.lazy_mod.Proxy.tag == 1\n"
            .to_vec(),
    );
    let g_inv = pyrn_core::DependencyGraph::build(
        &inv,
        None,
        pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&inv)),
    );
    let lazy_py = &g_inv.py_files["pkg/lazy_mod.py"];
    assert!(
        lazy_py.module_taint_reasons.is_empty(),
        "lazy default escape must stay out of module_taint_reasons: {:?}",
        lazy_py.module_taint_reasons
    );
    assert!(
        lazy_py.symbols["helper"]
            .taint_reasons
            .iter()
            .any(|r| r == "call:reflect.fs.os.path.realpath")
    );
    assert_eq!(
        lazy_py.symbol_reflect_lines.get("helper"),
        Some(&vec![(2, 3)])
    );
    assert_eq!(
        lazy_py.symbol_reflect_lines.get("Proxy"),
        Some(&vec![(7, 7)])
    );
    let eager_py = &g_inv.py_files["pkg/eager_mod.py"];
    assert!(
        eager_py
            .module_taint_reasons
            .iter()
            .any(|r| r == "call:reflect.dynamic_call")
            || eager_py.symbols["probe"]
                .taint_reasons
                .iter()
                .any(|r| r == "call:reflect.dynamic_call")
    );
    let mut eager_stat = InMemoryTree::default();
    eager_stat.insert(
        "pkg/e.py",
        b"import os\nP = 'VERSION'\ndef f(x=os.stat(P)):\n    return x\n".to_vec(),
    );
    let g_es =
        pyrn_core::DependencyGraph::build(&eager_stat, None, pyrn_core::GraphConfig::default());
    assert!(
        g_es.py_files["pkg/e.py"]
            .module_taint_reasons
            .iter()
            .any(|r| r == "call:reflect.fs.stat"),
        "eager default call os.stat(P) must land in module_taint_reasons: {:?}",
        g_es.py_files["pkg/e.py"].module_taint_reasons
    );
}

#[test]
fn only_plain_class_methods_can_own_reflection_sites() {
    let source = r#"
class Plain(dict):
    def read(self, value): return eval(value)
    def apply(self, value): exec(value)

class Headers:
    def read(self, value=eval("1")): return value
    def apply(self, value): exec(value)

class Hook:
    def setup_class(cls): eval("1")

class Decorated:
    @staticmethod
    def read(value): return eval(value)

if enabled:
    class Conditional:
        def read(self, value): return eval(value)
"#;
    let tree = tree(&[("mod.py", source)]);
    let graph = pyrn_core::DependencyGraph::build(
        &tree,
        None,
        pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&tree)),
    );
    let parsed = &graph.py_files["mod.py"];
    assert_eq!(
        parsed.class_reflect_methods,
        [(
            "Plain".into(),
            ["Plain.read".into(), "Plain.apply".into()].into()
        )]
        .into()
    );
    for class in ["Headers", "Hook", "Decorated", "Conditional"] {
        assert!(parsed.symbol_reflect_lines.contains_key(class), "{class}");
    }
}

#[test]
fn b2_symbol_and_reflect_line_trace_refinement_and_fixture_safety_net() {
    let mut tree = InMemoryTree::default();
    tree.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    tree.insert(
        "pkg/helpers.py",
        concat!(
            "def outer(obj, k):\n",
            "    def inner():\n",
            "        return getattr(obj, k)()\n",
            "    return inner()\n",
            "class Runner:\n",
            "    def ok(self):\n",
            "        return 1\n",
            "    def dyn(self, k):\n",
            "        return getattr(self, k)()\n",
        )
        .as_bytes()
        .to_vec(),
    );
    tree.insert(
        "tests/conftest.py",
        concat!(
            "import pytest\n",
            "from pkg.helpers import outer\n",
            "@pytest.fixture(scope='session')\n",
            "def sess_fx():\n",
            "    return 1\n",
        )
        .as_bytes()
        .to_vec(),
    );
    tree.insert(
        "tests/test_b2.py",
        concat!(
            "from pkg.helpers import Runner, outer\n",
            "def test_clean():\n",
            "    assert Runner().ok() == 1\n",
            "def test_nested():\n",
            "    assert outer(Runner(), 'ok') == 1\n",
            "def test_method():\n",
            "    assert Runner().dyn('ok') == 1\n",
            "def test_with_sess(sess_fx):\n",
            "    assert sess_fx == 1\n",
        )
        .as_bytes()
        .to_vec(),
    );
    let cfg = pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&tree));
    let safety_for = |backend: &str,
                      traces: Vec<DynamicTestTrace>|
     -> std::collections::BTreeMap<String, CacheSafety> {
        let idx = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.12".to_owned(),
            monitoring_backend: backend.to_owned(),
            tests: traces,
            ..DynamicTraceFile::default()
        });
        let g = pyrn_core::DependencyGraph::build(&tree, Some(&idx), cfg.clone());
        g.tests
            .iter()
            .zip(g.test_safety.iter())
            .map(|(t, s)| (t.symbol_name.clone(), s.clone()))
            .collect()
    };
    let mk_trace = |name: &str, syms: &[&str], taints: &[&str]| DynamicTestTrace {
        nodeid: format!("tests/test_b2.py::{name}"),
        file_path: "tests/test_b2.py".to_owned(),
        outcome: "passed".to_owned(),
        executed_py_files: vec!["pkg/helpers.py".to_owned(), "tests/test_b2.py".to_owned()],
        executed_symbols: syms.iter().map(|s| (*s).to_owned()).collect(),
        taint_reasons: taints.iter().map(|s| (*s).to_owned()).collect(),
        ..DynamicTestTrace::default()
    };

    // Legacy backend (no +symbols): all fail closed on static call:reflect.dynamic_call.
    let s_legacy = safety_for(
        "pyrn-worker.sys.monitoring+audit+environ",
        vec![mk_trace(
            "test_clean",
            &["tests/test_b2.py::test_clean"],
            &[],
        )],
    );
    assert!(s_legacy["test_clean"].is_tainted());

    // +symbols (no +reflect_lines): clears unexecuted symbol, retains executed foo.<locals>.inner
    // and Runner.dyn, and fails closed when session fixture lacks a traced executed symbol.
    let s_sym = safety_for(
        "pyrn-worker.sys.monitoring+audit+environ+symbols",
        vec![
            mk_trace(
                "test_clean",
                &[
                    "tests/test_b2.py::test_clean",
                    "pkg/helpers.py::Runner",
                    "pkg/helpers.py::Runner.ok",
                ],
                &[],
            ),
            mk_trace(
                "test_nested",
                &[
                    "tests/test_b2.py::test_nested",
                    "pkg/helpers.py::outer.<locals>.inner",
                ],
                &[],
            ),
            mk_trace(
                "test_method",
                &[
                    "tests/test_b2.py::test_method",
                    "pkg/helpers.py::Runner.dyn",
                ],
                &[],
            ),
            mk_trace("test_with_sess", &["tests/test_b2.py::test_with_sess"], &[]),
        ],
    );
    assert_eq!(s_sym["test_clean"], CacheSafety::DeterministicCacheable);
    assert!(s_sym["test_nested"].is_tainted());
    assert!(s_sym["test_method"].is_tainted());
    assert!(
        s_sym["test_with_sess"].is_tainted(),
        "untraced session fixture must fail closed"
    );

    // +symbols+reflect_lines: executing Runner.ok (class body + clean method) stays cacheable
    // unless dynamic:reflect_line:pkg/helpers.py::Runner is emitted; traced session fixture clears.
    let s_lines = safety_for(
        "pyrn-worker.sys.monitoring+audit+environ+symbols+reflect_lines",
        vec![
            mk_trace(
                "test_clean",
                &[
                    "tests/test_b2.py::test_clean",
                    "pkg/helpers.py::Runner",
                    "pkg/helpers.py::Runner.ok",
                ],
                &[],
            ),
            mk_trace(
                "test_method",
                &[
                    "tests/test_b2.py::test_method",
                    "pkg/helpers.py::Runner.dyn",
                ],
                &["dynamic:reflect_line:pkg/helpers.py::Runner"],
            ),
            mk_trace(
                "test_with_sess",
                &[
                    "tests/test_b2.py::test_with_sess",
                    "tests/conftest.py::sess_fx",
                ],
                &[],
            ),
        ],
    );
    assert_eq!(s_lines["test_clean"], CacheSafety::DeterministicCacheable);
    assert!(s_lines["test_method"].is_tainted());
    assert_eq!(
        s_lines["test_with_sess"],
        CacheSafety::DeterministicCacheable
    );
}

#[test]
fn sys_modules_chained_submodules_line_offset_readers_and_unresolved_ns_comment_edits() {
    // 1. sys.modules["pkg"].sub.leaf.calc() (both aliased and direct).
    let mut base = InMemoryTree::default();
    base.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    base.insert("pkg/__init__.py", b"".to_vec());
    base.insert("pkg/sub/__init__.py", b"".to_vec());
    base.insert("pkg/sub/leaf.py", b"def calc():\n    return 1\n".to_vec());
    base.insert(
        "tests/test_aliased_chain.py",
        b"import sys\ndef test_a():\n    m = sys.modules['pkg']\n    assert m.sub.leaf.calc() == 1\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_direct_chain.py",
        b"import sys\ndef test_d():\n    assert sys.modules['pkg'].sub.leaf.calc() == 1\n".to_vec(),
    );
    base.insert(
        "tests/test_other.py",
        b"def test_o():\n    assert True\n".to_vec(),
    );
    let mut cand = base.clone();
    cand.insert("pkg/sub/leaf.py", b"def calc():\n    return 2\n".to_vec());
    let sel = plan(&base, &cand, ConfidenceTier::StrictImpacted, None).selected_files;
    assert!(
        sel.contains(&"tests/test_aliased_chain.py".to_owned()),
        "aliased sys.modules chain must select test_aliased_chain.py: {sel:?}"
    );
    assert!(
        sel.contains(&"tests/test_direct_chain.py".to_owned()),
        "direct sys.modules chain must select test_direct_chain.py: {sel:?}"
    );
    assert!(!sel.contains(&"tests/test_other.py".to_owned()));

    // 2. Line-offset readers and unresolved namespace consumers observe source line shifts.
    //    A comment-only edit selects them for TIA and changes their CAS keys.
    let reader_cases: &[(&str, &str)] = &[
        (
            "co_firstlineno",
            "from target import fn\ndef test_r():\n    assert fn.__code__.co_firstlineno == 1\n",
        ),
        (
            "co_lines",
            "from target import fn\ndef test_r():\n    assert list(fn.__code__.co_lines())\n",
        ),
        (
            "co_positions",
            "from target import fn\ndef test_r():\n    assert list(fn.__code__.co_positions())\n",
        ),
        (
            "co_linetable",
            "from target import fn\ndef reference():\n    return 1\ndef test_r():\n    assert fn.__code__.co_linetable == reference.__code__.co_linetable\n",
        ),
        (
            "co_lnotab",
            "from target import fn\ndef reference():\n    return 1\ndef test_r():\n    assert fn.__code__.co_lnotab == reference.__code__.co_lnotab\n",
        ),
        (
            "dis_findlinestarts",
            "import dis\nfrom target import fn\ndef test_r():\n    assert max(line for _, line in dis.findlinestarts(fn.__code__)) == 2\n",
        ),
        (
            "dis_findlinestarts_from_alias",
            "from dis import findlinestarts as starts\nfrom target import fn\ndef test_r():\n    assert max(line for _, line in starts(fn.__code__)) == 2\n",
        ),
        (
            "dis_get_instructions_alias",
            "import dis as bytecode\nfrom target import fn\nread = bytecode.get_instructions\ndef test_r():\n    assert max(i.positions.lineno for i in read(fn)) == 2\n",
        ),
        (
            "dis_bytecode",
            "import dis\nfrom target import fn\ndef test_r():\n    assert max(i.positions.lineno for i in dis.Bytecode(fn)) == 2\n",
        ),
        (
            "dis_findlinestarts_getattr",
            "import dis as bytecode\nfrom target import fn\nread = getattr(bytecode, 'findlinestarts')\ndef test_r():\n    assert max(line for _, line in read(fn.__code__)) == 2\n",
        ),
        (
            "dis_dis",
            "import dis\nfrom io import StringIO\nfrom target import fn\ndef test_r():\n    output = StringIO()\n    dis.dis(fn, file=output)\n    assert output.getvalue().split()[0] == '1'\n",
        ),
        (
            "dis_disassemble_alias",
            "from dis import disassemble as render\nfrom io import StringIO\nfrom target import fn\ndef test_r():\n    output = StringIO()\n    render(fn.__code__, file=output)\n    assert output.getvalue().split()[0] == '1'\n",
        ),
        (
            "dis_disco",
            "import dis\nfrom io import StringIO\nfrom target import fn\ndef test_r():\n    output = StringIO()\n    dis.disco(fn.__code__, file=output)\n    assert output.getvalue().split()[0] == '1'\n",
        ),
        (
            "dis_distb",
            "import dis\nfrom io import StringIO\nfrom types import SimpleNamespace\nfrom target import fn\ndef test_r():\n    frame = SimpleNamespace(f_code=fn.__code__)\n    tb = SimpleNamespace(tb_frame=frame, tb_lasti=-1, tb_next=None)\n    output = StringIO()\n    dis.distb(tb, file=output)\n    assert output.getvalue().split()[0] == '1'\n",
        ),
        (
            "linecache_getline",
            "from linecache import getline\nimport target\ndef test_r():\n    assert getline(target.__file__, 1)\n",
        ),
        (
            "unresolved_ns_dyn_import",
            "import importlib\ndef test_r():\n    name = 'target'\n    attr = 'fn'\n    m = importlib.import_module(name)\n    assert getattr(m, attr)() == 1\n",
        ),
    ];
    for &(label, src) in reader_cases {
        let mut b = InMemoryTree::default();
        b.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        b.insert("target.py", b"def fn():\n    return 1\n".to_vec());
        b.insert("tests/test_r.py", src.as_bytes().to_vec());
        b.insert(
            "tests/test_plain.py",
            b"import dis\nfrom target import fn\ndef test_p():\n    assert fn() == 1\n    assert dis.findlabels(fn.__code__.co_code) == []\n"
                .to_vec(),
        );
        let mut c = b.clone();
        c.insert(
            "target.py",
            b"# shifted header comment\ndef fn():\n    # shifted body line\n    return 1\n"
                .to_vec(),
        );
        let p = plan(&b, &c, ConfidenceTier::StrictImpacted, None);
        assert!(
            p.selected_files.contains(&"tests/test_r.py".to_owned()),
            "comment/line-shift edit must select {label}: {:?}",
            p.selected_files
        );
        assert!(!p.selected_files.contains(&"tests/test_plain.py".to_owned()));

        let cfg = pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&b));
        let trace_for = || {
            DynamicTraceIndex::from_trace_file(DynamicTraceFile {
                schema_version: 2,
                python_version: "3.12".to_owned(),
                monitoring_backend:
                    "pyrn-worker.sys.monitoring+audit+environ+symbols+reflect_lines".to_owned(),
                tests: vec![DynamicTestTrace {
                    nodeid: "tests/test_r.py::test_r".to_owned(),
                    file_path: "tests/test_r.py".to_owned(),
                    outcome: "passed".to_owned(),
                    executed_py_files: vec!["target.py".to_owned(), "tests/test_r.py".to_owned()],
                    executed_symbols: vec![
                        "tests/test_r.py::test_r".to_owned(),
                        "target.py::fn".to_owned(),
                    ],
                    ..DynamicTestTrace::default()
                }],
                ..DynamicTraceFile::default()
            })
        };
        let env = std::collections::BTreeMap::new();
        let gb = pyrn_core::DependencyGraph::build(&b, Some(&trace_for()), cfg.clone());
        let gc = pyrn_core::DependencyGraph::build(&c, Some(&trace_for()), cfg);
        let before = gb.compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted);
        let after = gc.compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted);
        if label != "unresolved_ns_dyn_import" {
            assert!(
                gb.py_files["tests/test_r.py"].uses_source_introspection,
                "{label} must be recognized as source introspection"
            );
        }
        let reader = "tests/test_r.py::test_r";
        let kb = before.iter().find(|k| k.nodeid == reader).unwrap();
        let kc = after.iter().find(|k| k.nodeid == reader).unwrap();
        assert_ne!(
            kb.cache_key, kc.cache_key,
            "comment/line-shift edit in target.py must rotate raw CAS key for {label}"
        );
        assert!(
            !gb.py_files["tests/test_plain.py"].uses_source_introspection,
            "dis.findlabels reads bytecode offsets"
        );
        let ordinary = "tests/test_plain.py::test_p";
        let kb = before.iter().find(|k| k.nodeid == ordinary).unwrap();
        let kc = after.iter().find(|k| k.nodeid == ordinary).unwrap();
        assert_eq!(
            kb.cache_key, kc.cache_key,
            "comment-only edit in target.py must preserve the semantic consumer's key for {label}"
        );
    }
}

#[test]
fn review_373_374_conditional_defs_class_fixture_os_di_inspect_and_reflect_escapes() {
    let env = std::collections::BTreeMap::new();
    let cfg_of = |t: &InMemoryTree| {
        pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(t))
    };
    let make_trace = |backend: &str, nodeid: &str, file: &str, py_files: &[&str], syms: &[&str]| {
        DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.12".to_owned(),
            monitoring_backend: backend.to_owned(),
            tests: vec![DynamicTestTrace {
                nodeid: nodeid.to_owned(),
                file_path: file.to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: py_files.iter().map(|s| (*s).to_owned()).collect(),
                executed_symbols: syms.iter().map(|s| (*s).to_owned()).collect(),
                ..DynamicTestTrace::default()
            }],
            ..DynamicTraceFile::default()
        })
    };
    let sym_backend = "pyrn-worker.sys.monitoring+audit+environ+symbols";
    let line_backend = "pyrn-worker.sys.monitoring+audit+environ+symbols+reflect_lines";

    // 1. Conditional / redefined top-level `def` preserves `symbol_reflect_lines` across BOTH defs
    //    and retains taint for purely conditional `if True: def f(...)`.
    {
        let mut t = InMemoryTree::default();
        t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        t.insert(
            "mod_redef.py",
            b"import os\nCOND = True\ndef f(p):\n    return os.stat(p).st_size\nif COND:\n    def f(p):\n        return os.stat(p).st_size\nif COND:\n    def only_cond(p):\n        return os.stat(p).st_size\n".to_vec(),
        );
        t.insert(
            "tests/test_cond.py",
            b"from mod_redef import f, only_cond\ndef test_both():\n    return f('VERSION')\ndef test_only_cond():\n    return only_cond('VERSION')\n".to_vec(),
        );
        let g = pyrn_core::DependencyGraph::build(&t, None, cfg_of(&t));
        let p = g.py_files.get("mod_redef.py").expect("parsed mod_redef");
        let f_spans = p
            .symbol_reflect_lines
            .get("f")
            .expect("symbol_reflect_lines for redefined f");
        assert!(
            f_spans.iter().any(|&(s, e)| s <= 4 && 4 <= e)
                && f_spans.iter().any(|&(s, e)| s <= 7 && 7 <= e),
            "redefined conditional def f must include BOTH line 4 and line 7: {f_spans:?}"
        );
        let oc_spans = p
            .symbol_reflect_lines
            .get("only_cond")
            .expect("symbol_reflect_lines for purely conditional def");
        assert!(
            oc_spans.iter().any(|&(s, e)| s <= 10 && 10 <= e),
            "purely conditional def must include line 10: {oc_spans:?}"
        );
        assert!(
            p.conditional_symbol_taint_reasons
                .get("only_cond")
                .is_some_and(|rs| rs.iter().any(|r| r.starts_with("call:reflect.fs."))),
            "purely conditional def taint missing: {:?}",
            p.conditional_symbol_taint_reasons
        );
        let rec_untraced = g
            .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .find(|k| k.nodeid == "tests/test_cond.py::test_only_cond")
            .unwrap();
        assert!(matches!(
            rec_untraced.safety,
            CacheSafety::TaintedAlwaysRun { .. }
        ));
        let tr_sym = make_trace(
            sym_backend,
            "tests/test_cond.py::test_only_cond",
            "tests/test_cond.py",
            &["tests/test_cond.py", "mod_redef.py"],
            &[
                "tests/test_cond.py::test_only_cond",
                "mod_redef.py::only_cond",
            ],
        );
        let g_sym = pyrn_core::DependencyGraph::build(&t, Some(&tr_sym), cfg_of(&t));
        let rec_sym = g_sym
            .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .find(|k| k.nodeid == "tests/test_cond.py::test_only_cond")
            .unwrap();
        assert!(matches!(
            rec_sym.safety,
            CacheSafety::TaintedAlwaysRun { .. }
        ));
    }

    // 2. Conditional top-level `class` keys method taints & spans under the class name, not method.
    {
        let mut t = InMemoryTree::default();
        t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        t.insert(
            "mod_cls.py",
            b"if True:\n    class Helper:\n        def unsafe(self, fs, m):\n            return getattr(fs, m)('VERSION').st_size\n        def safe(self):\n            return 1\n".to_vec(),
        );
        t.insert(
            "tests/test_cls.py",
            b"import os\nfrom mod_cls import Helper\ndef test_u():\n    return Helper().unsafe(os, 'stat')\n".to_vec(),
        );
        let g = pyrn_core::DependencyGraph::build(&t, None, cfg_of(&t));
        let p = g.py_files.get("mod_cls.py").expect("parsed mod_cls");
        assert!(
            p.conditional_symbol_taint_reasons
                .get("Helper")
                .is_some_and(|rs| rs.iter().any(|r| r == "call:reflect.dynamic_call")),
            "conditional class method taint must be keyed under Helper: {:?}",
            p.conditional_symbol_taint_reasons
        );
        assert!(!p.conditional_symbol_taint_reasons.contains_key("unsafe"));
        let spans = p
            .symbol_reflect_lines
            .get("Helper")
            .expect("symbol_reflect_lines for Helper");
        assert!(
            spans.iter().any(|&(s, e)| s <= 4 && 4 <= e),
            "Helper span must cover line 4: {spans:?}"
        );
        assert!(
            !spans.iter().any(|&(s, e)| s <= 6 && 6 <= e),
            "Helper span must not cover safe() line 6: {spans:?}"
        );
        let tr_sym = make_trace(
            sym_backend,
            "tests/test_cls.py::test_u",
            "tests/test_cls.py",
            &["tests/test_cls.py", "mod_cls.py"],
            &["tests/test_cls.py::test_u", "mod_cls.py::Helper.unsafe"],
        );
        let g_sym = pyrn_core::DependencyGraph::build(&t, Some(&tr_sym), cfg_of(&t));
        let rec = g_sym
            .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .find(|k| k.nodeid == "tests/test_cls.py::test_u")
            .unwrap();
        assert!(matches!(rec.safety, CacheSafety::TaintedAlwaysRun { .. }));
    }

    // 3. Class-scoped renamed fixture is NOT satisfied by executing a sibling helper method.
    {
        let mut t = InMemoryTree::default();
        t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        t.insert(
            "dep.py",
            b"def dyn_call(obj, m):\n    return getattr(obj, m)('VERSION')\n".to_vec(),
        );
        t.insert(
            "tests/test_cfx.py",
            b"import pytest\nfrom dep import dyn_call\nclass TestCls:\n    @pytest.fixture(scope='class', name='fx_alias')\n    def _setup_fx(self):\n        return 1\n    def helper(self):\n        return 2\n    def test_one(self, fx_alias):\n        assert fx_alias + self.helper() == 3\n".to_vec(),
        );
        let tr_sibling = make_trace(
            line_backend,
            "tests/test_cfx.py::TestCls::test_one",
            "tests/test_cfx.py",
            &["tests/test_cfx.py"],
            &[
                "tests/test_cfx.py::TestCls.test_one",
                "tests/test_cfx.py::TestCls.helper",
            ],
        );
        let g_sib = pyrn_core::DependencyGraph::build(&t, Some(&tr_sibling), cfg_of(&t));
        let rec_sib = g_sib
            .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .find(|k| k.nodeid == "tests/test_cfx.py::TestCls::test_one")
            .unwrap();
        assert!(
            matches!(rec_sib.safety, CacheSafety::TaintedAlwaysRun { .. }),
            "sibling helper must NOT mark untraced class-scoped fixture as traced: {:?}",
            rec_sib.safety
        );

        let tr_fx = make_trace(
            line_backend,
            "tests/test_cfx.py::TestCls::test_one",
            "tests/test_cfx.py",
            &["tests/test_cfx.py"],
            &[
                "tests/test_cfx.py::TestCls.test_one",
                "tests/test_cfx.py::TestCls.helper",
                "tests/test_cfx.py::TestCls._setup_fx",
            ],
        );
        let g_fx = pyrn_core::DependencyGraph::build(&t, Some(&tr_fx), cfg_of(&t));
        let rec_fx = g_fx
            .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .find(|k| k.nodeid == "tests/test_cfx.py::TestCls::test_one")
            .unwrap();
        assert_eq!(rec_fx.safety, CacheSafety::DeterministicCacheable);
    }

    // 4. Bare `os` DI escape gaps (`fs.access`, `fs.path.abspath`, partial).
    let di_cases = [
        (
            "alias_access",
            "import os\ndef h(fs, p):\n    fn = fs.access\n    return fn(p, 0)\ndef test_p():\n    return h(os, 'VERSION')\n",
        ),
        (
            "partial_access",
            "import functools, os\ndef h(fs):\n    return functools.partial(fs.access, 'VERSION', 0)()\ndef test_p():\n    return h(os)\n",
        ),
        (
            "alias_path_abspath",
            "import os\ndef h(fs, p):\n    fn = fs.path.abspath\n    return fn(p)\ndef test_p():\n    return h(os, 'VERSION')\n",
        ),
        (
            "partial_path_abspath",
            "import functools, os\ndef h(fs):\n    return functools.partial(fs.path.abspath, 'VERSION')()\ndef test_p():\n    return h(os)\n",
        ),
    ];
    for &(label, src) in &di_cases {
        let mut t = InMemoryTree::default();
        t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        t.insert("VERSION", b"1\n".to_vec());
        t.insert("tests/test_p.py", src.as_bytes().to_vec());
        let g = pyrn_core::DependencyGraph::build(&t, None, cfg_of(&t));
        assert!(
            g.py_files["tests/test_p.py"].uses_unresolvable_asset_io,
            "{label} must set uses_unresolvable_asset_io"
        );
        let rec = g
            .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .find(|k| k.nodeid == "tests/test_p.py::test_p")
            .unwrap();
        assert!(
            matches!(rec.safety, CacheSafety::TaintedAlwaysRun { ref reasons } if reasons.iter().any(|r| r.starts_with("call:reflect.fs."))),
            "{label} must be tainted with call:reflect.fs.*, got {:?}",
            rec.safety
        );
    }

    // 5. `inspect.{signature,getfullargspec,getargspec,getcallargs,Signature.from_callable}` gated on lazy default escape.
    for &(label, call_expr) in &[
        (
            "signature",
            "inspect.signature(h).parameters['fn'].default('VERSION')",
        ),
        (
            "getfullargspec",
            "inspect.getfullargspec(h).defaults[0]('VERSION')",
        ),
        ("getcallargs", "inspect.getcallargs(h)['fn']('VERSION')"),
        (
            "from_callable",
            "inspect.Signature.from_callable(h).parameters['fn'].default('VERSION')",
        ),
    ] {
        let mut t = InMemoryTree::default();
        t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        t.insert(
            "lazy_mod.py",
            b"import os\ndef h(fn=os.path.realpath):\n    return fn('VERSION')\n".to_vec(),
        );
        t.insert(
            "tests/test_sig.py",
            format!(
                "import inspect\nfrom lazy_mod import h\ndef test_sig():\n    return {call_expr}\ndef test_clean():\n    return 1\n"
            )
            .into_bytes(),
        );
        let tr = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.12".to_owned(),
            monitoring_backend: line_backend.to_owned(),
            tests: vec![
                DynamicTestTrace {
                    nodeid: "tests/test_sig.py::test_sig".to_owned(),
                    file_path: "tests/test_sig.py".to_owned(),
                    outcome: "passed".to_owned(),
                    executed_py_files: vec!["tests/test_sig.py".to_owned()],
                    executed_symbols: vec!["tests/test_sig.py::test_sig".to_owned()],
                    ..DynamicTestTrace::default()
                },
                DynamicTestTrace {
                    nodeid: "tests/test_sig.py::test_clean".to_owned(),
                    file_path: "tests/test_sig.py".to_owned(),
                    outcome: "passed".to_owned(),
                    executed_py_files: vec!["tests/test_sig.py".to_owned()],
                    executed_symbols: vec!["tests/test_sig.py::test_clean".to_owned()],
                    ..DynamicTestTrace::default()
                },
            ],
            ..DynamicTraceFile::default()
        });
        let g = pyrn_core::DependencyGraph::build(&t, Some(&tr), cfg_of(&t));
        let keys = g.compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted);
        let sig_rec = keys
            .iter()
            .find(|k| k.nodeid == "tests/test_sig.py::test_sig")
            .unwrap();
        assert!(
            matches!(sig_rec.safety, CacheSafety::TaintedAlwaysRun { ref reasons } if reasons.iter().any(|r| r == "call:reflect.defaults.inspect")),
            "{label} must taint test_sig when closure has lazy default escape: {:?}",
            sig_rec.safety
        );
        let clean_rec = keys
            .iter()
            .find(|k| k.nodeid == "tests/test_sig.py::test_clean")
            .unwrap();
        assert_eq!(clean_rec.safety, CacheSafety::DeterministicCacheable);
    }
    // Control: `inspect.signature` without any lazy default escape in closure stays cacheable.
    {
        let mut t = InMemoryTree::default();
        t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        t.insert(
            "tests/test_sig_ok.py",
            b"import inspect\ndef plain(x=1):\n    return x\ndef test_ok():\n    assert 'x' in inspect.signature(plain).parameters\n".to_vec(),
        );
        let tr = make_trace(
            line_backend,
            "tests/test_sig_ok.py::test_ok",
            "tests/test_sig_ok.py",
            &["tests/test_sig_ok.py"],
            &["tests/test_sig_ok.py::test_ok"],
        );
        let g = pyrn_core::DependencyGraph::build(&t, Some(&tr), cfg_of(&t));
        let rec = g
            .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .find(|k| k.nodeid == "tests/test_sig_ok.py::test_ok")
            .unwrap();
        assert_eq!(rec.safety, CacheSafety::DeterministicCacheable);
    }

    // 6. Module-level and local rebinding of `Path` disables `__file__` anchor exemption (note a).
    {
        let mut t = InMemoryTree::default();
        t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        t.insert(
            "rebound_mod.py",
            b"from pathlib import Path\nPath = lambda p: p\nBASE = Path(__file__).resolve()\n"
                .to_vec(),
        );
        t.insert(
            "rebound_local.py",
            b"from pathlib import Path\ndef get_base():\n    Path = lambda p: p\n    return Path(__file__).resolve()\n".to_vec(),
        );
        t.insert(
            "clean_mod.py",
            b"from pathlib import Path\nBASE = Path(__file__).resolve().parent\n".to_vec(),
        );
        let g = pyrn_core::DependencyGraph::build(&t, None, cfg_of(&t));
        assert!(
            g.py_files["rebound_mod.py"]
                .module_taint_reasons
                .iter()
                .any(|r| r.starts_with("call:reflect.fs.")),
            "module-level Path rebinding must stay tainted: {:?}",
            g.py_files["rebound_mod.py"].module_taint_reasons
        );
        assert!(
            g.py_files["rebound_local.py"].symbols["get_base"]
                .taint_reasons
                .iter()
                .any(|r| r.starts_with("call:reflect.fs.")),
            "local Path rebinding must stay tainted: {:?}",
            g.py_files["rebound_local.py"].symbols["get_base"].taint_reasons
        );
        assert!(g.py_files["clean_mod.py"].module_taint_reasons.is_empty());
    }

    // 7. Forward, lambda, call-arg, and cross-module escapes of uncalled `getattr(obj, dynamic)`.
    let same_file_cases = [
        (
            "forward_def",
            "import os\ndef test_t():\n    return get_reader(os, 'stat')('VERSION').st_size\ndef get_reader(m, k):\n    return getattr(m, k)\n",
        ),
        (
            "forward_multihop",
            "import os\ndef test_t():\n    return a(os, 'stat')('VERSION').st_size\ndef a(m, k):\n    return b(m, k)\ndef b(m, k):\n    return getattr(m, k)\n",
        ),
        (
            "nested_local_def",
            "import os\ndef test_t():\n    def inner(m, k):\n        return getattr(m, k)\n    return inner(os, 'stat')('VERSION').st_size\n",
        ),
        (
            "immediate_lambda",
            "import os\ndef test_t():\n    return (lambda m, k: getattr(m, k))(os, 'stat')('VERSION').st_size\n",
        ),
        (
            "aliased_lambda",
            "import os\ndef test_t():\n    g = lambda m, k: getattr(m, k)\n    fn = g(os, 'stat')\n    return fn('VERSION').st_size\n",
        ),
        (
            "call_arg_escape",
            "import os\ndef apply(fn, p):\n    return fn(p)\ndef test_t(k='stat'):\n    return apply(getattr(os, k), 'VERSION').st_size\n",
        ),
        (
            "call_arg_alias_escape",
            "import os\ndef apply(fn, p):\n    return fn(p)\ndef test_t(k='stat'):\n    fn = getattr(os, k)\n    return apply(fn, 'VERSION').st_size\n",
        ),
        (
            "param_receiver_call_arg_escape",
            "import os\ndef apply(fn, p):\n    return fn(p)\ndef wrap(m, k):\n    return apply(getattr(m, k), 'VERSION').st_size\ndef test_t():\n    return wrap(os, 'stat')\n",
        ),
        (
            "path_return_getattr_escape",
            "from pathlib import Path\ndef apply(fn):\n    return fn()\ndef get_pm(p, k):\n    return getattr(Path(p), k)\ndef test_t():\n    return apply(get_pm('VERSION', 'exists'))\n",
        ),
        (
            "path_return_local_var_getattr_escape",
            "from pathlib import Path\ndef apply(fn):\n    return fn()\ndef get_pm(p, k):\n    fn = getattr(Path(p), k)\n    return fn\ndef test_t():\n    return apply(get_pm('VERSION', 'exists'))\n",
        ),
        (
            "path_param_receiver_call_arg_escape",
            "from pathlib import Path\ndef apply(fn):\n    return fn()\ndef probe(p, k):\n    return apply(getattr(p, k))\ndef test_t(name='VERSION'):\n    return probe(Path(name), 'exists')\n",
        ),
        (
            "map_escape",
            "import os\ndef test_t(k='stat'):\n    return list(map(getattr(os, k), ['VERSION']))\n",
        ),
        (
            "lambda_arg_escape",
            "import os\ndef apply(fn, m, k):\n    return fn(m, k)('VERSION')\ndef test_t():\n    return apply(lambda m, k: getattr(m, k), os, 'stat')\n",
        ),
    ];
    for &(label, src) in &same_file_cases {
        let mut b = InMemoryTree::default();
        b.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        b.insert("VERSION", b"v1\n".to_vec());
        b.insert("tests/test_t.py", src.as_bytes().to_vec());
        let g = pyrn_core::DependencyGraph::build(&b, None, cfg_of(&b));
        assert!(
            g.py_files["tests/test_t.py"].uses_unresolvable_asset_io,
            "{label} must set uses_unresolvable_asset_io"
        );
        let rec = g
            .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .find(|k| k.nodeid == "tests/test_t.py::test_t")
            .unwrap();
        assert!(
            matches!(rec.safety, CacheSafety::TaintedAlwaysRun { ref reasons } if reasons.iter().any(|r| r == "call:reflect.dynamic_call")),
            "{label} must have call:reflect.dynamic_call, got {:?}",
            rec.safety
        );
        let mut c = b.clone();
        c.insert("VERSION", b"v2\n".to_vec());
        let p = plan(&b, &c, ConfidenceTier::StrictImpacted, None);
        assert!(
            p.selected_files.contains(&"tests/test_t.py".to_owned()),
            "{label} must be selected on VERSION edit: {:?}",
            p.selected_files
        );
    }

    // Cross-module variants (direct chain, local var call, alias import, module alias, re-export,
    // forwarding wrapper, local import, call-arg escape) + uncalled benign control.
    let cross_cases = [
        (
            "cross_var_call",
            "import os\nfrom helpers import get_reader\ndef test_t():\n    fn = get_reader(os, 'stat')\n    return fn('VERSION').st_size\n",
        ),
        (
            "cross_direct_chain",
            "import os\nfrom helpers import get_reader as gr\ndef test_t():\n    return gr(os, 'stat')('VERSION').st_size\n",
        ),
        (
            "cross_mod_alias",
            "import os\nimport helpers as h\ndef test_t():\n    return h.get_reader(os, 'stat')('VERSION').st_size\n",
        ),
        (
            "cross_reexport",
            "import os\nfrom reexp import get_reader\ndef test_t():\n    return get_reader(os, 'stat')('VERSION').st_size\n",
        ),
        (
            "cross_forwarding",
            "import os\nfrom fwd import wrap\ndef test_t():\n    fn = wrap(os, 'stat')\n    return fn('VERSION').st_size\n",
        ),
        (
            "cross_local_import",
            "import os\ndef test_t():\n    from helpers import get_reader\n    fn = get_reader(os, 'stat')\n    return fn('VERSION').st_size\n",
        ),
        (
            "cross_call_arg_result",
            "import os\nfrom helpers import get_reader\ndef apply(fn, p):\n    return fn(p)\ndef test_t():\n    return apply(get_reader(os, 'stat'), 'VERSION').st_size\n",
        ),
        (
            "cross_call_arg_helper",
            "import os\nfrom helpers import get_reader\ndef run_with(getter):\n    return getter(os, 'stat')('VERSION').st_size\ndef test_t():\n    return run_with(get_reader)\n",
        ),
        (
            "cross_path_var_call_arg_escape",
            "from pathlib import Path\nfrom helpers import get_reader\ndef apply(fn):\n    return fn()\ndef test_t(name='VERSION'):\n    fn = get_reader(Path(name), 'exists')\n    return apply(fn)\n",
        ),
        (
            "cross_wildcard_caller_escape",
            "import os\nfrom helpers import *\ndef test_t():\n    return get_reader(os, 'stat')('VERSION').st_size\n",
        ),
        (
            "cross_whole_module_reexport_escape",
            "import os\nimport reexp_whole\ndef test_t():\n    return reexp_whole.helpers.get_reader(os, 'stat')('VERSION').st_size\n",
        ),
        (
            "cross_whole_module_alias_reexport_escape",
            "import os\nfrom reexp_alias import h\ndef test_t():\n    return h.get_reader(os, 'stat')('VERSION').st_size\n",
        ),
        (
            "cross_whole_module_alias_attr_reexport_escape",
            "import os\nimport reexp_alias as ra\ndef test_t():\n    return ra.h.get_reader(os, 'stat')('VERSION').st_size\n",
        ),
        (
            "cross_whole_module_wildcard_reexport_escape",
            "import os\nfrom reexp_alias import *\ndef test_t():\n    return h.get_reader(os, 'stat')('VERSION').st_size\n",
        ),
        (
            "cross_reexported_os_getattr_escape",
            "import some_mod\ndef apply(fn, p):\n    return fn(p)\ndef test_t(k='stat'):\n    return apply(getattr(some_mod.os, k), 'VERSION').st_size\n",
        ),
        (
            "cross_reexported_os_alias_getattr_escape",
            "import some_mod\ndef apply(fn, p):\n    return fn(p)\ndef test_t(k='stat'):\n    m = some_mod.os\n    return apply(getattr(m, k), 'VERSION').st_size\n",
        ),
        (
            "cross_reexported_os_helper_escape",
            "import some_mod\nfrom helpers import get_reader\ndef apply(fn, p):\n    return fn(p)\ndef test_t():\n    return apply(get_reader(some_mod.os, 'stat'), 'VERSION').st_size\n",
        ),
        (
            "cross_cycle_reexport_escape",
            "import os\nimport cyc_a\ndef test_t():\n    return cyc_a.cyc_b.helpers.get_reader(os, 'stat')('VERSION').st_size\n",
        ),
    ];
    for &(label, src) in &cross_cases {
        let mut b = InMemoryTree::default();
        b.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        b.insert("VERSION", b"v1\n".to_vec());
        b.insert(
            "helpers.py",
            b"def get_reader(m, k):\n    return getattr(m, k)\n".to_vec(),
        );
        b.insert("some_mod.py", b"import os\nimport shutil\n".to_vec());
        b.insert("reexp.py", b"from helpers import get_reader\n".to_vec());
        b.insert("reexp_whole.py", b"import helpers\n".to_vec());
        b.insert("reexp_alias.py", b"import helpers as h\n".to_vec());
        b.insert("cyc_a.py", b"import cyc_b\n".to_vec());
        b.insert("cyc_b.py", b"import cyc_a\nimport helpers\n".to_vec());
        b.insert(
            "fwd.py",
            b"from helpers import get_reader\ndef wrap(m, k):\n    return get_reader(m, k)\n"
                .to_vec(),
        );
        b.insert("tests/test_t.py", src.as_bytes().to_vec());
        b.insert(
            "tests/test_uncalled.py",
            b"from helpers import get_reader\ndef test_u():\n    assert get_reader(object(), '__class__') is not None\n".to_vec(),
        );
        let g = pyrn_core::DependencyGraph::build(&b, None, cfg_of(&b));
        assert!(
            !g.py_files["helpers.py"].uses_unresolvable_asset_io,
            "{label}: helpers.py itself must not set uses_unresolvable_asset_io"
        );
        assert!(
            !g.py_files["tests/test_uncalled.py"].uses_unresolvable_asset_io,
            "{label}: uncalled get_reader(object(), '__class__') control must stay clean"
        );
        assert!(
            g.py_files["tests/test_t.py"].uses_unresolvable_asset_io,
            "{label} must set uses_unresolvable_asset_io on caller"
        );
        assert!(
            g.py_files["tests/test_t.py"]
                .symbol_reflect_lines
                .contains_key("test_t"),
            "{label} must populate symbol_reflect_lines[test_t]"
        );
        let rec = g
            .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .find(|k| k.nodeid == "tests/test_t.py::test_t")
            .unwrap();
        assert!(
            matches!(rec.safety, CacheSafety::TaintedAlwaysRun { ref reasons } if reasons.iter().any(|r| r == "call:reflect.dynamic_call")),
            "{label} must taint caller with call:reflect.dynamic_call: {:?}",
            rec.safety
        );
        let mut c = b.clone();
        c.insert("VERSION", b"v2\n".to_vec());
        let p = plan(&b, &c, ConfidenceTier::StrictImpacted, None);
        assert!(
            p.selected_files.contains(&"tests/test_t.py".to_owned()),
            "{label} must be selected on VERSION edit: {:?}",
            p.selected_files
        );
    }

    // Re-exported `<imported_mod>.os` parameter wrap and `<imported_mod>.shutil` escape.
    for (label, src, expected_reason) in [
        (
            "reexported_os_param_wrap",
            "import some_mod\ndef apply(fn, p):\n    return fn(p)\ndef wrap(m, k):\n    return apply(getattr(m, k), 'VERSION').st_size\ndef test_t():\n    return wrap(some_mod.os, 'stat')\n",
            "call:reflect.dynamic_call",
        ),
        (
            "reexported_shutil_escape",
            "import some_mod\ndef apply(m, p):\n    return m.which(p)\ndef test_t():\n    return apply(some_mod.shutil, 'VERSION')\n",
            "call:reflect.fs.some_mod.shutil",
        ),
    ] {
        let mut b = InMemoryTree::default();
        b.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        b.insert("VERSION", b"v1\n".to_vec());
        b.insert("some_mod.py", b"import os\nimport shutil\n".to_vec());
        b.insert("tests/test_t.py", src.as_bytes().to_vec());
        let g = pyrn_core::DependencyGraph::build(&b, None, cfg_of(&b));
        assert!(
            !g.py_files["some_mod.py"].has_bare_os_escape,
            "{label}: plain import os/shutil must not mark some_mod.py as bare_os_escape"
        );
        assert!(
            g.py_files["tests/test_t.py"].uses_unresolvable_asset_io,
            "{label} must mark test_t.py uses_unresolvable_asset_io"
        );
        let rec = g
            .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .find(|k| k.nodeid == "tests/test_t.py::test_t")
            .unwrap();
        assert!(
            matches!(rec.safety, CacheSafety::TaintedAlwaysRun { ref reasons } if reasons.iter().any(|r| r == expected_reason)),
            "{label} must taint with {expected_reason}: {:?}",
            rec.safety
        );
        let mut c = b.clone();
        c.insert("VERSION", b"v2\n".to_vec());
        let p = plan(&b, &c, ConfidenceTier::StrictImpacted, None);
        assert!(
            p.selected_files.contains(&"tests/test_t.py".to_owned()),
            "{label} must be selected on VERSION edit: {:?}",
            p.selected_files
        );
    }

    // Symbol-scoped bare-os / Path escape under verified `+symbols+reflect_lines` trace:
    // test executing `Path(...)` stays tainted while sibling avoiding `Path(...)` stays cacheable.
    {
        let mut b = InMemoryTree::default();
        b.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        b.insert("VERSION", b"v1\n".to_vec());
        b.insert(
            "util.py",
            b"from pathlib import Path\ndef unused_path(v):\n    return Path(v)\ndef apply(fn):\n    return fn()\ndef probe(p, k):\n    return apply(getattr(p, k))\n".to_vec(),
        );
        b.insert(
            "tests/test_scoped.py",
            b"from pathlib import Path\nimport util\ndef test_path():\n    return util.probe(Path('VERSION'), 'exists')\ndef test_clean():\n    return util.probe(object(), '__str__')\n".to_vec(),
        );
        let tr = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.12".to_owned(),
            monitoring_backend: line_backend.to_owned(),
            tests: vec![
                DynamicTestTrace {
                    nodeid: "tests/test_scoped.py::test_path".to_owned(),
                    file_path: "tests/test_scoped.py".to_owned(),
                    outcome: "passed".to_owned(),
                    executed_py_files: vec![
                        "tests/test_scoped.py".to_owned(),
                        "util.py".to_owned(),
                    ],
                    executed_symbols: vec![
                        "tests/test_scoped.py::test_path".to_owned(),
                        "util.py::apply".to_owned(),
                        "util.py::probe".to_owned(),
                    ],
                    ..DynamicTestTrace::default()
                },
                DynamicTestTrace {
                    nodeid: "tests/test_scoped.py::test_clean".to_owned(),
                    file_path: "tests/test_scoped.py".to_owned(),
                    outcome: "passed".to_owned(),
                    executed_py_files: vec![
                        "tests/test_scoped.py".to_owned(),
                        "util.py".to_owned(),
                    ],
                    executed_symbols: vec![
                        "tests/test_scoped.py::test_clean".to_owned(),
                        "util.py::apply".to_owned(),
                        "util.py::probe".to_owned(),
                    ],
                    ..DynamicTestTrace::default()
                },
            ],
            ..DynamicTraceFile::default()
        });
        let g = pyrn_core::DependencyGraph::build(&b, Some(&tr), cfg_of(&b));
        let keys = g.compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted);
        let rec_path = keys
            .iter()
            .find(|k| k.nodeid == "tests/test_scoped.py::test_path")
            .unwrap();
        assert!(
            matches!(rec_path.safety, CacheSafety::TaintedAlwaysRun { ref reasons } if reasons.iter().any(|r| r == "call:reflect.dynamic_call")),
            "test_path executing Path(...) must remain tainted under +symbols trace: {:?}",
            rec_path.safety
        );
        let rec_clean = keys
            .iter()
            .find(|k| k.nodeid == "tests/test_scoped.py::test_clean")
            .unwrap();
        assert!(
            matches!(rec_clean.safety, CacheSafety::DeterministicCacheable),
            "test_clean avoiding Path(...) must stay DeterministicCacheable despite unused_path: {:?}",
            rec_clean.safety
        );
    }

    // #423 #1 & #2: direct/parameterized/reflected-submod literal non-content metadata readers
    // keep exact `asset_path_refs` (`!uses_unresolvable_asset_io`) while retaining `call:reflect.fs.*`,
    // and dynamic reflected `path` / `Path` chains stay fail-closed for both TIA and CAS.
    for (label, src, expect_unres, expected_taint) in [
        (
            "getattr_os_path_getmtime_lit",
            "import os\ndef test_t():\n    return getattr(os, 'path').getmtime('VERSION')\n",
            true,
            "call:reflect.fs.getmtime",
        ),
        (
            "aliased_getattr_os_path_getmtime_lit",
            "import os\ndef test_t():\n    osp = getattr(os, 'path')\n    return osp.getmtime('VERSION')\n",
            true,
            "call:reflect.fs.getmtime",
        ),
        (
            "direct_os_path_getmtime_lit",
            "import os\ndef test_t():\n    return os.path.getmtime('VERSION')\n",
            false,
            "call:reflect.fs.getmtime",
        ),
        (
            "imported_getmtime_lit",
            "from os.path import getmtime\ndef test_t():\n    return getmtime('VERSION')\n",
            false,
            "call:reflect.fs.getmtime",
        ),
        (
            "direct_os_stat_lit",
            "import os\ndef test_t():\n    return os.stat('VERSION').st_mtime\n",
            false,
            "call:reflect.fs.stat",
        ),
        (
            "direct_os_access_lit",
            "import os\ndef test_t():\n    return os.access('VERSION', 0)\n",
            false,
            "call:reflect.fs.access",
        ),
        (
            "path_owner_lit",
            "from pathlib import Path\ndef test_t():\n    return Path('VERSION').owner()\n",
            false,
            "call:reflect.fs.owner",
        ),
        (
            "getattr_pathlib_path_stat_lit",
            "import pathlib\ndef test_t():\n    return getattr(pathlib, 'Path')('VERSION').stat().st_mtime\n",
            false,
            "call:reflect.fs.stat",
        ),
        (
            "getattr_os_path_exists_dyn",
            "import os\ndef check(p):\n    return getattr(os, 'path').exists(p)\ndef test_t():\n    assert check('VERSION')\n",
            true,
            "call:reflect.fs.exists",
        ),
        (
            "aliased_getattr_fs_path_exists_dyn",
            "import os\ndef check(fs, p):\n    osp = getattr(fs, 'path')\n    return osp.exists(p)\ndef test_t():\n    assert check(os, 'VERSION')\n",
            true,
            "call:reflect.fs.exists",
        ),
        (
            "attrgetter_path_exists_dyn",
            "import os\nfrom operator import attrgetter\ndef check(fs, p):\n    return attrgetter('path')(fs).exists(p)\ndef test_t():\n    assert check(os, 'VERSION')\n",
            true,
            "call:reflect.fs.exists",
        ),
        (
            "getattr_pathlib_path_exists_dyn",
            "import pathlib\ndef check(p):\n    return getattr(pathlib, 'Path')(p).exists()\ndef test_t():\n    assert check('VERSION')\n",
            true,
            "call:reflect.fs.exists",
        ),
    ] {
        let mut b = InMemoryTree::default();
        b.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        b.insert("VERSION", b"v1\n".to_vec());
        b.insert("tests/test_t.py", src.as_bytes().to_vec());
        let g = pyrn_core::DependencyGraph::build(&b, None, cfg_of(&b));
        let py = &g.py_files["tests/test_t.py"];
        assert_eq!(
            py.uses_unresolvable_asset_io, expect_unres,
            "{label}: unexpected uses_unresolvable_asset_io ({:?})",
            py.dynamic_import_reasons
        );
        if !expect_unres {
            assert!(
                py.asset_path_refs.iter().any(|p| p == "VERSION"),
                "{label}: expected literal VERSION in asset_path_refs, got {:?}",
                py.asset_path_refs
            );
        }
        let rec = g
            .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .find(|k| k.nodeid == "tests/test_t.py::test_t")
            .unwrap();
        assert!(
            matches!(rec.safety, CacheSafety::TaintedAlwaysRun { ref reasons } if reasons.iter().any(|r| r == expected_taint)),
            "{label} must retain {expected_taint}: {:?}",
            rec.safety
        );
        let mut c = b.clone();
        c.insert("VERSION", b"v2\n".to_vec());
        let p = plan(&b, &c, ConfidenceTier::StrictImpacted, None);
        assert!(
            p.selected_files.contains(&"tests/test_t.py".to_owned()),
            "{label} must be selected on VERSION edit: {:?}",
            p.selected_files
        );
    }

    // Shared-fixture deferred teardown (`session`/`package`/`module`/`class`/`dynamic` scope
    // with `yield`, `addfinalizer`, helper-passed `request`, `pytestconfig.add_cleanup`, wrapper
    // decorator, or helper module call) must retain `call:subprocess.*`, `call:reflect.*`, and
    // `unresolved_namespace:*` even under verified `+symbols+reflect_lines` traces; plain `return`
    // and clean `yield` shared fixtures stay cacheable.
    for (label, cf_src, helper_src, test_src, expected_prefix) in [
        (
            "session_yield_subprocess",
            "import pytest, subprocess\n@pytest.fixture(scope='session')\ndef sfx():\n    yield\n    subprocess.run(['true'], check=True)\n",
            "",
            "def test_1(sfx):\n    assert True\ndef test_2(sfx):\n    assert True\n",
            "call:subprocess.run",
        ),
        (
            "session_yield_helper_subprocess",
            "import pytest\nfrom helper import run_check\n@pytest.fixture(scope='session', autouse=True)\ndef sfx():\n    yield\n    run_check()\n",
            "import subprocess\ndef run_check():\n    subprocess.run(['true'], check=True)\n",
            "def test_1():\n    assert True\ndef test_2():\n    assert True\n",
            "call:subprocess.run",
        ),
        (
            "package_addfinalizer_subprocess",
            "import pytest, subprocess\n@pytest.fixture(scope='package')\ndef pfx(request):\n    request.addfinalizer(lambda: subprocess.run(['true'], check=True))\n    return 1\n",
            "",
            "def test_1(pfx):\n    assert pfx == 1\ndef test_2(pfx):\n    assert pfx == 1\n",
            "call:subprocess.run",
        ),
        (
            "module_request_helper_subprocess",
            "import pytest\nfrom helper import reg\n@pytest.fixture(scope='module')\ndef mfx(request):\n    reg(request)\n    return 1\n",
            "import subprocess\ndef reg(req):\n    req.addfinalizer(lambda: subprocess.run(['true'], check=True))\n",
            "def test_1(mfx):\n    assert mfx == 1\ndef test_2(mfx):\n    assert mfx == 1\n",
            "call:subprocess.run",
        ),
        (
            "module_yield_reflect",
            "import os, pytest\n@pytest.fixture(scope='module')\ndef mfx():\n    yield\n    m = 'stat'\n    getattr(os, m)('VERSION')\n",
            "",
            "def test_1(mfx):\n    assert True\ndef test_2(mfx):\n    assert True\n",
            "call:reflect.dynamic_call",
        ),
        (
            "session_yield_unresolved_ns",
            "import pytest\n@pytest.fixture(scope='session')\ndef sfx():\n    yield\n    eval('1 + 1')\n",
            "",
            "def test_1(sfx):\n    assert True\ndef test_2(sfx):\n    assert True\n",
            "unresolved_namespace:tests/conftest.py",
        ),
        (
            "dynamic_scope_yield_subprocess",
            "import pytest, subprocess\ndef pick():\n    return 'session'\n@pytest.fixture(scope=pick)\ndef dfx():\n    yield\n    subprocess.run(['true'], check=True)\n",
            "",
            "def test_1(dfx):\n    assert True\ndef test_2(dfx):\n    assert True\n",
            "call:subprocess.run",
        ),
        (
            "class_yield_subprocess",
            "",
            "",
            "import pytest, subprocess\nclass TestSuite:\n    @pytest.fixture(scope='class')\n    def cfx(self):\n        yield\n        subprocess.run(['true'], check=True)\n    def test_1(self, cfx):\n        assert True\n    def test_2(self, cfx):\n        assert True\n",
            "call:subprocess.run",
        ),
        (
            "wrapped_session_fixture_subprocess",
            "import pytest, subprocess\ndef wrap(fn):\n    return fn\n@pytest.fixture(scope='session')\n@wrap\ndef wfx():\n    subprocess.run(['true'], check=True)\n    return 1\n",
            "",
            "def test_1(wfx):\n    assert wfx == 1\ndef test_2(wfx):\n    assert wfx == 1\n",
            "call:subprocess.run",
        ),
    ] {
        let mut b = InMemoryTree::default();
        b.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        if !helper_src.is_empty() {
            b.insert("helper.py", helper_src.as_bytes().to_vec());
        }
        if !cf_src.is_empty() {
            b.insert("tests/conftest.py", cf_src.as_bytes().to_vec());
        }
        b.insert("tests/test_td.py", test_src.as_bytes().to_vec());
        let g_pre = pyrn_core::DependencyGraph::build(&b, None, cfg_of(&b));
        let trace_tests: Vec<DynamicTestTrace> = g_pre
            .tests
            .iter()
            .map(|t| DynamicTestTrace {
                nodeid: t.nodeid.clone(),
                file_path: t.file_path.clone(),
                outcome: "passed".to_owned(),
                executed_py_files: vec!["tests/test_td.py".to_owned()],
                executed_symbols: vec![
                    format!("tests/test_td.py::{}", t.symbol_name),
                    "tests/conftest.py::sfx".to_owned(),
                    "tests/conftest.py::pfx".to_owned(),
                    "tests/conftest.py::mfx".to_owned(),
                    "tests/conftest.py::dfx".to_owned(),
                    "tests/conftest.py::wfx".to_owned(),
                    "tests/test_td.py::TestSuite.cfx".to_owned(),
                ],
                ..DynamicTestTrace::default()
            })
            .collect();
        let tr = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.12".to_owned(),
            monitoring_backend: line_backend.to_owned(),
            tests: trace_tests,
            ..DynamicTraceFile::default()
        });
        let g = pyrn_core::DependencyGraph::build(&b, Some(&tr), cfg_of(&b));
        for (i, t) in g.tests.iter().enumerate() {
            assert!(
                matches!(
                    &g.test_safety[i],
                    CacheSafety::TaintedAlwaysRun { reasons }
                        if reasons.iter().any(|r| r.starts_with(expected_prefix))
                ),
                "{label} ({}) must retain {expected_prefix} under verified trace, got {:?}",
                t.nodeid,
                g.test_safety[i]
            );
        }
    }

    // Controls: plain `return` shared fixture (traced during setup) and clean `yield` shared
    // fixture (no static taints) remain `DeterministicCacheable` under verified trace.
    for (label, cf_src) in [
        (
            "plain_return_mocked_subprocess",
            "import pytest, subprocess\n@pytest.fixture(scope='session')\ndef sfx():\n    subprocess.run(['true'], check=True)\n    return 1\n",
        ),
        (
            "clean_session_yield",
            "import pytest\n@pytest.fixture(scope='session')\ndef sfx():\n    yield 1\n",
        ),
        (
            "readonly_request_param_return",
            "import pytest, subprocess\n@pytest.fixture(scope='session', params=[1])\ndef sfx(request):\n    subprocess.run(['true'], check=True)\n    return request.param\n",
        ),
    ] {
        let mut b = InMemoryTree::default();
        b.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        b.insert("tests/conftest.py", cf_src.as_bytes().to_vec());
        b.insert(
            "tests/test_ctrl.py",
            b"def test_ok(sfx):\n    assert sfx == 1\n".to_vec(),
        );
        let tr = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.12".to_owned(),
            monitoring_backend: line_backend.to_owned(),
            tests: vec![DynamicTestTrace {
                nodeid: "tests/test_ctrl.py::test_ok".to_owned(),
                file_path: "tests/test_ctrl.py".to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec![
                    "tests/test_ctrl.py".to_owned(),
                    "tests/conftest.py".to_owned(),
                ],
                executed_symbols: vec![
                    "tests/test_ctrl.py::test_ok".to_owned(),
                    "tests/conftest.py::sfx".to_owned(),
                ],
                ..DynamicTestTrace::default()
            }],
            ..DynamicTraceFile::default()
        });
        let g = pyrn_core::DependencyGraph::build(&b, Some(&tr), cfg_of(&b));
        assert_eq!(
            g.test_safety[0],
            CacheSafety::DeterministicCacheable,
            "{label} control must remain DeterministicCacheable"
        );
    }

    // #436 #1-#3: `request.getfixturevalue`, xunit/`unittest` shared module/class teardowns,
    // and conditional / call-form / factory / aliased-import shared fixtures.
    type DeferredTeardownCase<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a str);
    let extra_cases: &[DeferredTeardownCase<'_>] = &[
        (
            "gfv_literal_session_yield_subprocess",
            &[
                (
                    "tests/conftest.py",
                    "import pytest, subprocess\n@pytest.fixture(scope='session')\ndef sfx():\n    yield 'ready'\n    subprocess.run(['true'], check=True)\n",
                ),
                (
                    "tests/test_td.py",
                    "def test_1(request):\n    assert request.getfixturevalue('sfx') == 'ready'\n",
                ),
            ],
            "call:subprocess.run",
        ),
        (
            "gfv_dynamic_arg",
            &[(
                "tests/test_td.py",
                "def test_1(request):\n    name = 'sfx'\n    return request.getfixturevalue(name)\n",
            )],
            "call:reflect.getfixturevalue",
        ),
        (
            "gfv_uncalled_escape",
            &[(
                "tests/test_td.py",
                "def test_1(request):\n    fn = request.getfixturevalue\n    assert callable(fn)\n",
            )],
            "call:reflect.getfixturevalue",
        ),
        (
            "gfv_getattr_escape",
            &[(
                "tests/test_td.py",
                "def test_1(request):\n    assert callable(getattr(request, 'getfixturevalue'))\n",
            )],
            "call:reflect.getfixturevalue",
        ),
        (
            "xunit_teardown_module",
            &[(
                "tests/test_td.py",
                "import subprocess\ndef teardown_module():\n    subprocess.run(['true'], check=True)\ndef test_1():\n    assert True\ndef test_2():\n    assert True\n",
            )],
            "call:subprocess.run",
        ),
        (
            "unittest_tearDownModule",
            &[(
                "tests/test_td.py",
                "import subprocess\ndef tearDownModule():\n    subprocess.run(['true'], check=True)\ndef test_1():\n    assert True\ndef test_2():\n    assert True\n",
            )],
            "call:subprocess.run",
        ),
        (
            "xunit_conditional_teardown_module",
            &[(
                "tests/test_td.py",
                "import subprocess, sys\nif sys.platform != 'emscripten':\n    def teardown_module():\n        subprocess.run(['true'], check=True)\ndef test_1():\n    assert True\n",
            )],
            "call:subprocess.run",
        ),
        (
            "xunit_teardown_class",
            &[(
                "tests/test_td.py",
                "import subprocess\nclass TestSuite:\n    @classmethod\n    def teardown_class(cls):\n        subprocess.run(['true'], check=True)\n    def test_1(self):\n        assert True\n    def test_2(self):\n        assert True\n",
            )],
            "call:subprocess.run",
        ),
        (
            "unittest_inherited_tearDownClass",
            &[
                (
                    "tests/base_suite.py",
                    "import subprocess, unittest\nclass BaseSuite(unittest.TestCase):\n    @classmethod\n    def tearDownClass(cls):\n        subprocess.run(['true'], check=True)\n",
                ),
                (
                    "tests/test_td.py",
                    "from tests.base_suite import BaseSuite\nclass TestChild(BaseSuite):\n    def test_1(self):\n        assert True\n    def test_2(self):\n        assert True\n",
                ),
            ],
            "call:subprocess.run",
        ),
        (
            "conditional_session_fixture",
            &[
                (
                    "tests/conftest.py",
                    "import pytest, subprocess, sys\nif sys.platform != 'emscripten':\n    @pytest.fixture(scope='session')\n    def server():\n        yield 'ok'\n        subprocess.run(['true'], check=True)\n",
                ),
                (
                    "tests/test_td.py",
                    "def test_1(server):\n    assert server == 'ok'\n",
                ),
            ],
            "call:subprocess.run",
        ),
        (
            "conditional_autouse_session_fixture",
            &[
                (
                    "tests/conftest.py",
                    "import pytest, subprocess, sys\nif sys.platform != 'emscripten':\n    @pytest.fixture(scope='session', autouse=True)\n    def server():\n        yield 'ok'\n        subprocess.run(['true'], check=True)\n",
                ),
                ("tests/test_td.py", "def test_1():\n    assert True\n"),
            ],
            "call:subprocess.run",
        ),
        (
            "call_form_session_fixture",
            &[
                (
                    "tests/conftest.py",
                    "import pytest, subprocess\ndef _make_server():\n    yield 'ok'\n    subprocess.run(['true'], check=True)\nserver = pytest.fixture(scope='session')(_make_server)\n",
                ),
                (
                    "tests/test_td.py",
                    "def test_1(server):\n    assert server == 'ok'\n",
                ),
            ],
            "call:subprocess.run",
        ),
        (
            "aliased_import_session_fixture",
            &[
                (
                    "tests/fixtures_lib.py",
                    "import pytest, subprocess\n@pytest.fixture(scope='session')\ndef _server():\n    yield 'ok'\n    subprocess.run(['true'], check=True)\n",
                ),
                (
                    "tests/conftest.py",
                    "from tests.fixtures_lib import _server as server\n",
                ),
                (
                    "tests/test_td.py",
                    "def test_1(server):\n    assert server == 'ok'\n",
                ),
            ],
            "call:subprocess.run",
        ),
        (
            "aliased_import_call_form_fixture",
            &[
                (
                    "tests/fixtures_lib.py",
                    "import pytest, subprocess\ndef _raw():\n    yield 'ok'\n    subprocess.run(['true'], check=True)\n_server = pytest.fixture(scope='session')(_raw)\n",
                ),
                (
                    "tests/conftest.py",
                    "from tests.fixtures_lib import _server as server\n",
                ),
                (
                    "tests/test_td.py",
                    "def test_1(server):\n    assert server == 'ok'\n",
                ),
            ],
            "call:subprocess.run",
        ),
    ];
    for &(label, files, expected_prefix) in extra_cases {
        let mut b = InMemoryTree::default();
        b.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        for &(path, src) in files {
            b.insert(path, src.as_bytes().to_vec());
        }
        let g_pre = pyrn_core::DependencyGraph::build(&b, None, cfg_of(&b));
        assert!(!g_pre.tests.is_empty(), "{label} must discover tests");
        // For `call:reflect.getfixturevalue`, verify exact symbol_reflect_lines span exists
        // and use verified symbols backend (without reflect_lines) to prove retention when executed.
        let backend = if expected_prefix == "call:reflect.getfixturevalue" {
            let td_py = &g_pre.py_files["tests/test_td.py"];
            assert!(
                td_py.symbol_reflect_lines.contains_key("test_1"),
                "{label} must record targeted reflect line span for test_1"
            );
            "pep669+audit+symbols"
        } else {
            line_backend
        };
        let trace_tests: Vec<DynamicTestTrace> = g_pre
            .tests
            .iter()
            .map(|t| DynamicTestTrace {
                nodeid: t.nodeid.clone(),
                file_path: t.file_path.clone(),
                outcome: "passed".to_owned(),
                executed_py_files: vec!["tests/test_td.py".to_owned()],
                executed_symbols: vec![format!("tests/test_td.py::{}", t.symbol_name)],
                ..DynamicTestTrace::default()
            })
            .collect();
        let tr = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.12".to_owned(),
            monitoring_backend: backend.to_owned(),
            tests: trace_tests,
            ..DynamicTraceFile::default()
        });
        let g = pyrn_core::DependencyGraph::build(&b, Some(&tr), cfg_of(&b));
        for (i, t) in g.tests.iter().enumerate() {
            assert!(
                matches!(
                    &g.test_safety[i],
                    CacheSafety::TaintedAlwaysRun { reasons }
                        if reasons.iter().any(|r| r.starts_with(expected_prefix))
                ),
                "{label} ({}) must retain {expected_prefix}, got {:?}",
                t.nodeid,
                g.test_safety[i]
            );
        }
    }

    // Controls for #436 #1-#3: clean literal `getfixturevalue`, clean `teardown_module`,
    // unexecuted helper containing `getfixturevalue`, and builtin `monkeypatch`/`tmp_path`
    // stay `DeterministicCacheable`.
    let extra_controls: &[(&str, &[(&str, &str)])] = &[
        (
            "gfv_literal_clean_yield",
            &[
                (
                    "tests/conftest.py",
                    "import pytest\n@pytest.fixture(scope='session')\ndef sfx():\n    yield 'clean'\n",
                ),
                (
                    "tests/test_ctrl.py",
                    "def test_ok(request):\n    assert request.getfixturevalue('sfx') == 'clean'\n",
                ),
            ],
        ),
        (
            "gfv_unexecuted_helper",
            &[(
                "tests/test_ctrl.py",
                "def _helper(req):\n    return req.getfixturevalue('sfx')\ndef test_ok():\n    assert True\n",
            )],
        ),
        (
            "clean_teardown_module",
            &[(
                "tests/test_ctrl.py",
                "def teardown_module():\n    pass\ndef test_ok():\n    assert True\n",
            )],
        ),
        (
            "builtin_and_external_fixtures_mocked_subprocess",
            &[
                ("tests/conftest.py", "from external_plugin import mocker\n"),
                (
                    "tests/test_ctrl.py",
                    "import subprocess\ndef test_ok(monkeypatch, tmp_path, mocker):\n    subprocess.run(['true'], check=True)\n    assert True\n",
                ),
            ],
        ),
    ];
    for &(label, files) in extra_controls {
        let mut b = InMemoryTree::default();
        b.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        for &(path, src) in files {
            b.insert(path, src.as_bytes().to_vec());
        }
        let tr = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.12".to_owned(),
            monitoring_backend: line_backend.to_owned(),
            tests: vec![DynamicTestTrace {
                nodeid: "tests/test_ctrl.py::test_ok".to_owned(),
                file_path: "tests/test_ctrl.py".to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec!["tests/test_ctrl.py".to_owned()],
                executed_symbols: vec!["tests/test_ctrl.py::test_ok".to_owned()],
                ..DynamicTestTrace::default()
            }],
            ..DynamicTraceFile::default()
        });
        let g = pyrn_core::DependencyGraph::build(&b, Some(&tr), cfg_of(&b));
        assert_eq!(
            g.test_safety[0],
            CacheSafety::DeterministicCacheable,
            "{label} control must remain DeterministicCacheable"
        );
    }

    // Opaque code execution (eval/exec/compile and stdlib runners) retains static
    // `call:reflect.*` taints and `symbol_reflect_lines` spans even under verified
    // dynamic tracing (since executed code can invoke unaudited calls like `os.stat`).
    let opaque_cases: &[(&str, &str, &str)] = &[
        (
            "direct_eval",
            "def test_op():\n    assert eval('1') == 1\n",
            "call:reflect.eval",
        ),
        (
            "direct_exec",
            "def test_op():\n    exec('x = 1')\n",
            "call:reflect.exec",
        ),
        (
            "aliased_eval",
            "def test_op():\n    e = eval\n    assert e('1') == 1\n",
            "call:reflect.eval",
        ),
        (
            "imported_builtins_eval",
            "from builtins import eval as ev\ndef test_op():\n    assert ev('1') == 1\n",
            "call:reflect.eval",
        ),
        (
            "local_imported_builtins_eval",
            "def test_op():\n    from builtins import eval\n    assert eval('1') == 1\n",
            "call:reflect.eval",
        ),
        (
            "getattr_builtins_eval",
            "import builtins\ndef test_op():\n    assert getattr(builtins, 'eval')('1') == 1\n",
            "call:reflect.eval",
        ),
        (
            "globals_eval",
            "from builtins import eval\ndef test_op():\n    assert globals()['eval']('1') == 1\n",
            "call:reflect.eval",
        ),
        (
            "direct_compile",
            "def test_op():\n    assert compile('1', '<x>', 'eval') is not None\n",
            "call:reflect.compile",
        ),
        (
            "types_function_type_call",
            "import types\ndef test_op():\n    f = types.FunctionType((lambda: 1).__code__, {})\n    assert f() == 1\n",
            "call:reflect.exec",
        ),
        (
            "timeit_timeit",
            "import timeit\ndef test_op():\n    assert timeit.timeit('1', number=1) >= 0\n",
            "call:reflect.exec",
        ),
        (
            "cprofile_run",
            "import cProfile\ndef test_op():\n    cProfile.run('1')\n",
            "call:reflect.exec",
        ),
        (
            "runpy_run_module",
            "import runpy\ndef test_op():\n    runpy.run_module('math')\n",
            "call:reflect.exec",
        ),
        (
            "inspect_signature_eval_str",
            "import inspect\ndef _f(x: 'int'):\n    return x\ndef test_op():\n    assert inspect.signature(_f, eval_str=True) is not None\n",
            "call:reflect.eval",
        ),
        (
            "typing_get_type_hints",
            "from __future__ import annotations\nimport typing\ndef _f(x: 'int'):\n    return x\ndef test_op():\n    assert typing.get_type_hints(_f)\n",
            "call:reflect.eval",
        ),
        (
            "aliased_get_type_hints",
            "from typing import get_type_hints as gth\ndef _f(x: 'int'):\n    return x\ndef test_op():\n    assert gth(_f)\n",
            "call:reflect.eval",
        ),
        (
            "typing_forward_ref_evaluate",
            "import typing\ndef test_op():\n    ref = typing.ForwardRef('int')\n    assert ref._evaluate({}, {}, set()) is int\n",
            "call:reflect.eval",
        ),
        (
            "aliased_get_annotations_eval_str",
            "import inspect\ndef _f(x: 'int'):\n    return x\ndef test_op():\n    fn = inspect.get_annotations\n    assert fn(_f, eval_str=True)\n",
            "call:reflect.eval",
        ),
        (
            "escaped_get_annotations_partial",
            "import functools, inspect\ndef _f(x: 'int'):\n    return x\ndef test_op():\n    fn = functools.partial(inspect.get_annotations, eval_str=True)\n    assert fn(_f)\n",
            "call:reflect.eval",
        ),
        (
            "reflected_getattr_get_type_hints",
            "import typing\ndef _f(x: 'int'):\n    return x\ndef test_op():\n    assert getattr(typing, 'get_type_hints')(_f)\n",
            "call:reflect.eval",
        ),
        (
            "reflected_getattr_get_annotations_eval_str",
            "import inspect\ndef _f(x: 'int'):\n    return x\ndef test_op():\n    assert getattr(inspect, 'get_annotations')(_f, eval_str=True)\n",
            "call:reflect.eval",
        ),
        (
            "reflected_methodcaller_get_annotations_eval_str",
            "import inspect, operator\ndef _f(x: 'int'):\n    return x\ndef test_op():\n    assert operator.methodcaller('get_annotations', _f, eval_str=True)(inspect)\n",
            "call:reflect.eval",
        ),
        (
            "aliased_annotationlib_call_evaluate",
            "import annotationlib\ndef test_op():\n    fn = annotationlib.call_evaluate_function\n    assert fn(lambda fmt: 1, 1) == 1\n",
            "call:reflect.eval",
        ),
        (
            "timeit_timer",
            "import timeit\ndef test_op():\n    assert timeit.Timer('1').timeit(1) >= 0\n",
            "call:reflect.exec",
        ),
        (
            "codeop_compile_command",
            "import codeop\ndef test_op():\n    assert codeop.compile_command('1') is not None\n",
            "call:reflect.exec",
        ),
        (
            "cprofile_profile_instance_run",
            "import cProfile\ndef test_op():\n    p = cProfile.Profile()\n    p.run('1')\n",
            "call:reflect.exec",
        ),
        (
            "cprofile_profile_chained_run",
            "import cProfile\ndef test_op():\n    cProfile.Profile().run('1')\n",
            "call:reflect.exec",
        ),
        (
            "pdb_instance_runeval",
            "import pdb\ndef test_op():\n    pdb.Pdb().runeval('1')\n",
            "call:reflect.exec",
        ),
        (
            "escaped_partial_timeit",
            "import functools, timeit\ndef test_op():\n    assert functools.partial(timeit.timeit, '1', number=1)() >= 0\n",
            "call:reflect.exec",
        ),
        (
            "escaped_map_cprofile_run",
            "import cProfile\ndef test_op():\n    list(map(cProfile.run, ['1']))\n",
            "call:reflect.exec",
        ),
        (
            "escaped_partial_types_function_type",
            "import functools, types\ndef test_op():\n    fn = functools.partial(types.FunctionType)((lambda: 1).__code__, {})\n    assert fn() == 1\n",
            "call:reflect.exec",
        ),
        (
            "escaped_bare_timeit_module",
            "import timeit\ndef _h(m):\n    return m.timeit('1', number=1)\ndef test_op():\n    assert _h(timeit) >= 0\n",
            "call:reflect.exec",
        ),
        (
            "escaped_partial_profile_run",
            "import cProfile, functools\ndef test_op():\n    p = cProfile.Profile()\n    functools.partial(p.run, '1')()\n",
            "call:reflect.exec",
        ),
        (
            "dunder_code_store",
            "def _a():\n    return 1\ndef _b():\n    return 2\ndef test_op():\n    _a.__code__ = _b.__code__\n",
            "call:reflect.exec",
        ),
        (
            "setattr_dunder_code",
            "def _a():\n    return 1\ndef _b():\n    return 2\ndef test_op():\n    setattr(_a, '__code__', _b.__code__)\n",
            "call:reflect.exec",
        ),
        (
            "aliased_setattr_dunder_code",
            "def _a():\n    return 1\ndef _b():\n    return 2\ndef test_op():\n    sa = setattr\n    sa(_a, '__code__', _b.__code__)\n",
            "call:reflect.exec",
        ),
        (
            "dunder_setattr_code",
            "def _a():\n    return 1\ndef _b():\n    return 2\ndef test_op():\n    _a.__setattr__('__code__', _b.__code__)\n",
            "call:reflect.exec",
        ),
    ];
    for &(label, src, expected_tag) in opaque_cases {
        let mut b = InMemoryTree::default();
        b.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        b.insert("tests/test_op.py", src.as_bytes().to_vec());
        let tr = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.12".to_owned(),
            monitoring_backend: "sys.monitoring.PY_START+LOCAL(test)+audit+environ+symbols"
                .to_owned(),
            tests: vec![DynamicTestTrace {
                nodeid: "tests/test_op.py::test_op".to_owned(),
                file_path: "tests/test_op.py".to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec!["tests/test_op.py".to_owned()],
                executed_symbols: vec!["tests/test_op.py::test_op".to_owned()],
                ..DynamicTestTrace::default()
            }],
            ..DynamicTraceFile::default()
        });
        let g = pyrn_core::DependencyGraph::build(&b, Some(&tr), cfg_of(&b));
        let py = &g.py_files["tests/test_op.py"];
        assert!(
            py.symbol_reflect_lines.contains_key("test_op"),
            "{label} must record symbol_reflect_lines for test_op, got {:?}",
            py.symbol_reflect_lines
        );
        assert!(
            matches!(
                &g.test_safety[0],
                CacheSafety::TaintedAlwaysRun { reasons }
                    if reasons.iter().any(|r| r == expected_tag)
            ),
            "{label} must retain {expected_tag}, got {:?}",
            g.test_safety[0]
        );
    }

    let opaque_controls: &[(&str, &str)] = &[
        (
            "re_compile_clean",
            "import re\ndef test_ok():\n    assert re.compile('a').match('a')\n",
        ),
        (
            "isinstance_types_function_type_clean",
            "import types\ndef _f():\n    return 1\ndef test_ok():\n    assert isinstance(_f, types.FunctionType)\n",
        ),
        (
            "unexecuted_eval_branch_under_reflect_lines",
            "def test_ok():\n    if False:\n        eval('1')\n    assert True\n",
        ),
        (
            "inspect_signature_no_eval_str_clean",
            "import inspect\ndef _f(x: 'int'):\n    return x\ndef test_ok():\n    assert inspect.signature(_f) is not None\n",
        ),
        (
            "inspect_get_annotations_no_eval_str_clean",
            "import inspect\ndef _f(x: 'int'):\n    return x\ndef test_ok():\n    assert inspect.get_annotations(_f) is not None\n",
        ),
        (
            "cprofile_profile_enable_disable_clean",
            "import cProfile\ndef _f():\n    return 1\ndef test_ok():\n    p = cProfile.Profile()\n    p.enable()\n    assert _f() == 1\n    p.disable()\n",
        ),
        (
            "dunder_code_load_clean",
            "def _f():\n    return 1\ndef test_ok():\n    assert _f.__code__.co_name == '_f'\n",
        ),
        (
            "unexecuted_get_type_hints_branch_clean",
            "import typing\ndef _f(x: 'int'):\n    return x\ndef test_ok():\n    if False:\n        typing.get_type_hints(_f)\n    assert True\n",
        ),
    ];
    for &(label, src) in opaque_controls {
        let mut b = InMemoryTree::default();
        b.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        b.insert("tests/test_ctrl.py", src.as_bytes().to_vec());
        let tr = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.12".to_owned(),
            monitoring_backend: line_backend.to_owned(),
            tests: vec![DynamicTestTrace {
                nodeid: "tests/test_ctrl.py::test_ok".to_owned(),
                file_path: "tests/test_ctrl.py".to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec!["tests/test_ctrl.py".to_owned()],
                executed_symbols: vec!["tests/test_ctrl.py::test_ok".to_owned()],
                ..DynamicTestTrace::default()
            }],
            ..DynamicTraceFile::default()
        });
        let g = pyrn_core::DependencyGraph::build(&b, Some(&tr), cfg_of(&b));
        assert_eq!(
            g.test_safety[0],
            CacheSafety::DeterministicCacheable,
            "{label} control must remain DeterministicCacheable"
        );
    }
}

#[test]
fn path_aliases_stay_in_their_function_and_preserve_shared_writes() {
    let tree = tree(&[(
        "mod.py",
        r#"
from pathlib import Path

def local():
    candidate = Path("loc")
    return candidate

def other():
    candidate = "text"
    return candidate

if unknown:
    def conditional():
        guarded = Path("loc")
        return guarded

def after_conditional():
    return guarded

def assign_global():
    def inner():
        global shared
        shared = Path("loc")
    inner()

def read_global():
    return shared

def use_nonlocal():
    enclosing = "text"
    def inner():
        nonlocal enclosing
        enclosing = Path("loc")
    inner()
    return enclosing
"#,
    )]);
    let config = pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&tree));
    let graph = pyrn_core::DependencyGraph::build(&tree, None, config);
    let escapes = &graph.py_files["mod.py"].symbol_bare_os_escape;
    for name in ["local", "conditional", "read_global", "use_nonlocal"] {
        assert!(escapes.contains(name), "{name}: {escapes:?}");
    }
    for name in ["other", "after_conditional"] {
        assert!(!escapes.contains(name), "{name}: {escapes:?}");
    }
}

#[test]
fn getattr_request_ctx_requires_verified_getattr_ctx_backend_and_keeps_general_sites_tainted() {
    let mut tree = InMemoryTree::default();
    tree.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    tree.insert(
        "views.py",
        br#"class APIView:
    def get_renderer_context(self):
        """Returns renderer context dict."""
        return {
            'view': self,
            'args': getattr(self, 'args', ()),
            'kwargs': getattr(self, 'kwargs', {}),
            'request': getattr(self, 'request', None),
        }

    def get_exception_handler_context(self):
        return {
            'view': self,
            'args': getattr(self, 'args', ()),
            'kwargs': getattr(self, 'kwargs', {}),
            'request': getattr(self, 'request', None),
        }
"#
        .to_vec(),
    );
    tree.insert(
        "mixed_views.py",
        br#"class MixedView:
    def ctx(self):
        return {'request': getattr(self, 'request', None)}

    def bad(self, client):
        return getattr(client, 'request')('GET', 'https://example.invalid')
"#
        .to_vec(),
    );
    tree.insert(
        "tests/conftest.py",
        br#"import pytest
from views import APIView

@pytest.fixture(scope="module")
def mod_deferred():
    yield APIView()
    _ = 1
"#
        .to_vec(),
    );
    tree.insert(
        "tests/test_views.py",
        br#"from views import APIView
from mixed_views import MixedView

class InlineView:
    def ctx(self):
        return {'request': getattr(self, 'request', None)}

class TestInline:
    def ctx(self):
        return {'request': getattr(self, 'request', None)}

    def test_inline_ctx(self):
        assert self.ctx()['request'] is None

def test_drf_ctx():
    assert APIView().get_renderer_context()['request'] is None

def test_mixed_stays_tainted():
    assert MixedView().ctx()['request'] is None

def test_deferred_teardown_stays_tainted(mod_deferred):
    assert mod_deferred.get_renderer_context()['request'] is None
"#
        .to_vec(),
    );
    let cfg = pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&tree));
    let g_static = pyrn_core::DependencyGraph::build(&tree, None, cfg.clone());

    // Exact `\0gctx:` span encoding collected for workers (no `|attrs` suffix).
    let rl_map = g_static.collect_reflect_symbol_lines();
    assert_eq!(
        rl_map.get("\0gctx:views.py::APIView"),
        Some(&vec![(4, 9), (12, 17)]),
        "expected merged ctx method spans in rl_map: {rl_map:?}"
    );
    assert!(
        rl_map.contains_key("\0gctx:tests/test_views.py::TestInline"),
        "expected test-class ctx span in rl_map: {rl_map:?}"
    );
    // Filenames containing `|` or `::` emit unambiguous `\0gctx:<rel>::<top_sym>` keys.
    let mut special_tree = InMemoryTree::default();
    special_tree.insert(
        "dir::sub/test_|ctx.py",
        b"class PipeView:\n    def ctx(self):\n        return {'request': getattr(self, 'request', None)}\n"
            .to_vec(),
    );
    let g_special = pyrn_core::DependencyGraph::build(&special_tree, None, cfg.clone());
    assert_eq!(
        g_special
            .collect_reflect_symbol_lines()
            .get("\0gctx:dir::sub/test_|ctx.py::PipeView"),
        Some(&vec![(3, 3)])
    );

    let safety_of = |g: &pyrn_core::DependencyGraph, suffix: &str| {
        let i = g
            .tests
            .iter()
            .position(|t| t.nodeid.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing test {suffix}"));
        g.test_safety[i].clone()
    };

    // 1. Untraced static graph keeps `network:getattr.request.ctx` fail-closed tainted.
    for suffix in ["::test_drf_ctx", "::test_inline_ctx"] {
        assert!(
            matches!(
                safety_of(&g_static, suffix),
                CacheSafety::TaintedAlwaysRun { reasons }
                    if reasons.iter().any(|r| r == "network:getattr.request.ctx")
            ),
            "{suffix} must remain tainted without a trace"
        );
    }

    let make_trace = |backend: &str| {
        DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.13".to_owned(),
            monitoring_backend: backend.to_owned(),
            tests: g_static
                .tests
                .iter()
                .map(|tn| DynamicTestTrace {
                    nodeid: tn.nodeid.clone(),
                    file_path: tn.file_path.clone(),
                    outcome: "passed".to_owned(),
                    executed_py_files: vec![tn.file_path.clone(), "views.py".to_owned()],
                    executed_symbols: vec![
                        format!(
                            "{}::{}",
                            tn.file_path,
                            tn.class_name.as_deref().unwrap_or(&tn.symbol_name)
                        ),
                        "views.py::APIView.get_renderer_context".to_owned(),
                    ],
                    ..DynamicTestTrace::default()
                })
                .collect(),
            ..DynamicTraceFile::default()
        })
    };

    // 2. Legacy `+symbols+reflect_lines` trace (without `+getattr_ctx`) stays fail-closed.
    let tr_legacy = make_trace("pyrn-worker.sys.monitoring+audit+environ+symbols+reflect_lines");
    let g_legacy = pyrn_core::DependencyGraph::build(&tree, Some(&tr_legacy), cfg.clone());
    for suffix in ["::test_drf_ctx", "::test_inline_ctx"] {
        assert!(
            matches!(
                safety_of(&g_legacy, suffix),
                CacheSafety::TaintedAlwaysRun { reasons }
                    if reasons.iter().any(|r| r == "network:getattr.request.ctx")
            ),
            "{suffix} must remain tainted on legacy +reflect_lines trace without +getattr_ctx"
        );
    }

    // 3. Verified `+getattr_ctx` clears pure ctx methods, while mixed, deferred-teardown, and
    //    runtime-tainted tests stay fail-closed.
    let tr_gctx =
        make_trace("pyrn-worker.sys.monitoring+audit+environ+symbols+reflect_lines+getattr_ctx");
    let g_gctx = pyrn_core::DependencyGraph::build(&tree, Some(&tr_gctx), cfg.clone());
    assert_eq!(
        safety_of(&g_gctx, "::test_drf_ctx"),
        CacheSafety::DeterministicCacheable
    );
    assert_eq!(
        safety_of(&g_gctx, "::test_inline_ctx"),
        CacheSafety::DeterministicCacheable
    );
    assert!(matches!(
        safety_of(&g_gctx, "::test_mixed_stays_tainted"),
        CacheSafety::TaintedAlwaysRun { reasons }
            if reasons.iter().any(|r| r == "network:getattr.request")
    ));
    assert!(matches!(
        safety_of(&g_gctx, "::test_deferred_teardown_stays_tainted"),
        CacheSafety::TaintedAlwaysRun { reasons }
            if reasons.iter().any(|r| r == "network:getattr.request.ctx")
    ));

    // 4. Disqualified method shapes emit non-clearable `network:getattr.request` (not `.ctx`).
    let disqualified: &[(&str, &str)] = &[
        (
            "two_arg",
            "class C:\n    def ctx(self):\n        return {'request': getattr(self, 'request')}\n",
        ),
        (
            "http_module",
            "import requests\nclass C:\n    def ctx(self):\n        return {'request': getattr(requests, 'request', None)}\n",
        ),
        (
            "duplicate_key",
            "class C:\n    def ctx(self):\n        return {'request': getattr(self, 'request', None), 'request': None}\n",
        ),
        (
            "dict_unpack",
            "class C:\n    def ctx(self):\n        return {'request': getattr(self, 'request', None), **{}}\n",
        ),
        (
            "aux_call",
            "class C:\n    def ctx(self):\n        return {'request': getattr(self, 'request', None), 'x': helper()}\n",
        ),
        (
            "try_except",
            "class C:\n    def ctx(self):\n        try:\n            return {'request': getattr(self, 'request', None)}\n        except Exception:\n            return {'request': None}\n",
        ),
        (
            "async_method",
            "class C:\n    async def ctx(self):\n        return {'request': getattr(self, 'request', None)}\n",
        ),
        (
            "decorated_method",
            "class C:\n    @property\n    def ctx(self):\n        return {'request': getattr(self, 'request', None)}\n",
        ),
        (
            "builtins_alias",
            "import builtins as b\nclass C:\n    def ctx(self):\n        return {'request': b.getattr(self, 'request', None)}\n",
        ),
        (
            "extra_param",
            "class C:\n    def ctx(self, other):\n        return {'request': getattr(self, 'request', None)}\n",
        ),
        (
            "nested_in_fn",
            "def test_case():\n    class C:\n        def ctx(self):\n            return {'request': getattr(self, 'request', None)}\n    assert C()\n",
        ),
        (
            "walrus",
            "class C:\n    def ctx(self):\n        return {'request': (r := getattr(self, 'request', None))}\n",
        ),
        (
            "mutable_default",
            "class C:\n    def ctx(self):\n        return {'request': getattr(self, 'request', {})}\n",
        ),
        (
            "shadowed_getattr",
            "getattr = lambda o, k, d=None: d\nclass C:\n    def ctx(self):\n        return {'request': getattr(self, 'request', None)}\n",
        ),
        (
            "aux_http_verb",
            "class C:\n    def ctx(self):\n        return {'g': getattr(self, 'get', None), 'request': getattr(self, 'request', None)}\n",
        ),
    ];
    for &(label, src) in disqualified {
        let mut t = InMemoryTree::default();
        t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        let body = if src.contains("def test_case") {
            src.to_owned()
        } else {
            format!("{src}def test_case():\n    assert C\n")
        };
        t.insert("tests/test_d.py", body.into_bytes());
        let c = pyrn_core::GraphConfig::from_project(pyrn_core::PyrnConfig::from_tree(&t));
        let tr = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
            schema_version: 2,
            python_version: "3.13".to_owned(),
            monitoring_backend:
                "pyrn-worker.sys.monitoring+audit+environ+symbols+reflect_lines+getattr_ctx"
                    .to_owned(),
            tests: vec![DynamicTestTrace {
                nodeid: "tests/test_d.py::test_case".to_owned(),
                file_path: "tests/test_d.py".to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec!["tests/test_d.py".to_owned()],
                executed_symbols: vec!["tests/test_d.py::test_case".to_owned()],
                ..DynamicTestTrace::default()
            }],
            ..DynamicTraceFile::default()
        });
        let g = pyrn_core::DependencyGraph::build(&t, Some(&tr), c);
        assert!(
            matches!(
                &g.test_safety[0],
                CacheSafety::TaintedAlwaysRun { reasons }
                    if reasons
                        .iter()
                        .any(|r| r == "network:getattr.request" || r == "network:requests.request")
            ),
            "{label} must retain non-clearable network taint, got {:?}",
            g.test_safety[0]
        );
        assert!(
            g.py_files["tests/test_d.py"]
                .symbol_getattr_ctx_lines
                .is_empty(),
            "{label} must not emit symbol_getattr_ctx_lines"
        );
    }

    // 5. Mixing a legacy trace record with a `+getattr_ctx` record downgrades monotonically.
    let mut mixed = tr_gctx;
    mixed.merge(DynamicTraceFile {
        schema_version: 2,
        python_version: "3.13".to_owned(),
        monitoring_backend: "pyrn-worker.sys.monitoring+audit+environ+symbols+reflect_lines"
            .to_owned(),
        tests: vec![DynamicTestTrace {
            nodeid: "tests/test_views.py::test_drf_ctx".to_owned(),
            file_path: "tests/test_views.py".to_owned(),
            outcome: "passed".to_owned(),
            ..DynamicTestTrace::default()
        }],
        ..DynamicTraceFile::default()
    });
    assert!(!mixed.has_verified_getattr_ctx_base_trace("tests/test_views.py::test_drf_ctx"));
    assert!(!mixed.is_all_getattr_ctx_backend_verified());
}
