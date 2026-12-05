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
        "import payload\n    return getattr(payload, 'helper')()",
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
fn unknown_reflection_stays_selected_for_untraced_and_deleted_targets() {
    let base = tree(&[
        (".pyrn.toml", "unknown_path_policy = 'mapped_only'\n"),
        (
            "mod.py",
            "def value():\n    namespace = globals()\n    return namespace['helper']()\n",
        ),
        ("untraced.py", "def helper():\n    return 1\n"),
    ]);
    for deleted in [false, true] {
        let mut candidate = base.clone();
        if deleted {
            candidate.remove("untraced.py");
        } else {
            candidate.insert(
                "untraced.py",
                b"# changed untraced source\ndef helper():\n    return 1\n".to_vec(),
            );
        }
        let after = plan(&base, &candidate, ConfidenceTier::StrictImpacted, None);
        assert_eq!(after.selected_files, [TEST]);
        assert!(
            matches!(&after.cache_keys[0].safety, CacheSafety::TaintedAlwaysRun { reasons } if reasons.iter().any(|r| r == "unresolved_namespace:mod.py"))
        );
        assert!(after.impact.impacted[0].has_tainted_tests);
    }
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
            "def value():\n    namespace = globals()\n    return namespace['helper']()\n",
        ),
        ("docs/guide.md", "v1\n"),
        ("other.py", "def helper():\n    return 1\n"),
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
        after.cache_keys[0].safety.is_tainted(),
        "unresolved-namespace consumer must remain tainted against passing cache reuse"
    );

    candidate.insert(
        "other.py",
        b"# comment change\ndef helper():\n    return 1\n".to_vec(),
    );
    let mixed = plan(&base, &candidate, ConfidenceTier::StrictImpacted, None);
    assert_eq!(mixed.selected_files, [TEST]);
}
