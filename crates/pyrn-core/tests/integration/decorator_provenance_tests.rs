//! Import-time decorator effects must participate in selection and cache identity.

use std::collections::BTreeMap;

use pyrn_core::{
    ConfidenceTier, DependencyGraph, GraphConfig, InMemoryTree, PlanOptions, plan_python_tests,
};

fn tree(source: &str) -> InMemoryTree {
    let mut tree = InMemoryTree::default();
    tree.insert("mod.py", source.as_bytes().to_vec());
    tree.insert(
        "tests/test_mod.py",
        b"from mod import value\ndef test_value():\n assert value() == 1\n".to_vec(),
    );
    tree
}

fn assert_invalidated(label: &str, before: &str, after: &str) {
    let before = tree(before);
    let after = tree(after);
    let plan = plan_python_tests(Some(&before), &after, None, &PlanOptions::default());
    assert!(
        plan.selected_files.iter().any(|p| p == "tests/test_mod.py"),
        "{label}: missed import-time effect: {plan:?}"
    );
    let g1 = DependencyGraph::build(&before, None, GraphConfig::default());
    let g2 = DependencyGraph::build(&after, None, GraphConfig::default());
    for tier in [
        ConfidenceTier::StrictImpacted,
        ConfidenceTier::TransitiveImpacted,
        ConfidenceTier::FullVerified,
    ] {
        let k1 = g1.compute_all_cache_keys(&BTreeMap::new(), tier);
        let k2 = g2.compute_all_cache_keys(&BTreeMap::new(), tier);
        assert_eq!(k1.len(), 1);
        assert_eq!(k2.len(), 1);
        assert_ne!(k1[0].cache_key, k2[0].cache_key, "{label}: {tier:?}");
    }
}

#[test]
fn custom_shadowed_rebound_and_wildcard_decorators_keep_import_effects() {
    for prefix in [
        "",
        "from functools import cache\n",
        "import functools as cache\n",
    ] {
        let source = format!(
            "{prefix}values=[]\ndef cache(fn):\n values.append(fn())\n return fn\n@cache\ndef hidden():\n return 1\ndef value():\n return values[0]\n"
        );
        assert_invalidated(prefix, &source, &source.replace("return 1", "return 2"));
    }
    for (prefix, decorator) in [
        (
            "from functools import cache\nif True:\n cache = custom\n",
            "cache",
        ),
        ("import functools as ft\nft.cache = custom\n", "ft.cache"),
        (
            "import functools as ft\nif True:\n ft.cache = custom\n",
            "ft.cache",
        ),
        (
            "from functools import cache\nfrom other import *\n",
            "cache",
        ),
    ] {
        let source = format!(
            "values=[]\ndef custom(fn):\n values.append(fn())\n return fn\n{prefix}@{decorator}\ndef hidden():\n return 1\ndef value():\n return values[0]\n"
        );
        assert_invalidated(prefix, &source, &source.replace("return 1", "return 2"));
    }
}

#[test]
fn decorator_arguments_include_calls_unpacking_and_imported_helpers() {
    for (args, result) in [
        ("maxsize=record(1)", "x"),
        ("record(1)", "x"),
        ("*record(1)", "(x,)"),
        ("**record(1)", "{'maxsize': x}"),
    ] {
        let source = format!(
            "import functools\nvalues=[]\ndef record(x):\n values.append(x)\n return {result}\n@functools.lru_cache({args})\ndef hidden():\n return 0\ndef value():\n return values[0]\n"
        );
        assert_invalidated(args, &source, &source.replace("record(1)", "record(2)"));
    }
    // Changing a helper body must propagate through the unchanged decorator expression.
    let source = "from functools import lru_cache as memo\nvalues=[]\ndef record():\n values.append(1)\n return 8\n@memo(maxsize=record())\ndef hidden():\n return 0\ndef value():\n return values[0]\n";
    assert_invalidated(
        "helper body",
        source,
        &source.replace("append(1)", "append(2)"),
    );

    let mut before = tree(
        "from functools import lru_cache\nfrom helper import record, values\n@lru_cache(maxsize=record())\ndef hidden():\n return 0\ndef value():\n return values[0]\n",
    );
    before.insert(
        "helper.py",
        b"values=[]\ndef record():\n values.append(1)\n return 8\n".to_vec(),
    );
    let mut after = before.clone();
    after.insert(
        "helper.py",
        b"values=[]\ndef record():\n values.append(2)\n return 8\n".to_vec(),
    );
    let plan = plan_python_tests(Some(&before), &after, None, &PlanOptions::default());
    assert!(
        plan.selected_files
            .contains(&"tests/test_mod.py".to_owned())
    );
    let g1 = DependencyGraph::build(&before, None, GraphConfig::default());
    let g2 = DependencyGraph::build(&after, None, GraphConfig::default());
    assert_ne!(
        g1.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)[0].cache_key,
        g2.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)[0].cache_key,
    );
}

#[test]
fn invalid_factory_forms_cannot_hide_import_errors() {
    let source = "from functools import lru_cache\n@lru_cache(maxsize=8)\ndef hidden():\n return 0\ndef value():\n return 1\n";
    for bad in [
        "maxsize='bad'",
        "unknown=8",
        "8, maxsize=8",
        "8, False, 1",
        "typed=record()",
        "maxsize=9223372036854775808",
        "maxsize=+9223372036854775808",
    ] {
        assert_invalidated(bad, source, &source.replace("maxsize=8", bad));
    }
    let source =
        "from functools import cache\n@cache\ndef hidden():\n return 0\ndef value():\n return 1\n";
    assert_invalidated(
        "cache factory is invalid",
        source,
        &source.replace("@cache", "@cache()"),
    );
}

#[test]
fn methods_async_functions_and_property_like_receivers_keep_effects() {
    for (definition, invocation) in [
        (
            "@cache\nasync def hidden():\n return 1\n",
            "asyncio.run(values[0]())",
        ),
        (
            "class Hidden:\n @cache\n def hidden():\n  return 1\n",
            "values[0]()",
        ),
        (
            "class Hidden:\n @cache\n async def hidden():\n  return 1\n",
            "asyncio.run(values[0]())",
        ),
        (
            "class Hidden:\n @property\n def hidden(self):\n  return 1\n",
            "values[0](None)",
        ),
        (
            "class Hidden:\n @receiver.setter\n def hidden():\n  return 1\n",
            "values[0]()",
        ),
    ] {
        let source = format!(
            "import asyncio\nvalues=[]\ndef cache(fn):\n values.append(fn)\n return fn\nproperty=cache\nclass Receiver:\n def setter(self, fn):\n  return cache(fn)\nreceiver=Receiver()\n{definition}def value():\n return {invocation}\n"
        );
        assert_invalidated(definition, &source, &source.replace("return 1", "return 2"));
    }
}

#[test]
fn class_decorators_shadowed_bases_and_base_subscriptions_are_conservative() {
    for source in [
        "values=[]\ndef dataclass(cls):\n values.append(cls.answer)\n return cls\n@dataclass\nclass Hidden:\n answer=1\ndef value():\n return values[0]\n",
        "import dataclasses\nvalues=[]\ndef record(n):\n values.append(n)\n return True\n@dataclasses.dataclass(frozen=record(1))\nclass Hidden:\n pass\ndef value():\n return values[0]\n",
        "values=[]\nclass Exception:\n def __init_subclass__(cls):\n  values.append(cls.answer)\nclass Hidden(Exception):\n answer=1\ndef value():\n return values[0]\n",
        "from typing import Generic, TypeVar\nT=TypeVar('T')\nvalues=[]\ndef record(n):\n values.append(n)\n return T\nclass Hidden(Generic[record(1)]):\n pass\ndef value():\n return values[0]\n",
    ] {
        let after = source
            .replace("answer=1", "answer=2")
            .replace("record(1)", "record(2)");
        assert_invalidated(source, source, &after);
    }
}

#[test]
fn proven_function_decorators_preserve_symbol_precision() {
    for (import, decorator) in [
        ("from functools import cache", "cache"),
        ("import functools as ft", "ft.cache"),
        (
            "from functools import lru_cache as memo",
            "memo(maxsize=8, typed=True)",
        ),
        ("import functools as ft", "ft.lru_cache(None, False)"),
        ("import functools", "functools.lru_cache(maxsize=-1)"),
        ("from contextlib import contextmanager as cm", "cm"),
        ("from typing import final as stable", "stable"),
    ] {
        let source =
            format!("{import}\n@{decorator}\ndef hidden():\n return 1\ndef value():\n return 1\n");
        let before = tree(&source);
        let after = tree(&source.replacen("return 1", "return 2", 1));
        let plan = plan_python_tests(Some(&before), &after, None, &PlanOptions::default());
        assert!(plan.selected_files.is_empty(), "{decorator}: {plan:?}");
        let g1 = DependencyGraph::build(&before, None, GraphConfig::default());
        let g2 = DependencyGraph::build(&after, None, GraphConfig::default());
        assert_eq!(
            g1.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)[0]
                .cache_key,
            g2.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)[0]
                .cache_key,
            "{decorator} should retain symbol-level precision",
        );
        let inserted = tree(&format!("def unrelated():\n return 9\n{source}"));
        let insertion = plan_python_tests(Some(&before), &inserted, None, &PlanOptions::default());
        assert!(
            insertion.selected_files.is_empty(),
            "{decorator}: {insertion:?}"
        );
        assert_eq!(
            g1.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)[0]
                .cache_key,
            insertion.cache_keys[0].cache_key,
            "{decorator}: an unrelated definition must not affect import-order proof",
        );
    }
}

#[test]
fn decorator_imports_must_execute_before_the_decorated_definition() {
    for (import, decorator) in [
        ("from functools import cache as memo", "memo"),
        ("import functools as ft", "ft.cache"),
        ("from functools import lru_cache as memo", "memo(maxsize=8)"),
        ("import functools as ft", "ft.lru_cache(maxsize=8)"),
        ("from contextlib import contextmanager as cm", "cm"),
    ] {
        for definition in [
            format!("@{decorator}\ndef hidden():\n return 0\n"),
            format!("@{decorator}\nasync def hidden():\n return 0\n"),
            format!("class Hidden:\n @classmethod\n @{decorator}\n def hidden(cls):\n  return 0\n"),
        ] {
            let before = format!("{import}\n{definition}def value():\n return 1\n");
            let after = format!("{definition}{import}\ndef value():\n return 1\n");
            assert_invalidated(&format!("late import: {definition}"), &before, &after);
        }
    }
}

#[test]
fn preamble_helpers_preserve_execution_order_without_hashing_source_positions() {
    let source = "def helper():\n return 1\nvalues = [helper()]\ndef value():\n return values[0]\n";
    let moved = "values = [helper()]\ndef helper():\n return 1\ndef value():\n return values[0]\n";
    assert_invalidated("late eager helper binding", source, moved);
    let rebound = "def helper():\n return 2\ndef helper():\n return 1\nvalues = [helper()]\ndef value():\n return values[0]\n";
    let reordered = "def helper():\n return 1\ndef helper():\n return 2\nvalues = [helper()]\ndef value():\n return values[0]\n";
    assert_invalidated("all eager helper bindings retain order", rebound, reordered);

    let before = plan_python_tests(None, &tree(source), None, &PlanOptions::default());
    let formatted = tree(&format!(
        "# unrelated formatting\n\ndef unrelated():\n return 9\n{source}"
    ));
    let after = plan_python_tests(
        Some(&tree(source)),
        &formatted,
        None,
        &PlanOptions::default(),
    );
    assert!(after.selected_files.is_empty());
    assert_eq!(
        before.cache_keys[0].cache_key,
        after.cache_keys[0].cache_key
    );
}

#[test]
fn repository_modules_cannot_inherit_stdlib_decorator_purity() {
    let mut missed = Vec::new();
    for (module, decorator) in [
        ("typing_extensions", "final"),
        ("functools", "cache"),
        ("contextlib", "contextmanager"),
    ] {
        let source = format!(
            "from {module} import {decorator}, values\n@{decorator}\ndef hidden():\n return 1\ndef value():\n return values[0]\n"
        );
        for path in [
            format!("{module}.py"),
            format!("{module}/__init__.py"),
            format!("src/{module}.py"),
            format!("tests/{module}.py"),
        ] {
            let mut before = tree(&source);
            if path.starts_with("src/") {
                before.insert(".pyrn.toml", b"source_roots = ['src']\n".to_vec());
            }
            before.insert(
                path.clone(),
                format!("values=[]\ndef {decorator}(fn):\n values.append(fn())\n return fn\n")
                    .into_bytes(),
            );
            let mut after = before.clone();
            after.insert(
                "mod.py",
                source.replacen("return 1", "return 2", 1).into_bytes(),
            );
            let old = plan_python_tests(Some(&before), &before, None, &PlanOptions::default());
            let new = plan_python_tests(Some(&before), &after, None, &PlanOptions::default());
            if new.selected_files.is_empty()
                || old.cache_keys[0].cache_key == new.cache_keys[0].cache_key
            {
                missed.push(format!(
                    "{path}: selected={:?}, same_key={}",
                    new.selected_files,
                    old.cache_keys[0].cache_key == new.cache_keys[0].cache_key
                ));
            }
        }
    }
    assert!(
        missed.is_empty(),
        "repository decorator origin was trusted: {missed:?}"
    );
}
