//! Exercise input observation in AST child positions, independently of statement spelling.
use pyrn_core::{
    CacheSafety, ConfidenceTier, DependencyGraph, GraphConfig, InMemoryTree, PlanOptions,
    PyrnConfig, parse_python_file, plan_python_tests,
};
use std::collections::BTreeMap;

#[test]
fn namespace_and_environment_reads_are_seen_in_expression_positions() {
    let observation = "globals()[os.environ['CHOICE']]";
    for template in [
        "result = OBS\n",
        "def value(arg=OBS):\n    return arg\n",
        "async def value(arg=OBS):\n    return arg\n",
        "def value(arg: OBS, /, *, other: OBS = None, **kw: OBS) -> OBS:\n    return arg\n",
        "def value(*args: OBS):\n    return args\n",
        "def value[T: OBS]():\n    pass\n",
        "class Value[T: OBS]:\n    pass\n",
        "type Value[T: OBS] = T\n",
        "@OBS\ndef value():\n    pass\n",
        "@OBS\nclass Value:\n    pass\n",
        "class Value(OBS):\n    pass\n",
        "class Value(metaclass=OBS):\n    pass\n",
        "class Value(**OBS):\n    pass\n",
        "def value():\n    class Nested(metaclass=OBS):\n        pass\n",
        "def value():\n    def nested[T: OBS]():\n        pass\n",
        "def value():\n    type Nested[T: OBS] = T\n",
        "def value():\n    return OBS\n",
        "def value():\n    box[OBS] = 1\n",
        "def value():\n    box[OBS] += 1\n",
        "def value():\n    box[OBS]: int = 1\n",
        "def value():\n    result: OBS\n",
        "def value():\n    del box[OBS]\n",
        "def value():\n    for box[OBS] in [1]:\n        pass\n",
        "async def value():\n    async for box[OBS] in stream:\n        pass\n",
        "def value():\n    for item in OBS:\n        pass\n",
        "def value():\n    while OBS:\n        break\n",
        "def value():\n    if OBS:\n        pass\n",
        "def value():\n    with OBS:\n        pass\n",
        "def value():\n    with manager() as box[OBS]:\n        pass\n",
        "async def value():\n    async with manager() as box[OBS]:\n        pass\n",
        "def value():\n    try:\n        raise ValueError()\n    except OBS:\n        pass\n",
        "def value():\n    try:\n        raise ValueError()\n    except* OBS:\n        pass\n",
        "def value():\n    raise OBS\n",
        "def value():\n    raise ValueError() from OBS\n",
        "def value():\n    assert OBS\n",
        "def value():\n    assert False, OBS\n",
        "def value():\n    match item:\n        case _ if OBS:\n            pass\n",
        "result = lambda arg=OBS: arg\n",
        "result = lambda: OBS\n",
        "result = [OBS for item in [1]]\n",
        "result = [item for item in OBS]\n",
        "result = [item for item in [1] if OBS]\n",
        "result = [1 for box[OBS] in [1]]\n",
        "result = {OBS for item in [1]}\n",
        "result = {OBS: item for item in [1]}\n",
        "result = {item: OBS for item in [1]}\n",
        "result = (OBS for item in [1])\n",
        "async def value():\n    return await OBS\n",
        "def value():\n    yield OBS\n",
        "def value():\n    yield from OBS\n",
        "result = f\"{OBS}\"\n",
        "result = f\"{1:{OBS}}\"\n",
        "result = (selected := OBS)\n",
        "result = {OBS: 1}\n",
        "result = {**OBS}\n",
        "result = [*OBS]\n",
        "result = (OBS, 1)\n",
        "result = {OBS, 1}\n",
        "result = OBS()\n",
        "result = consume(OBS)\n",
        "result = consume(arg=OBS)\n",
        "result = consume(**OBS)\n",
        "result = (OBS).attribute\n",
        "result = (OBS)[0]\n",
        "result = sequence[OBS:OBS:OBS]\n",
        "result = 1 and OBS\n",
        "result = OBS if flag else 1\n",
        "result = not OBS\n",
        "result = 1 + OBS\n",
        "result = 1 == OBS\n",
    ] {
        let source = format!("import os\n{}", template.replace("OBS", observation));
        let parsed = parse_python_file("mod.py", source.as_bytes(), "raw", &PyrnConfig::default());
        assert!(!parsed.parse_fallback, "invalid fixture: {template}");
        assert!(
            parsed.uses_unresolved_namespace,
            "missed namespace: {template}"
        );
        assert!(
            parsed.env_vars_read.iter().any(|key| key == "CHOICE"),
            "missed environment input: {template}"
        );
    }
}

#[test]
fn metaclass_keyword_inputs_invalidate_cache_or_disable_reuse() {
    for nested in [false, true] {
        for reflective in [false, true] {
            let expression = if reflective {
                "globals()[os.environ['META_KIND']]"
            } else {
                "(A if os.environ['META_KIND'] == 'A' else B)"
            };
            let body = if nested {
                format!(
                    "def value():\n    class C(metaclass={expression}):\n        pass\n    return C.VALUE\n"
                )
            } else {
                format!(
                    "class C(metaclass={expression}):\n    pass\ndef value():\n    return C.VALUE\n"
                )
            };
            let mut tree = InMemoryTree::default();
            tree.insert("mod.py", format!("import os\nclass A(type):\n    VALUE = 1\nclass B(type):\n    VALUE = 2\n{body}").into_bytes());
            tree.insert(
                "tests/test_mod.py",
                b"from mod import value\ndef test_value():\n    assert value() == 1\n".to_vec(),
            );
            let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
            let before = graph.compute_all_cache_keys(
                &BTreeMap::from([("META_KIND".to_owned(), "A".to_owned())]),
                ConfidenceTier::StrictImpacted,
            );
            let after = graph.compute_all_cache_keys(
                &BTreeMap::from([("META_KIND".to_owned(), "B".to_owned())]),
                ConfidenceTier::StrictImpacted,
            );
            assert!(
                graph.py_files["mod.py"]
                    .env_vars_read
                    .iter()
                    .any(|key| key == "META_KIND")
            );
            if reflective {
                assert!(after[0].safety.is_tainted());
            } else {
                assert!(matches!(
                    after[0].safety,
                    CacheSafety::EnvDependentCacheable { .. }
                ));
                assert_ne!(before[0].cache_key, after[0].cache_key);
            }
        }
    }
}

#[test]
fn match_pattern_references_propagate_to_imported_constants() {
    for (subject, pattern) in [
        ("1", "Constants.VALUE"),
        ("[1, 2]", "[Constants.VALUE, *rest]"),
        ("{1: 2}", "{Constants.VALUE: result}"),
        ("1", "Constants.VALUE | Constants.OTHER"),
        ("1", "Constants.VALUE as matched"),
    ] {
        let mut base = InMemoryTree::default();
        base.insert("mod.py", format!("from payload import Constants\ndef value():\n    match {subject}:\n        case {pattern}:\n            return 1\n    return 0\n").into_bytes());
        base.insert(
            "payload.py",
            b"class Constants:\n    VALUE = 1\n    OTHER = 3\n".to_vec(),
        );
        base.insert(
            "tests/test_mod.py",
            b"from mod import value\ndef test_value():\n    assert value() == 1\n".to_vec(),
        );
        let mut candidate = base.clone();
        candidate.insert(
            "payload.py",
            b"class Constants:\n    VALUE = 9\n    OTHER = 3\n".to_vec(),
        );
        let before = plan_python_tests(Some(&base), &base, None, &PlanOptions::default());
        let after = plan_python_tests(Some(&base), &candidate, None, &PlanOptions::default());
        assert_eq!(after.selected_files, ["tests/test_mod.py"], "{pattern}");
        assert_ne!(
            before.cache_keys[0].cache_key, after.cache_keys[0].cache_key,
            "{pattern}"
        );
    }
}

#[test]
fn pattern_class_expressions_and_binding_names_are_observed() {
    for pattern in [
        "registry.__dict__",
        "{registry.__dict__: item}",
        "registry.__globals__(item, key=other)",
    ] {
        let source = format!(
            "def value(item):\n    match item:\n        case {pattern}:\n            return 1\n"
        );
        let parsed = parse_python_file("mod.py", source.as_bytes(), "raw", &PyrnConfig::default());
        assert!(!parsed.parse_fallback, "{pattern}");
        assert!(parsed.uses_unresolved_namespace, "{pattern}");
        assert!(
            parsed.symbols["value"]
                .referenced_names
                .contains("registry")
        );
    }
    for declaration in [
        "def value(*globals):\n    return globals()['helper']()\n",
        "def value(**globals):\n    return globals()['helper']()\n",
        "def value[globals]():\n    return globals()['helper']()\n",
        "def value():\n    match []:\n        case [*globals]:\n            return globals()['helper']()\n",
        "def value():\n    match {}:\n        case {**globals}:\n            return globals()['helper']()\n",
        "def value():\n    try:\n        pass\n    except Exception as globals:\n        return globals()['helper']()\n",
    ] {
        let source = format!("def helper():\n    return 1\n{declaration}");
        let parsed = parse_python_file("mod.py", source.as_bytes(), "raw", &PyrnConfig::default());
        assert!(!parsed.parse_fallback, "{declaration}");
        assert!(parsed.uses_unresolved_namespace, "{declaration}");
    }
}
