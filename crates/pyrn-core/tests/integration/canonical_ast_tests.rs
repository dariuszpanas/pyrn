use std::collections::{BTreeMap, BTreeSet};

use pyrn_core::{
    ChangedSymbols, ConfidenceTier, DOMAIN_RAW_BLOB, DependencyGraph, GraphConfig, InMemoryTree,
    PlanOptions, PyrnConfig, blake3_domain_hex, diff_python_symbols, parse_python_file,
    plan_python_tests,
};

fn parse(source: &str) -> pyrn_core::ParsedPyFile {
    let raw = blake3_domain_hex(DOMAIN_RAW_BLOB, source.as_bytes());
    let parsed = parse_python_file("mod.py", source.as_bytes(), &raw, &PyrnConfig::default());
    assert!(!parsed.parse_fallback, "fixture must parse: {source}");
    parsed
}

fn tree(source: &str, test: &str) -> InMemoryTree {
    let mut tree = InMemoryTree::default();
    tree.insert("mod.py", source.as_bytes().to_vec());
    tree.insert("tests/test_mod.py", test.as_bytes().to_vec());
    tree
}

fn assert_selected_and_invalidated(before: &str, after: &str, test: &str) {
    let base = tree(before, test);
    let candidate = tree(after, test);
    let plan = plan_python_tests(Some(&base), &candidate, None, &PlanOptions::default());
    assert_eq!(
        plan.selected_files,
        ["tests/test_mod.py"],
        "{before} -> {after}"
    );
    let g1 = DependencyGraph::build(&base, None, GraphConfig::default());
    let g2 = DependencyGraph::build(&candidate, None, GraphConfig::default());
    for tier in [
        ConfidenceTier::StrictImpacted,
        ConfidenceTier::TransitiveImpacted,
        ConfidenceTier::FullVerified,
    ] {
        let k1 = g1.compute_all_cache_keys(&BTreeMap::new(), tier);
        let k2 = g2.compute_all_cache_keys(&BTreeMap::new(), tier);
        assert_eq!(k1.len(), 1);
        assert_eq!(k2.len(), 1);
        assert_ne!(
            k1[0].cache_key, k2[0].cache_key,
            "{tier:?}: {before} -> {after}"
        );
    }
}

#[test]
fn reported_semantic_collisions_select_tests_and_invalidate_all_tiers() {
    let cases = [
        (
            "def value():\n return f'{\"hi\"!s}'\n",
            "def value():\n return f'{\"hi\"!r}'\n",
            "from mod import value\ndef test_value():\n assert value() == 'hi'\n",
        ),
        (
            "def value():\n return {'a': {'b': 1}, 'c': 2}\n",
            "def value():\n return {'a': {'b': 1, 'c': 2}}\n",
            "from mod import value\ndef test_value():\n assert 'c' in value()\n",
        ),
        (
            "def value[T: int]():\n return value.__type_params__[0].__bound__\n",
            "def value[T: str]():\n return value.__type_params__[0].__bound__\n",
            "from mod import value\ndef test_value():\n assert value() is int\n",
        ),
        (
            "x: int = 1\ndef value():\n return __annotations__\n",
            "(x): int = 1\ndef value():\n return __annotations__\n",
            "from mod import value\ndef test_value():\n assert value() == {'x': int}\n",
        ),
        (
            "import os as json, sys\ndef value():\n return sys.__name__\n",
            "import os, json as sys\ndef value():\n return sys.__name__\n",
            "from mod import value\ndef test_value():\n assert value() == 'sys'\n",
        ),
    ];
    for (before, after, test) in cases {
        assert_selected_and_invalidated(before, after, test);
    }
}

#[test]
fn semantic_field_and_container_boundary_matrix_changes_ast_digests() {
    // These compare observable Python constructs, not the encoder's byte layout.
    let cases = [
        ("x = f'{value!s}'", "x = f'{value!a}'"),
        ("x = f'{value}'", "x = f'{value!r}'"),
        ("x = f'{value:03}'", "x = f'{value:04}'"),
        ("def f[T](): pass", "def f[U](): pass"),
        ("async def f[T: int](): pass", "async def f[T: str](): pass"),
        ("class C[T: int]: pass", "class C[T: str]: pass"),
        ("type A[T: int] = T", "type A[T: str] = T"),
        ("type A[*T] = tuple[T]", "type A[**T] = tuple[T]"),
        ("x = {'a': {'b': 1}, 'c': 2}", "x = {'a': {'b': 1, 'c': 2}}"),
        ("x = {**a, 'b': c}", "x = {'b': a, **c}"),
        ("x = a and (b or c) and d", "x = a and (b or c and d)"),
        (
            "x = [a for a in b if c for d in e if f]",
            "x = [a for a in b for d in e if c if f]",
        ),
        ("x = {a for a in b}", "x = {a for a in c}"),
        ("x = {a: b for a in c}", "x = {b: a for a in c}"),
        ("x = (a for a in b)", "x = (a for a in b if c)"),
        (
            "async def f():\n return [a async for a in b]",
            "async def f():\n return [a for a in b]",
        ),
        ("x = a < b <= c", "x = a <= b < c"),
        ("x = f(a, *b, c=d)", "x = f(a, *b, d=c)"),
        (
            "def f(a, /, b=1, *, c=2): pass",
            "def f(a, b=1, /, *, c=2): pass",
        ),
        (
            "def f(*a: int, **b: str): pass",
            "def f(*a: str, **b: int): pass",
        ),
        ("def f() -> int: pass", "def f() -> str: pass"),
        ("@a\n@b\ndef f(): pass", "@b\n@a\ndef f(): pass"),
        (
            "class C(a, b, metaclass=c): pass",
            "class C(a, b, metaclass=d): pass",
        ),
        ("a = b = c", "a = b"),
        ("a += b", "a -= b"),
        ("del a, b", "del a"),
        ("x: int = 1", "(x): int = 1"),
        ("for x in y:\n a()\nelse:\n b()", "for x in y:\n a()\n b()"),
        ("while x:\n a()\nelse:\n b()", "while x:\n a()\n b()"),
        ("if x:\n a()\nelse:\n b()", "if x:\n a()\n b()"),
        ("with a as b, c as d: pass", "with a as c, b as d: pass"),
        (
            "async def f():\n async with a as b: pass",
            "async def f():\n async with a as c: pass",
        ),
        (
            "try:\n a()\nexcept E as e:\n b()",
            "try:\n a()\nexcept E:\n b()",
        ),
        (
            "try:\n a()\nexcept* E as e:\n b()",
            "try:\n a()\nexcept* F as e:\n b()",
        ),
        (
            "try:\n a()\nexcept E: pass\nelse: b()",
            "try:\n a()\nexcept E: pass\nfinally: b()",
        ),
        ("raise E from cause", "raise E"),
        ("assert value, message", "assert value"),
        ("import a as b, c", "import a, b as c"),
        ("from a import b as c, d", "from a import b, c as d"),
        ("from .a import b", "from ..a import b"),
        ("def f():\n global a, b", "def f():\n global a"),
        ("def f():\n nonlocal a, b", "def f():\n nonlocal a"),
        ("def f():\n yield", "def f():\n yield None"),
        ("def f():\n yield from a", "def f():\n yield from b"),
        ("x = a[1:2:3]", "x = a[1:3:2]"),
        ("x = a.attr", "x = a.other"),
        ("x = lambda a=1: a", "x = lambda a=2: a"),
        ("x = a if b else c", "x = c if b else a"),
        ("x = (a := b)", "x = (b := a)"),
        ("x = -a", "x = +a"),
        ("x = b'a'", "x = 'a'"),
        ("x = 1", "x = True"),
        ("x = 1.0", "x = 1j"),
        (
            "match x:\n case [a, [b], c]: pass",
            "match x:\n case [a, [b, c]]: pass",
        ),
        (
            "match x:\n case {'a': y, **rest}: pass",
            "match x:\n case {'a': y}: pass",
        ),
        (
            "match x:\n case C(a, b=c): pass",
            "match x:\n case C(a, c=b): pass",
        ),
        ("match x:\n case [*a]: pass", "match x:\n case [*_]: pass"),
        (
            "match x:\n case C() as y: pass",
            "match x:\n case C(): pass",
        ),
        (
            "match x:\n case 1 | 2 if guard: pass",
            "match x:\n case 1 | 2: pass",
        ),
        ("match x:\n case None: pass", "match x:\n case False: pass"),
    ];
    for (before, after) in cases {
        let a = parse(before);
        let b = parse(after);
        assert_ne!(a.ast_hash, b.ast_hash, "{before} -> {after}");
        assert_ne!(
            diff_python_symbols(&a, &b),
            ChangedSymbols::None,
            "{before} -> {after}"
        );
    }
}

#[test]
fn generated_nested_dictionary_shapes_have_distinct_canonical_digests() {
    // Generate every ordered forest on six fixed distinct keys. Every nesting has
    // distinct dictionary behavior, although old unframed preorder encoding collided.
    fn forests(start: usize, end: usize) -> Vec<String> {
        if start == end {
            return vec![String::new()];
        }
        let mut out = Vec::new();
        for split in start + 1..=end {
            for children in forests(start + 1, split) {
                for siblings in forests(split, end) {
                    let value = if children.is_empty() {
                        "0".to_owned()
                    } else {
                        format!("{{{children}}}")
                    };
                    let mut item = format!("'k{start}': {value}");
                    if !siblings.is_empty() {
                        item.push_str(&format!(", {siblings}"));
                    }
                    out.push(item);
                }
            }
        }
        out
    }
    let variants = forests(0, 6);
    assert_eq!(variants.len(), 132);
    let mut seen = BTreeMap::new();
    for fields in variants {
        let source = format!("def value():\n return {{{fields}}}\n");
        let p = parse(&source);
        assert!(
            seen.insert(p.ast_hash.clone(), source.clone()).is_none(),
            "collision: {source}"
        );
        let slice = p.symbol_scoped_digest(&BTreeSet::from(["value".to_owned()]));
        assert!(
            seen.insert(slice, source.clone()).is_none(),
            "symbol collision: {source}"
        );
    }
}

#[test]
fn source_location_comments_and_literal_spelling_remain_invariant() {
    let a = parse("def value(x: int = 1):\n    return 'same'\n");
    let b = parse(
        "# heading\n\ndef value( x : int = 1 ): # annotation\n    # comment\n    return u\"same\" # trailing\n",
    );
    assert_ne!(a.raw_hash, b.raw_hash);
    assert_eq!(a.ast_hash, b.ast_hash);
    assert_eq!(a.module_preamble_hash, b.module_preamble_hash);
    assert_eq!(a.symbols["value"].ast_hash, b.symbols["value"].ast_hash);
    assert_eq!(diff_python_symbols(&a, &b), ChangedSymbols::None);
    assert_eq!(
        a.symbol_scoped_digest(&BTreeSet::from(["value".to_owned()])),
        b.symbol_scoped_digest(&BTreeSet::from(["value".to_owned()]))
    );
}

#[test]
fn named_digest_retains_enclosing_nonlocal_binding_but_prunes_lazy_sibling() {
    let original = r#"def encode(value):
    def update():
        nonlocal value
        value = sibling()
    return update

def sibling():
    return 'original'

def status():
    return 'ready'
"#;
    let renamed = original.replace("encode(value)", "encode(other)");
    let sibling_edit = original.replace("'original'", "'edited'");
    let names = BTreeSet::from(["status".to_owned()]);
    let before = parse(original);
    let sibling = parse(&sibling_edit);
    let digest = before.symbol_scoped_digest(&names);
    assert_ne!(digest, parse(&renamed).symbol_scoped_digest(&names));
    assert_ne!(before.ast_hash, sibling.ast_hash);
    assert_eq!(digest, sibling.symbol_scoped_digest(&names));
    assert_selected_and_invalidated(
        original,
        &renamed,
        "from mod import status\n\ndef test_status(): assert status() == 'ready'\n",
    );
}

#[test]
fn generic_declaration_bounds_names_and_kinds_reach_symbol_keys() {
    for (before, after, export) in [
        ("class C[T: int]: pass", "class C[T: str]: pass", "C"),
        ("class C[T]: pass", "class C[U]: pass", "C"),
        ("class C[*T]: pass", "class C[**T]: pass", "C"),
        ("type A[T: int] = list[T]", "type A[T: str] = list[T]", "A"),
        (
            "async def f[T: int](): pass",
            "async def f[T: str](): pass",
            "f",
        ),
    ] {
        let names = BTreeSet::from([export.to_owned()]);
        assert_ne!(
            parse(before).symbol_scoped_digest(&names),
            parse(after).symbol_scoped_digest(&names)
        );
        let test = format!(
            "from mod import {export}\ndef test_params():\n assert {export}.__type_params__\n"
        );
        assert_selected_and_invalidated(before, after, &test);
    }
}

#[test]
fn parenthesized_annotations_preserve_python_semantics_at_every_depth() {
    for prefix in ["", "class C:\n ", "def f():\n ", "if True:\n ", "try:\n "] {
        let suffix = if prefix.starts_with("try") {
            "\nexcept Exception: pass"
        } else {
            ""
        };
        let a = parse(&format!("{prefix}x: int = 1{suffix}"));
        let b = parse(&format!("{prefix}(x): int = 1{suffix}"));
        assert_ne!(a.ast_hash, b.ast_hash, "{prefix}");
    }
    let a = parse("(x): int = 1\n");
    let b = parse("(\n # comment\n x\n): int = 1\n");
    assert_eq!(a.ast_hash, b.ast_hash);
    assert_eq!(a.module_preamble_hash, b.module_preamble_hash);
    assert_ne!(
        parse("x: int = 1; y: str = ''").ast_hash,
        parse("x: int = 1; (y): str = ''").ast_hash
    );
}

// Captured with the fixture below on aca6706159ab00ce8c77793082119eaa8fc7dcf4.
// Fixed platform/interpreter labels keep the legacy vectors portable.
const LEGACY_KEYS: [(ConfidenceTier, &str, &str); 3] = [
    (
        ConfidenceTier::StrictImpacted,
        "bed7e66147938a12eaade58346c1849e82d9a6ced07c6913a141473969aeebd4",
        "224a5a2fc931b5e3f47f82e2332bc5ce81e5eacc8bd4611efe2ebf6882ec34ec",
    ),
    (
        ConfidenceTier::TransitiveImpacted,
        "737959e3cac41098bb68b521adcc27eed01b6e18567eaeac42c78caf5883151d",
        "a5abfe4b1ed6019b77379252a092721c64ee4a64d17a14989926af7dc2f0b70a",
    ),
    (
        ConfidenceTier::FullVerified,
        "e5dc8f64ccffd49a3d3ccfce5fe2d05a8989a2ac09baf0e2338384221078163d",
        "c4b6e59b713e47b1e13795795c7033c1184c586d8e328278c10ecea43a6f2bbf",
    ),
];

fn migration_graph() -> DependencyGraph {
    let mut tree = InMemoryTree::default();
    tree.insert(
        "tests/test_ok.py",
        b"def test_ok():\n    assert True\n".to_vec(),
    );
    let cfg = GraphConfig {
        platform_tag: "migration-test".to_owned(),
        python_version: "3.12.10".to_owned(),
        ..GraphConfig::default()
    };
    DependencyGraph::build(&tree, None, cfg)
}

#[test]
fn v2_migration_rekeys_results_and_empty_collections_including_raw_tiers() {
    let graph = migration_graph();
    // The migration must not rely on changing the project or runtime identity.
    assert_eq!(
        graph.project_fingerprint,
        "c6f1b6597600820d828635d596f1a66f6d0a59fcd88ff538224faf653d28bd47"
    );
    assert_eq!(
        graph.env_fingerprint,
        "30d98534cbaf0f68f6d7230750d0a02233df0657ae597438f2ccb4963a76b16a"
    );
    for (tier, old_result, old_collection) in LEGACY_KEYS {
        let results = graph.compute_all_cache_keys(&BTreeMap::new(), tier);
        let collections = graph.compute_file_collection_keys(&BTreeMap::new(), tier);
        assert_eq!(
            results[0].uses_raw_hash,
            tier != ConfidenceTier::StrictImpacted
        );
        assert_ne!(results[0].cache_key, old_result);
        assert_ne!(collections[0].cache_key, old_collection);
    }
    // Result domains invalidate all persisted entries, independently of the
    // particular AST/closure shape and even when their components use raw hashes.
    assert_eq!(pyrn_core::DOMAIN_TEST_KEY, "pyrn.test-key.v3");
    assert_eq!(pyrn_core::DOMAIN_COLLECTION_KEY, "pyrn.collection-key.v3");
}

#[cfg(feature = "cache")]
#[test]
fn sqlite_legacy_results_and_empty_collections_cannot_satisfy_new_keys() {
    use pyrn_core::{CachedEmptyCollectionEntry, CachedTestEntry, CasTestCache, SlotRole};
    let graph = migration_graph();
    let mut cache = CasTestCache::open_in_memory().unwrap();
    for (tier, old_result, old_collection) in LEGACY_KEYS {
        let mut result = CachedTestEntry {
            cache_key: old_result.to_owned(),
            role: SlotRole::Verify,
            project_fp: graph.project_fingerprint.clone(),
            env_fingerprint: graph.env_fingerprint.clone(),
            nodeid: "tests/test_ok.py::test_ok".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 1.0,
            commit_sha: "legacy".to_owned(),
            witness_128b: String::new(),
            confidence_tier: tier.as_str().to_owned(),
            created_at_epoch_s: 0,
            hit_count: 0,
        };
        let mut collection = CachedEmptyCollectionEntry {
            cache_key: old_collection.to_owned(),
            role: SlotRole::Verify,
            project_fp: graph.project_fingerprint.clone(),
            collection_env_fp: graph.env_fingerprint.clone(),
            file_path: "tests/test_ok.py".to_owned(),
            deselected_count: 1,
            commit_sha: "legacy".to_owned(),
            confidence_tier: tier.as_str().to_owned(),
            created_at_epoch_s: 0,
            hit_count: 0,
        };
        cache.put_passing_batch(&[result.clone()]).unwrap();
        cache
            .put_empty_collection_batch(&[collection.clone()])
            .unwrap();
        let new_result = graph.compute_all_cache_keys(&BTreeMap::new(), tier)[0]
            .cache_key
            .clone();
        let new_collection = graph.compute_file_collection_keys(&BTreeMap::new(), tier)[0]
            .cache_key
            .clone();
        assert!(
            cache
                .lookup(
                    SlotRole::Verify,
                    &graph.project_fingerprint,
                    &graph.env_fingerprint,
                    &new_result
                )
                .unwrap()
                .is_none()
        );
        assert!(
            cache
                .lookup_empty_collection_hits(
                    SlotRole::Verify,
                    &graph.project_fingerprint,
                    &graph.env_fingerprint,
                    std::slice::from_ref(&new_collection),
                    false
                )
                .unwrap()
                .is_empty()
        );
        result.cache_key = new_result.clone();
        collection.cache_key = new_collection.clone();
        cache.put_passing_batch(&[result]).unwrap();
        cache.put_empty_collection_batch(&[collection]).unwrap();
        assert!(
            cache
                .lookup(
                    SlotRole::Verify,
                    &graph.project_fingerprint,
                    &graph.env_fingerprint,
                    &new_result
                )
                .unwrap()
                .is_some()
        );
        assert_eq!(
            cache
                .lookup_empty_collection_hits(
                    SlotRole::Verify,
                    &graph.project_fingerprint,
                    &graph.env_fingerprint,
                    &[new_collection],
                    false
                )
                .unwrap()
                .len(),
            1
        );
    }
}
