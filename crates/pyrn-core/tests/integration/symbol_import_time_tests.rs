//! Regression tests for import-time constant expressions, top-level/class declaration order,
//! and eager class-body / decorator / function-header dependencies in symbol TIA and CAS (#149).

use std::collections::BTreeMap;

use pyrn_core::{
    ConfidenceTier, DependencyGraph, GraphConfig, InMemoryTree, PlanOptions, plan_python_tests,
};

fn cache_key_for(tree: &InMemoryTree, nodeid: &str, tier: ConfidenceTier) -> String {
    let graph = DependencyGraph::build(tree, None, GraphConfig::default());
    graph
        .compute_all_cache_keys(&BTreeMap::new(), tier)
        .into_iter()
        .find(|entry| entry.nodeid == nodeid)
        .unwrap_or_else(|| panic!("missing cache key for {nodeid}"))
        .cache_key
}

fn assert_selects_and_invalidates_all_tiers(
    label: &str,
    before: &InMemoryTree,
    after: &InMemoryTree,
    expected_file: &str,
    expected_nodeid: &str,
) {
    let plan = plan_python_tests(Some(before), after, None, &PlanOptions::default());
    assert!(
        plan.selected_files.iter().any(|f| f == expected_file),
        "{label}: expected {expected_file} to be selected, got {:?}",
        plan.selected_files
    );
    for tier in [
        ConfidenceTier::StrictImpacted,
        ConfidenceTier::TransitiveImpacted,
        ConfidenceTier::FullVerified,
    ] {
        let k_before = cache_key_for(before, expected_nodeid, tier);
        let k_after = cache_key_for(after, expected_nodeid, tier);
        assert_ne!(
            k_before, k_after,
            "{label}: expected CAS cache key invalidation under {tier:?}"
        );
    }
}

#[test]
fn imported_attribute_rename_selects_importers_and_invalidates_cas() {
    for binding_stmt in [
        "DEFAULT_RETRIES = Limits.MAX_RETRIES\n",
        "DEFAULT_RETRIES: int = Limits.MAX_RETRIES\n",
        "def with_default(retries=Limits.MAX_RETRIES):\n    return retries\n",
        "class ServiceCfg:\n    RETRIES = Limits.MAX_RETRIES\n",
    ] {
        let mut before = InMemoryTree::default();
        before.insert(
            "pyproject.toml",
            b"[project]\nname = \"attr-repro\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
                .to_vec(),
        );
        before.insert("src/__init__.py", b"".to_vec());
        before.insert(
            "src/config.py",
            b"class Limits:\n    MAX_RETRIES = 3\n".to_vec(),
        );
        before.insert(
            "src/service.py",
            format!(
                "from src.config import Limits\n{binding_stmt}def healthcheck():\n    return True\n"
            )
            .into_bytes(),
        );
        before.insert(
            "tests/test_health.py",
            b"from src.service import healthcheck\ndef test_h():\n    assert healthcheck()\n"
                .to_vec(),
        );

        let mut after = before.clone();
        after.insert(
            "src/config.py",
            b"class Limits:\n    RETRY_LIMIT = 3\n".to_vec(),
        );

        assert_selects_and_invalidates_all_tiers(
            binding_stmt.trim(),
            &before,
            &after,
            "tests/test_health.py",
            "tests/test_health.py::test_h",
        );
    }
}

#[test]
fn import_time_operator_container_unpacking_and_call_hazards_invalidate_tia_and_cas() {
    // 1. Cross-module imported constant becoming zero divisor, unhashable list, or non-mapping.
    let cross_module_cases = [
        (
            "imported zero division",
            "DENOM = 10\n",
            "DENOM = 0\n",
            "from src.cfg import DENOM\nRATIO = 100 / DENOM\n",
        ),
        (
            "imported floor-div zero",
            "DENOM = 10\n",
            "DENOM = 0\n",
            "from src.cfg import DENOM\nRATIO = 100 // DENOM\n",
        ),
        (
            "imported unhashable set element",
            "ITEM = 'ok'\n",
            "ITEM = ['unhashable']\n",
            "from src.cfg import ITEM\nTAGS = {ITEM}\n",
        ),
        (
            "imported unhashable dict key",
            "KEY = 'ok'\n",
            "KEY = ['unhashable']\n",
            "from src.cfg import KEY\nMAP = {KEY: 1}\n",
        ),
        (
            "imported dict unpacking",
            "EXTRA = {'a': 1}\n",
            "EXTRA = 42\n",
            "from src.cfg import EXTRA\nMERGED = {**EXTRA}\n",
        ),
        (
            "imported list unpacking",
            "EXTRA = [1, 2]\n",
            "EXTRA = 42\n",
            "from src.cfg import EXTRA\nMERGED = [*EXTRA]\n",
        ),
        (
            "imported PEP 487 descriptor on class attribute",
            "class Desc:\n    def __set_name__(self, owner, name):\n        pass\nFIELD = Desc()\n",
            "class Desc:\n    def __set_name__(self, owner, name):\n        raise RuntimeError('boom')\nFIELD = Desc()\n",
            "from src.cfg import FIELD\nclass Model:\n    attr = FIELD\n",
        ),
    ];

    for (label, cfg_before, cfg_after, service_prefix) in cross_module_cases {
        let mut before = InMemoryTree::default();
        before.insert("src/__init__.py", b"".to_vec());
        before.insert("src/cfg.py", cfg_before.as_bytes().to_vec());
        before.insert(
            "src/service.py",
            format!("{service_prefix}def healthcheck():\n    return True\n").into_bytes(),
        );
        before.insert(
            "tests/test_health.py",
            b"from src.service import healthcheck\ndef test_h():\n    assert healthcheck()\n"
                .to_vec(),
        );
        let mut after = before.clone();
        after.insert("src/cfg.py", cfg_after.as_bytes().to_vec());

        assert_selects_and_invalidates_all_tiers(
            label,
            &before,
            &after,
            "tests/test_health.py",
            "tests/test_health.py::test_h",
        );
    }

    // 2. Intra-module pure constant edited into a crashing expression (zero division, type mismatch,
    //    unhashable element, shadowed constructor, or invalid regex compile).
    let intra_module_cases = [
        (
            "local denom becomes zero",
            "DENOM = 10\nRATIO = 100 / DENOM\n",
            "DENOM = 0\nRATIO = 100 / DENOM\n",
        ),
        (
            "computed zero divisor",
            "RATIO = 100 / (3 - 1)\n",
            "RATIO = 100 / (2 - 2)\n",
        ),
        (
            "local operand becomes type mismatch",
            "BASE = 10\nSCALED = BASE + 5\n",
            "BASE = 'ten'\nSCALED = BASE + 5\n",
        ),
        ("unary op type mismatch", "NEG = -1\n", "NEG = -'bad'\n"),
        ("negative bit shift", "MASK = 1 << 4\n", "MASK = 1 << -1\n"),
        (
            "local set element becomes unhashable list",
            "ITEM = 'ok'\nTAGS = {ITEM}\n",
            "ITEM = ['bad']\nTAGS = {ITEM}\n",
        ),
        (
            "shadowed dict constructor side effect",
            "SEEN = []\ndef dict():\n    SEEN.append('v1')\n    return {}\nREG = dict()\n",
            "SEEN = []\ndef dict():\n    SEEN.append('v2')\n    return {}\nREG = dict()\n",
        ),
        (
            "shadowed dict in default arg",
            "SEEN = []\ndef dict():\n    SEEN.append('v1')\n    return {}\ndef helper(d=dict()):\n    return d\n",
            "SEEN = []\ndef dict():\n    SEEN.append('v2')\n    return {}\ndef helper(d=dict()):\n    return d\n",
        ),
        (
            "re.compile invalid pattern",
            "import re\nPAT = re.compile(r'a+')\n",
            "import re\nPAT = re.compile(r'[')\n",
        ),
        (
            "non-iterable tuple() argument",
            "ITEMS = tuple([1, 2])\n",
            "ITEMS = tuple(1)\n",
        ),
        (
            "PEP 695 generic class with inconsistent object MRO",
            "class GenericBox(object):\n    pass\n",
            "class GenericBox[T](object):\n    pass\n",
        ),
    ];

    for (label, mod_before, mod_after) in intra_module_cases {
        let mut before = InMemoryTree::default();
        before.insert(
            "mod.py",
            format!("{mod_before}def unrelated():\n    return 42\n").into_bytes(),
        );
        before.insert(
            "tests/test_u.py",
            b"from mod import unrelated\ndef test_u():\n    assert unrelated() == 42\n".to_vec(),
        );
        let mut after = before.clone();
        after.insert(
            "mod.py",
            format!("{mod_after}def unrelated():\n    return 42\n").into_bytes(),
        );

        assert_selects_and_invalidates_all_tiers(
            label,
            &before,
            &after,
            "tests/test_u.py",
            "tests/test_u.py::test_u",
        );
    }
}

#[test]
fn top_level_and_class_declaration_order_invalidates_tia_and_cas() {
    // Include a simultaneous edit to an unrelated symbol `other()` so `diff_python_symbols`
    // cannot rely on the empty-changed-symbols fallback when preamble hashes match.
    let order_cases = [
        (
            "swapped constant binding order X = Y; Y = 1",
            "Y = 1\nX = Y\ndef other():\n    return 1\n",
            "X = Y\nY = 1\ndef other():\n    return 2\n",
        ),
        (
            "alias moved before import",
            "from helper import VALUE\nALIAS = VALUE\ndef other():\n    return 1\n",
            "ALIAS = VALUE\nfrom helper import VALUE\ndef other():\n    return 2\n",
        ),
        (
            "eager parameter annotation moved above class definition",
            "class ForwardType:\n    pass\ndef typed(x: ForwardType):\n    return x\ndef other():\n    return 1\n",
            "def typed(x: ForwardType):\n    return x\nclass ForwardType:\n    pass\ndef other():\n    return 2\n",
        ),
        (
            "eager variable annotation moved above class definition",
            "class ForwardType:\n    pass\nITEM: ForwardType = None\ndef other():\n    return 1\n",
            "ITEM: ForwardType = None\nclass ForwardType:\n    pass\ndef other():\n    return 2\n",
        ),
        (
            "class body attribute order B = A; A = 1",
            "class Cfg:\n    A = 1\n    B = A\ndef other():\n    return 1\n",
            "class Cfg:\n    B = A\n    A = 1\ndef other():\n    return 2\n",
        ),
        (
            "uninitialized annotation does not satisfy runtime binding",
            "Y: int = 1\nX = Y\ndef other():\n    return 1\n",
            "Y: int\nX = Y\ndef other():\n    return 2\n",
        ),
        (
            "walrus rebinding invalidates constant assumption",
            "Y = 1\nX = Y + 1\ndef other():\n    return 1\n",
            "Y = 1\n_ = (Y := 'bad')\nX = Y + 1\ndef other():\n    return 2\n",
        ),
    ];

    for (label, before_body, after_body) in order_cases {
        let mut before = InMemoryTree::default();
        before.insert("helper.py", b"VALUE = 7\n".to_vec());
        before.insert(
            "mod.py",
            format!("{before_body}def unrelated():\n    return 42\n").into_bytes(),
        );
        before.insert(
            "tests/test_u.py",
            b"from mod import unrelated\ndef test_u():\n    assert unrelated() == 42\n".to_vec(),
        );

        let mut after = before.clone();
        after.insert(
            "mod.py",
            format!("{after_body}def unrelated():\n    return 42\n").into_bytes(),
        );

        assert_selects_and_invalidates_all_tiers(
            label,
            &before,
            &after,
            "tests/test_u.py",
            "tests/test_u.py::test_u",
        );
    }

    // Reordering a duplicate binding relative to an intermediate read (`Y = 1; X = Y; Y = 2` ->
    // `Y = 1; Y = 2; X = Y`) changes `X` from 1 to 2 and must invalidate `test_x.py`.
    let mut dup_before = InMemoryTree::default();
    dup_before.insert(
        "mod.py",
        b"Y = 1\nX = Y\nY = 2\ndef other():\n    return 1\n".to_vec(),
    );
    dup_before.insert(
        "tests/test_x.py",
        b"from mod import X\ndef test_x():\n    assert X == 1\n".to_vec(),
    );
    let mut dup_after = dup_before.clone();
    dup_after.insert(
        "mod.py",
        b"Y = 1\nY = 2\nX = Y\ndef other():\n    return 2\n".to_vec(),
    );
    assert_selects_and_invalidates_all_tiers(
        "reordered duplicate binding around intermediate read",
        &dup_before,
        &dup_after,
        "tests/test_x.py",
        "tests/test_x.py::test_x",
    );

    // Reordering an in-place subscript mutation relative to a `dict(Y)` copy (`Y = {'k': 1};
    // SNAP = dict(Y); Y['k'] = 2` -> `Y = {'k': 1}; Y['k'] = 2; SNAP = dict(Y)`) changes `SNAP`
    // and must invalidate `test_snap.py`.
    let mut mut_before = InMemoryTree::default();
    mut_before.insert(
        "mod.py",
        b"Y = {'k': 1}\nSNAP = dict(Y)\nY['k'] = 2\ndef other():\n    return 1\n".to_vec(),
    );
    mut_before.insert(
        "tests/test_snap.py",
        b"from mod import SNAP\ndef test_snap():\n    assert SNAP == {'k': 1}\n".to_vec(),
    );
    let mut mut_after = mut_before.clone();
    mut_after.insert(
        "mod.py",
        b"Y = {'k': 1}\nY['k'] = 2\nSNAP = dict(Y)\ndef other():\n    return 2\n".to_vec(),
    );
    assert_selects_and_invalidates_all_tiers(
        "reordered subscript mutation around dict(Y) copy",
        &mut_before,
        &mut_after,
        "tests/test_snap.py",
        "tests/test_snap.py::test_snap",
    );
}

#[test]
fn unbounded_bigint_formatting_float_coercion_and_nested_class_scope_leaks_invalidate_tia_and_cas()
{
    // 1. Huge hex literal in f-string exceeding Python's 4300 decimal-digit conversion limit
    //    (`ValueError` at import time).
    let ok_hex = format!("0x{}", "f".repeat(3500));
    let bad_hex = format!("0x{}", "f".repeat(3600));
    // 2. Huge integer (> f64::MAX ~ 1.8e308) mixed with `float` or `complex` (`OverflowError`).
    let huge_int = format!("0x{}", "f".repeat(300));

    let cases = [
        (
            "f-string int_max_str_digits overflow",
            format!("TEXT = f'{{{ok_hex}}}'\ndef other():\n    return 1\n"),
            format!("TEXT = f'{{{bad_hex}}}'\ndef other():\n    return 2\n"),
        ),
        (
            "left-shift value overflow beyond i64 in divisor",
            "VAL = 1 / (((2 << 61) >> 61) - 1)\ndef other():\n    return 1\n".to_owned(),
            "VAL = 1 / (((4 << 62) >> 62) - 4)\ndef other():\n    return 2\n".to_owned(),
        ),
        (
            "chained sequence repetition overflow",
            "BLOB = 'x' * 64\ndef other():\n    return 1\n".to_owned(),
            "BLOB = 'x' * 10_000 * 10_000\ndef other():\n    return 2\n".to_owned(),
        ),
        (
            "f-string bytes conversion warning under -bb / -W error",
            "TEXT = 'ok'\ndef other():\n    return 1\n".to_owned(),
            "TEXT = f\"{b'raw'}\"\ndef other():\n    return 2\n".to_owned(),
        ),
        (
            "bitwise invert on bool deprecation warning under -W error",
            "MASK = ~1\ndef other():\n    return 1\n".to_owned(),
            "MASK = ~True\ndef other():\n    return 2\n".to_owned(),
        ),
        (
            "bitwise invert on bool-and-bool result under -W error",
            "MASK = ~(1 & False)\ndef other():\n    return 1\n".to_owned(),
            "MASK = ~(True & False)\ndef other():\n    return 2\n".to_owned(),
        ),
        (
            "bitwise invert on bool-or/xor-bool result under -W error",
            "MASK = ~(1 | False)\ndef other():\n    return 1\n".to_owned(),
            "MASK = ~((True | False) ^ True)\ndef other():\n    return 2\n".to_owned(),
        ),
        (
            "class __slots__ invalid identifier validated by type.__new__",
            "class Slotted:\n    __slots__ = 'x'\ndef other():\n    return 1\n".to_owned(),
            "class Slotted:\n    __slots__ = '1'\ndef other():\n    return 2\n".to_owned(),
        ),
        (
            "class __qualname__ non-str validated by type.__new__",
            "class Named:\n    __qualname__ = 'Named'\ndef other():\n    return 1\n".to_owned(),
            "class Named:\n    __qualname__ = 1\ndef other():\n    return 2\n".to_owned(),
        ),
        (
            "class __annotations__ rebound to non-mapping before annotated attribute",
            "class Ann:\n    __annotations__ = {}\n    x: int = 1\ndef other():\n    return 1\n"
                .to_owned(),
            "class Ann:\n    __annotations__ = 1\n    x: int = 1\ndef other():\n    return 2\n"
                .to_owned(),
        ),
        (
            "class def __slots__ validated by type.__new__",
            "class BadDef:\n    def ok(self):\n        pass\ndef other():\n    return 1\n"
                .to_owned(),
            "class BadDef:\n    def __slots__(self):\n        pass\ndef other():\n    return 2\n"
                .to_owned(),
        ),
        (
            "module __annotations__ rebound before annotated assignment",
            "x: int = 2\n__annotations__ = 1\ndef other():\n    return 1\n".to_owned(),
            "__annotations__ = 1\nx: int = 2\ndef other():\n    return 2\n".to_owned(),
        ),
        (
            "bigint + float OverflowError",
            "VAL = 10 + 1.0\ndef other():\n    return 1\n".to_owned(),
            format!("VAL = {huge_int} + 1.0\ndef other():\n    return 2\n"),
        ),
        (
            "bigint * float OverflowError",
            "VAL = 10 * 1.0\ndef other():\n    return 1\n".to_owned(),
            format!("VAL = {huge_int} * 1.0\ndef other():\n    return 2\n"),
        ),
        (
            "bigint // float OverflowError",
            "VAL = 10 // 1.0\ndef other():\n    return 1\n".to_owned(),
            format!("VAL = {huge_int} // 1.0\ndef other():\n    return 2\n"),
        ),
        (
            "bigint + complex OverflowError",
            "VAL = 10 + 1j\ndef other():\n    return 1\n".to_owned(),
            format!("VAL = {huge_int} + 1j\ndef other():\n    return 2\n"),
        ),
        (
            "nested class cannot read outer class attribute (NameError)",
            "class Outer:\n    A = 1\n    class Inner:\n        B = 1\ndef other():\n    return 1\n"
                .to_owned(),
            "class Outer:\n    A = 1\n    class Inner:\n        B = A\ndef other():\n    return 2\n"
                .to_owned(),
        ),
        (
            "nested class resolves module binding rather than outer class shadow (TypeError)",
            "A = 1\nclass Outer:\n    A = 1\n    class Inner:\n        B = A + 1\ndef other():\n    return 1\n"
                .to_owned(),
            "A = 'str'\nclass Outer:\n    A = 1\n    class Inner:\n        B = A + 1\ndef other():\n    return 2\n"
                .to_owned(),
        ),
        (
            "nested class base expression still observes outer class shadow",
            "SEEN = []\nclass CustomBase:\n    def __init_subclass__(cls):\n        SEEN.append('v1')\nclass Outer:\n    Exception = CustomBase\n    class Inner(Exception):\n        pass\ndef other():\n    return 1\n"
                .to_owned(),
            "SEEN = []\nclass CustomBase:\n    def __init_subclass__(cls):\n        SEEN.append('v2')\nclass Outer:\n    Exception = CustomBase\n    class Inner(Exception):\n        pass\ndef other():\n    return 2\n"
                .to_owned(),
        ),
    ];

    for (label, before_body, after_body) in cases {
        let mut before = InMemoryTree::default();
        before.insert(
            "mod.py",
            format!("{before_body}def unrelated():\n    return 42\n").into_bytes(),
        );
        before.insert(
            "tests/test_u.py",
            b"from mod import unrelated\ndef test_u():\n    assert unrelated() == 42\n".to_vec(),
        );

        let mut after = before.clone();
        after.insert(
            "mod.py",
            format!("{after_body}def unrelated():\n    return 42\n").into_bytes(),
        );

        assert_selects_and_invalidates_all_tiers(
            label,
            &before,
            &after,
            "tests/test_u.py",
            "tests/test_u.py::test_u",
        );
    }
}

#[test]
fn eager_class_body_method_decorator_and_default_arg_imports_invalidate_tia_and_cas() {
    let hub_variants = [
        (
            "class-body static import",
            "class Registry:\n    import src.plugin_a\n",
        ),
        (
            "class-body from import",
            "class Registry:\n    from src import plugin_a\n",
        ),
        (
            "nested class-body static import",
            "class Outer:\n    class Inner:\n        import src.plugin_a\n",
        ),
        (
            "class-body importlib.import_module",
            "import importlib\nclass Registry:\n    MOD = importlib.import_module('src.plugin_a')\n",
        ),
        (
            "non-test method decorator import_module",
            "import importlib\ndef wrap(m):\n    return lambda fn: fn\nclass Registry:\n    @wrap(importlib.import_module('src.plugin_a'))\n    def run(self):\n        return 1\n",
        ),
        (
            "non-test method default-arg import_module",
            "import importlib\nclass Registry:\n    def run(self, mod=importlib.import_module('src.plugin_a')):\n        return mod\n",
        ),
        (
            "top-level function default-arg import_module",
            "import importlib\ndef lazy_fn(mod=importlib.import_module('src.plugin_a')):\n    return mod\n",
        ),
        (
            "top-level function eager annotation import_module",
            "import importlib\ndef lazy_fn(x: importlib.import_module('src.plugin_a')):\n    return x\n",
        ),
        (
            "class-local shadowed TYPE_CHECKING guard",
            "from typing import TYPE_CHECKING\nclass Registry:\n    TYPE_CHECKING = True\n    if TYPE_CHECKING:\n        import src.plugin_a\n",
        ),
        (
            "metaclass __prepare__ injected TYPE_CHECKING guard inside class body",
            "from typing import TYPE_CHECKING\nclass Meta(type):\n    @classmethod\n    def __prepare__(metacls, name, bases):\n        return {'TYPE_CHECKING': True}\nclass Registry(metaclass=Meta):\n    if TYPE_CHECKING:\n        import src.plugin_a\n",
        ),
    ];

    for (label, hub_decl) in hub_variants {
        let mut before = InMemoryTree::default();
        before.insert("src/__init__.py", b"".to_vec());
        before.insert("src/plugin_a.py", b" READY = True\n".to_vec());
        before.insert(
            "src/hub.py",
            format!("{hub_decl}\ndef unrelated():\n    return 42\n").into_bytes(),
        );
        before.insert(
            "tests/test_u.py",
            b"from src.hub import unrelated\ndef test_u():\n    assert unrelated() == 42\n"
                .to_vec(),
        );

        let mut after = before.clone();
        after.insert(
            "src/plugin_a.py",
            b"raise RuntimeError('import-time crash')\n".to_vec(),
        );

        assert_selects_and_invalidates_all_tiers(
            label,
            &before,
            &after,
            "tests/test_u.py",
            "tests/test_u.py::test_u",
        );
    }
}

#[test]
fn pure_constants_preceding_aliases_and_method_body_lazy_imports_preserve_hub_pruning() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"hub-precision\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("src/__init__.py", b"".to_vec());
    base.insert(
        "src/storage.py",
        b"class RemoteStorage:\n    KIND = 's3'\n".to_vec(),
    );
    base.insert("src/lazy_plugin.py", b"VAL = 1\n".to_vec());
    base.insert("src/lazy_dyn.py", b"VAL = 10\n".to_vec());
    let hub_src = r#"import importlib
from src.storage import RemoteStorage

BASE_TIMEOUT = 30
MAX_TIMEOUT = BASE_TIMEOUT * 2
ALLOWED_CODES = frozenset({200, 201, 204})
HEADERS = dict(accept="application/json")
PAIR_MAP = dict([("k", (1, 2))])
VERSION_TAG = "v1." + "0"
NUMERIC_TYPES = (int, float)
DEFAULT_REMOTE = RemoteStorage

class Registry:
    retries: int = BASE_TIMEOUT

    def load_plugin(self):
        import src.lazy_plugin
        dyn_mod = importlib.import_module("src.lazy_dyn")
        return src.lazy_plugin.VAL + dyn_mod.VAL

def unrelated():
    return 42
"#;
    base.insert("src/hub.py", hub_src.as_bytes().to_vec());
    base.insert(
        "tests/test_unrelated.py",
        b"from src.hub import unrelated\ndef test_u():\n    assert unrelated() == 42\n".to_vec(),
    );
    base.insert(
        "tests/test_registry.py",
        b"from src.hub import Registry\ndef test_r():\n    assert Registry().load_plugin() == 11\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_remote.py",
        b"from src.hub import DEFAULT_REMOTE\ndef test_rem():\n    assert DEFAULT_REMOTE.KIND == 's3'\n"
            .to_vec(),
    );

    let u_key_base = cache_key_for(
        &base,
        "tests/test_unrelated.py::test_u",
        ConfidenceTier::StrictImpacted,
    );

    // 1. Editing lazy method-body dependency `src/lazy_plugin.py` selects ONLY `test_registry.py`
    //    and leaves `test_unrelated.py`'s StrictImpacted CAS key unchanged.
    let mut edit_lazy = base.clone();
    edit_lazy.insert("src/lazy_plugin.py", b"VAL = 2\n".to_vec());
    let plan_lazy = plan_python_tests(Some(&base), &edit_lazy, None, &PlanOptions::default());
    assert_eq!(plan_lazy.selected_files, vec!["tests/test_registry.py"]);
    assert_eq!(
        u_key_base,
        cache_key_for(
            &edit_lazy,
            "tests/test_unrelated.py::test_u",
            ConfidenceTier::StrictImpacted,
        )
    );
    assert_ne!(
        cache_key_for(
            &base,
            "tests/test_registry.py::test_r",
            ConfidenceTier::StrictImpacted,
        ),
        cache_key_for(
            &edit_lazy,
            "tests/test_registry.py::test_r",
            ConfidenceTier::StrictImpacted,
        )
    );

    // 2. Editing lazy method-body `importlib.import_module("src.lazy_dyn")` target selects ONLY
    //    `test_registry.py` and preserves `test_unrelated.py`'s CAS key.
    let mut edit_dyn = base.clone();
    edit_dyn.insert("src/lazy_dyn.py", b"VAL = 20\n".to_vec());
    let plan_dyn = plan_python_tests(Some(&base), &edit_dyn, None, &PlanOptions::default());
    assert_eq!(plan_dyn.selected_files, vec!["tests/test_registry.py"]);
    assert_eq!(
        u_key_base,
        cache_key_for(
            &edit_dyn,
            "tests/test_unrelated.py::test_u",
            ConfidenceTier::StrictImpacted,
        )
    );

    // 3. Editing `RemoteStorage.KIND` in `src/storage.py` selects ONLY `test_remote.py` (via
    //    `DEFAULT_REMOTE = RemoteStorage`) while pruning `test_unrelated.py` and `test_registry.py`.
    let mut edit_remote = base.clone();
    edit_remote.insert(
        "src/storage.py",
        b"class RemoteStorage:\n    KIND = 'gcs'\n".to_vec(),
    );
    let plan_remote = plan_python_tests(Some(&base), &edit_remote, None, &PlanOptions::default());
    assert_eq!(plan_remote.selected_files, vec!["tests/test_remote.py"]);
    assert_eq!(
        u_key_base,
        cache_key_for(
            &edit_remote,
            "tests/test_unrelated.py::test_u",
            ConfidenceTier::StrictImpacted,
        )
    );

    // 4. Editing pure constant `ALLOWED_CODES` in `src/hub.py` prunes all 3 tests cleanly!
    let mut edit_const = base.clone();
    let updated_hub = hub_src.replace("200, 201, 204", "200, 201, 202, 204");
    edit_const.insert("src/hub.py", updated_hub.into_bytes());
    let plan_const = plan_python_tests(Some(&base), &edit_const, None, &PlanOptions::default());
    assert!(
        plan_const.selected_files.is_empty(),
        "unused pure constant edit should prune all importers, got {:?}",
        plan_const.selected_files
    );
    assert_eq!(
        u_key_base,
        cache_key_for(
            &edit_const,
            "tests/test_unrelated.py::test_u",
            ConfidenceTier::StrictImpacted,
        )
    );
}
