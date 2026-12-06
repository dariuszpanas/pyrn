//! Regression tests for `ruff_python_parser` Python 3.12–3.14 syntax support (`#161`):
//! PEP 695 generics, PEP 696 type-parameter defaults, PEP 701 f-strings,
//! PEP 750 template strings (`t"..."`), and PEP 758 unparenthesized `except A, B:`.

use pyrn_core::config::PyrnConfig;
use pyrn_core::parser::parse_python_file;
use pyrn_core::{
    CacheSafety, ConfidenceTier, DependencyGraph, GraphConfig, InMemoryTree, PlanOptions,
    plan_python_tests,
};
use std::collections::BTreeMap;

fn parse_ok(rel_path: &str, src: &str) -> pyrn_core::ParsedPyFile {
    let parsed = parse_python_file(
        rel_path,
        src.as_bytes(),
        "raw-test-hash",
        &PyrnConfig::default(),
    );
    assert!(
        !parsed.parse_fallback,
        "expected {rel_path} to parse cleanly without parse_fallback:\n{src}"
    );
    parsed
}

#[test]
fn pep701_nested_multiline_comment_and_debug_fstrings_parse_without_fallback_and_preserve_tia_cas()
{
    let helper_v1 = r#"import os

def render_badge(items: list[str], width: int) -> str:
    nested = f"{'-'.join(["alpha", f'''{"beta"}'''])}"
    multiline = f"{
        len(items) +  # inline comment with 'quotes' and "double quotes" inside f-string!
        1
    }"
    escaped = f"{'\n'.join(items)}"
    formatted = f"{nested:>{width + 1}}"
    env_part = f"{os.getenv('BADGE_PREFIX')}"
    return f"{env_part}:{multiline}:{escaped}:{formatted}"
"#;
    let parsed = parse_ok("src/badge.py", helper_v1);
    assert!(parsed.env_vars_read.iter().any(|k| k == "BADGE_PREFIX"));

    // Debug-text formatting (`f"{x=}"` vs `f"{x = }"`) changes runtime string output and MUST
    // change canonical AST digests and CAS cache keys, whereas non-debug expression whitespace
    // (`f"{ x + 1 }"` vs `f"{x+1}"`) remains canonical-invariant.
    let dbg_compact = parse_ok(
        "src/dbg.py",
        "def show(x: int) -> str:\n    return f'{x=}'\n",
    );
    let dbg_spaced = parse_ok(
        "src/dbg.py",
        "def show(x: int) -> str:\n    return f'{x = }'\n",
    );
    assert_ne!(dbg_compact.ast_hash, dbg_spaced.ast_hash);

    let expr_compact = parse_ok(
        "src/fmt.py",
        "def show(x: int) -> str:\n    return f'{x+1}'\n",
    );
    let expr_spaced = parse_ok(
        "src/fmt.py",
        "def show(x: int) -> str:\n    return f'{ x + 1 }'  # trailing\n",
    );
    assert_eq!(expr_compact.ast_hash, expr_spaced.ast_hash);

    let mut base = InMemoryTree::default();
    base.insert("src/badge.py", helper_v1.as_bytes().to_vec());
    base.insert(
        "tests/test_badge.py",
        b"from src.badge import render_badge\ndef test_badge():\n    assert render_badge(['x'], 4)\n"
            .to_vec(),
    );
    let graph = DependencyGraph::build(&base, None, GraphConfig::default());
    let keys_a = graph.compute_all_cache_keys(
        &BTreeMap::from([("BADGE_PREFIX".to_owned(), "v1".to_owned())]),
        ConfidenceTier::StrictImpacted,
    );
    let keys_b = graph.compute_all_cache_keys(
        &BTreeMap::from([("BADGE_PREFIX".to_owned(), "v2".to_owned())]),
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(keys_a.len(), 1);
    assert!(
        matches!(&keys_a[0].safety, CacheSafety::EnvDependentCacheable { env_keys } if env_keys == &vec!["BADGE_PREFIX".to_owned()]),
        "PEP 701 module must not be tainted by parse_fallback: {:?}",
        keys_a[0].safety
    );
    assert_ne!(keys_a[0].cache_key, keys_b[0].cache_key);
}

#[test]
fn pep695_and_pep696_type_param_defaults_participate_in_symbol_tia_pruning_and_cas_invalidation() {
    for (label, generic_decl, call_expr) in [
        (
            "TypeVar default on function",
            "def make_item[T: object = DefaultType](val: T) -> T:\n    return val\n",
            "make_item.__type_params__[0].__default__",
        ),
        (
            "TypeVarTuple default on class",
            "class TupleBox[*Ts = *tuple[DefaultType, int]]:\n    pass\ndef make_item():\n    return TupleBox\n",
            "make_item().__type_params__[0].__default__",
        ),
        (
            "ParamSpec default on PEP 695 type alias",
            "type Action[**P = [DefaultType, str]] = tuple[int, ...]\ndef make_item():\n    return Action\n",
            "make_item().__type_params__[0].__default__",
        ),
    ] {
        let hub_v1 = format!(
            "from defs import DefaultType\n\n{generic_decl}\ndef unrelated() -> int:\n    return 42\n"
        );
        let parsed_hub = parse_ok("hub.py", &hub_v1);
        assert!(
            parsed_hub.symbols.contains_key("make_item"),
            "{label}: expected make_item in symbol table"
        );

        let mut base = InMemoryTree::default();
        base.insert("defs.py", b"class DefaultType:\n    TAG = 'v1'\n".to_vec());
        base.insert("hub.py", hub_v1.into_bytes());
        base.insert(
            "tests/test_generic.py",
            format!(
                "from hub import make_item\ndef test_gen():\n    assert {call_expr} is not None\n"
            )
            .into_bytes(),
        );
        base.insert(
            "tests/test_unrelated.py",
            b"from hub import unrelated\ndef test_unrel():\n    assert unrelated() == 42\n"
                .to_vec(),
        );

        let mut candidate = base.clone();
        candidate.insert("defs.py", b"class DefaultType:\n    TAG = 'v2'\n".to_vec());

        let after = plan_python_tests(Some(&base), &candidate, None, &PlanOptions::default());
        assert!(
            after
                .selected_files
                .contains(&"tests/test_generic.py".to_owned()),
            "{label}: editing PEP 696 DefaultType must select test_generic.py, got {:?}",
            after.selected_files
        );
        if label != "TypeVarTuple default on class" {
            // Functions and PEP 695 `type` aliases do not execute class-creation MRO hooks at import
            // time, so unrelated hub importers remain cleanly pruned!
            assert!(
                !after
                    .selected_files
                    .contains(&"tests/test_unrelated.py".to_owned()),
                "{label}: unrelated hub importer should be pruned, got {:?}",
                after.selected_files
            );
        }

        for tier in [
            ConfidenceTier::StrictImpacted,
            ConfidenceTier::TransitiveImpacted,
            ConfidenceTier::FullVerified,
        ] {
            let opts = PlanOptions {
                tier,
                ..PlanOptions::default()
            };
            let p_before = plan_python_tests(Some(&base), &base, None, &opts);
            let p_after = plan_python_tests(Some(&base), &candidate, None, &opts);
            let k_before = p_before
                .cache_keys
                .iter()
                .find(|k| k.nodeid == "tests/test_generic.py::test_gen")
                .unwrap();
            let k_after = p_after
                .cache_keys
                .iter()
                .find(|k| k.nodeid == "tests/test_generic.py::test_gen")
                .unwrap();
            assert_ne!(
                k_before.cache_key, k_after.cache_key,
                "{label}: CAS key must invalidate on PEP 696 default change at {tier:?}"
            );
            assert!(!k_after.safety.is_tainted(), "{label}: unexpected taint");
        }
    }

    // Env reads and subprocess taints inside PEP 696 type-parameter defaults must also be tracked!
    let mut env_tree = InMemoryTree::default();
    env_tree.insert(
        "mod_env_tp.py",
        b"import os\ntype EnvAlias[T = os.getenv('TP_DEFAULT_ENV')] = list[T]\n".to_vec(),
    );
    env_tree.insert(
        "mod_taint_tp.py",
        b"import subprocess\ndef taint_fn[**P = [subprocess.run(['echo'])]]():\n    return 1\n"
            .to_vec(),
    );
    env_tree.insert(
        "tests/test_env_tp.py",
        b"from mod_env_tp import EnvAlias\ndef test_e():\n    assert EnvAlias is not None\n"
            .to_vec(),
    );
    env_tree.insert(
        "tests/test_taint_tp.py",
        b"from mod_taint_tp import taint_fn\ndef test_t():\n    assert taint_fn() == 1\n".to_vec(),
    );
    let g = DependencyGraph::build(&env_tree, None, GraphConfig::default());
    let keys: BTreeMap<String, _> = g
        .compute_all_cache_keys(
            &BTreeMap::from([("TP_DEFAULT_ENV".to_owned(), "1".to_owned())]),
            ConfidenceTier::StrictImpacted,
        )
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect();
    assert!(matches!(
        &keys["tests/test_env_tp.py::test_e"].safety,
        CacheSafety::EnvDependentCacheable { env_keys } if env_keys.iter().any(|k| k == "TP_DEFAULT_ENV")
    ));
    assert!(keys["tests/test_taint_tp.py::test_t"].safety.is_tainted());
}

#[test]
fn pep750_template_strings_distinguish_from_fstrings_preserve_expression_source_and_track_deps() {
    // 1. `t"..."` vs `f"..."` MUST produce distinct canonical AST digests.
    let f_parsed = parse_ok(
        "src/tmpl.py",
        "def build(x: int):\n    return f'hello {x!r:>6}'\n",
    );
    let t_parsed = parse_ok(
        "src/tmpl.py",
        "def build(x: int):\n    return t'hello {x!r:>6}'\n",
    );
    assert_ne!(f_parsed.ast_hash, t_parsed.ast_hash);

    // 2. PEP 750 exposes `Interpolation.expression` raw text at runtime (`t"{x + 1}"` -> `"x + 1"`
    //    vs `t"{x+1}"` -> `"x+1"`), so spacing inside `{...}` MUST change the AST digest, whereas
    //    comments/blank lines outside the t-string remain AST-invariant and implicit concatenation
    //    (`t"hello " t"{x}"` vs `t"hello {x}"`) coalesces identically!
    let t_spaced = parse_ok(
        "src/tmpl.py",
        "def build(x: int):\n    return t'val={x + 1}'\n",
    );
    let t_compact = parse_ok(
        "src/tmpl.py",
        "def build(x: int):\n    return t'val={x+1}'\n",
    );
    assert_ne!(
        t_spaced.ast_hash, t_compact.ast_hash,
        "PEP 750 Interpolation.expression text difference must alter canonical AST digest"
    );

    let t_commented = parse_ok(
        "src/tmpl.py",
        "# leading comment\n\ndef build(x: int):\n    return t\"val={x + 1}\"  # trailing\n",
    );
    assert_eq!(t_spaced.ast_hash, t_commented.ast_hash);

    let t_concat_a = parse_ok(
        "src/tmpl.py",
        "def build(x: int):\n    return t'hello ' t'{x}'\n",
    );
    let t_concat_b = parse_ok(
        "src/tmpl.py",
        "def build(x: int):\n    return t'hello {x}'\n",
    );
    assert_eq!(t_concat_a.ast_hash, t_concat_b.ast_hash);

    let t_dbg_a = parse_ok("src/tmpl.py", "def build(x: int):\n    return t'{x=}'\n");
    let t_dbg_b = parse_ok("src/tmpl.py", "def build(x: int):\n    return t'{x = }'\n");
    assert_ne!(t_dbg_a.ast_hash, t_dbg_b.ast_hash);

    // Leading and trailing whitespace inside `{...}` (`t'{x}'` vs `t'{ x}'` vs `t'{x }'`) is
    // preserved verbatim on `Interpolation.expression` in Python 3.14 and MUST alter AST digests,
    // TIA selection, and CAS cache keys.
    let t_bare = parse_ok("src/tmpl.py", "def build(x: int):\n    return t'{x}'\n");
    let t_lead = parse_ok("src/tmpl.py", "def build(x: int):\n    return t'{ x}'\n");
    let t_trail = parse_ok("src/tmpl.py", "def build(x: int):\n    return t'{x }'\n");
    let t_both = parse_ok("src/tmpl.py", "def build(x: int):\n    return t'{ x }'\n");
    assert_ne!(t_bare.ast_hash, t_lead.ast_hash);
    assert_ne!(t_bare.ast_hash, t_trail.ast_hash);
    assert_ne!(t_lead.ast_hash, t_trail.ast_hash);
    assert_ne!(t_both.ast_hash, t_lead.ast_hash);
    assert_ne!(t_both.ast_hash, t_trail.ast_hash);

    // Trailing `#` comments containing `!`, `:`, or `=` inside multiline t-string interpolations
    // must be stripped without confusing conversion/format-spec delimiters (`expression == ' x '`).
    let t_comment_bang_a = parse_ok(
        "src/tmpl.py",
        "def build(x: int):\n    return t'''{ x !r # bang ! and : and = after\n }'''\n",
    );
    let t_comment_bang_b = parse_ok(
        "src/tmpl.py",
        "def build(x: int):\n    return t'''{ x !r # different comment\n }'''\n",
    );
    let t_no_comment_repr = parse_ok("src/tmpl.py", "def build(x: int):\n    return t'{ x !r}'\n");
    assert_eq!(t_comment_bang_a.ast_hash, t_comment_bang_b.ast_hash);
    assert_eq!(t_comment_bang_a.ast_hash, t_no_comment_repr.ast_hash);

    let mut ws_base = InMemoryTree::default();
    ws_base.insert(
        "src/tmpl.py",
        b"def build(x: int):\n    return t'{x}'\n".to_vec(),
    );
    ws_base.insert(
        "tests/test_tmpl.py",
        b"from src.tmpl import build\ndef test_t():\n    assert build(1) is not None\n".to_vec(),
    );
    let mut ws_cand = ws_base.clone();
    ws_cand.insert(
        "src/tmpl.py",
        b"def build(x: int):\n    return t'{ x}'\n".to_vec(),
    );
    let ws_before = plan_python_tests(Some(&ws_base), &ws_base, None, &PlanOptions::default());
    let ws_after = plan_python_tests(Some(&ws_base), &ws_cand, None, &PlanOptions::default());
    assert_eq!(
        ws_after.selected_files,
        vec!["tests/test_tmpl.py".to_owned()]
    );
    assert_ne!(
        ws_before.cache_keys[0].cache_key,
        ws_after.cache_keys[0].cache_key
    );

    // 3. Dependencies (symbols, env vars, asset paths, taints) inside t-string interpolations and
    //    format specs propagate into TIA selection and CAS keys.
    let mut base = InMemoryTree::default();
    base.insert("config/sql_header.sql", b"SELECT 1;\n".to_vec());
    base.insert(
        "src/query.py",
        b"import os\nWIDTH = 8\ndef render_query(user_id: int):\n    hdr = open('config/sql_header.sql').read()\n    return t'/* {hdr} */ SELECT * FROM users WHERE id = {user_id:{WIDTH}} AND tenant = {os.getenv(\"TENANT_ID\")}'\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_query.py",
        b"from src.query import render_query\ndef test_q():\n    assert render_query(7) is not None\n"
            .to_vec(),
    );

    let mut sql_edited = base.clone();
    sql_edited.insert("config/sql_header.sql", b"SELECT 2;\n".to_vec());
    let plan_before = plan_python_tests(Some(&base), &base, None, &PlanOptions::default());
    let plan_after = plan_python_tests(Some(&base), &sql_edited, None, &PlanOptions::default());
    assert_eq!(
        plan_after.selected_files,
        vec!["tests/test_query.py".to_owned()]
    );
    assert_ne!(
        plan_before.cache_keys[0].cache_key,
        plan_after.cache_keys[0].cache_key
    );
    assert!(matches!(
        &plan_after.cache_keys[0].safety,
        CacheSafety::EnvDependentCacheable { env_keys } if env_keys == &vec!["TENANT_ID".to_owned()]
    ));
}

#[test]
fn pep758_unparenthesized_except_parses_cleanly_while_unparenthesized_as_clause_fails_closed() {
    let unparen = r#"from errors import CustomErrA, CustomErrB

def handle(op) -> str:
    try:
        return op()
    except CustomErrA, CustomErrB:
        return "handled"
"#;
    let paren = r#"from errors import CustomErrA, CustomErrB

def handle(op) -> str:
    try:
        return op()
    except (CustomErrA, CustomErrB):
        return "handled"
"#;
    let parsed_unparen = parse_ok("src/handler.py", unparen);
    let parsed_paren = parse_ok("src/handler.py", paren);
    assert_eq!(
        parsed_unparen.ast_hash, parsed_paren.ast_hash,
        "PEP 758 `except A, B:` and `except (A, B):` have identical runtime AST semantics"
    );
    assert!(
        parsed_unparen.symbols["handle"]
            .referenced_names
            .contains("CustomErrA")
            && parsed_unparen.symbols["handle"]
                .referenced_names
                .contains("CustomErrB")
    );

    // `except* ValueError, TypeError:` is also valid in PEP 758!
    let try_star = "def handle_group(op):\n    try:\n        op()\n    except* ValueError, TypeError:\n        pass\n";
    let _ = parse_ok("src/group_handler.py", try_star);

    // PEP 758 still requires parentheses when `as target` is used (`except A, B as exc:` is a SyntaxError!),
    // and Python 2 `except ValueError, exc:` without parens is parsed as 2-element tuple in 3.14 only when
    // there is no `as`; verify `except ValueError, TypeError as exc:` fails closed to `parse_fallback`!
    let invalid_as = parse_python_file(
        "src/bad_except.py",
        b"try:\n    pass\nexcept ValueError, TypeError as exc:\n    pass\n",
        "raw-bad",
        &PyrnConfig::default(),
    );
    assert!(
        invalid_as.parse_fallback,
        "unparenthesized `except A, B as exc:` is a SyntaxError under PEP 758 and must fail closed"
    );

    // Unreleased Python 3.15 PEP 810 `lazy import` must remain fail-closed (`parse_fallback = true`)
    // under the Python 3.14 target version until lazy-import semantics are modeled.
    let py315_lazy = parse_python_file(
        "src/lazy_imp.py",
        b"lazy import json\n",
        "raw-lazy",
        &PyrnConfig::default(),
    );
    assert!(py315_lazy.parse_fallback);

    // Verify symbol TIA invalidation across PEP 758 exception types.
    let mut base = InMemoryTree::default();
    base.insert(
        "errors.py",
        b"class CustomErrA(Exception):\n    CODE = 1\nclass CustomErrB(Exception):\n    CODE = 2\nclass UnusedErr(Exception):\n    CODE = 3\n"
            .to_vec(),
    );
    base.insert("handler.py", unparen.as_bytes().to_vec());
    base.insert(
        "tests/test_handler.py",
        b"from handler import handle\ndef test_h():\n    assert handle(lambda: 'ok') == 'ok'\n"
            .to_vec(),
    );

    let mut edit_used = base.clone();
    edit_used.insert(
        "errors.py",
        b"class CustomErrA(Exception):\n    CODE = 1\nclass CustomErrB(Exception):\n    CODE = 99\nclass UnusedErr(Exception):\n    CODE = 3\n"
            .to_vec(),
    );
    let plan_used = plan_python_tests(Some(&base), &edit_used, None, &PlanOptions::default());
    assert_eq!(
        plan_used.selected_files,
        vec!["tests/test_handler.py".to_owned()]
    );

    let mut edit_unused = base.clone();
    edit_unused.insert(
        "errors.py",
        b"class CustomErrA(Exception):\n    CODE = 1\nclass CustomErrB(Exception):\n    CODE = 2\nclass UnusedErr(Exception):\n    CODE = 99\n"
            .to_vec(),
    );
    let plan_unused = plan_python_tests(Some(&base), &edit_unused, None, &PlanOptions::default());
    assert!(
        plan_unused.selected_files.is_empty(),
        "editing unreferenced exception class should not select PEP 758 handler test: {:?}",
        plan_unused.selected_files
    );
}
