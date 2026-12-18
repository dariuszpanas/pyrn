//! Static detection of transactional Django DB test files for `pytest-django` ordering parity.

use super::matches_pytest_name_pattern;
use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{Decorator, Expr, ExprCall, Number, Parameters, Stmt};
use std::collections::{HashMap, HashSet};

pub(super) const UNAMBIGUOUS_TRANSACTIONAL_FIXTURES: &[&str] =
    &["transactional_db", "django_db_reset_sequences"];

pub(super) const CONTEXTUAL_TRANSACTIONAL_FIXTURE: &str = "live_server";

const TRANSACTIONAL_TESTCASE_BASES: &[&str] = &[
    "TransactionTestCase",
    "APITransactionTestCase",
    "LiveServerTestCase",
    "StaticLiveServerTestCase",
    "ChannelsLiveServerTestCase",
];

pub(super) fn is_transactional_fixture_name(name: &str, django_context: bool) -> bool {
    UNAMBIGUOUS_TRANSACTIONAL_FIXTURES.contains(&name)
        || (django_context && name == CONTEXTUAL_TRANSACTIONAL_FIXTURE)
}

fn might_have_transactional_django_db(content: &str, django_context: bool) -> bool {
    content.contains("django_db")
        || content.contains("transactional_db")
        || content.contains("TransactionTestCase")
        || content.contains("LiveServerTestCase")
        || (django_context && content.contains("live_server"))
}

/// Statically detect whether a Python test file uses transactional Django DB semantics:
/// - `@pytest.mark.django_db(...)` / `pytestmark = ...` with `transaction=True` or
///   `reset_sequences=True` (keyword or positional),
/// - fixture parameters, `@pytest.mark.usefixtures(...)`, or `request.getfixturevalue(...)`
///   requesting `transactional_db`, `django_db_reset_sequences`, or (in Django context)
///   `live_server`,
/// - class bases `TransactionTestCase`, `APITransactionTestCase`, `LiveServerTestCase`,
///   `StaticLiveServerTestCase`, or `ChannelsLiveServerTestCase` (unqualified, dotted, or
///   locally aliased).
pub(crate) fn has_transactional_django_db(
    content: &str,
    django_context: bool,
    python_functions: &[String],
) -> bool {
    if !might_have_transactional_django_db(content, django_context) {
        return false;
    }
    let Ok(parsed) = ruff_python_parser::parse_module(content) else {
        return false;
    };
    let mut finder = TransactionalDjangoFinder::new(django_context, python_functions);
    finder.visit_body(&parsed.syntax().body);
    finder.found
}

struct TransactionalDjangoFinder<'a> {
    django_context: bool,
    python_functions: &'a [String],
    found: bool,
    in_class: bool,
    in_function: bool,
    in_conditional: bool,
    django_db_aliases: HashSet<String>,
    usefixtures_aliases: HashSet<String>,
    transactional_base_aliases: HashSet<String>,
    bool_constants: HashMap<String, bool>,
}

impl<'a> TransactionalDjangoFinder<'a> {
    fn new(django_context: bool, python_functions: &'a [String]) -> Self {
        let mut django_db_aliases = HashSet::new();
        django_db_aliases.insert("django_db".to_owned());
        let mut usefixtures_aliases = HashSet::new();
        usefixtures_aliases.insert("usefixtures".to_owned());
        Self {
            django_context,
            python_functions,
            found: false,
            in_class: false,
            in_function: false,
            in_conditional: false,
            django_db_aliases,
            usefixtures_aliases,
            transactional_base_aliases: HashSet::new(),
            bool_constants: HashMap::new(),
        }
    }

    fn is_transactional_fixture(&self, name: &str) -> bool {
        is_transactional_fixture_name(name, self.django_context)
    }

    fn is_django_db_mark_ref(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Attribute(attr) => attr.attr.as_str() == "django_db",
            Expr::Name(name) => self.django_db_aliases.contains(name.id.as_str()),
            _ => false,
        }
    }

    fn is_usefixtures_mark_ref(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Attribute(attr) => attr.attr.as_str() == "usefixtures",
            Expr::Name(name) => self.usefixtures_aliases.contains(name.id.as_str()),
            _ => false,
        }
    }

    fn is_transactional_base_expr(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Name(name) => {
                let id = name.id.as_str();
                TRANSACTIONAL_TESTCASE_BASES.contains(&id)
                    || self.transactional_base_aliases.contains(id)
            }
            Expr::Attribute(attr) => TRANSACTIONAL_TESTCASE_BASES.contains(&attr.attr.as_str()),
            _ => false,
        }
    }

    fn eval_flag_truthiness(&self, expr: &Expr) -> Option<bool> {
        match expr {
            Expr::BooleanLiteral(b) => Some(b.value),
            Expr::NoneLiteral(_) => Some(false),
            Expr::NumberLiteral(n) => Some(match &n.value {
                Number::Int(i) => i.as_i64() != Some(0),
                Number::Float(f) => *f != 0.0,
                Number::Complex { real, imag } => *real != 0.0 || *imag != 0.0,
            }),
            Expr::Name(n) => self.bool_constants.get(n.id.as_str()).copied(),
            _ => None,
        }
    }

    fn call_is_transactional_django_db(&self, call: &ExprCall) -> bool {
        if !self.is_django_db_mark_ref(call.func.as_ref()) {
            return false;
        }
        // Starred / double-starred expansion on `django_db(...)` cannot statically prove
        // `transaction=False`, so fail safe into transactional ordering.
        if call
            .arguments
            .args
            .iter()
            .any(|a| matches!(a, Expr::Starred(_)))
            || call.arguments.keywords.iter().any(|k| k.arg.is_none())
        {
            return true;
        }
        // `pytest.mark.django_db(transaction=False, reset_sequences=False, databases=None,
        //                        serialized_rollback=False, available_apps=None)`
        // Only `transaction` (arg 0) and `reset_sequences` (arg 1) enable transactional mode
        // in `pytest-django`; `serialized_rollback` alone still uses ordinary `TestCase` / `db`.
        for idx in [0usize, 1] {
            if let Some(arg) = call.arguments.args.get(idx)
                && self.eval_flag_truthiness(arg) != Some(false)
            {
                return true;
            }
        }
        for kw in &call.arguments.keywords {
            if matches!(kw.arg.as_deref(), Some("transaction" | "reset_sequences"))
                && self.eval_flag_truthiness(&kw.value) != Some(false)
            {
                return true;
            }
        }
        false
    }

    fn call_requests_transactional_fixture(&self, call: &ExprCall) -> bool {
        if self.is_usefixtures_mark_ref(call.func.as_ref()) {
            return call.arguments.args.iter().any(|arg| {
                matches!(
                    arg,
                    Expr::StringLiteral(s) if self.is_transactional_fixture(s.value.to_str())
                )
            });
        }
        if let Expr::Attribute(attr) = call.func.as_ref()
            && attr.attr.as_str() == "getfixturevalue"
        {
            let target = call
                .arguments
                .args
                .first()
                .or_else(|| call.arguments.find_keyword("argname").map(|k| &k.value));
            return matches!(
                target,
                Some(Expr::StringLiteral(s)) if self.is_transactional_fixture(s.value.to_str())
            );
        }
        false
    }

    fn check_parameters(&mut self, params: &Parameters) {
        let all_params = params
            .posonlyargs
            .iter()
            .chain(params.args.iter())
            .chain(params.kwonlyargs.iter());
        for p in all_params {
            if self.is_transactional_fixture(p.parameter.name.as_str()) {
                self.found = true;
                return;
            }
        }
    }

    fn record_binding(&mut self, target_name: &str, value: &Expr) {
        if self.in_class || self.in_function {
            return;
        }
        if self.is_django_db_mark_ref(value) {
            self.django_db_aliases.insert(target_name.to_owned());
        } else {
            self.django_db_aliases.remove(target_name);
        }
        if self.is_usefixtures_mark_ref(value) {
            self.usefixtures_aliases.insert(target_name.to_owned());
        } else {
            self.usefixtures_aliases.remove(target_name);
        }
        if self.is_transactional_base_expr(value) {
            self.transactional_base_aliases
                .insert(target_name.to_owned());
        } else {
            self.transactional_base_aliases.remove(target_name);
        }
        if !self.in_conditional {
            if let Expr::BooleanLiteral(b) = value {
                self.bool_constants.insert(target_name.to_owned(), b.value);
            } else {
                self.bool_constants.remove(target_name);
            }
        } else {
            self.bool_constants.remove(target_name);
        }
    }
}

fn is_type_checking_guard(expr: &Expr) -> bool {
    match expr {
        Expr::Name(n) => n.id.as_str() == "TYPE_CHECKING",
        Expr::Attribute(a) => a.attr.as_str() == "TYPE_CHECKING",
        _ => false,
    }
}

fn is_fixture_decorator(dec: &Decorator) -> bool {
    let target = match &dec.expression {
        Expr::Call(call) => call.func.as_ref(),
        other => other,
    };
    match target {
        Expr::Name(n) => matches!(n.id.as_str(), "fixture" | "yield_fixture"),
        Expr::Attribute(a) => matches!(a.attr.as_str(), "fixture" | "yield_fixture"),
        _ => false,
    }
}

impl<'a> Visitor<'a> for TransactionalDjangoFinder<'_> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        if self.found {
            return;
        }
        match stmt {
            Stmt::If(if_stmt) => {
                if is_type_checking_guard(&if_stmt.test) {
                    for clause in &if_stmt.elif_else_clauses {
                        self.visit_body(&clause.body);
                    }
                    return;
                }
                let prev_cond = self.in_conditional;
                self.in_conditional = true;
                visitor::walk_stmt(self, stmt);
                self.in_conditional = prev_cond;
            }
            Stmt::ImportFrom(imp) => {
                for alias in &imp.names {
                    let orig = alias.name.as_str();
                    let local = alias.asname.as_ref().unwrap_or(&alias.name).as_str();
                    if orig == "django_db" {
                        self.django_db_aliases.insert(local.to_owned());
                    } else if orig == "usefixtures" {
                        self.usefixtures_aliases.insert(local.to_owned());
                    } else if TRANSACTIONAL_TESTCASE_BASES.contains(&orig) {
                        self.transactional_base_aliases.insert(local.to_owned());
                    }
                }
            }
            Stmt::Assign(assign) => {
                self.visit_expr(&assign.value);
                if self.found {
                    return;
                }
                for target in &assign.targets {
                    if let Expr::Name(n) = target {
                        self.record_binding(n.id.as_str(), &assign.value);
                    }
                }
            }
            Stmt::AnnAssign(assign) => {
                if let Some(value) = &assign.value {
                    self.visit_expr(value);
                    if self.found {
                        return;
                    }
                    if let Expr::Name(n) = assign.target.as_ref() {
                        self.record_binding(n.id.as_str(), value);
                    }
                }
            }
            Stmt::ClassDef(cls) => {
                for dec in &cls.decorator_list {
                    self.visit_expr(&dec.expression);
                    if self.found {
                        return;
                    }
                }
                for base in cls.bases() {
                    if self.is_transactional_base_expr(base) {
                        self.found = true;
                        return;
                    }
                    self.visit_expr(base);
                    if self.found {
                        return;
                    }
                }
                let prev_class = self.in_class;
                self.in_class = true;
                self.visit_body(&cls.body);
                self.in_class = prev_class;
            }
            Stmt::FunctionDef(def) => {
                for dec in &def.decorator_list {
                    self.visit_expr(&dec.expression);
                    if self.found {
                        return;
                    }
                }
                let is_fixture = def.decorator_list.iter().any(is_fixture_decorator);
                let is_test = !self.in_function
                    && (matches_pytest_name_pattern(
                        def.name.as_str(),
                        self.python_functions,
                        "test_",
                    ) || (self.in_class && def.name.as_str().starts_with("test")));
                if is_fixture || is_test {
                    self.check_parameters(&def.parameters);
                    if self.found {
                        return;
                    }
                }
                if !self.in_class && !self.in_function {
                    self.django_db_aliases.remove(def.name.as_str());
                    self.usefixtures_aliases.remove(def.name.as_str());
                }
                let prev_fn = self.in_function;
                self.in_function = true;
                self.visit_body(&def.body);
                self.in_function = prev_fn;
            }
            _ => visitor::walk_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        if self.found {
            return;
        }
        if let Expr::Call(call) = expr
            && (self.call_is_transactional_django_db(call)
                || self.call_requests_transactional_fixture(call))
        {
            self.found = true;
            return;
        }
        visitor::walk_expr(self, expr);
    }
}

#[cfg(test)]
mod tests {
    use super::has_transactional_django_db;
    use crate::discovery::discover_test_files;
    use crate::protocol::ResourceLane;
    use pyrn_core::config::PyrnConfig;
    use std::fs;

    fn detect(src: &str) -> bool {
        has_transactional_django_db(src, true, &[])
    }

    #[test]
    fn detects_django_db_marker_keyword_and_positional_flags() {
        assert!(detect(
            "@pytest.mark.django_db(transaction=True)\ndef test_tx(): pass\n"
        ));
        assert!(detect(
            "@pytest.mark.django_db(reset_sequences=True)\ndef test_rs(): pass\n"
        ));
        assert!(detect(
            "@pytest.mark.django_db(transaction=True, serialized_rollback=True)\ndef test_tx_sr(): pass\n"
        ));
        assert!(detect(
            "@pytest.mark.django_db(reset_sequences=True, serialized_rollback=True)\ndef test_rs_sr(): pass\n"
        ));
        assert!(detect(
            "@pytest.mark.django_db(True)\ndef test_pos_tx(): pass\n"
        ));
        assert!(detect(
            "@pytest.mark.django_db(False, True)\ndef test_pos_rs(): pass\n"
        ));
        assert!(detect(
            "@pytest.mark.django_db(True, False, '__all__', True)\ndef test_pos_tx_sr(): pass\n"
        ));
        assert!(detect(
            "from pytest import mark\n@mark.django_db(transaction=True)\ndef test_m(): pass\n"
        ));
        assert!(detect(
            "tx_db = pytest.mark.django_db\n@tx_db(True)\ndef test_alias(): pass\n"
        ));
        assert!(detect(
            "@pytest.mark.parametrize('x', [pytest.param(1, marks=pytest.mark.django_db(transaction=True))])\ndef test_p(x): pass\n"
        ));
    }

    #[test]
    fn does_not_falsely_flag_ordinary_django_db_markers() {
        assert!(!detect("@pytest.mark.django_db\ndef test_ord(): pass\n"));
        assert!(!detect("@pytest.mark.django_db()\ndef test_ord(): pass\n"));
        assert!(!detect(
            "@pytest.mark.django_db(transaction=False)\ndef test_ord(): pass\n"
        ));
        assert!(!detect(
            "@pytest.mark.django_db(False)\ndef test_ord(): pass\n"
        ));
        assert!(!detect(
            "@pytest.mark.django_db(databases='__all__')\ndef test_ord(): pass\n"
        ));
        assert!(!detect(
            "@pytest.mark.django_db(serialized_rollback=True)\ndef test_sr_only(): pass\n"
        ));
        assert!(!detect(
            "@pytest.mark.django_db(False, False, '__all__', True)\ndef test_pos_sr_only(): pass\n"
        ));
        assert!(!detect(
            "@pytest.mark.django_db(transaction=False, reset_sequences=False, serialized_rollback=True)\ndef test_ord_sr(): pass\n"
        ));
        assert!(!detect(
            "pytestmark = pytest.mark.django_db\ndef test_ord(): pass\n"
        ));
        assert!(!detect(
            "pytestmark = [pytest.mark.django_db(transaction=False)]\ndef test_ord(): pass\n"
        ));
    }

    #[test]
    fn detects_module_and_class_pytestmark_assignments() {
        assert!(detect(
            "pytestmark = pytest.mark.django_db(transaction=True)\ndef test_a(): pass\n"
        ));
        assert!(detect(
            "pytestmark = [pytest.mark.unit, pytest.mark.django_db(True)]\ndef test_a(): pass\n"
        ));
        assert!(detect(
            "pytestmark = (pytest.mark.django_db(reset_sequences=True),)\ndef test_a(): pass\n"
        ));
        assert!(detect(
            "class TestMod:\n    pytestmark = pytest.mark.django_db(transaction=True)\n    def test_a(self): pass\n"
        ));
    }

    #[test]
    fn detects_transactional_fixtures_and_respects_django_context_for_live_server() {
        assert!(detect("def test_a(transactional_db): pass\n"));
        assert!(detect("def test_a(django_db_reset_sequences): pass\n"));
        assert!(detect(
            "def test_a(transactional_db, django_db_serialized_rollback): pass\n"
        ));
        assert!(!detect("def test_a(django_db_serialized_rollback): pass\n"));
        assert!(!detect(
            "@pytest.mark.usefixtures('django_db_serialized_rollback')\ndef test_a(): pass\n"
        ));
        assert!(detect("def test_a(live_server): pass\n"));
        assert!(!has_transactional_django_db(
            "def test_a(live_server): pass\n",
            false,
            &[]
        ));
        assert!(detect(
            "@pytest.mark.usefixtures('transactional_db')\ndef test_a(): pass\n"
        ));
        assert!(detect(
            "pytestmark = pytest.mark.usefixtures('other', 'django_db_reset_sequences')\ndef test_a(): pass\n"
        ));
        assert!(detect(
            "def test_a(request):\n    request.getfixturevalue('transactional_db')\n"
        ));
        assert!(detect(
            "@pytest.fixture\ndef local_tx(transactional_db):\n    return transactional_db\ndef test_a(local_tx): pass\n"
        ));
        assert!(!detect("def test_a(db, admin_client, admin_user): pass\n"));
        assert!(!detect(
            "def _helper(live_server):\n    return live_server\ndef test_a(db): pass\n"
        ));
    }

    #[test]
    fn detects_transactional_testcase_bases_and_ignores_ordinary_testcase_and_strings() {
        assert!(detect(
            "from django.test import TransactionTestCase\nclass TestA(TransactionTestCase): pass\n"
        ));
        assert!(detect(
            "import django.test\nclass TestA(django.test.TransactionTestCase): pass\n"
        ));
        assert!(detect(
            "from rest_framework.test import APITransactionTestCase\nclass TestA(APITransactionTestCase): pass\n"
        ));
        assert!(detect(
            "import rest_framework.test\nclass TestA(rest_framework.test.APITransactionTestCase): pass\n"
        ));
        assert!(detect("class TestA(LiveServerTestCase): pass\n"));
        assert!(detect("class TestA(StaticLiveServerTestCase): pass\n"));
        assert!(detect("class TestA(ChannelsLiveServerTestCase): pass\n"));
        assert!(detect(
            "from django.test import TransactionTestCase as TxBase\nclass TestA(TxBase): pass\n"
        ));

        assert!(!detect(
            "from django.test import TestCase\nclass TestA(TestCase): pass\n"
        ));
        assert!(!detect(
            "import django.test\nclass TestA(django.test.TestCase): pass\n"
        ));
        assert!(!detect(
            "from rest_framework.test import APITestCase\nclass TestA(APITestCase): pass\n"
        ));
        assert!(!detect(
            "import unittest\nclass TestA(unittest.TestCase): pass\n"
        ));
        assert!(!detect(
            "# @pytest.mark.django_db(transaction=True)\nDOC = 'TransactionTestCase transactional_db'\ndef test_plain(db): pass\n"
        ));
        assert!(!detect(
            "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from django.test import TransactionTestCase\n    class Stub(TransactionTestCase): pass\ndef test_plain(db): pass\n"
        ));
    }

    #[test]
    fn discovery_propagates_transactional_conftest_fixtures_without_poisoning_ordinary_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\nDJANGO_SETTINGS_MODULE = app.settings\ntestpaths = tests\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/conftest.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def seed_tx(transactional_db):\n",
                "    return transactional_db\n",
                "@pytest.fixture(autouse=True)\n",
                "def conditional_marker_hook(request):\n",
                "    if request.node.get_closest_marker('use_tx'):\n",
                "        request.getfixturevalue('transactional_db')\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/test_via_conftest.py"),
            "def test_uses_conftest_tx(seed_tx):\n    assert seed_tx is not None\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_ordinary_db.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_ord():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_direct_tx.py"),
            "import pytest\n@pytest.mark.django_db(transaction=True)\ndef test_tx():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_serialized_rollback_only.py"),
            "import pytest\n@pytest.mark.django_db(serialized_rollback=True)\ndef test_sr(django_db_serialized_rollback):\n    assert True\n",
        )
        .unwrap();

        let files = discover_test_files(root, &[], None, &PyrnConfig::default()).expect("discover");
        let by_path = |rel: &str| {
            files
                .iter()
                .find(|f| f.rel_path == rel)
                .unwrap_or_else(|| panic!("missing {rel}"))
        };

        let via_cf = by_path("tests/test_via_conftest.py");
        assert_eq!(via_cf.lane, ResourceLane::SqliteDjango);
        assert!(via_cf.has_transactional_django_db);

        let ord = by_path("tests/test_ordinary_db.py");
        assert_eq!(ord.lane, ResourceLane::SqliteDjango);
        assert!(
            !ord.has_transactional_django_db,
            "conditional autouse conftest hook must not falsely flag ordinary django_db files"
        );

        let direct = by_path("tests/test_direct_tx.py");
        assert_eq!(direct.lane, ResourceLane::SqliteDjango);
        assert!(direct.has_transactional_django_db);

        let sr_only = by_path("tests/test_serialized_rollback_only.py");
        assert_eq!(sr_only.lane, ResourceLane::SqliteDjango);
        assert!(
            !sr_only.has_transactional_django_db,
            "serialized_rollback alone uses ordinary TestCase/db and must stay in the ordinary tier"
        );
    }
}
