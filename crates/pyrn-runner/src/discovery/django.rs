//! Static detection of transactional vs ordinary Django DB test files for `pytest-django`
//! ordering and worker-isolation parity.

use super::matches_pytest_name_pattern;
use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{Decorator, Expr, ExprCall, Number, Parameters, Stmt};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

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

const ORDINARY_TESTCASE_BASES: &[&str] = &[
    "TestCase",
    "APITestCase",
    "SimpleTestCase",
    "APISimpleTestCase",
];

/// Static classification of a Python test file's Django DB transaction usage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TransactionalDjangoClassification {
    /// True when any test or active fixture in the file uses transactional Django DB semantics.
    pub has_transactional_django_db: bool,
    /// True only when `has_transactional_django_db` is true AND every collected test in the file
    /// is statically proven to execute in transactional mode (no ordinary `django_db` tests
    /// possible, so the file never depends on surviving session-seeded rows from prior units).
    pub all_tests_transactional: bool,
}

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

const ANCESTOR_COLLECTION_HOOK_NAMES: &[&str] = &[
    "pytest_generate_tests",
    "pytest_itemcollected",
    "pytest_collection_modifyitems",
    "pytest_pycollect_makeitem",
    "pytest_pycollect_makemodule",
    "pytest_collect_file",
    "pytest_collection",
    "pytest_plugin_registered",
];

/// Return `true` when a `conftest.py` or pytest plugin module defines, imports, or binds any
/// pytest collection/parametrization/item-mutating hook (excluding `pytest_collection_finish`,
/// which runs after collection without parametrizing items), or fails to parse cleanly.
pub(super) fn module_has_collection_hooks(content: &str) -> bool {
    let Ok(parsed) = ruff_python_parser::parse_module(content) else {
        return true;
    };
    if !content.contains("pytest_") {
        return false;
    }
    struct HookFinder {
        found: bool,
        in_function: bool,
    }
    impl HookFinder {
        fn is_hook_name(name: &str) -> bool {
            ANCESTOR_COLLECTION_HOOK_NAMES.contains(&name)
        }
        fn check_target(&mut self, target: &Expr) {
            match target {
                Expr::Name(n) if Self::is_hook_name(n.id.as_str()) => self.found = true,
                Expr::Attribute(a) if Self::is_hook_name(a.attr.as_str()) => self.found = true,
                Expr::Tuple(t) => {
                    for elt in &t.elts {
                        self.check_target(elt);
                    }
                }
                Expr::List(l) => {
                    for elt in &l.elts {
                        self.check_target(elt);
                    }
                }
                Expr::Starred(s) => self.check_target(&s.value),
                _ => {}
            }
        }
    }
    impl<'a> Visitor<'a> for HookFinder {
        fn visit_stmt(&mut self, stmt: &'a Stmt) {
            if self.found {
                return;
            }
            match stmt {
                Stmt::If(if_stmt) if is_type_checking_guard(&if_stmt.test) => {
                    for clause in &if_stmt.elif_else_clauses {
                        self.visit_body(&clause.body);
                    }
                }
                Stmt::FunctionDef(def) => {
                    if !self.in_function && Self::is_hook_name(def.name.as_str()) {
                        self.found = true;
                        return;
                    }
                    let prev = self.in_function;
                    self.in_function = true;
                    self.visit_body(&def.body);
                    self.in_function = prev;
                }
                Stmt::Import(imp) if !self.in_function => {
                    for alias in &imp.names {
                        let local = alias
                            .asname
                            .as_ref()
                            .map(|a| a.as_str())
                            .unwrap_or_else(|| alias.name.as_str().split('.').next().unwrap_or(""));
                        if Self::is_hook_name(local) {
                            self.found = true;
                            return;
                        }
                    }
                }
                Stmt::ImportFrom(imp) if !self.in_function => {
                    for alias in &imp.names {
                        let local = alias.asname.as_ref().unwrap_or(&alias.name).as_str();
                        if Self::is_hook_name(local) {
                            self.found = true;
                            return;
                        }
                    }
                }
                Stmt::Assign(assign) if !self.in_function => {
                    for target in &assign.targets {
                        self.check_target(target);
                    }
                }
                Stmt::AnnAssign(assign) if !self.in_function && assign.value.is_some() => {
                    self.check_target(&assign.target);
                }
                _ => visitor::walk_stmt(self, stmt),
            }
        }
    }
    let mut finder = HookFinder {
        found: false,
        in_function: false,
    };
    finder.visit_body(&parsed.syntax().body);
    finder.found
}

/// Ancestor `conftest.py` transactional fixture metadata supplied to file classification.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConftestTransactionalContext<'a> {
    /// All conftest fixture names that may reach a transactional fixture (directly,
    /// transitively, or conditionally via `request.getfixturevalue(...)`).
    pub transactional_names: &'a BTreeSet<String>,
    /// Conftest fixture names statically proven to unconditionally reach a transactional
    /// fixture via parameter dependencies (without `getfixturevalue` or ancestor shadowing).
    pub unconditional_names: &'a BTreeSet<String>,
    /// Conftest `autouse` fixture names that may reach a transactional fixture (including
    /// conditional `getfixturevalue` autouse fixtures).
    pub autouse_names: &'a BTreeSet<String>,
    /// Conftest `autouse=True` fixture names statically proven to unconditionally apply to
    /// every test unless shadowed by the test module or a test class.
    pub unconditional_autouse_names: &'a BTreeSet<String>,
    /// True when any ancestor `conftest.py` or loaded `pytest_plugins` / `-p` plugin defines a
    /// collection/parametrization/marker-mutating hook (or dynamic/unverified plugin
    /// registration) that can override fixtures, prune transactional dependencies, or mutate
    /// items/marks at collection time.
    pub has_ancestor_collection_hooks: bool,
}

/// Statically detect whether a Python test file uses transactional Django DB semantics.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn has_transactional_django_db(
    content: &str,
    django_context: bool,
    python_functions: &[String],
) -> bool {
    let empty = BTreeSet::new();
    let conftest = ConftestTransactionalContext {
        transactional_names: &empty,
        unconditional_names: &empty,
        autouse_names: &empty,
        unconditional_autouse_names: &empty,
        has_ancestor_collection_hooks: false,
    };
    classify_transactional_django_db_with_context(
        content,
        django_context,
        python_functions,
        &[],
        &[],
        &conftest,
    )
    .has_transactional_django_db
}

/// Statically classify whether a Python test file uses transactional Django DB semantics and
/// whether all tests in the file are provably transactional (as opposed to a mixed file that
/// contains ordinary `django_db` tests alongside transactional tests):
/// - `@pytest.mark.django_db(...)` / `pytestmark = ...` with `transaction=True` or
///   `reset_sequences=True` (keyword or positional),
/// - active fixtures (test parameters, `@pytest.mark.usefixtures(...)`, `pytestmark`
///   `usefixtures`, ini `usefixtures`, `request.getfixturevalue(...)`, `autouse=True`
///   local fixtures, and ancestor `conftest.py` autouse fixtures) transitively reaching
///   `transactional_db`, `django_db_reset_sequences`, (in Django context) `live_server`,
///   or a conftest transactional fixture,
/// - class bases `TransactionTestCase`, `APITransactionTestCase`, `LiveServerTestCase`,
///   `StaticLiveServerTestCase`, or `ChannelsLiveServerTestCase` (unqualified, dotted, or
///   locally aliased).
pub(crate) fn classify_transactional_django_db_with_context(
    content: &str,
    django_context: bool,
    python_functions: &[String],
    python_classes: &[String],
    ini_usefixtures: &[String],
    conftest: &ConftestTransactionalContext<'_>,
) -> TransactionalDjangoClassification {
    let might_trigger = might_have_transactional_django_db(content, django_context)
        || !conftest.autouse_names.is_empty()
        || ini_usefixtures.iter().any(|name| {
            is_transactional_fixture_name(name, django_context)
                || conftest.transactional_names.contains(name)
        })
        || conftest.transactional_names.iter().any(|name| {
            !is_transactional_fixture_name(name, django_context) && content.contains(name.as_str())
        });
    if !might_trigger {
        return TransactionalDjangoClassification::default();
    }
    let Ok(parsed) = ruff_python_parser::parse_module(content) else {
        return TransactionalDjangoClassification {
            has_transactional_django_db: !conftest.autouse_names.is_empty(),
            all_tests_transactional: false,
        };
    };
    let mut finder =
        TransactionalDjangoFinder::new(django_context, python_functions, python_classes, conftest);
    for fx in ini_usefixtures {
        finder.active_roots.insert(fx.clone());
        finder.ini_unconditional_fixture_roots.push(fx.clone());
    }
    finder.visit_body(&parsed.syntax().body);
    finder.classify()
}

#[derive(Default)]
struct FixtureDecoratorMeta {
    may_autouse: bool,
    proven_autouse: bool,
    name_override: Option<String>,
    has_dynamic_name_or_kwargs: bool,
}

#[derive(Default)]
struct LocalFixtureDef {
    name: String,
    module_level: bool,
    in_conditional: bool,
    may_autouse: bool,
    proven_autouse: bool,
    param_deps: Vec<String>,
    getfixturevalue_deps: Vec<String>,
    has_dynamic_getfixturevalue: bool,
    has_transactional_mark: bool,
}

#[derive(Default)]
struct ParametrizeDirectInfo {
    /// Parameter names statically proven to be directly parametrized (NOT indirect).
    proven_direct_args: HashSet<String>,
    /// Parameter names that may be directly parametrized (proven direct OR dynamic `indirect`).
    may_direct_args: HashSet<String>,
    /// Parameter names that may be indirectly parametrized (explicit `indirect=True`/`[...]` or
    /// dynamic `indirect`), which still request fixtures even when the parameter has a default.
    may_indirect_args: HashSet<String>,
    /// True when `argnames`, `indirect`, or `*args`/`**kwargs` is dynamic.
    has_dynamic_direct: bool,
}

impl ParametrizeDirectInfo {
    fn extend_from(&mut self, other: &Self) {
        self.proven_direct_args
            .extend(other.proven_direct_args.iter().cloned());
        self.may_direct_args
            .extend(other.may_direct_args.iter().cloned());
        self.may_indirect_args
            .extend(other.may_indirect_args.iter().cloned());
        self.has_dynamic_direct |= other.has_dynamic_direct;
    }
}

enum TopLevelTestItem {
    Function {
        direct_tx_mark: bool,
        unconditional_fixture_roots: Vec<String>,
    },
    Class {
        direct_tx_base: bool,
        direct_tx_mark: bool,
        has_ordinary_method_override: bool,
        unconditional_class_fixture_roots: Vec<String>,
        has_non_object_bases: bool,
        methods: Vec<(bool, Vec<String>)>,
        has_conditional_members: bool,
    },
}

struct TransactionalDjangoFinder<'a> {
    django_context: bool,
    python_functions: &'a [String],
    python_classes: &'a [String],
    conftest: &'a ConftestTransactionalContext<'a>,
    found_direct_tx: bool,
    module_unconditional_tx_mark: bool,
    ini_unconditional_fixture_roots: Vec<String>,
    module_pytestmark_fixture_roots: Vec<String>,
    module_proven_direct_args: HashSet<String>,
    module_may_direct_args: HashSet<String>,
    module_may_indirect_args: HashSet<String>,
    current_class_proven_direct_args: HashSet<String>,
    current_class_may_indirect_args: HashSet<String>,
    any_direct_parametrized_args: HashSet<String>,
    has_dynamic_direct_parametrize: bool,
    has_explicit_ordinary_django_db_mark: bool,
    has_dynamic_class_fixture: bool,
    has_unprovable_collection: bool,
    in_class: bool,
    in_function: bool,
    in_conditional: bool,
    current_fixture: Option<LocalFixtureDef>,
    active_roots: HashSet<String>,
    active_has_dynamic_getfixturevalue: bool,
    file_mentions_transactional_fixture_literal: bool,
    local_fixtures: HashMap<String, Vec<LocalFixtureDef>>,
    test_items: Vec<TopLevelTestItem>,
    django_db_aliases: HashSet<String>,
    usefixtures_aliases: HashSet<String>,
    parametrize_aliases: HashSet<String>,
    fixture_aliases: HashSet<String>,
    transactional_base_aliases: HashSet<String>,
    ordinary_base_aliases: HashSet<String>,
    bool_constants: HashMap<String, bool>,
}

impl<'a> TransactionalDjangoFinder<'a> {
    fn new(
        django_context: bool,
        python_functions: &'a [String],
        python_classes: &'a [String],
        conftest: &'a ConftestTransactionalContext<'a>,
    ) -> Self {
        let mut django_db_aliases = HashSet::new();
        django_db_aliases.insert("django_db".to_owned());
        let mut usefixtures_aliases = HashSet::new();
        usefixtures_aliases.insert("usefixtures".to_owned());
        let mut parametrize_aliases = HashSet::new();
        parametrize_aliases.insert("parametrize".to_owned());
        let mut fixture_aliases = HashSet::new();
        fixture_aliases.insert("fixture".to_owned());
        fixture_aliases.insert("yield_fixture".to_owned());
        Self {
            django_context,
            python_functions,
            python_classes,
            conftest,
            found_direct_tx: false,
            module_unconditional_tx_mark: false,
            ini_unconditional_fixture_roots: Vec::new(),
            module_pytestmark_fixture_roots: Vec::new(),
            module_proven_direct_args: HashSet::new(),
            module_may_direct_args: HashSet::new(),
            module_may_indirect_args: HashSet::new(),
            current_class_proven_direct_args: HashSet::new(),
            current_class_may_indirect_args: HashSet::new(),
            any_direct_parametrized_args: HashSet::new(),
            has_dynamic_direct_parametrize: false,
            has_explicit_ordinary_django_db_mark: false,
            has_dynamic_class_fixture: false,
            has_unprovable_collection: conftest.has_ancestor_collection_hooks,
            in_class: false,
            in_function: false,
            in_conditional: false,
            current_fixture: None,
            active_roots: HashSet::new(),
            active_has_dynamic_getfixturevalue: false,
            file_mentions_transactional_fixture_literal: false,
            local_fixtures: HashMap::new(),
            test_items: Vec::new(),
            django_db_aliases,
            usefixtures_aliases,
            parametrize_aliases,
            fixture_aliases,
            transactional_base_aliases: HashSet::new(),
            ordinary_base_aliases: HashSet::new(),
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

    fn is_parametrize_mark_ref(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Attribute(attr) => attr.attr.as_str() == "parametrize",
            Expr::Name(name) => self.parametrize_aliases.contains(name.id.as_str()),
            _ => false,
        }
    }

    fn inspect_parametrize_call(&self, call: &ExprCall, out: &mut ParametrizeDirectInfo) {
        if !self.is_parametrize_mark_ref(call.func.as_ref()) {
            return;
        }
        let has_expansion = call
            .arguments
            .args
            .iter()
            .any(|a| matches!(a, Expr::Starred(_)))
            || call.arguments.keywords.iter().any(|k| k.arg.is_none());
        if has_expansion {
            out.has_dynamic_direct = true;
            return;
        }
        let argnames_expr = call
            .arguments
            .args
            .first()
            .or_else(|| call.arguments.find_keyword("argnames").map(|k| &k.value));
        let Some(argnames_expr) = argnames_expr else {
            out.has_dynamic_direct = true;
            return;
        };
        let mut argnames = Vec::new();
        match argnames_expr {
            Expr::StringLiteral(s) => {
                for part in s.value.to_str().split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        argnames.push(trimmed.to_owned());
                    }
                }
            }
            Expr::List(list) => {
                for elt in &list.elts {
                    if let Expr::StringLiteral(s) = elt {
                        let trimmed = s.value.to_str().trim();
                        if !trimmed.is_empty() {
                            argnames.push(trimmed.to_owned());
                        }
                    } else {
                        out.has_dynamic_direct = true;
                        return;
                    }
                }
            }
            Expr::Tuple(tuple) => {
                for elt in &tuple.elts {
                    if let Expr::StringLiteral(s) = elt {
                        let trimmed = s.value.to_str().trim();
                        if !trimmed.is_empty() {
                            argnames.push(trimmed.to_owned());
                        }
                    } else {
                        out.has_dynamic_direct = true;
                        return;
                    }
                }
            }
            _ => {
                out.has_dynamic_direct = true;
                return;
            }
        }
        let indirect_expr = call
            .arguments
            .find_keyword("indirect")
            .map(|k| &k.value)
            .or_else(|| call.arguments.args.get(2));
        match indirect_expr {
            None => {
                out.proven_direct_args.extend(argnames.iter().cloned());
                out.may_direct_args.extend(argnames);
            }
            Some(expr) => match self.eval_flag_truthiness(expr) {
                Some(true) => {
                    out.may_indirect_args.extend(argnames);
                }
                Some(false) => {
                    out.proven_direct_args.extend(argnames.iter().cloned());
                    out.may_direct_args.extend(argnames);
                }
                None => {
                    let static_indirect_list = match expr {
                        Expr::List(list) => list.elts.as_slice(),
                        Expr::Tuple(tuple) => tuple.elts.as_slice(),
                        _ => {
                            out.has_dynamic_direct = true;
                            out.may_direct_args.extend(argnames.iter().cloned());
                            out.may_indirect_args.extend(argnames);
                            return;
                        }
                    };
                    let mut indirect_set = HashSet::new();
                    for elt in static_indirect_list {
                        if let Expr::StringLiteral(s) = elt {
                            indirect_set.insert(s.value.to_str().trim().to_owned());
                        } else {
                            out.has_dynamic_direct = true;
                            out.may_direct_args.extend(argnames.iter().cloned());
                            out.may_indirect_args.extend(argnames);
                            return;
                        }
                    }
                    for name in argnames {
                        if indirect_set.contains(&name) {
                            out.may_indirect_args.insert(name);
                        } else {
                            out.proven_direct_args.insert(name.clone());
                            out.may_direct_args.insert(name);
                        }
                    }
                }
            },
        }
    }

    fn record_direct_parametrize(&mut self, info: &ParametrizeDirectInfo) {
        self.any_direct_parametrized_args
            .extend(info.may_direct_args.iter().cloned());
        self.has_dynamic_direct_parametrize |= info.has_dynamic_direct;
    }

    fn is_fixture_decorator_ref(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Attribute(attr) => matches!(attr.attr.as_str(), "fixture" | "yield_fixture"),
            Expr::Name(name) => self.fixture_aliases.contains(name.id.as_str()),
            _ => false,
        }
    }

    fn is_param_call_ref(expr: &Expr) -> bool {
        match expr {
            Expr::Attribute(attr) => attr.attr.as_str() == "param",
            Expr::Name(name) => name.id.as_str() == "param",
            _ => false,
        }
    }

    fn is_non_django_pytest_mark_ref(&self, expr: &Expr) -> bool {
        let Expr::Attribute(attr) = expr else {
            return false;
        };
        if self.is_django_db_mark_ref(expr) {
            return false;
        }
        matches!(
            attr.value.as_ref(),
            Expr::Name(n) if n.id.as_str() == "mark"
        ) || matches!(
            attr.value.as_ref(),
            Expr::Attribute(parent) if parent.attr.as_str() == "mark"
        )
    }

    fn marks_expr_may_override_django_db(&self, expr: &Expr) -> bool {
        match expr {
            Expr::NoneLiteral(_) => false,
            Expr::List(list) => list
                .elts
                .iter()
                .any(|elt| self.marks_expr_may_override_django_db(elt)),
            Expr::Tuple(tuple) => tuple
                .elts
                .iter()
                .any(|elt| self.marks_expr_may_override_django_db(elt)),
            Expr::Call(call) => {
                if self.is_django_db_mark_ref(call.func.as_ref()) {
                    !self.classify_django_db_call(call).1
                } else {
                    !self.is_non_django_pytest_mark_ref(call.func.as_ref())
                }
            }
            other => {
                if self.is_django_db_mark_ref(other) {
                    true
                } else {
                    !self.is_non_django_pytest_mark_ref(other)
                }
            }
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

    fn is_ordinary_testcase_base_expr(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Name(name) => {
                let id = name.id.as_str();
                ORDINARY_TESTCASE_BASES.contains(&id) || self.ordinary_base_aliases.contains(id)
            }
            Expr::Attribute(attr) => ORDINARY_TESTCASE_BASES.contains(&attr.attr.as_str()),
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

    fn parse_fixture_decorators(&self, decorators: &[Decorator]) -> Option<FixtureDecoratorMeta> {
        for dec in decorators {
            match &dec.expression {
                Expr::Call(call) if self.is_fixture_decorator_ref(call.func.as_ref()) => {
                    let mut meta = FixtureDecoratorMeta::default();
                    let has_expansion = call
                        .arguments
                        .args
                        .iter()
                        .any(|a| matches!(a, Expr::Starred(_)))
                        || call.arguments.keywords.iter().any(|k| k.arg.is_none());
                    if has_expansion {
                        meta.may_autouse = true;
                        meta.has_dynamic_name_or_kwargs = true;
                    }
                    // Legacy positional `fixture(scope, params, autouse, ids, name)`.
                    if let Some(arg) = call.arguments.args.get(2) {
                        match self.eval_flag_truthiness(arg) {
                            Some(true) => {
                                meta.may_autouse = true;
                                if !has_expansion {
                                    meta.proven_autouse = true;
                                }
                            }
                            None => meta.may_autouse = true,
                            Some(false) => {}
                        }
                    }
                    if let Some(name_arg) = call.arguments.args.get(4) {
                        match name_arg {
                            Expr::StringLiteral(s) => {
                                meta.name_override = Some(s.value.to_str().to_owned());
                            }
                            Expr::NoneLiteral(_) => {}
                            _ => meta.has_dynamic_name_or_kwargs = true,
                        }
                    }
                    for kw in &call.arguments.keywords {
                        match kw.arg.as_deref() {
                            Some("autouse") => match self.eval_flag_truthiness(&kw.value) {
                                Some(true) => {
                                    meta.may_autouse = true;
                                    if !has_expansion {
                                        meta.proven_autouse = true;
                                    }
                                }
                                None => meta.may_autouse = true,
                                Some(false) => {}
                            },
                            Some("name") => match &kw.value {
                                Expr::StringLiteral(s) => {
                                    meta.name_override = Some(s.value.to_str().to_owned());
                                }
                                Expr::NoneLiteral(_) => {}
                                _ => meta.has_dynamic_name_or_kwargs = true,
                            },
                            _ => {}
                        }
                    }
                    return Some(meta);
                }
                other if self.is_fixture_decorator_ref(other) => {
                    return Some(FixtureDecoratorMeta::default());
                }
                _ => {}
            }
        }
        None
    }

    /// Return `(may_be_transactional, provably_transactional)` for a `django_db(...)` call.
    /// Dynamic/starred arguments return `(true, false)` (conservative: may flush, not proven
    /// transactional for all items).
    fn classify_django_db_call(&self, call: &ExprCall) -> (bool, bool) {
        if !self.is_django_db_mark_ref(call.func.as_ref()) {
            return (false, false);
        }
        let has_expansion = call
            .arguments
            .args
            .iter()
            .any(|a| matches!(a, Expr::Starred(_)))
            || call.arguments.keywords.iter().any(|k| k.arg.is_none());
        let mut may_tx = has_expansion;
        let mut proven_tx = false;
        // `pytest.mark.django_db(transaction=False, reset_sequences=False, databases=None,
        //                        serialized_rollback=False, available_apps=None)`
        // Only `transaction` (arg 0) and `reset_sequences` (arg 1) enable transactional mode
        // in `pytest-django`; `serialized_rollback` alone still uses ordinary `TestCase` / `db`.
        for idx in [0usize, 1] {
            if let Some(arg) = call.arguments.args.get(idx) {
                match self.eval_flag_truthiness(arg) {
                    Some(true) => {
                        may_tx = true;
                        proven_tx = true;
                    }
                    None => {
                        may_tx = true;
                    }
                    Some(false) => {}
                }
            }
        }
        for kw in &call.arguments.keywords {
            if matches!(kw.arg.as_deref(), Some("transaction" | "reset_sequences")) {
                match self.eval_flag_truthiness(&kw.value) {
                    Some(true) => {
                        may_tx = true;
                        proven_tx = true;
                    }
                    None => {
                        may_tx = true;
                    }
                    Some(false) => {}
                }
            }
        }
        (may_tx, proven_tx)
    }

    /// Inspect a direct decorator list (not nested inside `parametrize`) for:
    /// - an unconditional transactional `django_db(...)` mark,
    /// - an explicit non-transactional `django_db` mark (e.g. `@pytest.mark.django_db` or
    ///   `@pytest.mark.django_db(transaction=False)` which can override a class/module mark),
    /// - direct `@pytest.mark.usefixtures(...)` targets,
    /// - direct `@pytest.mark.parametrize(...)` argument names (excluding `indirect=True`).
    fn inspect_direct_decorators(
        &self,
        decorators: &[Decorator],
    ) -> (bool, bool, Vec<String>, ParametrizeDirectInfo) {
        let mut direct_tx = false;
        let mut direct_ordinary_override = false;
        let mut usefixtures = Vec::new();
        let mut parametrize = ParametrizeDirectInfo::default();
        for dec in decorators {
            match &dec.expression {
                Expr::Call(call) => {
                    if self.is_django_db_mark_ref(call.func.as_ref()) {
                        if self.classify_django_db_call(call).1 {
                            direct_tx = true;
                        } else {
                            direct_ordinary_override = true;
                        }
                    }
                    if self.is_usefixtures_mark_ref(call.func.as_ref()) {
                        for arg in &call.arguments.args {
                            if let Expr::StringLiteral(s) = arg {
                                usefixtures.push(s.value.to_str().to_owned());
                            }
                        }
                    }
                    self.inspect_parametrize_call(call, &mut parametrize);
                }
                other if self.is_django_db_mark_ref(other) => {
                    direct_ordinary_override = true;
                }
                _ => {}
            }
        }
        (
            direct_tx,
            direct_ordinary_override,
            usefixtures,
            parametrize,
        )
    }

    /// Inspect a `pytestmark = ...` RHS (single mark, list, or tuple) for unconditional
    /// transactional `django_db(...)` marks, explicit non-transactional `django_db` marks,
    /// `usefixtures(...)` targets, and direct `parametrize(...)` argument names.
    fn inspect_pytestmark_expr(
        &self,
        expr: &Expr,
        tx_mark: &mut bool,
        ord_mark: &mut bool,
        usefixtures: &mut Vec<String>,
        parametrize: &mut ParametrizeDirectInfo,
    ) {
        match expr {
            Expr::Call(call) => {
                if self.is_django_db_mark_ref(call.func.as_ref()) {
                    if self.classify_django_db_call(call).1 {
                        *tx_mark = true;
                    } else {
                        *ord_mark = true;
                    }
                }
                if self.is_usefixtures_mark_ref(call.func.as_ref()) {
                    for arg in &call.arguments.args {
                        if let Expr::StringLiteral(s) = arg {
                            usefixtures.push(s.value.to_str().to_owned());
                        }
                    }
                }
                self.inspect_parametrize_call(call, parametrize);
            }
            Expr::List(list) => {
                for elt in &list.elts {
                    self.inspect_pytestmark_expr(elt, tx_mark, ord_mark, usefixtures, parametrize);
                }
            }
            Expr::Tuple(tuple) => {
                for elt in &tuple.elts {
                    self.inspect_pytestmark_expr(elt, tx_mark, ord_mark, usefixtures, parametrize);
                }
            }
            other if self.is_django_db_mark_ref(other) => {
                *ord_mark = true;
            }
            _ => {}
        }
    }

    fn record_fixture_request_call(&mut self, call: &ExprCall) {
        if self.is_usefixtures_mark_ref(call.func.as_ref()) {
            for arg in &call.arguments.args {
                if let Expr::StringLiteral(s) = arg {
                    let name = s.value.to_str().to_owned();
                    if let Some(fx) = &mut self.current_fixture {
                        fx.getfixturevalue_deps.push(name);
                    } else {
                        self.active_roots.insert(name);
                    }
                }
            }
            return;
        }
        if let Expr::Attribute(attr) = call.func.as_ref()
            && attr.attr.as_str() == "getfixturevalue"
        {
            let target = call
                .arguments
                .args
                .first()
                .or_else(|| call.arguments.find_keyword("argname").map(|k| &k.value));
            match target {
                Some(Expr::StringLiteral(s)) => {
                    let name = s.value.to_str().to_owned();
                    if let Some(fx) = &mut self.current_fixture {
                        fx.getfixturevalue_deps.push(name);
                    } else {
                        self.active_roots.insert(name);
                    }
                }
                Some(_) => {
                    if let Some(fx) = &mut self.current_fixture {
                        fx.has_dynamic_getfixturevalue = true;
                    } else {
                        self.active_has_dynamic_getfixturevalue = true;
                    }
                }
                None => {}
            }
        }
    }

    fn record_binding(&mut self, target_name: &str, value: &Expr) {
        if self.in_class || self.in_function {
            return;
        }
        if matches!(
            target_name,
            "pytest_generate_tests" | "pytest_pycollect_makeitem"
        ) {
            self.has_unprovable_collection = true;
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
        if self.is_parametrize_mark_ref(value) {
            self.parametrize_aliases.insert(target_name.to_owned());
        } else {
            self.parametrize_aliases.remove(target_name);
        }
        if self.is_fixture_decorator_ref(value) {
            self.fixture_aliases.insert(target_name.to_owned());
        } else {
            self.fixture_aliases.remove(target_name);
        }
        if self.is_transactional_base_expr(value) {
            self.transactional_base_aliases
                .insert(target_name.to_owned());
        } else {
            self.transactional_base_aliases.remove(target_name);
        }
        if self.is_ordinary_testcase_base_expr(value) {
            self.ordinary_base_aliases.insert(target_name.to_owned());
        } else {
            self.ordinary_base_aliases.remove(target_name);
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

    fn resolve_fixture_closure(
        &self,
        initial_roots: impl IntoIterator<Item = String>,
        initial_dynamic: bool,
        unconditional_only: bool,
    ) -> (bool, bool) {
        let mut queue = VecDeque::new();
        let mut visited = HashSet::new();
        for root in initial_roots {
            if visited.insert(root.clone()) {
                queue.push_back(root);
            }
        }
        let mut dynamic = initial_dynamic;

        while let Some(fx_name) = queue.pop_front() {
            if unconditional_only {
                // Dynamic direct parametrization can shadow any fixture name with a direct value,
                // and a directly parametrized argument replaces that fixture and prunes its deps.
                if self.has_dynamic_direct_parametrize {
                    return (false, dynamic);
                }
                if self.any_direct_parametrized_args.contains(&fx_name) {
                    continue;
                }
                if let Some(defs) = self.local_fixtures.get(&fx_name) {
                    // Any class-level override, multiple local definitions, or conditional
                    // definition prevents proving unconditional module-wide transactionality for
                    // `fx_name` and blocks falling through to conftest or builtin fixtures.
                    if defs.len() != 1 {
                        continue;
                    }
                    let def = &defs[0];
                    if !def.module_level || def.in_conditional {
                        continue;
                    }
                    let delegates = def.param_deps.iter().any(|d| d == &fx_name);
                    if delegates
                        && !self.local_fixture_may_shadow_conftest_tx()
                        && self.conftest.unconditional_names.contains(&fx_name)
                    {
                        return (true, dynamic);
                    }
                    for dep in &def.param_deps {
                        if visited.insert(dep.clone()) {
                            queue.push_back(dep.clone());
                        }
                    }
                    continue;
                }
                if self.is_transactional_fixture(&fx_name)
                    || (!self.local_fixture_may_shadow_conftest_tx()
                        && self.conftest.unconditional_names.contains(&fx_name))
                {
                    return (true, dynamic);
                }
                continue;
            }

            if self.is_transactional_fixture(&fx_name) {
                return (true, dynamic);
            }
            let mut shadowed_at_module_level = false;
            let mut module_level_delegates_to_super = false;
            if let Some(defs) = self.local_fixtures.get(&fx_name) {
                for def in defs {
                    if def.has_transactional_mark {
                        return (true, dynamic);
                    }
                    dynamic |= def.has_dynamic_getfixturevalue;
                    if def.module_level {
                        shadowed_at_module_level = true;
                        let delegates = def.param_deps.iter().any(|d| d == &fx_name)
                            || def.getfixturevalue_deps.iter().any(|d| d == &fx_name);
                        if delegates {
                            module_level_delegates_to_super = true;
                        }
                    }
                    for dep in &def.param_deps {
                        if visited.insert(dep.clone()) {
                            queue.push_back(dep.clone());
                        }
                    }
                    for dep in &def.getfixturevalue_deps {
                        if visited.insert(dep.clone()) {
                            queue.push_back(dep.clone());
                        }
                    }
                }
            }
            if (!shadowed_at_module_level || module_level_delegates_to_super)
                && self.conftest.transactional_names.contains(&fx_name)
            {
                return (true, dynamic);
            }
        }
        (false, dynamic)
    }

    fn resolve_active_fixtures(&self) -> bool {
        let mut roots: Vec<String> = self.active_roots.iter().cloned().collect();
        roots.extend(self.conftest.autouse_names.iter().cloned());
        let mut active_dynamic = self.active_has_dynamic_getfixturevalue;

        for defs in self.local_fixtures.values() {
            for def in defs {
                if !def.may_autouse {
                    continue;
                }
                if def.has_transactional_mark {
                    return true;
                }
                active_dynamic |= def.has_dynamic_getfixturevalue;
                roots.extend(def.param_deps.iter().cloned());
                roots.extend(def.getfixturevalue_deps.iter().cloned());
            }
        }

        let (reached_tx, dynamic) = self.resolve_fixture_closure(roots, active_dynamic, false);
        if reached_tx {
            return true;
        }
        if dynamic {
            if self.file_mentions_transactional_fixture_literal {
                return true;
            }
            // Fail safe when an active test or active fixture calls `getfixturevalue(<dynamic>)`
            // and this module defines any local fixture capable of reaching a transactional DB.
            let all_local_names: Vec<String> = self.local_fixtures.keys().cloned().collect();
            let (any_local_tx, _) = self.resolve_fixture_closure(all_local_names, false, false);
            if any_local_tx {
                return true;
            }
        }
        false
    }

    fn roots_provably_transactional(&self, roots: &[String]) -> bool {
        if roots.is_empty() {
            return false;
        }
        self.resolve_fixture_closure(roots.iter().cloned(), false, true)
            .0
    }

    fn local_fixture_may_shadow_conftest_tx(&self) -> bool {
        if self.has_dynamic_direct_parametrize
            || self.any_direct_parametrized_args.iter().any(|name| {
                self.is_transactional_fixture(name)
                    || self.conftest.transactional_names.contains(name)
            })
        {
            return true;
        }
        self.local_fixtures.iter().any(|(name, defs)| {
            (self.is_transactional_fixture(name)
                || self.conftest.transactional_names.contains(name))
                && !(defs.len() == 1
                    && defs[0].module_level
                    && !defs[0].in_conditional
                    && defs[0].param_deps.iter().any(|d| d == name))
        })
    }

    fn has_non_tx_inherited_class(&self) -> bool {
        self.test_items.iter().any(|item| {
            matches!(
                item,
                TopLevelTestItem::Class {
                    direct_tx_base: false,
                    has_non_object_bases: true,
                    ..
                }
            )
        })
    }

    fn is_module_provably_transactional(&self) -> bool {
        if self.module_unconditional_tx_mark && !self.has_explicit_ordinary_django_db_mark {
            return true;
        }
        // Class fixtures (including dynamically named or inherited base-class fixtures) can
        // shadow module-level or conftest autouse/usefixtures fixtures to ordinary `db`.
        if self.has_dynamic_class_fixture || self.has_non_tx_inherited_class() {
            return false;
        }
        if self.roots_provably_transactional(&self.ini_unconditional_fixture_roots)
            || self.roots_provably_transactional(&self.module_pytestmark_fixture_roots)
        {
            return true;
        }
        for name in self.conftest.unconditional_autouse_names {
            if self.roots_provably_transactional(std::slice::from_ref(name)) {
                return true;
            }
        }
        for defs in self.local_fixtures.values() {
            if defs.len() != 1 {
                continue;
            }
            let def = &defs[0];
            if def.module_level
                && def.proven_autouse
                && !def.in_conditional
                && !def.has_dynamic_getfixturevalue
                && self.roots_provably_transactional(std::slice::from_ref(&def.name))
            {
                return true;
            }
        }
        false
    }

    fn classify(&self) -> TransactionalDjangoClassification {
        let has_tx = self.found_direct_tx || self.resolve_active_fixtures();
        if !has_tx {
            return TransactionalDjangoClassification::default();
        }
        // Dynamic or nested collection/parametrization constructs (nested classes,
        // `pytest_generate_tests`, `pytest_pycollect_makeitem`, `from ... import *`, `__test__`,
        // dynamic `test*`/`Test*` bindings, metaclasses, and module/class-level
        // `exec`/`eval`/`setattr`/`globals`/`locals`/`vars`/`type(...)`) can inject ordinary
        // tests, ordinary marks, or direct fixture overrides, so never prove
        // `all_tests_transactional = true`.
        if self.has_unprovable_collection {
            return TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            };
        }
        if self.is_module_provably_transactional() {
            return TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: true,
            };
        }
        if self.test_items.is_empty() {
            return TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            };
        }
        let all_tx = self.test_items.iter().all(|item| match item {
            TopLevelTestItem::Function {
                direct_tx_mark,
                unconditional_fixture_roots,
            } => {
                (*direct_tx_mark && !self.has_explicit_ordinary_django_db_mark)
                    || self.roots_provably_transactional(unconditional_fixture_roots)
            }
            TopLevelTestItem::Class {
                direct_tx_base,
                direct_tx_mark,
                has_ordinary_method_override,
                unconditional_class_fixture_roots,
                has_non_object_bases,
                methods,
                has_conditional_members,
            } => {
                if *direct_tx_base
                    || (*direct_tx_mark
                        && !*has_conditional_members
                        && !*has_ordinary_method_override
                        && !self.has_explicit_ordinary_django_db_mark)
                    || (!*has_non_object_bases
                        && !*has_conditional_members
                        && !self.has_dynamic_class_fixture
                        && self.roots_provably_transactional(unconditional_class_fixture_roots))
                {
                    return true;
                }
                if *has_non_object_bases || *has_conditional_members || methods.is_empty() {
                    return false;
                }
                methods.iter().all(|(method_tx, method_roots)| {
                    (*method_tx && !self.has_explicit_ordinary_django_db_mark)
                        || self.roots_provably_transactional(method_roots)
                })
            }
        });
        TransactionalDjangoClassification {
            has_transactional_django_db: true,
            all_tests_transactional: all_tx,
        }
    }

    fn is_unprovable_binding_name(&self, name: &str, in_class: bool) -> bool {
        matches!(name, "pytest_generate_tests" | "pytest_pycollect_makeitem")
            || matches_pytest_name_pattern(name, self.python_functions, "test_")
            || matches_pytest_name_pattern(name, self.python_classes, "Test")
            || (in_class && name.starts_with("test"))
    }

    fn is_obviously_non_callable_literal(expr: &Expr) -> bool {
        matches!(
            expr,
            Expr::NoneLiteral(_)
                | Expr::BooleanLiteral(_)
                | Expr::NumberLiteral(_)
                | Expr::StringLiteral(_)
                | Expr::BytesLiteral(_)
        )
    }

    fn visit_assign_target_subexprs(&mut self, target: &Expr) {
        match target {
            Expr::Subscript(sub) => {
                self.visit_expr(&sub.value);
                self.visit_expr(&sub.slice);
            }
            Expr::Attribute(attr) => {
                self.visit_expr(&attr.value);
            }
            Expr::Tuple(tuple) => {
                for elt in &tuple.elts {
                    self.visit_assign_target_subexprs(elt);
                }
            }
            Expr::List(list) => {
                for elt in &list.elts {
                    self.visit_assign_target_subexprs(elt);
                }
            }
            Expr::Starred(starred) => {
                self.visit_assign_target_subexprs(&starred.value);
            }
            _ => {}
        }
    }

    fn check_assign_target(&mut self, target: &Expr, value: Option<&Expr>) {
        if self.in_function {
            return;
        }
        match target {
            Expr::Name(n) => {
                let name = n.id.as_str();
                let is_pytest_hook =
                    matches!(name, "pytest_generate_tests" | "pytest_pycollect_makeitem");
                let is_test_alias = self.is_unprovable_binding_name(name, self.in_class)
                    && (is_pytest_hook
                        || value.is_none_or(|v| !Self::is_obviously_non_callable_literal(v)));
                let is_opt_in_test_attr = name == "__test__"
                    && value.is_none_or(|v| self.eval_flag_truthiness(v) != Some(false));
                if is_test_alias || is_opt_in_test_attr {
                    self.has_unprovable_collection = true;
                }
            }
            Expr::Attribute(attr) => {
                let name = attr.attr.as_str();
                let is_test_attr = self.is_unprovable_binding_name(name, true)
                    && value.is_none_or(|v| !Self::is_obviously_non_callable_literal(v));
                let is_opt_in_test_attr = name == "__test__"
                    && value.is_none_or(|v| self.eval_flag_truthiness(v) != Some(false));
                if name == "pytestmark" || is_test_attr || is_opt_in_test_attr {
                    self.has_unprovable_collection = true;
                }
            }
            Expr::Tuple(tuple) => {
                for elt in &tuple.elts {
                    self.check_assign_target(elt, None);
                }
            }
            Expr::List(list) => {
                for elt in &list.elts {
                    self.check_assign_target(elt, None);
                }
            }
            Expr::Starred(starred) => {
                self.check_assign_target(&starred.value, None);
            }
            _ => {}
        }
    }

    fn is_pytestmark_target(target: &Expr) -> bool {
        matches!(target, Expr::Name(n) if n.id.as_str() == "pytestmark")
            || matches!(target, Expr::Attribute(attr) if attr.attr.as_str() == "pytestmark")
    }

    fn is_dynamic_collection_call(call: &ExprCall) -> bool {
        match call.func.as_ref() {
            Expr::Name(n) => match n.id.as_str() {
                "exec" | "eval" | "setattr" | "globals" | "locals" | "vars" => true,
                "type" => {
                    call.arguments.args.len() >= 2
                        || call
                            .arguments
                            .args
                            .iter()
                            .any(|a| matches!(a, Expr::Starred(_)))
                        || call.arguments.keywords.iter().any(|k| k.arg.is_none())
                }
                _ => false,
            },
            Expr::Attribute(attr) => {
                let is_builtins_call = matches!(
                    attr.value.as_ref(),
                    Expr::Name(base) if matches!(base.id.as_str(), "builtins" | "__builtins__")
                ) && matches!(
                    attr.attr.as_str(),
                    "exec" | "eval" | "setattr" | "globals" | "locals" | "vars" | "type"
                );
                let is_pytestmark_mutation = (matches!(
                    attr.value.as_ref(),
                    Expr::Name(base) if base.id.as_str() == "pytestmark"
                ) || matches!(
                    attr.value.as_ref(),
                    Expr::Attribute(parent) if parent.attr.as_str() == "pytestmark"
                )) && matches!(
                    attr.attr.as_str(),
                    "append" | "extend" | "insert" | "pop" | "remove" | "clear"
                );
                is_builtins_call || is_pytestmark_mutation
            }
            _ => false,
        }
    }
}

fn collect_fixture_param_names(params: &Parameters) -> Vec<String> {
    params
        .posonlyargs
        .iter()
        .chain(params.args.iter())
        .chain(params.kwonlyargs.iter())
        .filter(|p| p.default.is_none())
        .map(|p| p.parameter.name.as_str())
        .filter(|name| !matches!(*name, "self" | "cls" | "request"))
        .map(str::to_owned)
        .collect()
}

fn collect_defaulted_param_names(params: &Parameters) -> Vec<String> {
    params
        .posonlyargs
        .iter()
        .chain(params.args.iter())
        .chain(params.kwonlyargs.iter())
        .filter(|p| p.default.is_some())
        .map(|p| p.parameter.name.as_str())
        .filter(|name| !matches!(*name, "self" | "cls" | "request"))
        .map(str::to_owned)
        .collect()
}

fn is_type_checking_guard(expr: &Expr) -> bool {
    match expr {
        Expr::Name(n) => n.id.as_str() == "TYPE_CHECKING",
        Expr::Attribute(a) => a.attr.as_str() == "TYPE_CHECKING",
        _ => false,
    }
}

fn is_object_base(expr: &Expr) -> bool {
    matches!(expr, Expr::Name(n) if n.id.as_str() == "object")
}

impl<'a> Visitor<'a> for TransactionalDjangoFinder<'_> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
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
            Stmt::For(for_stmt) => {
                self.check_assign_target(&for_stmt.target, None);
                let prev_cond = self.in_conditional;
                self.in_conditional = true;
                visitor::walk_stmt(self, stmt);
                self.in_conditional = prev_cond;
            }
            Stmt::With(with_stmt) => {
                for item in &with_stmt.items {
                    if let Some(vars) = &item.optional_vars {
                        self.check_assign_target(vars, None);
                    }
                }
                let prev_cond = self.in_conditional;
                self.in_conditional = true;
                visitor::walk_stmt(self, stmt);
                self.in_conditional = prev_cond;
            }
            Stmt::While(_) | Stmt::Try(_) | Stmt::Match(_) => {
                let prev_cond = self.in_conditional;
                self.in_conditional = true;
                visitor::walk_stmt(self, stmt);
                self.in_conditional = prev_cond;
            }
            Stmt::Import(imp) => {
                if !self.in_function {
                    for alias in &imp.names {
                        let local = alias
                            .asname
                            .as_ref()
                            .map(|a| a.as_str())
                            .unwrap_or_else(|| alias.name.as_str().split('.').next().unwrap_or(""));
                        if self.is_unprovable_binding_name(local, self.in_class) {
                            self.has_unprovable_collection = true;
                        }
                    }
                }
            }
            Stmt::ImportFrom(imp) => {
                for alias in &imp.names {
                    let orig = alias.name.as_str();
                    let local = alias.asname.as_ref().unwrap_or(&alias.name).as_str();
                    if orig == "*" {
                        if !self.in_function {
                            self.has_unprovable_collection = true;
                        }
                        continue;
                    }
                    if !self.in_function && self.is_unprovable_binding_name(local, self.in_class) {
                        self.has_unprovable_collection = true;
                    }
                    if orig == "django_db" {
                        self.django_db_aliases.insert(local.to_owned());
                    } else if orig == "usefixtures" {
                        self.usefixtures_aliases.insert(local.to_owned());
                    } else if orig == "parametrize" {
                        self.parametrize_aliases.insert(local.to_owned());
                    } else if matches!(orig, "fixture" | "yield_fixture") {
                        self.fixture_aliases.insert(local.to_owned());
                    } else if TRANSACTIONAL_TESTCASE_BASES.contains(&orig) {
                        self.transactional_base_aliases.insert(local.to_owned());
                    } else if ORDINARY_TESTCASE_BASES.contains(&orig) {
                        self.ordinary_base_aliases.insert(local.to_owned());
                    }
                }
            }
            Stmt::Assign(assign) => {
                let is_plain_mark_alias = !self.in_class
                    && !self.in_function
                    && assign
                        .targets
                        .iter()
                        .all(|t| matches!(t, Expr::Name(n) if n.id.as_str() != "pytestmark"))
                    && self.is_django_db_mark_ref(&assign.value);
                if !is_plain_mark_alias {
                    self.visit_expr(&assign.value);
                }
                for target in &assign.targets {
                    self.visit_assign_target_subexprs(target);
                    self.check_assign_target(target, Some(&assign.value));
                    if let Expr::Name(n) = target {
                        let name = n.id.as_str();
                        if !self.in_class && !self.in_function && name == "pytestmark" {
                            let mut tx_mark = false;
                            let mut ord_mark = false;
                            let mut usefixtures = Vec::new();
                            let mut parametrize = ParametrizeDirectInfo::default();
                            self.inspect_pytestmark_expr(
                                &assign.value,
                                &mut tx_mark,
                                &mut ord_mark,
                                &mut usefixtures,
                                &mut parametrize,
                            );
                            self.record_direct_parametrize(&parametrize);
                            if self.in_conditional {
                                self.module_unconditional_tx_mark = false;
                                self.module_pytestmark_fixture_roots.clear();
                                self.module_proven_direct_args.clear();
                                self.module_may_direct_args
                                    .extend(parametrize.may_direct_args);
                                self.module_may_indirect_args
                                    .extend(parametrize.may_indirect_args);
                            } else {
                                self.module_unconditional_tx_mark = tx_mark;
                                self.module_pytestmark_fixture_roots = usefixtures;
                                self.module_proven_direct_args = parametrize.proven_direct_args;
                                self.module_may_direct_args = parametrize.may_direct_args;
                                self.module_may_indirect_args = parametrize.may_indirect_args;
                            }
                        }
                        self.record_binding(name, &assign.value);
                    }
                }
            }
            Stmt::AnnAssign(assign) => {
                self.visit_assign_target_subexprs(&assign.target);
                if let Some(value) = &assign.value {
                    let is_plain_mark_alias = !self.in_class
                        && !self.in_function
                        && matches!(assign.target.as_ref(), Expr::Name(n) if n.id.as_str() != "pytestmark")
                        && self.is_django_db_mark_ref(value);
                    if !is_plain_mark_alias {
                        self.visit_expr(value);
                    }
                    self.check_assign_target(&assign.target, Some(value));
                    if let Expr::Name(n) = assign.target.as_ref() {
                        let name = n.id.as_str();
                        if !self.in_class && !self.in_function && name == "pytestmark" {
                            let mut tx_mark = false;
                            let mut ord_mark = false;
                            let mut usefixtures = Vec::new();
                            let mut parametrize = ParametrizeDirectInfo::default();
                            self.inspect_pytestmark_expr(
                                value,
                                &mut tx_mark,
                                &mut ord_mark,
                                &mut usefixtures,
                                &mut parametrize,
                            );
                            self.record_direct_parametrize(&parametrize);
                            if self.in_conditional {
                                self.module_unconditional_tx_mark = false;
                                self.module_pytestmark_fixture_roots.clear();
                                self.module_proven_direct_args.clear();
                                self.module_may_direct_args
                                    .extend(parametrize.may_direct_args);
                                self.module_may_indirect_args
                                    .extend(parametrize.may_indirect_args);
                            } else {
                                self.module_unconditional_tx_mark = tx_mark;
                                self.module_pytestmark_fixture_roots = usefixtures;
                                self.module_proven_direct_args = parametrize.proven_direct_args;
                                self.module_may_direct_args = parametrize.may_direct_args;
                                self.module_may_indirect_args = parametrize.may_indirect_args;
                            }
                        }
                        self.record_binding(name, value);
                    }
                }
            }
            Stmt::AugAssign(aug) => {
                if !self.in_function {
                    if Self::is_pytestmark_target(&aug.target) {
                        self.has_unprovable_collection = true;
                    }
                    self.check_assign_target(&aug.target, None);
                }
                visitor::walk_stmt(self, stmt);
            }
            Stmt::Delete(del) => {
                if !self.in_function && del.targets.iter().any(Self::is_pytestmark_target) {
                    self.has_unprovable_collection = true;
                }
                visitor::walk_stmt(self, stmt);
            }
            Stmt::ClassDef(cls) => {
                if self.in_class || self.in_function {
                    self.has_unprovable_collection = true;
                }
                for dec in &cls.decorator_list {
                    self.visit_expr(&dec.expression);
                }
                let mut has_tx_base = false;
                let mut has_ordinary_tc_base = false;
                let mut has_non_object_bases = false;
                for base in cls.bases() {
                    if !is_object_base(base) {
                        has_non_object_bases = true;
                    }
                    if self.is_transactional_base_expr(base) {
                        has_tx_base = true;
                        self.found_direct_tx = true;
                    }
                    if self.is_ordinary_testcase_base_expr(base) {
                        has_ordinary_tc_base = true;
                        self.has_explicit_ordinary_django_db_mark = true;
                    }
                    self.visit_expr(base);
                }
                let mut has_conditional_members = !cls.keywords().is_empty();
                for kw in cls.keywords() {
                    if kw.arg.as_deref() == Some("metaclass") {
                        self.has_unprovable_collection = true;
                    }
                    self.visit_expr(&kw.value);
                }
                let (
                    class_decorator_tx_mark,
                    class_ordinary_override,
                    class_decorator_fixture_roots,
                    mut class_param_info,
                ) = self.inspect_direct_decorators(&cls.decorator_list);
                if class_ordinary_override {
                    self.has_explicit_ordinary_django_db_mark = true;
                }
                let direct_tx_base = has_tx_base && !has_ordinary_tc_base;

                let is_top_level_class = !self.in_class && !self.in_function;
                let mut class_pytestmark_tx_mark = false;
                let mut class_pytestmark_fixture_roots = Vec::new();
                let mut class_autouse_fixture_roots = Vec::new();
                let mut methods: Vec<(bool, Vec<String>)> = Vec::new();
                let mut has_ordinary_method_override = false;
                let prev_class = self.in_class;
                let prev_class_proven_direct = std::mem::replace(
                    &mut self.current_class_proven_direct_args,
                    class_param_info.proven_direct_args.clone(),
                );
                let prev_class_may_indirect = std::mem::replace(
                    &mut self.current_class_may_indirect_args,
                    class_param_info.may_indirect_args.clone(),
                );
                self.in_class = true;
                for body_stmt in &cls.body {
                    match body_stmt {
                        Stmt::Assign(a) => {
                            for target in &a.targets {
                                if matches!(target, Expr::Name(n) if n.id.as_str() == "pytestmark")
                                {
                                    let mut pm_tx = false;
                                    let mut pm_ord = false;
                                    let mut pm_fx = Vec::new();
                                    let mut pm_param = ParametrizeDirectInfo::default();
                                    self.inspect_pytestmark_expr(
                                        &a.value,
                                        &mut pm_tx,
                                        &mut pm_ord,
                                        &mut pm_fx,
                                        &mut pm_param,
                                    );
                                    if pm_ord {
                                        self.has_explicit_ordinary_django_db_mark = true;
                                    }
                                    class_pytestmark_tx_mark = pm_tx;
                                    class_pytestmark_fixture_roots = pm_fx;
                                    class_param_info.extend_from(&pm_param);
                                    self.current_class_proven_direct_args
                                        .extend(pm_param.proven_direct_args);
                                    self.current_class_may_indirect_args
                                        .extend(pm_param.may_indirect_args);
                                }
                            }
                        }
                        Stmt::AnnAssign(a) => {
                            if let Some(val) = &a.value
                                && matches!(a.target.as_ref(), Expr::Name(n) if n.id.as_str() == "pytestmark")
                            {
                                let mut pm_tx = false;
                                let mut pm_ord = false;
                                let mut pm_fx = Vec::new();
                                let mut pm_param = ParametrizeDirectInfo::default();
                                self.inspect_pytestmark_expr(
                                    val,
                                    &mut pm_tx,
                                    &mut pm_ord,
                                    &mut pm_fx,
                                    &mut pm_param,
                                );
                                if pm_ord {
                                    self.has_explicit_ordinary_django_db_mark = true;
                                }
                                class_pytestmark_tx_mark = pm_tx;
                                class_pytestmark_fixture_roots = pm_fx;
                                class_param_info.extend_from(&pm_param);
                                self.current_class_proven_direct_args
                                    .extend(pm_param.proven_direct_args);
                                self.current_class_may_indirect_args
                                    .extend(pm_param.may_indirect_args);
                            }
                        }
                        Stmt::FunctionDef(m) => {
                            if let Some(meta) = self.parse_fixture_decorators(&m.decorator_list) {
                                if meta.proven_autouse {
                                    class_autouse_fixture_roots
                                        .extend(collect_fixture_param_names(&m.parameters));
                                }
                            } else if m.name.as_str().starts_with("test")
                                || matches_pytest_name_pattern(
                                    m.name.as_str(),
                                    self.python_functions,
                                    "test_",
                                )
                            {
                                let (m_tx, m_ord_override, mut m_roots, m_param) =
                                    self.inspect_direct_decorators(&m.decorator_list);
                                if m_ord_override {
                                    has_ordinary_method_override = true;
                                    self.has_explicit_ordinary_django_db_mark = true;
                                }
                                self.record_direct_parametrize(&m_param);
                                m_roots.extend(
                                    collect_fixture_param_names(&m.parameters)
                                        .into_iter()
                                        .filter(|p| {
                                            !m_param.may_direct_args.contains(p)
                                                && !class_param_info.may_direct_args.contains(p)
                                                && !self.module_may_direct_args.contains(p)
                                        }),
                                );
                                methods.push((m_tx, m_roots));
                            }
                        }
                        Stmt::If(_)
                        | Stmt::For(_)
                        | Stmt::While(_)
                        | Stmt::Try(_)
                        | Stmt::With(_)
                        | Stmt::Match(_)
                        | Stmt::ClassDef(_) => {
                            has_conditional_members = true;
                        }
                        _ => {}
                    }
                    self.visit_stmt(body_stmt);
                }
                let direct_tx_mark = class_decorator_tx_mark || class_pytestmark_tx_mark;
                let mut class_fixture_roots = class_decorator_fixture_roots;
                class_fixture_roots.extend(class_pytestmark_fixture_roots);
                class_fixture_roots.extend(class_autouse_fixture_roots);
                self.record_direct_parametrize(&class_param_info);
                self.in_class = prev_class;
                self.current_class_proven_direct_args = prev_class_proven_direct;
                self.current_class_may_indirect_args = prev_class_may_indirect;

                if is_top_level_class {
                    let is_test_class =
                        matches_pytest_name_pattern(cls.name.as_str(), self.python_classes, "Test")
                            || has_tx_base
                            || has_ordinary_tc_base
                            || !methods.is_empty();
                    if is_test_class {
                        self.test_items.push(TopLevelTestItem::Class {
                            direct_tx_base,
                            direct_tx_mark,
                            has_ordinary_method_override,
                            unconditional_class_fixture_roots: class_fixture_roots,
                            has_non_object_bases,
                            methods,
                            has_conditional_members,
                        });
                    }
                }
            }
            Stmt::FunctionDef(def) => {
                if !self.in_function
                    && matches!(
                        def.name.as_str(),
                        "pytest_generate_tests" | "pytest_pycollect_makeitem"
                    )
                {
                    self.has_unprovable_collection = true;
                }
                let fixture_meta = if !self.in_function {
                    self.parse_fixture_decorators(&def.decorator_list)
                } else {
                    None
                };
                if let Some(meta) = fixture_meta {
                    if self.in_class && meta.has_dynamic_name_or_kwargs {
                        self.has_dynamic_class_fixture = true;
                    }
                    let exposed_name = meta
                        .name_override
                        .unwrap_or_else(|| def.name.as_str().to_owned());
                    let prev_fixture = self.current_fixture.replace(LocalFixtureDef {
                        name: exposed_name,
                        module_level: !self.in_class,
                        in_conditional: self.in_conditional,
                        may_autouse: meta.may_autouse,
                        proven_autouse: meta.proven_autouse,
                        param_deps: collect_fixture_param_names(&def.parameters),
                        getfixturevalue_deps: Vec::new(),
                        has_dynamic_getfixturevalue: false,
                        has_transactional_mark: false,
                    });
                    for dec in &def.decorator_list {
                        self.visit_expr(&dec.expression);
                    }
                    if !self.in_class {
                        self.django_db_aliases.remove(def.name.as_str());
                        self.usefixtures_aliases.remove(def.name.as_str());
                        self.parametrize_aliases.remove(def.name.as_str());
                        self.fixture_aliases.remove(def.name.as_str());
                    }
                    let prev_fn = self.in_function;
                    self.in_function = true;
                    self.visit_body(&def.body);
                    self.in_function = prev_fn;
                    if let Some(finished) =
                        std::mem::replace(&mut self.current_fixture, prev_fixture)
                    {
                        self.local_fixtures
                            .entry(finished.name.clone())
                            .or_default()
                            .push(finished);
                    }
                    return;
                }

                for dec in &def.decorator_list {
                    self.visit_expr(&dec.expression);
                }
                let is_test = !self.in_function
                    && (matches_pytest_name_pattern(
                        def.name.as_str(),
                        self.python_functions,
                        "test_",
                    ) || (self.in_class && def.name.as_str().starts_with("test")));
                if is_test {
                    let params = collect_fixture_param_names(&def.parameters);
                    let (direct_tx_mark, ord_override, mut roots, fn_param) =
                        self.inspect_direct_decorators(&def.decorator_list);
                    self.record_direct_parametrize(&fn_param);
                    for p in &params {
                        let proven_direct = fn_param.proven_direct_args.contains(p)
                            || self.module_proven_direct_args.contains(p)
                            || (self.in_class && self.current_class_proven_direct_args.contains(p));
                        if !proven_direct {
                            self.active_roots.insert(p.clone());
                        }
                    }
                    for p in collect_defaulted_param_names(&def.parameters) {
                        let may_indirect = fn_param.has_dynamic_direct
                            || fn_param.may_indirect_args.contains(&p)
                            || self.module_may_indirect_args.contains(&p)
                            || (self.in_class && self.current_class_may_indirect_args.contains(&p));
                        if may_indirect {
                            self.active_roots.insert(p);
                        }
                    }
                    if !self.in_class {
                        if ord_override {
                            self.has_explicit_ordinary_django_db_mark = true;
                        }
                        roots.extend(params.into_iter().filter(|p| {
                            !fn_param.may_direct_args.contains(p)
                                && !self.module_may_direct_args.contains(p)
                        }));
                        self.test_items.push(TopLevelTestItem::Function {
                            direct_tx_mark,
                            unconditional_fixture_roots: roots,
                        });
                    }
                }
                if !self.in_class && !self.in_function {
                    self.django_db_aliases.remove(def.name.as_str());
                    self.usefixtures_aliases.remove(def.name.as_str());
                    self.parametrize_aliases.remove(def.name.as_str());
                    self.fixture_aliases.remove(def.name.as_str());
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
        if let Expr::StringLiteral(s) = expr {
            let val = s.value.to_str();
            if self.is_transactional_fixture(val) || self.conftest.transactional_names.contains(val)
            {
                self.file_mentions_transactional_fixture_literal = true;
            }
        }
        if let Expr::Call(call) = expr {
            if !self.in_function && Self::is_dynamic_collection_call(call) {
                self.has_unprovable_collection = true;
            }
            if Self::is_param_call_ref(call.func.as_ref()) {
                let has_kwargs_unpack = call.arguments.keywords.iter().any(|k| k.arg.is_none());
                if has_kwargs_unpack
                    || call
                        .arguments
                        .find_keyword("marks")
                        .is_some_and(|kw| self.marks_expr_may_override_django_db(&kw.value))
                {
                    self.has_explicit_ordinary_django_db_mark = true;
                }
            }
            if self.is_django_db_mark_ref(call.func.as_ref()) {
                let (may_tx, proven_tx) = self.classify_django_db_call(call);
                if may_tx {
                    if let Some(fx) = &mut self.current_fixture {
                        fx.has_transactional_mark = true;
                    } else {
                        self.found_direct_tx = true;
                    }
                }
                if !proven_tx {
                    self.has_explicit_ordinary_django_db_mark = true;
                }
                for arg in &call.arguments.args {
                    self.visit_expr(arg);
                }
                for kw in &call.arguments.keywords {
                    self.visit_expr(&kw.value);
                }
                return;
            }
            self.record_fixture_request_call(call);
        } else if self.is_django_db_mark_ref(expr) {
            self.has_explicit_ordinary_django_db_mark = true;
        }
        visitor::walk_expr(self, expr);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ConftestTransactionalContext, TransactionalDjangoClassification,
        classify_transactional_django_db_with_context, has_transactional_django_db,
    };
    use crate::discovery::discover_test_files;
    use crate::protocol::ResourceLane;
    use pyrn_core::config::PyrnConfig;
    use std::collections::BTreeSet;
    use std::fs;

    fn detect(src: &str) -> bool {
        has_transactional_django_db(src, true, &[])
    }

    fn classify(src: &str) -> TransactionalDjangoClassification {
        let empty = BTreeSet::new();
        let conftest = ConftestTransactionalContext {
            transactional_names: &empty,
            unconditional_names: &empty,
            autouse_names: &empty,
            unconditional_autouse_names: &empty,
            has_ancestor_collection_hooks: false,
        };
        classify_transactional_django_db_with_context(src, true, &[], &[], &[], &conftest)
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
    fn distinguishes_pure_transactional_files_from_mixed_django_db_files() {
        // Pure transactional via per-test markers, module pytestmark, fixture, or TransactionTestCase.
        assert_eq!(
            classify(concat!(
                "class HelperPayload:\n",
                "    value = 1\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_a(): pass\n",
                "@pytest.mark.django_db(reset_sequences=True)\n",
                "def test_b(): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: true,
            }
        );
        assert_eq!(
            classify("pytestmark = pytest.mark.django_db(transaction=True)\ndef test_a(): pass\n"),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: true,
            }
        );
        assert_eq!(
            classify("def test_a(transactional_db): pass\ndef test_b(transactional_db): pass\n"),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: true,
            }
        );
        assert_eq!(
            classify(
                "from django.test import TransactionTestCase\nclass TestTx(TransactionTestCase):\n    def test_a(self): pass\n"
            ),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: true,
            }
        );
        assert_eq!(
            classify(concat!(
                "@pytest.fixture(autouse=True)\n",
                "def auto_tx(transactional_db): return transactional_db\n",
                "def test_a(): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: true,
            }
        );

        // Mixed file: ordinary `@pytest.mark.django_db` + transactional test.
        assert_eq!(
            classify(concat!(
                "@pytest.mark.django_db\n",
                "def test_ord(): pass\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx(): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );
        // Mixed file: `TestCase` + `TransactionTestCase`.
        assert_eq!(
            classify(concat!(
                "from django.test import TestCase, TransactionTestCase\n",
                "class TestOrd(TestCase):\n",
                "    def test_a(self): pass\n",
                "class TestTx(TransactionTestCase):\n",
                "    def test_b(self): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );
        // Mixed file: class with both ordinary and transactional methods.
        assert_eq!(
            classify(concat!(
                "class TestBoth:\n",
                "    @pytest.mark.django_db\n",
                "    def test_ord(self): pass\n",
                "    @pytest.mark.django_db(transaction=True)\n",
                "    def test_tx(self): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );
        // Mixed parametrize: only one `pytest.param` carries `transaction=True`.
        assert_eq!(
            classify(concat!(
                "@pytest.mark.parametrize('x', [\n",
                "    pytest.param(1, marks=pytest.mark.django_db),\n",
                "    pytest.param(2, marks=pytest.mark.django_db(transaction=True)),\n",
                "])\n",
                "def test_p(x): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );
        // Module-level `pytestmark = django_db(transaction=True)` overridden on one test with
        // `transaction=False` must stay mixed (`all_tests_transactional = false`).
        assert_eq!(
            classify(concat!(
                "pytestmark = pytest.mark.django_db(transaction=True)\n",
                "def test_tx(): pass\n",
                "@pytest.mark.django_db(transaction=False)\n",
                "def test_ord_override(): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );
        // Class-level `@pytest.mark.django_db(transaction=True)` overridden on one method with
        // `@pytest.mark.django_db` must stay mixed.
        assert_eq!(
            classify(concat!(
                "@pytest.mark.django_db(transaction=True)\n",
                "class TestOverride:\n",
                "    def test_tx(self): pass\n",
                "    @pytest.mark.django_db\n",
                "    def test_ord(self): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );
        // Dynamic `autouse=FLAG` transactional fixture may or may not activate on ordinary tests.
        assert_eq!(
            classify(concat!(
                "@pytest.fixture(autouse=FLAG)\n",
                "def maybe_auto(transactional_db): return transactional_db\n",
                "@pytest.mark.django_db\n",
                "def test_ord(): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );
        // Conditional conftest fixture (in `transactional_names` but NOT `unconditional_names`)
        // marks file transactional AND preserves ordinary flag.
        let cond_cf = BTreeSet::from(["maybe_tx_cf".to_owned()]);
        let empty = BTreeSet::new();
        let cond_ctx = ConftestTransactionalContext {
            transactional_names: &cond_cf,
            unconditional_names: &empty,
            autouse_names: &empty,
            unconditional_autouse_names: &empty,
            has_ancestor_collection_hooks: false,
        };
        assert_eq!(
            classify_transactional_django_db_with_context(
                "def test_a(maybe_tx_cf): pass\n",
                true,
                &[],
                &[],
                &[],
                &cond_ctx,
            ),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );
        // Conditional conftest `autouse=True` fixture (in `autouse_names` but NOT
        // `unconditional_autouse_names`) marks unannotated tests as potentially transactional
        // while keeping `all_tests_transactional = false`.
        let cond_autouse_ctx = ConftestTransactionalContext {
            transactional_names: &cond_cf,
            unconditional_names: &empty,
            autouse_names: &cond_cf,
            unconditional_autouse_names: &empty,
            has_ancestor_collection_hooks: false,
        };
        assert_eq!(
            classify_transactional_django_db_with_context(
                "@pytest.mark.use_tx\ndef test_a(): pass\n",
                true,
                &[],
                &[],
                &[],
                &cond_autouse_ctx,
            ),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );
        // Module-level `autouse=True` transactional fixture overridden inside a test class
        // (directly, via `name=...`, or via an intermediate dependency) must NOT declare the file
        // purely transactional.
        assert_eq!(
            classify(concat!(
                "@pytest.fixture(autouse=True)\n",
                "def auto_tx(transactional_db): return transactional_db\n",
                "def test_tx(): pass\n",
                "class TestOrd:\n",
                "    @pytest.fixture\n",
                "    def auto_tx(self, db): return db\n",
                "    def test_ord(self): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );
        assert_eq!(
            classify(concat!(
                "@pytest.fixture(autouse=True)\n",
                "def auto_tx(transactional_db): return transactional_db\n",
                "class TestOrdRenamed:\n",
                "    @pytest.fixture(name='auto_tx')\n",
                "    def _override(self, db): return db\n",
                "    def test_ord(self): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );
        assert_eq!(
            classify(concat!(
                "@pytest.fixture\n",
                "def backend(transactional_db): return transactional_db\n",
                "@pytest.fixture(autouse=True)\n",
                "def auto_setup(backend): return backend\n",
                "class TestOrdDepOverride:\n",
                "    @pytest.fixture\n",
                "    def backend(self, db): return db\n",
                "    def test_ord(self): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );
        // External base class on a test class could inherit a class fixture shadowing module
        // `autouse=True` transactional fixture; stay conservative (`all_tests_transactional = false`).
        assert_eq!(
            classify(concat!(
                "from helpers import BaseWithOrdinaryFixture\n",
                "@pytest.fixture(autouse=True)\n",
                "def auto_tx(transactional_db): return transactional_db\n",
                "class TestInherited(BaseWithOrdinaryFixture):\n",
                "    def test_ord(self): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );
        // Module-level `pytestmark = django_db(transaction=True)` alongside an ordinary Django
        // `TestCase` subclass must stay mixed because `TestCase` runs in ordinary mode.
        assert_eq!(
            classify(concat!(
                "from django.test import TestCase\n",
                "pytestmark = pytest.mark.django_db(transaction=True)\n",
                "def test_tx(): pass\n",
                "class TestOrd(TestCase):\n",
                "    def test_ord(self): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );
        // Parameter-level ordinary `django_db` overrides (`transaction=False`, bare `django_db`,
        // `django_db()`, or dynamic `marks=...`) under module-, class-, or function-level
        // transactional markers must keep `all_tests_transactional = false`.
        for src in [
            concat!(
                "pytestmark = pytest.mark.django_db(transaction=True)\n",
                "@pytest.mark.parametrize('x', [\n",
                "    pytest.param(1),\n",
                "    pytest.param(2, marks=pytest.mark.django_db(transaction=False)),\n",
                "])\n",
                "def test_p(x): pass\n",
            ),
            concat!(
                "pytestmark = pytest.mark.django_db(transaction=True)\n",
                "@pytest.mark.parametrize('x', [\n",
                "    pytest.param(1, marks=pytest.mark.django_db),\n",
                "])\n",
                "def test_p(x): pass\n",
            ),
            concat!(
                "pytestmark = pytest.mark.django_db(transaction=True)\n",
                "@pytest.mark.parametrize('x', [\n",
                "    pytest.param(1, marks=[pytest.mark.django_db()]),\n",
                "])\n",
                "def test_p(x): pass\n",
            ),
            concat!(
                "pytestmark = pytest.mark.django_db(transaction=True)\n",
                "@pytest.mark.parametrize('x', [\n",
                "    pytest.param(1, marks=DYNAMIC_MARKS),\n",
                "])\n",
                "def test_p(x): pass\n",
            ),
            concat!(
                "@pytest.mark.django_db(transaction=True)\n",
                "@pytest.mark.parametrize('x', [\n",
                "    pytest.param(1),\n",
                "    pytest.param(2, marks=pytest.mark.django_db(transaction=False)),\n",
                "])\n",
                "def test_fn_override(x): pass\n",
            ),
            concat!(
                "@pytest.mark.django_db(transaction=True)\n",
                "class TestParamOverride:\n",
                "    @pytest.mark.parametrize('x', [\n",
                "        pytest.param(1, marks=pytest.mark.django_db),\n",
                "    ])\n",
                "    def test_p(self, x): pass\n",
            ),
        ] {
            assert_eq!(
                classify(src),
                TransactionalDjangoClassification {
                    has_transactional_django_db: true,
                    all_tests_transactional: false,
                },
                "expected mixed classification for:\n{src}"
            );
        }
        // Non-django parameter marks (e.g. `pytest.mark.slow`) and aliased transactional marks
        // must remain pure transactional.
        assert_eq!(
            classify(concat!(
                "pytestmark = pytest.mark.django_db(transaction=True)\n",
                "@pytest.mark.parametrize('x', [\n",
                "    pytest.param(1, marks=pytest.mark.slow),\n",
                "    pytest.param(2, marks=[pytest.mark.xfail(reason='ok')]),\n",
                "])\n",
                "def test_p(x): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: true,
            }
        );
        assert_eq!(
            classify(concat!(
                "tx_db = pytest.mark.django_db\n",
                "@tx_db(True)\n",
                "def test_alias(): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: true,
            }
        );

        // Directly parametrized arguments replace fixtures and prune their dependencies:
        // `@pytest.mark.django_db` + `@pytest.mark.parametrize('seed_tx', [None])` must stay
        // ordinary (not proven transactional), whereas `indirect=True` or `indirect=['seed_tx']`
        // keeps `seed_tx` as a transactional fixture root.
        let cf_seed = BTreeSet::from(["seed_tx".to_owned()]);
        let seed_ctx = ConftestTransactionalContext {
            transactional_names: &cf_seed,
            unconditional_names: &cf_seed,
            autouse_names: &empty,
            unconditional_autouse_names: &empty,
            has_ancestor_collection_hooks: false,
        };
        assert_eq!(
            classify_transactional_django_db_with_context(
                concat!(
                    "@pytest.mark.django_db\n",
                    "@pytest.mark.parametrize('seed_tx', [None])\n",
                    "def test_ord(seed_tx): pass\n",
                ),
                true,
                &[],
                &[],
                &[],
                &seed_ctx,
            ),
            TransactionalDjangoClassification {
                has_transactional_django_db: false,
                all_tests_transactional: false,
            }
        );
        assert_eq!(
            classify_transactional_django_db_with_context(
                concat!(
                    "@pytest.mark.django_db\n",
                    "@pytest.mark.parametrize(['seed_tx', 'other'], [(None, 1)], indirect=['other'])\n",
                    "def test_ord(seed_tx, other): pass\n",
                ),
                true,
                &[],
                &[],
                &[],
                &seed_ctx,
            ),
            TransactionalDjangoClassification {
                has_transactional_django_db: false,
                all_tests_transactional: false,
            }
        );
        assert_eq!(
            classify_transactional_django_db_with_context(
                concat!(
                    "@pytest.mark.parametrize('seed_tx', [None], indirect=True)\n",
                    "def test_tx(seed_tx): pass\n",
                ),
                true,
                &[],
                &[],
                &[],
                &seed_ctx,
            ),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: true,
            }
        );
        assert_eq!(
            classify_transactional_django_db_with_context(
                concat!(
                    "@pytest.mark.parametrize('seed_tx, other', [(None, 1)], indirect=['seed_tx'])\n",
                    "def test_tx(seed_tx, other): pass\n",
                ),
                true,
                &[],
                &[],
                &[],
                &seed_ctx,
            ),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: true,
            }
        );
        // Dynamic `indirect=FLAG` fails safe: may be transactional AND may be ordinary.
        assert_eq!(
            classify_transactional_django_db_with_context(
                concat!(
                    "@pytest.mark.django_db\n",
                    "@pytest.mark.parametrize('seed_tx', [None], indirect=FLAG)\n",
                    "def test_maybe(seed_tx): pass\n",
                ),
                true,
                &[],
                &[],
                &[],
                &seed_ctx,
            ),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );
        // Direct parametrize shadowing an `autouse=True` transactional fixture (at function,
        // class, or module `pytestmark` level) must retain `all_tests_transactional = false`.
        for src in [
            concat!(
                "@pytest.fixture(autouse=True)\n",
                "def auto_tx(transactional_db): return transactional_db\n",
                "@pytest.mark.django_db\n",
                "@pytest.mark.parametrize('auto_tx', [None])\n",
                "def test_ord(auto_tx): pass\n",
            ),
            concat!(
                "@pytest.fixture(autouse=True)\n",
                "def auto_tx(transactional_db): return transactional_db\n",
                "@pytest.mark.parametrize('auto_tx', [None])\n",
                "class TestOrd:\n",
                "    @pytest.mark.django_db\n",
                "    def test_ord(self, auto_tx): pass\n",
            ),
            concat!(
                "pytestmark = pytest.mark.parametrize('auto_tx', [None])\n",
                "@pytest.fixture(autouse=True)\n",
                "def auto_tx(transactional_db): return transactional_db\n",
                "@pytest.mark.django_db\n",
                "def test_ord(auto_tx): pass\n",
            ),
            concat!(
                "@pytest.fixture(autouse=True)\n",
                "def auto_tx(transactional_db): return transactional_db\n",
                "def pytest_generate_tests(metafunc):\n",
                "    metafunc.parametrize('auto_tx', [None])\n",
                "@pytest.mark.django_db\n",
                "def test_ord(auto_tx): pass\n",
            ),
        ] {
            assert_eq!(
                classify(src),
                TransactionalDjangoClassification {
                    has_transactional_django_db: true,
                    all_tests_transactional: false,
                },
                "expected mixed classification when direct parametrize or pytest_generate_tests overrides autouse:\n{src}"
            );
        }
        // Normal unrelated `@pytest.mark.parametrize('x', [1, 2])` alongside `transactional_db`
        // must remain pure transactional.
        assert_eq!(
            classify(concat!(
                "@pytest.mark.parametrize('x', [1, 2])\n",
                "def test_tx(x, transactional_db): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: true,
            }
        );

        // Nested test classes and dynamic/unprovable test-collection constructs must NEVER be
        // proven purely transactional (`all_tests_transactional = false`), even when outer tests
        // use `transactional_db`, `TransactionTestCase`, or module/class `django_db(transaction=True)`.
        for src in [
            // Nested test class inside a class whose outer method uses `transactional_db`.
            concat!(
                "import pytest\n",
                "class TestOuter:\n",
                "    def test_tx(self, transactional_db): pass\n",
                "    class TestInner:\n",
                "        @pytest.mark.django_db\n",
                "        def test_ord(self): pass\n",
            ),
            // Nested test class inside a `TransactionTestCase` or transactional-marked class.
            concat!(
                "import pytest\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "class TestOuter:\n",
                "    def test_tx(self): pass\n",
                "    class TestInner:\n",
                "        def test_ord(self, db): pass\n",
            ),
            // Nested class inside a function alongside a transactional test.
            concat!(
                "import pytest\n",
                "def make_suite():\n",
                "    class Inner:\n",
                "        pass\n",
                "    return Inner\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx(): pass\n",
            ),
            // Top-level dynamic `test_*` / `Test*` alias assignments.
            concat!(
                "import pytest\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx(): pass\n",
                "test_generated = make_ordinary_test()\n",
            ),
            concat!(
                "import pytest\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx(): pass\n",
                "TestAlias = OrdinaryTestSuite\n",
            ),
            // Class-level `test_*` attribute assignment.
            concat!(
                "class TestOuter:\n",
                "    def test_tx(self, transactional_db): pass\n",
                "    test_extra = ordinary_helper\n",
            ),
            // `__test__ = True` opt-in class or attribute.
            concat!(
                "import pytest\n",
                "class CustomSuite(ExternalBase):\n",
                "    __test__ = True\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx(): pass\n",
            ),
            concat!(
                "import pytest\n",
                "def helper(): pass\n",
                "helper.__test__ = True\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx(): pass\n",
            ),
            // Custom collector hook and class-level `pytest_generate_tests`.
            concat!(
                "import pytest\n",
                "def pytest_pycollect_makeitem(collector, name, obj): return None\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx(): pass\n",
            ),
            concat!(
                "import pytest\n",
                "class TestClassHook:\n",
                "    def pytest_generate_tests(self, metafunc): pass\n",
                "    def test_tx(self, transactional_db): pass\n",
            ),
            // Module/class-level `globals()`, `vars()`, `locals()`, 3-arg `type(...)`, metaclass,
            // and `pytestmark` in-place mutation or overwrite.
            concat!(
                "import pytest\n",
                "globals()['test_ord'] = make_ord()\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx(): pass\n",
            ),
            concat!(
                "import pytest\n",
                "vars(TestBox)['test_ord'] = make_ord()\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx(): pass\n",
            ),
            concat!(
                "import pytest\n",
                "DynamicCls = type('TestDyn', (object,), {'test_ord': make_ord()})\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx(): pass\n",
            ),
            concat!(
                "import pytest\n",
                "class TestMeta(metaclass=GenerateTestsMeta):\n",
                "    def test_tx(self, transactional_db): pass\n",
            ),
            concat!(
                "import pytest\n",
                "pytestmark = [pytest.mark.django_db(transaction=True)]\n",
                "pytestmark.append(pytest.mark.parametrize('auto_tx', [None]))\n",
                "def test_tx(): pass\n",
            ),
            concat!(
                "import pytest\n",
                "class TestOverwriteMark:\n",
                "    pytestmark = pytest.mark.django_db(transaction=True)\n",
                "    pytestmark = pytest.mark.slow\n",
                "    def test_ord(self): pass\n",
            ),
        ] {
            assert_eq!(
                classify(src),
                TransactionalDjangoClassification {
                    has_transactional_django_db: true,
                    all_tests_transactional: false,
                },
                "expected conservative mixed classification (`all_tests_transactional = false`) for:\n{src}"
            );
        }

        // Benign literal class constants (e.g. `test_url = '/api/'`) and local variables inside
        // test bodies (e.g. `test_result = run()`) must NOT downgrade a pure transactional file.
        assert_eq!(
            classify(concat!(
                "class TestPure:\n",
                "    test_url = '/api/v1/'\n",
                "    test_user = None\n",
                "    def test_tx(self, transactional_db):\n",
                "        test_result = compute()\n",
                "        assert test_result is not None\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: true,
            }
        );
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
    fn restricts_local_fixture_transactional_detection_to_active_and_autouse_roots() {
        // Unused non-autouse local fixture accepting `transactional_db` stays ordinary.
        assert!(!detect(concat!(
            "import pytest\n",
            "@pytest.fixture\n",
            "def unused_tx(transactional_db):\n",
            "    return transactional_db\n",
            "@pytest.mark.django_db\n",
            "def test_ordinary():\n",
            "    assert True\n",
        )));
        // Unused non-autouse local fixture using `getfixturevalue` stays ordinary.
        assert!(!detect(concat!(
            "import pytest\n",
            "@pytest.fixture\n",
            "def unused_gv(request):\n",
            "    return request.getfixturevalue('transactional_db')\n",
            "@pytest.mark.django_db\n",
            "def test_ordinary():\n",
            "    assert True\n",
        )));
        // Unused transitive local fixture chain stays ordinary.
        assert!(!detect(concat!(
            "import pytest\n",
            "@pytest.fixture\n",
            "def inner_tx(transactional_db):\n",
            "    return transactional_db\n",
            "@pytest.fixture\n",
            "def outer_tx(inner_tx):\n",
            "    return inner_tx\n",
            "@pytest.mark.django_db\n",
            "def test_ordinary():\n",
            "    assert True\n",
        )));

        // Directly or transitively requested local fixture is transactional.
        assert!(detect(concat!(
            "import pytest\n",
            "@pytest.fixture\n",
            "def inner_tx(transactional_db):\n",
            "    return transactional_db\n",
            "@pytest.fixture\n",
            "def outer_tx(inner_tx):\n",
            "    return inner_tx\n",
            "def test_uses_outer(outer_tx):\n",
            "    assert outer_tx is not None\n",
        )));
        // Local fixture requested via `usefixtures` or `getfixturevalue` is transactional.
        assert!(detect(concat!(
            "import pytest\n",
            "@pytest.fixture\n",
            "def local_tx(transactional_db):\n",
            "    return transactional_db\n",
            "pytestmark = pytest.mark.usefixtures('local_tx')\n",
            "def test_uses_via_mark():\n",
            "    assert True\n",
        )));
        assert!(detect(concat!(
            "import pytest\n",
            "@pytest.fixture(name='renamed_tx')\n",
            "def _impl(transactional_db):\n",
            "    return transactional_db\n",
            "def test_uses_renamed(renamed_tx):\n",
            "    assert renamed_tx is not None\n",
        )));
        assert!(!detect(concat!(
            "import pytest\n",
            "@pytest.fixture(name='renamed_tx')\n",
            "def _impl(transactional_db):\n",
            "    return transactional_db\n",
            "@pytest.mark.django_db\n",
            "def test_ordinary():\n",
            "    assert True\n",
        )));

        // `autouse=True` local fixture (directly or transitively) is transactional.
        assert!(detect(concat!(
            "import pytest\n",
            "@pytest.fixture(autouse=True)\n",
            "def auto_tx(transactional_db):\n",
            "    return transactional_db\n",
            "@pytest.mark.django_db\n",
            "def test_ordinary():\n",
            "    assert True\n",
        )));
        assert!(detect(concat!(
            "import pytest\n",
            "@pytest.fixture\n",
            "def inner_tx(transactional_db):\n",
            "    return transactional_db\n",
            "@pytest.fixture(autouse=True)\n",
            "def auto_wrapper(inner_tx):\n",
            "    return inner_tx\n",
            "@pytest.mark.django_db\n",
            "def test_ordinary():\n",
            "    assert True\n",
        )));

        // Dynamic `getfixturevalue` inside an active test fails safe when a local transactional
        // fixture exists, but does not trigger from an unused fixture alone.
        assert!(detect(concat!(
            "import pytest\n",
            "@pytest.fixture\n",
            "def local_tx(transactional_db):\n",
            "    return transactional_db\n",
            "def test_dynamic(request, name):\n",
            "    request.getfixturevalue(name)\n",
        )));
        assert!(!detect(concat!(
            "import pytest\n",
            "@pytest.fixture\n",
            "def local_tx(transactional_db):\n",
            "    return transactional_db\n",
            "@pytest.fixture\n",
            "def unused_dynamic(request):\n",
            "    return request.getfixturevalue(request.param)\n",
            "@pytest.mark.django_db\n",
            "def test_ordinary():\n",
            "    assert True\n",
        )));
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
        fs::create_dir_all(root.join("tests/standard")).unwrap();
        fs::create_dir_all(root.join("tests/conditional_autouse")).unwrap();
        fs::create_dir_all(root.join("tests/unconditional_autouse")).unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\nDJANGO_SETTINGS_MODULE = app.settings\ntestpaths = tests\n",
        )
        .unwrap();

        // 1. Standard non-autouse transactional fixture in conftest must only mark files that
        //    actually request it (without poisoning ordinary files).
        fs::write(
            root.join("tests/standard/conftest.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def seed_tx(transactional_db):\n",
                "    return transactional_db\n",
                "@pytest.fixture\n",
                "def maybe_tx(request):\n",
                "    if request.node.get_closest_marker('use_tx'):\n",
                "        return request.getfixturevalue('transactional_db')\n",
                "    return request.getfixturevalue('db')\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/standard/test_via_conftest.py"),
            "def test_uses_conftest_tx(seed_tx):\n    assert seed_tx is not None\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/standard/test_via_cond_conftest.py"),
            "def test_uses_cond(maybe_tx):\n    assert maybe_tx is not None\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/standard/test_ordinary_db.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_ord():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/standard/test_direct_tx.py"),
            "import pytest\n@pytest.mark.django_db(transaction=True)\ndef test_tx():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/standard/test_mixed_db.py"),
            concat!(
                "import pytest\n",
                "@pytest.mark.django_db\n",
                "def test_ord():\n",
                "    assert True\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/standard/test_serialized_rollback_only.py"),
            "import pytest\n@pytest.mark.django_db(serialized_rollback=True)\ndef test_sr(django_db_serialized_rollback):\n    assert True\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/standard/test_unused_local_tx_fixture.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def unused_tx(transactional_db):\n",
                "    return transactional_db\n",
                "@pytest.fixture\n",
                "def unused_conftest_wrapper(seed_tx):\n",
                "    return seed_tx\n",
                "@pytest.mark.django_db\n",
                "def test_ordinary_only():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/standard/test_local_override_to_ordinary.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def seed_tx(db):\n",
                "    return db\n",
                "def test_uses_overridden(seed_tx):\n",
                "    assert seed_tx is not None\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/standard/test_local_super_override_tx.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def seed_tx(seed_tx):\n",
                "    return seed_tx\n",
                "def test_uses_super(seed_tx):\n",
                "    assert seed_tx is not None\n",
            ),
        )
        .unwrap();

        // 2. Conditional `autouse=True` conftest fixture calling `getfixturevalue('transactional_db')`
        //    must mark tests under it as potentially transactional (`has_transactional_django_db = true`)
        //    while keeping `has_ordinary_django_db = true` unless proven purely transactional or shadowed.
        fs::write(
            root.join("tests/conditional_autouse/conftest.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture(autouse=True)\n",
                "def conditional_marker_hook(request):\n",
                "    if request.node.get_closest_marker('use_tx'):\n",
                "        request.getfixturevalue('transactional_db')\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/conditional_autouse/test_custom_marker.py"),
            "import pytest\n@pytest.mark.use_tx\ndef test_enables_tx_branch():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/conditional_autouse/test_ordinary_under_cond_autouse.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_ord():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/conditional_autouse/test_direct_tx_under_cond_autouse.py"),
            "import pytest\n@pytest.mark.django_db(transaction=True)\ndef test_tx():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/conditional_autouse/test_shadowed_cond_autouse.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def conditional_marker_hook():\n",
                "    return None\n",
                "@pytest.mark.django_db\n",
                "def test_ord():\n",
                "    assert True\n",
            ),
        )
        .unwrap();

        // 3. Unconditional `autouse=True` conftest fixture makes unshadowed files pure transactional,
        //    module-shadowed files ordinary, and class-shadowed (direct or transitive dep) files mixed.
        fs::write(
            root.join("tests/unconditional_autouse/conftest.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def inner_tx(transactional_db):\n",
                "    return transactional_db\n",
                "@pytest.fixture(autouse=True)\n",
                "def auto_tx(inner_tx):\n",
                "    return inner_tx\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/unconditional_autouse/test_plain_auto.py"),
            "def test_tx():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/unconditional_autouse/test_module_shadow.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def auto_tx(db):\n",
                "    return db\n",
                "def test_ord():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/unconditional_autouse/test_class_shadow.py"),
            concat!(
                "import pytest\n",
                "def test_tx():\n",
                "    assert True\n",
                "class TestOrd:\n",
                "    @pytest.fixture\n",
                "    def auto_tx(self, db):\n",
                "        return db\n",
                "    def test_ord(self):\n",
                "        assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/unconditional_autouse/test_class_shadow_inner_dep.py"),
            concat!(
                "import pytest\n",
                "class TestOrd:\n",
                "    @pytest.fixture\n",
                "    def inner_tx(self, db):\n",
                "        return db\n",
                "    def test_ord(self):\n",
                "        assert True\n",
            ),
        )
        .unwrap();

        let files = discover_test_files(root, &[], None, &PyrnConfig::default()).expect("discover");
        let by_path = |rel: &str| {
            files
                .iter()
                .find(|f| f.rel_path == rel)
                .unwrap_or_else(|| panic!("missing {rel}"))
        };

        // Standard subtree
        let via_cf = by_path("tests/standard/test_via_conftest.py");
        assert_eq!(via_cf.lane, ResourceLane::SqliteDjango);
        assert!(via_cf.has_transactional_django_db);
        assert!(!via_cf.has_ordinary_django_db);

        let via_cond = by_path("tests/standard/test_via_cond_conftest.py");
        assert_eq!(via_cond.lane, ResourceLane::SqliteDjango);
        assert!(via_cond.has_transactional_django_db);
        assert!(via_cond.has_ordinary_django_db);

        let ord = by_path("tests/standard/test_ordinary_db.py");
        assert_eq!(ord.lane, ResourceLane::SqliteDjango);
        assert!(!ord.has_transactional_django_db);
        assert!(ord.has_ordinary_django_db);

        let direct = by_path("tests/standard/test_direct_tx.py");
        assert_eq!(direct.lane, ResourceLane::SqliteDjango);
        assert!(direct.has_transactional_django_db);
        assert!(!direct.has_ordinary_django_db);

        let mixed = by_path("tests/standard/test_mixed_db.py");
        assert_eq!(mixed.lane, ResourceLane::SqliteDjango);
        assert!(mixed.has_transactional_django_db);
        assert!(mixed.has_ordinary_django_db);

        let sr_only = by_path("tests/standard/test_serialized_rollback_only.py");
        assert_eq!(sr_only.lane, ResourceLane::SqliteDjango);
        assert!(!sr_only.has_transactional_django_db);
        assert!(sr_only.has_ordinary_django_db);

        let unused_local = by_path("tests/standard/test_unused_local_tx_fixture.py");
        assert_eq!(unused_local.lane, ResourceLane::SqliteDjango);
        assert!(!unused_local.has_transactional_django_db);
        assert!(unused_local.has_ordinary_django_db);

        let overridden = by_path("tests/standard/test_local_override_to_ordinary.py");
        assert_eq!(overridden.lane, ResourceLane::SqliteDjango);
        assert!(!overridden.has_transactional_django_db);
        assert!(overridden.has_ordinary_django_db);

        let super_override = by_path("tests/standard/test_local_super_override_tx.py");
        assert_eq!(super_override.lane, ResourceLane::SqliteDjango);
        assert!(super_override.has_transactional_django_db);
        assert!(!super_override.has_ordinary_django_db);

        // Conditional autouse subtree
        let custom_marker = by_path("tests/conditional_autouse/test_custom_marker.py");
        assert_eq!(custom_marker.lane, ResourceLane::SqliteDjango);
        assert!(
            custom_marker.has_transactional_django_db,
            "conditional autouse conftest fixture must mark custom-marker file as potentially transactional"
        );
        assert!(
            custom_marker.has_ordinary_django_db,
            "conditional autouse conftest fixture must NOT falsely mark file as purely transactional"
        );

        let ord_cond = by_path("tests/conditional_autouse/test_ordinary_under_cond_autouse.py");
        assert_eq!(ord_cond.lane, ResourceLane::SqliteDjango);
        assert!(ord_cond.has_transactional_django_db);
        assert!(ord_cond.has_ordinary_django_db);

        let direct_cond = by_path("tests/conditional_autouse/test_direct_tx_under_cond_autouse.py");
        assert_eq!(direct_cond.lane, ResourceLane::SqliteDjango);
        assert!(direct_cond.has_transactional_django_db);
        assert!(!direct_cond.has_ordinary_django_db);

        let shadowed_cond = by_path("tests/conditional_autouse/test_shadowed_cond_autouse.py");
        assert_eq!(shadowed_cond.lane, ResourceLane::SqliteDjango);
        assert!(!shadowed_cond.has_transactional_django_db);
        assert!(shadowed_cond.has_ordinary_django_db);

        // Unconditional autouse subtree
        let plain_auto = by_path("tests/unconditional_autouse/test_plain_auto.py");
        assert_eq!(plain_auto.lane, ResourceLane::SqliteDjango);
        assert!(plain_auto.has_transactional_django_db);
        assert!(!plain_auto.has_ordinary_django_db);

        let mod_shadow = by_path("tests/unconditional_autouse/test_module_shadow.py");
        assert_eq!(mod_shadow.lane, ResourceLane::SqliteDjango);
        assert!(!mod_shadow.has_transactional_django_db);
        assert!(mod_shadow.has_ordinary_django_db);

        let cls_shadow = by_path("tests/unconditional_autouse/test_class_shadow.py");
        assert_eq!(cls_shadow.lane, ResourceLane::SqliteDjango);
        assert!(cls_shadow.has_transactional_django_db);
        assert!(
            cls_shadow.has_ordinary_django_db,
            "class-level fixture override of conftest autouse transactional fixture must retain has_ordinary_django_db"
        );

        let cls_shadow_inner =
            by_path("tests/unconditional_autouse/test_class_shadow_inner_dep.py");
        assert_eq!(cls_shadow_inner.lane, ResourceLane::SqliteDjango);
        assert!(cls_shadow_inner.has_transactional_django_db);
        assert!(
            cls_shadow_inner.has_ordinary_django_db,
            "class-level override of an intermediate conftest transactional dependency must retain has_ordinary_django_db"
        );
    }

    #[test]
    fn discovery_propagates_pytest_plugins_transactional_and_autouse_fixtures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests/plug_explicit")).unwrap();
        fs::create_dir_all(root.join("tests/plug_auto")).unwrap();
        fs::create_dir_all(root.join("tests/plug_cond_auto")).unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\nDJANGO_SETTINGS_MODULE = app.settings\ntestpaths = tests\n",
        )
        .unwrap();
        fs::write(
            root.join("plugin_tx_explicit.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def tx_data(transactional_db):\n",
                "    return transactional_db\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("plugin_tx_auto.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture(autouse=True)\n",
                "def auto_plugin_tx(transactional_db):\n",
                "    return transactional_db\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("plugin_tx_cond_auto.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture(autouse=True)\n",
                "def cond_plugin_tx(request):\n",
                "    if request.node.get_closest_marker('use_tx'):\n",
                "        request.getfixturevalue('transactional_db')\n",
            ),
        )
        .unwrap();

        fs::write(
            root.join("tests/plug_explicit/conftest.py"),
            "pytest_plugins = ['plugin_tx_explicit']\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/plug_explicit/test_uses_plugin_tx.py"),
            "def test_a(tx_data):\n    assert tx_data is not None\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/plug_explicit/test_ordinary_with_plugin.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_ord():\n    assert True\n",
        )
        .unwrap();

        fs::write(
            root.join("tests/plug_auto/conftest.py"),
            "pytest_plugins = ['plugin_tx_auto']\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/plug_auto/test_auto_from_plugin.py"),
            "def test_a():\n    assert True\n",
        )
        .unwrap();

        fs::write(
            root.join("tests/plug_cond_auto/conftest.py"),
            "pytest_plugins = ['plugin_tx_cond_auto']\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/plug_cond_auto/test_cond_from_plugin.py"),
            "import pytest\n@pytest.mark.use_tx\ndef test_a():\n    assert True\n",
        )
        .unwrap();

        let files = discover_test_files(root, &[], None, &PyrnConfig::default()).expect("discover");
        let by_path = |rel: &str| {
            files
                .iter()
                .find(|f| f.rel_path == rel)
                .unwrap_or_else(|| panic!("missing {rel}"))
        };

        let explicit_tx = by_path("tests/plug_explicit/test_uses_plugin_tx.py");
        assert_eq!(explicit_tx.lane, ResourceLane::SqliteDjango);
        assert!(explicit_tx.has_transactional_django_db);
        assert!(!explicit_tx.has_ordinary_django_db);

        let ordinary_with_plug = by_path("tests/plug_explicit/test_ordinary_with_plugin.py");
        assert_eq!(ordinary_with_plug.lane, ResourceLane::SqliteDjango);
        assert!(!ordinary_with_plug.has_transactional_django_db);
        assert!(ordinary_with_plug.has_ordinary_django_db);

        let auto_plug = by_path("tests/plug_auto/test_auto_from_plugin.py");
        assert_eq!(auto_plug.lane, ResourceLane::SqliteDjango);
        assert!(auto_plug.has_transactional_django_db);
        assert!(!auto_plug.has_ordinary_django_db);

        let cond_auto_plug = by_path("tests/plug_cond_auto/test_cond_from_plugin.py");
        assert_eq!(cond_auto_plug.lane, ResourceLane::SqliteDjango);
        assert!(cond_auto_plug.has_transactional_django_db);
        assert!(cond_auto_plug.has_ordinary_django_db);
    }

    #[test]
    fn discovery_retains_ordinary_django_db_under_ancestor_and_plugin_collection_hooks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        for sub in [
            "tests/conftest_gen",
            "tests/conftest_gen_plain_ord",
            "tests/plug_gen",
            "tests/plug_modify",
            "tests/conftest_finish_only",
            "tests/conftest_cfg_reg",
        ] {
            fs::create_dir_all(root.join(sub)).unwrap();
        }
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\nDJANGO_SETTINGS_MODULE = app.settings\ntestpaths = tests\n",
        )
        .unwrap();

        // 1. Ancestor `conftest.py` defines `autouse=True` `seed_tx(transactional_db)` AND
        //    `pytest_generate_tests` directly parametrizing `seed_tx` -> ordinary `django_db`
        //    test must retain `has_ordinary_django_db = true`.
        fs::write(
            root.join("tests/conftest_gen/conftest.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture(autouse=True)\n",
                "def seed_tx(transactional_db):\n",
                "    return transactional_db\n",
                "def pytest_generate_tests(metafunc):\n",
                "    if 'seed_tx' in metafunc.fixturenames:\n",
                "        metafunc.parametrize('seed_tx', [None])\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/conftest_gen/test_pruned_autouse.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_ord(seed_tx):\n    assert seed_tx is None\n",
        )
        .unwrap();

        // 2. Ancestor `pytest_generate_tests` WITHOUT transactional fixtures must NOT poison
        //    ordinary `@pytest.mark.django_db` files into transactional.
        fs::write(
            root.join("tests/conftest_gen_plain_ord/conftest.py"),
            "def pytest_generate_tests(metafunc):\n    pass\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/conftest_gen_plain_ord/test_ord.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_ord():\n    assert True\n",
        )
        .unwrap();

        // 3. `pytest_plugins` module with `pytest_generate_tests` or `pytest_collection_modifyitems`
        //    retains `has_ordinary_django_db = true` on transactional files under it.
        fs::write(
            root.join("plug_gen_hook.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture(autouse=True)\n",
                "def seed_tx(transactional_db):\n",
                "    return transactional_db\n",
                "def pytest_generate_tests(metafunc):\n",
                "    if 'seed_tx' in metafunc.fixturenames:\n",
                "        metafunc.parametrize('seed_tx', [None])\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/plug_gen/conftest.py"),
            "pytest_plugins = ['plug_gen_hook']\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/plug_gen/test_from_plug_gen.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_ord(seed_tx):\n    assert seed_tx is None\n",
        )
        .unwrap();

        fs::write(
            root.join("plug_modify_hook.py"),
            "def pytest_collection_modifyitems(items):\n    for item in items:\n        item.own_markers.clear()\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/plug_modify/conftest.py"),
            "pytest_plugins = ['plug_modify_hook']\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/plug_modify/test_from_plug_modify.py"),
            "import pytest\n@pytest.mark.django_db(transaction=True)\ndef test_tx():\n    assert True\n",
        )
        .unwrap();

        // 4. Plain `pytest_collection_finish` in ancestor `conftest.py` does NOT prevent a pure
        //    transactional file from remaining purely transactional.
        fs::write(
            root.join("tests/conftest_finish_only/conftest.py"),
            "def pytest_collection_finish(session):\n    session.config._seen = len(session.items)\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/conftest_finish_only/test_pure_tx.py"),
            "import pytest\n@pytest.mark.django_db(transaction=True)\ndef test_tx():\n    assert True\n",
        )
        .unwrap();

        // 5. Ancestor `pytest_configure` dynamically registering a plugin retains
        //    `has_ordinary_django_db = true`.
        fs::write(
            root.join("tests/conftest_cfg_reg/conftest.py"),
            concat!(
                "class DynPlugin:\n",
                "    pass\n",
                "def pytest_configure(config):\n",
                "    config.pluginmanager.register(DynPlugin())\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/conftest_cfg_reg/test_tx.py"),
            "import pytest\n@pytest.mark.django_db(transaction=True)\ndef test_tx():\n    assert True\n",
        )
        .unwrap();

        let files = discover_test_files(root, &[], None, &PyrnConfig::default()).expect("discover");
        let by_path = |rel: &str| {
            files
                .iter()
                .find(|f| f.rel_path == rel)
                .unwrap_or_else(|| panic!("missing {rel}"))
        };

        let pruned = by_path("tests/conftest_gen/test_pruned_autouse.py");
        assert_eq!(pruned.lane, ResourceLane::SqliteDjango);
        assert!(pruned.has_transactional_django_db);
        assert!(
            pruned.has_ordinary_django_db,
            "ancestor pytest_generate_tests must retain has_ordinary_django_db"
        );

        let plain_ord = by_path("tests/conftest_gen_plain_ord/test_ord.py");
        assert_eq!(plain_ord.lane, ResourceLane::SqliteDjango);
        assert!(!plain_ord.has_transactional_django_db);
        assert!(plain_ord.has_ordinary_django_db);

        let plug_gen = by_path("tests/plug_gen/test_from_plug_gen.py");
        assert_eq!(plug_gen.lane, ResourceLane::SqliteDjango);
        assert!(plug_gen.has_transactional_django_db);
        assert!(
            plug_gen.has_ordinary_django_db,
            "pytest_plugins pytest_generate_tests must retain has_ordinary_django_db"
        );

        let plug_modify = by_path("tests/plug_modify/test_from_plug_modify.py");
        assert_eq!(plug_modify.lane, ResourceLane::SqliteDjango);
        assert!(plug_modify.has_transactional_django_db);
        assert!(
            plug_modify.has_ordinary_django_db,
            "pytest_plugins pytest_collection_modifyitems must retain has_ordinary_django_db"
        );

        let finish_only = by_path("tests/conftest_finish_only/test_pure_tx.py");
        assert_eq!(finish_only.lane, ResourceLane::SqliteDjango);
        assert!(finish_only.has_transactional_django_db);
        assert!(
            !finish_only.has_ordinary_django_db,
            "plain pytest_collection_finish must not downgrade pure transactional files"
        );

        let cfg_reg = by_path("tests/conftest_cfg_reg/test_tx.py");
        assert_eq!(cfg_reg.lane, ResourceLane::SqliteDjango);
        assert!(cfg_reg.has_transactional_django_db);
        assert!(
            cfg_reg.has_ordinary_django_db,
            "dynamic pytest_configure plugin registration must retain has_ordinary_django_db"
        );
    }

    #[test]
    fn excludes_default_valued_parameters_from_fixture_roots() {
        // Default-valued parameters (positional-only, normal, or keyword-only) on test functions,
        // test methods, local fixtures, and autouse local fixtures do NOT request pytest fixtures.
        for src in [
            "@pytest.mark.django_db\ndef test_ord(transactional_db=None): pass\n",
            "@pytest.mark.django_db\ndef test_ord_posonly(transactional_db=None, /, *, live_server=None): pass\n",
            concat!(
                "class TestDefaultParam:\n",
                "    @pytest.mark.django_db\n",
                "    def test_ord(self, transactional_db=None): pass\n",
            ),
            concat!(
                "@pytest.fixture\n",
                "def helper(transactional_db=None):\n",
                "    return transactional_db\n",
                "@pytest.mark.django_db\n",
                "def test_ord(helper): pass\n",
            ),
            concat!(
                "@pytest.fixture(autouse=True)\n",
                "def auto_helper(transactional_db=None):\n",
                "    return transactional_db\n",
                "@pytest.mark.django_db\n",
                "def test_ord(): pass\n",
            ),
            concat!(
                "class TestAutoDefault:\n",
                "    @pytest.fixture(autouse=True)\n",
                "    def auto_helper(self, transactional_db=None):\n",
                "        return transactional_db\n",
                "    @pytest.mark.django_db\n",
                "    def test_ord(self): pass\n",
            ),
        ] {
            assert_eq!(
                classify(src),
                TransactionalDjangoClassification {
                    has_transactional_django_db: false,
                    all_tests_transactional: false,
                },
                "expected ordinary (non-transactional) classification for:\n{src}"
            );
        }

        // Mixed file with a transactional test + an ordinary test having `transactional_db=None`
        // must stay mixed (`all_tests_transactional = false`).
        assert_eq!(
            classify(concat!(
                "def test_tx(transactional_db): pass\n",
                "@pytest.mark.django_db\n",
                "def test_ord(transactional_db=None): pass\n",
            )),
            TransactionalDjangoClassification {
                has_transactional_django_db: true,
                all_tests_transactional: false,
            }
        );

        // Indirect `@pytest.mark.parametrize(..., indirect=True)` on a defaulted parameter still
        // requests the fixture at runtime and must remain detected as transactional.
        assert!(detect(concat!(
            "@pytest.mark.parametrize('transactional_db', [1], indirect=True)\n",
            "def test_indirect_default(transactional_db=None): pass\n",
        )));

        // Conftest fixtures with default-valued `transactional_db=None` must also stay ordinary.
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
                "def helper(transactional_db=None):\n",
                "    return transactional_db\n",
                "@pytest.fixture(autouse=True)\n",
                "def auto_helper(transactional_db=None):\n",
                "    return transactional_db\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/test_default_conftest.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_ord(helper):\n    assert helper is None\n",
        )
        .unwrap();

        let files = discover_test_files(root, &[], None, &PyrnConfig::default()).expect("discover");
        let f = files
            .iter()
            .find(|f| f.rel_path == "tests/test_default_conftest.py")
            .expect("discovered test file");
        assert_eq!(f.lane, ResourceLane::SqliteDjango);
        assert!(
            !f.has_transactional_django_db,
            "conftest fixtures with default-valued transactional_db=None must stay ordinary"
        );
        assert!(f.has_ordinary_django_db);
    }
}
