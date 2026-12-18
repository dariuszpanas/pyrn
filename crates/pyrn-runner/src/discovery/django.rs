//! Static detection of transactional Django DB test files for `pytest-django`
//! ordering and worker-isolation parity.

use super::matches_pytest_name_pattern;
use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{Decorator, Expr, ExprCall, Number, Parameters, Stmt};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

pub(super) const UNAMBIGUOUS_TRANSACTIONAL_FIXTURES: &[&str] =
    &["transactional_db", "django_db_reset_sequences"];

pub(super) const CONTEXTUAL_TRANSACTIONAL_FIXTURE: &str = "live_server";

pub(super) const TRANSACTIONAL_TESTCASE_BASES: &[&str] = &[
    "TransactionTestCase",
    "APITransactionTestCase",
    "LiveServerTestCase",
    "StaticLiveServerTestCase",
    "ChannelsLiveServerTestCase",
];

const ORDINARY_DJANGO_DB_FIXTURES: &[&str] = &[
    "db",
    "admin_client",
    "admin_user",
    "django_user_model",
    "django_username_field",
    "django_db_setup",
    "django_db_serialized_rollback",
    "django_db_blocker",
];

const ORDINARY_TESTCASE_BASES: &[&str] = &["TestCase", "APITestCase"];

const SIMPLE_TESTCASE_BASES: &[&str] = &["SimpleTestCase", "APISimpleTestCase"];

/// Static Django DB classification for a discovered test file.
///
/// `has_transactional` detects whether any test may execute in transactional Django DB mode.
/// `likely_mixed` is strictly a performance/scheduling hint (computed only when
/// `has_transactional` is `true`) indicating the file also appears to contain ordinary Django DB
/// tests or unresolved dynamic `request.getfixturevalue(...)` calls. Runtime
/// `_items_need_unflushed_django_db` in the Python worker remains the sole correctness boundary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DjangoDbClassification {
    pub has_transactional: bool,
    pub likely_mixed: bool,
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
        || (django_context && (content.contains("live_server") || content.contains("fixture")))
}

/// Metadata for a fixture imported directly into a test module (e.g. `from helpers import tx_data`,
/// `from helpers import tx_data as my_tx`, `from helpers import *`, or `tx_data = helpers.tx_data`).
#[derive(Clone, Debug)]
pub(crate) struct ImportedFixtureInfo {
    pub name: String,
    pub autouse: bool,
    pub params: Vec<String>,
    pub has_dynamic_getfixturevalue: bool,
}

/// Transactional Django DB facts aggregated from resolved imported base classes of test classes
/// in a module (class-level marks, inherited `TransactionTestCase` bases, inherited test methods'
/// marks/fixture requests/dynamic `getfixturevalue`, and inherited class-level fixtures).
#[derive(Clone, Debug, Default)]
pub(crate) struct InheritedClassDjangoSummary {
    pub has_direct_tx: bool,
    pub has_ordinary_testcase: bool,
    pub has_ordinary_db: bool,
    pub active_roots: Vec<String>,
    pub has_dynamic_getfixturevalue: bool,
    pub mentions_transactional_literal: bool,
    pub class_fixtures: Vec<ImportedFixtureInfo>,
}

impl InheritedClassDjangoSummary {
    pub(crate) fn merge(&mut self, other: &Self) {
        self.has_direct_tx |= other.has_direct_tx;
        self.has_ordinary_testcase |= other.has_ordinary_testcase;
        self.has_ordinary_db |= other.has_ordinary_db;
        for root in &other.active_roots {
            if !self.active_roots.contains(root) {
                self.active_roots.push(root.clone());
            }
        }
        self.has_dynamic_getfixturevalue |= other.has_dynamic_getfixturevalue;
        self.mentions_transactional_literal |= other.mentions_transactional_literal;
        self.class_fixtures
            .extend(other.class_fixtures.iter().cloned());
    }

    pub(crate) fn is_empty(&self) -> bool {
        !self.has_direct_tx
            && !self.has_ordinary_testcase
            && !self.has_ordinary_db
            && self.active_roots.is_empty()
            && !self.has_dynamic_getfixturevalue
            && !self.mentions_transactional_literal
            && self.class_fixtures.is_empty()
    }
}

/// Ancestor `conftest.py`, `pytest_plugins`/`-p`, directly-imported fixture, and inherited base
/// class metadata supplied to transactional Django DB detection.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConftestTransactionalContext<'a> {
    /// All conftest / plugin fixture names that may reach a transactional fixture (directly,
    /// transitively, or via `request.getfixturevalue(...)`).
    pub transactional_names: &'a BTreeSet<String>,
    /// Conftest / plugin `autouse` fixture names that may reach a transactional fixture.
    pub autouse_names: &'a BTreeSet<String>,
    /// All non-synthetic conftest / plugin fixture definitions in scope so active fixture
    /// resolution can traverse conftest dependency edges through module, class, imported, and
    /// inherited base-class fixture overrides.
    pub conftest_fixtures: &'a [ImportedFixtureInfo],
    /// Fixtures imported directly into this test module (with transitive helper dependencies).
    pub imported_fixtures: &'a [ImportedFixtureInfo],
    /// Aggregated facts from resolved repo-local base classes inherited by classes in this module.
    pub inherited_classes: Option<&'a InheritedClassDjangoSummary>,
}

/// Statically detect whether a Python test file uses transactional Django DB semantics.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn has_transactional_django_db(
    content: &str,
    django_context: bool,
    python_functions: &[String],
) -> bool {
    classify_django_db(content, django_context, python_functions).has_transactional
}

/// Statically classify transactional and likely-mixed Django DB semantics without conftest context.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn classify_django_db(
    content: &str,
    django_context: bool,
    python_functions: &[String],
) -> DjangoDbClassification {
    let empty = BTreeSet::new();
    let conftest = ConftestTransactionalContext {
        transactional_names: &empty,
        autouse_names: &empty,
        conftest_fixtures: &[],
        imported_fixtures: &[],
        inherited_classes: None,
    };
    classify_django_db_with_context(content, django_context, python_functions, &[], &conftest)
}

/// Statically detect whether a Python test file may execute any test in transactional Django DB
/// mode (requiring ordering after ordinary `django_db` units and worker recycling before any
/// subsequent `SqliteDjango` unit).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn has_transactional_django_db_with_context(
    content: &str,
    django_context: bool,
    python_functions: &[String],
    ini_usefixtures: &[String],
    conftest: &ConftestTransactionalContext<'_>,
) -> bool {
    classify_django_db_with_context(
        content,
        django_context,
        python_functions,
        ini_usefixtures,
        conftest,
    )
    .has_transactional
}

/// Statically classify a Python test file's transactional Django DB usage and (strictly when
/// transactional) its `likely_mixed` scheduling hint:
/// - `@pytest.mark.django_db(...)` / `pytestmark = ...` / `pytest.param(..., marks=...)` with
///   `transaction=True` or `reset_sequences=True` (keyword, positional, or dynamic/starred),
/// - active fixtures (non-defaulted test parameters, `@pytest.mark.usefixtures(...)`, `pytestmark`
///   `usefixtures`, ini `usefixtures`, `request.getfixturevalue(...)`, `autouse=True` local,
///   directly-imported, ancestor `conftest.py`, and `pytest_plugins`/`-p` fixtures) transitively
///   reaching `transactional_db`, `django_db_reset_sequences`, (in Django context) `live_server`,
///   or a conftest/plugin/imported transactional fixture,
/// - class bases `TransactionTestCase`, `APITransactionTestCase`, `LiveServerTestCase`,
///   `StaticLiveServerTestCase`, or `ChannelsLiveServerTestCase` (unqualified, dotted, or
///   locally aliased).
pub(crate) fn classify_django_db_with_context(
    content: &str,
    django_context: bool,
    python_functions: &[String],
    ini_usefixtures: &[String],
    conftest: &ConftestTransactionalContext<'_>,
) -> DjangoDbClassification {
    let inherited_direct_tx = conftest
        .inherited_classes
        .is_some_and(|ic| ic.has_direct_tx);
    let inherited_might_trigger = inherited_direct_tx
        || conftest.inherited_classes.is_some_and(|ic| {
            !ic.active_roots.is_empty()
                || ic.has_dynamic_getfixturevalue
                || !ic.class_fixtures.is_empty()
        });
    let might_trigger = might_have_transactional_django_db(content, django_context)
        || !conftest.autouse_names.is_empty()
        || !conftest.imported_fixtures.is_empty()
        || inherited_might_trigger
        || ini_usefixtures.iter().any(|name| {
            is_transactional_fixture_name(name, django_context)
                || conftest.transactional_names.contains(name)
        })
        || conftest.transactional_names.iter().any(|name| {
            !is_transactional_fixture_name(name, django_context) && content.contains(name.as_str())
        });
    if !might_trigger {
        return DjangoDbClassification::default();
    }
    let Ok(parsed) = ruff_python_parser::parse_module(content) else {
        let has_transactional = inherited_direct_tx
            || !conftest.autouse_names.is_empty()
            || conftest.imported_fixtures.iter().any(|f| f.autouse)
            || conftest.inherited_classes.is_some_and(|ic| {
                ic.has_direct_tx
                    || (django_context && ic.has_dynamic_getfixturevalue)
                    || ic.class_fixtures.iter().any(|f| f.autouse)
                    || ic.active_roots.iter().any(|r| {
                        is_transactional_fixture_name(r, django_context)
                            || conftest.transactional_names.contains(r)
                    })
            });
        return DjangoDbClassification {
            has_transactional,
            likely_mixed: false,
        };
    };
    let mut finder = TransactionalDjangoFinder::new(django_context, python_functions, conftest);
    for fx in ini_usefixtures {
        finder.active_roots.insert(fx.clone());
        finder.module_usefixtures.push(fx.clone());
    }
    if let Some(ic) = conftest.inherited_classes {
        finder.active_roots.extend(ic.active_roots.iter().cloned());
        finder.active_has_dynamic_getfixturevalue |= ic.has_dynamic_getfixturevalue;
        finder.file_mentions_transactional_fixture_literal |= ic.mentions_transactional_literal;
    }
    finder.visit_body(&parsed.syntax().body);
    let has_transactional = inherited_direct_tx || finder.has_transactional();
    if !has_transactional {
        return DjangoDbClassification::default();
    }
    DjangoDbClassification {
        has_transactional: true,
        likely_mixed: finder.is_likely_mixed(),
    }
}

#[derive(Clone, Default)]
struct FixtureDecoratorMeta {
    may_autouse: bool,
    name_override: Option<String>,
}

#[derive(Clone, Default)]
struct PlainFunctionMeta {
    param_deps: Vec<String>,
    getfixturevalue_deps: Vec<String>,
    has_dynamic_getfixturevalue: bool,
    has_transactional_mark: bool,
}

#[derive(Default)]
struct LocalFixtureDef {
    name: String,
    module_level: bool,
    class_id: Option<usize>,
    may_autouse: bool,
    param_deps: Vec<String>,
    getfixturevalue_deps: Vec<String>,
    has_dynamic_getfixturevalue: bool,
    has_transactional_mark: bool,
}

#[derive(Default)]
struct TestItemFact {
    enclosing_class_id: Option<usize>,
    in_transactional_testcase: bool,
    has_own_tx_mark: bool,
    has_own_ordinary_mark: bool,
    in_class_tx_mark: bool,
    in_class_ordinary_mark: bool,
    fixture_roots: Vec<String>,
    has_dynamic_getfixturevalue: bool,
}

#[derive(Default)]
struct ParametrizeDirectInfo {
    /// Parameter names statically proven to be directly parametrized (NOT indirect).
    proven_direct_args: HashSet<String>,
    /// Parameter names that may be indirectly parametrized (explicit `indirect=True`/`[...]` or
    /// dynamic `indirect`), which still request fixtures even when the parameter has a default.
    may_indirect_args: HashSet<String>,
    /// True when `argnames`, `indirect`, or `*args`/`**kwargs` is dynamic.
    has_dynamic_direct: bool,
}

struct TransactionalDjangoFinder<'a> {
    django_context: bool,
    python_functions: &'a [String],
    conftest: &'a ConftestTransactionalContext<'a>,
    conftest_fixtures: HashMap<String, Vec<&'a ImportedFixtureInfo>>,
    imported_fixtures: HashMap<String, Vec<&'a ImportedFixtureInfo>>,
    found_direct_tx: bool,
    module_proven_direct_args: HashSet<String>,
    module_may_indirect_args: HashSet<String>,
    current_class_proven_direct_args: HashSet<String>,
    current_class_may_indirect_args: HashSet<String>,
    in_class: bool,
    in_function: bool,
    in_conditional: bool,
    next_class_id: usize,
    current_class_id: Option<usize>,
    current_class_is_tx_base: bool,
    current_class_has_tx_mark: bool,
    current_class_has_ordinary_mark: bool,
    current_class_usefixtures: Vec<String>,
    current_test_item_idx: Option<usize>,
    current_fixture: Option<LocalFixtureDef>,
    active_roots: HashSet<String>,
    active_has_dynamic_getfixturevalue: bool,
    file_mentions_transactional_fixture_literal: bool,
    local_fixtures: HashMap<String, Vec<LocalFixtureDef>>,
    django_db_aliases: HashSet<String>,
    tx_mark_aliases: HashSet<String>,
    ordinary_mark_aliases: HashSet<String>,
    usefixtures_aliases: HashSet<String>,
    parametrize_aliases: HashSet<String>,
    fixture_aliases: HashSet<String>,
    fixture_factory_aliases: HashMap<String, FixtureDecoratorMeta>,
    non_callable_constants: HashSet<String>,
    transactional_base_aliases: HashSet<String>,
    ordinary_base_aliases: HashSet<String>,
    simple_testcase_base_aliases: HashSet<String>,
    bool_constants: HashMap<String, bool>,
    module_has_unconditional_tx_pytestmark: bool,
    module_has_ordinary_pytestmark: bool,
    module_usefixtures: Vec<String>,
    found_ordinary_testcase: bool,
    found_ordinary_param_mark: bool,
    found_ordinary_inherited_marked_class: bool,
    test_items: Vec<TestItemFact>,
    module_plain_functions: HashMap<String, PlainFunctionMeta>,
    wrapped_module_plain_functions: HashSet<String>,
    current_class_plain_functions: HashMap<String, PlainFunctionMeta>,
    wrapped_class_plain_functions: HashSet<String>,
}

impl<'a> TransactionalDjangoFinder<'a> {
    fn new(
        django_context: bool,
        python_functions: &'a [String],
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
        let mut ordinary_base_aliases = HashSet::new();
        ordinary_base_aliases.insert("APITestCase".to_owned());
        if django_context {
            ordinary_base_aliases.insert("TestCase".to_owned());
        }
        let mut simple_testcase_base_aliases = HashSet::new();
        for base in SIMPLE_TESTCASE_BASES {
            simple_testcase_base_aliases.insert((*base).to_owned());
        }
        let mut conftest_fixtures: HashMap<String, Vec<&'a ImportedFixtureInfo>> = HashMap::new();
        for cf in conftest.conftest_fixtures {
            conftest_fixtures
                .entry(cf.name.clone())
                .or_default()
                .push(cf);
        }
        let mut imported_fixtures: HashMap<String, Vec<&'a ImportedFixtureInfo>> = HashMap::new();
        for imp in conftest.imported_fixtures {
            imported_fixtures
                .entry(imp.name.clone())
                .or_default()
                .push(imp);
        }
        if let Some(ic) = conftest.inherited_classes {
            for imp in &ic.class_fixtures {
                imported_fixtures
                    .entry(imp.name.clone())
                    .or_default()
                    .push(imp);
            }
        }
        Self {
            django_context,
            python_functions,
            conftest,
            conftest_fixtures,
            imported_fixtures,
            found_direct_tx: false,
            module_proven_direct_args: HashSet::new(),
            module_may_indirect_args: HashSet::new(),
            current_class_proven_direct_args: HashSet::new(),
            current_class_may_indirect_args: HashSet::new(),
            in_class: false,
            in_function: false,
            in_conditional: false,
            next_class_id: 0,
            current_class_id: None,
            current_class_is_tx_base: false,
            current_class_has_tx_mark: false,
            current_class_has_ordinary_mark: false,
            current_class_usefixtures: Vec::new(),
            current_test_item_idx: None,
            current_fixture: None,
            active_roots: HashSet::new(),
            active_has_dynamic_getfixturevalue: false,
            file_mentions_transactional_fixture_literal: false,
            local_fixtures: HashMap::new(),
            django_db_aliases,
            tx_mark_aliases: HashSet::new(),
            ordinary_mark_aliases: HashSet::new(),
            usefixtures_aliases,
            parametrize_aliases,
            fixture_aliases,
            fixture_factory_aliases: HashMap::new(),
            non_callable_constants: HashSet::new(),
            transactional_base_aliases: HashSet::new(),
            ordinary_base_aliases,
            simple_testcase_base_aliases,
            bool_constants: HashMap::new(),
            module_has_unconditional_tx_pytestmark: false,
            module_has_ordinary_pytestmark: false,
            module_usefixtures: Vec::new(),
            found_ordinary_testcase: false,
            found_ordinary_param_mark: false,
            found_ordinary_inherited_marked_class: false,
            test_items: Vec::new(),
            module_plain_functions: HashMap::new(),
            wrapped_module_plain_functions: HashSet::new(),
            current_class_plain_functions: HashMap::new(),
            wrapped_class_plain_functions: HashSet::new(),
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
                out.proven_direct_args.extend(argnames);
            }
            Some(expr) => match self.eval_flag_truthiness(expr) {
                Some(true) => {
                    out.may_indirect_args.extend(argnames);
                }
                Some(false) => {
                    out.proven_direct_args.extend(argnames);
                }
                None => {
                    let static_indirect_list = match expr {
                        Expr::List(list) => list.elts.as_slice(),
                        Expr::Tuple(tuple) => tuple.elts.as_slice(),
                        _ => {
                            out.has_dynamic_direct = true;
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
                            out.may_indirect_args.extend(argnames);
                            return;
                        }
                    }
                    for name in argnames {
                        if indirect_set.contains(&name) {
                            out.may_indirect_args.insert(name);
                        } else {
                            out.proven_direct_args.insert(name);
                        }
                    }
                }
            },
        }
    }

    fn is_fixture_decorator_ref(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Attribute(attr) => matches!(attr.attr.as_str(), "fixture" | "yield_fixture"),
            Expr::Name(name) => self.fixture_aliases.contains(name.id.as_str()),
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

    fn is_ordinary_testcase_base_expr(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Name(name) => self.ordinary_base_aliases.contains(name.id.as_str()),
            Expr::Attribute(attr) => {
                let attr_name = attr.attr.as_str();
                if !ORDINARY_TESTCASE_BASES.contains(&attr_name) {
                    return false;
                }
                if attr_name == "TestCase" {
                    !is_unittest_module_expr(&attr.value)
                        && (self.django_context || is_django_module_expr(&attr.value))
                } else {
                    true
                }
            }
            _ => false,
        }
    }

    fn is_simple_testcase_base_expr(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Name(name) => self.simple_testcase_base_aliases.contains(name.id.as_str()),
            Expr::Attribute(attr) => SIMPLE_TESTCASE_BASES.contains(&attr.attr.as_str()),
            _ => false,
        }
    }

    fn inspect_django_db_mark_expr(&self, expr: &Expr) -> (bool, bool) {
        match expr {
            Expr::Call(call) if self.is_django_db_mark_ref(call.func.as_ref()) => {
                if self.call_may_enable_transactional_django_db(call) {
                    (true, false)
                } else {
                    (false, true)
                }
            }
            Expr::List(list) => {
                let mut tx = false;
                let mut ord = false;
                for elt in &list.elts {
                    let (t, o) = self.inspect_django_db_mark_expr(elt);
                    tx |= t;
                    ord |= o;
                }
                (tx, ord)
            }
            Expr::Tuple(tuple) => {
                let mut tx = false;
                let mut ord = false;
                for elt in &tuple.elts {
                    let (t, o) = self.inspect_django_db_mark_expr(elt);
                    tx |= t;
                    ord |= o;
                }
                (tx, ord)
            }
            Expr::Name(n) => {
                if self.tx_mark_aliases.contains(n.id.as_str()) {
                    (true, false)
                } else if self.ordinary_mark_aliases.contains(n.id.as_str())
                    || self.django_db_aliases.contains(n.id.as_str())
                {
                    (false, true)
                } else {
                    (false, false)
                }
            }
            other if self.is_django_db_mark_ref(other) => (false, true),
            _ => (false, false),
        }
    }

    fn collect_usefixtures_from_expr(&self, expr: &Expr, out: &mut Vec<String>) {
        match expr {
            Expr::Call(call) if self.is_usefixtures_mark_ref(call.func.as_ref()) => {
                for arg in &call.arguments.args {
                    if let Expr::StringLiteral(s) = arg {
                        let name = s.value.to_str().to_owned();
                        if !out.contains(&name) {
                            out.push(name);
                        }
                    }
                }
            }
            Expr::List(list) => {
                for elt in &list.elts {
                    self.collect_usefixtures_from_expr(elt, out);
                }
            }
            Expr::Tuple(tuple) => {
                for elt in &tuple.elts {
                    self.collect_usefixtures_from_expr(elt, out);
                }
            }
            _ => {}
        }
    }

    fn record_module_pytestmark(&mut self, value: &Expr) {
        let mut parametrize = ParametrizeDirectInfo::default();
        self.inspect_pytestmark_parametrize(value, &mut parametrize);
        let (has_tx, has_ord) = self.inspect_django_db_mark_expr(value);
        let mut usefixtures = Vec::new();
        self.collect_usefixtures_from_expr(value, &mut usefixtures);
        for name in usefixtures {
            if !self.module_usefixtures.contains(&name) {
                self.module_usefixtures.push(name);
            }
        }
        if self.in_conditional {
            self.module_proven_direct_args.clear();
            self.module_may_indirect_args
                .extend(parametrize.may_indirect_args);
            if has_ord {
                self.module_has_ordinary_pytestmark = true;
                self.module_has_unconditional_tx_pytestmark = false;
            }
        } else {
            self.module_proven_direct_args = parametrize.proven_direct_args;
            self.module_may_indirect_args = parametrize.may_indirect_args;
            self.module_has_unconditional_tx_pytestmark = has_tx && !has_ord;
            self.module_has_ordinary_pytestmark = has_ord;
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

    fn is_non_callable_option_expr(&self, expr: &Expr) -> bool {
        match expr {
            Expr::StringLiteral(_)
            | Expr::BytesLiteral(_)
            | Expr::NumberLiteral(_)
            | Expr::BooleanLiteral(_)
            | Expr::NoneLiteral(_)
            | Expr::FString(_)
            | Expr::List(_)
            | Expr::Tuple(_)
            | Expr::Dict(_)
            | Expr::Set(_) => true,
            Expr::Name(n) => self.non_callable_constants.contains(n.id.as_str()),
            _ => false,
        }
    }

    fn parse_fixture_call_meta(
        &self,
        call: &ExprCall,
        positional_is_options: bool,
    ) -> FixtureDecoratorMeta {
        let mut meta = FixtureDecoratorMeta::default();
        let has_kw_expansion = call.arguments.keywords.iter().any(|k| k.arg.is_none());
        let has_arg_expansion = positional_is_options
            && call
                .arguments
                .args
                .iter()
                .any(|a| matches!(a, Expr::Starred(_)));
        if has_kw_expansion || has_arg_expansion {
            meta.may_autouse = true;
        }
        if positional_is_options {
            // Legacy positional `fixture(scope, params, autouse, ids, name)`.
            if let Some(arg) = call.arguments.args.get(2)
                && self.eval_flag_truthiness(arg) != Some(false)
            {
                meta.may_autouse = true;
            }
            if let Some(Expr::StringLiteral(s)) = call.arguments.args.get(4) {
                meta.name_override = Some(s.value.to_str().to_owned());
            }
        }
        for kw in &call.arguments.keywords {
            match kw.arg.as_deref() {
                Some("autouse") if self.eval_flag_truthiness(&kw.value) != Some(false) => {
                    meta.may_autouse = true;
                }
                Some("name") => {
                    if let Expr::StringLiteral(s) = &kw.value {
                        meta.name_override = Some(s.value.to_str().to_owned());
                    }
                }
                _ => {}
            }
        }
        meta
    }

    fn parse_fixture_factory_expr(&self, expr: &Expr) -> Option<FixtureDecoratorMeta> {
        match expr {
            Expr::Call(call) if self.is_fixture_decorator_ref(call.func.as_ref()) => {
                if call.arguments.find_keyword("fixture_function").is_some() {
                    return None;
                }
                if call.arguments.args.len() == 1
                    && !matches!(call.arguments.args[0], Expr::Starred(_))
                    && !self.is_non_callable_option_expr(&call.arguments.args[0])
                {
                    return None;
                }
                Some(self.parse_fixture_call_meta(call, true))
            }
            Expr::Call(call)
                if is_partial_call_ref(call.func.as_ref())
                    && call
                        .arguments
                        .args
                        .first()
                        .is_some_and(|a| self.is_fixture_decorator_ref(a)) =>
            {
                Some(self.parse_fixture_call_meta(call, false))
            }
            Expr::Name(n) => self.fixture_factory_aliases.get(n.id.as_str()).cloned(),
            _ => None,
        }
    }

    fn parse_fixture_registration_call<'b>(
        &self,
        expr: &'b Expr,
    ) -> Option<(FixtureDecoratorMeta, Option<&'b Expr>)> {
        let Expr::Call(call) = expr else {
            return None;
        };
        // 2-stage `pytest.fixture(...)(fn)` or configured factory alias `auto_fx(fn)`.
        if let Some(meta) = self.parse_fixture_factory_expr(call.func.as_ref()) {
            let has_expansion = call
                .arguments
                .args
                .iter()
                .any(|a| matches!(a, Expr::Starred(_)))
                || call.arguments.keywords.iter().any(|k| k.arg.is_none());
            let callable = if has_expansion {
                None
            } else {
                call.arguments
                    .find_keyword("fixture_function")
                    .map(|k| &k.value)
                    .or_else(|| call.arguments.args.first())
            };
            return Some((meta, callable));
        }
        // 1-stage `pytest.fixture(fn)` / `pytest.fixture(fn, autouse=True)` / `fixture(fixture_function=fn)`.
        if self.is_fixture_decorator_ref(call.func.as_ref()) {
            if let Some(kw) = call.arguments.find_keyword("fixture_function") {
                return Some((self.parse_fixture_call_meta(call, false), Some(&kw.value)));
            }
            if call.arguments.args.len() == 1
                && !matches!(call.arguments.args[0], Expr::Starred(_))
                && !self.is_non_callable_option_expr(&call.arguments.args[0])
            {
                return Some((
                    self.parse_fixture_call_meta(call, false),
                    Some(&call.arguments.args[0]),
                ));
            }
        }
        None
    }

    fn register_assigned_fixture(
        &mut self,
        target_name: &str,
        meta: FixtureDecoratorMeta,
        callable_expr: Option<&Expr>,
    ) {
        let exposed_name = meta.name_override.unwrap_or_else(|| target_name.to_owned());
        let mut def = LocalFixtureDef {
            name: exposed_name.clone(),
            module_level: !self.in_class && !self.in_conditional,
            class_id: self.current_class_id,
            may_autouse: meta.may_autouse,
            param_deps: Vec::new(),
            getfixturevalue_deps: Vec::new(),
            has_dynamic_getfixturevalue: false,
            has_transactional_mark: false,
        };
        match callable_expr {
            Some(Expr::Lambda(lambda)) => {
                if let Some(params) = lambda.parameters.as_deref() {
                    def.param_deps = collect_fixture_param_names(params);
                }
                let prev_fixture = self.current_fixture.replace(def);
                let prev_fn = self.in_function;
                self.in_function = true;
                self.visit_expr(&lambda.body);
                self.in_function = prev_fn;
                def = std::mem::replace(&mut self.current_fixture, prev_fixture)
                    .expect("restored lambda fixture");
            }
            Some(Expr::Name(fn_name)) => {
                let name_str = fn_name.id.as_str();
                if self.in_class
                    && let Some(plain) = self.current_class_plain_functions.get(name_str)
                {
                    self.wrapped_class_plain_functions
                        .insert(name_str.to_owned());
                    def.param_deps.clone_from(&plain.param_deps);
                    def.getfixturevalue_deps
                        .clone_from(&plain.getfixturevalue_deps);
                    def.has_dynamic_getfixturevalue = plain.has_dynamic_getfixturevalue;
                    def.has_transactional_mark = plain.has_transactional_mark;
                } else if let Some(plain) = self.module_plain_functions.get(name_str) {
                    self.wrapped_module_plain_functions
                        .insert(name_str.to_owned());
                    def.param_deps.clone_from(&plain.param_deps);
                    def.getfixturevalue_deps
                        .clone_from(&plain.getfixturevalue_deps);
                    def.has_dynamic_getfixturevalue = plain.has_dynamic_getfixturevalue;
                    def.has_transactional_mark = plain.has_transactional_mark;
                } else if let Some(existing_defs) = self.local_fixtures.get(name_str) {
                    for existing in existing_defs {
                        def.param_deps.extend(existing.param_deps.iter().cloned());
                        def.getfixturevalue_deps
                            .extend(existing.getfixturevalue_deps.iter().cloned());
                        def.has_dynamic_getfixturevalue |= existing.has_dynamic_getfixturevalue;
                        def.has_transactional_mark |= existing.has_transactional_mark;
                    }
                } else if let Some(imp_defs) = self.imported_fixtures.get(name_str) {
                    for imp in imp_defs {
                        def.param_deps.extend(imp.params.iter().cloned());
                        def.has_dynamic_getfixturevalue |= imp.has_dynamic_getfixturevalue;
                    }
                } else {
                    // Unresolved / imported plain callable wrapped with `pytest.fixture(...)`:
                    // fail safe conservatively in Django context when active.
                    def.has_dynamic_getfixturevalue = true;
                }
            }
            Some(other_expr) => {
                let prev_fixture = self.current_fixture.replace(def);
                self.visit_expr(other_expr);
                def = std::mem::replace(&mut self.current_fixture, prev_fixture)
                    .expect("restored assigned fixture");
                def.has_dynamic_getfixturevalue = true;
            }
            None => {
                def.has_dynamic_getfixturevalue = true;
            }
        }
        self.local_fixtures
            .entry(exposed_name)
            .or_default()
            .push(def);
        if !self.in_class {
            self.django_db_aliases.remove(target_name);
            self.tx_mark_aliases.remove(target_name);
            self.ordinary_mark_aliases.remove(target_name);
            self.usefixtures_aliases.remove(target_name);
            self.parametrize_aliases.remove(target_name);
            self.fixture_aliases.remove(target_name);
            self.fixture_factory_aliases.remove(target_name);
            self.non_callable_constants.remove(target_name);
            self.bool_constants.remove(target_name);
        }
    }

    fn try_handle_fixture_assignment(&mut self, targets: &[Expr], value: &Expr) -> bool {
        if self.in_function {
            return false;
        }
        if let Some((meta, callable)) = self.parse_fixture_registration_call(value) {
            let mut registered = false;
            for target in targets {
                if let Expr::Name(n) = target {
                    self.register_assigned_fixture(n.id.as_str(), meta.clone(), callable);
                    registered = true;
                }
            }
            if registered {
                return true;
            }
        }
        // Handle tuple/list unpacking `a, b = pytest.fixture(_a), pytest.fixture(_b)`.
        if targets.len() == 1 {
            let lhs_elts = match &targets[0] {
                Expr::Tuple(t) => Some(t.elts.as_slice()),
                Expr::List(l) => Some(l.elts.as_slice()),
                _ => None,
            };
            let rhs_elts = match value {
                Expr::Tuple(t) => Some(t.elts.as_slice()),
                Expr::List(l) => Some(l.elts.as_slice()),
                _ => None,
            };
            if let (Some(lhs), Some(rhs)) = (lhs_elts, rhs_elts)
                && lhs.len() == rhs.len()
                && rhs
                    .iter()
                    .any(|e| self.parse_fixture_registration_call(e).is_some())
            {
                for (l, r) in lhs.iter().zip(rhs.iter()) {
                    if let Expr::Name(n) = l
                        && let Some((meta, callable)) = self.parse_fixture_registration_call(r)
                    {
                        self.register_assigned_fixture(n.id.as_str(), meta, callable);
                    } else {
                        self.visit_expr(r);
                        if let Expr::Name(n) = l {
                            self.record_binding(n.id.as_str(), r);
                        }
                    }
                }
                return true;
            }
        }
        false
    }

    fn parse_fixture_decorators(&self, decorators: &[Decorator]) -> Option<FixtureDecoratorMeta> {
        for dec in decorators {
            match &dec.expression {
                Expr::Call(call) if self.is_fixture_decorator_ref(call.func.as_ref()) => {
                    return Some(self.parse_fixture_call_meta(call, true));
                }
                Expr::Name(name) if self.fixture_factory_aliases.contains_key(name.id.as_str()) => {
                    return self.fixture_factory_aliases.get(name.id.as_str()).cloned();
                }
                other if self.is_fixture_decorator_ref(other) => {
                    return Some(FixtureDecoratorMeta::default());
                }
                _ => {}
            }
        }
        None
    }

    /// Return `true` when a `django_db(...)` call may enable transactional mode (`transaction=True`
    /// or `reset_sequences=True`, keyword, positional, or dynamic/starred). `serialized_rollback`
    /// alone still uses ordinary `TestCase` / `db` semantics in `pytest-django`.
    fn call_may_enable_transactional_django_db(&self, call: &ExprCall) -> bool {
        if !self.is_django_db_mark_ref(call.func.as_ref()) {
            return false;
        }
        let has_expansion = call
            .arguments
            .args
            .iter()
            .any(|a| matches!(a, Expr::Starred(_)))
            || call.arguments.keywords.iter().any(|k| k.arg.is_none());
        if has_expansion {
            return true;
        }
        // `pytest.mark.django_db(transaction=False, reset_sequences=False, databases=None,
        //                        serialized_rollback=False, available_apps=None)`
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

    fn inspect_direct_parametrize_decorators(
        &self,
        decorators: &[Decorator],
    ) -> ParametrizeDirectInfo {
        let mut parametrize = ParametrizeDirectInfo::default();
        for dec in decorators {
            if let Expr::Call(call) = &dec.expression {
                self.inspect_parametrize_call(call, &mut parametrize);
            }
        }
        parametrize
    }

    fn inspect_pytestmark_parametrize(&self, expr: &Expr, parametrize: &mut ParametrizeDirectInfo) {
        match expr {
            Expr::Call(call) => self.inspect_parametrize_call(call, parametrize),
            Expr::List(list) => {
                for elt in &list.elts {
                    self.inspect_pytestmark_parametrize(elt, parametrize);
                }
            }
            Expr::Tuple(tuple) => {
                for elt in &tuple.elts {
                    self.inspect_pytestmark_parametrize(elt, parametrize);
                }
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
                        if let Some(idx) = self.current_test_item_idx {
                            self.test_items[idx].fixture_roots.push(name.clone());
                        }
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
                        if let Some(idx) = self.current_test_item_idx {
                            self.test_items[idx].fixture_roots.push(name.clone());
                        }
                        self.active_roots.insert(name);
                    }
                }
                Some(_) => {
                    if let Some(fx) = &mut self.current_fixture {
                        fx.has_dynamic_getfixturevalue = true;
                    } else {
                        if let Some(idx) = self.current_test_item_idx {
                            self.test_items[idx].has_dynamic_getfixturevalue = true;
                        }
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
        if self.is_django_db_mark_ref(value) {
            self.django_db_aliases.insert(target_name.to_owned());
            self.tx_mark_aliases.remove(target_name);
            self.ordinary_mark_aliases.remove(target_name);
        } else {
            self.django_db_aliases.remove(target_name);
            if let Expr::Call(call) = value
                && self.is_django_db_mark_ref(call.func.as_ref())
            {
                if self.call_may_enable_transactional_django_db(call) {
                    self.tx_mark_aliases.insert(target_name.to_owned());
                    self.ordinary_mark_aliases.remove(target_name);
                } else {
                    self.ordinary_mark_aliases.insert(target_name.to_owned());
                    self.tx_mark_aliases.remove(target_name);
                }
            } else if let Expr::Name(n) = value
                && self.tx_mark_aliases.contains(n.id.as_str())
            {
                self.tx_mark_aliases.insert(target_name.to_owned());
                self.ordinary_mark_aliases.remove(target_name);
            } else if let Expr::Name(n) = value
                && self.ordinary_mark_aliases.contains(n.id.as_str())
            {
                self.ordinary_mark_aliases.insert(target_name.to_owned());
                self.tx_mark_aliases.remove(target_name);
            } else {
                self.tx_mark_aliases.remove(target_name);
                self.ordinary_mark_aliases.remove(target_name);
            }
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
        if let Some(factory_meta) = self.parse_fixture_factory_expr(value) {
            self.fixture_factory_aliases
                .insert(target_name.to_owned(), factory_meta);
        } else {
            self.fixture_factory_aliases.remove(target_name);
        }
        if self.is_non_callable_option_expr(value) {
            self.non_callable_constants.insert(target_name.to_owned());
        } else {
            self.non_callable_constants.remove(target_name);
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
        if self.is_simple_testcase_base_expr(value) {
            self.simple_testcase_base_aliases
                .insert(target_name.to_owned());
        } else {
            self.simple_testcase_base_aliases.remove(target_name);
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
    ) -> (bool, bool) {
        let (tx, _, dynamic) =
            self.resolve_fixture_closure_detail(initial_roots, initial_dynamic, None);
        (tx, dynamic)
    }

    fn resolve_fixture_closure_detail(
        &self,
        initial_roots: impl IntoIterator<Item = String>,
        initial_dynamic: bool,
        item_class_filter: Option<Option<usize>>,
    ) -> (bool, bool, bool) {
        let mut queue = VecDeque::new();
        let mut visited = HashSet::new();
        for root in initial_roots {
            if visited.insert(root.clone()) {
                queue.push_back(root);
            }
        }
        let mut reached_ordinary = false;
        let mut dynamic = initial_dynamic;

        while let Some(fx_name) = queue.pop_front() {
            if self.is_transactional_fixture(&fx_name) {
                return (true, reached_ordinary, dynamic);
            }
            if ORDINARY_DJANGO_DB_FIXTURES.contains(&fx_name.as_str()) {
                reached_ordinary = true;
            }
            let mut shadowed_at_module_level = false;
            let mut module_level_delegates_to_super = false;
            if let Some(defs) = self.local_fixtures.get(&fx_name) {
                for def in defs {
                    if let Some(item_cid) = item_class_filter
                        && def.class_id.is_some()
                        && def.class_id != item_cid
                    {
                        continue;
                    }
                    if def.has_transactional_mark {
                        return (true, reached_ordinary, dynamic);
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
            if !shadowed_at_module_level || module_level_delegates_to_super {
                if let Some(imp_defs) = self.imported_fixtures.get(&fx_name) {
                    for imp in imp_defs {
                        dynamic |= imp.has_dynamic_getfixturevalue;
                        for dep in &imp.params {
                            if visited.insert(dep.clone()) {
                                queue.push_back(dep.clone());
                            }
                        }
                    }
                }
                if let Some(cf_defs) = self.conftest_fixtures.get(&fx_name) {
                    for cf in cf_defs {
                        dynamic |= cf.has_dynamic_getfixturevalue;
                        for dep in &cf.params {
                            if visited.insert(dep.clone()) {
                                queue.push_back(dep.clone());
                            }
                        }
                    }
                } else if self.conftest.transactional_names.contains(&fx_name) {
                    return (true, reached_ordinary, dynamic);
                }
            }
        }
        (false, reached_ordinary, dynamic)
    }

    fn resolve_active_fixtures(&self) -> bool {
        let mut roots: Vec<String> = self.active_roots.iter().cloned().collect();
        roots.extend(self.conftest.autouse_names.iter().cloned());
        for cf in self.conftest.conftest_fixtures {
            if cf.autouse {
                roots.push(cf.name.clone());
            }
        }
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
        let inherited_class_fixtures = self
            .conftest
            .inherited_classes
            .map(|ic| ic.class_fixtures.as_slice())
            .unwrap_or(&[]);
        for imp in self
            .conftest
            .imported_fixtures
            .iter()
            .chain(inherited_class_fixtures.iter())
        {
            if !imp.autouse {
                continue;
            }
            let shadowed_locally = self
                .local_fixtures
                .get(&imp.name)
                .is_some_and(|defs| defs.iter().any(|d| d.module_level));
            if shadowed_locally {
                continue;
            }
            active_dynamic |= imp.has_dynamic_getfixturevalue;
            roots.extend(imp.params.iter().cloned());
        }

        for (name, plain) in &self.module_plain_functions {
            if !self.wrapped_module_plain_functions.contains(name) {
                if plain.has_transactional_mark {
                    return true;
                }
                roots.extend(plain.getfixturevalue_deps.iter().cloned());
                active_dynamic |= plain.has_dynamic_getfixturevalue;
            }
        }

        let (reached_tx, dynamic) = self.resolve_fixture_closure(roots, active_dynamic);
        if reached_tx {
            return true;
        }
        if dynamic {
            // In Django context, an active test or active local/imported fixture calling
            // `request.getfixturevalue(<dynamic>)` can select `transactional_db` (or another
            // transactional fixture) from an external value (e.g. a conftest fixture), so fail
            // safe conservatively while keeping non-Django projects unaffected.
            if self.django_context || self.file_mentions_transactional_fixture_literal {
                return true;
            }
            // Outside Django context, still fail safe when the module defines or imports any
            // fixture capable of reaching a transactional DB.
            let mut all_available_names: Vec<String> =
                self.local_fixtures.keys().cloned().collect();
            all_available_names.extend(self.imported_fixtures.keys().cloned());
            let (any_tx, _) = self.resolve_fixture_closure(all_available_names, false);
            if any_tx {
                return true;
            }
        }
        false
    }

    fn has_transactional(&self) -> bool {
        self.found_direct_tx || self.resolve_active_fixtures()
    }

    /// Evaluate the `likely_mixed_django_db` scheduling hint (only called when
    /// `has_transactional` is already `true`, or when summarizing an inherited base class).
    fn is_likely_mixed(&self) -> bool {
        if self.found_ordinary_testcase
            || self.found_ordinary_param_mark
            || self.found_ordinary_inherited_marked_class
        {
            return true;
        }
        if let Some(ic) = self.conftest.inherited_classes
            && (ic.has_ordinary_testcase
                || (ic.has_ordinary_db && !self.module_has_unconditional_tx_pytestmark))
        {
            return true;
        }

        let mut global_roots: Vec<String> = self.module_usefixtures.clone();
        global_roots.extend(self.conftest.autouse_names.iter().cloned());
        for cf in self.conftest.conftest_fixtures {
            if cf.autouse {
                global_roots.push(cf.name.clone());
            }
        }
        let mut global_tx = false;
        let mut global_dynamic = false;

        for defs in self.local_fixtures.values() {
            for def in defs {
                if !def.module_level || !def.may_autouse {
                    continue;
                }
                if def.has_transactional_mark {
                    global_tx = true;
                }
                global_dynamic |= def.has_dynamic_getfixturevalue;
                global_roots.extend(def.param_deps.iter().cloned());
                global_roots.extend(def.getfixturevalue_deps.iter().cloned());
            }
        }
        let inherited_class_fixtures = self
            .conftest
            .inherited_classes
            .map(|ic| ic.class_fixtures.as_slice())
            .unwrap_or(&[]);
        for imp in self
            .conftest
            .imported_fixtures
            .iter()
            .chain(inherited_class_fixtures.iter())
        {
            if !imp.autouse {
                continue;
            }
            let shadowed_locally = self
                .local_fixtures
                .get(&imp.name)
                .is_some_and(|defs| defs.iter().any(|d| d.module_level));
            if shadowed_locally {
                continue;
            }
            global_dynamic |= imp.has_dynamic_getfixturevalue;
            global_roots.extend(imp.params.iter().cloned());
        }

        // Check whether any unwrapped module-level plain helper calls `getfixturevalue` on an
        // ordinary DB fixture or dynamically.
        let mut helper_ordinary_or_dynamic = false;
        for (name, plain) in &self.module_plain_functions {
            if !self.wrapped_module_plain_functions.contains(name) && !plain.has_transactional_mark
            {
                let (h_tx, h_ord, h_dyn) = self.resolve_fixture_closure_detail(
                    plain.getfixturevalue_deps.iter().cloned(),
                    plain.has_dynamic_getfixturevalue,
                    None,
                );
                if !h_tx && (h_ord || (h_dyn && self.django_context)) {
                    helper_ordinary_or_dynamic = true;
                    break;
                }
            }
        }

        if self.test_items.is_empty() {
            if self.module_has_unconditional_tx_pytestmark {
                return false;
            }
            return self.module_has_ordinary_pytestmark
                || (self.active_has_dynamic_getfixturevalue && self.django_context)
                || helper_ordinary_or_dynamic;
        }

        for item in &self.test_items {
            let effective_tx_mark = if item.in_transactional_testcase || item.has_own_tx_mark {
                true
            } else if item.has_own_ordinary_mark {
                false
            } else if item.in_class_tx_mark {
                true
            } else if item.in_class_ordinary_mark {
                false
            } else {
                self.module_has_unconditional_tx_pytestmark
            };
            if effective_tx_mark {
                continue;
            }
            let effective_ordinary_mark = item.has_own_ordinary_mark
                || item.in_class_ordinary_mark
                || (self.module_has_ordinary_pytestmark
                    && !self.module_has_unconditional_tx_pytestmark);
            if global_tx {
                continue;
            }

            let mut item_roots = global_roots.clone();
            item_roots.extend(item.fixture_roots.iter().cloned());
            let mut item_dynamic = global_dynamic || item.has_dynamic_getfixturevalue;
            let mut class_autouse_tx = false;
            if let Some(cid) = item.enclosing_class_id {
                for defs in self.local_fixtures.values() {
                    for def in defs {
                        if def.class_id == Some(cid) && def.may_autouse {
                            if def.has_transactional_mark {
                                class_autouse_tx = true;
                            }
                            item_dynamic |= def.has_dynamic_getfixturevalue;
                            item_roots.extend(def.param_deps.iter().cloned());
                            item_roots.extend(def.getfixturevalue_deps.iter().cloned());
                        }
                    }
                }
            }
            if class_autouse_tx {
                continue;
            }
            let (reached_tx, reached_ordinary, dynamic) = self.resolve_fixture_closure_detail(
                item_roots,
                item_dynamic,
                Some(item.enclosing_class_id),
            );
            if reached_tx {
                continue;
            }
            if effective_ordinary_mark
                || reached_ordinary
                || helper_ordinary_or_dynamic
                || (dynamic
                    && (self.django_context || self.file_mentions_transactional_fixture_literal))
            {
                return true;
            }
        }
        false
    }
}

fn is_unittest_module_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Name(n) => n.id.as_str() == "unittest",
        Expr::Attribute(a) => a.attr.as_str() == "unittest" || is_unittest_module_expr(&a.value),
        _ => false,
    }
}

fn is_django_module_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Name(n) => matches!(n.id.as_str(), "django" | "rest_framework" | "pytest_django"),
        Expr::Attribute(a) => {
            matches!(
                a.attr.as_str(),
                "django" | "rest_framework" | "pytest_django"
            ) || is_django_module_expr(&a.value)
        }
        _ => false,
    }
}

fn is_pytest_param_ref(expr: &Expr) -> bool {
    match expr {
        Expr::Attribute(attr) => attr.attr.as_str() == "param",
        Expr::Name(n) => n.id.as_str() == "param",
        _ => false,
    }
}

fn is_truthy_databases_value(expr: &Expr) -> bool {
    match expr {
        Expr::NoneLiteral(_) => false,
        Expr::BooleanLiteral(b) => b.value,
        Expr::StringLiteral(s) => !s.value.to_str().is_empty(),
        Expr::List(l) => !l.elts.is_empty(),
        Expr::Tuple(t) => !t.elts.is_empty(),
        Expr::Set(s) => !s.elts.is_empty(),
        Expr::Dict(d) => !d.items.is_empty(),
        Expr::Call(call)
            if matches!(
                call.func.as_ref(),
                Expr::Name(n) if matches!(n.id.as_str(), "set" | "frozenset" | "list" | "tuple")
            ) && call.arguments.args.is_empty()
                && call.arguments.keywords.is_empty() =>
        {
            false
        }
        _ => true,
    }
}

fn class_body_has_truthy_databases(body: &[Stmt]) -> bool {
    for stmt in body {
        match stmt {
            Stmt::Assign(a)
                if a.targets
                    .iter()
                    .any(|t| matches!(t, Expr::Name(n) if n.id.as_str() == "databases"))
                    && is_truthy_databases_value(&a.value) =>
            {
                return true;
            }
            Stmt::AnnAssign(a)
                if matches!(a.target.as_ref(), Expr::Name(n) if n.id.as_str() == "databases")
                    && a.value.as_deref().is_some_and(is_truthy_databases_value) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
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

fn is_partial_call_ref(expr: &Expr) -> bool {
    match expr {
        Expr::Name(n) => n.id.as_str() == "partial",
        Expr::Attribute(a) => a.attr.as_str() == "partial",
        _ => false,
    }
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
            Stmt::For(_) | Stmt::While(_) | Stmt::Try(_) | Stmt::With(_) | Stmt::Match(_) => {
                let prev_cond = self.in_conditional;
                self.in_conditional = true;
                visitor::walk_stmt(self, stmt);
                self.in_conditional = prev_cond;
            }
            Stmt::ImportFrom(imp) => {
                let mod_name = imp.module.as_deref().unwrap_or("");
                let is_unittest_mod =
                    imp.level == 0 && (mod_name == "unittest" || mod_name.starts_with("unittest."));
                let is_django_mod = imp.level == 0
                    && (mod_name == "django"
                        || mod_name.starts_with("django.")
                        || mod_name == "rest_framework"
                        || mod_name.starts_with("rest_framework.")
                        || mod_name == "pytest_django"
                        || mod_name.starts_with("pytest_django."));
                for alias in &imp.names {
                    let orig = alias.name.as_str();
                    let local = alias.asname.as_ref().unwrap_or(&alias.name).as_str();
                    if is_unittest_mod {
                        self.ordinary_base_aliases.remove(local);
                        self.simple_testcase_base_aliases.remove(local);
                        continue;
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
                        if orig != "TestCase" || self.django_context || is_django_mod {
                            self.ordinary_base_aliases.insert(local.to_owned());
                        }
                    } else if SIMPLE_TESTCASE_BASES.contains(&orig) {
                        self.simple_testcase_base_aliases.insert(local.to_owned());
                    }
                }
            }
            Stmt::Assign(assign) => {
                if self.try_handle_fixture_assignment(&assign.targets, &assign.value) {
                    return;
                }
                self.visit_expr(&assign.value);
                for target in &assign.targets {
                    if let Expr::Name(n) = target {
                        let name = n.id.as_str();
                        if !self.in_class && !self.in_function && name == "pytestmark" {
                            self.record_module_pytestmark(&assign.value);
                        }
                        self.record_binding(name, &assign.value);
                    }
                }
            }
            Stmt::AnnAssign(assign) => {
                if let Some(value) = &assign.value {
                    if self.try_handle_fixture_assignment(
                        std::slice::from_ref(assign.target.as_ref()),
                        value,
                    ) {
                        return;
                    }
                    self.visit_expr(value);
                    if let Expr::Name(n) = assign.target.as_ref() {
                        let name = n.id.as_str();
                        if !self.in_class && !self.in_function && name == "pytestmark" {
                            self.record_module_pytestmark(value);
                        }
                        self.record_binding(name, value);
                    }
                }
            }
            Stmt::ClassDef(cls) => {
                let mut class_tx_mark = false;
                let mut class_ord_mark = false;
                let mut class_usefixtures = Vec::new();
                for dec in &cls.decorator_list {
                    let (t, o) = self.inspect_django_db_mark_expr(&dec.expression);
                    class_tx_mark |= t;
                    class_ord_mark |= o;
                    self.collect_usefixtures_from_expr(&dec.expression, &mut class_usefixtures);
                    self.visit_expr(&dec.expression);
                }
                let mut class_is_tx_base = false;
                let mut class_is_ord_base = false;
                let mut class_is_simple_base = false;
                for base in cls.bases() {
                    if self.is_transactional_base_expr(base) {
                        self.found_direct_tx = true;
                        class_is_tx_base = true;
                    } else if self.is_ordinary_testcase_base_expr(base) {
                        class_is_ord_base = true;
                    } else if self.is_simple_testcase_base_expr(base) {
                        class_is_simple_base = true;
                    }
                    self.visit_expr(base);
                }
                for kw in cls.keywords() {
                    self.visit_expr(&kw.value);
                }
                let is_ordinary_testcase = class_is_ord_base
                    || (class_is_simple_base
                        && !class_is_tx_base
                        && class_body_has_truthy_databases(&cls.body));
                if is_ordinary_testcase {
                    self.found_ordinary_testcase = true;
                    if !self.in_class && !self.in_function {
                        self.ordinary_base_aliases
                            .insert(cls.name.as_str().to_owned());
                    }
                } else if class_is_tx_base && !self.in_class && !self.in_function {
                    self.transactional_base_aliases
                        .insert(cls.name.as_str().to_owned());
                }
                let class_param_info =
                    self.inspect_direct_parametrize_decorators(&cls.decorator_list);
                let prev_class = self.in_class;
                let prev_class_id = self.current_class_id;
                let prev_class_is_tx_base = self.current_class_is_tx_base;
                let prev_class_has_tx_mark = self.current_class_has_tx_mark;
                let prev_class_has_ord_mark = self.current_class_has_ordinary_mark;
                let prev_class_usefixtures = std::mem::take(&mut self.current_class_usefixtures);
                let prev_class_proven_direct = std::mem::replace(
                    &mut self.current_class_proven_direct_args,
                    class_param_info.proven_direct_args,
                );
                let prev_class_may_indirect = std::mem::replace(
                    &mut self.current_class_may_indirect_args,
                    class_param_info.may_indirect_args,
                );
                let prev_class_plain_fns = std::mem::take(&mut self.current_class_plain_functions);
                let prev_wrapped_class_fns =
                    std::mem::take(&mut self.wrapped_class_plain_functions);

                // Scan class-level `pytestmark` assignments up front so mark/usefixtures apply
                // to all methods in the class regardless of statement ordering.
                for body_stmt in &cls.body {
                    match body_stmt {
                        Stmt::Assign(a) => {
                            if a.targets.iter().any(
                                |t| matches!(t, Expr::Name(n) if n.id.as_str() == "pytestmark"),
                            ) {
                                let (t, o) = self.inspect_django_db_mark_expr(&a.value);
                                class_tx_mark |= t;
                                class_ord_mark |= o;
                                self.collect_usefixtures_from_expr(
                                    &a.value,
                                    &mut class_usefixtures,
                                );
                            }
                        }
                        Stmt::AnnAssign(a) => {
                            if let Some(val) = &a.value
                                && matches!(a.target.as_ref(), Expr::Name(n) if n.id.as_str() == "pytestmark")
                            {
                                let (t, o) = self.inspect_django_db_mark_expr(val);
                                class_tx_mark |= t;
                                class_ord_mark |= o;
                                self.collect_usefixtures_from_expr(val, &mut class_usefixtures);
                            }
                        }
                        _ => {}
                    }
                }

                let cid = self.next_class_id;
                self.next_class_id += 1;
                self.in_class = true;
                self.current_class_id = Some(cid);
                self.current_class_is_tx_base = class_is_tx_base && !is_ordinary_testcase;
                self.current_class_has_tx_mark = class_tx_mark;
                self.current_class_has_ordinary_mark = class_ord_mark;
                self.current_class_usefixtures = class_usefixtures;
                let test_items_before = self.test_items.len();

                for body_stmt in &cls.body {
                    match body_stmt {
                        Stmt::Assign(a) => {
                            for target in &a.targets {
                                if matches!(target, Expr::Name(n) if n.id.as_str() == "pytestmark")
                                {
                                    let mut pm_param = ParametrizeDirectInfo::default();
                                    self.inspect_pytestmark_parametrize(&a.value, &mut pm_param);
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
                                let mut pm_param = ParametrizeDirectInfo::default();
                                self.inspect_pytestmark_parametrize(val, &mut pm_param);
                                self.current_class_proven_direct_args
                                    .extend(pm_param.proven_direct_args);
                                self.current_class_may_indirect_args
                                    .extend(pm_param.may_indirect_args);
                            }
                        }
                        _ => {}
                    }
                    self.visit_stmt(body_stmt);
                }
                if self.test_items.len() == test_items_before
                    && class_ord_mark
                    && !class_tx_mark
                    && !class_is_tx_base
                    && !cls.bases().is_empty()
                {
                    self.found_ordinary_inherited_marked_class = true;
                }
                let finished_class_fns = std::mem::replace(
                    &mut self.current_class_plain_functions,
                    prev_class_plain_fns,
                );
                let finished_wrapped_class_fns = std::mem::replace(
                    &mut self.wrapped_class_plain_functions,
                    prev_wrapped_class_fns,
                );
                for (name, plain) in finished_class_fns {
                    if !finished_wrapped_class_fns.contains(&name) {
                        if plain.has_transactional_mark {
                            self.found_direct_tx = true;
                        }
                        self.active_roots.extend(plain.getfixturevalue_deps);
                        self.active_has_dynamic_getfixturevalue |=
                            plain.has_dynamic_getfixturevalue;
                    }
                }
                self.in_class = prev_class;
                self.current_class_id = prev_class_id;
                self.current_class_is_tx_base = prev_class_is_tx_base;
                self.current_class_has_tx_mark = prev_class_has_tx_mark;
                self.current_class_has_ordinary_mark = prev_class_has_ord_mark;
                self.current_class_usefixtures = prev_class_usefixtures;
                self.current_class_proven_direct_args = prev_class_proven_direct;
                self.current_class_may_indirect_args = prev_class_may_indirect;
            }
            Stmt::FunctionDef(def) => {
                let fixture_meta = if !self.in_function {
                    self.parse_fixture_decorators(&def.decorator_list)
                } else {
                    None
                };
                if let Some(meta) = fixture_meta {
                    let exposed_name = meta
                        .name_override
                        .unwrap_or_else(|| def.name.as_str().to_owned());
                    let prev_fixture = self.current_fixture.replace(LocalFixtureDef {
                        name: exposed_name,
                        module_level: !self.in_class,
                        class_id: self.current_class_id,
                        may_autouse: meta.may_autouse,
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
                        self.tx_mark_aliases.remove(def.name.as_str());
                        self.ordinary_mark_aliases.remove(def.name.as_str());
                        self.usefixtures_aliases.remove(def.name.as_str());
                        self.parametrize_aliases.remove(def.name.as_str());
                        self.fixture_aliases.remove(def.name.as_str());
                        self.fixture_factory_aliases.remove(def.name.as_str());
                        self.non_callable_constants.remove(def.name.as_str());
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
                let mut test_item_idx = None;
                if is_test {
                    let (mut fn_tx_mark, mut fn_ord_mark) = (false, false);
                    let mut fn_roots = if self.in_class {
                        self.current_class_usefixtures.clone()
                    } else {
                        Vec::new()
                    };
                    for dec in &def.decorator_list {
                        let (t, o) = self.inspect_django_db_mark_expr(&dec.expression);
                        fn_tx_mark |= t;
                        fn_ord_mark |= o;
                        self.collect_usefixtures_from_expr(&dec.expression, &mut fn_roots);
                    }
                    let params = collect_fixture_param_names(&def.parameters);
                    let fn_param = self.inspect_direct_parametrize_decorators(&def.decorator_list);
                    for p in &params {
                        let proven_direct = fn_param.proven_direct_args.contains(p)
                            || self.module_proven_direct_args.contains(p)
                            || (self.in_class && self.current_class_proven_direct_args.contains(p));
                        if !proven_direct {
                            self.active_roots.insert(p.clone());
                            fn_roots.push(p.clone());
                        }
                    }
                    for p in collect_defaulted_param_names(&def.parameters) {
                        let may_indirect = fn_param.has_dynamic_direct
                            || fn_param.may_indirect_args.contains(&p)
                            || self.module_may_indirect_args.contains(&p)
                            || (self.in_class && self.current_class_may_indirect_args.contains(&p));
                        if may_indirect {
                            self.active_roots.insert(p.clone());
                            fn_roots.push(p);
                        }
                    }
                    let idx = self.test_items.len();
                    self.test_items.push(TestItemFact {
                        enclosing_class_id: self.current_class_id,
                        in_transactional_testcase: self.in_class && self.current_class_is_tx_base,
                        has_own_tx_mark: fn_tx_mark,
                        has_own_ordinary_mark: fn_ord_mark,
                        in_class_tx_mark: self.in_class && self.current_class_has_tx_mark,
                        in_class_ordinary_mark: self.in_class
                            && self.current_class_has_ordinary_mark,
                        fixture_roots: fn_roots,
                        has_dynamic_getfixturevalue: false,
                    });
                    test_item_idx = Some(idx);
                }
                if !self.in_class && !self.in_function {
                    self.django_db_aliases.remove(def.name.as_str());
                    self.tx_mark_aliases.remove(def.name.as_str());
                    self.ordinary_mark_aliases.remove(def.name.as_str());
                    self.usefixtures_aliases.remove(def.name.as_str());
                    self.parametrize_aliases.remove(def.name.as_str());
                    self.fixture_aliases.remove(def.name.as_str());
                    self.fixture_factory_aliases.remove(def.name.as_str());
                    self.non_callable_constants.remove(def.name.as_str());
                }
                if !self.in_function && !is_test {
                    let prev_fixture = self.current_fixture.replace(LocalFixtureDef {
                        name: def.name.as_str().to_owned(),
                        module_level: !self.in_class,
                        class_id: self.current_class_id,
                        may_autouse: false,
                        param_deps: collect_fixture_param_names(&def.parameters),
                        getfixturevalue_deps: Vec::new(),
                        has_dynamic_getfixturevalue: false,
                        has_transactional_mark: false,
                    });
                    let prev_fn = self.in_function;
                    self.in_function = true;
                    self.visit_body(&def.body);
                    self.in_function = prev_fn;
                    if let Some(captured) =
                        std::mem::replace(&mut self.current_fixture, prev_fixture)
                    {
                        let meta = PlainFunctionMeta {
                            param_deps: captured.param_deps,
                            getfixturevalue_deps: captured.getfixturevalue_deps,
                            has_dynamic_getfixturevalue: captured.has_dynamic_getfixturevalue,
                            has_transactional_mark: captured.has_transactional_mark,
                        };
                        if self.in_class {
                            self.current_class_plain_functions
                                .insert(def.name.as_str().to_owned(), meta);
                        } else {
                            self.module_plain_functions
                                .insert(def.name.as_str().to_owned(), meta);
                        }
                    }
                    return;
                }
                let prev_fn = self.in_function;
                let prev_test_idx = self.current_test_item_idx;
                self.in_function = true;
                if let Some(idx) = test_item_idx {
                    self.current_test_item_idx = Some(idx);
                }
                self.visit_body(&def.body);
                self.current_test_item_idx = prev_test_idx;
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
            if self.call_may_enable_transactional_django_db(call) {
                if let Some(fx) = &mut self.current_fixture {
                    fx.has_transactional_mark = true;
                } else {
                    self.found_direct_tx = true;
                }
            }
            if self.current_fixture.is_none()
                && is_pytest_param_ref(call.func.as_ref())
                && let Some(marks_kw) = call.arguments.find_keyword("marks")
            {
                let (has_tx, has_ord) = self.inspect_django_db_mark_expr(&marks_kw.value);
                if !has_tx && has_ord {
                    self.found_ordinary_param_mark = true;
                }
            }
            self.record_fixture_request_call(call);
        }
        visitor::walk_expr(self, expr);
    }
}

/// Fixture registered via non-decorator assignment in a `conftest.py`, `pytest_plugins`, or
/// imported helper module (e.g. `tx_data = pytest.fixture(_tx_data)`,
/// `tx_data = pytest.fixture(autouse=True)(_tx_data)`, or `tx_data = pytest.fixture(lambda ...)`).
#[derive(Clone, Debug)]
pub(super) struct AssignedConftestFixture {
    pub name: String,
    pub binding_name: String,
    pub has_explicit_name: bool,
    pub is_module_scope: bool,
    pub is_package_scope: bool,
    pub is_dynamic_scope: bool,
    pub is_class_scope: bool,
    pub is_async: bool,
    pub autouse: bool,
    pub has_dynamic_getfixturevalue: bool,
    pub params: Vec<String>,
}

#[derive(Clone, Default)]
struct ConftestFixtureMeta {
    is_module_scope: bool,
    is_package_scope: bool,
    is_dynamic_scope: bool,
    is_class_scope: bool,
    may_autouse: bool,
    name_override: Option<String>,
}

#[derive(Clone, Default)]
struct ConftestPlainFn {
    params: Vec<String>,
    has_dynamic_getfixturevalue: bool,
    is_async: bool,
}

#[derive(Default)]
struct GetFixtureValueCollector {
    deps: Vec<String>,
    has_dynamic: bool,
}

impl<'a> Visitor<'a> for GetFixtureValueCollector {
    fn visit_expr(&mut self, expr: &'a Expr) {
        if let Expr::Call(call) = expr
            && let Expr::Attribute(attr) = call.func.as_ref()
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
                    if !self.deps.contains(&name) {
                        self.deps.push(name);
                    }
                }
                Some(_) => {
                    self.has_dynamic = true;
                }
                None => {}
            }
        }
        visitor::walk_expr(self, expr);
    }
}

struct AssignedConftestFixtureExtractor {
    pytest_module_aliases: HashSet<String>,
    fixture_aliases: HashSet<String>,
    functools_module_aliases: HashSet<String>,
    partial_aliases: HashSet<String>,
    fixture_factory_aliases: HashMap<String, ConftestFixtureMeta>,
    bool_constants: HashMap<String, bool>,
    non_callable_constants: HashSet<String>,
    plain_functions: HashMap<String, ConftestPlainFn>,
    in_conditional: bool,
    out: Vec<AssignedConftestFixture>,
}

impl AssignedConftestFixtureExtractor {
    fn new() -> Self {
        let mut pytest_module_aliases = HashSet::new();
        for m in ["pytest", "pytest_asyncio", "anyio"] {
            pytest_module_aliases.insert(m.to_owned());
        }
        let mut functools_module_aliases = HashSet::new();
        functools_module_aliases.insert("functools".to_owned());
        Self {
            pytest_module_aliases,
            fixture_aliases: HashSet::new(),
            functools_module_aliases,
            partial_aliases: HashSet::new(),
            fixture_factory_aliases: HashMap::new(),
            bool_constants: HashMap::new(),
            non_callable_constants: HashSet::new(),
            plain_functions: HashMap::new(),
            in_conditional: false,
            out: Vec::new(),
        }
    }

    fn is_strict_fixture_decorator_ref(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Name(n) => self.fixture_aliases.contains(n.id.as_str()),
            Expr::Attribute(attr) if matches!(attr.attr.as_str(), "fixture" | "yield_fixture") => {
                match attr.value.as_ref() {
                    Expr::Name(m) => self.pytest_module_aliases.contains(m.id.as_str()),
                    Expr::Attribute(parent) => {
                        parent.attr.as_str() == "fixtures"
                            && matches!(parent.value.as_ref(), Expr::Name(n) if n.id.as_str() == "_pytest")
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    fn is_strict_partial_ref(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Name(n) => self.partial_aliases.contains(n.id.as_str()),
            Expr::Attribute(attr) if attr.attr.as_str() == "partial" => {
                matches!(attr.value.as_ref(), Expr::Name(m) if self.functools_module_aliases.contains(m.id.as_str()))
            }
            _ => false,
        }
    }

    fn is_non_callable_option_expr(&self, expr: &Expr) -> bool {
        match expr {
            Expr::StringLiteral(_)
            | Expr::BytesLiteral(_)
            | Expr::NumberLiteral(_)
            | Expr::BooleanLiteral(_)
            | Expr::NoneLiteral(_)
            | Expr::FString(_)
            | Expr::List(_)
            | Expr::Tuple(_)
            | Expr::Dict(_)
            | Expr::Set(_) => true,
            Expr::Name(n) => self.non_callable_constants.contains(n.id.as_str()),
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

    fn apply_scope_expr(meta: &mut ConftestFixtureMeta, expr: &Expr) {
        match expr {
            Expr::StringLiteral(s) => match s.value.to_str() {
                "module" => meta.is_module_scope = true,
                "package" => meta.is_package_scope = true,
                "class" => meta.is_class_scope = true,
                "function" | "session" => {}
                _ => {
                    meta.is_dynamic_scope = true;
                    meta.is_module_scope = true;
                }
            },
            Expr::NoneLiteral(_) => {}
            _ => {
                meta.is_dynamic_scope = true;
                meta.is_module_scope = true;
            }
        }
    }

    fn parse_fixture_call_meta(
        &self,
        call: &ExprCall,
        positional_is_options: bool,
    ) -> ConftestFixtureMeta {
        let mut meta = ConftestFixtureMeta::default();
        let has_kw_expansion = call.arguments.keywords.iter().any(|k| k.arg.is_none());
        let has_arg_expansion = positional_is_options
            && call
                .arguments
                .args
                .iter()
                .any(|a| matches!(a, Expr::Starred(_)));
        if has_kw_expansion || has_arg_expansion {
            meta.may_autouse = true;
            meta.is_dynamic_scope = true;
            meta.is_module_scope = true;
        }
        if positional_is_options {
            if let Some(scope_arg) = call.arguments.args.first()
                && !matches!(scope_arg, Expr::Starred(_))
            {
                Self::apply_scope_expr(&mut meta, scope_arg);
            }
            if let Some(arg) = call.arguments.args.get(2)
                && self.eval_flag_truthiness(arg) != Some(false)
            {
                meta.may_autouse = true;
            }
            if let Some(Expr::StringLiteral(s)) = call.arguments.args.get(4) {
                meta.name_override = Some(s.value.to_str().to_owned());
            }
        }
        for kw in &call.arguments.keywords {
            match kw.arg.as_deref() {
                Some("scope" | "loop_scope") => Self::apply_scope_expr(&mut meta, &kw.value),
                Some("autouse") if self.eval_flag_truthiness(&kw.value) != Some(false) => {
                    meta.may_autouse = true;
                }
                Some("name") => {
                    if let Expr::StringLiteral(s) = &kw.value {
                        meta.name_override = Some(s.value.to_str().to_owned());
                    }
                }
                _ => {}
            }
        }
        meta
    }

    fn parse_fixture_factory_expr(&self, expr: &Expr) -> Option<ConftestFixtureMeta> {
        match expr {
            Expr::Call(call) if self.is_strict_fixture_decorator_ref(call.func.as_ref()) => {
                if call.arguments.find_keyword("fixture_function").is_some() {
                    return None;
                }
                if call.arguments.args.len() == 1
                    && !matches!(call.arguments.args[0], Expr::Starred(_))
                    && !self.is_non_callable_option_expr(&call.arguments.args[0])
                {
                    return None;
                }
                Some(self.parse_fixture_call_meta(call, true))
            }
            Expr::Call(call)
                if self.is_strict_partial_ref(call.func.as_ref())
                    && call
                        .arguments
                        .args
                        .first()
                        .is_some_and(|a| self.is_strict_fixture_decorator_ref(a)) =>
            {
                Some(self.parse_fixture_call_meta(call, false))
            }
            Expr::Name(n) => self.fixture_factory_aliases.get(n.id.as_str()).cloned(),
            _ => None,
        }
    }

    fn parse_fixture_registration_call<'b>(
        &self,
        expr: &'b Expr,
    ) -> Option<(ConftestFixtureMeta, Option<&'b Expr>)> {
        let Expr::Call(call) = expr else {
            return None;
        };
        if let Some(meta) = self.parse_fixture_factory_expr(call.func.as_ref()) {
            let has_expansion = call
                .arguments
                .args
                .iter()
                .any(|a| matches!(a, Expr::Starred(_)))
                || call.arguments.keywords.iter().any(|k| k.arg.is_none());
            let callable = if has_expansion {
                None
            } else {
                call.arguments
                    .find_keyword("fixture_function")
                    .map(|k| &k.value)
                    .or_else(|| call.arguments.args.first())
            };
            return Some((meta, callable));
        }
        if self.is_strict_fixture_decorator_ref(call.func.as_ref()) {
            if let Some(kw) = call.arguments.find_keyword("fixture_function") {
                return Some((self.parse_fixture_call_meta(call, false), Some(&kw.value)));
            }
            if call.arguments.args.len() == 1
                && !matches!(call.arguments.args[0], Expr::Starred(_))
                && !self.is_non_callable_option_expr(&call.arguments.args[0])
            {
                return Some((
                    self.parse_fixture_call_meta(call, false),
                    Some(&call.arguments.args[0]),
                ));
            }
        }
        None
    }

    fn clear_binding(&mut self, name: &str) {
        self.pytest_module_aliases.remove(name);
        self.fixture_aliases.remove(name);
        self.functools_module_aliases.remove(name);
        self.partial_aliases.remove(name);
        self.fixture_factory_aliases.remove(name);
        self.bool_constants.remove(name);
        self.non_callable_constants.remove(name);
    }

    fn record_binding(&mut self, name: &str, value: &Expr) {
        self.clear_binding(name);
        if self.is_strict_fixture_decorator_ref(value) {
            self.fixture_aliases.insert(name.to_owned());
        } else if let Some(factory_meta) = self.parse_fixture_factory_expr(value) {
            self.fixture_factory_aliases
                .insert(name.to_owned(), factory_meta);
        } else if self.is_strict_partial_ref(value) {
            self.partial_aliases.insert(name.to_owned());
        } else if self.is_non_callable_option_expr(value) {
            self.non_callable_constants.insert(name.to_owned());
            if !self.in_conditional
                && let Expr::BooleanLiteral(b) = value
            {
                self.bool_constants.insert(name.to_owned(), b.value);
            }
        }
    }

    fn register_assigned_fixture(
        &mut self,
        target_name: &str,
        meta: ConftestFixtureMeta,
        callable_expr: Option<&Expr>,
    ) {
        let has_explicit_name = meta.name_override.is_some();
        let exposed_name = meta.name_override.unwrap_or_else(|| target_name.to_owned());
        let (params, has_dynamic_getfixturevalue, is_async) = match callable_expr {
            Some(Expr::Lambda(lambda)) => {
                let mut params = lambda
                    .parameters
                    .as_deref()
                    .map(collect_fixture_param_names)
                    .unwrap_or_default();
                let mut collector = GetFixtureValueCollector::default();
                collector.visit_expr(&lambda.body);
                for dep in collector.deps {
                    if !params.contains(&dep) {
                        params.push(dep);
                    }
                }
                (params, collector.has_dynamic, false)
            }
            Some(Expr::Name(fn_name)) => {
                if let Some(plain) = self.plain_functions.get(fn_name.id.as_str()) {
                    (
                        plain.params.clone(),
                        plain.has_dynamic_getfixturevalue,
                        plain.is_async,
                    )
                } else {
                    (Vec::new(), true, false)
                }
            }
            _ => (Vec::new(), true, false),
        };
        self.clear_binding(target_name);
        self.out.push(AssignedConftestFixture {
            name: exposed_name,
            binding_name: target_name.to_owned(),
            has_explicit_name,
            is_module_scope: meta.is_module_scope,
            is_package_scope: meta.is_package_scope,
            is_dynamic_scope: meta.is_dynamic_scope,
            is_class_scope: meta.is_class_scope,
            is_async,
            autouse: meta.may_autouse,
            has_dynamic_getfixturevalue,
            params,
        });
    }

    fn handle_assignment(&mut self, targets: &[Expr], value: &Expr) {
        if let Some((meta, callable)) = self.parse_fixture_registration_call(value) {
            for target in targets {
                if let Expr::Name(n) = target {
                    self.register_assigned_fixture(n.id.as_str(), meta.clone(), callable);
                }
            }
            return;
        }
        if targets.len() == 1 {
            let lhs_elts = match &targets[0] {
                Expr::Tuple(t) => Some(t.elts.as_slice()),
                Expr::List(l) => Some(l.elts.as_slice()),
                _ => None,
            };
            let rhs_elts = match value {
                Expr::Tuple(t) => Some(t.elts.as_slice()),
                Expr::List(l) => Some(l.elts.as_slice()),
                _ => None,
            };
            if let (Some(lhs), Some(rhs)) = (lhs_elts, rhs_elts)
                && lhs.len() == rhs.len()
            {
                for (l, r) in lhs.iter().zip(rhs.iter()) {
                    if let Expr::Name(n) = l {
                        if let Some((meta, callable)) = self.parse_fixture_registration_call(r) {
                            self.register_assigned_fixture(n.id.as_str(), meta, callable);
                        } else {
                            self.record_binding(n.id.as_str(), r);
                        }
                    }
                }
                return;
            }
        }
        for target in targets {
            if let Expr::Name(n) = target {
                self.record_binding(n.id.as_str(), value);
            }
        }
    }

    fn visit_stmts(&mut self, stmts: &[Stmt]) {
        for stmt in stmts {
            match stmt {
                Stmt::If(if_stmt) => {
                    if is_type_checking_guard(&if_stmt.test) {
                        for clause in &if_stmt.elif_else_clauses {
                            self.visit_stmts(&clause.body);
                        }
                        continue;
                    }
                    let prev = self.in_conditional;
                    self.in_conditional = true;
                    self.visit_stmts(&if_stmt.body);
                    for clause in &if_stmt.elif_else_clauses {
                        self.visit_stmts(&clause.body);
                    }
                    self.in_conditional = prev;
                }
                Stmt::For(s) => {
                    let prev = self.in_conditional;
                    self.in_conditional = true;
                    self.visit_stmts(&s.body);
                    self.visit_stmts(&s.orelse);
                    self.in_conditional = prev;
                }
                Stmt::While(s) => {
                    let prev = self.in_conditional;
                    self.in_conditional = true;
                    self.visit_stmts(&s.body);
                    self.visit_stmts(&s.orelse);
                    self.in_conditional = prev;
                }
                Stmt::Try(s) => {
                    let prev = self.in_conditional;
                    self.in_conditional = true;
                    self.visit_stmts(&s.body);
                    for handler in &s.handlers {
                        let ruff_python_ast::ExceptHandler::ExceptHandler(h) = handler;
                        self.visit_stmts(&h.body);
                    }
                    self.visit_stmts(&s.orelse);
                    self.visit_stmts(&s.finalbody);
                    self.in_conditional = prev;
                }
                Stmt::With(s) => {
                    let prev = self.in_conditional;
                    self.in_conditional = true;
                    self.visit_stmts(&s.body);
                    self.in_conditional = prev;
                }
                Stmt::Match(s) => {
                    let prev = self.in_conditional;
                    self.in_conditional = true;
                    for case in &s.cases {
                        self.visit_stmts(&case.body);
                    }
                    self.in_conditional = prev;
                }
                Stmt::Import(imp) => {
                    for alias in &imp.names {
                        let orig = alias.name.as_str();
                        let local = alias
                            .asname
                            .as_ref()
                            .map(|a| a.as_str())
                            .unwrap_or_else(|| orig.split('.').next().unwrap_or(orig));
                        self.clear_binding(local);
                        if matches!(
                            orig,
                            "pytest" | "pytest_asyncio" | "anyio" | "_pytest.fixtures"
                        ) {
                            self.pytest_module_aliases.insert(local.to_owned());
                        } else if orig == "functools" {
                            self.functools_module_aliases.insert(local.to_owned());
                        }
                    }
                }
                Stmt::ImportFrom(imp) => {
                    let mod_name = imp.module.as_deref().unwrap_or("");
                    for alias in &imp.names {
                        let orig = alias.name.as_str();
                        if orig == "*" {
                            continue;
                        }
                        let local = alias.asname.as_ref().unwrap_or(&alias.name).as_str();
                        self.clear_binding(local);
                        if imp.level == 0 {
                            if matches!(
                                mod_name,
                                "pytest" | "pytest_asyncio" | "anyio" | "_pytest.fixtures"
                            ) && matches!(orig, "fixture" | "yield_fixture")
                            {
                                self.fixture_aliases.insert(local.to_owned());
                            } else if mod_name == "_pytest" && orig == "fixtures" {
                                self.pytest_module_aliases.insert(local.to_owned());
                            } else if mod_name == "functools" && orig == "partial" {
                                self.partial_aliases.insert(local.to_owned());
                            }
                        }
                    }
                }
                Stmt::FunctionDef(def) => {
                    self.clear_binding(def.name.as_str());
                    let mut params = collect_fixture_param_names(&def.parameters);
                    let mut collector = GetFixtureValueCollector::default();
                    collector.visit_body(&def.body);
                    for dep in collector.deps {
                        if !params.contains(&dep) {
                            params.push(dep);
                        }
                    }
                    self.plain_functions.insert(
                        def.name.as_str().to_owned(),
                        ConftestPlainFn {
                            params,
                            has_dynamic_getfixturevalue: collector.has_dynamic,
                            is_async: def.is_async,
                        },
                    );
                }
                Stmt::ClassDef(cls) => {
                    self.clear_binding(cls.name.as_str());
                }
                Stmt::Assign(assign) => {
                    self.handle_assignment(&assign.targets, &assign.value);
                }
                Stmt::AnnAssign(assign) => {
                    if let Some(value) = &assign.value {
                        self.handle_assignment(std::slice::from_ref(assign.target.as_ref()), value);
                    }
                }
                _ => {}
            }
        }
    }
}

pub(super) fn extract_assigned_conftest_fixtures(content: &str) -> Vec<AssignedConftestFixture> {
    let Ok(parsed) = ruff_python_parser::parse_module(content) else {
        return Vec::new();
    };
    let mut extractor = AssignedConftestFixtureExtractor::new();
    extractor.visit_stmts(&parsed.syntax().body);
    extractor.out
}

/// Extract per-class transactional Django summaries (class-level marks, direct transactional
/// bases, inherited test methods' marks/fixture requests/dynamic `getfixturevalue`, and
/// class-level fixtures) from a Python module so subclasses importing a class from this module
/// inherit its exact pytest transactional semantics.
pub(crate) fn extract_module_class_django_summaries(
    content: &str,
    python_functions: &[String],
) -> HashMap<String, InheritedClassDjangoSummary> {
    if !content.contains("class ") {
        return HashMap::new();
    }
    let Ok(parsed) = ruff_python_parser::parse_module(content) else {
        return HashMap::new();
    };
    let empty_set = BTreeSet::new();
    let empty_ctx = ConftestTransactionalContext {
        transactional_names: &empty_set,
        autouse_names: &empty_set,
        conftest_fixtures: &[],
        imported_fixtures: &[],
        inherited_classes: None,
    };

    // First pass: capture module-level imports, decorator/base aliases, bool/non-callable
    // constants, and plain helper functions (excluding module-level `pytestmark` and `test_*`
    // functions, which are not inherited by subclasses importing a class from this module).
    let mut seed = TransactionalDjangoFinder::new(false, python_functions, &empty_ctx);
    fn seed_module_stmts(stmts: &[Stmt], seed: &mut TransactionalDjangoFinder<'_>) {
        for stmt in stmts {
            match stmt {
                Stmt::If(if_stmt) => {
                    if is_type_checking_guard(&if_stmt.test) {
                        for clause in &if_stmt.elif_else_clauses {
                            seed_module_stmts(&clause.body, seed);
                        }
                        continue;
                    }
                    let prev = seed.in_conditional;
                    seed.in_conditional = true;
                    seed_module_stmts(&if_stmt.body, seed);
                    for clause in &if_stmt.elif_else_clauses {
                        seed_module_stmts(&clause.body, seed);
                    }
                    seed.in_conditional = prev;
                }
                Stmt::For(s) => {
                    let prev = seed.in_conditional;
                    seed.in_conditional = true;
                    seed_module_stmts(&s.body, seed);
                    seed_module_stmts(&s.orelse, seed);
                    seed.in_conditional = prev;
                }
                Stmt::While(s) => {
                    let prev = seed.in_conditional;
                    seed.in_conditional = true;
                    seed_module_stmts(&s.body, seed);
                    seed_module_stmts(&s.orelse, seed);
                    seed.in_conditional = prev;
                }
                Stmt::Try(s) => {
                    let prev = seed.in_conditional;
                    seed.in_conditional = true;
                    seed_module_stmts(&s.body, seed);
                    for handler in &s.handlers {
                        let ruff_python_ast::ExceptHandler::ExceptHandler(h) = handler;
                        seed_module_stmts(&h.body, seed);
                    }
                    seed_module_stmts(&s.orelse, seed);
                    seed_module_stmts(&s.finalbody, seed);
                    seed.in_conditional = prev;
                }
                Stmt::With(s) => {
                    let prev = seed.in_conditional;
                    seed.in_conditional = true;
                    seed_module_stmts(&s.body, seed);
                    seed.in_conditional = prev;
                }
                Stmt::Match(s) => {
                    let prev = seed.in_conditional;
                    seed.in_conditional = true;
                    for case in &s.cases {
                        seed_module_stmts(&case.body, seed);
                    }
                    seed.in_conditional = prev;
                }
                Stmt::ImportFrom(_) => seed.visit_stmt(stmt),
                Stmt::Assign(assign) => {
                    for target in &assign.targets {
                        if let Expr::Name(n) = target
                            && n.id.as_str() != "pytestmark"
                        {
                            seed.record_binding(n.id.as_str(), &assign.value);
                        }
                    }
                }
                Stmt::AnnAssign(assign) => {
                    if let Some(value) = &assign.value
                        && let Expr::Name(n) = assign.target.as_ref()
                        && n.id.as_str() != "pytestmark"
                    {
                        seed.record_binding(n.id.as_str(), value);
                    }
                }
                Stmt::FunctionDef(def) => {
                    let prev_fixture = seed.current_fixture.replace(LocalFixtureDef {
                        name: def.name.as_str().to_owned(),
                        module_level: true,
                        class_id: None,
                        may_autouse: false,
                        param_deps: collect_fixture_param_names(&def.parameters),
                        getfixturevalue_deps: Vec::new(),
                        has_dynamic_getfixturevalue: false,
                        has_transactional_mark: false,
                    });
                    let prev_fn = seed.in_function;
                    seed.in_function = true;
                    seed.visit_body(&def.body);
                    seed.in_function = prev_fn;
                    if let Some(captured) =
                        std::mem::replace(&mut seed.current_fixture, prev_fixture)
                    {
                        seed.module_plain_functions.insert(
                            def.name.as_str().to_owned(),
                            PlainFunctionMeta {
                                param_deps: captured.param_deps,
                                getfixturevalue_deps: captured.getfixturevalue_deps,
                                has_dynamic_getfixturevalue: captured.has_dynamic_getfixturevalue,
                                has_transactional_mark: captured.has_transactional_mark,
                            },
                        );
                    }
                }
                _ => {}
            }
        }
    }
    seed_module_stmts(&parsed.syntax().body, &mut seed);

    // Second pass: inspect each top-level class independently so transactional methods or
    // fixtures on one class in a shared base module never bleed into sibling ordinary classes.
    let mut out: HashMap<String, InheritedClassDjangoSummary> = HashMap::new();
    fn collect_classes(
        stmts: &[Stmt],
        seed: &TransactionalDjangoFinder<'_>,
        python_functions: &[String],
        empty_ctx: &ConftestTransactionalContext<'_>,
        out: &mut HashMap<String, InheritedClassDjangoSummary>,
    ) {
        for stmt in stmts {
            match stmt {
                Stmt::If(if_stmt) => {
                    if is_type_checking_guard(&if_stmt.test) {
                        for clause in &if_stmt.elif_else_clauses {
                            collect_classes(&clause.body, seed, python_functions, empty_ctx, out);
                        }
                        continue;
                    }
                    collect_classes(&if_stmt.body, seed, python_functions, empty_ctx, out);
                    for clause in &if_stmt.elif_else_clauses {
                        collect_classes(&clause.body, seed, python_functions, empty_ctx, out);
                    }
                }
                Stmt::For(s) => {
                    collect_classes(&s.body, seed, python_functions, empty_ctx, out);
                    collect_classes(&s.orelse, seed, python_functions, empty_ctx, out);
                }
                Stmt::While(s) => {
                    collect_classes(&s.body, seed, python_functions, empty_ctx, out);
                    collect_classes(&s.orelse, seed, python_functions, empty_ctx, out);
                }
                Stmt::Try(s) => {
                    collect_classes(&s.body, seed, python_functions, empty_ctx, out);
                    for handler in &s.handlers {
                        let ruff_python_ast::ExceptHandler::ExceptHandler(h) = handler;
                        collect_classes(&h.body, seed, python_functions, empty_ctx, out);
                    }
                    collect_classes(&s.orelse, seed, python_functions, empty_ctx, out);
                    collect_classes(&s.finalbody, seed, python_functions, empty_ctx, out);
                }
                Stmt::With(s) => {
                    collect_classes(&s.body, seed, python_functions, empty_ctx, out);
                }
                Stmt::Match(s) => {
                    for case in &s.cases {
                        collect_classes(&case.body, seed, python_functions, empty_ctx, out);
                    }
                }
                Stmt::ClassDef(cls) => {
                    let mut finder =
                        TransactionalDjangoFinder::new(false, python_functions, empty_ctx);
                    finder.django_db_aliases = seed.django_db_aliases.clone();
                    finder.tx_mark_aliases = seed.tx_mark_aliases.clone();
                    finder.ordinary_mark_aliases = seed.ordinary_mark_aliases.clone();
                    finder.usefixtures_aliases = seed.usefixtures_aliases.clone();
                    finder.parametrize_aliases = seed.parametrize_aliases.clone();
                    finder.fixture_aliases = seed.fixture_aliases.clone();
                    finder.fixture_factory_aliases = seed.fixture_factory_aliases.clone();
                    finder.non_callable_constants = seed.non_callable_constants.clone();
                    finder.transactional_base_aliases = seed.transactional_base_aliases.clone();
                    finder.ordinary_base_aliases = seed.ordinary_base_aliases.clone();
                    finder.simple_testcase_base_aliases = seed.simple_testcase_base_aliases.clone();
                    finder.bool_constants = seed.bool_constants.clone();
                    finder.module_plain_functions = seed.module_plain_functions.clone();
                    finder.visit_stmt(stmt);
                    let has_ordinary_testcase = finder.found_ordinary_testcase;
                    let has_ordinary_db = finder.is_likely_mixed();

                    let mut class_fixtures = Vec::new();
                    for defs in finder.local_fixtures.into_values() {
                        for def in defs {
                            let mut params = def.param_deps;
                            for dep in def.getfixturevalue_deps {
                                if !params.contains(&dep) {
                                    params.push(dep);
                                }
                            }
                            if def.has_transactional_mark
                                && !params.iter().any(|p| p == "transactional_db")
                            {
                                params.push("transactional_db".to_owned());
                            }
                            class_fixtures.push(ImportedFixtureInfo {
                                name: def.name,
                                autouse: def.may_autouse,
                                params,
                                has_dynamic_getfixturevalue: def.has_dynamic_getfixturevalue,
                            });
                        }
                    }

                    let summary = InheritedClassDjangoSummary {
                        has_direct_tx: finder.found_direct_tx,
                        has_ordinary_testcase,
                        has_ordinary_db,
                        active_roots: finder.active_roots.into_iter().collect(),
                        has_dynamic_getfixturevalue: finder.active_has_dynamic_getfixturevalue,
                        mentions_transactional_literal: finder
                            .file_mentions_transactional_fixture_literal,
                        class_fixtures,
                    };
                    out.entry(cls.name.as_str().to_owned())
                        .or_default()
                        .merge(&summary);
                }
                _ => {}
            }
        }
    }
    collect_classes(
        &parsed.syntax().body,
        &seed,
        python_functions,
        &empty_ctx,
        &mut out,
    );
    out
}

#[cfg(test)]
mod tests {
    use super::{
        ConftestTransactionalContext, DjangoDbClassification, classify_django_db,
        has_transactional_django_db, has_transactional_django_db_with_context,
    };
    use crate::discovery::{
        DiscoveryEnv, DiscoveryOptions, discover_test_files,
        discover_test_files_with_options_and_env,
    };
    use crate::protocol::ResourceLane;
    use pyrn_core::config::PyrnConfig;
    use std::collections::BTreeSet;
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
    fn respects_direct_and_indirect_parametrize_on_fixture_roots() {
        let cf_seed = BTreeSet::from(["seed_tx".to_owned()]);
        let empty = BTreeSet::new();
        let seed_ctx = ConftestTransactionalContext {
            transactional_names: &cf_seed,
            autouse_names: &empty,
            conftest_fixtures: &[],
            imported_fixtures: &[],
            inherited_classes: None,
        };
        assert!(!has_transactional_django_db_with_context(
            concat!(
                "@pytest.mark.django_db\n",
                "@pytest.mark.parametrize('seed_tx', [None])\n",
                "def test_ord(seed_tx): pass\n",
            ),
            true,
            &[],
            &[],
            &seed_ctx,
        ));
        assert!(!has_transactional_django_db_with_context(
            concat!(
                "@pytest.mark.django_db\n",
                "@pytest.mark.parametrize(['seed_tx', 'other'], [(None, 1)], indirect=['other'])\n",
                "def test_ord(seed_tx, other): pass\n",
            ),
            true,
            &[],
            &[],
            &seed_ctx,
        ));
        assert!(has_transactional_django_db_with_context(
            concat!(
                "@pytest.mark.parametrize('seed_tx', [None], indirect=True)\n",
                "def test_tx(seed_tx): pass\n",
            ),
            true,
            &[],
            &[],
            &seed_ctx,
        ));
        assert!(has_transactional_django_db_with_context(
            concat!(
                "@pytest.mark.parametrize('seed_tx, other', [(None, 1)], indirect=['seed_tx'])\n",
                "def test_tx(seed_tx, other): pass\n",
            ),
            true,
            &[],
            &[],
            &seed_ctx,
        ));
        assert!(has_transactional_django_db_with_context(
            concat!(
                "@pytest.mark.django_db\n",
                "@pytest.mark.parametrize('seed_tx', [None], indirect=FLAG)\n",
                "def test_maybe(seed_tx): pass\n",
            ),
            true,
            &[],
            &[],
            &seed_ctx,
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
    fn restricts_local_fixture_transactional_detection_to_active_and_autouse_roots() {
        assert!(!detect(concat!(
            "import pytest\n",
            "@pytest.fixture\n",
            "def unused_tx(transactional_db):\n",
            "    return transactional_db\n",
            "@pytest.mark.django_db\n",
            "def test_ordinary():\n",
            "    assert True\n",
        )));
        assert!(!detect(concat!(
            "import pytest\n",
            "@pytest.fixture\n",
            "def unused_gv(request):\n",
            "    return request.getfixturevalue('transactional_db')\n",
            "@pytest.mark.django_db\n",
            "def test_ordinary():\n",
            "    assert True\n",
        )));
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

        let files = discover_test_files(root, &[], None, &PyrnConfig::default()).expect("discover");
        let by_path = |rel: &str| {
            files
                .iter()
                .find(|f| f.rel_path == rel)
                .unwrap_or_else(|| panic!("missing {rel}"))
        };

        assert_eq!(
            by_path("tests/standard/test_via_conftest.py").lane,
            ResourceLane::SqliteDjango
        );
        assert!(by_path("tests/standard/test_via_conftest.py").has_transactional_django_db);
        assert!(by_path("tests/standard/test_via_cond_conftest.py").has_transactional_django_db);
        assert!(!by_path("tests/standard/test_ordinary_db.py").has_transactional_django_db);
        assert!(by_path("tests/standard/test_direct_tx.py").has_transactional_django_db);
        assert!(
            !by_path("tests/standard/test_serialized_rollback_only.py").has_transactional_django_db
        );
        assert!(
            !by_path("tests/standard/test_unused_local_tx_fixture.py").has_transactional_django_db
        );
        assert!(
            !by_path("tests/standard/test_local_override_to_ordinary.py")
                .has_transactional_django_db
        );
        assert!(
            by_path("tests/standard/test_local_super_override_tx.py").has_transactional_django_db
        );

        assert!(
            by_path("tests/conditional_autouse/test_custom_marker.py").has_transactional_django_db
        );
        assert!(
            !by_path("tests/conditional_autouse/test_shadowed_cond_autouse.py")
                .has_transactional_django_db
        );

        assert!(
            by_path("tests/unconditional_autouse/test_plain_auto.py").has_transactional_django_db
        );
        assert!(
            !by_path("tests/unconditional_autouse/test_module_shadow.py")
                .has_transactional_django_db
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

        assert_eq!(
            by_path("tests/plug_explicit/test_uses_plugin_tx.py").lane,
            ResourceLane::SqliteDjango
        );
        assert!(by_path("tests/plug_explicit/test_uses_plugin_tx.py").has_transactional_django_db);
        assert!(
            !by_path("tests/plug_explicit/test_ordinary_with_plugin.py")
                .has_transactional_django_db
        );
        assert!(by_path("tests/plug_auto/test_auto_from_plugin.py").has_transactional_django_db);
        assert!(
            by_path("tests/plug_cond_auto/test_cond_from_plugin.py").has_transactional_django_db
        );
    }

    #[test]
    fn discovery_detects_directly_imported_transactional_fixtures_without_flagging_unused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\nDJANGO_SETTINGS_MODULE = app.settings\ntestpaths = tests\n",
        )
        .unwrap();
        fs::write(
            root.join("helpers.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def inner_tx(transactional_db):\n",
                "    return transactional_db\n",
                "@pytest.fixture\n",
                "def tx_data(inner_tx):\n",
                "    return inner_tx\n",
                "@pytest.fixture(autouse=True)\n",
                "def auto_tx(transactional_db):\n",
                "    return transactional_db\n",
            ),
        )
        .unwrap();

        // Direct import + requested (with and without explicit `@pytest.mark.django_db`).
        fs::write(
            root.join("tests/test_import_direct.py"),
            concat!(
                "import pytest\n",
                "from helpers import tx_data\n",
                "@pytest.mark.django_db\n",
                "def test_uses(tx_data):\n",
                "    assert tx_data is not None\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/test_import_implicit_lane.py"),
            concat!(
                "from helpers import tx_data\n",
                "def test_uses(tx_data):\n",
                "    assert tx_data is not None\n",
            ),
        )
        .unwrap();
        // Aliased import (`from helpers import tx_data as my_tx`).
        fs::write(
            root.join("tests/test_import_aliased.py"),
            concat!(
                "import pytest\n",
                "from helpers import tx_data as my_tx\n",
                "@pytest.mark.django_db\n",
                "def test_uses(my_tx):\n",
                "    assert my_tx is not None\n",
            ),
        )
        .unwrap();
        // Imported `autouse=True` transactional fixture.
        fs::write(
            root.join("tests/test_import_autouse.py"),
            concat!(
                "import pytest\n",
                "from helpers import auto_tx\n",
                "@pytest.mark.django_db\n",
                "def test_ord():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        // Wildcard import + requested.
        fs::write(
            root.join("tests/test_import_wildcard.py"),
            concat!(
                "import pytest\n",
                "from helpers import *\n",
                "@pytest.mark.django_db\n",
                "def test_uses(tx_data):\n",
                "    assert tx_data is not None\n",
            ),
        )
        .unwrap();
        // Unused non-autouse imported transactional fixture must NOT flag an ordinary file.
        fs::write(
            root.join("tests/test_import_unused.py"),
            concat!(
                "import pytest\n",
                "from helpers import tx_data\n",
                "@pytest.mark.django_db\n",
                "def test_ordinary_only():\n",
                "    assert True\n",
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

        for rel in [
            "tests/test_import_direct.py",
            "tests/test_import_implicit_lane.py",
            "tests/test_import_aliased.py",
            "tests/test_import_autouse.py",
            "tests/test_import_wildcard.py",
        ] {
            let f = by_path(rel);
            assert_eq!(
                f.lane,
                ResourceLane::SqliteDjango,
                "{rel} must be SqliteDjango"
            );
            assert!(
                f.has_transactional_django_db,
                "{rel} must be classified has_transactional_django_db = true"
            );
        }

        let unused = by_path("tests/test_import_unused.py");
        assert_eq!(unused.lane, ResourceLane::SqliteDjango);
        assert!(
            !unused.has_transactional_django_db,
            "unused non-autouse imported fixture must not flag ordinary file as transactional"
        );
    }

    #[test]
    fn excludes_default_valued_parameters_from_fixture_roots() {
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
            assert!(
                !detect(src),
                "expected non-transactional classification for default-valued param:\n{src}"
            );
        }

        assert!(detect(concat!(
            "@pytest.mark.parametrize('transactional_db', [1], indirect=True)\n",
            "def test_indirect_default(transactional_db=None): pass\n",
        )));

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
    }

    #[test]
    fn discovery_propagates_dynamic_getfixturevalue_conftest_and_imported_fixtures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests/dyn_conftest")).unwrap();
        fs::create_dir_all(root.join("tests/dyn_auto")).unwrap();
        fs::create_dir_all(root.join("tests/dyn_import")).unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\nDJANGO_SETTINGS_MODULE = app.settings\ntestpaths = tests\n",
        )
        .unwrap();

        fs::write(
            root.join("tests/dyn_conftest/conftest.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def dyn_db(request):\n",
                "    name = 'transactional_db'\n",
                "    return request.getfixturevalue(name)\n",
                "@pytest.fixture\n",
                "def wrapped_dyn(dyn_db):\n",
                "    return dyn_db\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/dyn_conftest/test_uses_dyn.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_a(dyn_db):\n    assert dyn_db is not None\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/dyn_conftest/test_uses_wrapped_dyn.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_a(wrapped_dyn):\n    assert wrapped_dyn is not None\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/dyn_conftest/test_unused_dyn.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_ord():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/dyn_conftest/test_shadowed_dyn.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def dyn_db():\n",
                "    return 'safe'\n",
                "@pytest.mark.django_db\n",
                "def test_a(dyn_db):\n",
                "    assert dyn_db == 'safe'\n",
            ),
        )
        .unwrap();

        fs::write(
            root.join("tests/dyn_auto/conftest.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture(autouse=True)\n",
                "def auto_dyn(request):\n",
                "    name = 'transactional_db'\n",
                "    return request.getfixturevalue(name)\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/dyn_auto/test_ordinary.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_ord():\n    assert True\n",
        )
        .unwrap();

        fs::write(
            root.join("tests/dyn_import/helpers.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def imp_dyn(request):\n",
                "    name = 'transactional_db'\n",
                "    return request.getfixturevalue(name)\n",
                "@pytest.fixture\n",
                "def imp_wrap(imp_dyn):\n",
                "    return imp_dyn\n",
                "@pytest.fixture(autouse=True)\n",
                "def imp_auto_dyn(request):\n",
                "    name = 'transactional_db'\n",
                "    return request.getfixturevalue(name)\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/dyn_import/test_uses_imp_dyn.py"),
            "import pytest\nfrom helpers import imp_dyn\n@pytest.mark.django_db\ndef test_a(imp_dyn):\n    assert imp_dyn is not None\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/dyn_import/test_uses_imp_wrap.py"),
            "import pytest\nfrom helpers import imp_wrap\n@pytest.mark.django_db\ndef test_a(imp_wrap):\n    assert imp_wrap is not None\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/dyn_import/test_imp_auto_dyn.py"),
            "import pytest\nfrom helpers import imp_auto_dyn\n@pytest.mark.django_db\ndef test_ord():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/dyn_import/test_unused_imp_dyn.py"),
            "import pytest\nfrom helpers import imp_dyn\n@pytest.mark.django_db\ndef test_ord():\n    assert True\n",
        )
        .unwrap();

        let files = discover_test_files(root, &[], None, &PyrnConfig::default()).expect("discover");
        let by_path = |rel: &str| {
            files
                .iter()
                .find(|f| f.rel_path == rel)
                .unwrap_or_else(|| panic!("missing {rel}"))
        };

        for rel in [
            "tests/dyn_conftest/test_uses_dyn.py",
            "tests/dyn_conftest/test_uses_wrapped_dyn.py",
            "tests/dyn_auto/test_ordinary.py",
            "tests/dyn_import/test_uses_imp_dyn.py",
            "tests/dyn_import/test_uses_imp_wrap.py",
            "tests/dyn_import/test_imp_auto_dyn.py",
        ] {
            let f = by_path(rel);
            assert_eq!(f.lane, ResourceLane::SqliteDjango, "{rel}");
            assert!(
                f.has_transactional_django_db,
                "{rel} must propagate dynamic getfixturevalue as transactional in Django context"
            );
        }

        for rel in [
            "tests/dyn_conftest/test_unused_dyn.py",
            "tests/dyn_conftest/test_shadowed_dyn.py",
            "tests/dyn_import/test_unused_imp_dyn.py",
        ] {
            let f = by_path(rel);
            assert_eq!(f.lane, ResourceLane::SqliteDjango, "{rel}");
            assert!(
                !f.has_transactional_django_db,
                "{rel} must remain ordinary when dynamic fixture is unused or locally shadowed"
            );
        }

        // Non-Django projects with dynamic `getfixturevalue` conftest fixtures must remain Hermetic.
        let non_django_dir = tempfile::tempdir().expect("tempdir");
        let nd_root = non_django_dir.path();
        fs::create_dir_all(nd_root.join("tests")).unwrap();
        fs::write(
            nd_root.join("tests/conftest.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def dyn_backend(request):\n",
                "    return request.getfixturevalue(request.param)\n",
                "@pytest.fixture(autouse=True)\n",
                "def auto_dyn_backend(request):\n",
                "    key = 'mem_backend'\n",
                "    return request.getfixturevalue(key)\n",
            ),
        )
        .unwrap();
        fs::write(
            nd_root.join("tests/test_plain.py"),
            "def test_plain(dyn_backend):\n    assert dyn_backend is not None\n",
        )
        .unwrap();
        let nd_files =
            discover_test_files(nd_root, &[], None, &PyrnConfig::default()).expect("discover");
        let plain = nd_files
            .iter()
            .find(|f| f.rel_path == "tests/test_plain.py")
            .expect("test_plain.py");
        assert_eq!(plain.lane, ResourceLane::Hermetic);
        assert!(
            !plain.has_transactional_django_db,
            "non-Django dynamic getfixturevalue conftest fixtures must not trigger Django lane"
        );
    }

    #[test]
    fn discovery_preserves_user_plugin_db_override_while_excluding_synthetic_django_builtins() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("repo");
        let site_pkgs = dir.path().join("venv/Lib/site-packages");
        fs::create_dir_all(root.join("tests/plug_override")).unwrap();
        fs::create_dir_all(root.join("tests/plain_django")).unwrap();
        fs::create_dir_all(site_pkgs.join("pytest_django-4.9.0.dist-info")).unwrap();
        fs::create_dir_all(site_pkgs.join("pytest_django")).unwrap();
        fs::write(
            site_pkgs.join("pytest_django-4.9.0.dist-info/entry_points.txt"),
            "[pytest11]\ndjango = pytest_django.plugin\n",
        )
        .unwrap();
        fs::write(site_pkgs.join("pytest_django/__init__.py"), "").unwrap();
        fs::write(site_pkgs.join("pytest_django/plugin.py"), "").unwrap();

        fs::write(
            root.join("pytest.ini"),
            "[pytest]\nDJANGO_SETTINGS_MODULE = app.settings\ntestpaths = tests\n",
        )
        .unwrap();
        fs::write(
            root.join("user_db_override.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def db(transactional_db):\n",
                "    return transactional_db\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/plug_override/conftest.py"),
            "pytest_plugins = ['user_db_override']\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/plug_override/test_uses_db.py"),
            "def test_uses_db(db):\n    assert db is not None\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/plug_override/test_marker_only.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_ord():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/plain_django/test_uses_db.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_uses_db(db):\n    assert db is not None\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/plain_django/test_marker_only.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_ord():\n    assert True\n",
        )
        .unwrap();

        let sp_str = site_pkgs.to_string_lossy().into_owned();
        let (files_default, _) = discover_test_files_with_options_and_env(
            &root,
            &[],
            None,
            &PyrnConfig::default(),
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                addopts: None,
                plugins: None,
                disable_plugin_autoload: false,
                pythonpath: Some(&sp_str),
                python_exe: None,
                env_map: None,
            },
        )
        .expect("discover default");
        let by_path_default = |rel: &str| {
            files_default
                .iter()
                .find(|f| f.rel_path == rel)
                .unwrap_or_else(|| panic!("missing {rel}"))
        };

        // `pytest_plugins` user override of `db` propagates `transactional_db` even alongside
        // installed synthetic `pytest-django` built-ins.
        let plug_uses_db = by_path_default("tests/plug_override/test_uses_db.py");
        assert_eq!(plug_uses_db.lane, ResourceLane::SqliteDjango);
        assert!(
            plug_uses_db.has_transactional_django_db,
            "user pytest_plugins override of db(transactional_db) must classify db requester as transactional"
        );
        assert!(
            !by_path_default("tests/plug_override/test_marker_only.py").has_transactional_django_db,
            "marker-only test must stay ordinary when user plugin overrides non-autouse db"
        );
        // Without the user override, synthetic `pytest-django` built-ins must keep ordinary `db`
        // tests non-transactional.
        assert!(
            !by_path_default("tests/plain_django/test_uses_db.py").has_transactional_django_db,
            "synthetic pytest-django built-in db must remain ordinary"
        );
        assert!(
            !by_path_default("tests/plain_django/test_marker_only.py").has_transactional_django_db
        );

        // CLI `-p user_db_override` must likewise propagate the user's `db(transactional_db)`
        // override across the suite even with installed `pytest-django` active.
        let (files_cli_plugin, _) = discover_test_files_with_options_and_env(
            &root,
            &[],
            None,
            &PyrnConfig::default(),
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                addopts: Some("-p user_db_override"),
                plugins: None,
                disable_plugin_autoload: false,
                pythonpath: Some(&sp_str),
                python_exe: None,
                env_map: None,
            },
        )
        .expect("discover with -p user_db_override");
        let by_path_cli = |rel: &str| {
            files_cli_plugin
                .iter()
                .find(|f| f.rel_path == rel)
                .unwrap_or_else(|| panic!("missing {rel}"))
        };
        assert!(
            by_path_cli("tests/plain_django/test_uses_db.py").has_transactional_django_db,
            "-p user_db_override must classify db requester as transactional"
        );
        assert!(!by_path_cli("tests/plain_django/test_marker_only.py").has_transactional_django_db);

        // Non-Django repo with installed `pytest-django` in `site-packages` must keep synthetic
        // `live_server` Django-context-gated.
        let nd_root = dir.path().join("non_django_repo");
        fs::create_dir_all(nd_root.join("tests")).unwrap();
        fs::write(
            nd_root.join("tests/test_live.py"),
            "def test_live(live_server):\n    assert live_server is not None\n",
        )
        .unwrap();
        let (nd_files, _) = discover_test_files_with_options_and_env(
            &nd_root,
            &[],
            None,
            &PyrnConfig::default(),
            &DiscoveryOptions::default(),
            &DiscoveryEnv {
                addopts: None,
                plugins: None,
                disable_plugin_autoload: false,
                pythonpath: Some(&sp_str),
                python_exe: None,
                env_map: None,
            },
        )
        .expect("discover non-django with installed pytest-django");
        let nd_live = nd_files
            .iter()
            .find(|f| f.rel_path == "tests/test_live.py")
            .expect("test_live.py");
        assert_eq!(nd_live.lane, ResourceLane::Hermetic);
        assert!(
            !nd_live.has_transactional_django_db,
            "synthetic pytest-django live_server must stay Django-context-gated in non-Django repos"
        );
    }

    #[test]
    fn treats_active_local_dynamic_getfixturevalue_conservatively_in_django_context() {
        // Active local dynamic `request.getfixturevalue(name)` in Django context fails safe even
        // when `'transactional_db'` does not appear anywhere in the test file.
        assert!(detect(concat!(
            "import pytest\n",
            "@pytest.mark.django_db\n",
            "def test_dyn(request, db_fixture_name):\n",
            "    request.getfixturevalue(db_fixture_name)\n",
        )));
        assert!(detect(concat!(
            "def test_dyn_without_marker(request, db_fixture_name):\n",
            "    request.getfixturevalue(db_fixture_name)\n",
        )));
        assert!(detect(concat!(
            "import pytest\n",
            "@pytest.fixture\n",
            "def local_dyn(request, db_fixture_name):\n",
            "    return request.getfixturevalue(db_fixture_name)\n",
            "@pytest.mark.django_db\n",
            "def test_uses_local_dyn(local_dyn):\n",
            "    assert local_dyn is not None\n",
        )));
        assert!(detect(concat!(
            "import pytest\n",
            "@pytest.fixture(autouse=True)\n",
            "def auto_local_dyn(request, db_fixture_name):\n",
            "    return request.getfixturevalue(db_fixture_name)\n",
            "@pytest.mark.django_db\n",
            "def test_ord():\n",
            "    assert True\n",
        )));

        // Unused non-autouse local dynamic fixture and static literal `getfixturevalue('db')`
        // must remain ordinary in Django context.
        assert!(!detect(concat!(
            "import pytest\n",
            "@pytest.fixture\n",
            "def unused_local_dyn(request, db_fixture_name):\n",
            "    return request.getfixturevalue(db_fixture_name)\n",
            "@pytest.mark.django_db\n",
            "def test_ord():\n",
            "    assert True\n",
        )));
        assert!(!detect(concat!(
            "import pytest\n",
            "@pytest.mark.django_db\n",
            "def test_static_db(request):\n",
            "    request.getfixturevalue('db')\n",
        )));

        // Non-Django context must remain unaffected.
        assert!(!has_transactional_django_db(
            "def test_dyn(request, backend_name):\n    request.getfixturevalue(backend_name)\n",
            false,
            &[],
        ));

        // End-to-end discovery check: Django project with conftest providing `db_fixture_name`
        // vs non-Django project.
        let dj_dir = tempfile::tempdir().expect("tempdir");
        let dj_root = dj_dir.path();
        fs::create_dir_all(dj_root.join("tests")).unwrap();
        fs::write(
            dj_root.join("pytest.ini"),
            "[pytest]\nDJANGO_SETTINGS_MODULE = app.settings\ntestpaths = tests\n",
        )
        .unwrap();
        fs::write(
            dj_root.join("tests/conftest.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def db_fixture_name():\n",
                "    return 'transactional_db'\n",
            ),
        )
        .unwrap();
        fs::write(
            dj_root.join("tests/test_dyn_marked.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_a(request, db_fixture_name):\n    request.getfixturevalue(db_fixture_name)\n",
        )
        .unwrap();
        fs::write(
            dj_root.join("tests/test_dyn_unmarked.py"),
            "def test_a(request, db_fixture_name):\n    request.getfixturevalue(db_fixture_name)\n",
        )
        .unwrap();
        fs::write(
            dj_root.join("tests/test_unused_local_dyn.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def unused_dyn(request, db_fixture_name):\n",
                "    return request.getfixturevalue(db_fixture_name)\n",
                "@pytest.mark.django_db\n",
                "def test_ord():\n",
                "    assert True\n",
            ),
        )
        .unwrap();

        let dj_files =
            discover_test_files(dj_root, &[], None, &PyrnConfig::default()).expect("discover");
        let by_path = |rel: &str| {
            dj_files
                .iter()
                .find(|f| f.rel_path == rel)
                .unwrap_or_else(|| panic!("missing {rel}"))
        };
        for rel in ["tests/test_dyn_marked.py", "tests/test_dyn_unmarked.py"] {
            let f = by_path(rel);
            assert_eq!(f.lane, ResourceLane::SqliteDjango, "{rel}");
            assert!(
                f.has_transactional_django_db,
                "{rel} must classify active local dynamic getfixturevalue as transactional"
            );
        }
        let unused = by_path("tests/test_unused_local_dyn.py");
        assert_eq!(unused.lane, ResourceLane::SqliteDjango);
        assert!(
            !unused.has_transactional_django_db,
            "unused non-autouse local dynamic fixture must remain ordinary"
        );

        let nd_dir = tempfile::tempdir().expect("tempdir");
        let nd_root = nd_dir.path();
        fs::create_dir_all(nd_root.join("tests")).unwrap();
        fs::write(
            nd_root.join("tests/test_plain_dyn.py"),
            "def test_plain(request, backend_name):\n    request.getfixturevalue(backend_name)\n",
        )
        .unwrap();
        let nd_files =
            discover_test_files(nd_root, &[], None, &PyrnConfig::default()).expect("discover");
        let plain = nd_files
            .iter()
            .find(|f| f.rel_path == "tests/test_plain_dyn.py")
            .expect("test_plain_dyn.py");
        assert_eq!(plain.lane, ResourceLane::Hermetic);
        assert!(
            !plain.has_transactional_django_db,
            "non-Django local dynamic getfixturevalue must remain non-transactional Hermetic"
        );
    }

    #[test]
    fn recognizes_non_decorator_fixture_assignments_in_modules_and_conftests() {
        // Direct, 2-stage, lambda, alias, factory-alias, class-scoped, and unresolved
        // `pytest.fixture(...)` assignments inside test modules.
        for src in [
            concat!(
                "import pytest\n",
                "def _tx_data(transactional_db):\n",
                "    return transactional_db\n",
                "tx_data = pytest.fixture(_tx_data)\n",
                "@pytest.mark.django_db\n",
                "def test_uses(tx_data):\n",
                "    assert tx_data is not None\n",
            ),
            concat!(
                "import pytest as pt\n",
                "def _tx_data(request):\n",
                "    return request.getfixturevalue('transactional_db')\n",
                "tx_data = pt.fixture(_tx_data)\n",
                "@pytest.mark.django_db\n",
                "def test_uses(tx_data):\n",
                "    assert tx_data is not None\n",
            ),
            concat!(
                "import pytest\n",
                "def _tx_data(transactional_db):\n",
                "    return transactional_db\n",
                "tx_data = pytest.fixture(autouse=True)(_tx_data)\n",
                "@pytest.mark.django_db\n",
                "def test_ord():\n",
                "    assert True\n",
            ),
            concat!(
                "from pytest import fixture as fx\n",
                "def _tx_data(transactional_db):\n",
                "    return transactional_db\n",
                "tx_data = fx(scope='module', name='aliased_tx')(_tx_data)\n",
                "@pytest.mark.django_db\n",
                "def test_uses(aliased_tx):\n",
                "    assert aliased_tx is not None\n",
            ),
            concat!(
                "import pytest\n",
                "auto_fx = pytest.fixture(autouse=True)\n",
                "def _tx_data(transactional_db):\n",
                "    return transactional_db\n",
                "tx_data = auto_fx(_tx_data)\n",
                "@pytest.mark.django_db\n",
                "def test_ord():\n",
                "    assert True\n",
            ),
            concat!(
                "import pytest\n",
                "tx_data = pytest.fixture(lambda transactional_db: transactional_db)\n",
                "@pytest.mark.django_db\n",
                "def test_uses(tx_data):\n",
                "    assert tx_data is not None\n",
            ),
            concat!(
                "import pytest\n",
                "tx_data = pytest.fixture(autouse=True)(lambda transactional_db: transactional_db)\n",
                "@pytest.mark.django_db\n",
                "def test_ord():\n",
                "    assert True\n",
            ),
            concat!(
                "import pytest\n",
                "from external_mod import imported_fn\n",
                "tx_data = pytest.fixture(imported_fn)\n",
                "@pytest.mark.django_db\n",
                "def test_uses(tx_data):\n",
                "    assert tx_data is not None\n",
            ),
            concat!(
                "import pytest\n",
                "class TestAssigned:\n",
                "    def _tx_data(self, transactional_db):\n",
                "        return transactional_db\n",
                "    tx_data = pytest.fixture(_tx_data)\n",
                "    @pytest.mark.django_db\n",
                "    def test_uses(self, tx_data):\n",
                "        assert tx_data is not None\n",
            ),
        ] {
            assert!(
                detect(src),
                "expected transactional detection for non-decorator fixture assignment:\n{src}"
            );
        }

        // Unused non-autouse assignment fixtures and safe decorator factories must stay ordinary.
        for src in [
            concat!(
                "import pytest\n",
                "def _tx_data(transactional_db):\n",
                "    return transactional_db\n",
                "tx_data = pytest.fixture(_tx_data)\n",
                "@pytest.mark.django_db\n",
                "def test_ordinary():\n",
                "    assert True\n",
            ),
            concat!(
                "import pytest\n",
                "def _tx_data(request):\n",
                "    return request.getfixturevalue('transactional_db')\n",
                "tx_data = pytest.fixture(_tx_data)\n",
                "@pytest.mark.django_db\n",
                "def test_ordinary():\n",
                "    assert True\n",
            ),
            concat!(
                "import pytest\n",
                "tx_data = pytest.fixture(lambda request: request.getfixturevalue('transactional_db'))\n",
                "@pytest.mark.django_db\n",
                "def test_ordinary():\n",
                "    assert True\n",
            ),
            concat!(
                "import pytest\n",
                "from external_mod import imported_fn\n",
                "tx_data = pytest.fixture(imported_fn)\n",
                "@pytest.mark.django_db\n",
                "def test_ordinary():\n",
                "    assert True\n",
            ),
            concat!(
                "import pytest\n",
                "SCOPE = 'module'\n",
                "auto_mod = pytest.fixture(SCOPE, autouse=True)\n",
                "@auto_mod\n",
                "def safe_setup():\n",
                "    return 1\n",
                "@pytest.mark.django_db\n",
                "def test_ordinary():\n",
                "    assert True\n",
            ),
        ] {
            assert!(
                !detect(src),
                "expected ordinary classification for unused/safe fixture assignment:\n{src}"
            );
        }

        // Non-Django unresolved fixture assignment must remain non-transactional.
        assert!(!has_transactional_django_db(
            concat!(
                "import pytest\n",
                "from external_mod import imported_fn\n",
                "fx = pytest.fixture(imported_fn)\n",
                "def test_plain(fx):\n",
                "    assert fx is not None\n",
            ),
            false,
            &[],
        ));

        // End-to-end discovery across `conftest.py` and directly-imported helper modules.
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests/cf_direct")).unwrap();
        fs::create_dir_all(root.join("tests/cf_autouse")).unwrap();
        fs::create_dir_all(root.join("tests/cf_imported")).unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\nDJANGO_SETTINGS_MODULE = app.settings\ntestpaths = tests\n",
        )
        .unwrap();

        fs::write(
            root.join("tests/cf_direct/conftest.py"),
            concat!(
                "import pytest as pt\n",
                "from pytest import fixture as fx\n",
                "def _tx_data(transactional_db):\n",
                "    return transactional_db\n",
                "tx_data = pt.fixture(_tx_data)\n",
                "aliased_holder = fx(name='aliased_tx')(_tx_data)\n",
                "lam_tx = pt.fixture(lambda transactional_db: transactional_db)\n",
                "ext_tx = pt.fixture(external_unresolvable_fn)\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/cf_direct/test_uses_tx.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_a(tx_data):\n    assert tx_data is not None\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/cf_direct/test_uses_aliased.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_a(aliased_tx):\n    assert aliased_tx is not None\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/cf_direct/test_uses_lam.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_a(lam_tx):\n    assert lam_tx is not None\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/cf_direct/test_uses_ext.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_a(ext_tx):\n    assert ext_tx is not None\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/cf_direct/test_ordinary.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_ord():\n    assert True\n",
        )
        .unwrap();

        fs::write(
            root.join("tests/cf_autouse/conftest.py"),
            concat!(
                "import pytest\n",
                "def _auto_tx(transactional_db):\n",
                "    return transactional_db\n",
                "auto_tx = pytest.fixture(autouse=True)(_auto_tx)\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/cf_autouse/test_ord.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_ord():\n    assert True\n",
        )
        .unwrap();

        fs::write(
            root.join("tests/cf_imported/helpers.py"),
            concat!(
                "import pytest\n",
                "def _tx_data(transactional_db):\n",
                "    return transactional_db\n",
                "tx_data = pytest.fixture(_tx_data)\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/cf_imported/test_uses_imp.py"),
            "import pytest\nfrom helpers import tx_data\n@pytest.mark.django_db\ndef test_a(tx_data):\n    assert tx_data is not None\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/cf_imported/test_unused_imp.py"),
            "import pytest\nfrom helpers import tx_data\n@pytest.mark.django_db\ndef test_ord():\n    assert True\n",
        )
        .unwrap();

        let files = discover_test_files(root, &[], None, &PyrnConfig::default()).expect("discover");
        let by_path = |rel: &str| {
            files
                .iter()
                .find(|f| f.rel_path == rel)
                .unwrap_or_else(|| panic!("missing {rel}"))
        };

        for rel in [
            "tests/cf_direct/test_uses_tx.py",
            "tests/cf_direct/test_uses_aliased.py",
            "tests/cf_direct/test_uses_lam.py",
            "tests/cf_direct/test_uses_ext.py",
            "tests/cf_autouse/test_ord.py",
            "tests/cf_imported/test_uses_imp.py",
        ] {
            let f = by_path(rel);
            assert_eq!(f.lane, ResourceLane::SqliteDjango, "{rel}");
            assert!(
                f.has_transactional_django_db,
                "{rel} must recognize assigned fixture() registration as transactional"
            );
        }

        for rel in [
            "tests/cf_direct/test_ordinary.py",
            "tests/cf_imported/test_unused_imp.py",
        ] {
            let f = by_path(rel);
            assert_eq!(f.lane, ResourceLane::SqliteDjango, "{rel}");
            assert!(
                !f.has_transactional_django_db,
                "{rel} must remain ordinary when assigned fixture is unused"
            );
        }
    }

    #[test]
    fn discovery_resolves_imported_transactional_testcase_base_classes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests/cases")).unwrap();
        fs::create_dir_all(root.join("tests/sub")).unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\nDJANGO_SETTINGS_MODULE = app.settings\ntestpaths = tests\n",
        )
        .unwrap();
        fs::write(root.join("tests/__init__.py"), "").unwrap();
        fs::write(root.join("tests/sub/__init__.py"), "").unwrap();
        fs::write(
            root.join("tests/base.py"),
            concat!(
                "import pytest\n",
                "from django.test import TestCase, TransactionTestCase\n",
                "TxAlias = TransactionTestCase\n",
                "class OrdinaryCase(TestCase):\n",
                "    pass\n",
                "class PlainMixin:\n",
                "    pass\n",
                "class DatabaseCase(TransactionTestCase):\n",
                "    pass\n",
                "class AliasedTxCase(TxAlias):\n",
                "    pass\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "class MarkedTxBase:\n",
                "    pass\n",
                "@pytest.mark.django_db\n",
                "class MarkedOrdinaryBase:\n",
                "    pass\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/mid.py"),
            concat!(
                "from tests.base import DatabaseCase, OrdinaryCase\n",
                "class MidTxCase(DatabaseCase):\n",
                "    pass\n",
                "class MidOrdinaryCase(OrdinaryCase):\n",
                "    pass\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/cases/__init__.py"),
            "from ..base import DatabaseCase, OrdinaryCase\n",
        )
        .unwrap();

        // 1-hop `from tests.base import DatabaseCase` (without explicit `@pytest.mark.django_db`).
        fs::write(
            root.join("tests/test_one_hop.py"),
            concat!(
                "from tests.base import DatabaseCase\n",
                "class TestOneHop(DatabaseCase):\n",
                "    def test_a(self):\n",
                "        pass\n",
            ),
        )
        .unwrap();
        // 2-hop inheritance `MidTxCase -> DatabaseCase -> TransactionTestCase`.
        fs::write(
            root.join("tests/test_two_hop.py"),
            concat!(
                "from tests.mid import MidTxCase\n",
                "class TestTwoHop(MidTxCase):\n",
                "    def test_a(self):\n",
                "        pass\n",
            ),
        )
        .unwrap();
        // Aliased import `from tests.base import DatabaseCase as DBBase`.
        fs::write(
            root.join("tests/test_aliased_import.py"),
            concat!(
                "from tests.base import DatabaseCase as DBBase\n",
                "class TestAliased(DBBase):\n",
                "    def test_a(self):\n",
                "        pass\n",
            ),
        )
        .unwrap();
        // `import tests.base` dotted base.
        fs::write(
            root.join("tests/test_mod_import.py"),
            concat!(
                "import tests.base\n",
                "class TestMod(tests.base.DatabaseCase):\n",
                "    def test_a(self):\n",
                "        pass\n",
            ),
        )
        .unwrap();
        // `import tests.base as tb` dotted base.
        fs::write(
            root.join("tests/test_mod_alias.py"),
            concat!(
                "import tests.base as tb\n",
                "class TestModAlias(tb.DatabaseCase):\n",
                "    def test_a(self):\n",
                "        pass\n",
            ),
        )
        .unwrap();
        // Relative import `from .base import DatabaseCase` and `from ..base import DatabaseCase`.
        fs::write(
            root.join("tests/test_rel_one.py"),
            concat!(
                "from .base import DatabaseCase\n",
                "class TestRelOne(DatabaseCase):\n",
                "    def test_a(self):\n",
                "        pass\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/sub/test_rel_two.py"),
            concat!(
                "from ..base import DatabaseCase\n",
                "class TestRelTwo(DatabaseCase):\n",
                "    def test_a(self):\n",
                "        pass\n",
            ),
        )
        .unwrap();
        // Re-export through `tests/cases/__init__.py`.
        fs::write(
            root.join("tests/test_reexport.py"),
            concat!(
                "from tests.cases import DatabaseCase\n",
                "class TestReexport(DatabaseCase):\n",
                "    def test_a(self):\n",
                "        pass\n",
            ),
        )
        .unwrap();
        // Wildcard import + module-level alias + marked base class.
        fs::write(
            root.join("tests/test_wildcard.py"),
            concat!(
                "from tests.base import *\n",
                "class TestWild(AliasedTxCase):\n",
                "    def test_a(self):\n",
                "        pass\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/test_marked_base.py"),
            concat!(
                "from tests.base import MarkedTxBase\n",
                "class TestMarkedBase(MarkedTxBase):\n",
                "    def test_a(self):\n",
                "        pass\n",
            ),
        )
        .unwrap();

        // Ordinary bases MUST stay non-transactional!
        fs::write(
            root.join("tests/test_ordinary_one_hop.py"),
            concat!(
                "import pytest\n",
                "from tests.base import OrdinaryCase, PlainMixin\n",
                "@pytest.mark.django_db\n",
                "class TestOrd(OrdinaryCase, PlainMixin):\n",
                "    def test_a(self):\n",
                "        pass\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/test_ordinary_two_hop.py"),
            concat!(
                "import pytest\n",
                "from tests.mid import MidOrdinaryCase\n",
                "@pytest.mark.django_db\n",
                "class TestOrdTwo(MidOrdinaryCase):\n",
                "    def test_a(self):\n",
                "        pass\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/test_ordinary_marked_base.py"),
            concat!(
                "import pytest\n",
                "from tests.base import MarkedOrdinaryBase\n",
                "@pytest.mark.django_db\n",
                "class TestOrdMarked(MarkedOrdinaryBase):\n",
                "    def test_a(self):\n",
                "        pass\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/test_type_checking_only.py"),
            concat!(
                "import pytest\n",
                "from typing import TYPE_CHECKING\n",
                "if TYPE_CHECKING:\n",
                "    from tests.base import DatabaseCase\n",
                "    class Stub(DatabaseCase):\n",
                "        pass\n",
                "@pytest.mark.django_db\n",
                "def test_plain():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/test_cyclic_ordinary.py"),
            concat!(
                "import pytest\n",
                "class A(B):\n",
                "    pass\n",
                "class B(A):\n",
                "    pass\n",
                "@pytest.mark.django_db\n",
                "def test_plain():\n",
                "    assert True\n",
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

        for rel in [
            "tests/test_one_hop.py",
            "tests/test_two_hop.py",
            "tests/test_aliased_import.py",
            "tests/test_mod_import.py",
            "tests/test_mod_alias.py",
            "tests/test_rel_one.py",
            "tests/sub/test_rel_two.py",
            "tests/test_reexport.py",
            "tests/test_wildcard.py",
            "tests/test_marked_base.py",
        ] {
            let f = by_path(rel);
            assert_eq!(
                f.lane,
                ResourceLane::SqliteDjango,
                "{rel} must route to SqliteDjango"
            );
            assert!(
                f.has_transactional_django_db,
                "{rel} must resolve inherited transactional Django base class"
            );
        }

        for rel in [
            "tests/test_ordinary_one_hop.py",
            "tests/test_ordinary_two_hop.py",
            "tests/test_ordinary_marked_base.py",
            "tests/test_type_checking_only.py",
            "tests/test_cyclic_ordinary.py",
        ] {
            let f = by_path(rel);
            assert_eq!(f.lane, ResourceLane::SqliteDjango, "{rel}");
            assert!(
                !f.has_transactional_django_db,
                "{rel} must stay ordinary (non-transactional)"
            );
        }
    }

    #[test]
    fn discovery_inspects_inherited_test_methods_and_class_fixtures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\nDJANGO_SETTINGS_MODULE = app.settings\ntestpaths = tests\n",
        )
        .unwrap();
        fs::write(root.join("tests/__init__.py"), "").unwrap();
        fs::write(
            root.join("tests/conftest.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def tx_data(transactional_db):\n",
                "    return transactional_db\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/base.py"),
            concat!(
                "import pytest\n",
                "class TxParamBase:\n",
                "    def test_inherited(self, transactional_db):\n",
                "        assert transactional_db is not None\n",
                "class SubTxParamBase(TxParamBase):\n",
                "    pass\n",
                "class TxMarkMethodBase:\n",
                "    @pytest.mark.django_db(transaction=True)\n",
                "    def test_inherited(self):\n",
                "        assert True\n",
                "class ConftestTxMethodBase:\n",
                "    def test_inherited(self, tx_data):\n",
                "        assert tx_data is not None\n",
                "class ClassFixtureTxBase:\n",
                "    @pytest.fixture\n",
                "    def local_tx(self, transactional_db):\n",
                "        return transactional_db\n",
                "    def test_inherited(self, local_tx):\n",
                "        assert local_tx is not None\n",
                "class AutouseClassFixtureTxBase:\n",
                "    @pytest.fixture(autouse=True)\n",
                "    def _auto_tx(self, transactional_db):\n",
                "        return transactional_db\n",
                "    def test_plain(self):\n",
                "        assert True\n",
                "class DynamicGvBase:\n",
                "    def test_inherited(self, request, db_name):\n",
                "        request.getfixturevalue(db_name)\n",
                "class OrdinaryMethodBase:\n",
                "    @pytest.mark.django_db\n",
                "    def test_ord(self, db):\n",
                "        assert db is not None\n",
                "class UnusedTxFixtureBase:\n",
                "    @pytest.fixture\n",
                "    def unused_tx(self, transactional_db):\n",
                "        return transactional_db\n",
                "    @pytest.mark.django_db\n",
                "    def test_ord(self, db):\n",
                "        assert db is not None\n",
            ),
        )
        .unwrap();

        fs::write(
            root.join("tests/test_inh_tx_param.py"),
            "from tests.base import TxParamBase\nclass TestChild(TxParamBase):\n    pass\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_inh_sub_tx_param.py"),
            "from tests.base import SubTxParamBase\nclass TestChild(SubTxParamBase):\n    pass\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_inh_tx_mark_method.py"),
            "from tests.base import TxMarkMethodBase\nclass TestChild(TxMarkMethodBase):\n    pass\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_inh_conftest_tx.py"),
            "from tests.base import ConftestTxMethodBase\nclass TestChild(ConftestTxMethodBase):\n    pass\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_inh_class_fixture.py"),
            "from tests.base import ClassFixtureTxBase\nclass TestChild(ClassFixtureTxBase):\n    pass\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_inh_autouse_class_fixture.py"),
            "from tests.base import AutouseClassFixtureTxBase\nclass TestChild(AutouseClassFixtureTxBase):\n    pass\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_inh_dynamic_gv.py"),
            "from tests.base import DynamicGvBase\nclass TestChild(DynamicGvBase):\n    pass\n",
        )
        .unwrap();

        // Ordinary bases and locally shadowed conftest fixtures must remain ordinary.
        fs::write(
            root.join("tests/test_inh_ordinary_method.py"),
            "import pytest\nfrom tests.base import OrdinaryMethodBase\n@pytest.mark.django_db\nclass TestChild(OrdinaryMethodBase):\n    pass\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_inh_unused_tx_fixture.py"),
            "import pytest\nfrom tests.base import UnusedTxFixtureBase\n@pytest.mark.django_db\nclass TestChild(UnusedTxFixtureBase):\n    pass\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_inh_shadowed_conftest_tx.py"),
            concat!(
                "import pytest\n",
                "from tests.base import ConftestTxMethodBase\n",
                "@pytest.fixture\n",
                "def tx_data():\n",
                "    return 'safe'\n",
                "@pytest.mark.django_db\n",
                "class TestChild(ConftestTxMethodBase):\n",
                "    pass\n",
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

        for rel in [
            "tests/test_inh_tx_param.py",
            "tests/test_inh_sub_tx_param.py",
            "tests/test_inh_tx_mark_method.py",
            "tests/test_inh_conftest_tx.py",
            "tests/test_inh_class_fixture.py",
            "tests/test_inh_autouse_class_fixture.py",
            "tests/test_inh_dynamic_gv.py",
        ] {
            let f = by_path(rel);
            assert_eq!(
                f.lane,
                ResourceLane::SqliteDjango,
                "{rel} must route to SqliteDjango"
            );
            assert!(
                f.has_transactional_django_db,
                "{rel} must classify inherited transactional test method/fixture as transactional"
            );
        }

        for rel in [
            "tests/test_inh_ordinary_method.py",
            "tests/test_inh_unused_tx_fixture.py",
            "tests/test_inh_shadowed_conftest_tx.py",
        ] {
            let f = by_path(rel);
            assert_eq!(f.lane, ResourceLane::SqliteDjango, "{rel}");
            assert!(
                !f.has_transactional_django_db,
                "{rel} must remain ordinary (non-transactional)"
            );
        }

        // Non-Django repo inheriting a dynamic `getfixturevalue` method must stay Hermetic.
        let nd_dir = tempfile::tempdir().expect("tempdir");
        let nd_root = nd_dir.path();
        fs::create_dir_all(nd_root.join("tests")).unwrap();
        fs::write(nd_root.join("tests/__init__.py"), "").unwrap();
        fs::write(
            nd_root.join("tests/base.py"),
            "class DynamicBase:\n    def test_dyn(self, request, name):\n        request.getfixturevalue(name)\n",
        )
        .unwrap();
        fs::write(
            nd_root.join("tests/test_nd_child.py"),
            "from tests.base import DynamicBase\nclass TestChild(DynamicBase):\n    pass\n",
        )
        .unwrap();
        let nd_files =
            discover_test_files(nd_root, &[], None, &PyrnConfig::default()).expect("discover");
        let nd_child = nd_files
            .iter()
            .find(|f| f.rel_path == "tests/test_nd_child.py")
            .expect("test_nd_child.py");
        assert_eq!(nd_child.lane, ResourceLane::Hermetic);
        assert!(!nd_child.has_transactional_django_db);
    }

    #[test]
    fn discovery_resolves_conftest_dependencies_through_module_and_class_overrides() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests/explicit_cf")).unwrap();
        fs::create_dir_all(root.join("tests/autouse_cf")).unwrap();
        fs::create_dir_all(root.join("tests/tx_cf")).unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\nDJANGO_SETTINGS_MODULE = app.settings\ntestpaths = tests\n",
        )
        .unwrap();
        fs::write(root.join("tests/__init__.py"), "").unwrap();
        fs::write(
            root.join("tests/base_override.py"),
            concat!(
                "import pytest\n",
                "class TxModeBase:\n",
                "    @pytest.fixture\n",
                "    def mode(self, transactional_db):\n",
                "        return transactional_db\n",
            ),
        )
        .unwrap();

        // 1. Conftest `data(mode)` + ordinary `mode(db)`.
        fs::write(
            root.join("tests/explicit_cf/conftest.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def mode(db):\n",
                "    return db\n",
                "@pytest.fixture\n",
                "def data(mode):\n",
                "    return mode\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/explicit_cf/test_module_override.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def mode(transactional_db):\n",
                "    return transactional_db\n",
                "@pytest.mark.django_db\n",
                "def test_uses_data(data):\n",
                "    assert data is not None\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/explicit_cf/test_class_override.py"),
            concat!(
                "import pytest\n",
                "class TestClassOverride:\n",
                "    @pytest.fixture\n",
                "    def mode(self, transactional_db):\n",
                "        return transactional_db\n",
                "    @pytest.mark.django_db\n",
                "    def test_uses_data(self, data):\n",
                "        assert data is not None\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/explicit_cf/test_inherited_base_override.py"),
            concat!(
                "from tests.base_override import TxModeBase\n",
                "class TestChild(TxModeBase):\n",
                "    def test_uses_data(self, data):\n",
                "        assert data is not None\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/explicit_cf/test_no_override.py"),
            concat!(
                "import pytest\n",
                "@pytest.mark.django_db\n",
                "def test_uses_data(data):\n",
                "    assert data is not None\n",
            ),
        )
        .unwrap();

        // 2. Conftest `autouse=True` `setup(mode)` + ordinary `mode(db)`.
        fs::write(
            root.join("tests/autouse_cf/conftest.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def mode(db):\n",
                "    return db\n",
                "@pytest.fixture(autouse=True)\n",
                "def setup(mode):\n",
                "    return mode\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/autouse_cf/test_autouse_module_override.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def mode(transactional_db):\n",
                "    return transactional_db\n",
                "@pytest.mark.django_db\n",
                "def test_plain():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/autouse_cf/test_autouse_no_override.py"),
            concat!(
                "import pytest\n",
                "@pytest.mark.django_db\n",
                "def test_plain():\n",
                "    assert True\n",
            ),
        )
        .unwrap();

        // 3. Conftest `data(mode)` + transactional `mode(transactional_db)`, overridden to
        //    ordinary `mode(db)` in the test module without delegating to super.
        fs::write(
            root.join("tests/tx_cf/conftest.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def mode(transactional_db):\n",
                "    return transactional_db\n",
                "@pytest.fixture\n",
                "def data(mode):\n",
                "    return mode\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/tx_cf/test_override_to_ordinary.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def mode(db):\n",
                "    return db\n",
                "@pytest.mark.django_db\n",
                "def test_uses_data(data):\n",
                "    assert data is not None\n",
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

        for rel in [
            "tests/explicit_cf/test_module_override.py",
            "tests/explicit_cf/test_class_override.py",
            "tests/explicit_cf/test_inherited_base_override.py",
            "tests/autouse_cf/test_autouse_module_override.py",
        ] {
            let f = by_path(rel);
            assert_eq!(f.lane, ResourceLane::SqliteDjango, "{rel}");
            assert!(
                f.has_transactional_django_db,
                "{rel} must resolve conftest dependency through transactional override"
            );
        }

        for rel in [
            "tests/explicit_cf/test_no_override.py",
            "tests/autouse_cf/test_autouse_no_override.py",
            "tests/tx_cf/test_override_to_ordinary.py",
        ] {
            let f = by_path(rel);
            assert_eq!(f.lane, ResourceLane::SqliteDjango, "{rel}");
            assert!(
                !f.has_transactional_django_db,
                "{rel} must stay ordinary (non-transactional)"
            );
        }
    }

    #[test]
    fn non_django_repo_fast_path_skips_django_classification_and_keeps_hermetic() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(root.join("tests/__init__.py"), "").unwrap();
        fs::write(
            root.join("tests/conftest.py"),
            concat!(
                "import pytest\n",
                "def _make_client():\n",
                "    return {'ok': True}\n",
                "client_fx = pytest.fixture(_make_client)\n",
                "@pytest.fixture\n",
                "def live_server():\n",
                "    return 'http://localhost:8000'\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/base.py"),
            concat!(
                "class BaseModel:\n",
                "    def test_inherited(self, live_server):\n",
                "        assert live_server\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/test_pydantic_style.py"),
            concat!(
                "from tests.base import BaseModel\n",
                "class TestSchema(BaseModel):\n",
                "    def test_plain(self, client_fx):\n",
                "        assert client_fx['ok']\n",
            ),
        )
        .unwrap();

        let files = discover_test_files(root, &[], None, &PyrnConfig::default()).expect("discover");
        let f = files
            .iter()
            .find(|f| f.rel_path == "tests/test_pydantic_style.py")
            .expect("discovered test file");
        assert_eq!(f.lane, ResourceLane::Hermetic);
        assert!(!f.has_transactional_django_db);
        assert!(!f.likely_mixed_django_db);
    }

    #[test]
    fn classifies_pure_transactional_vs_likely_mixed_django_files() {
        let cls = |src: &str| classify_django_db(src, true, &[]);
        let pure_tx = DjangoDbClassification {
            has_transactional: true,
            likely_mixed: false,
        };
        let mixed = DjangoDbClassification {
            has_transactional: true,
            likely_mixed: true,
        };
        let ord_or_none = DjangoDbClassification {
            has_transactional: false,
            likely_mixed: false,
        };

        // Non-Django and ordinary Django DB files stay `(false, false)`.
        assert_eq!(
            classify_django_db("def test_plain():\n    assert 1 + 1 == 2\n", false, &[]),
            ord_or_none
        );
        assert_eq!(
            cls("@pytest.mark.django_db\ndef test_ord(db):\n    pass\n"),
            ord_or_none
        );

        // Pure transactional patterns -> Tier 2 (`has_transactional = true, likely_mixed = false`).
        assert_eq!(
            cls(concat!(
                "import pytest\n",
                "pytestmark = pytest.mark.django_db(transaction=True)\n",
                "def test_a(db):\n    pass\n",
                "def test_b(admin_client):\n    pass\n",
            )),
            pure_tx
        );
        assert_eq!(
            cls(concat!(
                "import pytest\n",
                "pytestmark = [pytest.mark.django_db(reset_sequences=True), pytest.mark.slow]\n",
                "class TestSuite:\n",
                "    def test_a(self, db):\n        pass\n",
            )),
            pure_tx
        );
        assert_eq!(
            cls(concat!(
                "import pytest\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_a():\n    pass\n",
                "@pytest.mark.django_db(reset_sequences=True)\n",
                "def test_b(db):\n    pass\n",
                "def test_pure_math():\n    assert 1 + 1 == 2\n",
            )),
            pure_tx
        );
        assert_eq!(cls("def test_a(transactional_db):\n    pass\n"), pure_tx);
        assert_eq!(
            cls("def test_both(db, transactional_db):\n    pass\n"),
            pure_tx
        );
        assert_eq!(
            cls(concat!(
                "from django.test import TransactionTestCase\n",
                "class TestTx(TransactionTestCase):\n",
                "    def test_a(self):\n        pass\n",
            )),
            pure_tx
        );
        assert_eq!(
            cls(concat!(
                "import unittest\n",
                "import pytest\n",
                "class TestUnit(unittest.TestCase):\n",
                "    def test_u(self):\n        pass\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx():\n    pass\n",
            )),
            pure_tx
        );
        assert_eq!(
            cls(concat!(
                "from unittest import TestCase\n",
                "import pytest\n",
                "class TestUnit(TestCase):\n",
                "    def test_u(self):\n        pass\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx():\n    pass\n",
            )),
            pure_tx
        );
        assert_eq!(
            cls(concat!(
                "from django.test import SimpleTestCase\n",
                "import pytest\n",
                "class TestSimpleNoDb(SimpleTestCase):\n",
                "    def test_s(self):\n        pass\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx():\n    pass\n",
            )),
            pure_tx
        );
        assert_eq!(
            cls(concat!(
                "import pytest\n",
                "tx_db = pytest.mark.django_db\n",
                "@tx_db(transaction=True)\n",
                "def test_alias():\n    pass\n",
            )),
            pure_tx
        );

        // Mixed patterns -> Tier 1 (`has_transactional = true, likely_mixed = true`).
        assert_eq!(
            cls(concat!(
                "import pytest\n",
                "@pytest.mark.django_db\n",
                "def test_ord():\n    pass\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx():\n    pass\n",
            )),
            mixed
        );
        assert_eq!(
            cls(concat!(
                "import pytest\n",
                "pytestmark = pytest.mark.django_db\n",
                "def test_ord():\n    pass\n",
                "@pytest.mark.django_db(transaction=True)\n",
                "def test_tx():\n    pass\n",
            )),
            mixed
        );
        assert_eq!(
            cls(concat!(
                "import pytest\n",
                "pytestmark = pytest.mark.django_db(transaction=True)\n",
                "def test_tx():\n    pass\n",
                "@pytest.mark.django_db(transaction=False)\n",
                "def test_ord_override(db):\n    pass\n",
            )),
            mixed
        );
        assert_eq!(
            cls(concat!(
                "import pytest\n",
                "from django.test import TestCase\n",
                "pytestmark = pytest.mark.django_db(transaction=True)\n",
                "class TestOrdCase(TestCase):\n",
                "    def test_a(self):\n        pass\n",
            )),
            mixed
        );
        assert_eq!(
            cls(concat!(
                "def test_ord(db):\n    pass\n",
                "def test_tx(transactional_db):\n    pass\n",
            )),
            mixed
        );
        assert_eq!(
            cls(concat!(
                "def test_ord(admin_client):\n    pass\n",
                "def test_tx(transactional_db):\n    pass\n",
            )),
            mixed
        );
        assert_eq!(
            cls(concat!(
                "import pytest\n",
                "@pytest.mark.usefixtures('db')\n",
                "def test_ord():\n    pass\n",
                "def test_tx(transactional_db):\n    pass\n",
            )),
            mixed
        );
        assert_eq!(
            cls(concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def seeded_client(db):\n    return db\n",
                "def test_ord(seeded_client):\n    pass\n",
                "def test_tx(transactional_db):\n    pass\n",
            )),
            mixed
        );
        assert_eq!(
            cls(concat!(
                "from django.test import TestCase, TransactionTestCase\n",
                "class TestA(TestCase):\n",
                "    def test_a(self):\n        pass\n",
                "class TestB(TransactionTestCase):\n",
                "    def test_b(self):\n        pass\n",
            )),
            mixed
        );
        assert_eq!(
            cls(concat!(
                "from rest_framework.test import APITestCase\n",
                "class TestApi(APITestCase):\n",
                "    def test_a(self):\n        pass\n",
                "def test_tx(transactional_db):\n    pass\n",
            )),
            mixed
        );
        assert_eq!(
            cls(concat!(
                "from django.test import SimpleTestCase\n",
                "class TestSimpleDb(SimpleTestCase):\n",
                "    databases = {'default'}\n",
                "    def test_s(self):\n        pass\n",
                "def test_tx(transactional_db):\n    pass\n",
            )),
            mixed
        );
        assert_eq!(
            cls(concat!(
                "def test_dyn(request):\n",
                "    backend = 'd' + 'b'\n",
                "    request.getfixturevalue(backend)\n",
            )),
            mixed
        );
        assert_eq!(
            cls(concat!(
                "import pytest\n",
                "@pytest.mark.parametrize('x', [\n",
                "    pytest.param(1, marks=pytest.mark.django_db),\n",
                "    pytest.param(2, marks=pytest.mark.django_db(transaction=True)),\n",
                "])\n",
                "def test_param_mix(x):\n    pass\n",
            )),
            mixed
        );
    }

    #[test]
    fn discovery_sets_likely_mixed_with_conftest_and_inherited_bases() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("pytest.ini"),
            "[pytest]\nDJANGO_SETTINGS_MODULE = app.settings\ntestpaths = tests\n",
        )
        .unwrap();
        fs::write(root.join("tests/__init__.py"), "").unwrap();
        fs::write(
            root.join("tests/conftest.py"),
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def api_client(db):\n",
                "    return db\n",
                "@pytest.fixture\n",
                "def dyn_db(request):\n",
                "    name = 'd' + 'b'\n",
                "    return request.getfixturevalue(name)\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/bases.py"),
            concat!(
                "from django.test import TestCase, TransactionTestCase\n",
                "class OrdBase(TestCase):\n",
                "    pass\n",
                "class TxBase(TransactionTestCase):\n",
                "    pass\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/test_ordinary.py"),
            "import pytest\n@pytest.mark.django_db\ndef test_o(): pass\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_pure_tx.py"),
            "import pytest\npytestmark = pytest.mark.django_db(transaction=True)\ndef test_t(api_client): pass\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_mixed_conftest.py"),
            "def test_o(api_client): pass\ndef test_t(transactional_db): pass\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_mixed_dyn.py"),
            "def test_d(dyn_db): pass\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_mixed_inherited.py"),
            concat!(
                "from tests.bases import OrdBase, TxBase\n",
                "class TestO(OrdBase):\n    def test_a(self): pass\n",
                "class TestT(TxBase):\n    def test_b(self): pass\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/test_pure_inherited_tx.py"),
            concat!(
                "from tests.bases import TxBase\n",
                "class TestT(TxBase):\n    def test_b(self): pass\n",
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

        assert!(!by_path("tests/test_ordinary.py").has_transactional_django_db);
        assert!(!by_path("tests/test_ordinary.py").likely_mixed_django_db);

        assert!(by_path("tests/test_pure_tx.py").has_transactional_django_db);
        assert!(!by_path("tests/test_pure_tx.py").likely_mixed_django_db);

        assert!(by_path("tests/test_mixed_conftest.py").has_transactional_django_db);
        assert!(by_path("tests/test_mixed_conftest.py").likely_mixed_django_db);

        assert!(by_path("tests/test_mixed_dyn.py").has_transactional_django_db);
        assert!(by_path("tests/test_mixed_dyn.py").likely_mixed_django_db);

        assert!(by_path("tests/test_mixed_inherited.py").has_transactional_django_db);
        assert!(by_path("tests/test_mixed_inherited.py").likely_mixed_django_db);

        assert!(by_path("tests/test_pure_inherited_tx.py").has_transactional_django_db);
        assert!(!by_path("tests/test_pure_inherited_tx.py").likely_mixed_django_db);
    }
}
