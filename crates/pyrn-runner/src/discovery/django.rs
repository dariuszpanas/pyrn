//! Static detection of transactional Django DB test files for `pytest-django`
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

pub(super) fn is_transactional_fixture_name(name: &str, django_context: bool) -> bool {
    UNAMBIGUOUS_TRANSACTIONAL_FIXTURES.contains(&name)
        || (django_context && name == CONTEXTUAL_TRANSACTIONAL_FIXTURE)
}

fn might_have_transactional_django_db(content: &str, django_context: bool) -> bool {
    content.contains("django_db")
        || content.contains("transactional_db")
        || content.contains("TransactionTestCase")
        || content.contains("LiveServerTestCase")
        || (django_context
            && (content.contains("live_server") || content.contains("getfixturevalue")))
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

/// Ancestor `conftest.py`, `pytest_plugins`/`-p`, and directly-imported fixture metadata supplied
/// to transactional Django DB detection.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConftestTransactionalContext<'a> {
    /// All conftest / plugin fixture names that may reach a transactional fixture (directly,
    /// transitively, or via `request.getfixturevalue(...)`).
    pub transactional_names: &'a BTreeSet<String>,
    /// Conftest / plugin `autouse` fixture names that may reach a transactional fixture.
    pub autouse_names: &'a BTreeSet<String>,
    /// Fixtures imported directly into this test module (with transitive helper dependencies).
    pub imported_fixtures: &'a [ImportedFixtureInfo],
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
        autouse_names: &empty,
        imported_fixtures: &[],
    };
    has_transactional_django_db_with_context(
        content,
        django_context,
        python_functions,
        &[],
        &conftest,
    )
}

/// Statically detect whether a Python test file may execute any test in transactional Django DB
/// mode (requiring ordering after ordinary `django_db` units and worker recycling before any
/// subsequent `SqliteDjango` unit):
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
pub(crate) fn has_transactional_django_db_with_context(
    content: &str,
    django_context: bool,
    python_functions: &[String],
    ini_usefixtures: &[String],
    conftest: &ConftestTransactionalContext<'_>,
) -> bool {
    let might_trigger = might_have_transactional_django_db(content, django_context)
        || !conftest.autouse_names.is_empty()
        || !conftest.imported_fixtures.is_empty()
        || ini_usefixtures.iter().any(|name| {
            is_transactional_fixture_name(name, django_context)
                || conftest.transactional_names.contains(name)
        })
        || conftest.transactional_names.iter().any(|name| {
            !is_transactional_fixture_name(name, django_context) && content.contains(name.as_str())
        });
    if !might_trigger {
        return false;
    }
    let Ok(parsed) = ruff_python_parser::parse_module(content) else {
        return !conftest.autouse_names.is_empty()
            || conftest.imported_fixtures.iter().any(|f| f.autouse);
    };
    let mut finder = TransactionalDjangoFinder::new(django_context, python_functions, conftest);
    for fx in ini_usefixtures {
        finder.active_roots.insert(fx.clone());
    }
    finder.visit_body(&parsed.syntax().body);
    finder.has_transactional()
}

#[derive(Default)]
struct FixtureDecoratorMeta {
    may_autouse: bool,
    name_override: Option<String>,
}

#[derive(Default)]
struct LocalFixtureDef {
    name: String,
    module_level: bool,
    may_autouse: bool,
    param_deps: Vec<String>,
    getfixturevalue_deps: Vec<String>,
    has_dynamic_getfixturevalue: bool,
    has_transactional_mark: bool,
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
    imported_fixtures: HashMap<String, Vec<&'a ImportedFixtureInfo>>,
    found_direct_tx: bool,
    module_proven_direct_args: HashSet<String>,
    module_may_indirect_args: HashSet<String>,
    current_class_proven_direct_args: HashSet<String>,
    current_class_may_indirect_args: HashSet<String>,
    in_class: bool,
    in_function: bool,
    in_conditional: bool,
    current_fixture: Option<LocalFixtureDef>,
    active_roots: HashSet<String>,
    active_has_dynamic_getfixturevalue: bool,
    file_mentions_transactional_fixture_literal: bool,
    local_fixtures: HashMap<String, Vec<LocalFixtureDef>>,
    django_db_aliases: HashSet<String>,
    usefixtures_aliases: HashSet<String>,
    parametrize_aliases: HashSet<String>,
    fixture_aliases: HashSet<String>,
    transactional_base_aliases: HashSet<String>,
    bool_constants: HashMap<String, bool>,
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
        let mut imported_fixtures: HashMap<String, Vec<&'a ImportedFixtureInfo>> = HashMap::new();
        for imp in conftest.imported_fixtures {
            imported_fixtures
                .entry(imp.name.clone())
                .or_default()
                .push(imp);
        }
        Self {
            django_context,
            python_functions,
            conftest,
            imported_fixtures,
            found_direct_tx: false,
            module_proven_direct_args: HashSet::new(),
            module_may_indirect_args: HashSet::new(),
            current_class_proven_direct_args: HashSet::new(),
            current_class_may_indirect_args: HashSet::new(),
            in_class: false,
            in_function: false,
            in_conditional: false,
            current_fixture: None,
            active_roots: HashSet::new(),
            active_has_dynamic_getfixturevalue: false,
            file_mentions_transactional_fixture_literal: false,
            local_fixtures: HashMap::new(),
            django_db_aliases,
            usefixtures_aliases,
            parametrize_aliases,
            fixture_aliases,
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
                    }
                    // Legacy positional `fixture(scope, params, autouse, ids, name)`.
                    if let Some(arg) = call.arguments.args.get(2)
                        && self.eval_flag_truthiness(arg) != Some(false)
                    {
                        meta.may_autouse = true;
                    }
                    if let Some(Expr::StringLiteral(s)) = call.arguments.args.get(4) {
                        meta.name_override = Some(s.value.to_str().to_owned());
                    }
                    for kw in &call.arguments.keywords {
                        match kw.arg.as_deref() {
                            Some("autouse")
                                if self.eval_flag_truthiness(&kw.value) != Some(false) =>
                            {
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
        let mut queue = VecDeque::new();
        let mut visited = HashSet::new();
        for root in initial_roots {
            if visited.insert(root.clone()) {
                queue.push_back(root);
            }
        }
        let mut dynamic = initial_dynamic;

        while let Some(fx_name) = queue.pop_front() {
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
                if self.conftest.transactional_names.contains(&fx_name) {
                    return (true, dynamic);
                }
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
        for imp in self.conftest.imported_fixtures {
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
                for alias in &imp.names {
                    let orig = alias.name.as_str();
                    let local = alias.asname.as_ref().unwrap_or(&alias.name).as_str();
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
                    }
                }
            }
            Stmt::Assign(assign) => {
                self.visit_expr(&assign.value);
                for target in &assign.targets {
                    if let Expr::Name(n) = target {
                        let name = n.id.as_str();
                        if !self.in_class && !self.in_function && name == "pytestmark" {
                            let mut parametrize = ParametrizeDirectInfo::default();
                            self.inspect_pytestmark_parametrize(&assign.value, &mut parametrize);
                            if self.in_conditional {
                                self.module_proven_direct_args.clear();
                                self.module_may_indirect_args
                                    .extend(parametrize.may_indirect_args);
                            } else {
                                self.module_proven_direct_args = parametrize.proven_direct_args;
                                self.module_may_indirect_args = parametrize.may_indirect_args;
                            }
                        }
                        self.record_binding(name, &assign.value);
                    }
                }
            }
            Stmt::AnnAssign(assign) => {
                if let Some(value) = &assign.value {
                    self.visit_expr(value);
                    if let Expr::Name(n) = assign.target.as_ref() {
                        let name = n.id.as_str();
                        if !self.in_class && !self.in_function && name == "pytestmark" {
                            let mut parametrize = ParametrizeDirectInfo::default();
                            self.inspect_pytestmark_parametrize(value, &mut parametrize);
                            if self.in_conditional {
                                self.module_proven_direct_args.clear();
                                self.module_may_indirect_args
                                    .extend(parametrize.may_indirect_args);
                            } else {
                                self.module_proven_direct_args = parametrize.proven_direct_args;
                                self.module_may_indirect_args = parametrize.may_indirect_args;
                            }
                        }
                        self.record_binding(name, value);
                    }
                }
            }
            Stmt::ClassDef(cls) => {
                for dec in &cls.decorator_list {
                    self.visit_expr(&dec.expression);
                }
                for base in cls.bases() {
                    if self.is_transactional_base_expr(base) {
                        self.found_direct_tx = true;
                    }
                    self.visit_expr(base);
                }
                for kw in cls.keywords() {
                    self.visit_expr(&kw.value);
                }
                let class_param_info =
                    self.inspect_direct_parametrize_decorators(&cls.decorator_list);
                let prev_class = self.in_class;
                let prev_class_proven_direct = std::mem::replace(
                    &mut self.current_class_proven_direct_args,
                    class_param_info.proven_direct_args,
                );
                let prev_class_may_indirect = std::mem::replace(
                    &mut self.current_class_may_indirect_args,
                    class_param_info.may_indirect_args,
                );
                self.in_class = true;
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
                self.in_class = prev_class;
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
                    let fn_param = self.inspect_direct_parametrize_decorators(&def.decorator_list);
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
            if self.call_may_enable_transactional_django_db(call) {
                if let Some(fx) = &mut self.current_fixture {
                    fx.has_transactional_mark = true;
                } else {
                    self.found_direct_tx = true;
                }
            }
            self.record_fixture_request_call(call);
        }
        visitor::walk_expr(self, expr);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ConftestTransactionalContext, has_transactional_django_db,
        has_transactional_django_db_with_context,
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
            imported_fixtures: &[],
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
}
