//! Pure-Rust pytest `-m <expr>` boolean parser and fail-closed static marker pre-filter.
//!
//! Computes sound positive Conjunctive Normal Form (CNF) clauses from a pytest `-m` marker
//! expression (every test item matching `-m <expr>` is mathematically guaranteed to carry at
//! least one marker from each clause) and retains every test file that could possibly provide
//! those markers directly, through transitive imports, through `conftest.py` / plugin hooks,
//! or through dynamic marker construction.

use std::collections::{BTreeSet, VecDeque};

use crate::graph::{DependencyGraph, EdgeDetail, EdgeKind};
use crate::tree::{TreeSource, normalize_rel_path};

const MAX_CNF_CLAUSES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
enum MarkerToken {
    Ident(String),
    And,
    Or,
    Not,
    LParen,
    RParen,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MarkerExpr {
    Atom(String),
    Not(Box<MarkerExpr>),
    And(Box<MarkerExpr>, Box<MarkerExpr>),
    Or(Box<MarkerExpr>, Box<MarkerExpr>),
}

/// Parse a pytest `-m <expr>` string and derive sound positive CNF clauses.
///
/// Each returned clause `C` is a set of marker names such that any test item matching `expr`
/// **must** carry at least one marker in `C`.
///
/// Returns `None` on syntax errors or unsupported constructs so callers always fail closed.
/// Returns `Some(vec![])` when `expr` imposes no unconditional positive marker requirement
/// (e.g. `not slow` or `not live_cluster and (not postgresql or sqlite_compatible)`).
#[must_use]
pub fn parse_required_positive_marker_clauses(expr: &str) -> Option<Vec<BTreeSet<String>>> {
    let tokens = tokenize_marker_expr(expr)?;
    if tokens.is_empty() {
        return Some(Vec::new());
    }
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
    };
    let ast = parser.parse_or()?;
    if parser.pos != parser.tokens.len() {
        return None;
    }
    Some(expr_to_positive_cnf(&ast))
}

fn tokenize_marker_expr(input: &str) -> Option<Vec<MarkerToken>> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'(' {
            out.push(MarkerToken::LParen);
            i += 1;
            continue;
        }
        if b == b')' {
            out.push(MarkerToken::RParen);
            i += 1;
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < len && is_ident_continue(bytes[i]) {
                i += 1;
            }
            let word = &input[start..i];
            match word {
                "and" => out.push(MarkerToken::And),
                "or" => out.push(MarkerToken::Or),
                "not" => out.push(MarkerToken::Not),
                _ => {
                    // Support pytest 8+ parametrized marker matcher syntax `marker(arg=val)` by
                    // skipping balanced argument parentheses while keeping `marker` as the atom.
                    let mut j = i;
                    while j < len && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < len && bytes[j] == b'(' {
                        let after = skip_balanced_parens(bytes, j)?;
                        i = after;
                    }
                    out.push(MarkerToken::Ident(word.to_owned()));
                }
            }
            continue;
        }
        return None;
    }

    Some(out)
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn skip_balanced_parens(bytes: &[u8], open_idx: usize) -> Option<usize> {
    if bytes.get(open_idx) != Some(&b'(') {
        return None;
    }
    let mut depth = 0usize;
    let mut i = open_idx;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => {
                quote = Some(b);
            }
            b'(' => {
                depth += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

struct Parser<'a> {
    tokens: &'a [MarkerToken],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&MarkerToken> {
        self.tokens.get(self.pos)
    }

    fn parse_or(&mut self) -> Option<MarkerExpr> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(MarkerToken::Or)) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            lhs = MarkerExpr::Or(Box::new(lhs), Box::new(rhs));
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<MarkerExpr> {
        let mut lhs = self.parse_not()?;
        while matches!(self.peek(), Some(MarkerToken::And)) {
            self.pos += 1;
            let rhs = self.parse_not()?;
            lhs = MarkerExpr::And(Box::new(lhs), Box::new(rhs));
        }
        Some(lhs)
    }

    fn parse_not(&mut self) -> Option<MarkerExpr> {
        if matches!(self.peek(), Some(MarkerToken::Not)) {
            self.pos += 1;
            let inner = self.parse_not()?;
            return Some(MarkerExpr::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Option<MarkerExpr> {
        match self.peek()? {
            MarkerToken::LParen => {
                self.pos += 1;
                let inner = self.parse_or()?;
                if !matches!(self.peek(), Some(MarkerToken::RParen)) {
                    return None;
                }
                self.pos += 1;
                Some(inner)
            }
            MarkerToken::Ident(name) => {
                let name = name.clone();
                self.pos += 1;
                Some(MarkerExpr::Atom(name))
            }
            _ => None,
        }
    }
}

fn expr_to_positive_cnf(expr: &MarkerExpr) -> Vec<BTreeSet<String>> {
    match expr {
        MarkerExpr::Atom(m) => {
            let mut c = BTreeSet::new();
            c.insert(m.clone());
            vec![c]
        }
        // Conservative: negations never introduce a required positive marker clause.
        MarkerExpr::Not(_) => Vec::new(),
        MarkerExpr::And(lhs, rhs) => {
            let mut out = expr_to_positive_cnf(lhs);
            out.extend(expr_to_positive_cnf(rhs));
            minimize_clauses(out)
        }
        MarkerExpr::Or(lhs, rhs) => {
            let left = expr_to_positive_cnf(lhs);
            let right = expr_to_positive_cnf(rhs);
            if left.is_empty() || right.is_empty() {
                return Vec::new();
            }
            if left.len().saturating_mul(right.len()) > MAX_CNF_CLAUSES {
                return Vec::new();
            }
            let mut combined = Vec::with_capacity(left.len() * right.len());
            for a in &left {
                for b in &right {
                    let mut u = a.clone();
                    u.extend(b.iter().cloned());
                    combined.push(u);
                }
            }
            minimize_clauses(combined)
        }
    }
}

fn minimize_clauses(mut clauses: Vec<BTreeSet<String>>) -> Vec<BTreeSet<String>> {
    clauses.retain(|c| !c.is_empty());
    clauses.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    clauses.dedup();
    let mut kept: Vec<BTreeSet<String>> = Vec::with_capacity(clauses.len());
    for candidate in clauses {
        if kept.iter().any(|existing| existing.is_subset(&candidate)) {
            continue;
        }
        kept.push(candidate);
    }
    kept
}

/// Environment and runtime plugin context supplied by the runner when pre-filtering `-m <expr>`.
#[derive(Debug, Clone, Default)]
pub struct MarkerPrefilterEnv {
    /// Raw `PYTEST_PLUGINS` environment variable (comma-separated module names), if set.
    pub pytest_plugins_env: Option<String>,
    /// Raw `PYTEST_ADDOPTS` environment variable, if set.
    pub pytest_addopts_env: Option<String>,
    /// Additional markers discovered from autoloaded `pytest11` plugins in the worker environment.
    pub env_dynamic_markers: BTreeSet<String>,
    /// True when installed `pytest11` plugins cannot be safely inspected or contain unbounded
    /// dynamic marker mutation -> fail closed and bypass pre-filtering completely.
    pub env_plugins_fail_closed: bool,
}

#[derive(Default)]
struct MarkerConfigGuards {
    fail_closed_all: bool,
    extra_plugin_modules: BTreeSet<String>,
    disabled_plugins: BTreeSet<String>,
    dynamic_markers: BTreeSet<String>,
}

/// Extract plugin names disabled via `-p no:<name>` across pytest config `addopts`,
/// `PYTEST_ADDOPTS`, and CLI `extra_pytest_args`.
#[must_use]
pub fn disabled_pytest_plugins_from_config(
    tree: &dyn TreeSource,
    extra_pytest_args: &[String],
    pytest_addopts_env: Option<&str>,
) -> BTreeSet<String> {
    let mut guards = inspect_marker_config_guards(tree, extra_pytest_args);
    if let Some(addopts) = pytest_addopts_env {
        scan_pytest_arg_tokens(&split_shell_like(addopts), &mut guards);
    }
    guards.disabled_plugins
}

fn inspect_marker_config_guards(
    tree: &dyn TreeSource,
    extra_pytest_args: &[String],
) -> MarkerConfigGuards {
    let mut guards = MarkerConfigGuards::default();

    // Check `pyproject.toml` for local `pytest11` entry points, `asyncio_mode`, and `addopts`.
    if let Some(raw) = tree
        .get("pyproject.toml")
        .and_then(|b| std::str::from_utf8(b).ok())
        && let Ok(val) = toml::from_str::<toml::Value>(raw)
    {
        if pyproject_declares_pytest11(&val) {
            guards.fail_closed_all = true;
            return guards;
        }
        if let Some(ini) = val
            .get("tool")
            .and_then(|t| t.get("pytest"))
            .and_then(|p| p.get("ini_options"))
        {
            if let Some(mode) = ini.get("asyncio_mode").and_then(toml::Value::as_str)
                && mode.trim().eq_ignore_ascii_case("auto")
            {
                guards.dynamic_markers.insert("asyncio".to_owned());
            }
            if let Some(addopts) = ini.get("addopts") {
                if let Some(s) = addopts.as_str() {
                    scan_pytest_arg_tokens(&split_shell_like(s), &mut guards);
                } else if let Some(arr) = addopts.as_array() {
                    let toks: Vec<String> = arr
                        .iter()
                        .filter_map(toml::Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect();
                    scan_pytest_arg_tokens(&toks, &mut guards);
                }
            }
        }
    }

    // Check INI-style pytest config files (`pytest.ini`, `.pytest.ini`, `tox.ini`, `setup.cfg`).
    for ini_file in ["pytest.ini", ".pytest.ini", "tox.ini", "setup.cfg"] {
        if let Some(raw) = tree.get(ini_file).and_then(|b| std::str::from_utf8(b).ok()) {
            inspect_ini_marker_guards(ini_file, raw, &mut guards);
            if guards.fail_closed_all {
                return guards;
            }
        }
    }

    scan_pytest_arg_tokens(extra_pytest_args, &mut guards);
    guards
}

fn pyproject_declares_pytest11(val: &toml::Value) -> bool {
    if val
        .get("project")
        .and_then(|p| p.get("entry-points"))
        .and_then(|ep| ep.get("pytest11"))
        .is_some()
    {
        return true;
    }
    if val
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.get("plugins"))
        .and_then(|ep| ep.get("pytest11"))
        .is_some()
    {
        return true;
    }
    false
}

fn inspect_ini_marker_guards(filename: &str, raw: &str, guards: &mut MarkerConfigGuards) {
    let mut section = String::new();
    let mut current_key = String::new();
    let mut addopts_buf = String::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            current_key.clear();
            continue;
        }
        let is_continuation = line.starts_with(' ') || line.starts_with('\t');
        if filename == "setup.cfg" && section == "options.entry_points" {
            if let Some((k, _)) = trimmed.split_once('=')
                && k.trim().eq_ignore_ascii_case("pytest11")
            {
                guards.fail_closed_all = true;
                return;
            }
            if trimmed.eq_ignore_ascii_case("pytest11") || trimmed.starts_with("pytest11 ") {
                guards.fail_closed_all = true;
                return;
            }
        }
        let in_pytest_section = matches!(section.as_str(), "pytest" | "tool:pytest");
        if !in_pytest_section {
            continue;
        }
        if is_continuation && current_key == "addopts" {
            addopts_buf.push(' ');
            addopts_buf.push_str(trimmed);
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=').or_else(|| trimmed.split_once(':')) {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            current_key = key.clone();
            if key == "asyncio_mode" && val.eq_ignore_ascii_case("auto") {
                guards.dynamic_markers.insert("asyncio".to_owned());
            } else if key == "addopts" {
                addopts_buf.push(' ');
                addopts_buf.push_str(val);
            }
        }
    }

    if !addopts_buf.trim().is_empty() {
        scan_pytest_arg_tokens(&split_shell_like(&addopts_buf), guards);
    }
}

fn scan_pytest_arg_tokens(tokens: &[String], guards: &mut MarkerConfigGuards) {
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].trim();
        if tok == "-p" {
            if let Some(next) = tokens.get(i + 1) {
                record_plugin_flag_value(next, guards);
                i += 2;
                continue;
            }
            guards.fail_closed_all = true;
            return;
        }
        if let Some(rest) = tok.strip_prefix("-p")
            && !rest.is_empty()
            && !rest.starts_with('-')
        {
            record_plugin_flag_value(rest, guards);
            i += 1;
            continue;
        }
        if tok == "-o" || tok == "--override-ini" {
            if let Some(next) = tokens.get(i + 1) {
                record_override_ini_value(next, guards);
                i += 2;
                continue;
            }
        } else if let Some(rest) = tok
            .strip_prefix("-o")
            .filter(|r| !r.is_empty() && !r.starts_with('-'))
            .or_else(|| tok.strip_prefix("--override-ini="))
        {
            record_override_ini_value(rest, guards);
        } else if tok == "--doctest-modules" || tok.starts_with("--doctest-glob") {
            guards.fail_closed_all = true;
            return;
        }
        i += 1;
    }
}

fn record_plugin_flag_value(val: &str, guards: &mut MarkerConfigGuards) {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Some(disabled) = trimmed.strip_prefix("no:") {
        let name = disabled.trim();
        if !name.is_empty() {
            guards.disabled_plugins.insert(name.to_owned());
        }
        return;
    }
    guards.extra_plugin_modules.insert(trimmed.to_owned());
}

fn record_override_ini_value(val: &str, guards: &mut MarkerConfigGuards) {
    if let Some((k, v)) = val.split_once('=')
        && k.trim().eq_ignore_ascii_case("asyncio_mode")
        && v.trim().eq_ignore_ascii_case("auto")
    {
        guards.dynamic_markers.insert("asyncio".to_owned());
    }
}

fn split_shell_like(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == '\\'
                && q == '"'
                && let Some(&next) = chars.peek()
            {
                cur.push(next);
                chars.next();
                continue;
            }
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn edge_is_only_repo_asset(detail: &EdgeDetail) -> bool {
    !detail.kinds.is_empty()
        && detail
            .kinds
            .iter()
            .all(|k| matches!(k, EdgeKind::RepoAssetLiteral | EdgeKind::RepoAssetDirPrefix))
}

fn edge_is_only_implicit_context(detail: &EdgeDetail) -> bool {
    !detail.kinds.is_empty()
        && detail.kinds.iter().all(|k| {
            matches!(
                k,
                EdgeKind::ConftestFile
                    | EdgeKind::FixtureDep
                    | EdgeKind::DjangoSettings
                    | EdgeKind::DjangoDbModels
                    | EdgeKind::DjangoDbMigrations
                    | EdgeKind::DjangoAdmin
                    | EdgeKind::DjangoUrlsTemplates
                    | EdgeKind::DjangoManagementCommand
                    | EdgeKind::DynamicTraceAsset
            )
        })
}

fn is_known_non_marker_external_carrier(module: &str, symbol: Option<&str>) -> bool {
    let _ = symbol;
    module == "django"
        || module.starts_with("django.")
        || module == "ray"
        || module.starts_with("ray.")
        || module == "typing_extensions"
        || module == "ctypes"
        || module.starts_with("ctypes.")
}

impl DependencyGraph {
    /// Fail-closed static pre-filter for positive pytest `-m <expr>` expressions.
    ///
    /// Returns `Some(kept_files)` when pre-filtering is proven safe for at least one positive
    /// required marker clause in `marker_expr`, or `None` when pre-filtering does not apply or
    /// must fail closed (e.g. negative-only expression, parse error, dynamic `add_marker`,
    /// local `pytest11` plugin, or unresolved external `-p` / `pytest_plugins` module).
    #[must_use]
    pub fn prefilter_files_for_marker_expr(
        &self,
        tree: &dyn TreeSource,
        candidate_files: &[String],
        marker_expr: &str,
        extra_pytest_args: &[String],
    ) -> Option<BTreeSet<String>> {
        self.prefilter_files_for_marker_expr_with_env(
            tree,
            candidate_files,
            marker_expr,
            extra_pytest_args,
            &MarkerPrefilterEnv::default(),
        )
    }

    /// Fail-closed static pre-filter for positive pytest `-m <expr>` expressions incorporating
    /// worker environment plugin context (`PYTEST_PLUGINS`, `PYTEST_ADDOPTS`, and installed
    /// `pytest11` entry points).
    #[must_use]
    pub fn prefilter_files_for_marker_expr_with_env(
        &self,
        tree: &dyn TreeSource,
        candidate_files: &[String],
        marker_expr: &str,
        extra_pytest_args: &[String],
        env: &MarkerPrefilterEnv,
    ) -> Option<BTreeSet<String>> {
        if env.env_plugins_fail_closed {
            return None;
        }
        let mut clauses = parse_required_positive_marker_clauses(marker_expr)?;
        if clauses.is_empty() {
            return None;
        }

        let mut guards = inspect_marker_config_guards(tree, extra_pytest_args);
        if let Some(ref addopts_env) = env.pytest_addopts_env {
            scan_pytest_arg_tokens(&split_shell_like(addopts_env), &mut guards);
        }
        if let Some(ref plugs_env) = env.pytest_plugins_env {
            for entry in plugs_env.split(',') {
                let mod_name = entry.trim();
                if !mod_name.is_empty() {
                    guards.extra_plugin_modules.insert(mod_name.to_owned());
                }
            }
        }
        if guards.fail_closed_all {
            return None;
        }

        let mut globally_dynamic_markers = guards.dynamic_markers;
        globally_dynamic_markers.extend(env.env_dynamic_markers.iter().cloned());

        // Collect all hook/plugin root modules: `conftest.py` files, `pytest_plugins` targets,
        // and any in-repo `-p <module>` plugins. Any unresolved external `-p` plugin fails closed.
        let mut hook_roots: BTreeSet<String> = BTreeSet::new();
        for path in self.py_files.keys() {
            if path == "conftest.py" || path.ends_with("/conftest.py") {
                hook_roots.insert(path.clone());
            }
        }
        for neighbors in self.forward_deps.values() {
            for (target, detail) in neighbors {
                if detail.kinds.contains(&EdgeKind::ConftestPlugin) {
                    hook_roots.insert(target.clone());
                }
            }
        }
        for plug_mod in &guards.extra_plugin_modules {
            let resolved = self.module_to_path.get(plug_mod)?;
            hook_roots.insert(resolved.clone());
        }
        // Fail closed if any candidate test file declares an unresolved external `pytest_plugins`
        // module, since pytest loads module-level `pytest_plugins` into the session globally.
        for raw_candidate in candidate_files {
            let norm = normalize_rel_path(raw_candidate);
            if let Some(parsed) = self.py_files.get(&norm)
                && parsed
                    .pytest_plugins
                    .iter()
                    .any(|plug| !self.module_to_path.contains_key(plug))
            {
                return None;
            }
        }

        // Traverse all hook/plugin files and their real imports (excluding non-exec asset literals).
        let mut hook_visited: BTreeSet<String> = BTreeSet::new();
        let mut hook_queue: VecDeque<String> = VecDeque::new();
        for root in hook_roots {
            if hook_visited.insert(root.clone()) {
                hook_queue.push_back(root);
            }
        }

        while let Some(curr) = hook_queue.pop_front() {
            let parsed = self.py_files.get(&curr)?;
            if parsed.parse_fallback || parsed.uses_dynamic_markers {
                return None;
            }
            for plug in &parsed.pytest_plugins {
                if !self.module_to_path.contains_key(plug) {
                    return None;
                }
            }
            if parsed
                .imported_pytest_hook_modules
                .iter()
                .any(|m| !self.module_to_path.contains_key(m))
                || parsed
                    .wildcard_import_modules
                    .iter()
                    .any(|m| !self.module_to_path.contains_key(m))
            {
                return None;
            }
            globally_dynamic_markers.extend(parsed.dynamic_added_markers.iter().cloned());
            globally_dynamic_markers.extend(parsed.static_markers.iter().cloned());

            let curr_can_exec = parsed.uses_dynamic_file_exec;
            if let Some(neighbors) = self.forward_deps.get(&curr) {
                for (next, detail) in neighbors {
                    if edge_is_only_implicit_context(detail) {
                        continue;
                    }
                    if edge_is_only_repo_asset(detail) && !curr_can_exec {
                        continue;
                    }
                    if self.py_files.contains_key(next) && hook_visited.insert(next.clone()) {
                        hook_queue.push_back(next.clone());
                    }
                }
            }
        }

        // Drop any clause containing a marker that a hook/plugin/fixture could attach dynamically.
        clauses.retain(|clause| clause.is_disjoint(&globally_dynamic_markers));
        if clauses.is_empty() {
            return None;
        }

        let mut kept: BTreeSet<String> = BTreeSet::new();
        for raw_candidate in candidate_files {
            let candidate = normalize_rel_path(raw_candidate);
            let mut visited: BTreeSet<String> = BTreeSet::new();
            let mut queue: VecDeque<String> = VecDeque::new();
            visited.insert(candidate.clone());
            queue.push_back(candidate.clone());

            let mut available_markers: BTreeSet<String> = BTreeSet::new();
            let mut must_keep = false;

            while let Some(curr) = queue.pop_front() {
                let Some(parsed) = self.py_files.get(&curr) else {
                    must_keep = true;
                    break;
                };
                if parsed.parse_fallback || parsed.uses_dynamic_markers {
                    must_keep = true;
                    break;
                }
                if parsed
                    .pytest_plugins
                    .iter()
                    .any(|plug| !self.module_to_path.contains_key(plug))
                {
                    must_keep = true;
                    break;
                }
                available_markers.extend(parsed.static_markers.iter().cloned());

                let curr_can_exec = parsed.uses_dynamic_file_exec;
                if let Some(neighbors) = self.forward_deps.get(&curr) {
                    for (next, detail) in neighbors {
                        if edge_is_only_implicit_context(detail) {
                            continue;
                        }
                        if edge_is_only_repo_asset(detail) && !curr_can_exec {
                            continue;
                        }
                        if self.py_files.contains_key(next) && visited.insert(next.clone()) {
                            queue.push_back(next.clone());
                        }
                    }
                }
            }

            // Carrier BFS: inspect imports specifically used as test decorators, test-class bases,
            // or `pytestmark` expressions (and transitively through in-repo helper modules used as
            // decorators/bases). If any carrier originates from an unresolved external package
            // outside known non-marker frameworks, conservatively retain `candidate`!
            if !must_keep {
                let mut carrier_visited: BTreeSet<String> = BTreeSet::new();
                let mut carrier_queue: VecDeque<(String, bool)> = VecDeque::new();
                carrier_visited.insert(candidate.clone());
                carrier_queue.push_back((candidate.clone(), true));

                while let Some((curr, is_root)) = carrier_queue.pop_front() {
                    let Some(parsed) = self.py_files.get(&curr) else {
                        must_keep = true;
                        break;
                    };
                    if parsed
                        .wildcard_import_modules
                        .iter()
                        .any(|m| !self.module_to_path.contains_key(m))
                    {
                        must_keep = true;
                        break;
                    }
                    let refs = if is_root {
                        &parsed.test_carrier_refs
                    } else {
                        &parsed.marker_carrier_external_refs
                    };
                    for (mod_name, sym_opt) in refs {
                        let resolved_target = sym_opt
                            .as_ref()
                            .and_then(|s| self.module_to_path.get(&format!("{mod_name}.{s}")))
                            .or_else(|| self.module_to_path.get(mod_name));
                        if let Some(target_path) = resolved_target {
                            if carrier_visited.insert(target_path.clone()) {
                                carrier_queue.push_back((target_path.clone(), false));
                            }
                        } else if !is_known_non_marker_external_carrier(
                            mod_name,
                            sym_opt.as_deref(),
                        ) {
                            must_keep = true;
                            break;
                        }
                    }
                    if must_keep {
                        break;
                    }
                }
            }

            if must_keep || clauses.iter().all(|c| !c.is_disjoint(&available_markers)) {
                kept.insert(candidate);
            }
        }

        Some(kept)
    }
}
