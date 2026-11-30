//! Pure-Rust pytest `-m <expr>` boolean parser and fail-closed static marker pre-filter.
//!
//! Computes sound positive Conjunctive Normal Form (CNF) clauses from a pytest `-m` marker
//! expression (every test item matching `-m <expr>` is mathematically guaranteed to carry at
//! least one marker from each clause) and retains every test file that could possibly provide
//! those markers directly, through transitive imports, through `conftest.py` / plugin hooks,
//! or through dynamic marker construction.

use std::collections::{BTreeSet, VecDeque};

use crate::graph::{DependencyGraph, EdgeDetail, EdgeKind, SymbolFilter};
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
        // Pytest's `_pytest.mark.expression.Scanner` only treats space and tab as whitespace;
        // other ASCII whitespace (e.g. `\n`, `\r`) raises `SyntaxError` and must fail closed.
        if is_pytest_expr_space(b) {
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
                    // Support pytest 8+ parametrized marker matcher syntax `marker(k=v, ...)`
                    // ONLY when arguments strictly match `_pytest.mark.expression`'s grammar;
                    // any malformed call fails closed so pytest surfaces its `UsageError`.
                    let mut j = i;
                    while j < len && is_pytest_expr_space(bytes[j]) {
                        j += 1;
                    }
                    if j < len && bytes[j] == b'(' {
                        let after = validate_marker_kwargs(input, j)?;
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

fn is_pytest_expr_space(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_pytest_scanner_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b':' | b'+' | b'-' | b'.' | b'[' | b']' | b'\\' | b'/'
        )
}

fn is_python_keyword(word: &str) -> bool {
    matches!(
        word,
        "False"
            | "None"
            | "True"
            | "and"
            | "as"
            | "assert"
            | "async"
            | "await"
            | "break"
            | "class"
            | "continue"
            | "def"
            | "del"
            | "elif"
            | "else"
            | "except"
            | "finally"
            | "for"
            | "from"
            | "global"
            | "if"
            | "import"
            | "in"
            | "is"
            | "lambda"
            | "nonlocal"
            | "not"
            | "or"
            | "pass"
            | "raise"
            | "return"
            | "try"
            | "while"
            | "with"
            | "yield"
    )
}

/// Strictly validate pytest 8+ `marker(name=value, ...)` kwargs against `_pytest.mark.expression`:
/// - At least one `name = value` pair (empty `()` is rejected).
/// - `name` must be an ASCII Python identifier, not a Python keyword, and unique within the call.
/// - `value` must be an unescaped `'...'`/`"..."` string (no `\`), an integer `(-)?[0-9]+`,
///   or `True` / `False` / `None`.
/// - No trailing comma; whitespace restricted to space/tab.
fn validate_marker_kwargs(input: &str, open_idx: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    if bytes.get(open_idx) != Some(&b'(') {
        return None;
    }
    let mut i = open_idx + 1;
    let mut seen_keys: BTreeSet<&str> = BTreeSet::new();

    loop {
        while i < len && is_pytest_expr_space(bytes[i]) {
            i += 1;
        }
        if i >= len || !is_ident_start(bytes[i]) {
            return None;
        }
        let key_start = i;
        i += 1;
        while i < len && is_ident_continue(bytes[i]) {
            i += 1;
        }
        let key = &input[key_start..i];
        if is_python_keyword(key) || !seen_keys.insert(key) {
            return None;
        }

        while i < len && is_pytest_expr_space(bytes[i]) {
            i += 1;
        }
        if bytes.get(i) != Some(&b'=') {
            return None;
        }
        i += 1;

        while i < len && is_pytest_expr_space(bytes[i]) {
            i += 1;
        }
        if i >= len {
            return None;
        }
        let b = bytes[i];
        if b == b'\'' || b == b'"' {
            let quote = b;
            i += 1;
            let mut closed = false;
            while i < len {
                let c = bytes[i];
                // `_pytest.mark.expression.Scanner` forbids backslash escaping in string literals.
                if c == b'\\' {
                    return None;
                }
                i += 1;
                if c == quote {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return None;
            }
        } else {
            let val_start = i;
            while i < len && is_pytest_scanner_ident_byte(bytes[i]) {
                i += 1;
            }
            let val = &input[val_start..i];
            if val.is_empty() {
                return None;
            }
            let is_int = val.bytes().all(|c| c.is_ascii_digit())
                || (val.starts_with('-')
                    && val.len() > 1
                    && val[1..].bytes().all(|c| c.is_ascii_digit()));
            let is_builtin = matches!(val, "True" | "False" | "None");
            if !is_int && !is_builtin {
                return None;
            }
        }

        while i < len && is_pytest_expr_space(bytes[i]) {
            i += 1;
        }
        match bytes.get(i) {
            Some(&b',') => {
                i += 1;
            }
            Some(&b')') => {
                return Some(i + 1);
            }
            _ => return None,
        }
    }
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

/// Extract plugin names effectively disabled via CLI `-p no:<name>` tokens in
/// `extra_pytest_args`, honoring pytest's `foo` <-> `pytest_foo` alias normalization and
/// later `-p <name>` re-enables.
///
/// Intentionally ignores ambient `PYTEST_ADDOPTS` (stripped by `WorkerSandbox`) and
/// config-file `addopts` (overridden by `pyrn_worker.py`'s `-o addopts=`).
#[must_use]
pub fn disabled_pytest_plugins_from_args(extra_pytest_args: &[String]) -> BTreeSet<String> {
    let mut guards = MarkerConfigGuards::default();
    scan_pytest_arg_tokens(extra_pytest_args, &mut guards);
    guards.disabled_plugins
}

fn inspect_marker_config_guards(
    tree: &dyn TreeSource,
    extra_pytest_args: &[String],
) -> MarkerConfigGuards {
    let mut guards = MarkerConfigGuards::default();

    // Pytest 9+ supports native `pytest.toml` / `.pytest.toml` configuration files; fail closed
    // whenever present so custom collection patterns or plugins declared there are never bypassed.
    if tree.paths().iter().any(|p| {
        p == "pytest.toml"
            || p == ".pytest.toml"
            || p.ends_with("/pytest.toml")
            || p.ends_with("/.pytest.toml")
    }) {
        guards.fail_closed_all = true;
        return guards;
    }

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
            if has_nonstandard_test_pattern(ini.get("python_functions"), &["test_"])
                || has_nonstandard_test_pattern(ini.get("python_classes"), &["Test"])
            {
                guards.fail_closed_all = true;
                return guards;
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

fn has_nonstandard_test_pattern(val: Option<&toml::Value>, allowed_prefixes: &[&str]) -> bool {
    let Some(v) = val else {
        return false;
    };
    let check_pat = |pat: &str| {
        let p = pat.trim();
        !p.is_empty() && !allowed_prefixes.iter().any(|pref| p.starts_with(pref))
    };
    if let Some(s) = v.as_str() {
        return s.split_whitespace().any(check_pat);
    }
    if let Some(arr) = v.as_array() {
        return arr
            .iter()
            .filter_map(toml::Value::as_str)
            .any(|s| s.split_whitespace().any(check_pat));
    }
    true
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
    let mut current_val = String::new();
    let mut addopts_buf = String::new();

    let flush_entry =
        |key: &str, val: &str, addopts_buf: &mut String, guards: &mut MarkerConfigGuards| {
            if key.is_empty() {
                return;
            }
            if key == "asyncio_mode" && val.trim().eq_ignore_ascii_case("auto") {
                guards.dynamic_markers.insert("asyncio".to_owned());
            } else if key == "addopts" {
                addopts_buf.push(' ');
                addopts_buf.push_str(val);
            } else if (key == "python_functions"
                && !val.split_whitespace().all(|p| p.starts_with("test_")))
                || (key == "python_classes"
                    && !val.split_whitespace().all(|p| p.starts_with("Test")))
            {
                guards.fail_closed_all = true;
            }
        };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            flush_entry(&current_key, &current_val, &mut addopts_buf, guards);
            if guards.fail_closed_all {
                return;
            }
            section = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            current_key.clear();
            current_val.clear();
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
        if is_continuation && !current_key.is_empty() {
            current_val.push(' ');
            current_val.push_str(trimmed);
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=').or_else(|| trimmed.split_once(':')) {
            flush_entry(&current_key, &current_val, &mut addopts_buf, guards);
            if guards.fail_closed_all {
                return;
            }
            current_key = k.trim().to_ascii_lowercase();
            current_val.clear();
            current_val.push_str(v.trim());
        }
    }

    flush_entry(&current_key, &current_val, &mut addopts_buf, guards);
    if guards.fail_closed_all {
        return;
    }

    if !addopts_buf.trim().is_empty() {
        scan_pytest_arg_tokens(&split_shell_like(&addopts_buf), guards);
    }
}

fn scan_pytest_arg_tokens(tokens: &[String], guards: &mut MarkerConfigGuards) {
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].trim();
        if tok == "--" {
            break;
        }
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
        } else if tok == "--doctest-modules"
            || tok.starts_with("--doctest-glob")
            || tok == "-c"
            || (tok.starts_with("-c") && tok.len() > 2 && !tok.starts_with("--"))
            || tok == "--config-file"
            || tok.starts_with("--config-file=")
            || tok == "--rootdir"
            || tok.starts_with("--rootdir=")
            || tok == "--confcutdir"
            || tok.starts_with("--confcutdir=")
        {
            guards.fail_closed_all = true;
            return;
        }
        i += 1;
    }
}

fn plugin_name_variants(name: &str) -> Vec<String> {
    let mut out = vec![name.to_owned()];
    if let Some(stripped) = name.strip_prefix("pytest_")
        && !stripped.is_empty()
    {
        out.push(stripped.to_owned());
    } else if !name.contains('.') {
        out.push(format!("pytest_{name}"));
    }
    out
}

fn record_plugin_flag_value(val: &str, guards: &mut MarkerConfigGuards) {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Some(disabled) = trimmed.strip_prefix("no:") {
        let name = disabled.trim();
        if !name.is_empty() {
            for variant in plugin_name_variants(name) {
                guards.disabled_plugins.insert(variant);
            }
        }
        return;
    }
    for variant in plugin_name_variants(trimmed) {
        guards.disabled_plugins.remove(&variant);
    }
    guards.extra_plugin_modules.insert(trimmed.to_owned());
}

fn record_override_ini_value(val: &str, guards: &mut MarkerConfigGuards) {
    if let Some((k, v)) = val.split_once('=') {
        let key = k.trim();
        let value = v.trim();
        if key.eq_ignore_ascii_case("asyncio_mode") && value.eq_ignore_ascii_case("auto") {
            guards.dynamic_markers.insert("asyncio".to_owned());
        } else if (key.eq_ignore_ascii_case("python_functions")
            && !value.split_whitespace().all(|p| p.starts_with("test_")))
            || (key.eq_ignore_ascii_case("python_classes")
                && !value.split_whitespace().all(|p| p.starts_with("Test")))
            || key.eq_ignore_ascii_case("python_files")
        {
            guards.fail_closed_all = true;
        } else if key.eq_ignore_ascii_case("addopts") && !value.is_empty() {
            // Conservatively scan overridden `addopts` for newly enabled plugins/doctests,
            // without letting `-o addopts=-p no:...` suppress plugin inspection.
            let mut sub_guards = MarkerConfigGuards::default();
            scan_pytest_arg_tokens(&split_shell_like(value), &mut sub_guards);
            guards.fail_closed_all |= sub_guards.fail_closed_all;
            guards
                .extra_plugin_modules
                .extend(sub_guards.extra_plugin_modules);
            guards.dynamic_markers.extend(sub_guards.dynamic_markers);
        }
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

/// Python standard library top-level module names that never attach pytest markers.
const STDLIB_NON_MARKER_ROOTS: &[&str] = &[
    "__future__",
    "abc",
    "aifc",
    "argparse",
    "array",
    "ast",
    "asyncio",
    "atexit",
    "audioop",
    "base64",
    "bdb",
    "binascii",
    "bisect",
    "bz2",
    "cProfile",
    "calendar",
    "chunk",
    "cmath",
    "cmd",
    "code",
    "codecs",
    "codeop",
    "collections",
    "colorsys",
    "compileall",
    "concurrent",
    "configparser",
    "contextlib",
    "contextvars",
    "copy",
    "crypt",
    "csv",
    "ctypes",
    "curses",
    "dataclasses",
    "datetime",
    "dbm",
    "decimal",
    "difflib",
    "dis",
    "doctest",
    "email",
    "encodings",
    "ensurepip",
    "enum",
    "errno",
    "faulthandler",
    "fcntl",
    "filecmp",
    "fileinput",
    "fnmatch",
    "fractions",
    "ftplib",
    "functools",
    "gc",
    "getopt",
    "getpass",
    "gettext",
    "glob",
    "graphlib",
    "grp",
    "gzip",
    "hashlib",
    "heapq",
    "hmac",
    "html",
    "http",
    "imaplib",
    "imghdr",
    "inspect",
    "io",
    "ipaddress",
    "itertools",
    "json",
    "keyword",
    "linecache",
    "locale",
    "logging",
    "lzma",
    "mailbox",
    "math",
    "mimetypes",
    "mmap",
    "modulefinder",
    "msvcrt",
    "multiprocessing",
    "netrc",
    "nis",
    "nt",
    "numbers",
    "operator",
    "optparse",
    "os",
    "ossaudiodev",
    "pathlib",
    "pdb",
    "pickle",
    "pipes",
    "platform",
    "plistlib",
    "poplib",
    "posix",
    "pprint",
    "profile",
    "pstats",
    "pty",
    "pwd",
    "py_compile",
    "queue",
    "quopri",
    "random",
    "re",
    "readline",
    "reprlib",
    "resource",
    "rlcompleter",
    "sched",
    "secrets",
    "select",
    "selectors",
    "shelve",
    "shlex",
    "shutil",
    "signal",
    "site",
    "smtplib",
    "sndhdr",
    "socket",
    "socketserver",
    "spwd",
    "sqlite3",
    "ssl",
    "stat",
    "statistics",
    "string",
    "stringprep",
    "struct",
    "subprocess",
    "sunau",
    "symtable",
    "sys",
    "sysconfig",
    "syslog",
    "tarfile",
    "telnetlib",
    "tempfile",
    "termios",
    "textwrap",
    "threading",
    "time",
    "timeit",
    "token",
    "tokenize",
    "tomllib",
    "trace",
    "traceback",
    "tracemalloc",
    "tty",
    "types",
    "typing",
    "unicodedata",
    "unittest",
    "urllib",
    "uu",
    "uuid",
    "venv",
    "warnings",
    "wave",
    "weakref",
    "webbrowser",
    "winreg",
    "wsgiref",
    "xml",
    "xmlrpc",
    "zipfile",
    "zipimport",
    "zlib",
    "zoneinfo",
];

/// Return `true` when `module` belongs to Python's standard library or a known non-marker
/// framework (`django`, `ray`, `typing_extensions`) that never attaches pytest markers.
#[must_use]
pub fn is_known_non_marker_external_carrier(module: &str, symbol: Option<&str>) -> bool {
    if module.starts_with('.') {
        return false;
    }
    if module == "django.utils.module_loading" || symbol == Some("import_string") {
        return false;
    }
    let root = module.split('.').next().unwrap_or(module);
    matches!(root, "django" | "ray" | "typing_extensions")
        || STDLIB_NON_MARKER_ROOTS.binary_search(&root).is_ok()
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum HookVisitMode {
    /// `conftest.py`, `pytest_plugins` target, or `-p <module>` plugin root:
    /// inspect `hook_external_refs` and follow only edges reachable from module preamble
    /// or `hook_active_symbols` (skipping runtime-only fixture lazy imports).
    RootHook,
    /// In-repo helper module reached from a hook/plugin: inspect `all_external_imports`
    /// and follow all non-implicit, non-asset edges.
    HookHelper,
    /// Ancestor `__init__.py` visited only for its module preamble (`PackageInit` edge).
    PreambleOnly,
}

impl DependencyGraph {
    /// Resolve an absolute or leading-dot relative `(module_name, optional_symbol)` import
    /// reference from `curr_path` to `(target_file_path, remaining_symbol_inside_target)` when
    /// present in-repo. When `sym_opt` itself resolves to a submodule file, `remaining_symbol`
    /// is `None` (whole submodule).
    fn resolve_carrier_ref(
        &self,
        curr_path: &str,
        mod_name: &str,
        sym_opt: Option<&str>,
    ) -> Option<(String, Option<String>)> {
        if mod_name.starts_with('.') {
            let level = mod_name.bytes().take_while(|&b| b == b'.').count();
            let remainder = &mod_name[level..];
            let mut base_parts: Vec<&str> = curr_path.split('/').collect();
            // Drop current file name (`mod.py` or `__init__.py`) to get current package dir.
            base_parts.pop()?;
            for _ in 1..level {
                base_parts.pop()?;
            }
            if !remainder.is_empty() {
                base_parts.extend(remainder.split('.'));
            }
            let try_path = |parts: &[&str]| -> Option<String> {
                if parts.is_empty() {
                    return None;
                }
                let joined = parts.join("/");
                let py = format!("{joined}.py");
                if self.py_files.contains_key(&py) {
                    return Some(py);
                }
                let init = format!("{joined}/__init__.py");
                if self.py_files.contains_key(&init) {
                    return Some(init);
                }
                None
            };
            if let Some(sym) = sym_opt {
                let mut with_sym = base_parts.clone();
                with_sym.push(sym);
                if let Some(found) = try_path(&with_sym) {
                    return Some((found, None));
                }
            }
            return try_path(&base_parts).map(|p| (p, sym_opt.map(ToOwned::to_owned)));
        }
        if let Some(sym) = sym_opt
            && let Some(sub_path) = self.module_to_path.get(&format!("{mod_name}.{sym}"))
        {
            return Some((sub_path.clone(), None));
        }
        self.module_to_path
            .get(mod_name)
            .map(|p| (p.clone(), sym_opt.map(ToOwned::to_owned)))
    }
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
        // Fail closed if any nested pytest configuration file exists in `tests/` or any
        // ancestor directory of a candidate test file (pytest workers seed `_prepareconfig`
        // from `find_conftest_seed_dir`, which can select a nested INI/TOML config).
        let mut nested_dirs: BTreeSet<String> = BTreeSet::new();
        nested_dirs.insert("tests".to_owned());
        for raw_candidate in candidate_files {
            let norm = normalize_rel_path(raw_candidate);
            let mut cur = norm.as_str();
            while let Some((dir, _)) = cur.rsplit_once('/') {
                if !nested_dirs.insert(dir.to_owned()) {
                    break;
                }
                cur = dir;
            }
        }
        for dir in &nested_dirs {
            for cfg in [
                "pyproject.toml",
                "pytest.toml",
                ".pytest.toml",
                "pytest.ini",
                ".pytest.ini",
                "tox.ini",
                "setup.cfg",
            ] {
                if tree.contains(&format!("{dir}/{cfg}")) {
                    return None;
                }
            }
        }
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
        // Fail closed globally if any candidate test file (or any module reached through
        // wildcard imports `from mod import *`) has a parse fallback, dynamically
        // computes/mutates `pytest_plugins`, declares an unresolved external `pytest_plugins`
        // module, or performs an unresolved wildcard import that could export `pytest_plugins`,
        // since pytest loads module-level `pytest_plugins` into the session globally (affecting
        // all other test files too). Also seed any statically resolved in-repo `pytest_plugins`
        // declared by candidate test files (or their wildcard imports) into `hook_roots`.
        let mut wc_visited: BTreeSet<String> = BTreeSet::new();
        let mut wc_queue: VecDeque<String> = VecDeque::new();
        for raw_candidate in candidate_files {
            let norm = normalize_rel_path(raw_candidate);
            if wc_visited.insert(norm.clone()) {
                wc_queue.push_back(norm);
            }
        }
        while let Some(curr) = wc_queue.pop_front() {
            let Some(parsed) = self.py_files.get(&curr) else {
                continue;
            };
            if parsed.parse_fallback || parsed.has_dynamic_pytest_plugins {
                return None;
            }
            for plug in &parsed.pytest_plugins {
                let resolved = self.module_to_path.get(plug)?;
                hook_roots.insert(resolved.clone());
            }
            for wc_mod in &parsed.wildcard_import_modules {
                let resolved = self.module_to_path.get(wc_mod)?;
                if wc_visited.insert(resolved.clone()) {
                    wc_queue.push_back(resolved.clone());
                }
            }
            if parsed.has_relative_wildcard {
                for imp in &parsed.imports {
                    if imp.is_wildcard && imp.level > 0 {
                        let prefix = ".".repeat(imp.level);
                        let rel_mod = match imp.module.as_deref() {
                            Some(m) => format!("{prefix}{m}"),
                            None => prefix,
                        };
                        let (resolved, _) = self.resolve_carrier_ref(&curr, &rel_mod, None)?;
                        if wc_visited.insert(resolved.clone()) {
                            wc_queue.push_back(resolved);
                        }
                    }
                }
            }
        }

        // Traverse all hook/plugin files and their real imports (excluding non-exec asset literals,
        // lazy `__getattr__` targets behind `PreambleOnly` `PackageInit` edges, and runtime-only
        // fixture body lazy imports inside root hook/conftest files).
        let mut hook_visited: BTreeSet<(String, HookVisitMode)> = BTreeSet::new();
        let mut hook_queue: VecDeque<(String, HookVisitMode)> = VecDeque::new();
        for root in &hook_roots {
            if hook_visited.insert((root.clone(), HookVisitMode::RootHook)) {
                hook_queue.push_back((root.clone(), HookVisitMode::RootHook));
            }
        }

        while let Some((curr, mode)) = hook_queue.pop_front() {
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
            // Fail closed if a hook/plugin module (or an in-repo helper reachable from hooks)
            // delegates to an unresolved external package outside known non-marker frameworks.
            let external_refs = match mode {
                HookVisitMode::RootHook | HookVisitMode::PreambleOnly => &parsed.hook_external_refs,
                HookVisitMode::HookHelper => &parsed.all_external_imports,
            };
            for (m, sym) in external_refs {
                if let Some((target_path, _)) = self.resolve_carrier_ref(&curr, m, sym.as_deref()) {
                    let next_mode = if hook_roots.contains(&target_path) {
                        HookVisitMode::RootHook
                    } else {
                        HookVisitMode::HookHelper
                    };
                    if hook_visited.insert((target_path.clone(), next_mode)) {
                        hook_queue.push_back((target_path, next_mode));
                    }
                } else if !is_known_non_marker_external_carrier(m, sym.as_deref()) {
                    return None;
                }
            }
            globally_dynamic_markers.extend(parsed.dynamic_added_markers.iter().cloned());
            globally_dynamic_markers.extend(parsed.static_markers.iter().cloned());

            let curr_can_exec = parsed.uses_dynamic_file_exec;
            let active_caller_syms: Option<BTreeSet<String>> = match mode {
                HookVisitMode::RootHook => Some(parsed.hook_active_symbols.clone()),
                HookVisitMode::HookHelper => None,
                HookVisitMode::PreambleOnly => {
                    let seeds: BTreeSet<String> = parsed
                        .preamble_referenced_names
                        .iter()
                        .filter(|pref| parsed.symbols.contains_key(*pref))
                        .cloned()
                        .collect();
                    Some(parsed.intra_symbol_deps(&seeds))
                }
            };
            if let Some(neighbors) = self.forward_deps.get(&curr) {
                for (next, detail) in neighbors {
                    if edge_is_only_implicit_context(detail) {
                        continue;
                    }
                    if edge_is_only_repo_asset(detail) && !curr_can_exec {
                        continue;
                    }
                    if let (Some(active), Some(caller_syms)) =
                        (&active_caller_syms, &detail.caller_symbols)
                        && !caller_syms.is_empty()
                        && caller_syms.is_disjoint(active)
                    {
                        continue;
                    }
                    let next_mode = if detail.symbols == SymbolFilter::PreambleOnly
                        && detail.kinds.len() == 1
                        && detail.kinds.contains(&EdgeKind::PackageInit)
                    {
                        HookVisitMode::PreambleOnly
                    } else if hook_roots.contains(next) {
                        HookVisitMode::RootHook
                    } else {
                        HookVisitMode::HookHelper
                    };
                    if self.py_files.contains_key(next)
                        && hook_visited.insert((next.clone(), next_mode))
                    {
                        hook_queue.push_back((next.clone(), next_mode));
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
                    || parsed
                        .imported_pytest_hook_modules
                        .iter()
                        .any(|m| !self.module_to_path.contains_key(m))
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

            // Carrier BFS: inspect imports referenced by test decorators (including parametrize
            // and fixture parameter arguments), test-class bases, or `pytestmark` expressions,
            // traversing in-repo helper modules symbol-by-symbol (falling back to all module
            // imports whenever a symbol is dynamic/unresolved or imported as a whole module).
            if !must_keep {
                let mut carrier_visited: BTreeSet<(String, Option<String>)> = BTreeSet::new();
                let mut carrier_queue: VecDeque<(String, Option<String>, bool)> = VecDeque::new();
                carrier_visited.insert((candidate.clone(), None));
                carrier_queue.push_back((candidate.clone(), None, true));

                while let Some((curr, sym_filter, is_root)) = carrier_queue.pop_front() {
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
                    let owned_root_refs: Option<Vec<(String, Option<String>)>> =
                        if is_root && parsed.has_pytest_hook {
                            let mut combined = parsed.test_carrier_refs.clone();
                            combined.extend(parsed.hook_external_refs.iter().cloned());
                            Some(combined)
                        } else {
                            None
                        };
                    let owned_sym_refs: Option<Vec<(String, Option<String>)>> = if is_root {
                        None
                    } else if let Some(ref sym) = sym_filter {
                        parsed.external_refs_for_symbol(sym)
                    } else {
                        None
                    };
                    let refs: &[(String, Option<String>)] =
                        if let Some(ref root_refs) = owned_root_refs {
                            root_refs
                        } else if is_root {
                            &parsed.test_carrier_refs
                        } else if let Some(ref sym_refs) = owned_sym_refs {
                            sym_refs
                        } else {
                            &parsed.all_external_imports
                        };
                    for (mod_name, sym_opt) in refs {
                        if let Some((target_path, next_sym)) =
                            self.resolve_carrier_ref(&curr, mod_name, sym_opt.as_deref())
                        {
                            if carrier_visited.insert((target_path.clone(), next_sym.clone())) {
                                carrier_queue.push_back((target_path, next_sym, false));
                            }
                        } else if !is_known_non_marker_external_carrier(
                            mod_name,
                            sym_opt.as_deref(),
                        ) {
                            must_keep = true;
                            break;
                        }
                    }
                    if !must_keep && is_root {
                        for (mod_name, sym_opt) in &parsed.top_level_from_imports {
                            if self
                                .resolve_carrier_ref(&curr, mod_name, sym_opt.as_deref())
                                .is_none()
                                && !is_known_non_marker_external_carrier(
                                    mod_name,
                                    sym_opt.as_deref(),
                                )
                            {
                                must_keep = true;
                                break;
                            }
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

#[cfg(test)]
mod tests {
    use super::STDLIB_NON_MARKER_ROOTS;

    #[test]
    fn stdlib_non_marker_roots_is_strictly_sorted() {
        for pair in STDLIB_NON_MARKER_ROOTS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "STDLIB_NON_MARKER_ROOTS out of ASCII order: {} >= {}",
                pair[0],
                pair[1]
            );
        }
    }
}
