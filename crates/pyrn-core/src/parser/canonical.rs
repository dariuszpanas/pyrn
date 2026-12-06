//! Version 3 canonical Python AST encoding (`ruff_python_ast`).
//!
//! Every node has a length-prefixed type tag and a fixed ordered field schema.
//! Strings and lists have u64 lengths; optional values have presence tags. Nested
//! containers therefore cannot consume a sibling's encoding. Source locations,
//! node indices, parenthesization flags on tuples/generators, and literal quote or
//! prefix spellings (`u"x"`, `r"x"`, implicit string/bytes/f-string/t-string
//! concatenation, integer radix/underscore spelling) are deliberately normalized
//! when they do not change Python runtime semantics, while runtime-observable
//! source text (`f"{x = }"` debug text and PEP 750 `t"{x + 1}"`
//! `Interpolation.expression` text) is preserved verbatim.
//!
//! Struct patterns and enum matches are exhaustive. A parser dependency adding a
//! field or variant must cause a compile error here until its semantics are audited.

use ruff_python_ast as ast;
use ruff_text_size::Ranged;

pub(super) struct CanonicalEncoder<'a> {
    pub(super) h: &'a mut blake3::Hasher,
    pub(super) source: &'a str,
}

pub(super) fn hash_stmt(h: &mut blake3::Hasher, stmt: &ast::Stmt, source: &str) {
    let mut enc = CanonicalEncoder { h, source };
    stmt.encode(&mut enc);
}

pub(super) fn hash_stmts(h: &mut blake3::Hasher, stmts: &[ast::Stmt], source: &str) {
    let mut enc = CanonicalEncoder { h, source };
    stmts.encode(&mut enc);
}

pub(super) fn hash_text(h: &mut blake3::Hasher, value: &str) {
    hash_length(h, value.len());
    h.update(value.as_bytes());
}

pub(super) fn hash_length(h: &mut blake3::Hasher, value: usize) {
    h.update(&(value as u64).to_le_bytes());
}

trait CanonicalAst {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>);
}

impl<T: CanonicalAst> CanonicalAst for [T] {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        hash_length(enc.h, self.len());
        for value in self {
            value.encode(enc);
        }
    }
}

impl<T: CanonicalAst> CanonicalAst for Vec<T> {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        self.as_slice().encode(enc);
    }
}

impl<T: CanonicalAst + ?Sized> CanonicalAst for &T {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        (**self).encode(enc);
    }
}

impl<T: CanonicalAst> CanonicalAst for Option<T> {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        match self {
            None => {
                enc.h.update(&[0]);
            }
            Some(value) => {
                enc.h.update(&[1]);
                value.encode(enc);
            }
        }
    }
}

impl<T: CanonicalAst + ?Sized> CanonicalAst for Box<T> {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        self.as_ref().encode(enc);
    }
}

impl CanonicalAst for str {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        hash_text(enc.h, self);
    }
}

impl CanonicalAst for String {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        self.as_str().encode(enc);
    }
}

impl CanonicalAst for ast::name::Name {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        self.as_str().encode(enc);
    }
}

impl CanonicalAst for ast::Identifier {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        let ast::Identifier {
            id,
            range: _,
            node_index: _,
        } = self;
        id.encode(enc);
    }
}

impl CanonicalAst for bool {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        enc.h.update(&[u8::from(*self)]);
    }
}

impl CanonicalAst for u8 {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        enc.h.update(&[*self]);
    }
}

impl CanonicalAst for u32 {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        enc.h.update(&self.to_le_bytes());
    }
}

/// Canonicalize an arbitrary-precision Python integer literal into minimal little-endian `u64`
/// limbs so radix (`1000` vs `0x3e8`) and underscore (`1_000`) spellings hash identically at
/// every bit width without pulling in `num-bigint`.
fn encode_python_int(h: &mut blake3::Hasher, value: &ast::Int) {
    if let Some(small) = value.as_u64() {
        if small == 0 {
            hash_length(h, 0);
        } else {
            hash_length(h, 1);
            h.update(&small.to_le_bytes());
        }
        return;
    }
    let raw = value.to_string();
    let trimmed = raw.trim();
    let (radix, digits) = if let Some(rest) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        (16u32, rest)
    } else if let Some(rest) = trimmed
        .strip_prefix("0o")
        .or_else(|| trimmed.strip_prefix("0O"))
    {
        (8u32, rest)
    } else if let Some(rest) = trimmed
        .strip_prefix("0b")
        .or_else(|| trimmed.strip_prefix("0B"))
    {
        (2u32, rest)
    } else {
        (10u32, trimmed)
    };
    let mut limbs: Vec<u64> = Vec::new();
    for ch in digits.chars() {
        if ch == '_' {
            continue;
        }
        let Some(d) = ch.to_digit(radix) else {
            // Unreachable on valid Python integer tokens; fall back to raw token text if malformed.
            hash_text(h, trimmed);
            return;
        };
        let mut carry = u128::from(d);
        let base = u128::from(radix);
        for limb in &mut limbs {
            let acc = u128::from(*limb) * base + carry;
            *limb = acc as u64;
            carry = acc >> 64;
        }
        if carry != 0 {
            limbs.push(carry as u64);
        }
    }
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
    hash_length(h, limbs.len());
    for limb in &limbs {
        h.update(&limb.to_le_bytes());
    }
}

macro_rules! canonical_struct {
    ($name:ident { $($field:ident),* ; ignore $($ignored:ident),* }) => {
        impl CanonicalAst for ast::$name {
            fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
                let ast::$name { $($field,)* $($ignored: _,)* } = self;
                stringify!($name).encode(enc);
                $($field.encode(enc);)*
            }
        }
    };
}

macro_rules! canonical_enum {
    ($name:ident { $($variant:ident),* }) => {
        impl CanonicalAst for ast::$name {
            fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
                match self {
                    $(ast::$name::$variant(value) => value.encode(enc),)*
                }
            }
        }
    };
}

macro_rules! canonical_unit_enum {
    ($name:ident { $($variant:ident),* }) => {
        impl CanonicalAst for ast::$name {
            fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
                match self {
                    $(ast::$name::$variant => concat!(stringify!($name), "::", stringify!($variant)).encode(enc),)*
                }
            }
        }
    };
}

canonical_struct!(StmtFunctionDef { is_async, decorator_list, name, type_params, parameters, returns, body; ignore range, node_index });
canonical_struct!(StmtClassDef { decorator_list, name, type_params, arguments, body; ignore range, node_index });
canonical_struct!(StmtReturn { value; ignore range, node_index });
canonical_struct!(StmtDelete { targets; ignore range, node_index });
canonical_struct!(StmtTypeAlias { name, type_params, value; ignore range, node_index });
canonical_struct!(StmtAssign { targets, value; ignore range, node_index });
canonical_struct!(StmtAugAssign { target, op, value; ignore range, node_index });
canonical_struct!(StmtAnnAssign { target, annotation, value, simple; ignore range, node_index });
canonical_struct!(StmtFor { is_async, target, iter, body, orelse; ignore range, node_index });
canonical_struct!(StmtWhile { test, body, orelse; ignore range, node_index });
canonical_struct!(StmtIf { test, body, elif_else_clauses; ignore range, node_index });
canonical_struct!(StmtWith { is_async, items, body; ignore range, node_index });
canonical_struct!(StmtMatch { subject, cases; ignore range, node_index });
canonical_struct!(StmtRaise { exc, cause; ignore range, node_index });
canonical_struct!(StmtTry { body, handlers, orelse, finalbody, is_star; ignore range, node_index });
canonical_struct!(StmtAssert { test, msg; ignore range, node_index });
canonical_struct!(StmtImport { names, is_lazy; ignore range, node_index });
canonical_struct!(StmtImportFrom { module, names, level, is_lazy; ignore range, node_index });
canonical_struct!(StmtGlobal { names; ignore range, node_index });
canonical_struct!(StmtNonlocal { names; ignore range, node_index });
canonical_struct!(StmtExpr { value; ignore range, node_index });
canonical_struct!(StmtPass { ; ignore range, node_index });
canonical_struct!(StmtBreak { ; ignore range, node_index });
canonical_struct!(StmtContinue { ; ignore range, node_index });
canonical_struct!(StmtIpyEscapeCommand { kind, value; ignore range, node_index });

canonical_struct!(ElifElseClause { test, body; ignore range, node_index });
canonical_struct!(Decorator { expression; ignore range, node_index });
canonical_struct!(TypeParams { type_params; ignore range, node_index });
canonical_struct!(TypeParamTypeVar { name, bound, default; ignore range, node_index });
canonical_struct!(TypeParamTypeVarTuple { name, default; ignore range, node_index });
canonical_struct!(TypeParamParamSpec { name, default; ignore range, node_index });
canonical_struct!(Parameters { posonlyargs, args, vararg, kwonlyargs, kwarg; ignore range, node_index });
canonical_struct!(ParameterWithDefault { parameter, default; ignore range, node_index });
canonical_struct!(Parameter { name, annotation; ignore range, node_index });
canonical_struct!(Arguments { args, keywords; ignore range, node_index });
canonical_struct!(Keyword { arg, value; ignore range, node_index });
canonical_struct!(Alias { name, asname; ignore range, node_index });
canonical_struct!(WithItem { context_expr, optional_vars; ignore range, node_index });
canonical_struct!(ExceptHandlerExceptHandler { type_, name, body; ignore range, node_index });
canonical_struct!(Comprehension { target, iter, ifs, is_async; ignore range, node_index });
canonical_struct!(DictItem { key, value; ignore });

canonical_struct!(ExprBoolOp { op, values; ignore range, node_index });
canonical_struct!(ExprNamed { target, value; ignore range, node_index });
canonical_struct!(ExprBinOp { left, op, right; ignore range, node_index });
canonical_struct!(ExprUnaryOp { op, operand; ignore range, node_index });
canonical_struct!(ExprLambda { parameters, body; ignore range, node_index });
canonical_struct!(ExprIf { test, body, orelse; ignore range, node_index });
canonical_struct!(ExprDict { items; ignore range, node_index });
canonical_struct!(ExprSet { elts; ignore range, node_index });
canonical_struct!(ExprListComp { elt, generators; ignore range, node_index });
canonical_struct!(ExprSetComp { elt, generators; ignore range, node_index });
canonical_struct!(ExprDictComp { key, value, generators; ignore range, node_index });
canonical_struct!(ExprGenerator { elt, generators; ignore parenthesized, range, node_index });
canonical_struct!(ExprAwait { value; ignore range, node_index });
canonical_struct!(ExprYield { value; ignore range, node_index });
canonical_struct!(ExprYieldFrom { value; ignore range, node_index });
canonical_struct!(ExprCompare { ops, operands; ignore range, node_index });
canonical_struct!(ExprCall { func, arguments; ignore range_start, node_index });
canonical_struct!(ExprBooleanLiteral { value; ignore range, node_index });
canonical_struct!(ExprNoneLiteral { ; ignore range, node_index });
canonical_struct!(ExprEllipsisLiteral { ; ignore range, node_index });
canonical_struct!(ExprAttribute { value, attr, ctx; ignore range, node_index });
canonical_struct!(ExprSubscript { value, slice, ctx; ignore range, node_index });
canonical_struct!(ExprStarred { value, ctx; ignore range, node_index });
canonical_struct!(ExprName { id, ctx; ignore range, node_index });
canonical_struct!(ExprList { elts, ctx; ignore range, node_index });
canonical_struct!(ExprTuple { elts, ctx; ignore parenthesized, range, node_index });
canonical_struct!(ExprSlice { lower, upper, step; ignore range, node_index });
canonical_struct!(ExprIpyEscapeCommand { kind, value; ignore range, node_index });

canonical_struct!(MatchCase { pattern, guard, body; ignore range, node_index });
canonical_struct!(PatternMatchValue { value; ignore range, node_index });
canonical_struct!(PatternMatchSingleton { value; ignore range, node_index });
canonical_struct!(PatternMatchSequence { patterns; ignore range, node_index });
canonical_struct!(PatternMatchMapping { keys, patterns, rest; ignore range, node_index });
canonical_struct!(PatternMatchClass { cls, arguments; ignore range, node_index });
canonical_struct!(PatternArguments { patterns, keywords; ignore range, node_index });
canonical_struct!(PatternKeyword { attr, pattern; ignore range, node_index });
canonical_struct!(PatternMatchStar { name; ignore range, node_index });
canonical_struct!(PatternMatchAs { pattern, name; ignore range, node_index });
canonical_struct!(PatternMatchOr { patterns; ignore range, node_index });

impl CanonicalAst for ast::ExprStringLiteral {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        let ast::ExprStringLiteral {
            value,
            range: _,
            node_index: _,
        } = self;
        "ExprStringLiteral".encode(enc);
        value.to_str().encode(enc);
    }
}

impl CanonicalAst for ast::ExprBytesLiteral {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        let ast::ExprBytesLiteral {
            value,
            range: _,
            node_index: _,
        } = self;
        "ExprBytesLiteral".encode(enc);
        hash_length(enc.h, value.len());
        for part in value {
            enc.h.update(part.as_slice());
        }
    }
}

impl CanonicalAst for ast::ExprNumberLiteral {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        let ast::ExprNumberLiteral {
            value,
            range: _,
            node_index: _,
        } = self;
        match value {
            ast::Number::Int(int) => {
                "Number::Int".encode(enc);
                encode_python_int(enc.h, int);
            }
            ast::Number::Float(f) => {
                "Number::Float".encode(enc);
                enc.h.update(&f.to_bits().to_le_bytes());
            }
            ast::Number::Complex { real, imag } => {
                "Number::Complex".encode(enc);
                enc.h.update(&real.to_bits().to_le_bytes());
                enc.h.update(&imag.to_bits().to_le_bytes());
            }
        }
    }
}

enum MergedInterpItem<'a> {
    Literal(String),
    Interpolation(&'a ast::InterpolatedElement),
}

fn push_literal_chunk<'a>(out: &mut Vec<MergedInterpItem<'a>>, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(MergedInterpItem::Literal(prev)) = out.last_mut() {
        prev.push_str(text);
    } else {
        out.push(MergedInterpItem::Literal(text.to_owned()));
    }
}

fn encode_interpolated_elements(
    enc: &mut CanonicalEncoder<'_>,
    elements: &[ast::InterpolatedStringElement],
    preserve_tstring_expr_source: bool,
) {
    let mut merged: Vec<MergedInterpItem<'_>> = Vec::new();
    for elem in elements {
        match elem {
            ast::InterpolatedStringElement::Literal(lit) => {
                let ast::InterpolatedStringLiteralElement {
                    value,
                    range: _,
                    node_index: _,
                } = lit;
                push_literal_chunk(&mut merged, value);
            }
            ast::InterpolatedStringElement::Interpolation(interp) => {
                merged.push(MergedInterpItem::Interpolation(interp));
            }
        }
    }
    encode_merged_interp_items(enc, &merged, preserve_tstring_expr_source);
}

/// Strip `# ...` Python comments (up to, not including, `\r`/`\n`) outside string literals inside
/// a PEP 750 t-string expression slice, matching CPython 3.14's tokenizer behavior while keeping
/// all leading, internal, and trailing whitespace verbatim.
fn strip_python_comments_preserving_whitespace(raw: &str) -> std::borrow::Cow<'_, str> {
    if !raw.contains('#') {
        return std::borrow::Cow::Borrowed(raw);
    }
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut active_quote: Option<&[u8]> = None;

    while i < bytes.len() {
        if let Some(delim) = active_quote {
            if bytes[i] == b'\\' {
                let ch = raw[i..].chars().next().unwrap_or('\\');
                out.push(ch);
                i += ch.len_utf8();
                if i < bytes.len() {
                    let esc = raw[i..].chars().next().unwrap_or(' ');
                    out.push(esc);
                    i += esc.len_utf8();
                }
                continue;
            }
            if bytes[i..].starts_with(delim) {
                for &b in delim {
                    out.push(b as char);
                }
                i += delim.len();
                active_quote = None;
                continue;
            }
            let ch = raw[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if bytes[i] == b'#' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(b"\"\"\"") {
            active_quote = Some(b"\"\"\"");
            out.push_str("\"\"\"");
            i += 3;
            continue;
        }
        if bytes[i..].starts_with(b"'''") {
            active_quote = Some(b"'''");
            out.push_str("'''");
            i += 3;
            continue;
        }
        if bytes[i] == b'"' {
            active_quote = Some(b"\"");
            out.push('"');
            i += 1;
            continue;
        }
        if bytes[i] == b'\'' {
            active_quote = Some(b"'");
            out.push('\'');
            i += 1;
            continue;
        }

        let ch = raw[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    std::borrow::Cow::Owned(out)
}

/// Extract the runtime-observable `Interpolation.expression` text for a PEP 750 t-string
/// interpolation (`{<expr>[=][!conv][:spec]}`, preserving leading and trailing whitespace around
/// `<expr>` inside `{...}` while stripping `#...` comments to match Python 3.14).
fn extract_tstring_expression_source<'a>(
    source: &'a str,
    interp: &'a ast::InterpolatedElement,
) -> std::borrow::Cow<'a, str> {
    if let Some(dt) = &interp.debug_text {
        let min_eq_idx = dt.leading().len() + dt.expression().len();
        let full = dt.as_str();
        if let Some(rel_eq) = full.get(min_eq_idx..).and_then(|tail| tail.find('=')) {
            return std::borrow::Cow::Borrowed(&full[..min_eq_idx + rel_eq]);
        }
        return std::borrow::Cow::Borrowed(&full[..min_eq_idx]);
    }
    let start = interp.range.start().to_usize().saturating_add(1);
    let interp_inner_end = interp.range.end().to_usize().saturating_sub(1);
    let expr_end = interp
        .expression
        .range()
        .end()
        .to_usize()
        .min(interp_inner_end);
    let mut end = interp_inner_end;
    if let Some(tail) = source.get(expr_end..interp_inner_end) {
        let bytes = tail.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'#' => {
                    i += 1;
                    while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                        i += 1;
                    }
                }
                b'=' | b'!' | b':' => {
                    end = expr_end + i;
                    break;
                }
                _ => {
                    i += 1;
                }
            }
        }
    }
    let raw = source
        .get(start..end)
        .or_else(|| source.get(interp.expression.range().start().to_usize()..expr_end))
        .unwrap_or("");
    strip_python_comments_preserving_whitespace(raw)
}

fn encode_merged_interp_items(
    enc: &mut CanonicalEncoder<'_>,
    items: &[MergedInterpItem<'_>],
    preserve_tstring_expr_source: bool,
) {
    hash_length(enc.h, items.len());
    for item in items {
        match item {
            MergedInterpItem::Literal(s) => {
                "Interp::Literal".encode(enc);
                s.encode(enc);
            }
            MergedInterpItem::Interpolation(interp) => {
                let ast::InterpolatedElement {
                    expression,
                    debug_text,
                    conversion,
                    format_spec,
                    range: _,
                    node_index: _,
                } = *interp;
                "Interp::Value".encode(enc);
                expression.encode(enc);
                debug_text.as_ref().map(ast::DebugText::as_str).encode(enc);
                if preserve_tstring_expr_source {
                    extract_tstring_expression_source(enc.source, interp)
                        .as_ref()
                        .encode(enc);
                }
                conversion.encode(enc);
                match format_spec {
                    None => {
                        enc.h.update(&[0]);
                    }
                    Some(spec) => {
                        let ast::InterpolatedStringFormatSpec {
                            elements,
                            range: _,
                            node_index: _,
                        } = spec.as_ref();
                        enc.h.update(&[1]);
                        // Format specs inside both f-strings and t-strings evaluate to a formatted
                        // `str` in CPython (`Template` evaluates `:spec` as an f-string format spec).
                        encode_interpolated_elements(enc, elements, false);
                    }
                }
            }
        }
    }
}

impl CanonicalAst for ast::ExprFString {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        let ast::ExprFString {
            value,
            range: _,
            node_index: _,
        } = self;
        "ExprFString".encode(enc);
        let mut merged: Vec<MergedInterpItem<'_>> = Vec::new();
        for part in value {
            match part {
                ast::FStringPartRef::Literal(lit) => {
                    let ast::StringLiteral {
                        value: s,
                        flags: _,
                        range: _,
                        node_index: _,
                    } = lit;
                    push_literal_chunk(&mut merged, s);
                }
                ast::FStringPartRef::FString(fs) => {
                    let ast::FString {
                        elements,
                        flags: _,
                        range: _,
                        node_index: _,
                    } = fs;
                    for elem in elements {
                        match elem {
                            ast::InterpolatedStringElement::Literal(lit) => {
                                let ast::InterpolatedStringLiteralElement {
                                    value: s,
                                    range: _,
                                    node_index: _,
                                } = lit;
                                push_literal_chunk(&mut merged, s);
                            }
                            ast::InterpolatedStringElement::Interpolation(interp) => {
                                merged.push(MergedInterpItem::Interpolation(interp));
                            }
                        }
                    }
                }
            }
        }
        encode_merged_interp_items(enc, &merged, false);
    }
}

impl CanonicalAst for ast::ExprTString {
    fn encode(&self, enc: &mut CanonicalEncoder<'_>) {
        let ast::ExprTString {
            value,
            range: _,
            node_index: _,
        } = self;
        "ExprTString".encode(enc);
        let mut merged: Vec<MergedInterpItem<'_>> = Vec::new();
        for ts in value {
            let ast::TString {
                elements,
                flags: _,
                range: _,
                node_index: _,
            } = ts;
            for elem in elements {
                match elem {
                    ast::InterpolatedStringElement::Literal(lit) => {
                        let ast::InterpolatedStringLiteralElement {
                            value: s,
                            range: _,
                            node_index: _,
                        } = lit;
                        push_literal_chunk(&mut merged, s);
                    }
                    ast::InterpolatedStringElement::Interpolation(interp) => {
                        merged.push(MergedInterpItem::Interpolation(interp));
                    }
                }
            }
        }
        encode_merged_interp_items(enc, &merged, true);
    }
}

canonical_enum!(Stmt {
    FunctionDef,
    ClassDef,
    Return,
    Delete,
    TypeAlias,
    Assign,
    AugAssign,
    AnnAssign,
    For,
    While,
    If,
    With,
    Match,
    Raise,
    Try,
    Assert,
    Import,
    ImportFrom,
    Global,
    Nonlocal,
    Expr,
    Pass,
    Break,
    Continue,
    IpyEscapeCommand
});

canonical_enum!(Expr {
    BoolOp,
    Named,
    BinOp,
    UnaryOp,
    Lambda,
    If,
    Dict,
    Set,
    ListComp,
    SetComp,
    DictComp,
    Generator,
    Await,
    Yield,
    YieldFrom,
    Compare,
    Call,
    FString,
    TString,
    StringLiteral,
    BytesLiteral,
    NumberLiteral,
    BooleanLiteral,
    NoneLiteral,
    EllipsisLiteral,
    Attribute,
    Subscript,
    Starred,
    Name,
    List,
    Tuple,
    Slice,
    IpyEscapeCommand
});

canonical_enum!(ExceptHandler { ExceptHandler });
canonical_enum!(Pattern {
    MatchValue,
    MatchSingleton,
    MatchSequence,
    MatchMapping,
    MatchClass,
    MatchStar,
    MatchAs,
    MatchOr
});
canonical_enum!(TypeParam {
    TypeVar,
    TypeVarTuple,
    ParamSpec
});

canonical_unit_enum!(ExprContext {
    Load,
    Store,
    Del,
    Invalid
});
canonical_unit_enum!(Singleton { None, True, False });
canonical_unit_enum!(BoolOp { And, Or });
canonical_unit_enum!(Operator {
    Add,
    Sub,
    Mult,
    MatMult,
    Div,
    Mod,
    Pow,
    LShift,
    RShift,
    BitOr,
    BitXor,
    BitAnd,
    FloorDiv
});
canonical_unit_enum!(UnaryOp {
    Invert,
    Not,
    UAdd,
    USub
});
canonical_unit_enum!(CmpOp {
    Eq,
    NotEq,
    Lt,
    LtE,
    Gt,
    GtE,
    Is,
    IsNot,
    In,
    NotIn
});
canonical_unit_enum!(ConversionFlag {
    None,
    Str,
    Ascii,
    Repr
});
canonical_unit_enum!(IpyEscapeKind {
    Shell,
    ShCap,
    Help,
    Help2,
    Magic,
    Magic2,
    Quote,
    Quote2,
    Paren
});

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(value: &impl CanonicalAst, source: &str) -> blake3::Hash {
        let mut h = blake3::Hasher::new();
        let mut enc = CanonicalEncoder { h: &mut h, source };
        value.encode(&mut enc);
        h.finalize()
    }

    #[test]
    fn all_expression_contexts_and_independent_vectors_are_encoded() {
        let mut expressions: Vec<(String, ast::Expr)> = ["x", "x.y", "x[0]", "[x]", "(x,)"]
            .into_iter()
            .map(|s| {
                (
                    s.to_owned(),
                    *ruff_python_parser::parse_expression(s)
                        .unwrap()
                        .into_syntax()
                        .body,
                )
            })
            .collect();
        expressions.push((
            "*x".to_owned(),
            ast::ExprStarred {
                node_index: ast::AtomicNodeIndex::NONE,
                range: Default::default(),
                value: ruff_python_parser::parse_expression("x")
                    .unwrap()
                    .into_syntax()
                    .body,
                ctx: ast::ExprContext::Load,
            }
            .into(),
        ));
        for (src, mut expr) in expressions {
            let load = digest(&expr, &src);
            for next in [ast::ExprContext::Store, ast::ExprContext::Del] {
                match &mut expr {
                    ast::Expr::Name(v) => v.ctx = next,
                    ast::Expr::Attribute(v) => v.ctx = next,
                    ast::Expr::Subscript(v) => v.ctx = next,
                    ast::Expr::List(v) => v.ctx = next,
                    ast::Expr::Tuple(v) => v.ctx = next,
                    ast::Expr::Starred(v) => v.ctx = next,
                    _ => unreachable!(),
                }
                assert_ne!(load, digest(&expr, &src));
            }
        }
        let mut dict = *ruff_python_parser::parse_expression("{'a': 1}")
            .unwrap()
            .into_syntax()
            .body;
        let before = digest(&dict, "{'a': 1}");
        if let ast::Expr::Dict(d) = &mut dict {
            d.items.push(ast::DictItem {
                key: None,
                value: *ruff_python_parser::parse_expression("x")
                    .unwrap()
                    .into_syntax()
                    .body,
            });
        }
        assert_ne!(before, digest(&dict, "{'a': 1}"));

        let a = *ruff_python_parser::parse_expression("((1,), 2)")
            .unwrap()
            .into_syntax()
            .body;
        let b = *ruff_python_parser::parse_expression("((1, 2),)")
            .unwrap()
            .into_syntax()
            .body;
        assert_ne!(digest(&a, "((1,), 2)"), digest(&b, "((1, 2),)"));
    }

    #[test]
    fn big_integer_radix_and_underscore_spellings_canonicalize_identically() {
        let dec = *ruff_python_parser::parse_expression("18446744073709551616")
            .unwrap()
            .into_syntax()
            .body;
        let dec_sep = *ruff_python_parser::parse_expression("18_446_744_073_709_551_616")
            .unwrap()
            .into_syntax()
            .body;
        let hex = *ruff_python_parser::parse_expression("0x1_0000_0000_0000_0000")
            .unwrap()
            .into_syntax()
            .body;
        let next = *ruff_python_parser::parse_expression("18446744073709551617")
            .unwrap()
            .into_syntax()
            .body;
        assert_eq!(digest(&dec, ""), digest(&dec_sep, ""));
        assert_eq!(digest(&dec, ""), digest(&hex, ""));
        assert_ne!(digest(&dec, ""), digest(&next, ""));
    }
}
