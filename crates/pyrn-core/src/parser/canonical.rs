//! Version 2 canonical Python AST encoding.
//!
//! Every node has a length-prefixed type tag and a fixed ordered field schema.
//! Strings and lists have u64 lengths; optional values have presence tags. Nested
//! containers therefore cannot consume a sibling's encoding. Source locations,
//! type comments and literal-prefix spelling (`ExprConstant.kind`) are deliberately
//! excluded: they do not change execution and must preserve formatting invariance.
//!
//! Struct patterns and enum matches are exhaustive. A parser dependency adding a
//! field or variant must cause a compile error here until its semantics are audited.

use rustpython_parser::ast;

pub(super) fn hash_stmt(h: &mut blake3::Hasher, stmt: &ast::Stmt) {
    stmt.encode(h);
}

pub(super) fn hash_stmts(h: &mut blake3::Hasher, stmts: &[ast::Stmt]) {
    stmts.encode(h);
}

pub(super) fn hash_text(h: &mut blake3::Hasher, value: &str) {
    value.encode(h);
}

trait CanonicalAst {
    fn encode(&self, h: &mut blake3::Hasher);
}

pub(super) fn hash_length(h: &mut blake3::Hasher, value: usize) {
    h.update(&(value as u64).to_le_bytes());
}

impl<T: CanonicalAst> CanonicalAst for [T] {
    fn encode(&self, h: &mut blake3::Hasher) {
        hash_length(h, self.len());
        for value in self {
            value.encode(h);
        }
    }
}

impl<T: CanonicalAst> CanonicalAst for Vec<T> {
    fn encode(&self, h: &mut blake3::Hasher) {
        self.as_slice().encode(h);
    }
}

impl<T: CanonicalAst> CanonicalAst for Option<T> {
    fn encode(&self, h: &mut blake3::Hasher) {
        match self {
            None => {
                h.update(&[0]);
            }
            Some(value) => {
                h.update(&[1]);
                value.encode(h);
            }
        }
    }
}

impl<T: CanonicalAst> CanonicalAst for Box<T> {
    fn encode(&self, h: &mut blake3::Hasher) {
        self.as_ref().encode(h);
    }
}

impl CanonicalAst for str {
    fn encode(&self, h: &mut blake3::Hasher) {
        hash_length(h, self.len());
        h.update(self.as_bytes());
    }
}

impl CanonicalAst for String {
    fn encode(&self, h: &mut blake3::Hasher) {
        self.as_str().encode(h);
    }
}

impl CanonicalAst for ast::Identifier {
    fn encode(&self, h: &mut blake3::Hasher) {
        self.as_str().encode(h);
    }
}

impl CanonicalAst for ast::Int {
    fn encode(&self, h: &mut blake3::Hasher) {
        h.update(&self.to_u32().to_le_bytes());
    }
}

impl CanonicalAst for bool {
    fn encode(&self, h: &mut blake3::Hasher) {
        h.update(&[u8::from(*self)]);
    }
}

impl CanonicalAst for u8 {
    fn encode(&self, h: &mut blake3::Hasher) {
        h.update(&[*self]);
    }
}

macro_rules! canonical_struct {
    ($name:ident { $($field:ident),* ; ignore $($ignored:ident),* }) => {
        impl CanonicalAst for ast::$name {
            fn encode(&self, h: &mut blake3::Hasher) {
                let ast::$name { $($field,)* $($ignored: _,)* } = self;
                stringify!($name).encode(h);
                $($field.encode(h);)*
            }
        }
    };
}

macro_rules! canonical_enum {
    ($name:ident { $($variant:ident),* }) => {
        impl CanonicalAst for ast::$name {
            fn encode(&self, h: &mut blake3::Hasher) {
                match self {
                    $(ast::$name::$variant(value) => value.encode(h),)*
                }
            }
        }
    };
}

macro_rules! canonical_unit_enum {
    ($name:ident { $($variant:ident),* }) => {
        impl CanonicalAst for ast::$name {
            fn encode(&self, h: &mut blake3::Hasher) {
                match self {
                    $(ast::$name::$variant => concat!(stringify!($name), "::", stringify!($variant)).encode(h),)*
                }
            }
        }
    };
}

canonical_struct!(StmtFunctionDef { name, args, body, decorator_list, returns, type_params; ignore range, type_comment });
canonical_struct!(StmtAsyncFunctionDef { name, args, body, decorator_list, returns, type_params; ignore range, type_comment });
canonical_struct!(StmtClassDef { name, bases, keywords, body, decorator_list, type_params; ignore range });
canonical_struct!(StmtReturn { value; ignore range });
canonical_struct!(StmtDelete { targets; ignore range });
canonical_struct!(StmtAssign { targets, value; ignore range, type_comment });
canonical_struct!(StmtTypeAlias { name, type_params, value; ignore range });
canonical_struct!(StmtAugAssign { target, op, value; ignore range });
canonical_struct!(StmtAnnAssign { target, annotation, value, simple; ignore range });
canonical_struct!(StmtFor { target, iter, body, orelse; ignore range, type_comment });
canonical_struct!(StmtAsyncFor { target, iter, body, orelse; ignore range, type_comment });
canonical_struct!(StmtWhile { test, body, orelse; ignore range });
canonical_struct!(StmtIf { test, body, orelse; ignore range });
canonical_struct!(StmtWith { items, body; ignore range, type_comment });
canonical_struct!(StmtAsyncWith { items, body; ignore range, type_comment });
canonical_struct!(StmtMatch { subject, cases; ignore range });
canonical_struct!(StmtRaise { exc, cause; ignore range });
canonical_struct!(StmtTry { body, handlers, orelse, finalbody; ignore range });
canonical_struct!(StmtTryStar { body, handlers, orelse, finalbody; ignore range });
canonical_struct!(StmtAssert { test, msg; ignore range });
canonical_struct!(StmtImport { names; ignore range });
canonical_struct!(StmtImportFrom { module, names, level; ignore range });
canonical_struct!(StmtGlobal { names; ignore range });
canonical_struct!(StmtNonlocal { names; ignore range });
canonical_struct!(StmtExpr { value; ignore range });
canonical_struct!(StmtPass { ; ignore range });
canonical_struct!(StmtBreak { ; ignore range });
canonical_struct!(StmtContinue { ; ignore range });
canonical_struct!(ExprBoolOp { op, values; ignore range });
canonical_struct!(ExprNamedExpr { target, value; ignore range });
canonical_struct!(ExprBinOp { left, op, right; ignore range });
canonical_struct!(ExprUnaryOp { op, operand; ignore range });
canonical_struct!(ExprLambda { args, body; ignore range });
canonical_struct!(ExprIfExp { test, body, orelse; ignore range });
canonical_struct!(ExprDict { keys, values; ignore range });
canonical_struct!(ExprSet { elts; ignore range });
canonical_struct!(ExprListComp { elt, generators; ignore range });
canonical_struct!(ExprSetComp { elt, generators; ignore range });
canonical_struct!(ExprDictComp { key, value, generators; ignore range });
canonical_struct!(ExprGeneratorExp { elt, generators; ignore range });
canonical_struct!(ExprAwait { value; ignore range });
canonical_struct!(ExprYield { value; ignore range });
canonical_struct!(ExprYieldFrom { value; ignore range });
canonical_struct!(ExprCompare { left, ops, comparators; ignore range });
canonical_struct!(ExprCall { func, args, keywords; ignore range });
canonical_struct!(ExprFormattedValue { value, conversion, format_spec; ignore range });
canonical_struct!(ExprJoinedStr { values; ignore range });
canonical_struct!(ExprConstant { value; ignore range, kind });
canonical_struct!(ExprAttribute { value, attr, ctx; ignore range });
canonical_struct!(ExprSubscript { value, slice, ctx; ignore range });
canonical_struct!(ExprStarred { value, ctx; ignore range });
canonical_struct!(ExprName { id, ctx; ignore range });
canonical_struct!(ExprList { elts, ctx; ignore range });
canonical_struct!(ExprTuple { elts, ctx; ignore range });
canonical_struct!(ExprSlice { lower, upper, step; ignore range });
canonical_struct!(Comprehension { target, iter, ifs, is_async; ignore range });
canonical_struct!(ExceptHandlerExceptHandler { type_, name, body; ignore range });
canonical_struct!(Arg { arg, annotation; ignore range, type_comment });
canonical_struct!(Keyword { arg, value; ignore range });
canonical_struct!(Alias { name, asname; ignore range });
canonical_struct!(WithItem { context_expr, optional_vars; ignore range });
canonical_struct!(MatchCase { pattern, guard, body; ignore range });
canonical_struct!(PatternMatchValue { value; ignore range });
canonical_struct!(PatternMatchSingleton { value; ignore range });
canonical_struct!(PatternMatchSequence { patterns; ignore range });
canonical_struct!(PatternMatchMapping { keys, patterns, rest; ignore range });
canonical_struct!(PatternMatchClass { cls, patterns, kwd_attrs, kwd_patterns; ignore range });
canonical_struct!(PatternMatchStar { name; ignore range });
canonical_struct!(PatternMatchAs { pattern, name; ignore range });
canonical_struct!(PatternMatchOr { patterns; ignore range });
canonical_struct!(TypeParamTypeVar { name, bound; ignore range });
canonical_struct!(TypeParamParamSpec { name; ignore range });
canonical_struct!(TypeParamTypeVarTuple { name; ignore range });
canonical_struct!(Arguments { posonlyargs, args, vararg, kwonlyargs, kwarg; ignore range });
canonical_struct!(ArgWithDefault { def, default; ignore range });
canonical_enum!(Stmt {
    FunctionDef,
    AsyncFunctionDef,
    ClassDef,
    Return,
    Delete,
    Assign,
    TypeAlias,
    AugAssign,
    AnnAssign,
    For,
    AsyncFor,
    While,
    If,
    With,
    AsyncWith,
    Match,
    Raise,
    Try,
    TryStar,
    Assert,
    Import,
    ImportFrom,
    Global,
    Nonlocal,
    Expr,
    Pass,
    Break,
    Continue
});
canonical_enum!(Expr {
    BoolOp,
    NamedExpr,
    BinOp,
    UnaryOp,
    Lambda,
    IfExp,
    Dict,
    Set,
    ListComp,
    SetComp,
    DictComp,
    GeneratorExp,
    Await,
    Yield,
    YieldFrom,
    Compare,
    Call,
    FormattedValue,
    JoinedStr,
    Constant,
    Attribute,
    Subscript,
    Starred,
    Name,
    List,
    Tuple,
    Slice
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
    ParamSpec,
    TypeVarTuple
});
canonical_unit_enum!(ExprContext { Load, Store, Del });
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

impl CanonicalAst for ast::Constant {
    fn encode(&self, h: &mut blake3::Hasher) {
        match self {
            Self::None => "Constant::None".encode(h),
            Self::Bool(value) => {
                "Constant::Bool".encode(h);
                value.encode(h);
            }
            Self::Str(value) => {
                "Constant::Str".encode(h);
                value.encode(h);
            }
            Self::Bytes(value) => {
                "Constant::Bytes".encode(h);
                hash_length(h, value.len());
                h.update(value);
            }
            Self::Int(value) => {
                "Constant::Int".encode(h);
                value.to_string().encode(h);
            }
            Self::Tuple(value) => {
                "Constant::Tuple".encode(h);
                value.encode(h);
            }
            Self::Float(value) => {
                "Constant::Float".encode(h);
                h.update(&value.to_bits().to_le_bytes());
            }
            Self::Complex { real, imag } => {
                "Constant::Complex".encode(h);
                h.update(&real.to_bits().to_le_bytes());
                h.update(&imag.to_bits().to_le_bytes());
            }
            Self::Ellipsis => "Constant::Ellipsis".encode(h),
        }
    }
}

/// rustpython-parser 0.4 normalizes `(x): T` to the same `simple = true`
/// node as `x: T`, although only the latter populates `__annotations__`.
/// The statement range retains opening parentheses while the name range does
/// not. Recover the semantic flag before hashing, symbol analysis and proving
/// collection purity. No source spelling or offsets enter the canonical bytes.
pub(super) fn restore_annotation_targets(stmts: &mut [ast::Stmt]) {
    for stmt in stmts {
        match stmt {
            ast::Stmt::AnnAssign(a) => {
                a.simple = matches!(a.target.as_ref(), ast::Expr::Name(n) if a.range.start() == n.range.start());
            }
            ast::Stmt::FunctionDef(f) => restore_annotation_targets(&mut f.body),
            ast::Stmt::AsyncFunctionDef(f) => restore_annotation_targets(&mut f.body),
            ast::Stmt::ClassDef(c) => restore_annotation_targets(&mut c.body),
            ast::Stmt::For(f) => {
                restore_annotation_targets(&mut f.body);
                restore_annotation_targets(&mut f.orelse);
            }
            ast::Stmt::AsyncFor(f) => {
                restore_annotation_targets(&mut f.body);
                restore_annotation_targets(&mut f.orelse);
            }
            ast::Stmt::While(w) => {
                restore_annotation_targets(&mut w.body);
                restore_annotation_targets(&mut w.orelse);
            }
            ast::Stmt::If(i) => {
                restore_annotation_targets(&mut i.body);
                restore_annotation_targets(&mut i.orelse);
            }
            ast::Stmt::With(w) => restore_annotation_targets(&mut w.body),
            ast::Stmt::AsyncWith(w) => restore_annotation_targets(&mut w.body),
            ast::Stmt::Match(m) => {
                for c in &mut m.cases {
                    restore_annotation_targets(&mut c.body);
                }
            }
            ast::Stmt::Try(t) => {
                restore_annotation_targets(&mut t.body);
                restore_annotation_targets(&mut t.orelse);
                restore_annotation_targets(&mut t.finalbody);
                for ast::ExceptHandler::ExceptHandler(e) in &mut t.handlers {
                    restore_annotation_targets(&mut e.body);
                }
            }
            ast::Stmt::TryStar(t) => {
                restore_annotation_targets(&mut t.body);
                restore_annotation_targets(&mut t.orelse);
                restore_annotation_targets(&mut t.finalbody);
                for ast::ExceptHandler::ExceptHandler(e) in &mut t.handlers {
                    restore_annotation_targets(&mut e.body);
                }
            }
            ast::Stmt::Return(_)
            | ast::Stmt::Delete(_)
            | ast::Stmt::Assign(_)
            | ast::Stmt::TypeAlias(_)
            | ast::Stmt::AugAssign(_)
            | ast::Stmt::Raise(_)
            | ast::Stmt::Assert(_)
            | ast::Stmt::Import(_)
            | ast::Stmt::ImportFrom(_)
            | ast::Stmt::Global(_)
            | ast::Stmt::Nonlocal(_)
            | ast::Stmt::Expr(_)
            | ast::Stmt::Pass(_)
            | ast::Stmt::Break(_)
            | ast::Stmt::Continue(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustpython_parser::Parse;

    fn digest(value: &impl CanonicalAst) -> blake3::Hash {
        let mut h = blake3::Hasher::new();
        value.encode(&mut h);
        h.finalize()
    }

    #[test]
    fn all_expression_contexts_and_independent_vectors_are_encoded() {
        let mut expressions = vec!["x", "x.y", "x[0]", "[x]", "(x,)"]
            .into_iter()
            .map(|s| ast::Expr::parse(s, "fixture").unwrap())
            .collect::<Vec<_>>();
        expressions.push(
            ast::ExprStarred {
                range: Default::default(),
                value: Box::new(ast::Expr::parse("x", "fixture").unwrap()),
                ctx: ast::ExprContext::Load,
            }
            .into(),
        );
        for mut expr in expressions {
            let load = digest(&expr);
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
                assert_ne!(load, digest(&expr));
            }
        }
        // Even unequal vector lengths must not silently truncate via zip().
        let mut dict = ast::Expr::parse("{'a': 1}", "fixture").unwrap();
        let before = digest(&dict);
        if let ast::Expr::Dict(d) = &mut dict {
            d.values.push(ast::Expr::parse("2", "fixture").unwrap());
        }
        assert_ne!(before, digest(&dict));
        let a = ast::Constant::Tuple(vec![
            ast::Constant::Tuple(vec![ast::Constant::Int(1.into())]),
            ast::Constant::Int(2.into()),
        ]);
        let b = ast::Constant::Tuple(vec![ast::Constant::Tuple(vec![
            ast::Constant::Int(1.into()),
            ast::Constant::Int(2.into()),
        ])]);
        assert_ne!(digest(&a), digest(&b));
    }
}
