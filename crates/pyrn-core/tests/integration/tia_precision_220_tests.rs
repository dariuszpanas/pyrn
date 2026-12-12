use std::collections::BTreeMap;

use pyrn_core::{
    CacheSafety, ChangedFileSpec, ConfidenceTier, DependencyGraph, DynamicTestTrace,
    DynamicTraceFile, DynamicTraceIndex, GraphConfig, InMemoryTree, PyrnConfig,
};

fn cfg_of(tree: &InMemoryTree) -> GraphConfig {
    GraphConfig::from_project(PyrnConfig::from_tree(tree))
}

fn impacted_files(
    graph: &DependencyGraph,
    specs: &[ChangedFileSpec],
    tier: ConfidenceTier,
) -> Vec<String> {
    let mut files: Vec<String> = graph
        .compute_impact_with_symbols(specs, tier)
        .impacted
        .into_iter()
        .map(|it| it.test_file)
        .collect();
    files.sort();
    files
}

fn make_trace(backend: &str, tests: Vec<DynamicTestTrace>) -> DynamicTraceIndex {
    DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        schema_version: 2,
        python_version: "3.12".to_owned(),
        monitoring_backend: backend.to_owned(),
        tests,
        ..DynamicTraceFile::default()
    })
}

#[test]
fn subprocess_trace_selects_only_its_file_without_argument_paths() {
    // An external fixture can spawn a child without a visible process call in the tree.
    let mut tree = InMemoryTree::default();
    let file = "tests/test_process.py";
    tree.insert(file, b"def test_run(child): pass\n".to_vec());
    tree.insert("tests/test_other.py", b"def test_other(): pass\n".to_vec());
    tree.insert("input.txt", b"changed".to_vec());
    tree.insert("helper.py", b"# comment\n".to_vec());
    let mut config = cfg_of(&tree);
    config.unknown_path_policy = pyrn_core::UnknownPathPolicy::MappedOnly;
    config.project.tia_exclude.push("excluded.txt".to_owned());
    let trace = make_trace(
        "pyrn-worker.sys.monitoring+audit+environ",
        vec![DynamicTestTrace {
            nodeid: format!("{file}::test_run"),
            file_path: file.to_owned(),
            outcome: "passed".to_owned(),
            taint_reasons: vec!["dynamic:subprocess.Popen".to_owned()],
            ..DynamicTestTrace::default()
        }],
    );
    let graph = DependencyGraph::build(&tree, Some(&trace), config);
    for tier in [
        ConfidenceTier::StrictImpacted,
        ConfidenceTier::TransitiveImpacted,
    ] {
        for edit in [
            ChangedFileSpec::all("input.txt"),
            ChangedFileSpec::deleted("removed.txt"),
            ChangedFileSpec::with_symbols("helper.py", pyrn_core::ChangedSymbols::None),
        ] {
            assert_eq!(impacted_files(&graph, &[edit], tier), vec![file]);
        }
        assert!(impacted_files(&graph, &[], tier).is_empty());
        assert!(impacted_files(&graph, &[ChangedFileSpec::all("excluded.txt")], tier).is_empty());
    }
}

#[test]
fn issue_220_lexical_and_existence_asset_io_precision_and_fail_closed_guards() {
    let mut tree = InMemoryTree::default();
    tree.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    tree.insert("README.md", b"# demo\n".to_vec());
    tree.insert("requirements.txt", b"pytest==8.0.0\n".to_vec());
    tree.insert(
        "tests/test_leaf.py",
        b"def test_leaf():\n    assert 1 == 1\n".to_vec(),
    );
    tree.insert(
        "pkg_lex.py",
        b"import os\nimport posixpath\nimport ntpath\ndef norm(p):\n    return (os.path.abspath(p), posixpath.abspath(p), ntpath.abspath(p))\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_lex.py",
        b"from pkg_lex import norm\ndef test_lex():\n    assert norm('x')\n".to_vec(),
    );
    tree.insert(
        "pkg_exist.py",
        b"import os\nfrom pathlib import Path\ndef check(p):\n    return os.path.isdir(p) or os.path.isfile(p) or os.path.exists(p) or os.path.realpath(p) or Path(p).resolve() or Path(p).is_file()\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_exist.py",
        b"from pkg_exist import check\ndef test_exist():\n    assert check('x') is not None\n"
            .to_vec(),
    );
    tree.insert(
        "pkg_stat.py",
        b"import os\ndef size(p):\n    return os.stat(p).st_size\n".to_vec(),
    );
    tree.insert(
        "tests/test_stat.py",
        b"from pkg_stat import size\ndef test_stat():\n    assert callable(size)\n".to_vec(),
    );
    tree.insert(
        "pkg_access.py",
        b"import os\ndef ok(p):\n    return os.access(p, os.X_OK)\n".to_vec(),
    );
    tree.insert(
        "tests/test_access.py",
        b"from pkg_access import ok\ndef test_access():\n    assert callable(ok)\n".to_vec(),
    );
    tree.insert(
        "pkg_samefile.py",
        b"import os\ndef same(a, b):\n    return os.path.samefile(a, b)\n".to_vec(),
    );
    tree.insert(
        "tests/test_samefile.py",
        b"from pkg_samefile import same\ndef test_samefile():\n    assert callable(same)\n"
            .to_vec(),
    );

    let g = DependencyGraph::build(&tree, None, cfg_of(&tree));

    // Lexical `abspath` retains `uses_unresolvable_asset_io` and CAS `call:reflect.fs.abspath` taint.
    assert!(g.py_files["pkg_lex.py"].uses_unresolvable_asset_io);
    assert!(g.py_files["pkg_lex.py"].uses_unresolvable_lexical_asset_io);
    assert!(!g.py_files["pkg_lex.py"].uses_unresolvable_content_asset_io);
    let env = BTreeMap::new();
    let lex_rec = g
        .compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
        .into_iter()
        .find(|k| k.nodeid == "tests/test_lex.py::test_lex")
        .unwrap();
    assert!(matches!(
        lex_rec.safety,
        CacheSafety::TaintedAlwaysRun { ref reasons }
            if reasons.iter().any(|r| r == "call:reflect.fs.abspath")
    ));

    // Content-only edit on README.md skips lexical AND existence-only probes, but retains stat/access/samefile.
    let readme_cor = ChangedFileSpec::all("README.md").with_content_only_regular_edit(true);
    let hit_cor = impacted_files(&g, &[readme_cor], ConfidenceTier::StrictImpacted);
    assert_eq!(
        hit_cor,
        vec![
            "tests/test_access.py",
            "tests/test_samefile.py",
            "tests/test_stat.py",
        ]
    );

    // Leaf test content-only edit selects only itself + stat/access/samefile (not test_lex or test_exist).
    let leaf_cor = ChangedFileSpec::all("tests/test_leaf.py").with_content_only_regular_edit(true);
    let hit_leaf = impacted_files(&g, &[leaf_cor], ConfidenceTier::StrictImpacted);
    assert_eq!(
        hit_leaf,
        vec![
            "tests/test_access.py",
            "tests/test_leaf.py",
            "tests/test_samefile.py",
            "tests/test_stat.py",
        ]
    );

    // Default `ChangedFileSpec::all` (`is_content_only_regular_edit == false`) MUST fail closed for existence probes.
    let hit_default = impacted_files(
        &g,
        &[ChangedFileSpec::all("README.md")],
        ConfidenceTier::StrictImpacted,
    );
    assert!(hit_default.contains(&"tests/test_exist.py".to_owned()));
    assert!(!hit_default.contains(&"tests/test_lex.py".to_owned()));

    // Deleted specs force `is_content_only_regular_edit == false` and keep existence probes selected.
    let del_spec = ChangedFileSpec::deleted("README.md").with_content_only_regular_edit(true);
    assert!(!del_spec.is_content_only_regular_edit);
    let hit_del = impacted_files(&g, &[del_spec], ConfidenceTier::StrictImpacted);
    assert!(hit_del.contains(&"tests/test_exist.py".to_owned()));

    // Global manifest triggers (`requirements.txt`, #187) remain FullVerified even on content-only edit.
    let req_spec = ChangedFileSpec::all("requirements.txt").with_content_only_regular_edit(true);
    let req_imp = g.compute_impact_with_symbols(&[req_spec], ConfidenceTier::StrictImpacted);
    assert_eq!(req_imp.effective_tier, ConfidenceTier::FullVerified);
    assert_eq!(req_imp.impacted_test_files, req_imp.total_test_files);
}

#[test]
fn issue_220_symbol_scoped_dynamic_reachability_and_eager_fail_closed_guards() {
    let mut tree = InMemoryTree::default();
    tree.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    tree.insert("README.md", b"# starlette-style\n".to_vec());
    tree.insert(
        "responses.py",
        b"import os\n\nclass Response:\n    media_type: str | None = None\n    charset = 'utf-8'\n    def render(self, body):\n        return body\n\nclass FileResponse(Response):\n    chunk_size = 64 * 1024\n    async def __call__(self, path):\n        return os.stat(path)\n"
            .to_vec(),
    );
    tree.insert(
        "err_mw.py",
        b"import inspect\nfrom responses import Response\ndef fmt(tb):\n    return (Response, inspect.getinnerframes(tb))\n"
            .to_vec(),
    );
    tree.insert(
        "dyn_ns.py",
        b"def fetch(obj, key):\n    return getattr(obj, key)\n".to_vec(),
    );
    tree.insert(
        "tests/test_plain.py",
        b"from responses import Response\nfrom err_mw import fmt\ndef test_plain():\n    assert Response().render(b'ok') == b'ok' and callable(fmt)\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_file.py",
        b"from responses import FileResponse\ndef test_file():\n    assert callable(FileResponse)\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_unres_ns.py",
        b"from responses import Response\nfrom dyn_ns import fetch\ndef test_ns():\n    assert Response and callable(fetch)\n"
            .to_vec(),
    );

    let g = DependencyGraph::build(&tree, None, cfg_of(&tree));
    assert!(!g.py_files["responses.py"].module_content_asset_io);
    assert!(
        g.py_files["responses.py"]
            .symbol_content_asset_io
            .contains("FileResponse.__call__")
    );

    // Under StrictImpacted, `test_plain` (even with `inspect.getinnerframes`) skips `FileResponse`'s `os.stat`,
    // while `test_file` (imports `FileResponse`) and `test_unres_ns` (`uses_unresolved_namespace`) are selected.
    let strict_hits = impacted_files(
        &g,
        &[ChangedFileSpec::all("README.md").with_content_only_regular_edit(true)],
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(
        strict_hits,
        vec!["tests/test_file.py", "tests/test_unres_ns.py"]
    );

    // Under TransitiveImpacted, symbol pruning is disabled so `test_plain` is conservatively selected.
    let trans_hits = impacted_files(
        &g,
        &[ChangedFileSpec::all("README.md").with_content_only_regular_edit(true)],
        ConfidenceTier::TransitiveImpacted,
    );
    assert_eq!(
        trans_hits,
        vec![
            "tests/test_file.py",
            "tests/test_plain.py",
            "tests/test_unres_ns.py",
        ]
    );

    // Adversarial eager cases MUST remain module-level fail-closed even when an unrelated symbol is imported.
    let eager_cases: &[(&str, &str)] = &[
        (
            "imported_base_init_subclass",
            "import os\nfrom foreign import Base\nclass Ok:\n    pass\nclass Sub(Base):\n    def m(self, p):\n        return os.stat(p)\n",
        ),
        (
            "custom_metaclass",
            "import os\nclass Meta(type):\n    pass\nclass Ok:\n    pass\nclass Sub(metaclass=Meta):\n    def m(self, p):\n        return os.stat(p)\n",
        ),
        (
            "decorated_class",
            "import os\ndef reg(c):\n    return c\nclass Ok:\n    pass\n@reg\nclass Sub:\n    def m(self, p):\n        return os.stat(p)\n",
        ),
        (
            "class_body_invokes_method",
            "import os\nclass Ok:\n    pass\nclass Sub:\n    def m(p):\n        return os.stat(p)\n    VAL = m('README.md')\n",
        ),
        (
            "unknown_fn_decorator",
            "import os\ndef reg(f):\n    return f\nclass Ok:\n    pass\n@reg\ndef run(p):\n    return os.stat(p)\n",
        ),
        (
            "preamble_called_fn",
            "import os\nclass Ok:\n    pass\ndef helper(p):\n    return os.stat(p)\nVAL = helper('README.md')\n",
        ),
        (
            "lazy_default_escape",
            "import os\nclass Ok:\n    pass\ndef f(fn=os.stat):\n    return fn\n",
        ),
        (
            "pytest_hook",
            "import os\nclass Ok:\n    pass\ndef pytest_configure(cfg):\n    return os.stat(str(cfg))\n",
        ),
        (
            "setup_module_hook",
            "import os\nclass Ok:\n    pass\ndef setup_module(m):\n    return os.stat(str(m))\n",
        ),
    ];
    for &(label, mod_src) in eager_cases {
        let mut t = InMemoryTree::default();
        t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        t.insert("README.md", b"# x\n".to_vec());
        t.insert("foreign.py", b"class Base:\n    pass\n".to_vec());
        t.insert("mod_eager.py", mod_src.as_bytes().to_vec());
        t.insert(
            "tests/test_ok.py",
            b"from mod_eager import Ok\ndef test_ok():\n    assert Ok\n".to_vec(),
        );
        let eg = DependencyGraph::build(&t, None, cfg_of(&t));
        let hits = impacted_files(
            &eg,
            &[ChangedFileSpec::all("README.md").with_content_only_regular_edit(true)],
            ConfidenceTier::StrictImpacted,
        );
        assert_eq!(
            hits,
            vec!["tests/test_ok.py"],
            "eager case {label} must stay fail-closed module-level"
        );
    }

    // `if __name__ == "__main__":` must not leak dynamic flags.
    let mut main_t = InMemoryTree::default();
    main_t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    main_t.insert("README.md", b"# x\n".to_vec());
    main_t.insert(
        "cli_main.py",
        b"import os, sys\ndef safe():\n    return 1\nif __name__ == '__main__':\n    def run(p):\n        return os.stat(p)\n    run(sys.argv[1])\n"
            .to_vec(),
    );
    main_t.insert(
        "tests/test_m.py",
        b"from cli_main import safe\ndef test_m():\n    assert safe() == 1\n".to_vec(),
    );
    let mg = DependencyGraph::build(&main_t, None, cfg_of(&main_t));
    assert!(!mg.py_files["cli_main.py"].uses_unresolvable_asset_io);
    assert!(!mg.py_files["cli_main.py"].uses_unresolvable_content_asset_io);
    assert!(mg.py_files["cli_main.py"].fn_dynamic_sites.is_empty());
    assert!(
        impacted_files(
            &mg,
            &[ChangedFileSpec::all("README.md")],
            ConfidenceTier::StrictImpacted
        )
        .is_empty()
    );
}

#[test]
fn issue_419_computed_pathlib_read_selects_its_caller_until_audited() {
    let mut tree = InMemoryTree::default();
    tree.insert("docs/guide.md", b"updated".to_vec());
    tree.insert("docs/unrelated.md", b"other".to_vec());
    tree.insert(
        "demo.py",
        b"from pathlib import Path\ndef show(name): return Path(name).read_text()\ndef up(): return 'ready'\n".to_vec(),
    );
    tree.insert(
        "tests/test_reader.py",
        b"import os\nfrom demo import show\ndef test_doc(): assert show(os.environ['APP_DOC_NAME']) == 'guide'\n".to_vec(),
    );
    tree.insert(
        "tests/test_up.py",
        b"from demo import up\ndef test_up(): assert up() == 'ready'\n".to_vec(),
    );
    tree.insert(
        "tests/test_outside.py",
        b"def test_other(): pass\n".to_vec(),
    );

    let strict = ConfidenceTier::StrictImpacted;
    let changed = |path: &str| ChangedFileSpec::all(path).with_content_only_regular_edit(true);
    let reader = "tests/test_reader.py";
    let graph = DependencyGraph::build(&tree, None, cfg_of(&tree));
    let parsed = &graph.py_files["demo.py"];
    assert!(parsed.symbol_audited_asset_io.contains("show"));
    assert!(!parsed.module_audited_asset_io);
    assert!(!parsed.has_checkout_sensitive_asset_io());
    for path in ["docs/guide.md", "docs/unrelated.md"] {
        assert_eq!(
            impacted_files(&graph, &[changed(path)], strict),
            vec![reader]
        );
    }
    let mut deleted = tree.clone();
    deleted.remove("docs/guide.md");
    let after_delete = DependencyGraph::build(&deleted, None, cfg_of(&deleted));
    assert_eq!(
        impacted_files(
            &after_delete,
            &[ChangedFileSpec::deleted("docs/guide.md")],
            strict
        ),
        vec![reader]
    );

    // A clean audit replaces the unresolved read with the observed path.
    // A gap in coverage must keep the conservative fallback.
    let trace = |taint_reasons| {
        make_trace(
            "pyrn-worker.sys.monitoring+audit+environ+symbols",
            vec![DynamicTestTrace {
                nodeid: format!("{reader}::test_doc"),
                file_path: reader.to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec![reader.to_owned(), "demo.py".to_owned()],
                executed_symbols: vec![format!("{reader}::test_doc"), "demo.py::show".to_owned()],
                read_assets: vec!["docs/guide.md".to_owned()],
                taint_reasons,
                ..DynamicTestTrace::default()
            }],
        )
    };
    let clean = DependencyGraph::build(&tree, Some(&trace(vec![])), cfg_of(&tree));
    assert_eq!(
        impacted_files(&clean, &[changed("docs/guide.md")], strict),
        vec![reader]
    );
    assert!(impacted_files(&clean, &[changed("docs/unrelated.md")], strict).is_empty());
    let gap = trace(vec!["dynamic:external_file_read".to_owned()]);
    let incomplete = DependencyGraph::build(&tree, Some(&gap), cfg_of(&tree));
    assert_eq!(
        impacted_files(&incomplete, &[changed("docs/unrelated.md")], strict),
        vec![reader]
    );
}

#[test]
fn issue_419_pathlib_read_receivers_modes_and_alias_scope() {
    let parse = |body: &str| {
        let src = format!(
            "from pathlib import Path as P\nimport pathlib\ndef fetch(name):\n    {body}\n"
        );
        let parsed =
            pyrn_core::parse_python_file("helper.py", src.as_bytes(), "", &PyrnConfig::default());
        assert!(!parsed.parse_fallback, "{body}");
        parsed
    };
    for body in [
        "return P(name).read_text(encoding='utf-8')",
        "return pathlib.Path(name).read_bytes()",
        "return (P('docs') / name).read_text()",
        "p = P(name)\n    other = p\n    return other.read_bytes()",
        "return P(name).open()",
        "return P(name).open('rb')",
        "return P(name).open(mode='a+')",
        "return P(name).open(mode=name)",
    ] {
        let parsed = parse(body);
        assert!(parsed.symbol_audited_asset_io.contains("fetch"), "{body}");
        assert!(!parsed.uses_unresolvable_content_asset_io, "{body}");
    }
    for body in [
        "return P(name)",
        "return P(name).write_text('new')",
        "return P(name).open(mode='wb')",
        "return P(name).open('a')",
        "return name.read_text()",
        "return name.open('r')",
        "return P('docs/guide.md').read_text(encoding=name)",
        "return (pathlib.Path('docs') / 'guide.md').read_bytes()",
        "p = P('docs/guide.md')\n    return p.open()",
        "p = P(name)\ndef other(p): return p.read_text()",
    ] {
        assert!(!parse(body).uses_unresolvable_audited_asset_io, "{body}");
    }
    let scoped = parse(
        "pass\np = P('docs/guide.md')\ndef dynamic(name):\n    p = P(name)\n    return p.read_text()\ndef literal(): return p.read_text()",
    );
    for other in ["P(name).exists()", "import glob\n    glob.glob(name)"] {
        let mixed = parse(&format!("P(name).read_bytes()\n    {other}"));
        assert!(mixed.has_checkout_sensitive_asset_io(), "{other}");
    }
    assert!(scoped.symbol_audited_asset_io.contains("dynamic"));
    assert!(!scoped.symbol_audited_asset_io.contains("literal"));
    assert!(
        scoped
            .asset_path_refs
            .iter()
            .any(|path| path == "docs/guide.md")
    );
}

#[test]
fn issue_419_builtin_open_tracks_computed_read_arguments_only() {
    let mut tree = InMemoryTree::default();
    tree.insert("docs/guide.md", b"updated".to_vec());
    tree.insert("docs/unrelated.md", b"other".to_vec());
    tree.insert(
        "demo.py",
        b"def show(name): return open(name).read()\ndef up(): return 'ready'\n".to_vec(),
    );
    tree.insert(
        "tests/test_reader.py",
        b"import os\nfrom demo import show\ndef test_doc(): assert show(os.environ['APP_DOC_NAME']) == 'guide'\n".to_vec(),
    );
    tree.insert(
        "tests/test_up.py",
        b"from demo import up\ndef test_up(): assert up() == 'ready'\n".to_vec(),
    );
    let graph = DependencyGraph::build(&tree, None, cfg_of(&tree));
    assert_eq!(
        impacted_files(
            &graph,
            &[ChangedFileSpec::all("docs/guide.md")],
            ConfidenceTier::StrictImpacted
        ),
        vec!["tests/test_reader.py"]
    );

    for (src, dynamic) in [
        ("def f(name): return open(file=name, mode='rb')", true),
        ("def f(name): return open(name, 'r+')", true),
        ("def f(name, mode): return open(name, mode)", true),
        ("def f(name): return open(name, 'w')", false),
        ("def f(name): return open(name, mode='xb')", false),
        ("def f(open, name): return open(name)", false),
        (
            "def open(x): return x\ndef f(name): return open(name)",
            false,
        ),
        (
            "from other import open\ndef f(name): return open(name)",
            false,
        ),
        ("def f(obj, name): return obj.open(name)", false),
        ("def f(): return open(0)", false),
        ("def f(): return open(file='docs/guide.md')", false),
        (
            "import os\ndef f(): return open(os.path.join('docs', 'guide.md'))",
            false,
        ),
        (
            "from pathlib import Path\ndef f(): return open(Path('docs') / 'guide.md')",
            false,
        ),
    ] {
        let parsed =
            pyrn_core::parse_python_file("helper.py", src.as_bytes(), "", &PyrnConfig::default());
        assert!(!parsed.parse_fallback, "{src}");
        assert_eq!(parsed.uses_unresolvable_audited_asset_io, dynamic, "{src}");
    }
}

#[test]
fn issue_220_verified_trace_discharge_positive_and_negative_controls() {
    const AUDIT_BACKEND: &str = "pyrn-worker.sys.monitoring+audit+environ";
    const SYM_BACKEND: &str = "pyrn-worker.sys.monitoring+audit+environ+symbols";

    let mut base = InMemoryTree::default();
    base.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    base.insert("README.md", b"# docs\n".to_vec());
    base.insert("data.txt", b"hello\n".to_vec());
    base.insert("sub/item.txt", b"item\n".to_vec());
    base.insert("other.py", b"VALUE = 1\n".to_vec());
    base.insert(
        "lazy_mod.py",
        b"import ctypes, glob, importlib, os, subprocess\n\ndef load_dyn(name):\n    return importlib.import_module(name)\n\ndef stat_dyn(p):\n    return os.stat(p)\n\ndef run_proc(cmd):\n    return subprocess.run(cmd)\n\ndef find_files(pat):\n    return glob.glob(pat)\n\ndef loader():\n    return ctypes.LibraryLoader(ctypes.WinDLL)\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_traced.py",
        b"import lazy_mod\ndef test_one():\n    assert lazy_mod is not None\n".to_vec(),
    );
    base.insert(
        "tests/test_other.py",
        b"import other\ndef test_other():\n    assert other.VALUE == 1\n".to_vec(),
    );

    // 1. Positive `+audit` discharge when `lazy_mod` never executed (benign `dynamic:environ_iter` allowed).
    let good_audit = make_trace(
        AUDIT_BACKEND,
        vec![DynamicTestTrace {
            nodeid: "tests/test_traced.py::test_one".to_owned(),
            file_path: "tests/test_traced.py".to_owned(),
            outcome: "passed".to_owned(),
            executed_py_files: vec!["tests/test_traced.py".to_owned()],
            read_assets: vec!["data.txt".to_owned()],
            listed_dirs: vec!["sub".to_owned()],
            taint_reasons: vec!["dynamic:environ_iter".to_owned()],
            ..DynamicTestTrace::default()
        }],
    );
    let g_good = DependencyGraph::build(&base, Some(&good_audit), cfg_of(&base));
    assert!(
        impacted_files(
            &g_good,
            &[ChangedFileSpec::all("README.md")],
            ConfidenceTier::StrictImpacted
        )
        .is_empty()
    );
    assert_eq!(
        impacted_files(
            &g_good,
            &[ChangedFileSpec::all("other.py")],
            ConfidenceTier::StrictImpacted
        ),
        vec!["tests/test_other.py"]
    );
    // Recorded `read_assets` and `listed_dirs` edges STILL trigger selection!
    assert_eq!(
        impacted_files(
            &g_good,
            &[ChangedFileSpec::all("data.txt")],
            ConfidenceTier::StrictImpacted
        ),
        vec!["tests/test_traced.py"]
    );
    assert_eq!(
        impacted_files(
            &g_good,
            &[ChangedFileSpec::all("sub/item.txt")],
            ConfidenceTier::StrictImpacted
        ),
        vec!["tests/test_traced.py"]
    );

    // 2. Module-level `ctypes.WinDLL` escape and `subprocess.run` are PEP 578 audited -> discharged cleanly
    //    when zero runtime ctypes/subprocess taints exist, fail closed when `dynamic:ctypes.dlopen` fires.
    let mut aud_tree = InMemoryTree::default();
    aud_tree.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    aud_tree.insert("README.md", b"# x\n".to_vec());
    aud_tree.insert(
        "win_mod.py",
        b"import ctypes, subprocess\nwindll = ctypes.LibraryLoader(ctypes.WinDLL)\ndef run(c):\n    return subprocess.run(c)\n"
            .to_vec(),
    );
    aud_tree.insert(
        "tests/test_w.py",
        b"import win_mod\ndef test_w():\n    assert win_mod is not None\n".to_vec(),
    );
    let clean_w = make_trace(
        AUDIT_BACKEND,
        vec![DynamicTestTrace {
            nodeid: "tests/test_w.py::test_w".to_owned(),
            file_path: "tests/test_w.py".to_owned(),
            outcome: "passed".to_owned(),
            executed_py_files: vec!["tests/test_w.py".to_owned(), "win_mod.py".to_owned()],
            ..DynamicTestTrace::default()
        }],
    );
    let gw_clean = DependencyGraph::build(&aud_tree, Some(&clean_w), cfg_of(&aud_tree));
    assert!(
        impacted_files(
            &gw_clean,
            &[ChangedFileSpec::all("README.md")],
            ConfidenceTier::StrictImpacted
        )
        .is_empty()
    );
    let tainted_w = make_trace(
        AUDIT_BACKEND,
        vec![DynamicTestTrace {
            nodeid: "tests/test_w.py::test_w".to_owned(),
            file_path: "tests/test_w.py".to_owned(),
            outcome: "passed".to_owned(),
            executed_py_files: vec!["tests/test_w.py".to_owned(), "win_mod.py".to_owned()],
            taint_reasons: vec!["dynamic:ctypes.dlopen".to_owned()],
            ..DynamicTestTrace::default()
        }],
    );
    let gw_tainted = DependencyGraph::build(&aud_tree, Some(&tainted_w), cfg_of(&aud_tree));
    assert_eq!(
        impacted_files(
            &gw_tainted,
            &[ChangedFileSpec::all("README.md")],
            ConfidenceTier::StrictImpacted
        ),
        vec!["tests/test_w.py"]
    );

    // 3. Negative fail-closed controls under `+audit`.
    let fail_closed_traces: Vec<(&str, DynamicTraceIndex)> = vec![
        (
            "unverified_backend",
            make_trace(
                "pyrn-worker.sys.monitoring",
                vec![DynamicTestTrace {
                    nodeid: "tests/test_traced.py::test_one".to_owned(),
                    file_path: "tests/test_traced.py".to_owned(),
                    outcome: "passed".to_owned(),
                    ..DynamicTestTrace::default()
                }],
            ),
        ),
        (
            "gap_taint_daemon",
            make_trace(
                AUDIT_BACKEND,
                vec![DynamicTestTrace {
                    nodeid: "tests/test_traced.py::test_one".to_owned(),
                    file_path: "tests/test_traced.py".to_owned(),
                    outcome: "passed".to_owned(),
                    taint_reasons: vec!["dynamic:daemon_untraced_imports".to_owned()],
                    ..DynamicTestTrace::default()
                }],
            ),
        ),
        (
            "runtime_subprocess_taint",
            make_trace(
                AUDIT_BACKEND,
                vec![DynamicTestTrace {
                    nodeid: "tests/test_traced.py::test_one".to_owned(),
                    file_path: "tests/test_traced.py".to_owned(),
                    outcome: "passed".to_owned(),
                    taint_reasons: vec!["dynamic:subprocess.Popen".to_owned()],
                    ..DynamicTestTrace::default()
                }],
            ),
        ),
        (
            "runtime_symlink_taint",
            make_trace(
                AUDIT_BACKEND,
                vec![DynamicTestTrace {
                    nodeid: "tests/test_traced.py::test_one".to_owned(),
                    file_path: "tests/test_traced.py".to_owned(),
                    outcome: "passed".to_owned(),
                    taint_reasons: vec!["dynamic:symlink_read".to_owned()],
                    ..DynamicTestTrace::default()
                }],
            ),
        ),
        (
            "failed_outcome",
            make_trace(
                AUDIT_BACKEND,
                vec![DynamicTestTrace {
                    nodeid: "tests/test_traced.py::test_one".to_owned(),
                    file_path: "tests/test_traced.py".to_owned(),
                    outcome: "failed".to_owned(),
                    ..DynamicTestTrace::default()
                }],
            ),
        ),
        (
            "skipped_outcome",
            make_trace(
                AUDIT_BACKEND,
                vec![DynamicTestTrace {
                    nodeid: "tests/test_traced.py::test_one".to_owned(),
                    file_path: "tests/test_traced.py".to_owned(),
                    outcome: "skipped".to_owned(),
                    ..DynamicTestTrace::default()
                }],
            ),
        ),
        (
            "unindexed_executed_py",
            make_trace(
                AUDIT_BACKEND,
                vec![DynamicTestTrace {
                    nodeid: "tests/test_traced.py::test_one".to_owned(),
                    file_path: "tests/test_traced.py".to_owned(),
                    outcome: "passed".to_owned(),
                    executed_py_files: vec!["missing_runtime.py".to_owned()],
                    ..DynamicTestTrace::default()
                }],
            ),
        ),
        (
            "unindexed_read_asset",
            make_trace(
                AUDIT_BACKEND,
                vec![DynamicTestTrace {
                    nodeid: "tests/test_traced.py::test_one".to_owned(),
                    file_path: "tests/test_traced.py".to_owned(),
                    outcome: "passed".to_owned(),
                    read_assets: vec!["missing_probe.cfg".to_owned()],
                    ..DynamicTestTrace::default()
                }],
            ),
        ),
        (
            "executed_unaudited_stat_without_symbols",
            make_trace(
                AUDIT_BACKEND,
                vec![DynamicTestTrace {
                    nodeid: "tests/test_traced.py::test_one".to_owned(),
                    file_path: "tests/test_traced.py".to_owned(),
                    outcome: "passed".to_owned(),
                    executed_py_files: vec![
                        "tests/test_traced.py".to_owned(),
                        "lazy_mod.py".to_owned(),
                    ],
                    ..DynamicTestTrace::default()
                }],
            ),
        ),
    ];
    for (label, tr) in fail_closed_traces {
        let g = DependencyGraph::build(&base, Some(&tr), cfg_of(&base));
        assert_eq!(
            impacted_files(
                &g,
                &[ChangedFileSpec::all("README.md")],
                ConfidenceTier::StrictImpacted
            ),
            vec!["tests/test_traced.py"],
            "control {label} must fail closed"
        );
    }

    // 4. Partial file coverage (1 of 2 static tests traced) MUST fail closed.
    let mut partial = base.clone();
    partial.insert(
        "tests/test_traced.py",
        b"import lazy_mod\ndef test_one():\n    assert lazy_mod\ndef test_two():\n    assert lazy_mod\n"
            .to_vec(),
    );
    let g_part = DependencyGraph::build(&partial, Some(&good_audit), cfg_of(&partial));
    assert_eq!(
        impacted_files(
            &g_part,
            &[ChangedFileSpec::all("README.md")],
            ConfidenceTier::StrictImpacted
        ),
        vec!["tests/test_traced.py"]
    );

    // 5. Cross-module import-time eager call (`eager_caller.py` calling `lazy_mod.stat_dyn`) MUST fail
    //    closed under `+audit` without `+symbols`.
    let mut eager_cross = base.clone();
    eager_cross.insert(
        "eager_caller.py",
        b"from lazy_mod import stat_dyn\nRES = stat_dyn('README.md')\n".to_vec(),
    );
    eager_cross.insert(
        "tests/test_traced.py",
        b"import eager_caller\ndef test_one():\n    assert eager_caller\n".to_vec(),
    );
    let g_cross = DependencyGraph::build(&eager_cross, Some(&good_audit), cfg_of(&eager_cross));
    assert_eq!(
        impacted_files(
            &g_cross,
            &[ChangedFileSpec::all("README.md")],
            ConfidenceTier::StrictImpacted
        ),
        vec!["tests/test_traced.py"]
    );

    // 6. `parse_fallback` is NEVER discharged even under verified `+symbols` trace.
    let mut fb_tree = InMemoryTree::default();
    fb_tree.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    fb_tree.insert("README.md", b"# x\n".to_vec());
    fb_tree.insert("broken.py", b"def broken(:\n    pass\n".to_vec());
    fb_tree.insert(
        "tests/test_fb.py",
        b"import broken\ndef test_fb():\n    assert True\n".to_vec(),
    );
    let fb_tr = make_trace(
        SYM_BACKEND,
        vec![DynamicTestTrace {
            nodeid: "tests/test_fb.py::test_fb".to_owned(),
            file_path: "tests/test_fb.py".to_owned(),
            outcome: "passed".to_owned(),
            executed_py_files: vec!["tests/test_fb.py".to_owned()],
            executed_symbols: vec!["tests/test_fb.py::test_fb".to_owned()],
            ..DynamicTestTrace::default()
        }],
    );
    let g_fb = DependencyGraph::build(&fb_tree, Some(&fb_tr), cfg_of(&fb_tree));
    assert_eq!(
        impacted_files(
            &g_fb,
            &[ChangedFileSpec::all("README.md")],
            ConfidenceTier::StrictImpacted
        ),
        vec!["tests/test_fb.py"]
    );

    // 7. `+symbols` method-level qualname discharge (including decorated functions and `bare_os_with_escaped_dyn_attr`).
    let mut sym_tree = InMemoryTree::default();
    sym_tree.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    sym_tree.insert("README.md", b"# x\n".to_vec());
    sym_tree.insert(
        "app_cfg.py",
        b"import os\ndef cmd_dec(f):\n    return f\ndef sink(x):\n    return x\nclass Config(dict):\n    def __init__(self):\n        super().__init__()\n    def from_pyfile(self, src):\n        def inner():\n            return exec(src)\n        return inner()\nclass App:\n    def __init__(self):\n        sink(os)\n    def __init_subclass__(cls, name=''):\n        sink(getattr(cls, name))\n@cmd_dec\ndef shell_cmd(code):\n    return eval(code)\n"
            .to_vec(),
    );
    sym_tree.insert(
        "tests/test_sym.py",
        b"from app_cfg import App, Config, shell_cmd\ndef test_s():\n    assert Config() is not None and App and shell_cmd\n"
            .to_vec(),
    );
    let sym_clean = make_trace(
        SYM_BACKEND,
        vec![DynamicTestTrace {
            nodeid: "tests/test_sym.py::test_s".to_owned(),
            file_path: "tests/test_sym.py".to_owned(),
            outcome: "passed".to_owned(),
            executed_py_files: vec!["tests/test_sym.py".to_owned(), "app_cfg.py".to_owned()],
            executed_symbols: vec![
                "tests/test_sym.py::test_s".to_owned(),
                "app_cfg.py::<module>".to_owned(),
                "app_cfg.py::Config.__init__".to_owned(),
                "app_cfg.py::App.__init__".to_owned(),
            ],
            ..DynamicTestTrace::default()
        }],
    );
    let gs_clean = DependencyGraph::build(&sym_tree, Some(&sym_clean), cfg_of(&sym_tree));
    assert!(gs_clean.py_files["app_cfg.py"].has_bare_os_escape);
    assert!(
        gs_clean.py_files["app_cfg.py"]
            .fn_escaped_dyn_reflect
            .contains("App.__init_subclass__")
    );
    assert!(
        impacted_files(
            &gs_clean,
            &[ChangedFileSpec::all("README.md")],
            ConfidenceTier::StrictImpacted
        )
        .is_empty(),
        "+symbols must discharge unexecuted Config.from_pyfile, decorated shell_cmd, and App.__init_subclass__"
    );

    // Executing nested closure `Config.from_pyfile.<locals>.inner` MUST fail closed and select `test_sym.py`.
    let sym_hit_nested = make_trace(
        SYM_BACKEND,
        vec![DynamicTestTrace {
            nodeid: "tests/test_sym.py::test_s".to_owned(),
            file_path: "tests/test_sym.py".to_owned(),
            outcome: "passed".to_owned(),
            executed_py_files: vec!["tests/test_sym.py".to_owned(), "app_cfg.py".to_owned()],
            executed_symbols: vec![
                "tests/test_sym.py::test_s".to_owned(),
                "app_cfg.py::Config.from_pyfile.<locals>.inner".to_owned(),
            ],
            ..DynamicTestTrace::default()
        }],
    );
    let gs_hit = DependencyGraph::build(&sym_tree, Some(&sym_hit_nested), cfg_of(&sym_tree));
    assert_eq!(
        impacted_files(
            &gs_hit,
            &[ChangedFileSpec::all("README.md")],
            ConfidenceTier::StrictImpacted
        ),
        vec!["tests/test_sym.py"]
    );

    // Executing both `App.__init__` (`Path(p)`) and `App.__init_subclass__` (`getattr(App, name)`) MUST fail closed.
    let sym_hit_both = make_trace(
        SYM_BACKEND,
        vec![DynamicTestTrace {
            nodeid: "tests/test_sym.py::test_s".to_owned(),
            file_path: "tests/test_sym.py".to_owned(),
            outcome: "passed".to_owned(),
            executed_py_files: vec!["tests/test_sym.py".to_owned(), "app_cfg.py".to_owned()],
            executed_symbols: vec![
                "tests/test_sym.py::test_s".to_owned(),
                "app_cfg.py::App.__init__".to_owned(),
                "app_cfg.py::App.__init_subclass__".to_owned(),
            ],
            ..DynamicTestTrace::default()
        }],
    );
    let gs_both = DependencyGraph::build(&sym_tree, Some(&sym_hit_both), cfg_of(&sym_tree));
    assert_eq!(
        impacted_files(
            &gs_both,
            &[ChangedFileSpec::all("README.md")],
            ConfidenceTier::StrictImpacted
        ),
        vec!["tests/test_sym.py"]
    );
}

#[cfg(feature = "process")]
#[test]
fn issue_220_git_raw_mode_content_only_regular_edit_precision() {
    use std::process::Command;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test User"]);

    std::fs::write(root.join(".pyrn.toml"), "testpaths = [\"tests\"]\n").unwrap();
    std::fs::write(root.join("README.md"), "v1\n").unwrap();
    std::fs::write(root.join("old.md"), "old\n").unwrap();
    std::fs::write(root.join("to_del.md"), "del\n").unwrap();
    std::fs::write(root.join("script.sh"), "echo 1\n").unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();
    std::fs::write(
        root.join("cfg.py"),
        "import os\ndef is_dir(p):\n    return os.path.isdir(p)\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/test_cfg.py"),
        "from cfg import is_dir\ndef test_c():\n    assert is_dir('.')\n",
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);

    // Commit 2: in-place regular 100644 -> 100644 content edit on README.md.
    std::fs::write(root.join("README.md"), "v2\n").unwrap();
    git(&["add", "README.md"]);
    git(&["commit", "-q", "-m", "docs: update readme"]);

    // Commit 3: add a brand-new doc file (`A` -> must NOT be content-only).
    std::fs::write(root.join("added.md"), "new\n").unwrap();
    git(&["add", "added.md"]);
    git(&["commit", "-q", "-m", "docs: add doc"]);

    // Commit 4: rename `old.md` -> `renamed.md` (`R` -> must NOT be content-only).
    git(&["mv", "old.md", "renamed.md"]);
    git(&["commit", "-q", "-m", "docs: rename doc"]);

    // Commit 5: delete `to_del.md` (`D` -> must NOT be content-only).
    git(&["rm", "-q", "to_del.md"]);
    git(&["commit", "-q", "-m", "docs: delete doc"]);

    // Commit 6: mode change `100644 -> 100755` on `script.sh` (must NOT be content-only).
    git(&["update-index", "--chmod=+x", "script.sh"]);
    git(&["commit", "-q", "-m", "chore: chmod script"]);

    // Commit 7: add symlink entry (`120000`) in index without requiring OS symlink privilege.
    let oid_out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["hash-object", "-w", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(b"README.md")?;
            child.wait_with_output()
        })
        .unwrap();
    let sym_oid = String::from_utf8_lossy(&oid_out.stdout).trim().to_owned();
    git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("120000,{sym_oid},link.md"),
    ]);
    git(&["commit", "-q", "-m", "chore: add symlink entry"]);

    // Clean checkout without `--base`: `git_content_only_regular_paths(..., None, ...)` stays fail-closed empty.
    assert!(
        pyrn_core::git_content_only_regular_paths(
            root,
            None,
            &["added.md".to_owned(), "README.md".to_owned()],
        )
        .is_empty()
    );
    // With explicit `--base HEAD~5` (before `added.md` existed, when `README.md` already existed as 100644):
    let with_base = pyrn_core::git_content_only_regular_paths(
        root,
        Some("HEAD~5"),
        &["added.md".to_owned(), "README.md".to_owned()],
    );
    assert!(with_base.contains("README.md"));
    assert!(!with_base.contains("added.md"));

    // Replay history against graph at HEAD: ONLY the pure `100644 -> 100644 M` README edit skips `test_cfg.py`!
    let tree = InMemoryTree::load_from_fs(root).unwrap();
    let graph = DependencyGraph::build(&tree, None, cfg_of(&tree));
    let summary =
        pyrn_core::replay_git_history(root, &graph, 6, ConfidenceTier::StrictImpacted).unwrap();
    let by_subj: BTreeMap<&str, usize> = summary
        .rows
        .iter()
        .map(|r| (r.subject.as_str(), r.impacted_test_files))
        .collect();
    assert_eq!(by_subj["docs: update readme"], 0);
    assert_eq!(by_subj["docs: add doc"], 1);
    assert_eq!(by_subj["docs: rename doc"], 1);
    assert_eq!(by_subj["docs: delete doc"], 1);
    assert_eq!(by_subj["chore: chmod script"], 1);
    assert_eq!(by_subj["chore: add symlink entry"], 1);

    // Dirty in-place edit on README.md IS recognized without `--base` AND via `git_changed_specs_against_base`.
    std::fs::write(root.join("README.md"), "v3\n").unwrap();
    let dirty_no_base =
        pyrn_core::git_content_only_regular_paths(root, None, &["README.md".to_owned()]);
    assert!(dirty_no_base.contains("README.md"));
    let dirty_specs =
        pyrn_core::git_changed_specs_against_base(root, "HEAD", &graph.config.project).unwrap();
    let readme_spec = dirty_specs.iter().find(|s| s.path == "README.md").unwrap();
    assert!(readme_spec.is_content_only_regular_edit);
    assert!(
        impacted_files(
            &graph,
            std::slice::from_ref(readme_spec),
            ConfidenceTier::StrictImpacted
        )
        .is_empty()
    );

    // Staging a mode change (`100644 -> 100755`) on README.md clears `is_content_only_regular_edit` even on Windows.
    git(&["update-index", "--chmod=+x", "README.md"]);
    let chmod_dirty =
        pyrn_core::git_content_only_regular_paths(root, None, &["README.md".to_owned()]);
    assert!(!chmod_dirty.contains("README.md"));
}

#[test]
fn issue_220_reviewer_p1_soundness_regressions() {
    const AUDIT_BACKEND: &str = "pyrn-worker.sys.monitoring+audit+environ";
    const SYM_BACKEND: &str = "pyrn-worker.sys.monitoring+audit+environ+symbols";

    // Finding #3: aliased namespace `eval`/`exec`/`compile` and `import runpy` paired with
    // `subprocess.run` MUST emit non-process `dynamic_import_reasons` and MUST NOT be discharged
    // as pure PEP 578 process exec under `+audit` when the module executed.
    let mixed_exec_cases: &[(&str, &str, &str)] = &[
        (
            "namespace_aliased_eval",
            "import subprocess\nev = eval\ndef run(cmd, code):\n    subprocess.run(cmd)\n    return globals()['ev'](code)\n",
            "namespace.builtins.eval",
        ),
        (
            "namespace_aliased_exec",
            "import subprocess\nex = exec\ndef run(cmd, code):\n    subprocess.run(cmd)\n    return globals()['ex'](code)\n",
            "namespace.builtins.exec",
        ),
        (
            "namespace_aliased_compile",
            "import subprocess\nco = compile\ndef run(cmd, code):\n    subprocess.run(cmd)\n    return globals()['co'](code, 'x', 'exec')\n",
            "namespace.builtins.compile",
        ),
        (
            "import_runpy_with_subprocess",
            "import runpy, subprocess\ndef run(cmd):\n    return subprocess.run(cmd)\n",
            "import:runpy",
        ),
    ];
    for &(label, mod_src, expected_reason) in mixed_exec_cases {
        let mut t = InMemoryTree::default();
        t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        t.insert("README.md", b"# x\n".to_vec());
        t.insert("mixed_exec.py", mod_src.as_bytes().to_vec());
        t.insert(
            "tests/test_mix.py",
            b"import mixed_exec\ndef test_mix():\n    assert mixed_exec is not None\n".to_vec(),
        );
        let tr = make_trace(
            AUDIT_BACKEND,
            vec![DynamicTestTrace {
                nodeid: "tests/test_mix.py::test_mix".to_owned(),
                file_path: "tests/test_mix.py".to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec!["tests/test_mix.py".to_owned(), "mixed_exec.py".to_owned()],
                ..DynamicTestTrace::default()
            }],
        );
        let g = DependencyGraph::build(&t, Some(&tr), cfg_of(&t));
        assert!(
            g.py_files["mixed_exec.py"]
                .dynamic_import_reasons
                .iter()
                .any(|r| r == expected_reason),
            "{label}: expected reason {expected_reason}, got {:?}",
            g.py_files["mixed_exec.py"].dynamic_import_reasons
        );
        assert_eq!(
            impacted_files(
                &g,
                &[ChangedFileSpec::all("README.md").with_content_only_regular_edit(true)],
                ConfidenceTier::StrictImpacted
            ),
            vec!["tests/test_mix.py"],
            "{label}: must NOT discharge mixed subprocess + opaque exec/runpy under +audit"
        );
    }

    // Finding #4: eager class-body targets, value-less annotations, and sibling method headers
    // (decorators, defaults, kw-only defaults, annotations, type-param bounds) MUST stay eager.
    let eager_class_cases: &[(&str, &str)] = &[
        (
            "assign_target_subscript_call",
            "import os\nregistry = {}\ndef reg(f): return f\nclass Ok: pass\nclass C:\n    def bad(self, p): return os.stat(p)\n    registry[reg(bad)] = 1\n",
        ),
        (
            "assign_target_subscript_method_ref",
            "import os\nregistry = {}\nclass Ok: pass\nclass C:\n    def bad(self, p): return os.stat(p)\n    registry[bad] = 1\n",
        ),
        (
            "assign_target_attribute",
            "import os\nclass Holder: pass\nholder = Holder()\nclass Ok: pass\nclass C:\n    def bad(self, p): return os.stat(p)\n    holder.x = 1\n",
        ),
        (
            "ann_assign_valueless_call",
            "import os\ndef reg(f): return int\nclass Ok: pass\nclass C:\n    def bad(self, p): return os.stat(p)\n    x: reg(bad)\n",
        ),
        (
            "ann_assign_valueless_method_ref",
            "import os\nclass Ok: pass\nclass C:\n    def bad(self, p): return os.stat(p)\n    x: bad\n",
        ),
        (
            "ann_assign_subscript_target",
            "import os\nregistry = {}\nclass Ok: pass\nclass C:\n    def bad(self, p): return os.stat(p)\n    registry[bad]: int\n",
        ),
        (
            "sibling_method_decorator_call",
            "import os\ndef deco(f): return lambda g: g\nclass Ok: pass\nclass C:\n    def bad(self, p): return os.stat(p)\n    @deco(bad)\n    def other(self): pass\n",
        ),
        (
            "sibling_method_decorator_ref",
            "import os\nclass Ok: pass\nclass C:\n    def bad(self, p): return os.stat(p)\n    @bad\n    def other(self): pass\n",
        ),
        (
            "sibling_method_default_call",
            "import os\nclass Ok: pass\nclass C:\n    def bad(self, p='x'): return os.stat(p)\n    def trigger(self, _=bad(None)): pass\n",
        ),
        (
            "sibling_method_kwonly_default_call",
            "import os\nclass Ok: pass\nclass C:\n    def bad(self, p='x'): return os.stat(p)\n    def trigger(self, *, _=bad(None)): pass\n",
        ),
        (
            "sibling_method_param_annotation_call",
            "import os\ndef reg(f): return int\nclass Ok: pass\nclass C:\n    def bad(self, p): return os.stat(p)\n    def trigger(self, x: reg(bad)): pass\n",
        ),
        (
            "sibling_method_return_annotation_call",
            "import os\ndef reg(f): return int\nclass Ok: pass\nclass C:\n    def bad(self, p): return os.stat(p)\n    def trigger(self) -> reg(bad): pass\n",
        ),
        (
            "sibling_method_type_param_bound_call",
            "import os\ndef reg(f): return int\nclass Ok: pass\nclass C:\n    def bad(self, p): return os.stat(p)\n    def trigger[T: reg(bad)](self, x: T): pass\n",
        ),
    ];
    for &(label, mod_src) in eager_class_cases {
        let mut t = InMemoryTree::default();
        t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        t.insert("README.md", b"# x\n".to_vec());
        t.insert("mod_cls.py", mod_src.as_bytes().to_vec());
        t.insert(
            "tests/test_ok.py",
            b"from mod_cls import Ok\ndef test_ok():\n    assert Ok\n".to_vec(),
        );
        let g = DependencyGraph::build(&t, None, cfg_of(&t));
        assert!(
            g.py_files["mod_cls.py"].module_content_asset_io,
            "{label}: expected module_content_asset_io == true"
        );
        assert_eq!(
            impacted_files(
                &g,
                &[ChangedFileSpec::all("README.md").with_content_only_regular_edit(true)],
                ConfidenceTier::StrictImpacted
            ),
            vec!["tests/test_ok.py"],
            "{label}: must stay fail-closed under StrictImpacted"
        );
    }

    // Positive control for Finding #4: Starlette-style annotations & pure decorators stay lazy.
    let mut star_t = InMemoryTree::default();
    star_t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    star_t.insert("README.md", b"# x\n".to_vec());
    star_t.insert(
        "star_resp.py",
        b"from __future__ import annotations\nfrom contextlib import asynccontextmanager\nimport os\nclass Response:\n    media_type: str | None = None\n    charset = 'utf-8'\n    @property\n    def raw(self) -> bytes:\n        return b''\nclass FileResponse(Response):\n    chunk_size = 64 * 1024\n    @classmethod\n    def parse(cls, h: str) -> tuple[int, int]:\n        return (0, 0)\n    @asynccontextmanager\n    async def _open(self, p: str | os.PathLike[str]):\n        yield p\n    async def __call__(self, path: str | os.PathLike[str]) -> None:\n        os.stat(path)\n"
            .to_vec(),
    );
    star_t.insert(
        "tests/test_r.py",
        b"from star_resp import Response\ndef test_r():\n    assert Response().raw == b''\n"
            .to_vec(),
    );
    let star_g = DependencyGraph::build(&star_t, None, cfg_of(&star_t));
    assert!(!star_g.py_files["star_resp.py"].module_content_asset_io);
    assert!(
        impacted_files(
            &star_g,
            &[ChangedFileSpec::all("README.md").with_content_only_regular_edit(true)],
            ConfidenceTier::StrictImpacted
        )
        .is_empty()
    );

    // Finding #5: multi-hop transitive collection-time chains (`a.py -> b.boot() -> c.dyn()`),
    // including local `LazyImport` inside `b.boot()` and transitive `bare_os`/`escaped_dyn_reflect`,
    // MUST stay fail-closed under `+audit` without `+symbols`.
    for &(label, b_src) in &[
        (
            "top_import_chain",
            "from c_leaf import dyn\ndef boot():\n    return dyn('README.md')\n",
        ),
        (
            "local_lazy_import_chain",
            "def boot():\n    from c_leaf import dyn\n    return dyn('README.md')\n",
        ),
    ] {
        let mut t = InMemoryTree::default();
        t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        t.insert("README.md", b"# x\n".to_vec());
        t.insert(
            "c_leaf.py",
            b"import os\ndef dyn(p):\n    return os.stat(p)\n".to_vec(),
        );
        t.insert("b_mid.py", b_src.as_bytes().to_vec());
        t.insert(
            "a_top.py",
            b"from b_mid import boot\nDATA = boot()\n".to_vec(),
        );
        t.insert(
            "tests/test_chain.py",
            b"import a_top\ndef test_chain():\n    assert a_top is not None\n".to_vec(),
        );
        let tr = make_trace(
            AUDIT_BACKEND,
            vec![DynamicTestTrace {
                nodeid: "tests/test_chain.py::test_chain".to_owned(),
                file_path: "tests/test_chain.py".to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec!["tests/test_chain.py".to_owned()],
                ..DynamicTestTrace::default()
            }],
        );
        let g = DependencyGraph::build(&t, Some(&tr), cfg_of(&t));
        assert_eq!(
            impacted_files(
                &g,
                &[ChangedFileSpec::all("README.md").with_content_only_regular_edit(true)],
                ConfidenceTier::StrictImpacted
            ),
            vec!["tests/test_chain.py"],
            "{label}: transitive collection-time call must fail closed without +symbols"
        );
    }

    // Finding #5 bare_os + escaped_dyn_reflect multi-hop variant.
    let mut tb = InMemoryTree::default();
    tb.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
    tb.insert("README.md", b"# x\n".to_vec());
    tb.insert(
        "c_bare.py",
        b"import os\ndef sink(v): return v\ndef give_os(): sink(os)\ndef give_dyn(obj, k): sink(getattr(obj, k))\n"
            .to_vec(),
    );
    tb.insert(
        "b_bare.py",
        b"from c_bare import give_os, give_dyn\ndef boot():\n    give_os()\n    give_dyn(object(), 'x')\n"
            .to_vec(),
    );
    tb.insert(
        "a_bare.py",
        b"from b_bare import boot\nDATA = boot()\n".to_vec(),
    );
    tb.insert(
        "tests/test_bare_chain.py",
        b"import a_bare\ndef test_bc():\n    assert a_bare is not None\n".to_vec(),
    );
    let tr_bare = make_trace(
        AUDIT_BACKEND,
        vec![DynamicTestTrace {
            nodeid: "tests/test_bare_chain.py::test_bc".to_owned(),
            file_path: "tests/test_bare_chain.py".to_owned(),
            outcome: "passed".to_owned(),
            executed_py_files: vec!["tests/test_bare_chain.py".to_owned()],
            ..DynamicTestTrace::default()
        }],
    );
    let gb = DependencyGraph::build(&tb, Some(&tr_bare), cfg_of(&tb));
    assert_eq!(
        impacted_files(
            &gb,
            &[ChangedFileSpec::all("README.md").with_content_only_regular_edit(true)],
            ConfidenceTier::StrictImpacted
        ),
        vec!["tests/test_bare_chain.py"],
        "transitive bare_os + escaped_dyn_reflect chain must fail closed without +symbols"
    );

    // Finding #6: `propagate_cross_module_reflective_returning` caller hits stay fail-closed at
    // module level under untraced `StrictImpacted` (even for preamble-called or decorated callers),
    // while `+symbols` verified traces discharge them when the caller symbol did not execute.
    for &(label, caller_src) in &[
        (
            "preamble_called_cross_mod_refl",
            "from refl_helper import get_attr\nclass Ok: pass\ndef boot(m, k, p):\n    return get_attr(m, k)(p)\nDATA = boot(object(), 'x', 'y')\n",
        ),
        (
            "decorated_cross_mod_refl",
            "from refl_helper import get_attr\ndef run_now(f): return f\nclass Ok: pass\n@run_now\ndef boot(m, k, p):\n    return get_attr(m, k)(p)\n",
        ),
    ] {
        let mut t = InMemoryTree::default();
        t.insert(".pyrn.toml", b"testpaths = [\"tests\"]\n".to_vec());
        t.insert("README.md", b"# x\n".to_vec());
        t.insert(
            "refl_helper.py",
            b"def get_attr(m, k):\n    return getattr(m, k)\n".to_vec(),
        );
        t.insert("refl_caller.py", caller_src.as_bytes().to_vec());
        t.insert(
            "tests/test_ok.py",
            b"from refl_caller import Ok\ndef test_ok():\n    assert Ok\n".to_vec(),
        );
        let g_untraced = DependencyGraph::build(&t, None, cfg_of(&t));
        assert!(
            g_untraced.py_files["refl_caller.py"].module_content_asset_io,
            "{label}: cross-module reflective caller must set module_content_asset_io"
        );
        assert_eq!(
            impacted_files(
                &g_untraced,
                &[ChangedFileSpec::all("README.md").with_content_only_regular_edit(true)],
                ConfidenceTier::StrictImpacted
            ),
            vec!["tests/test_ok.py"],
            "{label}: untraced StrictImpacted must stay fail-closed"
        );

        let tr_sym = make_trace(
            SYM_BACKEND,
            vec![DynamicTestTrace {
                nodeid: "tests/test_ok.py::test_ok".to_owned(),
                file_path: "tests/test_ok.py".to_owned(),
                outcome: "passed".to_owned(),
                executed_py_files: vec!["tests/test_ok.py".to_owned(), "refl_caller.py".to_owned()],
                executed_symbols: vec![
                    "tests/test_ok.py::test_ok".to_owned(),
                    "refl_caller.py::<module>".to_owned(),
                ],
                ..DynamicTestTrace::default()
            }],
        );
        let g_sym = DependencyGraph::build(&t, Some(&tr_sym), cfg_of(&t));
        assert!(
            impacted_files(
                &g_sym,
                &[ChangedFileSpec::all("README.md").with_content_only_regular_edit(true)],
                ConfidenceTier::StrictImpacted
            )
            .is_empty(),
            "{label}: +symbols trace with unexecuted boot must discharge cleanly"
        );
    }
}

#[cfg(feature = "process")]
#[test]
fn issue_220_git_subdir_ls_tree_full_name_and_error_fail_closed() {
    use std::process::Command;

    // Finding #1: non-git directory fails closed to empty set.
    let non_git = tempfile::tempdir().unwrap();
    std::fs::write(non_git.path().join("README.md"), "x\n").unwrap();
    assert!(
        pyrn_core::git_content_only_regular_paths(
            non_git.path(),
            Some("HEAD"),
            &["README.md".to_owned()],
        )
        .is_empty()
    );

    // Finding #2: nested `<git>/pkg` repo_root containing regular `<git>/pkg/pkg/foo.txt`
    // and symlink entry `<git>/pkg/foo.txt` (`120000`) MUST NOT strip `pkg/` twice and falsely
    // classify `foo.txt` as a regular blob!
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test User"]);

    std::fs::create_dir_all(root.join("pkg").join("pkg")).unwrap();
    std::fs::write(root.join("pkg").join("pkg").join("foo.txt"), "nested\n").unwrap();
    // Create a regular file on disk at `pkg/foo.txt` so symlink_metadata().is_file() is true,
    // while recording git tree mode `120000` (symlink) in HEAD!
    let oid_out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["hash-object", "-w", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(b"target.txt")?;
            child.wait_with_output()
        })
        .unwrap();
    let sym_oid = String::from_utf8_lossy(&oid_out.stdout).trim().to_owned();
    git(&["add", "pkg/pkg/foo.txt"]);
    git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("120000,{sym_oid},pkg/foo.txt"),
    ]);
    git(&["commit", "-q", "-m", "init subdir"]);
    // Write plain bytes matching symlink target so `git diff` stays clean on core.symlinks=false.
    std::fs::write(root.join("pkg").join("foo.txt"), "target.txt").unwrap();

    let sub_root = root.join("pkg");
    let got = pyrn_core::git_content_only_regular_paths(
        &sub_root,
        Some("HEAD"),
        &["pkg/foo.txt".to_owned(), "foo.txt".to_owned()],
    );
    assert!(
        got.contains("pkg/foo.txt"),
        "nested regular pkg/foo.txt must be accepted, got {got:?}"
    );
    assert!(
        !got.contains("foo.txt"),
        "symlink foo.txt (120000) must NOT be accepted via double strip_prefix, got {got:?}"
    );
}
