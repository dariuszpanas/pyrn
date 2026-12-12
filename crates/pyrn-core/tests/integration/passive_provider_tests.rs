use std::collections::BTreeMap;

use pyrn_core::{
    ConfidenceTier, DependencyGraph, DynamicTestTrace, DynamicTraceFile, DynamicTraceIndex,
    GraphConfig, InMemoryTree, TestCacheKeyRecord,
};

const VERIFIED: &str = "pyrn-worker.sys.monitoring+audit+environ+symbols";
const FILE: &str = "tests/test_flag.py";
const HELPER: &str = "probe/helper.py";
const PROVIDER: &str = "probe/aliases.py";
const ALIASES: &str = "\
class Generator:
    enabled = True

class AliasPath:
    def lookup():
        # original
        return 'world'
";
const READER: &str = "\
from .aliases import Generator as G
def flag():
    return G.__dict__['enabled']
";
const CONSUMER: &str = "from probe.helper import flag\ndef test_flag(): assert flag() is True\n";

fn project() -> InMemoryTree {
    let mut tree = InMemoryTree::default();
    for (path, source) in [
        ("probe/__init__.py", ""),
        (PROVIDER, ALIASES),
        (HELPER, READER),
        (FILE, CONSUMER),
        (
            "tests/test_call.py",
            "from probe.aliases import AliasPath\ndef test_call(): assert AliasPath.lookup() == 'world'\n",
        ),
        (
            "tests/test_source.py",
            "import inspect\nfrom probe.aliases import AliasPath\ndef test_source(): assert '# original' in inspect.getsource(AliasPath)\n",
        ),
    ] {
        tree.insert(path, source.as_bytes().to_vec());
    }
    tree
}

fn record(name: &str) -> DynamicTestTrace {
    let file = format!("tests/test_{name}.py");
    let nodeid = format!("{file}::test_{name}");
    let mut trace = DynamicTestTrace {
        file_path: file.clone(),
        nodeid: nodeid.clone(),
        executed_py_files: vec![file.clone()],
        executed_symbols: vec![
            nodeid,
            format!("{file}::<module>"),
            "probe/__init__.py::<module>".to_owned(),
            format!("{PROVIDER}::<module>"),
            format!("{PROVIDER}::AliasPath"),
            format!("{PROVIDER}::Generator"),
        ],
        outcome: "passed".to_owned(),
        ..Default::default()
    };
    match name {
        "flag" => {
            trace.executed_py_files.push(HELPER.to_owned());
            trace
                .executed_symbols
                .extend([format!("{HELPER}::<module>"), format!("{HELPER}::flag")]);
        }
        "call" => {
            trace.executed_py_files.push(PROVIDER.to_owned());
            trace
                .executed_symbols
                .push(format!("{PROVIDER}::AliasPath.lookup"));
        }
        _ => {}
    }
    trace
}

fn keys(
    tree: &InMemoryTree,
    records: &[DynamicTestTrace],
    backend: &str,
    tier: ConfidenceTier,
) -> BTreeMap<String, TestCacheKeyRecord> {
    let trace = DynamicTraceIndex::from_trace_file(DynamicTraceFile::compact_v2(
        records,
        0.0,
        "3.12".to_owned(),
        backend.to_owned(),
    ));
    DependencyGraph::build(tree, Some(&trace), GraphConfig::default())
        .compute_all_cache_keys(&BTreeMap::new(), tier)
        .into_iter()
        .map(|r| (r.nodeid.clone(), r))
        .collect()
}

fn edit(tree: &InMemoryTree, provider: &str) -> InMemoryTree {
    let mut edited = tree.clone();
    edited.insert(PROVIDER, provider.as_bytes().to_vec());
    edited
}

#[test]
fn literal_class_field_preserves_independent_hit_but_not_method_or_source_reader() {
    let tree = project();
    let independent = "tests/test_flag.py::test_flag";
    let method = "tests/test_call.py::test_call";
    let source = "tests/test_source.py::test_source";
    let records = [record("flag"), record("call"), record("source")];
    let strict =
        |tree: &InMemoryTree| keys(tree, &records, VERIFIED, ConfidenceTier::StrictImpacted);
    let before = strict(&tree);
    for id in [independent, method, source] {
        assert!(
            !before[id].safety.is_tainted(),
            "{id}: {:?}",
            before[id].safety
        );
    }
    let body = strict(&edit(&tree, &ALIASES.replace("world", "WORLD")));
    assert_eq!(before[independent].cache_key, body[independent].cache_key);
    assert_ne!(before[method].cache_key, body[method].cache_key);
    assert_ne!(before[source].cache_key, body[source].cache_key);
    let comment = strict(&edit(&tree, &ALIASES.replace("original", "edited")));
    assert_ne!(before[source].cache_key, comment[source].cache_key);
    let field = strict(&edit(&tree, &ALIASES.replace("True", "False")));
    assert_ne!(before[independent].cache_key, field[independent].cache_key);
    let invalid = ALIASES.replace("return 'world'", "if False:\n            nonlocal missing");
    assert_ne!(
        before[independent].cache_key,
        strict(&edit(&tree, &invalid))[independent].cache_key
    );

    // When an import occurs during test execution the dynamic edge includes
    // every class. The same proof must hold for that edge and the static one.
    let mut executed = record("flag");
    executed.executed_py_files.push(PROVIDER.to_owned());
    assert_survives(
        &tree,
        ALIASES,
        &[executed],
        VERIFIED,
        ConfidenceTier::StrictImpacted,
        true,
    );
}

fn assert_survives(
    tree: &InMemoryTree,
    provider: &str,
    records: &[DynamicTestTrace],
    backend: &str,
    tier: ConfidenceTier,
    expected: bool,
) {
    let key = |source: &str| {
        keys(&edit(tree, source), records, backend, tier)["tests/test_flag.py::test_flag"]
            .cache_key
            .clone()
    };
    assert_eq!(
        key(provider) == key(&provider.replace("world", "WORLD")),
        expected,
        "{provider} {backend} {tier:?}"
    );
}

#[test]
fn passive_encoder_registry_requires_plain_construction_and_an_independent_export() {
    let mut tree = project();
    tree.insert(
        FILE,
        b"from probe.aliases import status\ndef test_flag(): assert status() == 'ready'\n".to_vec(),
    );
    let mut trace = record("flag");
    trace.executed_py_files = vec![FILE.to_owned(), PROVIDER.to_owned()];
    trace.executed_symbols = vec![
        trace.nodeid.clone(),
        format!("{FILE}::<module>"),
        format!("{PROVIDER}::<module>"),
        format!("{PROVIDER}::status"),
    ];
    let provider = "def encode(value): return 'world'\ndef status(): return 'ready'\nTABLE = {'decimal': encode}\n";
    let strict = ConfidenceTier::StrictImpacted;
    let check = |source: &str, t: &DynamicTestTrace, backend, expected| {
        assert_survives(
            &tree,
            source,
            std::slice::from_ref(t),
            backend,
            strict,
            expected,
        );
    };
    check(provider, &trace, VERIFIED, true);
    check(provider, &trace, "sys.monitoring+audit+environ", false);
    let independent = "tests/test_flag.py::test_flag";
    let strict_key = |source: &str| {
        keys(
            &edit(&tree, source),
            std::slice::from_ref(&trace),
            VERIFIED,
            strict,
        )[independent]
            .cache_key
            .clone()
    };
    for invalid in [
        "global value",
        "nonlocal missing",
        "\n    def nested(): nonlocal missing",
    ] {
        assert_ne!(
            strict_key(provider),
            strict_key(&provider.replace("return 'world'", invalid))
        );
    }
    for source in [
        provider.replace("'decimal': encode", "'decimal': encode(1)"),
        provider.replace("return 'ready'", "return TABLE['decimal'](1)"),
        provider.replace("def status():", "def status(value=encode(1)):"),
        format!("{provider}GROUPED = group(TABLE)\n"),
        format!("{provider}TABLE.update({{'other': encode}})\n"),
    ] {
        check(&source, &trace, VERIFIED, false);
    }
    let mut incomplete = trace.clone();
    incomplete.executed_symbols.pop();
    check(provider, &incomplete, VERIFIED, false);
    let mut observed = trace.clone();
    observed
        .executed_symbols
        .push(format!("{PROVIDER}::encode"));
    check(provider, &observed, VERIFIED, false);
    trace.read_assets.push(PROVIDER.to_owned());
    check(provider, &trace, VERIFIED, false);
}

#[test]
fn literal_class_field_needs_complete_trace_and_preserves_raw_assets() {
    let tree = project();
    let strict = ConfidenceTier::StrictImpacted;
    for backend in ["unknown", "sys.monitoring+audit+environ"] {
        assert_survives(&tree, ALIASES, &[record("flag")], backend, strict, false);
    }
    for tier in [
        ConfidenceTier::TransitiveImpacted,
        ConfidenceTier::FullVerified,
    ] {
        assert_survives(&tree, ALIASES, &[record("flag")], VERIFIED, tier, false);
    }
    for symbol in [
        "probe/aliases.py::<module>",
        "probe/aliases.py::AliasPath",
        "probe/aliases.py::Generator",
        "probe/helper.py::<module>",
        "probe/helper.py::flag",
        "tests/test_flag.py::<module>",
        "tests/test_flag.py::test_flag",
    ] {
        let mut missing = record("flag");
        missing.executed_symbols.retain(|entry| entry != symbol);
        assert_survives(&tree, ALIASES, &[missing], VERIFIED, strict, false);
    }
    for symbol in [
        "probe/aliases.py::AliasPath.lookup",
        "probe/aliases.py::AliasPath.lookup.<locals>.nested",
        "elsewhere.py::<module>",
    ] {
        let mut observed = record("flag");
        observed.executed_symbols.push(symbol.to_owned());
        assert_survives(&tree, ALIASES, &[observed], VERIFIED, strict, false);
    }
    let mut raw = record("flag");
    raw.read_assets.push(PROVIDER.to_owned());
    assert_survives(&tree, ALIASES, &[raw], VERIFIED, strict, false);
    let mut tainted = record("flag");
    tainted
        .taint_reasons
        .push("dynamic:unverified_audit_callback".to_owned());
    assert_survives(&tree, ALIASES, &[tainted], VERIFIED, strict, false);
    let mut siblings = tree.clone();
    siblings.insert(
        FILE,
        format!("{CONSUMER}def test_extra(): assert flag()\n").into_bytes(),
    );
    assert_survives(
        &siblings,
        ALIASES,
        &[record("flag")],
        VERIFIED,
        strict,
        false,
    );
}

#[test]
fn literal_class_field_declines_ambiguous_namespace_or_eager_observers() {
    let strict = ConfidenceTier::StrictImpacted;
    for source in [
        ALIASES.replace("enabled = True", "enabled = Descriptor()"),
        ALIASES.replace("class AliasPath:", "@observe\nclass AliasPath:"),
        ALIASES.replace("class Generator:", "class Generator(metaclass=Meta):"),
        ALIASES.replace("class Generator:", "class Generator(Base):"),
        ALIASES.replace("def lookup():", "def lookup(value=callback()):"),
        ALIASES.replace("enabled = True", "enabled = True\n    enabled = False"),
        format!("{ALIASES}\nGenerator = AliasPath\n"),
        format!("{ALIASES}\nGenerator.enabled = AliasPath.lookup()\n"),
    ] {
        assert_survives(
            &project(),
            &source,
            &[record("flag")],
            VERIFIED,
            strict,
            false,
        );
    }
    for source in [
        READER.replace("['enabled']", "[key]"),
        READER.replace("['enabled']", ""),
        READER.replace("['enabled']", "['__doc__']"),
        READER.replace("def flag():", "def flag(G=None):"),
        READER.replace("def flag():", "@decorate\ndef flag():"),
        format!("{READER}\nnamespace = G.__dict__\n"),
        format!("{READER}\nG = sentinel\n"),
    ] {
        let mut tree = project();
        tree.insert(HELPER, source.into_bytes());
        assert_survives(&tree, ALIASES, &[record("flag")], VERIFIED, strict, false);
    }
    let mut tree = project();
    tree.insert(
        "probe/__init__.py",
        b"from .aliases import AliasPath\nseen = AliasPath.lookup()\n".to_vec(),
    );
    assert_survives(&tree, ALIASES, &[record("flag")], VERIFIED, strict, false);
}
