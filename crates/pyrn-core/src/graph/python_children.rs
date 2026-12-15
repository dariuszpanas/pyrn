//! Check the receipt of a single isolated Python child before narrowing its
//! parent's dynamic execution edge. The serialized trace retains the original
//! process audit taint, including for readers predating this protocol.

use super::{BTreeMap, BTreeSet, DynamicTraceIndex, ParsedPyFile, PyrnConfig, TreeSource};
use sha2::{Digest, Sha256};

pub(super) fn uses_launcher(file: &ParsedPyFile) -> bool {
    file.dynamic_import_reasons
        .iter()
        .any(|reason| reason == "import:pyrn.child")
}

fn canonical(path: &str) -> bool {
    path.len() <= 240
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-./".contains(&b))
        && path.split('/').all(|p| !p.is_empty() && !p.ends_with('.'))
}

fn digest(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(&mut hex, "{byte:02x}").expect("string write");
    }
    hex
}

pub(super) fn verified_files(
    tree: &dyn TreeSource,
    files: &mut BTreeMap<String, ParsedPyFile>,
    traces: Option<&DynamicTraceIndex>,
    project: &PyrnConfig,
    modules: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut verified = BTreeSet::new();
    let Some(index) = traces else { return verified };
    if !project.follow_python_children
        || modules.contains_key("pyrn")
        || modules.contains_key("pyrn.child")
    {
        return verified;
    }
    for trace in index.by_nodeid.values() {
        let Some(proof) = &trace.verified_python_child else {
            continue;
        };
        let path = &trace.file_path;
        let (Some(parsed), Some(aggregate)) = (files.get_mut(path), index.by_test_file.get(path))
        else {
            continue;
        };
        // The worker accepts a direct literal call in one plain function.
        // Reject partial/union traces, extra process sites and backend gaps.
        if parsed.parse_fallback
            || !uses_launcher(parsed)
            || parsed.dynamic_import_reasons.iter().any(|r| {
                !matches!(
                    r.as_str(),
                    "import:pyrn.child" | "run_module" | "run_script"
                )
            })
            || parsed.tests.len() != 1
            || parsed.tests[0].nodeid != trace.nodeid
            || !trace.executed_symbols.contains(&trace.nodeid)
            || !trace.has_only_child_launch_taints()
            || aggregate.dynamic_test_count != 1
            || !aggregate.all_passed()
            || !aggregate.verified_pep669_audit
            || !aggregate.verified_symbols
            || !index.has_verified_symbols_base_trace(&trace.nodeid)
            || !canonical(path)
            || proof.version != 1
            || !proof.entry.ends_with(".py")
            || !proof.inputs.contains_key(&proof.entry)
            || proof.inputs.len() > 9
            || tree
                .get(path)
                .is_none_or(|src| src.len() > 65536 || digest(src) != proof.parent_sha256)
            || proof.inputs.iter().any(|(input, hash)| {
                !canonical(input)
                    || input == path
                    || project.is_ignored(input)
                    || project.is_tia_excluded(input)
                    || !trace.read_assets.contains(input)
                    || tree.get(input).is_none_or(|bytes| {
                        bytes.len()
                            > if input == &proof.entry {
                                65536
                            } else {
                                1048576
                            }
                            || digest(bytes) != *hash
                    })
            })
            || !serde_json::to_vec(&proof.inputs)
                .is_ok_and(|data| digest(&data) == proof.manifest_sha256)
        {
            continue;
        }
        // The child executes exactly one source and cannot import local code.
        // Keep every observed input as a raw asset. Never traverse those files
        // as though they had run inside the parent interpreter.
        parsed.uses_dynamic_file_exec = false;
        parsed.module_dynamic_file_exec = false;
        // The parser also recognizes the bare spelling `run_module` as
        // possible runpy. The validated direct import rules that out.
        parsed.uses_unresolvable_dynamic_import = false;
        parsed.module_dynamic_import = false;
        verified.insert(path.clone());
    }
    verified
}
