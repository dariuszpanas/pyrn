//! Live inventory proofs for directory reads reported by worker tracing.

use pyrn_core::{
    CacheSafety, DependencyGraph, DynamicTraceIndex, EdgeKind, TestCacheKeyRecord, base_nodeid,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path};
use std::time::SystemTime;

const MAX_DIRECTORY_ENTRIES: usize = 65_536;

/// Directory metadata used to detect changes during a run. The cache key itself uses
/// the inventory digest so unaffected entries can also be reused across checkouts.
#[derive(PartialEq, Eq)]
struct DirectoryVersion {
    modified: SystemTime,
    #[cfg(unix)]
    identity: (u64, u64),
    #[cfg(unix)]
    changed: (i64, i64),
    #[cfg(windows)]
    created: u64,
}

impl DirectoryVersion {
    fn read(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        #[cfg(windows)]
        use std::os::windows::fs::MetadataExt;

        let meta = fs::symlink_metadata(path).ok()?;
        if !meta.file_type().is_dir() {
            return None;
        }
        #[cfg(windows)]
        if meta.file_attributes() & 0x400 != 0 {
            // FILE_ATTRIBUTE_REPARSE_POINT includes directory junctions.
            return None;
        }
        Some(Self {
            modified: meta.modified().ok()?,
            #[cfg(unix)]
            identity: (meta.dev(), meta.ino()),
            #[cfg(unix)]
            changed: (meta.ctime(), meta.ctime_nsec()),
            #[cfg(windows)]
            created: meta.creation_time(),
        })
    }
}

#[derive(PartialEq, Eq)]
struct DirectoryInventory {
    digest: blake3::Hash,
    version: DirectoryVersion,
}

impl DirectoryInventory {
    fn read(root: &Path, relative: &str) -> Option<Self> {
        let mut path = root.to_path_buf();
        if relative != "." {
            if relative.is_empty() {
                return None;
            }
            for component in Path::new(relative).components() {
                let Component::Normal(name) = component else {
                    return None;
                };
                path.push(name);
                // Reject paths through symlinks or junctions, including aliases of the root.
                DirectoryVersion::read(&path)?;
            }
        }
        let version = DirectoryVersion::read(&path)?;
        let mut digest = blake3::Hasher::new();
        digest.update(b"pyrn.directory-inventory.v1\0");
        // Native order matters because a caller may consume only the first entry.
        for (index, entry) in fs::read_dir(&path).ok()?.enumerate() {
            if index == MAX_DIRECTORY_ENTRIES {
                return None;
            }
            let entry = entry.ok()?;
            let kind = entry.file_type().ok()?;
            let tag = if kind.is_file() {
                b"f"
            } else if kind.is_dir() {
                b"d"
            } else {
                return None;
            };
            let name = entry.file_name();
            let bytes = name.as_encoded_bytes();
            digest.update(tag);
            digest.update(&(bytes.len() as u64).to_le_bytes());
            digest.update(bytes);
        }
        (DirectoryVersion::read(&path)? == version).then(|| Self {
            digest: digest.finalize(),
            version,
        })
    }
}

#[derive(Default)]
pub(crate) struct DirectoryInventories(BTreeMap<String, DirectoryInventory>);

impl DirectoryInventories {
    pub(crate) fn observe_before_run(
        root: &Path,
        selected_files: &BTreeSet<String>,
        graph: &DependencyGraph,
        traces: &DynamicTraceIndex,
    ) -> Self {
        let mut paths: BTreeSet<&str> = BTreeSet::new();
        for file in selected_files {
            if let Some(trace) = traces.by_test_file.get(file) {
                paths.extend(trace.listed_dirs.iter().map(String::as_str));
            }
        }
        // Direct static asset references can seed a result on the first run.
        // Once the file has trace evidence, enumerate only what it actually listed.
        for (directory, owners) in &graph.dir_watchers {
            let unseen_selected_owners = owners.iter().filter(|file| {
                selected_files.contains(*file) && !traces.by_test_file.contains_key(*file)
            });
            for file in unseen_selected_owners {
                let Some(deps) = graph.forward_deps.get(file) else {
                    continue;
                };
                let prefix = format!("{directory}/");
                let has_static_asset = deps
                    .range(prefix.clone()..)
                    .take_while(|(path, _)| path.starts_with(&prefix))
                    .any(|(_, edge)| edge.kinds.contains(&EdgeKind::RepoAssetDirPrefix));
                if !has_static_asset {
                    continue;
                }
                paths.insert(directory);
                break;
            }
        }
        Self(
            paths
                .into_iter()
                .filter_map(|path| {
                    DirectoryInventory::read(root, path).map(|proof| (path.to_owned(), proof))
                })
                .collect(),
        )
    }

    fn listed_dirs<'a>(
        traces: &'a DynamicTraceIndex,
        nodeid: &str,
        file: &str,
    ) -> Option<&'a BTreeSet<String>> {
        traces
            .by_base_nodeid
            .get(nodeid)
            .or_else(|| traces.by_test_file.get(file))
            .map(|deps| &deps.listed_dirs)
    }

    pub(crate) fn bind_keys(&self, records: &mut [TestCacheKeyRecord], traces: &DynamicTraceIndex) {
        for rec in records.iter_mut().filter(|rec| !rec.safety.is_tainted()) {
            let Some(dirs) = Self::listed_dirs(traces, &rec.nodeid, &rec.file_path)
                .filter(|dirs| !dirs.is_empty())
            else {
                continue;
            };
            if let Some(missing) = dirs.iter().find(|dir| !self.0.contains_key(*dir)) {
                rec.safety = CacheSafety::TaintedAlwaysRun {
                    reasons: vec![format!("unverified_directory_inventory:{missing}")],
                };
                continue;
            }
            let mut hash = blake3::Hasher::new();
            hash.update(b"pyrn.test-key-directory-inventory.v1\0");
            hash.update(rec.cache_key.as_bytes());
            hash.update(b"\0");
            for dir in dirs {
                hash.update(&(dir.len() as u64).to_le_bytes());
                hash.update(dir.as_bytes());
                hash.update(self.0[dir].digest.as_bytes());
            }
            rec.cache_key = hash.finalize().to_hex().to_string();
        }
    }

    pub(crate) fn has_proof(&self, traces: &DynamicTraceIndex, nodeid: &str, file: &str) -> bool {
        Self::listed_dirs(traces, nodeid, file)
            .is_none_or(|dirs| dirs.iter().all(|dir| self.0.contains_key(dir)))
    }

    pub(crate) fn recheck_after_run<'a>(
        &mut self,
        root: &Path,
        traces: &DynamicTraceIndex,
        cached_nodeids: impl Iterator<Item = &'a str>,
    ) -> Option<String> {
        let mut changed = BTreeSet::new();
        self.0.retain(|dir, before| {
            let stable = DirectoryInventory::read(root, dir).as_ref() == Some(before);
            if !stable {
                changed.insert(dir.clone());
            }
            stable
        });
        if changed.is_empty() {
            return None;
        }
        cached_nodeids
            .filter_map(|nodeid| {
                let (file, _) = nodeid.split_once("::")?;
                Self::listed_dirs(traces, &base_nodeid(nodeid), file)
            })
            .flatten()
            .find(|dir| changed.contains(*dir))
            .cloned()
    }
}
