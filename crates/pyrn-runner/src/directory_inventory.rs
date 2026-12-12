//! Live inventory proofs for directory reads reported by worker tracing.

use crate::SlotRole;
use pyrn_core::{
    CacheSafety, DependencyGraph, DynamicTraceIndex, EdgeKind, TestCacheKeyRecord, base_nodeid,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path};
use std::time::SystemTime;

const MAX_DIRECTORY_ENTRIES: usize = 65_536;

/// An isolated OS observer covers the interval from before CAS lookup to after worker exit.
pub(crate) struct MetadataRootWatch {
    #[cfg(windows)]
    child: tokio::process::Child,
    #[cfg(target_os = "linux")]
    events: std::os::fd::OwnedFd,
    #[cfg(target_os = "linux")]
    root_watch: i32,
    #[cfg(target_os = "linux")]
    outputs: BTreeSet<String>,
}

impl MetadataRootWatch {
    #[cfg(windows)]
    pub(crate) async fn start(
        root: &Path,
        python: &Path,
        verify_outputs: &BTreeSet<String>,
    ) -> Option<Self> {
        use std::process::Stdio;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let direct_outputs: Vec<&str> = verify_outputs
            .iter()
            .map(String::as_str)
            .filter(|path| !path.contains('/'))
            .collect();
        if direct_outputs.is_empty() {
            return None;
        }
        let request = serde_json::json!({"root": root.to_str()?, "outputs": direct_outputs});
        let mut request = serde_json::to_vec(&request).ok()?;
        request.push(b'\n');
        if request.len() > 8_192 {
            return None;
        }
        let mut child = tokio::process::Command::new(python)
            .args([
                "-I",
                "-S",
                "-B",
                "-c",
                include_str!("../python/pyrn_windows_metadata_watch.py"),
            ])
            .current_dir(python.parent()?)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .ok()?;
        let ready = tokio::time::timeout(Duration::from_secs(5), async {
            child.stdin.as_mut()?.write_all(&request).await.ok()?;
            let mut response = [0; 6];
            child
                .stdout
                .as_mut()?
                .read_exact(&mut response)
                .await
                .ok()?;
            (response == *b"ready\n").then_some(())
        })
        .await
        .ok()?
        .is_some();
        ready.then_some(Self { child })
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn start(
        root: &Path,
        _: &Path,
        verify_outputs: &BTreeSet<String>,
    ) -> Option<Self> {
        use rustix::fs::inotify::{self, CreateFlags, WatchFlags};

        let outputs: BTreeSet<_> = verify_outputs
            .iter()
            .filter(|path| {
                !path.contains('/') && !pyrn_core::graph::is_root_metadata_candidate_path(path)
            })
            .cloned()
            .collect();
        if outputs.is_empty() || !root.is_absolute() {
            return None;
        }
        // Remote changes on a network filesystem may never reach inotify.
        // Restrict the proof to local ext, tmpfs, overlayfs, XFS and Btrfs.
        let kind = rustix::fs::statfs(root).ok()?.f_type as u32;
        if !matches!(
            kind,
            0xef53 | 0x0102_1994 | 0x794c_7630 | 0x5846_5342 | 0x9123_683e
        ) {
            return None;
        }
        let events = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC).ok()?;
        let identity = WatchFlags::ONLYDIR
            | WatchFlags::DONT_FOLLOW
            | WatchFlags::MOVE_SELF
            | WatchFlags::DELETE_SELF;
        // Install parent watches first, so a rename of any path component
        // cannot detach the observer while the checkout is being monitored.
        for ancestor in root
            .ancestors()
            .skip(1)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            inotify::add_watch(&events, ancestor, identity).ok()?;
        }
        let root_watch = inotify::add_watch(
            &events,
            root,
            identity | WatchFlags::CREATE | WatchFlags::DELETE | WatchFlags::MOVE,
        )
        .ok()?;
        Some(Self {
            events,
            root_watch,
            outputs,
        })
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    pub(crate) async fn start(_: &Path, _: &Path, _: &BTreeSet<String>) -> Option<Self> {
        None
    }

    #[cfg(windows)]
    pub(crate) async fn finish(mut self) -> bool {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tokio::time::timeout(Duration::from_secs(5), async {
            let mut input = self.child.stdin.take()?;
            input.write_all(b"finish\n").await.ok()?;
            drop(input);
            let mut response = Vec::new();
            self.child
                .stdout
                .as_mut()?
                .take(10)
                .read_to_end(&mut response)
                .await
                .ok()?;
            let status = self.child.wait().await.ok()?;
            (status.success() && response == b"verified\n").then_some(())
        })
        .await
        .is_ok_and(|response| response.is_some())
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn finish(self) -> bool {
        use rustix::fs::inotify::{ReadFlags, Reader};
        use std::mem::MaybeUninit;

        let mut buf = [MaybeUninit::uninit(); 4096];
        let mut reader = Reader::new(self.events, &mut buf);
        // Tests can create and remove temporary files and directories in the root.
        // Only an empty distribution lookup can ignore a balanced pair. A
        // normal directory consumer still checks the full directory version.
        let mut temporary = BTreeMap::new();
        for _ in 0..MAX_DIRECTORY_ENTRIES {
            let event = match reader.next() {
                Err(rustix::io::Errno::AGAIN) => return temporary.is_empty(),
                Err(_) => return false,
                Ok(event) => event,
            };
            let Some(name) = event.file_name().and_then(|s| s.to_str().ok()) else {
                return false;
            };
            let is_dir = event.events().contains(ReadFlags::ISDIR);
            let action = event.events() - ReadFlags::ISDIR;
            if event.wd() != self.root_watch
                || !matches!(action, ReadFlags::CREATE | ReadFlags::DELETE)
                || pyrn_core::graph::is_root_metadata_candidate_path(name)
            {
                return false;
            }
            if self.outputs.contains(name) {
                if is_dir {
                    return false;
                }
            } else {
                if !name.is_ascii() {
                    return false;
                }
                let paired = if action == ReadFlags::CREATE {
                    temporary.insert(name.to_owned(), is_dir).is_none()
                } else {
                    temporary.remove(name) == Some(is_dir)
                };
                if !paired {
                    return false;
                }
            }
        }
        false
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    pub(crate) async fn finish(self) -> bool {
        false
    }
}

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
    metadata_candidate_free: bool,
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
        let mut metadata_candidate_free = relative != ".";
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
            metadata_candidate_free &= name.to_str().is_some_and(|name| {
                name.is_ascii() && !pyrn_core::graph::is_root_metadata_candidate_path(name)
            });
            let bytes = name.as_encoded_bytes();
            digest.update(tag);
            digest.update(&(bytes.len() as u64).to_le_bytes());
            digest.update(bytes);
        }
        (DirectoryVersion::read(&path)? == version).then(|| Self {
            digest: digest.finalize(),
            version,
            metadata_candidate_free,
        })
    }
}

#[derive(Default)]
pub(crate) struct DirectoryInventories {
    broad: BTreeMap<String, DirectoryInventory>,
    metadata_root_absence: bool,
}

impl DirectoryInventories {
    pub(crate) fn observe_before_run(
        root: &Path,
        selected_files: &BTreeSet<String>,
        graph: &DependencyGraph,
        traces: &DynamicTraceIndex,
        metadata_root_watch: bool,
        predict_package_imports: bool,
    ) -> Self {
        let mut paths: BTreeSet<&str> = BTreeSet::new();
        for file in selected_files {
            if let Some(trace) = traces.by_test_file.get(file) {
                paths.extend(trace.listed_dirs.iter().map(String::as_str));
            }
        }
        // Collection can populate an import finder's directory cache before the
        // first trace. Only predict regular packages in an initial run. A
        // missing snapshot still prevents seeding for the actual listing.
        if cfg!(target_os = "linux")
            && predict_package_imports
            && selected_files
                .iter()
                .any(|f| !traces.by_test_file.contains_key(f))
        {
            paths.extend(
                graph
                    .py_files
                    .keys()
                    .filter_map(|p| p.strip_suffix("/__init__.py"))
                    .take(512),
            );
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
        Self {
            broad: paths
                .into_iter()
                .filter_map(|path| {
                    DirectoryInventory::read(root, path).map(|proof| (path.to_owned(), proof))
                })
                .collect(),
            metadata_root_absence: metadata_root_watch && Self::metadata_root_candidate_free(root),
        }
    }

    pub(crate) fn metadata_root_candidate_free(root: &Path) -> bool {
        fs::read_dir(root).is_ok_and(|mut entries| {
            entries.by_ref().take(MAX_DIRECTORY_ENTRIES).all(|entry| {
                entry.is_ok_and(|entry| {
                    entry.file_name().to_str().is_some_and(|name| {
                        !pyrn_core::graph::is_root_metadata_candidate_path(name)
                    })
                })
            }) && entries.next().is_none()
        })
    }

    pub(crate) fn verified_metadata_root_absence(&self) -> bool {
        self.metadata_root_absence
    }

    pub(crate) fn verified_metadata_inventories(
        &self,
        files: &BTreeSet<String>,
        graph: &DependencyGraph,
        role: SlotRole,
    ) -> BTreeMap<String, BTreeMap<String, String>> {
        if role != SlotRole::Verify {
            return BTreeMap::new();
        }
        files
            .iter()
            .filter_map(|file| {
                let dirs = graph.metadata_inventory_dirs(file)?;
                let verified: BTreeMap<_, _> = dirs
                    .iter()
                    .filter_map(|dir| {
                        let proof = self.broad.get(dir)?;
                        proof
                            .metadata_candidate_free
                            .then(|| (dir.clone(), proof.digest.to_hex().to_string()))
                    })
                    .collect();
                (!verified.is_empty()).then(|| (file.clone(), verified))
            })
            .collect()
    }

    fn listed_dirs<'a>(
        traces: &'a DynamicTraceIndex,
        graph: &'a DependencyGraph,
        nodeid: &str,
        file: &str,
    ) -> impl Iterator<Item = &'a str> + Clone {
        let dirs = traces
            .by_base_nodeid
            .get(nodeid)
            .or_else(|| traces.by_test_file.get(file))
            .map(|deps| &deps.listed_dirs);
        let implicit_root = graph.requires_broad_root_inventory(file)
            && dirs.is_none_or(|dirs| !dirs.contains("."));
        // Skipping a file-level content edge depends on this inventory even
        // for siblings whose own trace did not enumerate the directory.
        let shared = graph
            .metadata_inventory_dirs(file)
            .into_iter()
            .flatten()
            .filter(move |dir| dirs.is_none_or(|dirs| !dirs.contains(*dir)));
        implicit_root
            .then_some(".")
            .into_iter()
            .chain(dirs.into_iter().flatten().map(String::as_str))
            .chain(shared.map(String::as_str))
    }

    pub(crate) fn bind_keys(
        &self,
        records: &mut [TestCacheKeyRecord],
        traces: &DynamicTraceIndex,
        graph: &DependencyGraph,
    ) {
        for rec in records.iter_mut().filter(|rec| !rec.safety.is_tainted()) {
            let dirs = Self::listed_dirs(traces, graph, &rec.nodeid, &rec.file_path);
            if dirs.clone().next().is_none() {
                continue;
            }
            if let Some(missing) = dirs.clone().find(|dir| !self.broad.contains_key(*dir)) {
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
                hash.update(self.broad[dir].digest.as_bytes());
            }
            rec.cache_key = hash.finalize().to_hex().to_string();
        }
    }

    pub(crate) fn has_proof(
        &self,
        traces: &DynamicTraceIndex,
        graph: &DependencyGraph,
        nodeid: &str,
        file: &str,
    ) -> bool {
        (!graph.has_verified_metadata_root_absence(file) || self.verified_metadata_root_absence())
            && Self::listed_dirs(traces, graph, nodeid, file)
                .all(|dir| self.broad.contains_key(dir))
    }

    pub(crate) fn recheck_after_run<'a>(
        &mut self,
        root: &Path,
        traces: &DynamicTraceIndex,
        graph: &DependencyGraph,
        metadata_root_stable: bool,
        mut cached_nodeids: impl Iterator<Item = &'a str>,
    ) -> Option<String> {
        let metadata_root_changed = self.metadata_root_absence && !metadata_root_stable;
        self.metadata_root_absence &= metadata_root_stable;
        let mut changed = BTreeSet::new();
        self.broad.retain(|dir, before| {
            // A failed watch can mean an entry appeared and disappeared
            // between equal snapshots. Do not downgrade that evidence to a
            // broad root inventory and then serve or seed a hit from it.
            let stable = !(metadata_root_changed && dir == ".")
                && DirectoryInventory::read(root, dir).as_ref() == Some(before);
            if !stable {
                changed.insert(dir.clone());
            }
            stable
        });
        if changed.is_empty() && !metadata_root_changed {
            return None;
        }
        cached_nodeids
            .find_map(|nodeid| {
                let (file, _) = nodeid.split_once("::")?;
                if metadata_root_changed && graph.has_verified_metadata_root_absence(file) {
                    return Some(".");
                }
                Self::listed_dirs(traces, graph, &base_nodeid(nodeid), file)
                    .find(|dir| changed.contains(*dir))
            })
            .map(str::to_owned)
    }
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tests {
    use super::*;

    #[test]
    fn metadata_inventory_is_rechecked_for_a_sibling_without_its_own_listing() {
        use pyrn_core::{DynamicTestTrace, DynamicTraceFile, GraphConfig, InMemoryTree};

        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        fs::create_dir(&data).unwrap();
        fs::write(data.join("payload"), b"initial").unwrap();
        let file = "test_inventory.py";
        let sibling = "test_inventory.py::test_sibling";
        let mut tree = InMemoryTree::default();
        tree.insert(
            file,
            b"def test_lookup(): pass\ndef test_sibling(): pass\n".to_vec(),
        );
        let make = |nodeid: &str| DynamicTestTrace {
            nodeid: nodeid.to_owned(),
            file_path: file.to_owned(),
            outcome: "passed".to_owned(),
            ..Default::default()
        };
        let mut lookup = make("test_inventory.py::test_lookup");
        lookup.listed_dirs.push("data".to_owned());
        lookup.metadata_inventory_dirs.push("data".to_owned());
        let traces = DynamicTraceIndex::from_trace_file(DynamicTraceFile::compact_v2(
            &[lookup, make(sibling)],
            0.0,
            "3.12".to_owned(),
            "sys.monitoring+audit+environ+symbols".to_owned(),
        ));
        let graph = DependencyGraph::build(&tree, Some(&traces), GraphConfig::default());
        let files = BTreeSet::from([file.to_owned()]);
        let observe = || {
            DirectoryInventories::observe_before_run(
                root.path(),
                &files,
                &graph,
                &traces,
                false,
                false,
            )
        };
        let mut inventories = observe();
        assert!(
            inventories.verified_metadata_inventories(&files, &graph, SlotRole::Verify)[file]
                .contains_key("data")
        );
        assert!(
            inventories
                .verified_metadata_inventories(&files, &graph, SlotRole::Agent)
                .is_empty()
        );
        fs::write(data.join("payload"), b"changed").unwrap();
        assert_eq!(
            inventories.recheck_after_run(
                root.path(),
                &traces,
                &graph,
                false,
                [sibling].into_iter()
            ),
            None
        );
        fs::create_dir(data.join("Example.DIST-INFO")).unwrap();
        assert_eq!(
            inventories
                .recheck_after_run(root.path(), &traces, &graph, false, [sibling].into_iter())
                .as_deref(),
            Some("data")
        );
        assert!(!inventories.has_proof(&traces, &graph, sibling, file));
        // A new, stable snapshot containing a distribution still requires broad dependencies.
        assert!(
            observe()
                .verified_metadata_inventories(&files, &graph, SlotRole::Verify)
                .is_empty()
        );
    }

    #[test]
    fn failed_metadata_watch_invalidates_matching_root_snapshots() {
        let root = tempfile::tempdir().unwrap();
        let mut inventories = DirectoryInventories {
            broad: BTreeMap::from([(
                ".".to_owned(),
                DirectoryInventory::read(root.path(), ".").unwrap(),
            )]),
            metadata_root_absence: true,
        };
        let mut traces = DynamicTraceIndex::default();
        traces
            .by_test_file
            .entry("test_a.py".to_owned())
            .or_default()
            .listed_dirs
            .insert(".".to_owned());
        let graph = DependencyGraph::build(
            &pyrn_core::InMemoryTree::default(),
            Some(&traces),
            pyrn_core::GraphConfig::default(),
        );
        assert_eq!(
            inventories
                .recheck_after_run(
                    root.path(),
                    &traces,
                    &graph,
                    false,
                    ["test_a.py::test_a"].into_iter()
                )
                .as_deref(),
            Some(".")
        );
        assert!(!inventories.has_proof(&traces, &graph, "test_a.py::test_a", "test_a.py"));
    }

    #[tokio::test]
    async fn metadata_watch_distinguishes_output_replacement_from_transient_metadata() {
        let Some(python) = std::env::var_os("PYRN_TEST_PYTHON") else {
            return;
        };
        let root = tempfile::tempdir().expect("temporary checkout");
        let output = root.path().join("log.txt");
        fs::write(&output, b"initial").unwrap();
        let names = BTreeSet::from(["log.txt".to_owned()]);
        let Some(watch) = MetadataRootWatch::start(root.path(), Path::new(&python), &names).await
        else {
            // Older Windows and non-NTFS filesystems retain broad inventory checks.
            return;
        };
        fs::remove_file(&output).unwrap();
        fs::write(&output, b"replacement").unwrap();
        let scratch = root.path().join("scratch.bin");
        let scratch_dir = root.path().join("static");
        fs::create_dir(&scratch_dir).unwrap();
        fs::write(&scratch, b"temporary").unwrap();
        fs::remove_dir(&scratch_dir).unwrap();
        fs::remove_file(&scratch).unwrap();
        assert!(watch.finish().await);

        #[cfg(target_os = "linux")]
        {
            let utf8_output = root.path().join("résumé.txt");
            fs::write(&utf8_output, b"initial").unwrap();
            let outputs = BTreeSet::from(["résumé.txt".to_owned()]);
            let watch = MetadataRootWatch::start(root.path(), Path::new(&python), &outputs)
                .await
                .expect("watch declared UTF-8 output");
            fs::remove_file(&utf8_output).unwrap();
            fs::write(&utf8_output, b"replacement").unwrap();
            assert!(watch.finish().await);
        }

        let watch = MetadataRootWatch::start(root.path(), Path::new(&python), &names)
            .await
            .expect("watch unpaired creation");
        fs::write(&scratch, b"retained").unwrap();
        assert!(!watch.finish().await);
        fs::remove_file(&scratch).unwrap();

        let watch = MetadataRootWatch::start(root.path(), Path::new(&python), &names)
            .await
            .expect("watch transient metadata file");
        let candidate_file = root.path().join("transient.EGG-INFO");
        fs::write(&candidate_file, b"metadata").unwrap();
        fs::remove_file(&candidate_file).unwrap();
        assert!(!watch.finish().await);

        let watch = MetadataRootWatch::start(root.path(), Path::new(&python), &names)
            .await
            .expect("second watch on the same checkout");
        let candidate = root.path().join("temporary-1.0.dist-info");
        fs::create_dir(&candidate).unwrap();
        assert!(!DirectoryInventories::metadata_root_candidate_free(
            root.path()
        ));
        fs::remove_dir(&candidate).unwrap();
        assert!(DirectoryInventories::metadata_root_candidate_free(
            root.path()
        ));
        assert!(!watch.finish().await);
    }
}
