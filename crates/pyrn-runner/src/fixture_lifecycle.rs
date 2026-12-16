//! Pytest fixtures and initializer hooks can share setup and teardown across tests.
//! Keep their selected consumers together during impact selection and CAS reuse.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use pyrn_core::graph::DependencyGraph;
use pyrn_core::key::TestCacheKeyRecord;
use pyrn_core::tree::{InMemoryTree, TreeSource};

use crate::discovery::{DiscoveredFile, package_initializer_has_hooks};
use crate::scheduler::fixture_affinity_groups;
use crate::worker_groups::WorkerGroups;

#[derive(Clone)]
struct Lifecycle {
    root: String,
    module_consumers: Option<BTreeSet<String>>,
    // Include lifecycle sources even when the dependency graph only keys the preamble.
    sources: Vec<blake3::Hash>,
    tracked: bool,
}

#[derive(Default)]
pub(crate) struct FixtureLifecycles {
    by_file: BTreeMap<String, Lifecycle>,
}

impl FixtureLifecycles {
    pub(crate) fn scan_package_initializers<'a>(
        project_root: &Path,
        files: impl IntoIterator<Item = &'a str>,
        tree: Option<&InMemoryTree>,
    ) -> Self {
        let mut directories = HashMap::new();
        let by_file = files
            .into_iter()
            .filter_map(|file| {
                let dir = file.rsplit_once('/').map_or("", |(dir, _)| dir);
                let lifecycle = enclosing_lifecycle(project_root, dir, tree, &mut directories)?;
                Some((file.to_owned(), lifecycle))
            })
            .collect();
        Self { by_file }
    }

    pub(crate) fn root(&self, file: &str) -> Option<&str> {
        self.by_file.get(file).map(|scope| scope.root.as_str())
    }

    pub(crate) fn add_package_fixtures(
        &mut self,
        project_root: &Path,
        files: &[DiscoveredFile],
        tree: &InMemoryTree,
        worker_groups: &WorkerGroups,
    ) {
        let mut owner_inputs = HashMap::new();
        for group in fixture_affinity_groups(files, worker_groups) {
            let root = group
                .iter()
                .flat_map(|file| &file.package_fixture_roots)
                .min()
                .cloned()
                // A named xdist group can span several packages with no
                // package fixture. Its sorted membership is keyed below.
                .unwrap_or_else(|| format!("worker-group:{}", group[0].rel_path));
            for file in &group {
                let scope = self
                    .by_file
                    .entry(file.rel_path.clone())
                    .or_insert_with(|| Lifecycle {
                        root: root.clone(),
                        module_consumers: None,
                        sources: Vec::new(),
                        tracked: true,
                    });
                scope.root.clone_from(&root);
                for owner in &file.package_fixture_roots {
                    let (digest, tracked) = owner_inputs
                        .entry(owner.as_str())
                        .or_insert_with(|| fixture_owner_inputs(project_root, owner, tree));
                    scope.sources.push(*digest);
                    scope.tracked &= *tracked;
                }
            }
        }
    }

    pub(crate) fn add_module_fixtures(
        &mut self,
        files: &[DiscoveredFile],
        graph: &DependencyGraph,
    ) {
        for file in files.iter().filter(|file| file.has_module_fixture) {
            let consumers: BTreeSet<_> = graph
                .deferred_fixture_teardown_consumers(&file.rel_path)
                .map(str::to_owned)
                .collect();
            if consumers.is_empty() {
                continue;
            }
            // A package group already covers every item in each of its modules.
            self.by_file
                .entry(file.rel_path.clone())
                .or_insert_with(|| Lifecycle {
                    root: file.rel_path.clone(),
                    module_consumers: Some(consumers),
                    sources: Vec::new(),
                    tracked: true,
                });
        }
    }

    pub(crate) fn contains_test(&self, record: &TestCacheKeyRecord) -> bool {
        self.by_file.get(&record.file_path).is_some_and(|scope| {
            scope
                .module_consumers
                .as_ref()
                .is_none_or(|consumers| consumers.contains(&record.nodeid))
        })
    }

    pub(crate) fn include_siblings(&self, files: &mut BTreeSet<String>) {
        if self.by_file.is_empty() {
            return;
        }
        let roots: BTreeSet<&str> = files.iter().filter_map(|file| self.root(file)).collect();
        files.extend(
            self.by_file
                .iter()
                .filter(|(_, scope)| roots.contains(scope.root.as_str()))
                .map(|(file, _)| file.clone()),
        );
    }

    pub(crate) fn cache_key<'a>(
        &self,
        record: &'a TestCacheKeyRecord,
        group_keys: &'a BTreeMap<String, String>,
    ) -> Option<&'a str> {
        if self.contains_test(record) {
            group_keys.get(&record.nodeid).map(String::as_str)
        } else {
            Some(&record.cache_key)
        }
    }

    /// Bind each test key to the selected files and the dependency keys of all their members.
    /// If any selected file or family cannot provide a complete witness, the group cannot cache.
    pub(crate) fn cache_keys<'a>(
        &self,
        selected: &BTreeSet<String>,
        records: impl IntoIterator<Item = &'a TestCacheKeyRecord>,
        file_eligible: impl Fn(&str) -> bool,
        test_eligible: impl Fn(&TestCacheKeyRecord) -> bool,
    ) -> BTreeMap<String, String> {
        let mut keys = BTreeMap::new();
        if self.by_file.is_empty() {
            return keys;
        }
        let mut files_by_root: BTreeMap<&str, Vec<(&str, &Lifecycle)>> = BTreeMap::new();
        for (file, scope) in &self.by_file {
            if selected.contains(file) {
                files_by_root
                    .entry(&scope.root)
                    .or_default()
                    .push((file, scope));
            }
        }
        let mut records_by_file: BTreeMap<&str, Vec<&TestCacheKeyRecord>> = BTreeMap::new();
        for rec in records {
            if self.contains_test(rec) {
                records_by_file.entry(&rec.file_path).or_default().push(rec);
            }
        }
        for records in records_by_file.values_mut() {
            records.sort_unstable_by(|a, b| a.nodeid.cmp(&b.nodeid));
        }
        for (root, files) in files_by_root {
            let (group_domain, member_domain): (&[u8], &[u8]) =
                if files[0].1.module_consumers.is_some() {
                    (
                        b"pyrn.module-lifecycle-group.v1\0",
                        b"pyrn.module-lifecycle-member.v1\0",
                    )
                } else {
                    (
                        b"pyrn.package-lifecycle-group.v1\0",
                        b"pyrn.package-lifecycle-member.v1\0",
                    )
                };
            let mut digest = blake3::Hasher::new();
            digest.update(group_domain);
            hash_field(&mut digest, root.as_bytes());
            let mut members = Vec::new();
            for (file, scope) in &files {
                let Some(records) = records_by_file.get(file) else {
                    break;
                };
                if !scope.tracked
                    || !file_eligible(file)
                    || records
                        .iter()
                        .any(|rec| rec.safety.is_tainted() || !test_eligible(rec))
                {
                    break;
                }
                hash_field(&mut digest, file.as_bytes());
                digest.update(&(scope.sources.len() as u64).to_le_bytes());
                for source in &scope.sources {
                    hash_field(&mut digest, source.as_bytes());
                }
                digest.update(&(records.len() as u64).to_le_bytes());
                for rec in records {
                    hash_field(&mut digest, rec.nodeid.as_bytes());
                    hash_field(&mut digest, rec.cache_key.as_bytes());
                }
                members.push(records);
            }
            if members.len() == files.len() {
                let digest = digest.finalize();
                for rec in members.into_iter().flatten() {
                    let mut hasher = blake3::Hasher::new();
                    hasher.update(member_domain);
                    hasher.update(digest.as_bytes());
                    hash_field(&mut hasher, rec.nodeid.as_bytes());
                    keys.insert(rec.nodeid.clone(), hasher.finalize().to_hex().to_string());
                }
            }
        }
        keys
    }
}

fn enclosing_lifecycle(
    project_root: &Path,
    dir: &str,
    tree: Option<&InMemoryTree>,
    cache: &mut HashMap<String, Option<Lifecycle>>,
) -> Option<Lifecycle> {
    if let Some(scope) = cache.get(dir) {
        return scope.clone();
    }
    let mut scope = if dir.is_empty() {
        None
    } else {
        let parent = dir.rsplit_once('/').map_or("", |(parent, _)| parent);
        enclosing_lifecycle(project_root, parent, tree, cache)
    };
    let initializer = if dir.is_empty() {
        "__init__.py".to_owned()
    } else {
        format!("{dir}/__init__.py")
    };
    let indexed = tree.and_then(|tree| tree.get(&initializer));
    let on_disk;
    let source = if let Some(bytes) = indexed {
        Some(bytes)
    } else {
        on_disk = fs::read(project_root.join(initializer));
        on_disk.as_deref().ok()
    };
    if let Some(source) = source
        && package_initializer_has_hooks(&String::from_utf8_lossy(source))
    {
        let scope = scope.get_or_insert_with(|| Lifecycle {
            root: dir.to_owned(),
            module_consumers: None,
            sources: Vec::new(),
            tracked: true,
        });
        scope.sources.push(blake3::hash(source));
        scope.tracked &= indexed.is_some();
    }
    cache.insert(dir.to_owned(), scope.clone());
    scope
}

pub(crate) fn may_have_package_fixtures<'a>(
    project_root: &Path,
    files: impl IntoIterator<Item = &'a str>,
) -> bool {
    let mut checked = HashSet::new();
    files.into_iter().any(|file| {
        Path::new(file).ancestors().skip(1).any(|directory| {
            checked.insert(directory) && project_root.join(directory).join("__init__.py").is_file()
        })
    })
}

fn fixture_owner_inputs(
    project_root: &Path,
    owner: &str,
    tree: &InMemoryTree,
) -> (blake3::Hash, bool) {
    let mut digest = blake3::Hasher::new();
    let mut tracked = true;
    hash_field(&mut digest, owner.as_bytes());
    for name in ["__init__.py", "conftest.py"] {
        let path = if owner.is_empty() {
            name.to_owned()
        } else {
            format!("{owner}/{name}")
        };
        hash_field(&mut digest, name.as_bytes());
        if let Some(bytes) = tree.get(&path) {
            hash_field(&mut digest, blake3::hash(bytes).as_bytes());
        } else {
            hash_field(&mut digest, b"");
            // Package ownership requires an indexed initializer. A conftest may be absent.
            tracked &= name == "conftest.py"
                && fs::symlink_metadata(project_root.join(path))
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
        }
    }
    (digest.finalize(), tracked)
}

fn hash_field(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}
