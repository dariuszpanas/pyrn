//! A pytest Package collector runs initializer hooks once for its selected descendants.
//! Its outermost active initializer determines both worker affinity and CAS reuse.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;

use pyrn_core::key::TestCacheKeyRecord;
use pyrn_core::tree::{InMemoryTree, TreeSource};

use crate::discovery::package_initializer_has_hooks;

#[derive(Clone)]
struct Lifecycle {
    root: String,
    // Include the initializer source even when the dependency graph only keys its preamble.
    initializers: Vec<blake3::Hash>,
    tracked: bool,
}

#[derive(Default)]
pub(crate) struct PackageLifecycles {
    by_file: BTreeMap<String, Lifecycle>,
}

impl PackageLifecycles {
    pub(crate) fn scan<'a>(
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
        if self.by_file.contains_key(&record.file_path) {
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
            if self.by_file.contains_key(&rec.file_path) {
                records_by_file.entry(&rec.file_path).or_default().push(rec);
            }
        }
        for records in records_by_file.values_mut() {
            records.sort_unstable_by(|a, b| a.nodeid.cmp(&b.nodeid));
        }
        for (root, files) in files_by_root {
            let mut digest = blake3::Hasher::new();
            digest.update(b"pyrn.package-initializer-cohort.v1\0");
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
                digest.update(&(scope.initializers.len() as u64).to_le_bytes());
                for initializer in &scope.initializers {
                    hash_field(&mut digest, initializer.as_bytes());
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
                    hasher.update(b"pyrn.package-initializer-member.v1\0");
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
            initializers: Vec::new(),
            tracked: true,
        });
        scope.initializers.push(blake3::hash(source));
        scope.tracked &= indexed.is_some();
    }
    cache.insert(dir.to_owned(), scope.clone());
    scope
}

fn hash_field(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}
