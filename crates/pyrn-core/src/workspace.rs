//! Dependency ownership in explicitly isolated uv workspaces.
//!
//! A lockfile is not an import map. Only a project can assert isolation, which
//! groups are private and which distributions affect the whole interpreter.
//! Resolve that contract against each revision independently. The same partition
//! feeds both impact analysis and the collection/result cache keys.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use toml::{Table, Value};

use crate::{DependencyGraph, PyrnConfig, TreeSource, blake3_domain_hex, normalize_rel_path};

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceConfig {
    /// Assert that members cannot consume undeclared private dependencies.
    #[serde(default)]
    pub isolated: bool,
    /// Exact member directories mapped to private root dependency groups.
    #[serde(default)]
    pub members: BTreeMap<String, Vec<String>>,
    /// Additional globally visible distributions, including pytest plugins.
    #[serde(default)]
    pub shared_packages: Vec<String>,
}

const GLOBAL: &str = "";
const PROJECT: &str = "pyproject.toml";
const LOCK: &str = "uv.lock";

pub(crate) fn is_manifest(path: &str) -> bool {
    matches!(path, PROJECT | LOCK)
}

/// Only the dependency groups are eligible for partitioning. Pytest cannot
/// interpret those as options. The graph separately hashes every group under
/// its resolved owner, or the original file when resolution fails.
#[must_use]
pub fn pytest_config_projection(bytes: &[u8], config: &PyrnConfig) -> Option<Vec<u8>> {
    if !config.workspace.as_ref()?.isolated {
        return None;
    }
    let mut project = parse(bytes)?;
    project.get("tool")?.get("uv")?.get("workspace")?;
    project.remove("dependency-groups");
    Some(toml::to_string(&project).ok()?.into_bytes())
}

/// For the cold runner, where an actual file read still creates a raw
/// dependency. Retain packaging, dependency, pytest and unknown tool fields.
/// Never apply this to workspace resolution or to an explicit pytest config.
#[must_use]
pub fn cold_config_projection(bytes: &[u8], config: &PyrnConfig) -> Option<Vec<u8>> {
    if config.workspace.is_some() {
        return pytest_config_projection(bytes, config);
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if text.starts_with('\u{feff}') {
        // Rust accepts a BOM. Pytest reads UTF-8 and tomllib rejects it.
        return None;
    }
    let doc = toml::de::DeTable::parse(text).ok()?;
    doc.get_ref().get("project")?.get_ref().as_table()?;

    // Pytest exposes the original option order through Config.inicfg.
    // Preserve the source between actual TOML headers, including apparent
    // headers inside multiline strings. Inline and dotted keys stay raw.
    let mut boundaries = vec![0, text.len()];
    collect_table_starts(doc.get_ref(), bytes, &mut boundaries);
    boundaries.sort_unstable();
    let mut out = Vec::with_capacity(bytes.len());
    for pair in boundaries.windows(2) {
        let section = text.get(pair[0]..pair[1])?;
        let tool = section
            .strip_prefix('[')
            .and_then(|key| key.trim_start_matches('[').strip_prefix("tool."))
            .and_then(|key| key.split_once(['.', ']']));
        if matches!(
            tool,
            Some(("black" | "isort" | "mypy" | "pyright" | "ruff", _))
        ) {
            // TOML 1.1 allows multiline and trailing-comma inline tables,
            // short times and new escapes. Older tomllib rejects them even
            // in unrelated tables, so keep ambiguous syntax in the key.
            if section.contains(['{', ':']) || section.contains("\\x") || section.contains("\\e") {
                return None;
            }
            continue;
        }
        let body = section.trim_end_matches([' ', '\t', '\r', '\n']);
        if !body.is_empty() {
            out.extend_from_slice(body.as_bytes());
            out.push(b'\n');
        }
    }
    Some(out)
}

fn collect_table_starts(table: &toml::de::DeTable<'_>, bytes: &[u8], starts: &mut Vec<usize>) {
    for value in table.values() {
        let entries = value
            .get_ref()
            .as_array()
            .map_or(std::slice::from_ref(value), AsRef::as_ref);
        for entry in entries {
            if let Some(child) = entry.get_ref().as_table() {
                let pos = entry.span().start;
                if bytes.get(pos) == Some(&b'[') {
                    starts.push(pos);
                }
                collect_table_starts(child, bytes, starts);
            }
        }
    }
}

#[must_use]
pub fn cold_project_hash(tree: &dyn TreeSource, config: &PyrnConfig) -> Option<String> {
    if config.workspace.is_some() {
        return None;
    }
    let bytes = cold_config_projection(tree.get(PROJECT)?, config)?;
    Some(blake3_domain_hex("pyrn.pytest.cold-config.v2", &bytes))
}

fn parse(bytes: &[u8]) -> Option<Table> {
    toml::from_str(std::str::from_utf8(bytes).ok()?).ok()
}

fn normalized(name: &str) -> Option<String> {
    let mut out = String::new();
    for b in name.bytes() {
        match b {
            b'-' | b'_' | b'.' if !out.is_empty() => {
                if !out.ends_with('-') {
                    out.push('-');
                }
            }
            _ if b.is_ascii_alphanumeric() => out.push(char::from(b.to_ascii_lowercase())),
            _ => return None,
        }
    }
    (!out.is_empty() && !out.ends_with('-')).then_some(out)
}

fn package_name(record: &Value) -> Option<String> {
    normalized(record.get("name")?.as_str()?)
}

fn has_marker(value: &Value) -> bool {
    match value {
        Value::Table(t) => t
            .iter()
            .any(|(key, v)| key.contains("marker") || has_marker(v)),
        Value::Array(a) => a.iter().any(has_marker),
        _ => false,
    }
}

fn global_tool(name: &str) -> bool {
    matches!(
        name,
        "pytest" | "pluggy" | "coverage" | "setuptools" | "wheel" | "pip" | "uv" | "tox"
    ) || name.starts_with("pytest-")
        || name.ends_with("-pytest")
}

fn take_table(parent: &mut Table, key: &str) -> Option<Table> {
    match parent.remove(key) {
        Some(Value::Table(t)) => Some(t),
        Some(_) => None,
        None => Some(Table::new()),
    }
}

fn canonical_groups(groups: Table) -> Option<BTreeMap<String, Value>> {
    let mut result = BTreeMap::new();
    for (key, value) in groups {
        if result.insert(normalized(&key)?, value).is_some() {
            return None;
        }
    }
    Some(result)
}

/// Owners propagate down every edge, including optional dependencies. A
/// second owner makes a node shared and must reach its descendants too.
#[derive(Default)]
struct Ownership {
    owners: BTreeMap<String, String>,
    edges: BTreeMap<String, BTreeSet<String>>,
}

impl Ownership {
    fn assign(&mut self, name: &str, owner: &str) -> Option<()> {
        let mut pending = VecDeque::from([name.to_owned()]);
        while let Some(current) = pending.pop_front() {
            match self.owners.get_mut(&current) {
                Some(previous) if previous == owner || previous == GLOBAL => continue,
                Some(previous) => previous.clear(),
                None => {
                    self.owners.insert(current.clone(), owner.to_owned());
                }
            }
            pending.extend(self.edges.get(&current)?.iter().cloned());
        }
        Some(())
    }

    fn finish(&mut self) -> Option<()> {
        let unassigned: Vec<_> = self
            .edges
            .keys()
            .filter(|k| !self.owners.contains_key(*k))
            .cloned()
            .collect();
        for name in unassigned {
            self.assign(&name, GLOBAL)?;
        }
        Some(())
    }
}

fn locked_dependencies(
    items: &Value,
    packages: &BTreeMap<String, Value>,
) -> Option<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for dep in items.as_array()? {
        let name = package_name(dep)?;
        let target = packages.get(&name)?;
        for key in ["version", "source"] {
            if dep.get(key).is_some_and(|v| target.get(key) != Some(v)) {
                return None;
            }
        }
        names.insert(name);
    }
    Some(names)
}

#[derive(Default, Serialize)]
struct Partition {
    packages: Records,
    groups: Records,
    manifest: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct Workspace {
    pub project: String,
    pub shared: String,
    members: BTreeMap<String, String>,
    package_owners: BTreeMap<String, String>,
    broad: BTreeSet<String>,
    raw: String,
}

fn digest(value: &impl Serialize) -> Option<String> {
    Some(blake3_domain_hex(
        "pyrn.workspace.v1",
        toml::to_string(value).ok()?.as_bytes(),
    ))
}

fn parse_lock(lock: &mut Table) -> Option<Records> {
    if lock.get("version")?.as_integer()? != 1
        || !matches!(lock.get("revision")?.as_integer()?, 1..=5)
        || lock.keys().any(|k| {
            !matches!(
                k.as_str(),
                "version" | "revision" | "requires-python" | "options" | "manifest" | "package"
            )
        })
    {
        return None;
    }
    let Value::Array(records) = lock.remove("package")? else {
        return None;
    };
    let mut packages = BTreeMap::new();
    for package in records {
        let name = package_name(&package)?;
        let source = package.get("source")?.as_table()?;
        let (kind, location) = source.iter().next()?;
        if source.len() != 1
            || !matches!(
                kind.as_str(),
                "editable" | "virtual" | "registry" | "directory"
            )
            || location.as_str()?.is_empty()
            || package.get("version")?.as_str()?.is_empty()
            || package.as_table()?.keys().any(|field| {
                !matches!(
                    field.as_str(),
                    "name"
                        | "source"
                        | "version"
                        | "dependencies"
                        | "optional-dependencies"
                        | "dev-dependencies"
                        | "metadata"
                        | "sdist"
                        | "wheels"
                )
            })
            || packages.insert(name, package).is_some()
        {
            return None;
        }
    }
    Some(packages)
}

impl Workspace {
    pub(crate) fn resolve(tree: &dyn TreeSource, config: &PyrnConfig) -> Option<Self> {
        let policy = config.workspace.as_ref()?;
        if !policy.isolated
            || config.implicit_fixture_requests
            || !config.config_errors.is_empty()
            || config
                .extra_full_triggers
                .iter()
                .any(|p| is_manifest(&normalize_rel_path(p)))
            || PyrnConfig::from_tree(tree).workspace.as_ref() != Some(policy)
        {
            return None;
        }
        let mut project = parse(tree.get(PROJECT)?)?;
        let mut lock = parse(tree.get(LOCK)?)?;
        let mut packages = parse_lock(&mut lock)?;
        let manifest = lock.get_mut("manifest")?.as_table_mut()?;
        if manifest
            .keys()
            .any(|key| !matches!(key.as_str(), "members" | "dependency-groups"))
        {
            return None;
        }
        let root = match project.get("project") {
            None => None,
            Some(p) => Some(package_name(p)?),
        };
        let groups = take_groups(&mut project, manifest, &mut packages, root.as_deref())?;
        let uv = project.get("tool")?.get("uv")?.as_table()?;
        if uv.contains_key("dev-dependencies") || uv.contains_key("conflicts") {
            return None;
        }
        let mut ownership = Ownership::default();
        for (name, pkg) in &packages {
            ownership
                .edges
                .insert(name.clone(), package_dependencies(pkg, &packages)?);
        }
        let mut partitions = member_partitions(
            tree,
            policy,
            uv.get("workspace")?.as_table()?,
            manifest,
            &packages,
            root.as_deref(),
            &mut ownership,
        )?;
        for (name, pkg) in &packages {
            if global_tool(name) || has_marker(pkg) {
                ownership.assign(name, GLOBAL)?;
            }
        }
        for name in &policy.shared_packages {
            let name = normalized(name)?;
            if packages.contains_key(&name) {
                ownership.assign(&name, GLOBAL)?;
            }
        }
        let group_owners = resolve_groups(policy, uv, &groups, &packages, &mut ownership)?;
        for (name, pkg) in packages {
            partitions
                .get_mut(ownership.owners.get(&name)?)?
                .packages
                .insert(name, pkg);
        }
        for (name, group) in groups {
            partitions
                .get_mut(group_owners.owners.get(&name)?)?
                .groups
                .insert(name, group);
        }
        let shared = partitions.remove(GLOBAL)?;
        let mut members = BTreeMap::new();
        for (member, partition) in partitions {
            members.insert(member, digest(&partition)?);
        }
        let raw = format!(
            "{}:{}",
            tree.raw_blob_hash(PROJECT)?,
            tree.raw_blob_hash(LOCK)?
        );
        Some(Self {
            project: digest(&project)?,
            shared: format!(
                "{}:{}:{}",
                digest(policy)?,
                digest(&lock)?,
                digest(&shared)?
            ),
            members,
            package_owners: ownership.owners,
            broad: BTreeSet::new(),
            raw,
        })
    }

    fn owner(&self, path: &str) -> &str {
        path.match_indices('/')
            .find_map(|(i, _)| self.members.get_key_value(&path[..i]))
            .map_or(GLOBAL, |(key, _)| key.as_str())
    }

    /// Preserve ordinary file edges for readers of either manifest, including
    /// transitive consumers and runtime-only reads. A cross-member import or
    /// unresolved reader invalidates the isolation proof for its consumers.
    pub(crate) fn index_consumers(&mut self, graph: &DependencyGraph) {
        let mut pending = vec![PROJECT.to_owned(), LOCK.to_owned()];
        if let Some(readers) = graph.dir_watchers.get(".") {
            pending.extend(readers.iter().cloned());
        }
        for (path, parsed) in &graph.py_files {
            let owner = self.owner(path);
            let foreign = |target: &str| !target.is_empty() && target != owner;
            let foreign_module = |module: &String| {
                module
                    .split('.')
                    .next()
                    .and_then(normalized)
                    .and_then(|name| self.package_owners.get(&name))
                    .is_some_and(|o| foreign(o))
            };
            if parsed.parse_fallback
                || parsed.uses_dynamic_file_exec
                || parsed.uses_unresolvable_dynamic_import
                || parsed.uses_unresolvable_asset_io
                || parsed.uses_unresolved_namespace
                || !parsed.pytest_plugins.is_empty()
                || parsed.imports.iter().filter(|i| i.level == 0).any(|i| {
                    let modules = match &i.module {
                        Some(module) => std::slice::from_ref(module),
                        None => i.names.as_slice(),
                    };
                    modules.iter().any(foreign_module)
                })
                || parsed
                    .explicit_module_refs
                    .iter()
                    .any(|(m, _)| foreign_module(m))
                || parsed.pkgutil_package_refs.iter().any(foreign_module)
                || graph
                    .forward_deps
                    .get(path)
                    .is_some_and(|deps| deps.keys().any(|p| foreign(self.owner(p))))
            {
                pending.push(path.clone());
            }
        }
        for (path, tests) in &graph.dynamic_file_refs {
            let target = self.owner(path);
            for test in tests {
                if is_manifest(path) || (!target.is_empty() && target != self.owner(test)) {
                    pending.push(test.clone());
                }
            }
        }
        while let Some(path) = pending.pop() {
            if let Some(dependents) = graph.reverse_deps.get(&path)
                && !self.broad.contains(&path)
            {
                pending.extend(dependents.iter().cloned());
            }
            self.broad.insert(path);
        }
    }

    pub(crate) fn fingerprint(&self, file: &str) -> &str {
        if self.broad.contains(file) {
            return &self.raw;
        }
        self.members.get(self.owner(file)).unwrap_or(&self.raw)
    }

    pub(crate) fn previous(&self, base: &dyn TreeSource, config: &PyrnConfig) -> Option<Self> {
        let old = Self::resolve(base, config)?;
        (self.shared == old.shared && self.project == old.project && self.raw != old.raw)
            .then_some(old)
    }
}

impl DependencyGraph {
    /// Whether this graph fingerprints the pytest configuration separately
    /// from the private workspace dependencies in the same file.
    #[must_use]
    pub fn has_isolated_workspace(&self) -> bool {
        self.workspace.is_some()
    }
}

/// The runner loads traces before graph construction can detect external
/// collection hooks. Project identity depends only on the root config.
/// The environment key still includes the complete raw files on fallback.
#[must_use]
pub fn project_hash(tree: &dyn TreeSource, config: &PyrnConfig) -> Option<String> {
    let bytes = pytest_config_projection(tree.get(PROJECT)?, config)?;
    Some(blake3_domain_hex("pyrn.workspace.v1", &bytes))
}

fn package_dependencies(
    package: &Value,
    packages: &BTreeMap<String, Value>,
) -> Option<BTreeSet<String>> {
    let mut edges = BTreeSet::new();
    if let Some(items) = package.get("dependencies") {
        edges.extend(locked_dependencies(items, packages)?);
    }
    for field in ["dev-dependencies", "optional-dependencies"] {
        if let Some(groups) = package.get(field) {
            for items in groups.as_table()?.values() {
                edges.extend(locked_dependencies(items, packages)?);
            }
        }
    }
    Some(edges)
}

/// uv expands include-group in the lock. Check the flattened names against
/// the source declarations, rejecting missing references and cycles.
fn expand_groups(
    groups: &Ownership,
    direct: &mut BTreeMap<String, BTreeSet<String>>,
) -> Option<()> {
    let mut pending = groups.edges.clone();
    let mut parents = BTreeMap::<&str, Vec<&str>>::new();
    let mut ready = Vec::new();
    for (name, children) in &groups.edges {
        if children.is_empty() {
            ready.push(name.as_str());
        }
        for child in children {
            parents.entry(child).or_default().push(name);
        }
    }
    while let Some(done) = ready.pop() {
        pending.remove(done);
        for &parent in parents.get(done).into_iter().flatten() {
            let deps = direct.get(done)?.clone();
            direct.get_mut(parent)?.extend(deps);
            let missing = pending.get_mut(parent)?;
            missing.remove(done);
            if missing.is_empty() {
                ready.push(parent);
            }
        }
    }
    pending.is_empty().then_some(())
}

type Records = BTreeMap<String, Value>;

/// Group rows live on the manifest for a virtual workspace, but on the
/// root package and its metadata when the workspace has a root project.
fn take_groups(
    project: &mut Table,
    manifest: &mut Table,
    packages: &mut Records,
    root: Option<&str>,
) -> Option<Records> {
    let declared = canonical_groups(take_table(project, "dependency-groups")?)?;
    let (mut locked, mut metadata) = if let Some(name) = root {
        if manifest.contains_key("dependency-groups") {
            return None;
        }
        let pkg = packages.get_mut(name)?.as_table_mut()?;
        let dev = take_table(pkg, "dev-dependencies")?;
        let meta = match pkg.get_mut("metadata") {
            Some(t) => take_table(t.as_table_mut()?, "requires-dev")?,
            None => Table::new(),
        };
        (canonical_groups(dev)?, Some(canonical_groups(meta)?))
    } else {
        (
            canonical_groups(take_table(manifest, "dependency-groups")?)?,
            None,
        )
    };
    let mut records = BTreeMap::new();
    for (name, spec) in declared {
        let mut values = vec![spec, locked.remove(&name)?];
        if let Some(meta) = &mut metadata {
            values.push(meta.remove(&name)?);
        }
        records.insert(name, Value::Array(values));
    }
    if !locked.is_empty() || metadata.is_some_and(|m| !m.is_empty()) {
        return None;
    }
    Some(records)
}

/// A root default group can install the workspace for development without
/// making every member's dependency tree shared. Require matching workspace,
/// manifest and lock evidence. The group itself stays in the shared partition.
fn installs_member(
    name: &str,
    package: &Value,
    policy: &WorkspaceConfig,
    sources: &Records,
    locked: &[Value],
) -> bool {
    let Some(path) = local_path(package) else {
        return false;
    };
    if !policy.members.contains_key(path)
        || !sources
            .get(name)
            .and_then(Value::as_table)
            .is_some_and(|source| {
                source.len() == 1 && source.get("workspace").and_then(Value::as_bool) == Some(true)
            })
    {
        return false;
    }
    // A virtual root has just the manifest row. A root package also has a
    // resolved dev-dependencies row containing only the member's name.
    for (i, values) in locked.iter().enumerate() {
        let Some(entries) = values.as_array() else {
            return false;
        };
        let mut matching = entries
            .iter()
            .filter(|dep| package_name(dep).as_deref() == Some(name));
        let Some(entry) = matching.next().and_then(Value::as_table) else {
            return false;
        };
        if matching.next().is_some() {
            return false;
        }
        if i + 1 == locked.len() {
            let Some(source) = package.get("source").and_then(Value::as_table) else {
                return false;
            };
            if entry.len() != 2 || !source.iter().all(|(k, v)| entry.get(k) == Some(v)) {
                return false;
            }
        } else if entry.len() != 1 {
            return false;
        }
    }
    true
}

fn resolve_groups(
    policy: &WorkspaceConfig,
    uv: &Table,
    records: &Records,
    packages: &Records,
    package_owners: &mut Ownership,
) -> Option<Ownership> {
    let mut groups = Ownership::default();
    let mut requirements = BTreeMap::new();
    let mut shared = BTreeSet::new();
    let mut direct_installs = BTreeMap::new();
    for (group, row) in records {
        let mut deps = BTreeSet::new();
        let mut bare = BTreeSet::new();
        let mut includes = BTreeSet::new();
        for requirement in row.as_array()?.first()?.as_array()? {
            if let Some(text) = requirement.as_str() {
                let name = text
                    .trim()
                    .split([' ', '\t', '=', '<', '>', '!', '~', '[', ';', '('])
                    .next()?;
                let package = normalized(name)?;
                if deps.insert(package.clone()) && text.trim() == name {
                    bare.insert(package);
                } else {
                    // A version, extra, marker or second requirement is more
                    // than simply installing the declared member.
                    bare.remove(&package);
                }
                if text.contains(';') {
                    shared.insert(group.clone());
                }
            } else {
                let include = requirement.as_table()?;
                if include.len() != 1 {
                    return None;
                }
                includes.insert(normalized(include.get("include-group")?.as_str()?)?);
            }
        }
        if has_marker(row) {
            shared.insert(group.clone());
        }
        requirements.insert(group.clone(), deps);
        direct_installs.insert(group.clone(), bare);
        groups.edges.insert(group.clone(), includes);
    }
    expand_groups(&groups, &mut requirements)?;
    for (member, names) in &policy.members {
        for name in names {
            groups.assign(&normalized(name)?, member)?;
        }
    }
    let mut defaults = BTreeSet::new();
    match uv.get("default-groups") {
        None if records.contains_key("dev") => {
            defaults.insert("dev".to_owned());
        }
        None => {}
        Some(v) if v.as_str() == Some("all") => defaults.extend(records.keys().cloned()),
        Some(v) => {
            for group in v.as_array()? {
                defaults.insert(normalized(group.as_str()?)?);
            }
        }
    }
    // Keep explicit private group assignments, ambiguous marker groups and
    // groups included by another consumer under the ordinary ownership rules.
    direct_installs.retain(|group, names| {
        !names.is_empty()
            && defaults.contains(group)
            && !shared.contains(group)
            && !groups.owners.contains_key(group)
            && !groups.edges.values().any(|deps| deps.contains(group))
    });
    let sources = match uv.get("sources") {
        Some(v) if !direct_installs.is_empty() => canonical_groups(v.as_table()?.clone())?,
        _ => Records::new(),
    };
    for group in shared.union(&defaults) {
        groups.assign(group, GLOBAL)?;
    }
    groups.finish()?;
    for (group, names) in &requirements {
        let locked_rows = records.get(group)?.as_array()?.get(1..)?;
        for locked in locked_rows {
            if &locked_dependencies(locked, packages)? != names {
                return None;
            }
        }
        for name in names {
            if direct_installs
                .get(group)
                .is_some_and(|bare| bare.contains(name))
                && installs_member(name, packages.get(name)?, policy, &sources, locked_rows)
            {
                continue;
            }
            package_owners.assign(name, groups.owners.get(group)?)?;
        }
    }
    package_owners.finish()?;
    // An edit to a requirement on a shared package may constrain every
    // environment, even if the selected package version did not change.
    for (group, names) in requirements {
        if names
            .iter()
            .any(|name| package_owners.owners[name] == GLOBAL)
        {
            groups.owners.insert(group, GLOBAL.to_owned());
        }
    }
    Some(groups)
}

fn local_path(record: &Value) -> Option<&str> {
    let src = record.get("source")?.as_table()?;
    src.get("editable").or_else(|| src.get("virtual"))?.as_str()
}

fn matches_member(pattern: &str, path: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        (prefix.is_empty() || prefix.ends_with('/'))
            && path
                .strip_prefix(prefix)
                .is_some_and(|s| !s.is_empty() && !s.contains('/'))
    } else {
        pattern == path
    }
}

fn member_partitions(
    tree: &dyn TreeSource,
    policy: &WorkspaceConfig,
    workspace: &Table,
    manifest: &Table,
    packages: &Records,
    root: Option<&str>,
    ownership: &mut Ownership,
) -> Option<BTreeMap<String, Partition>> {
    if policy.members.len() < 2 || workspace.len() != 1 {
        return None;
    }
    let mut names = BTreeSet::new();
    let mut partitions = BTreeMap::from([(GLOBAL.to_owned(), Partition::default())]);
    let mut paths = BTreeSet::new();
    let patterns = workspace.get("members")?.as_array()?;
    for pattern in patterns {
        let text = pattern.as_str()?;
        if text.contains(['?', '[', ']', '{', '}'])
            || text.strip_suffix('*').unwrap_or(text).contains('*')
            || !policy.members.keys().any(|path| matches_member(text, path))
        {
            return None;
        }
    }
    for path in policy.members.keys() {
        if path.is_empty()
            || normalize_rel_path(path) != *path
            || path.split('/').any(|s| matches!(s, "." | ".." | ""))
            || !paths.insert(path.to_lowercase())
            || !patterns
                .iter()
                .any(|v| v.as_str().is_some_and(|p| matches_member(p, path)))
        {
            return None;
        }
        let project = parse(tree.get(&format!("{path}/{PROJECT}"))?)?;
        let metadata = project.get("project")?;
        let name = package_name(metadata)?;
        if local_path(packages.get(&name)?)? != path
            || !names.insert(name.clone())
            || metadata
                .get("entry-points")
                .and_then(|e| e.get("pytest11"))
                .is_some()
        {
            return None;
        }
        ownership.assign(&name, path)?;
        partitions.insert(
            path.clone(),
            Partition {
                manifest: Some(digest(&project)?),
                ..Partition::default()
            },
        );
    }
    for path in &paths {
        if path
            .match_indices('/')
            .any(|(i, _)| paths.contains(&path[..i]))
        {
            return None;
        }
    }
    if let Some(root) = root {
        if local_path(packages.get(root)?)? != "." || !names.insert(root.to_owned()) {
            return None;
        }
        ownership.assign(root, GLOBAL)?;
    }
    let locked = manifest.get("members")?.as_array()?;
    let actual = locked
        .iter()
        .map(|name| normalized(name.as_str()?))
        .collect::<Option<BTreeSet<_>>>()?;
    if actual.len() != locked.len() || actual != names {
        return None;
    }
    Some(partitions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cold_projection_keeps_order_and_only_omits_complete_tool_tables() {
        let config = PyrnConfig::default();
        let project = "[project]\nname = 'demo'\ndescription = '''\n[tool.ruff]\nkeep me\n'''\n";
        let pytest = "[tool.pytest.ini_options]\nminversion = '8'\naddopts = '-q'\n";
        let plugins =
            "[[tool.plugin.rules]]\nname = 'live'\n[[tool.plugin.rules]]\nname = 'extra'\n";
        let clean = format!("{project}{pytest}{plugins}");
        let with_tools = format!(
            "{project}\n[tool.ruff]\nline-length = 90\n[tool.ruff.lint]\nselect = ['E']\n\
             {pytest}\n[[tool.mypy.overrides]]\nmodule = 'demo'\n{plugins}"
        );
        let project_bytes = |input: &str| cold_config_projection(input.as_bytes(), &config);
        assert_eq!(project_bytes(&clean).unwrap(), clean.as_bytes());
        assert_eq!(project_bytes(&with_tools), project_bytes(&clean));
        let reversed = "[tool.pytest.ini_options]\naddopts = '-q'\nminversion = '8'\n";
        assert_ne!(
            project_bytes(&clean),
            project_bytes(&clean.replace(pytest, reversed))
        );
        assert_ne!(
            project_bytes(&clean),
            project_bytes(&clean.replace("keep me", "edit"))
        );
        assert_ne!(
            project_bytes(&clean),
            project_bytes(&clean.replace("extra", "another"))
        );
        assert_ne!(
            project_bytes(&clean),
            project_bytes(&format!("tool.ruff.check = 1\n{clean}"))
        );
        assert!(project_bytes(&format!("\u{feff}{clean}")).is_none());
        for item in [
            "a = { key = 1, }",
            "a = {\nkey = 1\n}",
            "a = 12:34",
            r#"a = "\x22""#,
            r#"a = "\e""#,
        ] {
            assert!(
                project_bytes(&format!("{clean}[tool.ruff]\n{item}\n")).is_none(),
                "{item}"
            );
        }
    }
}
