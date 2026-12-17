//! Source evidence for package grouping, kept with a single discovery result.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::{ConftestFixtureSummary, DiscoveredFile, normalize_rel_path};

pub(super) fn module_lines(path: &Path, content: &str) -> (Vec<(usize, String)>, Vec<usize>) {
    let mut starts = Vec::new();
    let lines = if path.file_name().is_some_and(|name| name == "conftest.py") {
        super::split_python_logical_lines_numbered(content, |line| starts.push(line))
    } else {
        super::split_python_logical_lines(content)
    };
    (lines, starts)
}

type Location = (usize, &'static str);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Evidence {
    autouse: Option<Location>,
    requested: Option<Location>,
    local: Option<Location>,
    registration: Option<Location>,
}

impl Evidence {
    pub(super) fn fixture(&mut self, line: usize, dynamic: bool, autouse: bool) {
        let reason = if dynamic {
            "computed fixture scope"
        } else {
            "package-scoped fixture"
        };
        let location = if autouse {
            &mut self.autouse
        } else {
            &mut self.requested
        };
        location.get_or_insert((line, reason));
    }
}

/// Observe the scanner's actual decisions, including branches that end in
/// `continue`. Keep the statement that first raised each flag, without
/// retaining source text in the result or parsing the file a second time.
pub(super) struct Observer<'a> {
    lines: &'a [(usize, String)],
    starts: &'a [usize],
    defs: usize,
    // Class bases are verified after scanning the rest of the module.
    base_lines: Vec<usize>,
}

impl<'a> Observer<'a> {
    pub(super) fn new(
        summary: &ConftestFixtureSummary,
        lines: &'a [(usize, String)],
        starts: &'a [usize],
    ) -> Self {
        Self {
            lines,
            starts,
            defs: summary.defs.len(),
            base_lines: Vec::new(),
        }
    }

    pub(super) fn observe_completed(
        &mut self,
        summary: &mut ConftestFixtureSummary,
        count: usize,
        bases: usize,
    ) {
        if self.starts.is_empty() || count == 0 {
            return;
        }
        let idx = count - 1;
        let line = self.starts[idx];
        self.base_lines.resize(bases, line);
        let code = self.lines[idx].1.trim_start();
        let evidence = &mut summary.grouping;
        for def in summary.defs.get(self.defs..).unwrap_or_default() {
            if !def.from_session_plugin && (def.is_package_scope || def.is_dynamic_scope) {
                evidence.fixture(line, def.is_dynamic_scope, def.autouse);
            }
        }
        self.defs = summary.defs.len();
        let registration =
            summary.has_conftest_plugin_registration && evidence.registration.is_none();
        let local = (summary.has_unresolved_package_fixture
            || !summary.unresolved_package_names.is_empty())
            && evidence.local.is_none();
        if !registration && !local {
            return;
        }
        let reason = if code.starts_with("from ") || code.starts_with("import ") {
            if registration {
                "import may register fixtures"
            } else {
                "unresolved fixture import"
            }
        } else if code.starts_with("pytest_plugins") {
            "unresolved plugin registration"
        } else if code.starts_with("class ") {
            "class definition may register fixtures"
        } else if code.starts_with("def pytest_") || code.starts_with("async def pytest_") {
            "startup hook may register fixtures"
        } else if registration {
            "startup code may register fixtures"
        } else {
            "unverified fixture binding"
        };
        if registration {
            evidence.registration = Some((line, reason));
        }
        if local {
            evidence.local = Some((line, reason));
        }
    }

    pub(super) fn unverified_base(&self, evidence: &mut Evidence, index: usize) {
        if let Some(&line) = self.base_lines.get(index) {
            evidence
                .registration
                .get_or_insert((line, "unverified class base"));
        }
    }

    pub(super) fn registration(&self, evidence: &mut Evidence, idx: usize, reason: &'static str) {
        if let Some(&line) = self.starts.get(idx) {
            evidence.registration.get_or_insert((line, reason));
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct PackageGrouping {
    pub(crate) collection: super::collection_hooks::CollectionScope,
    pub(crate) collection_wrappers: crate::protocol::CollectionWrappers,
    pub(crate) confirmed_roots: BTreeSet<String>,
    pub(crate) conftest_paths: BTreeSet<String>,
    pub(crate) unverified_conftest_paths: BTreeSet<String>,
    pub(super) check_global_plugins: bool,
    pub(super) may_read_xdist_worker: bool,
    sources: BTreeMap<String, Evidence>,
}

impl PackageGrouping {
    pub(crate) fn needs_check(&self, files: &[DiscoveredFile]) -> bool {
        files.len() > 1 && self.needs_common_seed(files)
    }

    pub(crate) fn needs_common_seed(&self, files: &[DiscoveredFile]) -> bool {
        (self.check_global_plugins || !self.unverified_conftest_paths.is_empty())
            && files.iter().any(|file| {
                file.package_fixture_roots
                    .iter()
                    .any(|r| !self.confirmed_roots.contains(r))
            })
    }

    /// Require positive coverage of each statically unverified conftest.
    /// Statically clean or empty nested `conftest.py` files do not need to be
    /// loaded at worker startup. A worker only knows the modules it loaded at
    /// startup, never a sibling it has yet to collect.
    pub(crate) fn verify(
        &self,
        files: &mut [DiscoveredFile],
        workers: &[crate::LiveWorker],
    ) -> bool {
        if workers.is_empty() || !self.needs_check(files) {
            return false;
        }
        // Index once, then walk only each file's ancestor chain. A large
        // workspace may have hundreds of unrelated sibling conftests.
        let mut common = self
            .unverified_conftest_paths
            .iter()
            .collect::<BTreeSet<_>>();
        for worker in workers {
            let Some(paths) = &worker.independent_conftests else {
                return false;
            };
            if worker.tainted_dynamic_plugin {
                return false;
            }
            // A positive `Some(_)` from every worker disproves global plugin
            // uncertainty even when clean conftests exist in subdirectories.
            if !common.is_empty() {
                let paths: BTreeSet<_> = paths.iter().collect();
                common.retain(|p| paths.contains(p));
                if common.is_empty() && !self.check_global_plugins {
                    return false;
                }
            }
        }
        let loaded: BTreeMap<_, _> = self
            .unverified_conftest_paths
            .iter()
            .filter_map(|path| Some((Path::new(path).parent()?, common.contains(path))))
            .collect();
        let mut changed = false;
        for file in files {
            if file.package_fixture_roots.is_empty() {
                continue;
            }
            let mut ancestors = Path::new(&file.rel_path)
                .ancestors()
                .skip(1)
                .filter_map(|dir| loaded.get(dir))
                .peekable();
            if (ancestors.peek().is_some() || self.check_global_plugins)
                && ancestors.all(|verified| *verified)
            {
                let old = file.package_fixture_roots.len();
                file.package_fixture_roots
                    .retain(|root| self.confirmed_roots.contains(root));
                changed |= old != file.package_fixture_roots.len();
            }
        }
        changed
    }

    pub(super) fn record(&mut self, root: &Path, dir: &Path, summary: &ConftestFixtureSummary) {
        self.may_read_xdist_worker |= !summary.xdist_worker_unreferenced;
        let Ok(relative) = dir.strip_prefix(root) else {
            return;
        };
        let rel_path = normalize_rel_path(&relative.join("conftest.py").to_string_lossy());
        self.conftest_paths.insert(rel_path.clone());
        if summary.has_conftest_plugin_registration
            || summary.has_unresolved_package_fixture
            || !summary.unresolved_package_names.is_empty()
            || summary.local_dynamic_package_scope
            || summary.local_has_dynamic_scope
            || summary.has_dynamic_startup_hook
        {
            self.unverified_conftest_paths.insert(rel_path);
        }
        let mut evidence = summary.grouping.clone();
        // A package can define multiple fixtures, including unused ones.
        // Attribute a non-autouse decorator only if it is unambiguous.
        if evidence.requested.is_some()
            && (evidence.autouse.is_some()
                || evidence.local.is_some()
                || evidence.registration.is_some()
                || summary
                    .defs
                    .iter()
                    .filter(|def| {
                        !def.from_session_plugin && (def.is_package_scope || def.is_dynamic_scope)
                    })
                    .count()
                    != 1)
        {
            evidence.requested = None;
        }
        if evidence != Evidence::default() {
            self.sources
                .insert(normalize_rel_path(&relative.to_string_lossy()), evidence);
        }
    }

    pub(crate) fn causes_for(&self, files: &[DiscoveredFile], roots: &[String]) -> Vec<String> {
        let mut locations = BTreeMap::new();
        if roots.is_empty() || self.sources.is_empty() {
            return Vec::new();
        }
        for file in files {
            let grouped = |root: &str| {
                let label = if root.is_empty() { "." } else { root };
                roots.iter().any(|r| r == label)
            };
            if !file.package_fixture_roots.iter().any(|r| grouped(r)) {
                continue;
            }
            for dir in Path::new(&file.rel_path).ancestors().skip(1) {
                let key = dir.to_string_lossy();
                let Some(source) = self.sources.get(key.as_ref()) else {
                    continue;
                };
                if let Some((line, reason)) = source.registration {
                    locations.insert((dir, line), reason);
                }
                if grouped(&key)
                    && file
                        .package_fixture_roots
                        .iter()
                        .any(|r| r.as_str() == key.as_ref())
                {
                    for (line, reason) in [source.local, source.autouse, source.requested]
                        .into_iter()
                        .flatten()
                    {
                        locations.entry((dir, line)).or_insert(reason);
                    }
                }
            }
        }
        locations
            .into_iter()
            .filter_map(|((dir, line), reason)| {
                let path = normalize_rel_path(&dir.join("conftest.py").to_string_lossy());
                (path.len() <= 240
                    && !path.contains(char::is_control)
                    && !path.contains(['\u{2028}', '\u{2029}']))
                .then(|| format!("{path}:{line} ({reason})"))
            })
            .take(3)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        DiscoveryEnv, DiscoveryEnvWithCache, DiscoveryOptions, PyrnConfig,
        discover_test_files_with_config_root_and_cache,
    };
    use crate::scheduler::{AffinityWorkQueue, TimingHistory};
    use std::fs;

    fn check_sources(path: &str, source: &str, expected: &[&str]) {
        let repo = tempfile::tempdir().unwrap();
        let tests = repo.path().join("tests");
        fs::create_dir(&tests).unwrap();
        fs::write(tests.join("__init__.py"), "").unwrap();
        fs::write(repo.path().join(path), source).unwrap();
        for name in ["test_a.py", "test_b.py"] {
            fs::write(tests.join(name), "def test_example(): pass\n").unwrap();
        }
        for disable_shared_discovery_cache in [true, false] {
            let (files, _, grouping) = discover_test_files_with_config_root_and_cache(
                repo.path(),
                None,
                &[],
                None,
                &PyrnConfig::default(),
                &DiscoveryOptions::default(),
                &DiscoveryEnvWithCache {
                    env: &DiscoveryEnv {
                        disable_plugin_autoload: true,
                        ..Default::default()
                    },
                    cache_dir: None,
                    disable_plugin_cache: true,
                    disable_shared_discovery_cache,
                },
            )
            .unwrap();
            assert_eq!(files.len(), 2);
            assert!(grouping.conftest_paths.contains(path));
            assert_eq!(
                grouping.may_read_xdist_worker,
                source.contains("PYTEST_XDIST_WORKER")
            );
            let (mut queue, _, _) =
                AffinityWorkQueue::build(&files, &TimingHistory::default(), 4, false, None, None);
            queue.set_package_grouping(&files, &grouping);
            let schedule = queue.schedule_diagnostics();
            assert_eq!(
                schedule.package_grouping_causes, expected,
                "{path}, {schedule:?}"
            );
            assert_eq!(schedule.package_grouped_files > 1, !expected.is_empty());
        }
    }

    #[test]
    fn reports_physical_decorator_start_and_omits_unused_fixtures() {
        check_sources(
            "tests/conftest.py",
            "import pytest\n\n# shared\n@pytest.fixture(\n    scope='package', autouse=True,\n)\ndef shared(): yield\n",
            &["tests/conftest.py:4 (package-scoped fixture)"],
        );
        check_sources(
            "tests/conftest.py",
            "import pytest\n@pytest.fixture(scope='package')\ndef unused(): yield\n",
            &[],
        );
    }

    #[test]
    fn records_worker_id_reference_even_without_fixture_declarations() {
        check_sources(
            "conftest.py",
            "import os\n\ndef worker_id(): return os.environ.get('PYTEST_XDIST_WORKER')\n",
            &[],
        );
    }

    #[test]
    fn reports_unknown_binding_without_copying_imported_names() {
        check_sources(
            "tests/conftest.py",
            "# skipped\r\n\r\nfrom missing_external_fixtures import (\r\n    private_name,\r\n)\r\n",
            &["tests/conftest.py:3 (unresolved fixture import)"],
        );
    }

    #[test]
    fn reports_root_startup_evidence_for_descendant_packages() {
        check_sources(
            "conftest.py",
            "\n# skipped\ndef pytest_configure(config):\n    config.pluginmanager.register(extra)\n",
            &["conftest.py:4 (plugin manager may register fixtures)"],
        );
        check_sources(
            "conftest.py",
            "\n# skipped\ninstall(\n    'sensitive value',\n)\n",
            &["conftest.py:3 (startup call may register fixtures)"],
        );
        check_sources(
            "conftest.py",
            "from missing_external_base import Base\n\nclass Derived(Base): pass\n",
            &["conftest.py:3 (unverified class base)"],
        );
    }

    #[test]
    fn unverified_conftest_paths_excludes_empty_and_clean_nested_conftests() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        for dir in ["tests", "tests/empty_sub", "tests/clean_sub"] {
            let p = root.join(dir);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("__init__.py"), "").unwrap();
        }
        fs::write(
            root.join("tests/conftest.py"),
            "def build(): return 1\nVALUE = build()\n",
        )
        .unwrap();
        fs::write(root.join("tests/empty_sub/conftest.py"), "").unwrap();
        fs::write(
            root.join("tests/clean_sub/conftest.py"),
            "import pytest\n\n@pytest.fixture\ndef clean_fx():\n    return 42\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/empty_sub/test_e.py"),
            "def test_e(): pass\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/clean_sub/test_c.py"),
            "def test_c(clean_fx): assert clean_fx == 42\n",
        )
        .unwrap();

        for disable_shared_discovery_cache in [true, false] {
            let (files, _, grouping) = discover_test_files_with_config_root_and_cache(
                root,
                None,
                &[],
                None,
                &PyrnConfig::default(),
                &DiscoveryOptions::default(),
                &DiscoveryEnvWithCache {
                    env: &DiscoveryEnv {
                        disable_plugin_autoload: true,
                        ..Default::default()
                    },
                    cache_dir: None,
                    disable_plugin_cache: true,
                    disable_shared_discovery_cache,
                },
            )
            .unwrap();
            assert_eq!(files.len(), 2);
            assert!(grouping.conftest_paths.contains("tests/conftest.py"));
            assert!(
                grouping
                    .conftest_paths
                    .contains("tests/empty_sub/conftest.py")
            );
            assert!(
                grouping
                    .conftest_paths
                    .contains("tests/clean_sub/conftest.py")
            );
            assert_eq!(
                grouping.unverified_conftest_paths,
                super::BTreeSet::from(["tests/conftest.py".to_owned()])
            );
            assert!(grouping.needs_check(&files));
        }
    }
}
