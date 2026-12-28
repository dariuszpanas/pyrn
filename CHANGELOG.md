# Changelog

All notable changes to `pyrn` are maintained in [docs/changelog.md](docs/changelog.md) and
published at [dariuszpanas.github.io/pyrn/changelog.html](https://dariuszpanas.github.io/pyrn/changelog.html).

This project follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Fix flicker during single-line progress updates in Windows Terminal by
  overwriting the line before clearing any leftover text ([#624](https://github.com/dariuszpanas/pyrn/issues/624)).

## [0.8.1] - 2026-12-18

### Added

- Add smart shell-completion auto-detection and idempotent installation
  (`pyrn completion --install` / `--uninstall`, with installer hooks,
  `PYRN_NO_COMPLETIONS=1` opt-out, `PYRN_COMPLETION_PROFILE` override, and
  PowerShell edition/BOM preservation) (#598, #599).
- Stream live progress, `-v`/`-vv` test rows, `--progress log`, `--ndjson`
  events, and lossless `-s` stdout during `--daemon` runs instead of buffering
  output until run completion (#595, #603).
- Display cold startup/setup phase progress and active tail-straggler status
  during long runs, and bound post-`SessionClosed` worker shutdown time
  (#596, #607).

### Changed

- Add 3-tier Django DB scheduling (`ordinary -> mixed -> pure-transactional`)
  with flushed-aware worker dispatch, proactive mixed-unit recycling, runtime
  collected-item / dynamic `getfixturevalue` / `flush` isolation inside
  workers, and a non-Django discovery AST fast-path skip (#610, #617, #621,
  #613, #620, #622).
- Improve heavy-tail sharding and critical-path scheduling, and co-locate
  overlapping explicit selectors (#597, #601).
- Disarm or skip `sys.monitoring.events.CALL` tracing during Django
  `create_without_template()` migrations, statically tainted tests, and
  cache-blocked `--tia --cache` runs (preserving SQLite migration templates and
  avoiding 10x-40x Django overhead), skip unchanged all-`call_monitoring_skipped`
  warm trace rebuilds and rewrites, and restore the file-backed
  `skip-monitoring` boot fast path (#605, #609, #611, #618, #608, #615, #616,
  #619).
- Refresh published hosted benchmark measurements for `0.8.1` across all five
  reference suites (12w and 24w, warm `.pyc`), `django-ray --tia --cache`, and
  a clean cacheable warm-hit showcase.

### Fixed

- Preserve `pytest-xdist` flags (`-n`, `-p xdist`, configured `addopts`) under
  `--backend=pytest`, forward deselections and module collection skips,
  propagate `no_cache` and `--lf`/`--ff` hooks, start worker coverage before
  conftest imports, and isolate pre-setup xdist crashes (#594, #600).
- Fix false-positive package grouping for unloaded or empty subdirectory
  `conftest.py` files and static single-unit bypasses (#593, #602).
- Avoid over-escalating `collection_hooks` marker restoration on
  `@pytest.hookimpl(tryfirst=True) def pytest_collection_modifyitems` and guard
  only on markers referenced by `pytest_collection_finish` (preventing false
  1-worker `SerialExternal` collapses), while failing closed on `markexpr`
  dict/kwarg updates (#604, #606).
- Treat TIA-narrowed runs whose `-m` or `-k` filter matches zero items inside
  impacted files as zero-impact (`exit 0`, `ok: true`, `empty_selection: false`,
  and omitting `no_tests_collected=true` from `receipt.summary`), while keeping
  fail-closed `exit 5` on non-TIA, `--tier full`, full-fallback, and empty
  suites (#612, #618, #614, #619).

## [0.8.0] - 2026-12-17

### Added

- Add the native `pytest` execution backend (`--backend=auto|pyrn|pytest` and
  `[runner].backend`) with automatic routing for `<= 2`-file cold runs and
  interactive/inspection TTY passthrough (`--pdb`, `--markers`, `--fixtures`,
  `--fixtures-per-test`, `-- --trace`), authoritative config pinning, subtest
  diagnostics, mid-run crash recovery, and shared `LastFailedStore` (#581, #589).
- Add a per-file hybrid `pytest` quarantine lane (`--pytest-files` and
  `[runner].pytest_files`) with exact path, directory prefix, and segment-aware
  glob matching, fail-closed guards, merged coverage/JUnit/`LastFailedStore`/reports,
  and a 1-line `Hybrid` summary (#582).
- Add the built-in `pyrn qualify` differential parity command comparing native
  `pytest` against pure `pyrn` workers (bypassing `pytest_files`), flagging
  false greens, missing/extra/mismatched nodes, collection/exit-code divergences,
  and `quarantine_candidates` (#582).
- Expose a thin value-typed Rust execution facade in `pyrn_runner::facade`
  (`ExecutionRequest`, `ExecutionEvent`, `EventSink`, `ExecutionSummary`, and
  async/blocking `execute`, `execute_with_events`, and `qualify`) (#583).
- Extract Windows-only `windows-sys` NTFS metadata and worker Job Object FFI
  into the dedicated `pyrn-win32` crate so `pyrn-core`, `pyrn-runner`, and
  `pyrn-cli` keep `#![forbid(unsafe_code)]` (#539, #548).
- Run the same downstream CLI with pytest and plain `pyrn run` to compare
  collection, failures after edits, coverage gates and JUnit results (#518).
- Mark a test with `@pytest.mark.no_cache` to run it on every selected
  invocation, including when the rest of the suite uses `--cache` (#515).
- Show the worker budget, file count and scheduling limits in `--collect-only`
  when PyRN selects one worker from a larger budget. Include the conftest
  path, line and reason for package grouping when known (#497, #501).
- Use `pyrn run --disable-warnings` or add `--disable-warnings` to pytest's
  `addopts` to keep warning totals in logs and details in JSON (#499).
- Compare downstream Django, FastAPI and Click projects with pytest using
  `scripts/check_consumers.py` (#507).

### Changed

- Rename the CLI diagnostics row from `CPU breakdown` to `Summed test phase time`
  and clarify in `--cache` CLI help and caching documentation that strict result
  caching is experimental and best-effort (#580).
- Rust callers that construct `PyrnConfig`, `RunReport`, `UnifiedRunOptions`, or
  `UnifiedRunOutcome` directly need to supply the new `0.8.0` fields (#581, #582,
  #583).
- Refresh published hosted benchmark measurements for `0.8.0` across all five
  reference suites and small-suite `--backend=auto` runs.
- Let queued daemon requests start fresh workers when a previous run
  retired the entire pool. Report their session teardown failures (#524).
- Reduce tracing callbacks in dependency loops over scalar values. Recheck
  arguments and global bindings when a helper runs again (#525).
- Reuse parsed plugin sources and filesystem checks during discovery.
  Avoid a second bytecode sweep when starting the rest of a cold pool (#526).
- Give new workers a chance to take a second short file while keeping
  work available to faster workers when a peer falls behind (#527).
- Require Python 3.12+ and pytest 8.4+ in the test environment. Run
  `pyrn doctor` to check your interpreter. Older installations get an
  upgrade message before test collection. The worker uses Python's
  monitoring API and no longer installs a profiling fallback (#518).
- Empty collection now exits 5 by default. Use `--allow-empty` when an empty
  suite is intentional. A verified zero-impact selection still exits 0 (#510).
- Read configured coverage and JUnit options before running workers. Accept
  both `--cov src` and `--cov=src` and report unsupported combinations (#510).
- Allow an implicit `run`, forward pytest verbosity, show all timings with
  `--durations=0` and report omitted failures (#517).
- Resolve the project from a nested directory and prefer the active Python
  environment. Include tests ignored by Git in directory discovery (#511).
- Run every executed item through pytest. Load tracing and Django helpers
  on demand. Result reuse uses static dependencies and runtime observations
  instead of interpreter-specific instruction fingerprints (#515).

### Fixed

- Compute the true even-count median across active workers in `Worker balance`
  diagnostics and exclude idle workers from median, max, straggler, and tail skew
  calculations (#580).
- Avoid a redundant upfront Python probe and defer coverage output cleanup until
  runtime-floor validation passes on `--backend=auto` native `pytest` runs (#589).
- Keep incremental collection, impact selection and cache eligibility for
  finish hooks that only report progress or perform verified local work (#575).
- Let workers share a queue after full pytest collection. Preserve runtime
  groups and split eligible heavy files without collecting again (#576).
- Stop cache-only tracing when a plugin change prevents reuse. Record repeated
  code entries once per capture while preserving runtime input checks (#577).
- Keep nested pytest options and Windows junction paths when selecting tests.
  Reject ambiguous option values before they can hide a failing test (#556).
- Collect custom Python and data files through local and installed plugins.
  Keep a single inventory for session collection hooks and dynamically
  assigned worker groups. Count import-time skips in reports (#559).
- Run independent files in parallel when a pytest finish hook needs the
  complete collection. Report a collection error when workers disagree on
  the tests or their assigned worker (#564).
- Retire daemon workers when a hook leaves new attributes on pytest’s
  session or configuration that could change the next run (#566).
- Keep configured coverage targets when a later source expands to an empty
  string. A final `--cov-reset` clears inherited sources and leaves JUnit
  reporting enabled (#567).
- Recheck tests that use file metadata or computed existence checks when
  Git cannot see the input change (#568).
- Apply explicit test IDs before collection hooks inspect the selected
  items. Retries still see the original selection (#569).
- Report each failed collector separately in JUnit XML, including when
  workers collect the same modules (#570).
- Count a redefined test name once and run its active definition instead
  of reusing an ambiguous cached result (#572).
- Check installed plugin behavior at startup and avoid redundant work for
  empty package initializers (#554, #558).
- Preserve live session patches and verify retained application state before
  reusing a daemon worker (#553).
- Limit reflection tracking to the methods that need it, avoid attributing
  unused file probes to tests and report unresolved native callbacks (#530, #561).
- Keep verified editable installs and unrelated formatting configuration
  changes from invalidating independent cached tests (#557).
- Finish sibling tests after a test closes its output stream. Fall back to
  coverage.py's C tracer when Python monitoring slots are busy (#555).
- Support marker listings, recover broken project configuration on explicit
  request and use temporary storage when a run cannot write its cache (#560).
- Stop tracing solely for cache storage after an unverified audit callback
  prevents reuse. Keep explicit traces and impact analysis active (#544).
- Track constructor inputs at the invocation that read them and share one
  stack walk across cached inputs replayed by a single callback (#545).
- Combine configured and command-line coverage targets, enforce the effective
  coverage threshold and collect one JUnit report across workers (#533).
- Recheck inputs shared through Python caches, callbacks and generators.
  Track files, listings and environment values used by pytest plugins while
  excluding pytest's own terminal sizing from test dependencies (#534, #535).
- Check changes to Django settings, external Python import roots and data
  files inside source packages during impact selection (#536).
- Collect tests in bracketed directories and handle overlapping test paths,
  plugin switches and strict warning filters on pytest 9 (#537).
- Avoid repeated worker startup for ordinary test packages. Limit small
  daemon pools and include waiting for the daemon in elapsed time (#538, #540).
- Reuse verified hashes for smaller Python modules on NTFS and supervise
  timed-out worker processes with Windows jobs (#539).
- Find the same project from subdirectories across commands and prefer an
  active virtual environment in the GitHub Action (#541).
- Detect recent Unix file changes even when a same-size rewrite restores
  the original modification time (#542).
- Keep tracing when application code removes or replaces `sys._getframe`
  during a test (#531).
- Avoid repeated stack walks for dependency inputs already shared across
  tests. Keep tracking new values and changes to the environment (#529).
- Explain when pytest plugins or session hooks prevent result reuse.
  Skip further cache-only tracing once the session cannot save results,
  and keep explicit traces complete (#530).
- Reuse workers when PyRN can verify that conftest constants, regular
  expressions and logger state are unchanged. Live resources or opaque
  objects can still require a new worker (#514).
- Avoid repeated tracing for some simple functions. Call-heavy tests can
  still run slower with tracing enabled (#515).
- Hash small Windows modules directly and share NTFS volume checks during
  an environment scan (#547).
- Validate mirrored bytecode for installed packages against source content
  and honor `PYTHONDONTWRITEBYTECODE` (#549).
- Keep inputs observed through callbacks and concurrent helper changes.
  Require a runtime baseline for plugin-dependent impact runs (#550, #551,
  #552).
- Respect inherited Python encoding and Django live server settings. Honor
  package parametrization through aliases and let pytest run fixtures that
  plugins register after scheduling (#512).
- Include positional test targets from project and environment `addopts`
  when resolving the scope of a run (#510).
- Invalidate impacted tests and cached results when indirect filesystem
  checks or memoized inputs change (#513, #515).
- Replace a daemon worker before the next request if conftest data changed
  in place or cannot be checked safely (#516).
- Follow pytest recursion rules in output directories. Resolve configured
  ignore rules, coverage thresholds and reports from a nested invocation
  directory (#510, #511).
- Recheck metadata read by dependencies at import time. Recycle warm
  workers after a temporary environment change affects imports or a
  retained conftest object changes (#513, #515, #516).
- Preserve Django database setup, session working directories and package
  fixture lifetimes across work units. Support pytest cache access, stepwise
  runs and xdist identity fixtures (#512).
- Reuse independent results in test packages that construct plain objects
  in conftest, even when a sibling test cannot be cached (#514).
- Recheck tests that read environment variables, ignored inputs or files
  through installed helpers when selecting affected tests (#513).
- Isolate daemon environment changes between requests, replace workers with
  damaged output streams and bound response waits. Reject incompatible cache
  schemas and report non-UTF-8 project configuration (#516).
- Check uncertain conftest imports, classes and startup calls against the
  running pytest worker so independent files can run in parallel. Preserve
  shared package lifetimes and check for unexpected fixtures before setup
  (#497, #504). Use the actual fixture owner when a plugin declares package
  scope but pytest attaches the fixture to the session (#508).
- Preserve pytest-cov's `no_cover` marker and fixture when PyRN suppresses the
  installed plugin. Strict collection works and coverage excludes only the test
  call, keeping fixture setup and teardown measured (#498).
- Report pytest warnings after collection and execution with source locations
  and repeat counts. Respect pytest filters and summary suppression (#499).
- Allow unrelated regular edits and additions alongside the deletion of a
  Python module and all its consumers when both trees support the decision (#503).
- Preserve private dependency selection and cache keys when a uv workspace
  installs its members from the root development group (#502).
- Recheck directory readers after workspace manifest changes and tests that
  probe module availability after a deletion. Invalidate older cache entries
  that could hide these changes (#505, #506).

## [0.7.0] - 2026-12-14

### Added

- Set `[runner].xdist_worker_id = true` to give cold and daemon workers an xdist-style
  `PYTEST_XDIST_WORKER` value before `conftest.py` loads. The default remains off (#478).
- Record inputs to supported Python subprocesses with the wheel's `pyrn.child`
  helpers and `[runner].follow_python_children = true`. Missing evidence or
  unsupported code keeps the calling test eligible for reruns (#482).
- Declare private dependency groups for isolated uv workspace members.
  Plans and cache keys can then distinguish a member's dependency changes from
  changes to shared tools and collection settings (#484).
- Pass an explicit interpreter path to `plan --python` or the Action's `python`
  input to check for installed pytest plugins without running Python (#487).

### Changed

- Rust callers that construct `PyrnConfig`, `WorkerSpawnSpec`, `DynamicTestTrace`, `ChangedFileSpec`
  or `ImpactResult` directly need to supply the new fields. JSON plans include
  `impact.selected_nodeids_by_file` only for partial file selections.

### Fixed

- With `xdist_worker_id` enabled, keep independent files eligible for parallel execution
  when simple helpers in a package `conftest.py` compute worker names and indices.
- Explain when PyRN groups files because they may share package setup or teardown.
- Run independent files in parallel when a package conftest imports a simple class
  with a local base or a supported SQLAlchemy declarative model (#479).
- Keep each verbose test result on one line in CI and redirected output, including
  long parameter IDs. Explicit width settings still wrap results (#485).
- Track individual files when an isolated test module reuses a directory helper
  only for fixed file reads. Unread siblings no longer invalidate those tests (#481).
- Avoid a full run when a Git base or embedded snapshot shows that an isolated
  Python module and all tests using it were deleted together (#483).
- Select individual consumers of simple function-scoped fixture providers in strict
  plans and runs. Preserve unaffected results and traces in the same file (#480).
- Keep verified fixture imports separate from shared file reads during startup.
  Recheck plugin metadata on subsequent runs and retain broad selection when
  plugins can introduce additional fixture requests (#487).

## [0.6.0] - 2026-12-12

### Added

- Add `--progress` to `pyrn run` with `auto`, `log`, and `off` modes. Show a progress bar
  in interactive terminals and flush status lines to stderr in CI during long tests. Use
  `-v --progress log` to see each test ID, outcome, duration, and percentage complete.
  Progress stays below 100% while workers are still collecting tests (`#463`).
- Add `--redact-trace-env` for `--trace-out` and `--json-out`, and `--pyrn-redact-trace-env`
  for the standalone pytest plugin. Omit environment variable names from exported traces
  and rerun affected tests on replay. Local cache entries retain their dependencies (`#420`).
- Add `[runner].non_fixture_imports` for exact external names in a package `conftest.py`.
  Declare an import you have verified cannot provide fixtures so independent files can
  run on separate workers (`#413`).
- Add `[runner].verify_cache_output_paths` for existing Git-ignored `.txt` outputs.
  During cold Verify runs, content changes to declared outputs can leave independent
  results cached. Tests that read those contents still run (`#344`).
- Include the worker PID and any observed exit code in Windows crash diagnostics before
  cleanup begins (`#259`).
- Add a code of conduct, GitHub forms for bug reports and feature requests, and a pull
  request template. Explain how to report a problem with a small, shareable example.

### Changed

- Stream individual test results by default in the GitHub Action with `verbose: "1"` and
  `progress: auto` in CI. Use `progress: log` to request line-by-line updates explicitly,
  `verbose: "0"` for compact status updates, or `progress: off` for the final report only
  (`#463`).
- Use `TERMINAL_WIDTH`, then `COLUMNS`, then the destination terminal width, with a
  96-column fallback. Preserve long test IDs, Unicode parameters, outcomes, and timings
  in `-v` and `-vv` output, including on terminals wider than 140 columns. Group terminal
  coverage with the summary and diagnostics while keeping wide tables aligned (`#464`, `#465`).
- Reuse eligible passing assertions after unrelated dataclass method edits, including
  Pydantic alias changes. In cold strict Verify runs with symbol tracing on CPython 3.12
  and pytest 9.1.1, check the assertion and its inputs after setup. Run the test if they
  changed and always run teardown (`#308`).
- Keep independent FastAPI CLI and tutorial tests cached after an encoder edit while
  rerunning its consumers. Track literal class attributes and function registries more
  precisely. On Linux with CPython 3.12.15 and pytest 9.1.1 or 9.2.0, also verify scripts
  executed by `runpy.run_module` with symbol tracing (`#314`).
- Track individual data files when a local helper returns a directory used only for literal
  file reads. A change to one test's data can leave sibling tests cached. Shared fixture
  inputs, collection reads, and directory listings still count (`#399`, `#414`).
- Separate small files that inspect types during collection from independent files in
  parallel Verify runs. Use prior collection observations to protect partial cache hits
  when idle workers pick up more files (`#312`, `#317`).
- Start eligible subprocess-heavy files earlier on cold runs and use recorded test
  durations to balance function shards on warm runs. Keep fixture and worker groups
  intact (`#322`).
- Reduce Verify cache overhead by reusing checkout traces, merging and indexing large
  snapshots in parallel, and skipping unnecessary dependency analysis. Use mimalloc for
  Linux x86-64 musl binaries (`#219`, `#260`, `#337`).
- Serialize detailed JSON reports directly from results and traces. Stage large reports
  in a temporary file to reduce peak memory use (`#309`, `#372`).
- Limit the [benchmark page](https://dariuszpanas.github.io/pyrn/benchmarks.html) to the
  current release and latest measured unreleased build. Compare 12 and 24 workers on the
  same 12-core host (`#343`).

### Fixed

- Resolve the GitHub Action's default binary version from its own checkout so a tagged
  action installs the matching release. An explicit `version` still takes precedence (`#341`).
- Honor `--tb short` for collection errors even with `-vv` (`#464`).
- Keep independent files eligible for parallel execution when a package `conftest.py`
  imports a simple FastAPI or Typer application. Require Django context before routing
  tests with an `admin_user` fixture to Django workers (`#411`, `#424`).
- Select tests that compute file paths at runtime when a data file changes. Explain
  how symbol tracing can narrow a broad selection in `pyrn plan`. Keep path aliases
  local to the Python functions that define them (`#253`, `#419`).
- Omit subprocess arguments and inline scripts from new traces. Rerun callers after
  repository changes because the tracer cannot observe files read by a child process.
  Earlier trace files can still contain arguments (`#412`).
- Count passing cases and worker slots once when Verify discards cache hits and reruns
  the selection, even if parameter IDs change between processes. Retain earlier failures
  and flaky results (`#308`).
- Refresh dependencies when parameter variants disappear from a full run. Preserve cached
  siblings during partial runs and keep dependencies known only to the shared cache.
  Distinguish direct pytest parameters from fixtures with the same name (`#452`, `#455`).
- Invalidate results and traces after edits during a run, even when the original bytes
  are restored. Refresh stale bytecode and daemon imports (`#315`).
- Track checkout inputs read by Python startup code, early pytest imports, and external
  plugins. Retain hook dependencies across collection units on the same worker
  (`#347`, `#351`, `#353`, `#358`, `#360`).
- Verify Python audit hook registration before reusing results. Disable reuse for
  unverified callbacks and daemon sessions with opaque startup code. The first Verify
  run after upgrading repopulates the affected cache entries (`#385`, `#387`, `#389`).
- Invalidate directory readers when entries change, including Git-ignored files.
  Track plugin scans and memoized distribution lookups. Preserve eligible empty metadata
  lookups across content-only edits and writes to declared outputs when Verify confirms
  that no distribution metadata appeared (`#357`, `#401`, `#403`, `#407`, `#442`).
- Invalidate source readers after line-number changes, including comment-only edits
  observed through Python line tables or disassembly. Rerun importers when edits to
  `global` or `nonlocal` declarations could cause a collection error (`#377`, `#379`, `#444`).
- Track FastAPI endpoint source locations and flag stale memoized filenames, line numbers,
  or function names without changing FastAPI's return value (`#405`, `#434`).
- Preserve independent Verify results when Python normalizes checkout paths, imports
  unused names, or resolves a Flask application's root path. Keep direct reads of
  interpreter installation paths in cache keys (`#255`, `#263`, `#269`, `#305`, `#398`).
- Reuse results for verified annotations, dataclass fields, type registries, and bound
  method or partial function signatures on CPython 3.12. Keep running tests when custom
  defaults, function dictionaries, or garbage collection callbacks could affect those
  checks (`#302`, `#312`, `#317`, `#383`).
- Preserve eligible Verify hits when a test restores standard pytest logging or when
  inline-snapshot 0.37.0 is explicitly disabled. Let AnyIO workers exit before checking
  session completion (`#248`, `#271`, `#407`).
- On Linux, recognize the standard `filelock` fork callback and distinguish ordinary
  Python import scans from executing code during Django setup. Tests that fork or call
  the network still run (`#406`).
- Keep package setup and teardown together across files, including root packages.
  On a cache miss, rerun the affected package fixture group or consumers of a module
  fixture with deferred teardown (`#334`, `#340`, `#348`).
- Respect computed parametrization scopes, multiline async test declarations, and
  aliases of `pytest.register_fixture` when deciding whether to split a file. Honor
  `PYRN_SHARD_MODULE_FIXTURES` on each daemon request and separate the corresponding
  Verify cache entries (`#370`, `#391`, `#438`).
- Keep files sharing a pytest `xdist_group` on one worker, including markers imported
  through aliases. Restore parallel execution with compatible Devtools and Executing
  versions (`#249`, `#257`).
- Stop Unix worker process groups on interruption or failed pool startup so child
  processes in the group do not outlive the run (`#456`).
- Retry Windows worker script verification after transient sharing errors. Keep the
  installed executable in place when `uv` is missing during self-update and report the
  recovery path if rollback fails (`#311`, `#355`).

## [0.5.0] - 2026-12-08

### Added

- Add repeatable `--tia-exclude` and `--exempt-dynamic-import` flags on `pyrn run` and `pyrn plan`,
  `.pyrn.toml` / `[tool.pyrn.tia]` `tia_exclude` and `exempt_dynamic_imports` settings, matching
  `PlanOptions` fields (`extra_ignore`, `extra_ignore_globs`, `trusted_is_django_project`,
  `extra_tia_exclude`, `extra_exempt_dynamic_imports`, `include_cache_keys`), `RunFinishedDetailed`
  re-exported at the `pyrn_core` crate root, and `Dynamic imports` / `Excluded` plan reporting
  (`#103`, `#160`).

### Changed

- Publish hosted cold and warm Verify CAS measurements for five public suites and compare
  the 0.5.0 candidate, 0.4.0, and pytest-xdist in two pinned django-ray configurations.
  [Benchmarks and trade-offs](https://github.com/dariuszpanas/pyrn/blob/a150d0ec94ec754c3d394e1652cbf52d5e152ece/docs/benchmarks.md#performance-trade-offs)
- Document how to diagnose pytest plugin effects on collection, worker count, and warm reuse.
  [Plugin troubleshooting](docs/troubleshooting.md#pytest-plugin-compatibility)
- Pin all repository YAGA actions to the verified v0.7.2 release commit (`213c7dc`), adding
  tiered bounded `gh` stdout limits (`8 MiB` collection pages, `32 MiB` inline review-comment
  pages) so multi-round PR review checks do not hit the 512 KiB output cap.
- Migrate `pyrn-core` Python AST parsing and canonical BLAKE3 AST encoding from legacy
  `rustpython-parser 0.4` to `ruff_python_parser 0.0.23` (`#![forbid(unsafe_code)]` and zero-FFI
  `--no-default-features` preserved) with native Python 3.12–3.14 syntax support (`PEP 695` generics
  and `type` aliases, `PEP 696` type-parameter defaults, `PEP 701` f-strings, `PEP 750` `t"..."`
  template strings preserving `Interpolation.expression`, and `PEP 758` unparenthesized
  `except A, B:`), bump AST and CAS domains to `.v3`, share `CasTestCache` (`cas_cache.sqlite3` and
  `dynamic_traces_<fp>.json`) across linked Git worktrees (`git_common_dir` / `git_shared_repo_identity`,
  excluding `.git` gitlink files from `InMemoryTree`) and shared `--cache-dir` workspaces while
  scoping checkout-location-dependent test keys per worktree and isolating per-worktree
  `daemon.json`, `last_failed.json`, and `timings.json` (`DoctorReport.timings_path`), and upgrade
  `rusqlite` (`0.43`) and `getrandom` (`0.4`) (`#161`).
- Upgrade dynamic traces to `DynamicTraceFile` schema v2 (`TRACE_SCHEMA_VERSION_V2`), factoring
  shared per-file trace entries into `file_shared` and storing only sorted `os.environ` variable
  names (`env_vars_read`) so raw secret values are never written to `--trace-out` or
  `dynamic_traces.json` (`#104`).
- Remove legacy repository-specific `django-ray` heuristics (`postgres_settings.py`, `ray.init`,
  `init_local_ray`, and `"RAY_"` starter prefixes) and gate Django semantic edges on detected
  Django project usage (`#101`, `#160`).
- Eliminate Cartesian `O(T * M)` Django semantic edges via `O(T + M)` virtual category hub nodes
  (`__pyrn_django_hub__:*`), precompute multi-source reverse BFS reachability, transitive
  `env_vars_read`, `unresolved_namespace` / `parse_fallback` taint candidates, and dynamic importer
  analyses over dense integer node indices in `DependencyGraph::build`, add file-scoped
  `DependencyGraph::compute_cache_keys_for_files` and `PlanOptions::include_cache_keys` so `pyrn plan`
  and incremental `--tia --cache` runs skip redundant full-suite closure sweeps, and parallelize
  `tree_is_django_project` (with ASCII byte pre-filtering) and `diff_trees_with_symbols` (reusing
  parsed candidate ASTs across `plan_python_tests` and `replay_git_history`) (`#151`).
- Speed up workspace test builds and Windows CI by configuring `rust-lld.exe` in
  `.cargo/config.toml`, setting `debug = "line-tables-only"` on `[profile.dev]` and
  `[profile.test]`, consolidating crate integration suites into single `tests/integration/main.rs`
  harnesses, unifying Cargo shell environments in `.github/workflows/ci.yml` while keeping
  `[profile.release]` ThinLTO for wheel binaries, and excluding build/temp directories from
  Windows Defender (`#164`).
- Pin all repository YAGA actions to the verified v0.7.1 release commit, replacing the
  v0.7.0 pins and unreleased receipt compatibility fix.

### Fixed

- Keep `pyrn.__version__`, the Python package metadata, and the CLI on the same release version.
- Keep Verify CAS eligible with a checkout-local cache directory by resolving relative
  cache paths before worker startup and separating worker code from project dependency
  traces (`#219`).
- Keep Verify CAS eligible with `--no-logfire` when the only pending fixture teardown is
  verified stock pytest temporary-path cleanup. Custom teardown still requires finalization
  (`#219`).
- Track the source of plain Python functions when verified calls to `inspect.signature` read
  already-resolved annotations. An annotation edit invalidates the cached result (`#241`).
- Resume bracket, quote, and `#`-comment scanning after closing multiline triple-quoted strings in
  `split_python_logical_lines` and strip PEP 695 `[...]` type parameters in `parse_class_header` and
  `parse_def_name_and_params`; evaluate `MarkerExpr` boolean unsatisfiability in
  `marker_excluded_by_expr` while recognizing `from pytest import mark`, `import pytest as ...`, and
  ancestor `conftest.py` `pytestmark` in `serial_markers` classification; fail closed on
  `BlockOutcome::Unknown` custom `pytest_collect_file` hooks, support built-in `doctest_glob`
  (`test*.txt`, `-p no:doctest`, `--doctest-glob`), follow cycle-safe symlinks in discovery and
  target resolution, and honor explicit CLI gitignored directory targets; and normalize `--changed`
  paths (collapsing `//`, `/./`, repository-root/CWD prefixes, and case-insensitive on-disk casing,
  checking `symlink_metadata` before `Deleted`) while excluding `.git` gitlink files in
  `should_index_file` (`#157`).
- Fail closed with exit code `2` (`ConfigError`) on malformed `.pyrn.toml`, `pyrn.toml`, or
  `pyproject.toml` `[tool.pyrn]` across CLI and runner entrypoints (`run`, `plan`, `config show`,
  `config init`, `doctor`, `daemon start`, and `replay-git`) while escalating pure in-memory
  `plan_python_tests` to `ConfidenceTier::FullVerified` (`ExecVerdict::ConfigError` +
  `TaintedAlwaysRun`) when `config_errors` is non-empty; load authoritative configuration blobs from
  the resolved Git merge-base under `--base` (`plan`, `run --tia`, worker initialization, and CAS
  environment fingerprints) while preserving `--fail-on-empty` when `total_test_files == 0` or
  `FullVerified` triggers; match pytest `iniconfig` comment handling across INI parsers (stripping
  inline `#` and `;` comments on `[section]` headers and full-line/indented comment lines while
  preserving inline value tokens); and default `PyrnConfig.norecursedirs` to pytest's standard
  defaults (`["*.egg", ".*", "_darcs", "build", "CVS", "dist", "node_modules", "venv", "{arch}"]`)
  while honoring explicit empty overrides and configured `testpaths` roots (`#156`).
- Make Windows `docs/install.ps1` loopback HTTP test servers restore blocking mode, read complete
  HTTP headers, and perform clean half-close drains on accepted Winsock2 sockets while scoping
  `RegSubKeyGuard` to unique per-invocation `HKCU` test subkeys (`#183`).
- Preserve warm daemon worker pools across multi-`conftest.py` suites on pytest 9.2+ when
  subdirectory `conftest.py` files define only isolated fixtures, track hook-bearing or stateful
  subdirectory `conftest.py` scopes per worker rather than globally, add verified `[pytest11]`
  sharding summaries for `pytest-django`, `hypothesis`, and `faker` (distinguishing plugin startup
  `pytest_configure` hooks from `autouse` `scope="module"` fixtures while keeping stateful Django
  `TestCase` / `TransactionTestCase` subclasses unsharded), and update `TimingHistory.file_ms` only
  on unfiltered whole-file runs (`#152`).
- Keep Hypothesis tests out of result-cache seeding and reuse using pytest's collected marker
  or callable metadata in both tracers (`#235`).
- Recover cache eligibility for verified checkout-root normalization on POSIX CPython 3.12
  without clearing the taint on unverified calls (`#236`).
- Keep Verify CAS eligible when the installed Logfire completion hook is verified inactive under
  `--no-logfire`. Rerun with cache exclusions removed if session completion becomes required
  (`#237`).
- Synchronize `docs/`, `examples/`, `CHANGELOG.md`, and `docs/changelog.md`, add `fetch-depth: 0`
  to GitHub Action TIA + CAS workflows, convert raw `[!NOTE]` markers to Zensical admonitions,
  expand `scripts/check_docs.py` to audit `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md` parity,
  and unrendered HTML alert markers, and add CI Python 3.11/3.13 worker verification (`#160`).
- Bind warm-daemon startup `config_file`, `extra_pytest_args`, and `daemon_runtime_env_fp` in
  `DaemonResponse::Status` and `DaemonStartupContract` to `cas_env_fp` while merging daemon and
  client `--` extra pytest arguments instead of overwriting startup flags; wire
  `LastFailedStore::update_from_results_and_collection_errors` (filtering synthetic
  `<session teardown:...>` / `<unit teardown:...>` pseudo-paths and clearing whole-file markers on
  clean zero-test collections) across cold, daemon, and unified / 100%-CAS-hit runs so `--lf`
  retains `SyntaxError` / `ImportError` files and clears resolved entries; forward `cov_data_file`
  and `cov_filters` into `run_single_unit_for_flake`, exclude `TimedOut` from pool reruns, break
  immediately on `WorkerError`, reconcile live `--ndjson` `Flaky` / `Crashed` / `TimedOut` events,
  and isolate pre-auth worker `Hello` handshakes with bounded 64 KiB frame reads; and inject
  `COVERAGE_CORE=sysmon` by default only on Python `>= 3.12` while failing closed
  (`dynamic:sys_monitoring_unavailable`) on `--cache` when `sys.monitoring` is unavailable (`#158`).
- Expand transitive `fixture_queue` to a fixed point alongside DB-conditional `autouse` seeding
  before evaluating Django category traits and per-test `tainted_fixtures`, retain traced
  `fixtures` and `markers` in `AggregatedDynamicDeps`, fail closed (`autouse = true`) on
  non-literal `autouse=...` / `*args` / `**kwargs` in `@pytest.fixture`, recognize proven
  `@pytest_asyncio.fixture` / `@pytest_trio.fixture` (and aliased pytest imports) and `from pytest import mark`, verify
  negative DB-absence polarity with zero pre-guard side effects on DB-conditional fixture
  early-return guards, rank `module_to_path` by `source_roots` precedence (wiring shadowed
  collisions fail-closed), propagate static `module_taint_reasons` / symbol / fixture taints and
  indirect `TestCase` base traits, and suppress `unresolved_namespace` selection on unreferenced
  non-Python safe-doc / ignored / linter-only edits (`#155`).
- Harden the wheel launcher (`pyrn.entrypoint`) to wait across `KeyboardInterrupt` via
  `subprocess.Popen` so the Rust supervisor completes worker, daemon, and sandbox cleanup on
  `Ctrl-C` and report binary-launch `OSError`s with exit code `2`; stage locked Windows `.exe`
  replacements and verified `install.ps1` downloads in `pyrn self update` while enforcing
  `.pyrn-native-receipt` `"standalone"` vs `"external"` classification, `PYRN_INSTALL_DIR` status
  hints, and silent-downgrade guards; preserve `HKCU\Environment` `Path` `REG_EXPAND_SZ` entries in
  `docs/install.ps1`; probe Python candidates (`-I -S -c pass`), add a pure-`awk` receipt fallback
  for Python-free `plan` jobs, and expose `deselect`, `tia-exclude`, and `exempt-dynamic-import` in
  `action.yml`; and skip pytest-less `pre-commit`/tool `VIRTUAL_ENV`s, reconcile `--fail-on-empty`
  / `--lf --lfnf none` verdicts and NDJSON streams, and preserve trailing tracebacks in
  `Collection Errors` (`#159`).
- Propagate import-time `_import_taints_by_file` and collection-time `subprocess.Popen` /
  `socket.connect` taints for imported non-test modules across persistent worker units (and port
  collection capture to standalone `pytest_pyrn_trace.py`), hook `os._Environ.__iter__` and `.copy`
  (`dynamic:environ_iter`) plus POSIX `os.environb` while folding Windows environment keys and
  `env_allowlist_prefixes` case-insensitively across `pyrn-core` and `pyrn-runner`, retain
  `Constant`, `Class`, and re-export invalidation on `DynamicTracePy` edges under `--trace-symbols`,
  and content-hash `site-packages` and uncovered project package data files in
  `pyrn.runtime-env.v2` (`#154`).
- Preserve import-time attribute/operator/unpacking/constructor expressions, PEP 487
  `__set_name__` class attributes, and top-level/class declaration order in `module_preamble_hash`
  and `preamble_referenced_names`, and keep `is_local = false` with `enclosing_symbol = None` on
  eager class bodies, class/method decorators, and function/method headers so symbol TIA and
  `pyrn.test-key.v2` CAS closures never prune import-time dependencies (`#149`).
- Restore cross-worker, repeat-cold-run, and per-test `migrate` SQLite template reuse by excluding
  `WorkerSandbox` volatile environment variables and `PYTEST_CURRENT_TEST`, normalizing per-worker
  sandbox/worker-ID database paths and empty `migrate` target filenames, coordinating parallel cold
  template builds via atomic `.lock` single-flight guards, preserving an in-memory reset source on
  live `:memory:` connections across snapshot eviction, supporting `set`, `frozenset`, `timedelta`,
  `Decimal`, `re.Pattern`, `bytes`, `int`/`str`/`bool`-keyed dicts, and `pytest-django`
  `--nomigrations` settings while suppressing Django deprecation warnings under `-W error`,
  broadening Rust and worker schema digests (`models/` packages, `apps.py`, `.sql` and fixture
  assets, root `models.py`/`migrations/`, split `settings/` packages, and
  `pytest.toml`/`.pytest.toml`), and bounding stale `_v3_create_*`/`_v3_migrate_*` snapshots and
  orphaned `.meta.json`/`.lock` sidecars (`#153`).
- Resolve `DJANGO_SETTINGS_MODULE` (from `GraphConfig`, `PlanOptions`, environment values, and
  pytest configuration files) with its package `__init__.py` ancestors and settings-package
  submodules into `django_conf_files`, hash the effective settings module in
  `compute_env_fingerprint`, and include standard Django settings layouts (`settings.py`,
  `*/settings.py`, `*_settings.py`, `settings/*.py`, `*/settings/*.py`, `conf/*.py`, `*/conf/*.py`)
  across `DjangoSettings` TIA edges, `pyrn.test-key.v2` CAS closures, and deleted-settings
  recovery (`#150`).
- Fail closed on modified and deleted non-Python repository assets for tests reaching
  `uses_dynamic_file_exec` (`subprocess`, `runpy`, `exec`, etc.) or `parse_fallback` modules,
  prevent `exempt_dynamic_imports` from suppressing `parse_fallback` safety, propagate transitive
  `parse_fallback` taints to CAS `CacheSafety`, and harden `fallback_parsed` for multi-line
  imports, `async def`, class-qualified nodeids, and PEP 695/696 type parameters (`#148`).
- Isolate default POSIX cache and worker-sandbox directories per effective UID
  (`<OS temp>/pyrn-<uid>` and `<OS temp>/pr-<uid>`, mode `0700` non-symlinks), write `daemon.json`
  and `pyrn_worker_<hash>.py` atomically with owner-only `0600` permissions, BLAKE3-verify
  materialized worker scripts, reject symlinked or non-loopback `daemon.json` endpoints, and create
  worker sandboxes exclusively with 48-bit CSPRNG entropy (`#147`).
- Hash sanitized `PYTEST_ADDOPTS` tokens and config/`pythonpath` overrides into
  `pyrn.runtime-env.v2` (`cas_env_fp` and `collection_env_fp`), guard `--maxfail` partial-family
  seeding and `collection_empty_cache` against `PYTEST_ADDOPTS` / config `addopts`, and honor
  `ENV_REMOVE_SENTINEL` across cold and warm-daemon runs (`#146`).
- Group connected `scope="package"` fixture test files into contiguous unsharded `WorkUnit`s,
  capture session fixture teardown and completion hooks in `--cov` shards, stage GitHub Action
  reports per invocation with `--json-out` `coverage_file` destination rewriting, distinguish `pip`,
  `uv-venv`, `uv-project`, `uvx`, and `python-env` owners in `pyrn self status|update` while
  propagating Unix installer download failures (`#120`), and require a trusted base for `--changed`
  and base gitlink submodule inspection.
- Update the repository's YAGA review actions to recognize authenticated clean Codex security
  receipts without treating them as code approval or clearing outstanding findings. Preserve
  the existing review policies, admission checks, and default-branch trust boundary.
- **Canonical AST and cache soundness (`#107`):** Encode f-string conversions, generic
  parameters/bounds, annotation-target semantics, and fully framed nested AST fields so
  distinct Python programs cannot share an encoding. Restore parenthesized annotation
  targets normalized by the parser. Exhaustive field/variant handling requires an audit
  when the parser schema changes. Version AST, symbol-slice, result, and empty-collection
  key domains to v2; existing v1 entries are invalidated at all confidence tiers.
- Resolve constant namespace lookups into symbol dependencies and fail closed for computed or
  escaped reflective dispatch: affected consumers always run and cannot reuse passing cache entries.
  Include generic type-parameter bounds, class keywords, match patterns, exception types, and
  loop/context-manager targets in dependency and input analysis. Cover indirect attribute access,
  builtin namespace mappings, and annotation inspectors in the conservative fallback. Treat
  imported namespace/inspector aliases, relative imports, `sys.modules`, and `inspect.getmodule`
  consistently with direct reflective access (`#109`).
- Preserve raw Python source dependencies across imported helpers, fixtures, mixed import/data-read
  edges, and dynamic asset traces. Comment-only edits now select affected tests and invalidate their
  cache keys; execution-reachable source-introspecting helpers conservatively observe the full
  closure. Ordinary semantic dependencies retain strict-tier comment pruning (`#108`).
- Recognize aliased `inspect.getsource`, `getsourcelines`, `findsource`, and `getcomments` imports
  and source-reader attributes passed as values, including literal `getattr`, so comment edits
  still invalidate dependent tests through imported helpers. Python files read only as data remain
  terminal dependencies.
- Verify decorator binding provenance and supported argument forms before pruning import-time
  effects. Shadowed/rebound decorators, class decorators, and uncertain class bases stay in
  the module preamble. Include the preamble's transitive local helper symbols in its cache
  digest, preserving statement order so moving required imports or helpers below eager use cannot
  reuse a passing result. Require decorator imports to precede their definition (`#110`).
- Bind warm-daemon CAS lookup and writes to the effective marker selection, including
  inherited startup defaults, explicit overrides, and `-m ""` clearing. Reject changed
  response contracts and disable CAS for older daemons without selection evidence.
  Bump the CAS environment identity to v3 to invalidate partial-family entries (`#111`).
- Match pytest default discovery from the repository root even when `tests/` exists,
  retaining root-level and nested test suites in execution, TIA, and cache selection.
  Explicit `testpaths` and command targets continue to limit collection (`#112`).
- Preserve pytest's thread and unraisable exception handling by using the full test protocol
  while those built-in plugins are active. Background failures now honor warning filters,
  including `-W error`, and remain attributed to the test that produced them (`#113`).
- Honor nonzero `session.exitstatus` changes made by `pytest_sessionfinish`, reporting
  completion failures in the CLI, run report, and receipt, including failures in
  `pytest_terminal_summary` callbacks. Warm runs with project/plugin
  completion hooks now finalize their worker sessions before responding and start fresh
  workers on the next request. Such runs do not seed test or empty-collection caches;
  older cached passes are invalidated. Shutdown timeouts fail instead of returning success
  while validation remains unfinished, and older daemons must be restarted (`#114`).
- The `pyrn-tia` pre-push hook now validates pre-commit's outgoing revision range instead of
  comparing committed changes against `HEAD`. New, unavailable, or non-ancestor bases trigger a full uncached
  run; dirty checkouts and nonchecked-out candidates are rejected. Added `pyrn pre-push --git-hook`
  for complete native push input, including conservative validation of multiple ref updates
  before any tests execute. Rollback and divergent force pushes execute the full suite.
  The pre-commit integration's single-pair scope is documented (`#115`).
- Preserve Django SQLite schema and seed data for multiple database aliases and database
  routers by bypassing template cloning and reset. Qualify supported single-alias snapshots
  with effective settings, environment, and migration options, invalidate old templates,
  and reject reset after the connection or its schema identity changes (`#116`).

## [0.4.0] - 2026-12-04

### Added

- **GitHub Action tracing and extended `run`/`plan` flag coverage (`action.yml`, `docs/github-actions.md`):**
  - Added `trace`, `trace-out`, `trace-in` (supported for both `run` and `plan`),
    `trace-granularity`, and `trace-symbols` inputs plus the `trace-path` output (`#79`).
  - Added 12 additional `run`/`plan` inputs (`commit-sha`, `last-failed`,
    `last-failed-no-failures`, `failed-first`, `metrics-prefix`, `capture`, `pythonwarnings`,
    `show-failures`, `no-fast-path`, `no-shard-heavy`, `no-sqlite-template`, and `all-files`,
    `#79`).
- **General repository asset indexing and streaming BLAKE3 binary hashing (`crates/pyrn-core`):**
  - Broadened `InMemoryTree` to index non-ignored root-level and custom-directory data/config
    files (such as `VERSION`, `config.ini`, `schema.sql`, `.env.example`, templates, and
    non-ignored `.tmp` fixtures) while skipping VCS/cache/venv paths, `.pyc`/`.pyo` bytecode,
    coverage files, and OS metadata (`#80`).
  - Added `TreeSource::raw_blob_hash` and `InMemoryTree::insert_streamed_hash` with 64 KiB
    streaming BLAKE3 hashing into `streamed_hashes` for assets over 4 MiB and native/binary/archive
    files (`.so`, versioned `.so.*`, `.dll`, `.dylib`, `.pyd`, `.exe`, `.wasm`, `.whl`, `.jar`,
    etc.), plus `ctypes`/`cffi` loader recognition (`CDLL`, `LoadLibrary`, `dlopen`) (`#80`).
- **Stat-cached parallel CAS runtime environment fingerprinting (`crates/pyrn-runner`):**
  - Added an atomic, BLAKE3-verified binary stat cache (`PYRNFP02`, overridable via
    `PYRN_ENV_FP_CACHE_DIR`, with an in-process mirror, 2-second `mtime`/`ctime` recency guards,
    kernel `dev`/`ino`/`ctime` verification on Unix, and parallel reusable-buffer content hashing
    on Windows under `#![forbid(unsafe_code)]`) for `env_fp` walks (`#74`).
- **Persistent external `PYTHONPYCACHEPREFIX` bytecode caching (`crates/pyrn-runner`):**
  - Replaced `PYTHONDONTWRITEBYTECODE=1` with an ultra-short persistent external
    `PYTHONPYCACHEPREFIX` (`<OS temp>/pc/<12hex>`, keyed by OS, arch, canonical interpreter, and
    drive prefix) that keeps `__pycache__` out of the repository while preserving compiled bytecode
    across cold runs (`#78`).
  - Added BLAKE3 + racy-mtime manifest invalidation (`v2`) covering symlinked `.py` files and
    retargeted directory symlinks, PEP 552 16-byte header inspection with a 30-second racy window
    (`ext_safe_v1.json`) for external and skipped in-repo virtualenv `.pyc` files, and proactive
    `.pyc` / pytest-rewritten `.pyc` unlinking on warm daemon reloads and `runtime_env_changed`
    pool recycles (`#78`).

- **CLI parity, cache management, receipts, and partial-coverage safeguards (`crates/pyrn-cli`, `crates/pyrn-core`, `crates/pyrn-runner`):**
  - Added `pyrn cache clear` (removes SQLite CAS DB and WAL/SHM sidecars, recovering corrupt
    databases), `pyrn cache stats` alias on `pyrn cache status`, and an `Empty-collect` row in
    human `cache status` output (`#85`, `#91`).
  - Added first-class repeatable `--deselect <NODEID>` and bare `--cov` / `--cov=PKG[,PKG2]`
    (`require_equals = true` so bare `--cov` never swallows positional test targets) on `pyrn run`
    (`#85`, `#91`).
  - Surfaced `impact`, `full_fallback_reasons`, and `cas_reads_bypassed` in `--json-out` (plus
    `cas_reads_bypassed` in `pyrn run --json`), and added `xfailed`, `xpassed`, and `errors` counts
    to human `Outcomes` tables, `CompactReceipt` (`tests_xfailed`, `tests_xpassed`,
    `tests_errors`), live TTY progress, and NDJSON `run_finished` (`RunFinishedDetailed`) (`#85`,
    `#91`).
  - Extended the `--allow-partial-cov` fail-fast safeguard to cover `--tia` combined with any
    `--cov-*` flag (matching `--cache` + `--cov-*`, `#85`, `#91`), and added strict
    `PyrnConfig::try_from_tree` / `try_load_from_dir` with `config_errors` diagnostics and
    unknown-key rejection (`#81`, `#87`).

### Changed

- **Batched Git symbol diffing, graph indexing, and lock-free CAS lookups (`crates/pyrn-core`):**
  - Replaced per-file `git show` subprocesses with a single deadlock-free `git cat-file --batch`
    pipe and Rayon parallel AST symbol diffing (`6×–14×` faster `pyrn plan --base` / `--tia` on
    multi-file diffs, `#81`, `#87`).
  - Indexed repository asset paths with a `BTreeSet` range index and basename buckets in `graph.rs`
    (eliminating quadratic asset suffix scans), and switched `CasTestCache::lookup_passing_hits` to
    lock-free read-only chunked `IN (...)` queries (`#81`, `#87`).
- **Worker collection, session fixture persistence, and hook caching (`crates/pyrn-runner`):**
  - Eliminated `O(N^2)` sibling directory re-scans during incremental per-unit `perform_collect`
    via `_WorkerPlugin.pytest_ignore_collect` target filtering (`#75`).
  - Preserved `scope="session"` `FixtureDef` instances (`cached_result` and finalizers) for
    subdirectory `conftest.py` modules across `WorkUnit`s without weakening non-session lifecycles
    or sibling `conftest.py` isolation, and cached `_has_unverified_collection_hooks()` per worker
    keyed by the active plugin set (`#75`).
- **Stateless parametrize/class sharding, adaptive batching, and workload-aware worker sizing (`crates/pyrn-runner`):**
  - Added static `@pytest.mark.parametrize` cardinality and class-method estimation (honoring
    configured `python_functions` and `python_classes`), removed the `file_count >= 6` cold
    sharding cliff for stateless files, lowered the warm `target_shard_ms` floor (`350 ms` ->
    `180 ms`), enabled oversized stateless class splitting in `_select_shard` (keeping stateful
    `scope="class"` classes intact; `5×–7.8×` faster on heavy parametrized and class-heavy suites),
    classified plain `unittest.TestCase` as `Hermetic` (keeping Django `TestCase` in
    `SqliteDjango`), and raised the shard cap to `clamp(workers, 2, 32)` (`#76`, `#83`, `#95`).
  - Replaced the abrupt `workers * 6` batching cliff with smooth wave-aligned adaptive batching
    scaling up to `16` (cold) / `24` (warm) files per unit on large fast suites (`avg_ms <= 60 ms`)
    while isolating cold static outlier files and keeping `<= 8`-file suites unbatched (`#76`).
  - Right-sized `-w auto` cold worker pools on small fast suites (`small_suite_budget`) and
    enabled SMT logical-core headroom (`logical_cpus_io`, up to `min(logical_cpus, 2 * physical)`)
    for I/O-heavy suites or opt-in `PYRN_ALLOW_SMT=1` within all cgroup/memory/env/config limits
    (`#76`).
- **Per-repo `PYTHONPYCACHEPREFIX`, coverage/worker boot, repo-scoped tracing, and stat caching (`crates/pyrn-runner`):**
  - Scoped `PYTHONPYCACHEPREFIX` (`pyrn.pycache.v2`) per canonical repository root, staying active
    during Python startup (`sitecustomize.py`/`.pth` hooks) before delegating post-startup
    stdlib/`site-packages` imports to prebuilt `.pyc` files via a selective `sys.meta_path`
    bootstrap with two-tier PEP 552 racy pruning (`2 s` external stdlib/`site-packages`, `30 s`
    in-repo virtualenvs and local `PYTHONPATH` trees; `1.8×` faster fresh Linux CI boot, `#84`,
    `#90`).
  - Started worker coverage post-`import pytest` / pre-`_prepareconfig` and merged `.coverage.*`
    shard combine, all report formats, and `fail_under` enforcement into a single Python
    subprocess; added streaming cold worker dispatch on `Hello` with asynchronous ephemeral sandbox
    cleanup; deferred heavy stdlib imports and skipped redundant `determine_setup()` calls in
    `pyrn_worker.py` (`2.4×` faster worker import); and switched PEP 669 `sys.monitoring` tracing
    to repo-scoped `PY_START+LOCAL` callbacks (eliminating global `restart_events()` stalls)
    (`#82`, `#84`, `#88`, `#90`).
  - Added zero-subprocess `pyvenv.cfg` Python version resolution, kept persistent `env_fp` stat
    caching Unix-only (`ctime_ns`/`dev`/`ino`-guarded, while Windows uses parallel BLAKE3 content
    hashing under `#![forbid(unsafe_code)]` for 100% CAS soundness), and accelerated
    unlimited-depth `scan_repo_fingerprint` via Unix `ctime_ns` stat caching, Windows 8-thread
    parallel BLAKE3, and parallel test classification (`#83`, `#84`, `#85`, `#90`, `#91`, `#95`).
- **WindowsApps / `uv venv` support, config precedence, and single-pass unified execution (`crates/pyrn-core`, `crates/pyrn-runner`, `crates/pyrn-cli`):**
  - Supported Windows Store `WindowsApps` `AppExecAlias` stubs and missing-stdlib `pyvenv.cfg`
    virtualenvs (including `uv venv`) via a cached isolated UTF-8 interpreter probe
    (`-I -S -X utf8`) while remaining fail-closed if no valid stdlib or real base binary can be
    fingerprinted (`#74`).
  - Standardized `.pyrn.toml` to take precedence over `pyrn.toml` consistently across `pyrn-core`
    and `pyrn-runner`, suppressed `--metrics-kv` stdout lines under `--ndjson` so NDJSON output
    remains valid JSONL, and eliminated duplicate `migrations_hash`, test discovery, and
    `DependencyGraph::build` passes in `execute_unified_run_with_env` (`#79`).

### Fixed

- **Stale `--cache` hits and TIA mapping for root-level and custom-directory data files (`crates/pyrn-core`, `#64`, `#65`, `#80`):**
  - Linked root-level and custom-directory data/config files statically (preserving filename
    punctuation in explicit IO calls, normalizing `..` segments, and retaining all plausible
    root/ancestor/suffix matches) and dynamically via PEP 578 `read_assets` into CAS closures,
    tainted tests reading unindexed repo or non-benign external files, and stopped safe-doc
    filtering from skipping referenced or test-fixture assets.
- **Full `pytest_runtest_protocol` execution and worker parity (`crates/pyrn-runner`, `#66`, `#75`):**
  - Routed full-path execution through `item.ihook.pytest_runtest_protocol` and
    `_WorkerPlugin.pytest_runtest_logreport`, restoring `@pytest.mark.filterwarnings`, warning
    filter isolation, `_reprcompare` assertion diffs, rerun plugin compatibility, and
    `unittest.TestCase.subTest()` / pytest 9 `subtests` failure reporting.
  - Preserved project `addopts` while stripping only conflicting worker plugin and `--junitxml`
    flags, propagated session fixture teardown failures on graceful shutdown into `RunReport` and
    exit codes, reset `os.chdir()` per unit and pytest abort state (`session_exited`,
    `testsfailed`, `_shouldstop`, `_shouldfail`) between warm daemon runs without double-counting
    failures, canonicalized worker seed paths on symlinked roots and Windows 8.3 short paths, and
    sanitized lone UTF-16 surrogates over TCP JSON.
  - Hardened hybrid direct fast-path checks: rejected custom `pytest_runtest_*` hooks and
    class-defined autouse fixtures, handled `@staticmethod`/`@classmethod` tests, set
    `PYTEST_CURRENT_TEST`, honored `pytest.exit()` and `addopts --maxfail`, and applied pytest
    warning and assertion-compare contexts.
- **TIA soundness, module resolution, deletions, config parsing, and fixture scoping (`crates/pyrn-core`, `#80`):**
  - Closed the systemic `matched_any` fail-closed bypass (requiring reachable test files),
    verified `typing`/`typing_extensions` provenance and test-reachable dynamic importers before
    exempting `TYPE_CHECKING` blocks, hashed import-time decorators, metaclasses,
    `__init_subclass__`, class-body side effects, and eager annotations / non-constant defaults
    into `module_preamble_hash`, and preserved transitive env-var CAS invalidation and dual
    unaliased/aliased `from ... import` bindings.
  - Required strict full module or module+symbol / runtime-bound (`module_bound_names`) matching
    for bare dotted string literals while supporting explicit loaders (`import_module`,
    `pkgutil.resolve_name`, `runpy`, `import_string`, `from_object`, `:attr` syntax, `patch`,
    `monkeypatch`, and imported/assigned aliases).
  - Handled deleted unimported test files and `git mv` renames without triggering `full_verified`
    or wiping CAS (gated on test-reachable dynamic importers), kept deleted non-test modules
    fail-closed, retained wildcard `*` and Django synthetic dependents on deletion, and fixed
    `git_replay` quoting, `--relative`, `--root`, and nested `.git` handling.
  - Fixed four `SmartFixtureScoped` `conftest.py` and cross-directory `pytest_plugins` bugs
    (indexing fixture providers across all parsed files, transitive `pytest_plugins` including
    `AnnAssign`, re-export imports, `@pytest.mark.usefixtures`, and renamed/submodule fixtures).
  - Added full PEP 263 encoding detection (Latin-1 and dedicated Windows-1252 decoder, failing
    closed on undefined bytes or unsupported encodings), preserved `GraphConfig::from_project`
    fields in `DependencyGraph::build`, preserved `tox.ini` -> `setup.cfg` fallthrough, and kept
    explicit file readers on linter-only `pyproject.toml` / inactive `setup.cfg` edits
    (`ChangedSymbols::NonGlobalAssetOnly`).
- **Discovery, configuration, and `pythonpath` parity (`crates/pyrn-core`, `crates/pyrn-runner`, `#74`, `#76`, `#80`):**
  - Added pytest 9 native TOML (`pytest.toml`, `.pytest.toml`, `[tool.pytest]`), `pythonpath` /
    setuptools `where` & `package-dir` / Poetry `packages` / PEP 420 `src/` source-root discovery,
    missing-`tests/` repo-root fallback, `--doctest-modules` parity (including `conftest.py`
    doctests and worker `addopts` forwarding without unsafe static CAS skips), empty
    `-o testpaths=` / `-o norecursedirs=` overrides, active-source-only `addopts` reading, CLI
    `-c` precedence over `PYTEST_ADDOPTS`, `.pyrn.toml` precedence over native pytest TOML,
    `.gitignore` parity (standalone `**`, never suppressing git-tracked tests, shared filtering in
    cached runs, and warm-daemon tracking of gitignored runtime modules and targeted tests), and
    `env_fp` hashing of unregistered `pythonpath`/`PYTHONPATH`/`.pth` subdirectories.
- **Supervisor lifecycle, tracing, CLI diagnostics, docs, and `action.yml` hardening (`crates/pyrn-runner`, `crates/pyrn-cli`, `action.yml`, `docs/`, `#67`, `#78`, `#79`):**
  - Fixed Rust UTF-8 char-boundary panics in stderr slicing/draining, failed fast with captured
    Python stderr on worker startup exits instead of hanging 60 seconds, anchored
    `find_conftest_seed_dir` on an LCA file to skip unrelated broken child `test*/conftest.py`
    dirs, and randomized per-process disjoint 100-port allocation with loopback bind probing to
    prevent concurrent `PYRN_PORT_START` collisions.
  - Made `--trace-out` imply `--trace`, always write merged traces (even on 100% cache hits or
    incremental TIA runs), fail consistently on missing `--trace-in`, map
    `--trace-granularity symbol` to per-test worker tracing with symbols enabled, record the real
    probed Python version, capture import/collection-time env/asset reads and root `listdir`,
    trim CRLF on `--changed`, and warn on `stderr` when `--cache` fails closed.
  - Hardened `action.yml` across Windows, macOS, and Linux (`to_native_path` on all path flags,
    CRLF stripping, `shlex` multiline/quoted `extra-args` preserving Windows backslashes alongside
    quoted values, bracket-aware `targets` with quote error propagation, `fast-path-pct` divided by
    executed tests only, `coverage-path` existence guard, and POSIX `tr` for macOS Bash 3.2), and
    documented skipped CAS cache reads (`#67`), action tracing workflows, and root/repository data
    closures.
- **Worker teardown, stateful sharding safety, Windows `asyncio`, and hardened `--daemon` (`crates/pyrn-runner`, `#82`, `#83`, `#84`, `#88`, `#90`, `#95`):**
  - Prevented `TerminalReporter` teardown `AssertionError` crashes on collection errors by never
    passing `ExitCode.INTERRUPTED` to `pytest_sessionfinish` without a real interrupt memo.
  - Kept files with inline, ancestor `conftest.py`, imported helper, `-p`, `PYTEST_PLUGINS`,
    `pytest_plugins`, auto-loaded `[pytest11]` entry-point, or config `usefixtures`
    `scope="module"` / `scope="package"` fixtures (including transitive, autouse, module-level
    control-flow, and fail-closed dynamic fixtures) unsharded by default so stateful fixtures never
    re-run across workers, while ensuring `PYRN_SHARD_MODULE_FIXTURES=1` still keeps stateful
    classes (`setup_class`/`setUpClass`/`scope="class"`), imperative module hooks, and
    `scope="package"` fixtures pinned to one shard.
  - Exempted CPython stdlib `socketpair` / `_fallback_socketpair` / `_make_self_pipe` loopback
    setup from `dynamic:socket.connect` tainting (lifting Windows `asyncio` CAS hit rates from `0%`
    to `100%` while keeping user socket calls tainted).
  - Hardened `--daemon`: lazily spawned a `SerialExternal` worker when needed, anchored daemon
    seeding at the repository root instead of unconditionally loading `tests/conftest.py` or
    latching Run 1's target subdir, isolated malformed TCP frames and per-request errors
    (`DaemonResponse::Error`), refused duplicate `daemon start`, auto-cleaned stale `daemon.json`,
    served non-blocking `daemon status`, forwarded client env diffs and `-c`/`-W`/`-o`/`--`/`-s`/
    `--cov-report`/`--cov-fail-under`, recycled pools before `--cov` and stopped coverage cleanly
    on `UnitCollectError`/non-cov runs, evicted transitive repo importers and parent package attrs
    plus `importlib.invalidate_caches()` on `Invalidate`, walked unlimited depth and non-Python
    assets in `scan_repo_fingerprint` with cycle-safe symlinks (excluding configured in-repo
    report, log, coverage, cache, and runtime state output paths from `core_epoch` so warm workers
    stay reusable), and blocked CAS seeding when prior daemon units ran untraced
    (`dynamic:daemon_untraced_imports`).
- **CAS, coverage, fast-path, supervisor, TIA, and CLI parity fixes (`crates/pyrn-core`, `crates/pyrn-runner`, `crates/pyrn-cli`, `#81`, `#82`, `#83`, `#84`, `#85`, `#87`, `#88`, `#90`, `#91`, `#95`):**
  - Guarded CAS seeding against `-x`/`--maxfail`/crash-truncated parametrized families and session
    teardown errors; merged `git ls-files --cached -z` into `InMemoryTree` (`git add -f`); linked
    indexed compiled templates (Jinja2 `.html` in `executed_py_files`) as `DynamicTraceAsset` while
    tainting unindexed executed files (`unindexed_executed_py_file:<path>`); kept pure repo-root
    aliases (`raw_lex_rel == real_rel`) untainted while preserving lexical paths and emitting
    fail-closed `dynamic:symlink_code` / `dynamic:symlink_read` taints for all repo-interior and
    out-of-repo symlinks (including `__editable__.*` symlinks); and hashed non-`.py` package data
    files (`<= 4 MiB`) inside external `.pth` and `<venv>/src/` directories.
  - Forwarded sanitized `PYTEST_ADDOPTS` once (`-c`/`-o`/`-m`/`-k`/`-W`/`--doctest-modules`,
    preserving quoted empty tokens, stripping conflicting xdist 2.x/3.x, `pytest-cov`,
    worker-owned `--basetemp`, and disabled-plugin `-p` flags, suppressing
    `os.environ["PYTEST_ADDOPTS"]` during pytest config boot, and enforcing CLI precedence),
    supported explicit and directory-discovered custom `pytest_collect_file` non-`.py` targets,
    propagated teardown errors on `skipped`/`xfailed`/`xpassed` items, fixed direct fast-path
    `scope="module"`/`class` teardown, `pytest_pyfunc_call`/`pytest_exception_interact` hook
    checks, and `PytestReturnNotNoneWarning`, preserved and reused active same-parameter
    `scope="session"` fixture instances across units while letting pytest finalize previous
    parameters before setting up a new parameter, fixed junctioned `conftest.py` re-seeding,
    preserved genuine non-rerun failures in multi-attempt protocol runs, and stripped xdist 3.x
    `--maxschedchunk`/`--testrunuid` in worker `addopts`.
  - Enforced `.coveragerc` `fail_under` without requiring `--cov-report`/`--cov-fail-under`, added
    fast incremental coverage checkpointing and generation-suffixed respawn shards for crash
    durability, surfaced missing `coverage` / malformed `--cov-config` as exit `2`, bisected
    pre-collection batch crashes/timeouts to requeue siblings, canceled in-flight siblings on
    `-x`/`--maxfail`, dropped the `45 s` collection-timeout floor, removed sibling-leaf conftest
    seed fallback, and terminated Unix worker process groups cleanly.
  - Closed core TIA gaps: seeded in-scope `autouse=True` conftest fixtures into
    `SmartFixtureScoped` queues (`autouse -> non-autouse`), kept loader aliases monotonic across
    reassignments and attached dynamic importers on modified non-test modules, retained dynamic
    `listed_dirs: ["."]` root watchers, failed closed on bare dotted refs through star re-exports
    and `parse_fallback`, verified segment casing on Windows/macOS for case-only `git mv`, filtered
    untracked `__pycache__`/`.pyc`/cache noise, expanded dirty Git submodules against `base_ref`
    gitlinks, supported `[tool.setuptools.package-dir]` aliases, added Flask/Jinja2 `template_folder`,
    top-level `templates/`/`static/`, and `{% extends %}`/`{% include %}`/`{% import %}`/`{% from %}`
    edges with TIA/CAS duality, recognized extensionless `importlib.resources` and `pkgutil.get_data`
    assets, and ignored sandbox env keys in static AST env reads.
  - Auto-recovered corrupt SQLite CAS databases (quarantining DB + WAL/SHM with a `stderr`
    warning), resolved relative `--python` upfront against `project_root` and caller CWD, exited `1`
    (`"ok": false`) from `pyrn doctor` when Python or `pytest` is missing, preserved `python_files`
    in `pyrn config init`, matched pytest exit codes (`4` for missing explicit nodeids and invalid
    `-m`/`-k` with `UsageError` deduplication, `2` for collection errors), cleaned JUnit skip/xfail
    attributes, and pruned deleted/renamed tests during `--trace-out` export.

## [0.3.1] - 2026-12-01

### Added

- **Fail-closed empty-collection caching (`crates/pyrn-core`, `crates/pyrn-runner`, `crates/pyrn-cli`):**
  - Added `[runner].pure_collection_hooks` (and `[tool.pyrn.runner].pure_collection_hooks`) with
    path normalization, deduplication, and traversal/absolute path rejection.
  - Added `collection_empty_cache` SQLite WAL storage (`CasTestCache`), static collection-surface
    and import-surface AST proving (handling PEP 563 annotations, `TestCase`/`Enum` hooks,
    ancestor `__init__.py` packages, PEP 420 namespaces, PEP 562 `__getattr__`/`__path__`,
    trusted-library shadowing, and pytest prepend-mode sibling imports), and
    `compute_file_collection_keys` (`pyrn.collection-key.v1`).
  - Integrated `collection_empty_cache` into `pyrn-runner` with fail-closed `collection_env_fp`
    hashing, startup and collection hook verification in `pyrn_worker.py`, priority batching of
    likely-empty candidates on clean unexecuted cold workers, monotonic cross-tier dual-seeding,
    `deselected` and `--fail-on-empty` parity, and full fallback re-execution when dynamic
    non-conftest plugins are registered.

### Fixed

- **Portable zero-subprocess CAS runtime environment fingerprinting (`crates/pyrn-runner`):**
  - Fingerprinted the resolved Python interpreter binary, stdlib, `site-packages`, `[pytest11]`
    entry points, user-site, `.pth`/editable targets, `PYTHONPATH`, and auto-discovered or
    explicit pytest configs (including `pythonpath`) into `pyrn.cas-env.v2` and daemon worker
    recycling, failing closed on `PYTHONHOME`, missing stdlib/`site-packages`, or unallowlisted
    executable `.pth` lines.
- **Monotonic cross-tier CAS dual-seeding (`crates/pyrn-runner`):**
  - Dual-seeded strictly weaker confidence tiers (`FullVerified` -> `TransitiveImpacted` ->
    `StrictImpacted`) when seeding `test_cache` and `collection_empty_cache` so PR `--tier strict`
    runs reuse `main`-seeded `--tier full` caches without weakening stronger tiers.
- **Graph precision and package indexing (`crates/pyrn-core`, `crates/pyrn-runner`):**
  - Kept non-executable asset literal edges local instead of expanding transitively, pruned
    `TYPE_CHECKING` and PEP 562 lazy `__init__.py` fanout, indexed Python packages named
    `target`/`build`/`dist` with own-package ancestor `PackageInit` closures, and avoided spawning
    idle parallel workers on serial-only suites.

## [0.3.0] - 2026-11-29

### Added

- **Drop-in `pytest` / `pytest-xdist` / `pytest-cov` CLI parity (`crates/pyrn-cli`, `crates/pyrn-runner`, `action.yml`):**
  - **Targets & selectors**: Pytest-style `file::nodeid` targets (functions, classes, methods,
    parametrized items) with fail-fast exit code `2` on missing paths or malformed selectors, plus
    interspersed flags before or after positional targets while keeping `-- <extra args>`
    passthrough.
  - **Execution control & selection**: `-x` / `--exitfirst`, `--maxfail <N>` (with inline flake
    rerun verification), persistent `--lf` / `--last-failed`, `--lfnf <all|none>`,
    `--ff` / `--failed-first`, repeatable `--ignore` / `--ignore-glob` (CLI + `.pyrn.toml`),
    `--collect-only` / `--co`, and `--fail-on-empty` / `--no-tests-exit-code` (pytest exit code `5`
    parity while keeping 0-impact `--tia` runs exit `0`).
  - **Common flags & live output**: `-q` / `--quiet`, `-v` / `-vv`, `--tb <auto|short|long|full|line|no>`,
    captured `stdout`/`stderr`/`logging` sections on full-pytest failures, `--durations` alias on
    `--top-slow` (unbounded), `-n` short alias on `--workers`, `--rootdir` alias on `--repo`,
    repeatable `-o` / `--override-ini` and `-W` / `--pythonwarnings`, `-s` / `--no-capture` +
    `--capture=<fd|sys|no|tee-sys>` live worker stdout streaming, and a single-line interactive TTY
    `stderr` progress indicator (suppressed automatically on pipes, `--plain`, `--json`, `--ndjson`,
    `CI`, and `TERM=dumb`).
  - **Reporting**: Standard XML 1.0 `--junitxml` and `--junit-suite-name` (plus `action.yml` inputs
    and `junitxml-path` output).
  - **Coverage pipelines**: `--cov-branch`, repeatable `--cov-report` (`""`/`none`, `term`,
    `term-missing`, `:skip-covered`, `xml[:PATH]`, `json[:PATH]`, `html[:DIR]`),
    `--cov-fail-under`, `--cov-source` / `--cov`, `--cov-include`, `--cov-omit`, `--cov-config`,
    `--cov-append` (multi-phase `coverage combine --append`), `--no-cov`, `COVERAGE_FILE` fallback
    when coverage flags are active, warning-free branch-mode `COVERAGE_CORE` selection on Python
    3.12/3.13, and fail-fast `--cache` + `--cov-*` guard with `--allow-partial-cov`.
- **Zero-config pytest INI discovery & generic lane/taint rules (`crates/pyrn-core`, `crates/pyrn-runner`, `crates/pyrn-cli`):**
  - Auto-detected `pytest.ini`, `.pytest.ini`, `pyproject.toml` `[tool.pytest.ini_options]`,
    `tox.ini` `[pytest]`, and `setup.cfg` `[tool:pytest]` in pytest's official precedence order
    (`testpaths`, `python_files`, `python_classes`, `python_functions`, `norecursedirs`) and bounded
    worker traversal with `--confcutdir`.
  - Replaced hardcoded lane/taint names with configurable `serial_markers`, `tainted_markers`, and
    `tainted_fixtures` (default `["live_server"]`) in `.pyrn.toml` / `[tool.pyrn]`.

### Fixed

- **Honor `source_roots` in `.pyrn.toml` and `[tool.pyrn]` (`crates/pyrn-core`)**:
  - Parsed and normalized `source_roots` from `.pyrn.toml` / `[tool.pyrn]` and indexed both stripped
    source-root names and repo-root package names while keeping `__init__.py` packages qualified for
    relative imports.
- **Terminal coverage report alignment & plan formatting (`crates/pyrn-cli`)**:
  - Rendered `Coverage Report` verbatim under a section rule without `Panel` mid-row line-wrapping,
    and formatted zero TIA reduction as `0.0% reduction` rather than `-0.0% reduction`.
- **Windows standalone `pyrn self update` (`docs/install.ps1`, `crates/pyrn-cli`)**:
  - Handled locked Windows executable backups safely on in-place replacement, pruned stale
    `.pyrn-install.<guid>` directories, and forwarded bare `PYRN_VERSION` + `PYRN_INSTALL_DIR`.

## [0.2.3] - 2026-11-27

### Fixed

- **Enforce `testpaths` in `DependencyGraph` (`crates/pyrn-core`)**:
  - Exclude `test_*.py` helper scripts outside configured `testpaths` (e.g. `scripts/test_*.py`)
    from `tests_by_file` so `--tia` and `--cache` match pytest/discovery test selection and never
    attempt to execute CLI helper scripts as pytest test modules.

## [0.2.2] - 2026-11-27

### Fixed

- **Fail-closed TIA on git diff errors (`crates/pyrn-runner`)**:
  - Fall back to `FullVerified` (running the entire suite) instead of selecting zero tests when
    `git merge-base` or `git diff` against `--base` fails (e.g. shallow CI checkouts).
- **Exact `merge-base` diffing for branches (`crates/pyrn-core`)**:
  - Resolve `git merge-base <base> HEAD` whenever `--base` is not `HEAD` so PR merge commits and
    branches behind `origin/main` diff only their own changes.
- **Bypass CAS reads on TIA `FullVerified` fallback (`crates/pyrn-runner`)**:
  - Skip serving cached passing hits whenever TIA fails closed to `FullVerified` (e.g. unmapped
    non-Python file or global trigger change), executing all selected tests cold while still
    seeding fresh cache entries afterwards.

## [0.2.1] - 2026-11-26

### Fixed

- **Prevent `FORCE_COLOR`/`CLICOLOR_FORCE` bleed into test workers (`action.yml`, `crates/pyrn-runner`)**:
  - Stop exporting `FORCE_COLOR=1` in `action.yml` (Rich presentation already detects
    `GITHUB_ACTIONS`) and strip ambient `FORCE_COLOR`/`CLICOLOR_FORCE` from worker environments
    so subprocess pytest assertions inside user test suites never receive unexpected ANSI escape
    codes.
- **Actionable failure diagnostics (`crates/pyrn-cli`)**:
  - Display the trailing 14 lines (including highlighted `E ` assertion lines) in the Rich
    `Failures / Faults / Flakes` panel instead of truncating after the first 6 lines of traceback
    header.

## [0.2.0] - 2026-11-26

### Added

- **First-party GitHub Action (`action.yml`) & ecosystem templates**:
  - Reusable composite action (`dariuszpanas/pyrn`) supporting `run`, `plan`, `doctor`, and
    `config`, SHA-256 verified standalone binary bootstrap cached in `$RUNNER_TEMP`, `$GITHUB_OUTPUT`
    receipt metrics, and rich `$GITHUB_STEP_SUMMARY` Markdown tables.
  - Added `.pre-commit-hooks.yaml` (`pyrn-doctor`, `pyrn-tia`), ready-to-copy workflow/config
    templates under `examples/`, and [docs/github-actions.md](docs/github-actions.md).
- **Rich terminal UI & new CLI subcommands (`crates/pyrn-cli`)**:
  - Powered by `fast-rich` (`=0.4.0`): rounded Unicode panels, styled tables, verdict badges,
    framed Rich `--help` / error output, and global `--plain` flag honoring `NO_COLOR`,
    `FORCE_COLOR`, `GITHUB_ACTIONS`, and TTY state (while keeping `--json`, `--ndjson`, and
    `--metrics-kv` pure).
  - Added `pyrn config show|init`, `pyrn self status|update`, and
    `pyrn completion bash|zsh|fish|powershell|elvish`.

### Changed

- **Continuous cold `--cov-sysmon` coverage & large-suite scheduler (`crates/pyrn-runner`)**:
  - Keep the per-worker `coverage.Coverage` controller running continuously across units during cold
    runs and save once on graceful worker shutdown, eliminating hundreds of per-unit SQLite flush
    cycles and increasing statement coverage parity.
  - Tail-aware heavy-file sharding and tiny-file batching (`<= 6` files / `1,200 ms` budget) cut
    per-file collection overhead and improve worker parallel efficiency on large multi-hundred-file
    suites.

## [0.1.1] - 2026-11-26

### Fixed

- **Import-time `--cov-sysmon` coverage parity (`crates/pyrn-runner`)**: start worker coverage
  controllers at worker boot before importing `pytest`, framework hooks (`django.setup()`),
  `conftest.py`, or collecting test modules, and keep coverage active through module/class/function
  fixture teardown so top-level imports, `class`/`def` definitions, constants, and teardown paths
  match `pytest-cov` totals under CPython 3.12+ `sys.monitoring`.
- **Relative `--cov-out` path handling (`crates/pyrn-runner`)**: resolve relative `--cov-out`
  paths (including bare filenames such as `--cov-out .coverage`) against the project root before
  creating parent directories and invoking `coverage combine`.

## [0.1.0] - 2026-11-26

First public beta release of `pyrn`.

### Added

- **Pure-Rust symbol-level Test Impact Analysis (`crates/pyrn-core`)**: parallel AST parser
  (`rustpython-parser` + `rayon`), `def`/`class` symbol-level diffs with preamble fail-closed
  guards, fixture-scoped `conftest.py` resolution, Django settings/migration/template rules,
  fail-closed `UnknownPathPolicy::Full`, and zero-checkout in-memory embedding via `TreeSource`
  and `plan_python_tests` (`default-features = false`, `#![forbid(unsafe_code)]`).
- **Role-segregated BLAKE3 content-addressed test cache (`CasTestCache`)**: multi-process SQLite
  WAL cache keyed by domain-separated 64-hex `pyrn.test-key.v1` digests, strictly segregated by
  `SlotRole::{Agent, Verify}` and refusing to cache failed, skipped, errored, flaky, or tainted
  tests.
- **Isolated cold & warm-pool execution engine (`crates/pyrn-runner`)**: persistent `pytest.Session`
  workers, container- and SMT-aware `-w auto` worker budgeting (physical cores,
  `available_parallelism`, Linux cgroups v2/v1 CPU/cpuset/memory OOM guard), `:memory:` and
  file-backed SQLite migration template cloning, compact Windows-safe sandboxes, disjoint loopback
  ports, built-in PEP 669 + PEP 578 + `os.environ` tracing, `--cov-sysmon` coverage shard merging,
  hard watchdogs, crash respawn, and `--reruns` flake detection.
- **Standalone CLI (`crates/pyrn-cli`) & zero-dependency Python wheel (`src/pyrn/`)**: unified
  `pyrn` binary (`run`, `plan`, `daemon`, `cache`, `doctor`, `replay-git`), bounded `<= 2,048 B`
  `CompactReceipt` (`pyrn.receipt.v1`), `<= 128 B` `CrashCapsule`, `--ndjson` streaming,
  configurable `--metrics-kv` / `--metrics-prefix`, deterministic `0`/`1`/`2` exit codes, and a
  `py3-none-<platform>` wheel with zero PyO3 or Python runtime dependencies.
- **Documentation site**: full Zensical documentation published to GitHub Pages with offline link
  and anchor verification (`scripts/check_docs.py`).
