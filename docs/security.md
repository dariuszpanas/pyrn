# Security model

`pyrn` is designed with narrow local IPC boundaries, strict cache isolation, fail-closed test
selection defaults, and a small Windows API boundary.

## Rust and Windows API boundaries

`pyrn-core`, `pyrn-runner` and `pyrn-cli` forbid unsafe Rust. The Windows-only
`pyrn-win32` crate isolates calls to `windows-sys` for NTFS file identity,
change times and worker Job Objects. It requires a safety comment for each
unsafe block. If file metadata cannot be verified, PyRN reads the contents.
Windows assigns workers to jobs after spawning them. If the host rejects
assignment, worker cleanup uses the existing process-tree fallback.

- The default `pyrn-core` library build (`default-features = false`) has zero C/SQLite FFI, zero
  subprocess spawning, and zero filesystem walking.
- The Python distribution (`pyrn` wheel) is a zero-dependency launcher that invokes the bundled
  standalone Rust executable via `os.execve` (POSIX) or `subprocess.call` (Windows)—it contains no
  PyO3 bindings or custom CPython C extensions.

## Authenticated loopback worker and daemon IPC

Both the cold worker supervisor and the persistent warm daemon communicate with Python workers and
CLI clients strictly over local loopback TCP (`127.0.0.1:0`, ephemeral port):

- Every daemon RPC listener and every worker pool listener generates a fresh, independent **128-bit
  cryptographically secure random hex session token** via `getrandom`.
- Workers must present the exact worker session token on handshake; daemon RPC requests (`Status`,
  `Run`, `Stop`) must present the exact daemon `auth_token` stored in the role-scoped, owner-only
  (`0600` on POSIX) `daemon.json` state file. Clients reject symlinked, foreign-owned, world-writable,
  or non-`127.0.0.1` `daemon.json` files before opening any socket, and unauthorized requests are
  rejected with an error response.
- No listeners bind to `0.0.0.0` or external network interfaces.

## Role-segregated caching (`SlotRole::{Agent, Verify}`)

`pyrn` separates interactive development and AI/PR agent runs (`--role agent`) from clean
verification gates (`--role verify`) across both storage layout and database keys:

- Separate on-disk role directory trees (`<cache_base>/<role>/...`) isolating `cas_cache.sqlite3`
  (shared across linked Git worktrees within the same role via `shared-cas/<16-hex>/` or explicit
  `--cache-dir`), per-worktree `daemon.json`, timing history, and SQLite DB templates.
- SQLite WAL cache rows use the composite primary key
  `(role, project_fp, env_fingerprint, cache_key)`, where `cache_key` is a domain-separated 64-hex
  BLAKE3 closure digest (`pyrn.test-key.v3`).
- Cache lookups (`lookup_passing_hits`) strictly serve only `outcome == "passed"` non-tainted rows.
  Failed, errored, skipped, flaky, or tainted tests are never served as cache hits, and `agent`
  entries never satisfy `verify` queries.

## Authoritative `--base` and `base_tree` policy

Both CLI merge-base invocations (`pyrn plan --base <ref>` and `pyrn run --tia --base <ref>`, via
`load_git_base_config_snapshot` over `git merge-base <ref> HEAD`) and embedded `pyrn-core` calls
(`plan_python_tests(Some(base_tree), candidate_tree, ...)`) load authoritative project configuration
(`pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`, `pyproject.toml`, `tox.ini`,
`setup.cfg`, `pyrn.toml`, and `.pyrn.toml`) strictly from the non-empty base revision (falling back
to the candidate tree only on an empty-repo seed).

This prevents an untrusted candidate branch or pull request from editing `.pyrn.toml` or pytest
configuration to add `ignore` rules, narrow `testpaths` / `python_files`, disable
`symbol_level_tia`, switch `unknown_path_policy` from `full` to `mapped_only`, drop
`tainted_markers`, or remove `extra_full_triggers` in order to suppress required tests. In addition,
malformed `.pyrn.toml`, `pyrn.toml`, or `pyproject.toml` `[tool.pyrn]` tables fail closed with exit
code `2` (`ConfigError`) across all CLI and runner entrypoints (`FullVerified` + `TaintedAlwaysRun`
in pure in-memory `plan_python_tests`), and `--fail-on-empty` is preserved whenever
`total_test_files == 0` or `effective_tier == FullVerified`.

## Worker environment sanitization and isolation

Before spawning each Python worker, `WorkerSandbox` constructs a clean runtime boundary:

- Strips ambient pytest, xdist, bytecode, color, and coverage environment variables
  (`PYTEST_CURRENT_TEST`, `PYTEST_XDIST_*`, `PYTHONDONTWRITEBYTECODE`, `FORCE_COLOR`,
  `CLICOLOR_FORCE`, `COVERAGE_FILE`, `COVERAGE_CORE`, `COV_CORE_*`) and sanitizes `PYTEST_ADDOPTS`
  to remove conflicting `xdist`/`pytest-cov` flags.
- Assigns a dedicated RAII-cleaned ephemeral temp directory (`TMPDIR`, `TEMP`, `TMP`, created
  exclusively with 48-bit CSPRNG entropy under `<OS temp>/pr-<uid>` on POSIX or `<OS temp>/pr` on
  Windows) that is removed when the worker exits, plus a per-repository isolated persistent external
  `PYTHONPYCACHEPREFIX` (`<OS temp>/pc-<uid>/<12hex>` on POSIX, `<OS temp>/pc/<12hex>` on Windows)
  outside the repository tree. On POSIX hosts, default cache (`<OS temp>/pyrn-<uid>`), sandbox, and
  bytecode directories enforce `0700` permissions, `lstat` non-symlink checks, and effective-UID
  ownership, and the materialized `pyrn_worker_<hash>.py` entrypoint is BLAKE3- and mode-verified on
  every run.
- Assigns a process-seeded, loopback-probed disjoint block of 100 loopback ports
  (`PYRN_PORT_START`..`PYRN_PORT_END`) to reduce socket collisions. Django uses
  this range unless the caller sets `DJANGO_LIVE_TEST_SERVER_ADDRESS`. Callers
  supplying a shared address must allow enough ports for concurrent workers.

## Bounded machine outputs and fail-closed defaults

- `CompactReceipt` (`pyrn.receipt.v1`) is strictly bounded to **`<= 2,048` bytes**
  (`MAX_RECEIPT_BYTES`), and inline `CrashCapsule` failure witnesses are bounded to **`<= 128`
  bytes** (`MAX_CRASH_CAPSULE_BYTES`) with UTF-8 codepoint-safe truncation.
- `UnknownPathPolicy::Full` is the default: modifying an unmapped file or global config upgrades
  impact selection to `FullVerified` rather than silently skipping tests.
- Git helpers (`pyrn plan --base`, `pyrn replay-git`) invoke `git` strictly read-only without
  fetching or mutating the working tree.

## Execution trust boundary

Executing `pyrn run` or `pyrn daemon start` runs the target repository's Python source code,
`conftest.py` plugins, and test suite under the invoking OS user. Per-worker sandboxes prevent
accidental cross-test interference—they are **not** a security sandbox against malicious code.
Always run untrusted pull requests inside isolated, ephemeral CI containers or VMs with
least-privilege permissions.

## Reporting a vulnerability

Sign in to GitHub and use the [private reporting form](https://github.com/dariuszpanas/pyrn/security/advisories/new).
See the [security policy](https://github.com/dariuszpanas/pyrn/blob/main/SECURITY.md)
for what to include. Keep reports, logs and reproduction steps out of public issues
and pull requests.
