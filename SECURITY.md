# Security Policy

Keep suspected vulnerabilities out of public issues and pull requests.
If the [Security tab](https://github.com/dariuszpanas/pyrn/security) offers
**Report a vulnerability**, use that private form. If the option is missing,
ask [the maintainer](https://github.com/dariuszpanas) for a private contact
channel. A public contact request should contain only the request for a
private conversation. Wait for that channel before sharing any details.

In the private report, include the affected version or commit, reproduction
steps, expected behavior and observed impact. Remove credentials and personal
information from any examples.

For full architectural details on `pyrn`'s isolation, authentication, and trust boundaries, see the
[Security model documentation](https://dariuszpanas.github.io/pyrn/security.html)
([docs/security.md](docs/security.md)).

## Security Properties

- **Memory safety**: Every Rust crate in the workspace enforces `#![forbid(unsafe_code)]` via
  workspace lints (`[workspace.lints.rust] unsafe_code = "forbid"`). The Python wheel launcher
  bundles the standalone binary directly without PyO3 or custom C extensions.
- **Authenticated loopback IPC & private POSIX runtime state**: Worker pools and warm daemons bind
  exclusively to `127.0.0.1:0` and authenticate every worker handshake and daemon RPC request with a
  fresh 128-bit CSPRNG hex token generated via `getrandom`. On POSIX hosts, default cache,
  worker-sandbox, and bytecode directories (`/tmp/pyrn-<uid>`, `/tmp/pr-<uid>`, `/tmp/pc-<uid>`) are
  namespaced per UID and verified `0700` non-symlinks, `daemon.json` state files are written
  atomically with owner-only `0600` permissions (and verified loopback-only on read), and materialized
  worker scripts (`pyrn_worker_<hash>.py`) are BLAKE3-verified before execution.
- **Role-segregated caching**: `SlotRole::Agent` and `SlotRole::Verify` maintain separate on-disk
  cache directories, daemon state files, and SQLite primary-key partitions. Failed, skipped,
  errored, flaky, or tainted tests are never served as cache hits.
- **Authoritative base-tree policy**: Embedded callers using `plan_python_tests(Some(base_tree),
  candidate_tree, ...)` load `.pyrn.toml` and `pyproject.toml` from `base_tree` (falling back to
  `candidate_tree` only when `base_tree` is absent or empty), preventing untrusted candidate edits
  from weakening test selection policy.
- **Bounded machine outputs**: `CompactReceipt` JSON is strictly bounded to `<= 2,048 B` and
  `CrashCapsule` failure witnesses to `<= 128 B`.

## Execution Boundary

Running `pyrn run` or `pyrn daemon start` executes your repository's Python code, `conftest.py`
hooks, and test functions under the invoking user's OS account. Worker sandboxes isolate temp
directories, environment variables, and loopback ports to prevent cross-test interference, not to
contain malicious code. Run untrusted pull requests inside isolated ephemeral CI containers or VMs.
