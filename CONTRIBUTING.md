# Contributing to `pyrn`

Thanks for helping improve PyRN. A small failing example, a clearer explanation
or a focused fix is welcome. Please follow the [Code of conduct](CODE_OF_CONDUCT.md).

- **Report a bug or suggest a feature** through the [issue forms](https://github.com/dariuszpanas/pyrn/issues/new/choose).
  A synthetic example is fine if you cannot share your project. Remove credentials,
  private paths and personal data before posting.
- **Report a suspected vulnerability** privately using the [security policy](SECURITY.md).
  Keep sensitive details out of public issues and pull requests.
- **Send a change** from a `fix/` or `feat/` branch into `main`. Describe the effect
  and how you checked it. Link a related issue if one exists. Plain prose
  works well. If you include a task list, CI expects every item checked. The
  [contributor guide](docs/contributing.md) covers tests, wheels and documentation.

## Workspace Overview

| Path | Responsibility |
| --- | --- |
| `crates/pyrn-core` | Pure-Rust in-memory TIA, symbol-level AST diff, BLAKE3 cache keys, config loader, receipts, optional `fs`/`cache`/`process` features |
| `crates/pyrn-runner` | Cold and persistent warm-pool worker supervisor, native `pytest` backend, hybrid quarantine lane, `qualify` parity engine, `pyrn_runner::facade` API, container-aware resource budgeter, SQLite template cloning, tracing, `--cov-sysmon`, `pyrn doctor` |
| `crates/pyrn-cli` | Standalone `pyrn` CLI (`run`, `qualify`, `pre-push`, `plan`, `daemon`, `cache`, `config`, `doctor`, `replay-git`, `self`, `completion`) |
| `crates/pyrn-win32` | NTFS file identity and change times, worker job objects |
| `src/pyrn/` & `scripts/native_wheel.py` | Zero-dependency `py3-none-<platform>` Python launcher wheel |
| `docs/` & `zensical.toml` | Zensical documentation site and `scripts/check_docs.py` link verifier |

## Verification options

GitHub Actions runs the checks for each pull request. You can also run the relevant
commands in a remote development environment or locally. No particular workstation
is required. See [workload qualification](docs/contributing.md#workload-qualification)
for platform-specific checks.

For these commands, use stable Rust (edition 2024, `rustfmt`, `clippy`), Python 3.12+
with `pytest>=8.4` and `coverage`, and `uv`.

```sh
# 1. Formatting and pure in-memory pyrn-core build (zero FS/SQLite/subprocess/FFI)
cargo fmt --all -- --check
cargo check -p pyrn-core --no-default-features --locked
cargo clippy -p pyrn-core --no-default-features --all-targets --locked -- -D warnings
cargo test -p pyrn-core --no-default-features --locked

# 2. Full workspace lint and test suite
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# 3. Documentation strict build and link/anchor audit
uvx --from "zensical>=0.0.20" zensical build --strict --clean
python scripts/check_docs.py
```

Set `PYRN_TEST_PYTHON` to a Python 3.12+ interpreter with `pytest` and `coverage` installed when
running the live `pyrn-runner` E2E integration tests. Remove the generated `site/` and `dist/`
directories when finished with local checks.

## Engineering Rules

- Keep `#![forbid(unsafe_code)]` in the core, runner and CLI. Isolate native
  Windows calls in `pyrn-win32` and document the safety requirements of each
  unsafe block.
- Keep `pyrn-core` compiling and passing tests with `--no-default-features` (zero filesystem,
  SQLite/C FFI, or subprocess dependencies).
- Never hardcode project-specific fixture or repository names inside `pyrn-core` or `pyrn-runner`.
- Update the relevant reference page under `docs/` and record user-visible changes under
  `## [Unreleased]` in both [CHANGELOG.md](CHANGELOG.md) and [docs/changelog.md](docs/changelog.md)
  when changing CLI, config, receipt, or library behavior.
