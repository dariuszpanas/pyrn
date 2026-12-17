# Contributing

Small examples and documentation fixes are welcome. See the
[quick start](https://github.com/dariuszpanas/pyrn/blob/main/CONTRIBUTING.md)
and [Code of conduct](https://github.com/dariuszpanas/pyrn/blob/main/CODE_OF_CONDUCT.md).

## Reporting a problem

Use the [issue forms](https://github.com/dariuszpanas/pyrn/issues/new/choose)
for bugs and feature requests. A few files that demonstrate the behavior can
replace a private repository. For cache problems, include the commands, the
edit between runs and which tests you expected to run again. Remove secrets
and private data. Follow the [security policy](https://github.com/dariuszpanas/pyrn/blob/main/SECURITY.md)
for suspected vulnerabilities and keep the details private.

## Sending a pull request

Branch from `main` using `fix/` or `feat/`. A commit subject such as
`fix(cli): preserve long test IDs` tells reviewers what changed. Include a
commit body explaining the change, followed by a separate issue reference
when applicable. For Rust source or bundled worker changes, include a
regression test in a path covered
by the [change policy](https://github.com/dariuszpanas/pyrn/blob/main/.yaga/change-policy.toml),
such as a Rust file under the crate's `tests/` directory.

Open the pull request against `main`. Explain the user-visible effect, link
any related issue and describe what you verified or left for CI. Mention
changes to CLI flags, configuration, receipt formats or public APIs.
The [description check](https://github.com/dariuszpanas/pyrn/blob/main/.yaga/description-policy.toml)
expects at least eight words. Task lists are optional. If you include one,
check every item once it is complete.

## Workspace layout

| Path | Kind | Responsibility |
| --- | --- | --- |
| `crates/pyrn-core` | Rust library | Pure-Rust in-memory TIA, symbol-level AST diff, BLAKE3 cache keys, `.pyrn.toml` / `pyproject.toml` config, `CompactReceipt` (`<= 2 KiB`), `CrashCapsule` (`<= 128 B`), `RunMetrics`; optional `fs`, `cache`, `process` features |
| `crates/pyrn-runner` | Rust library | Isolated cold/warm worker supervisor, native `pytest` backend, hybrid quarantine lane, `qualify` parity engine, `pyrn_runner::facade` API, container-aware `ResourceBudget`, unified TIA + CAS run pipeline, SQLite template cloning, PEP 669 + PEP 578 + `os.environ` tracer, `--cov-sysmon`, `pyrn doctor` |
| `crates/pyrn-cli` | Rust binary (`pyrn`) | Standalone CLI (`run`, `qualify`, `pre-push`, `plan`, `daemon`, `cache`, `config`, `doctor`, `replay-git`, `self`, `completion`) with deterministic `0`/`1`/`2`/`4`/`5` exit codes |
| `crates/pyrn-win32` | Windows library | NTFS file identity and change times, worker job objects |
| `src/pyrn/` & `scripts/native_wheel.py` | Python wheel | Zero-dependency `py3-none-<platform>` binary launcher wheel (`hatch_build.py`) |
| `docs/`, `overrides/`, `zensical.toml` | Documentation | Zensical documentation site and `scripts/check_docs.py` link/anchor verifier |

## Development prerequisites

- **Rust toolchain:** stable Rust (edition 2024) with `rustfmt` and `clippy`.
- Python 3.12+ with `pytest>=8.4` and `coverage` installed
  for the live `pyrn-runner` integration tests.
- **`uv`:** used for building the zero-dependency wheel and running Zensical locally.

## Verification options

GitHub Actions selects checks for each change in
[`ci.yml`](https://github.com/dariuszpanas/pyrn/blob/main/.github/workflows/ci.yml).
Use the commands below to reproduce individual checks in a remote development
environment or locally. A personal workstation is optional.

```sh
# 1. Formatting
cargo fmt --all -- --check

# 2. Pure in-memory pyrn-core (zero FS, SQLite/C FFI, or subprocess deps)
cargo check -p pyrn-core --no-default-features --locked
cargo clippy -p pyrn-core --no-default-features --all-targets --locked -- -D warnings
cargo test -p pyrn-core --no-default-features --locked

# 3. Workspace Clippy (zero warnings allowed)
cargo clippy --workspace --all-targets --locked -- -D warnings

# 4. Full workspace test suite
# Point PYRN_TEST_PYTHON at a Python 3.12+ interpreter with pytest and coverage installed
PYRN_TEST_PYTHON=/path/to/.venv/bin/python cargo test --workspace --locked
```

On Windows PowerShell:

```powershell
$env:PYRN_TEST_PYTHON = ".\.ci-venv\Scripts\python.exe"
cargo test --workspace --locked
```

## Workload qualification

Use a local or remote runner that provides the operating system and resources
needed for the specific check. For example, reproducing Windows worker exits
requires native Windows. A hosted Windows machine can run that workload.
The regular Windows wheel build exercises a different set of tests.

For a matched comparison, record the PyRN commit, workload revision, Python
and plugin versions, operating system, physical cores, CPU affinity and worker
count. Run PyRN and pytest-xdist one at a time on the same machine with the
same inputs. Use one worker per selected physical core for both runners.
Report runs using additional hardware threads separately.

For Verify cache checks, start with an empty cache, repeat without changing
the environment, then edit a dependency of a test that was cached. Compare
the full outcome inventory with fresh pytest-xdist results before and after
the edit. Confirm that the reader ran again and unrelated hits survived.
Record worker restarts and any pauses between invocations.

### Downstream compatibility checks

Before a release, exercise applications and libraries that use large frameworks.
Start with the project's own installed package and test requirements in a
disposable checkout. Use the same virtual environment for both commands.

```sh
python scripts/check_consumers.py fastapi-users --whole-project --repo /path/to/fastapi-users --pyrn "$PYRN"
```

This mode runs plain `pytest` and `pyrn run`. It checks exit status and
nonempty outcome totals, without adding targets, import paths, coverage
options, an interpreter flag or worker counts. Elapsed times are diagnostic.
Review failures in the reference suite before interpreting the comparison.

The smaller CI check in `crates/pyrn-runner/tests/test_consumer_coverage.py`
includes negative controls for empty collection, configured coverage gates
and a changed input after a passing run. It checks the native binary against
Python 3.12–3.15 on Linux and Windows. All three platforms include pytest
8.4 and 9.x on Python 3.12. Separate rejection tests use Python 3.11 and
pytest 8.3 to check the upgrade message before collection. The workspace
suite also installs current pytest, so changes to its private interfaces
are tested independently of the pinned profiles.

#### Checking for missed failures

Matching pass counts can hide a skipped file or a result carried over
from another request. For release qualification, use disposable copies
of an application that depends on the framework.

1. Run the whole project with plain `pytest` and `pyrn run`. Keep the
   project's own plugins, environment selection and `addopts`. Repeat
   from a child directory with a configured target outside that directory.
2. Change a known passing assertion to fail. Keep another test passing.
   Check the failing case and exit status in both runners. In a separate
   reporting run, compare JUnit case names, outcomes and duplicate counts.
   Check any generated parameter IDs before normalizing them.
3. Restore the assertion. With `--cache`, establish a pass and verify an
   unchanged hit. Change one input, including an initially missing file
   or a value returned by a memoized dependency. Compare full, `--tia`,
   `--cache` and combined runs with fresh pytest. Keep an unrelated test
   as a control for unnecessary reruns.
4. On a warm daemon, run a writer and reader together, then request the
   reader alone twice. The independent reads must agree with fresh pytest
   processes. Check process IDs to distinguish reuse from a worker restart.

Record elapsed times separately. A fast run that misses a failure fails
qualification.

#### Comparing selected tests

For more detail about individual tests, omit `--whole-project`.
The [consumer check](https://github.com/dariuszpanas/pyrn/blob/main/scripts/check_consumers.py)
runs selected upstream tests in an existing checkout. It compares the complete
case IDs and outcomes, workers that returned passing results, warning messages
and runtime warning counts. For Cookiecutter it also compares the lines measured
by pytest-cov. These checks provide no timing or speedup claims.

Use clean, disposable checkouts and a separate Python 3.12 environment for each.
Install pytest 9.2.0 and coverage in each environment. Install pytest-xdist 3.9.0
for the two multi-worker samples. After installing the dependencies below,
install each checkout in its own environment with `uv pip install --no-deps -e .`
from the checkout root. Run each command from the PyRN repository
using the corresponding interpreter. Set `PYRN` to an absolute binary path.

| Sample and revision | Environment and scope |
| --- | --- |
| [Django Oscar 4.2.1](https://github.com/django-oscar/django-oscar/tree/d0a70850abf8e4229d4971aa7e8f4643326ec9f3) | Install the checkout's test extra with Django 5.2 and pytest-django. The check uses in-memory SQLite and selects basket, catalogue, checkout and dashboard tests. |
| [FastAPI Users 15.0.5](https://github.com/fastapi-users/fastapi-users/tree/9ef8cd82619856772ac06a178b114eb47c79586c) | Install the project's runtime dependencies, FastAPI 0.168.1, pytest-asyncio, pytest-mock, pytest-cov, asgi-lifespan, httpx-oauth, httpx, redis and uvicorn. The check selects router and transport tests with stable case IDs. |
| [Cookiecutter 2.6.0](https://pypi.org/project/cookiecutter/2.6.0/) | Unpack the source distribution with tests. Install Cookiecutter 2.6.0, Click 8.2.1, Rich 14.1.0 and pytest-cov 7.1.0. The single-worker check exercises the CLI and context generation. |

```sh
python scripts/check_consumers.py oscar --repo /path/to/django-oscar --pyrn "$PYRN"
python scripts/check_consumers.py fastapi-users --repo /path/to/fastapi-users --pyrn "$PYRN"
python scripts/check_consumers.py cookiecutter --repo /path/to/cookiecutter-2.6.0 --pyrn "$PYRN"
```

The check treats repeated startup messages as one because xdist can repeat
them in each worker. It excludes `SyntaxWarning` from comparison because Python
can reuse compiled bytecode. Inspect the original logs for those warnings.
The two-worker checks require both workers to execute passing tests.
Some FastAPI Users parameters contain per-process random values. The check
omits those files because xdist itself rejects their differing collections.

Routine Linux CI uses small SQLAlchemy and Click/Rich examples with installed
plugins. Keep the larger upstream samples separate from the per-commit checks.

## Building and smoke-testing the Python wheel

```sh
cargo build --release --locked -p pyrn-cli
PYRN_PREBUILT_BINARY=target/release/pyrn uv build --wheel
uv run --no-project --with dist/pyrn-*.whl pyrn --version
uv run --no-project --with dist/pyrn-*.whl python -m pyrn --version
uv run --no-project --with dist/pyrn-*.whl pyrn doctor --repo .
uv venv .ci-wheel --python 3.12
uv pip install --python .ci-wheel dist/pyrn-*.whl pytest coverage
.ci-wheel/bin/python scripts/check_child_wheel.py
```

Use `.ci-wheel/Scripts/python.exe` on Windows. The last check installs the
wheel in a clean environment to exercise Python child tracing without extra
startup hooks. Remove the generated `.ci-wheel/` and `dist/` directories
once smoke checks finish.

## Preparing a release

1. Review all open issues against the milestone, including unassigned issues
   and issues with no milestone. Check the acceptance criteria against the
   merged changes and tests. Resolve any remaining scope questions before tagging.
2. Keep the published version in install examples and the Action default while
   development continues. Prepare the version bump and dated changelog on a
   release branch after the fixes land.
3. Run the Release workflow manually on that branch. A branch rehearsal builds
   and tests the packages without publishing. Check the wheels, native archives
   and source distribution against the same commit.
4. Before pushing a version tag, confirm the release is approved, review the
   open issue list again and verify the final `main` tree and CI results.
5. For 0.8.0 only, publish the new `pyrn-win32` crate from that clean,
   approved commit before tagging. Verify the published package and configure
   trusted publishing for the Release workflow. Use the same stable Cargo
   version and a clean checkout. The tag workflow builds the package again
   and compares the complete crate archive byte for byte with the registry
   copy. It excludes this first upload from its workspace
   publish. Subsequent versions of every crate go through Actions.
6. Pushing a `v*` tag starts publication to GitHub, PyPI and crates.io.

## Building and verifying documentation locally

The documentation site is built with [Zensical](https://zensical.org/docs/get-started/) and
audited with the stdlib-only `scripts/check_docs.py`:

```sh
# Strict clean build + internal/README link & anchor check
uvx --from "zensical>=0.0.20" zensical build --strict --clean
python scripts/check_docs.py

# Live local preview (Ctrl-C to stop)
uvx --from "zensical>=0.0.20" zensical serve --dev-addr 127.0.0.1:9000
```

Delete the temporary `site/` output directory after local verification (`site/` is gitignored).
Every push to `main` builds and publishes the clean site to GitHub Pages via
`.github/workflows/docs.yml`.

## Engineering and documentation conventions

- Keep `#![forbid(unsafe_code)]` in the core, runner and CLI. Isolate native
  Windows calls in `pyrn-win32` and document the safety requirements of each
  unsafe block.
- **Keep `pyrn-core` pure by default:** any filesystem, SQLite, or subprocess dependency must stay
  gated behind its Cargo feature (`fs`, `cache`, `process`).
- **Zero repo-specific hardcoding:** engine rules must remain generic and driven by configuration
  (`.pyrn.toml` / `pyproject.toml`), never hardcoded repository or fixture names.
- **Keep docs synchronized with code:** update the owning reference page under `docs/` whenever
  CLI flags, config keys, receipt schemas, or public Rust APIs change, and summarize user-visible
  changes under `## [Unreleased]` in both `CHANGELOG.md` and [Changelog](changelog.md).
- Keep [Benchmarks](benchmarks.md) to the current release and the most recently benchmarked
  unreleased build. Replace the previous snapshot in place. Keep interim measurements in
  the relevant issue or pull request. A documentation update can use existing results.
- Use an `!!! note "Unreleased"` admonition beside behavior or benchmark results that depend on
  changes after the latest release. Link the note to the changelog and identify the release or
  commit used for each benchmark build. Update the label to the release version when the change
  ships. [Unreleased changelog](changelog.md#unreleased)
