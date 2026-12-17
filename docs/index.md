---
title: pyrn documentation
hide:
  - toc
---

# <span class="pyrn-wordmark" aria-label="PyRn"><span class="pyrn-track" aria-hidden="true"><span>Py</span><span class="pyrn-r">R</span><span class="pyrn-n1">n</span><span class="pyrn-u">u</span><span class="pyrn-st">st</span><span class="pyrn-n2">n</span></span></span> documentation

![pyrn terminal P logo](assets/branding/pyrn_logo.png){ width="128" height="128" }

PyRN runs pytest in parallel, verifies differential parity with `pyrn qualify`,
selects tests affected by your changes, and offers experimental best-effort
reuse of verified passes. Start with `pyrn doctor`, `pyrn qualify`, and
`pyrn run` in the Python environment you already use for pytest.

[Install and run your first suite](getting-started.md){ .md-button .md-button--primary }
[Browse CLI commands](commands.md){ .md-button }

<p class="pyrn-facts">Safe Rust core (<code>#![forbid(unsafe_code)]</code>) · Zero-dependency Python wheel · Python 3.12+ · pytest 8.4+ · Apache-2.0</p>

## New to `pyrn`?

Evaluating `pyrn` for an existing repository or CI pipeline? [Assess and adopt in CI](ci-adoption.md)
maps common pytest bottlenecks to concrete rollout stages, container safety bounds, and migration
steps from `pytest-xdist` and C-trace coverage.

1. **[Get started](getting-started.md)** with installation, worker sizing and your first test run.
2. **[Follow a run](commands.md#following-a-run)** in a terminal or choose how much detail appears in [GitHub Actions](github-actions.md#following-long-runs).
3. **[Choose a recipe](recipes.md)** for a warm daemon, Django and SQLite, GitHub Actions, containers or coverage.
4. **[Review benchmarks](benchmarks.md)** for cold and warm timings and cache reuse on public test suites.

## Find the reference you need

| Working on | Read |
| --- | --- |
| CLI subcommands, flags, defaults, and exit codes | [Commands](commands.md) |
| `.pyrn.toml`, `pyproject.toml`, and environment variables | [Configuration](configuration.md) |
| Symbol-level Python AST diffing, `conftest.py` scoping, and confidence tiers | [Test Impact Analysis](tia.md) |
| Experimental BLAKE3 closure keys, SQLite WAL storage, and `agent` / `verify` isolation | [Content-addressed cache](caching.md) |
| Persistent `pytest.Session` workers, native `pytest` backend, hybrid quarantine lane, SQLite template cloning, and crash recovery | [Execution engine](execution-engine.md) |
| Physical-core anti-SMT sizing, Linux cgroups v2/v1, and OOMKill guards | [Resource budgeting](resource-budgeting.md) |
| Bounded `CompactReceipt`, `CrashCapsule`, `--ndjson`, and `--metrics-kv` schemas | [Receipts and telemetry](receipts-and-telemetry.md) |
| Pure-Rust library APIs (`pyrn-core` with `--no-default-features` and `pyrn_runner::facade`) | [Embedding Rust APIs](embedding.md) |
| Diagnosing environment, cache, daemon, or Windows path issues | [Troubleshooting](troubleshooting.md) |

## Project information

`pyrn` is in beta. See the [latest release](https://github.com/dariuszpanas/pyrn/releases/latest), [benchmarks](benchmarks.md), [changelog](changelog.md),
[security model](security.md), [contributing guide](contributing.md) and
[code of conduct](https://github.com/dariuszpanas/pyrn/blob/main/CODE_OF_CONDUCT.md).
