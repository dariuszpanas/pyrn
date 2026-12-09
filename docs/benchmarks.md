# Benchmarks

The django-ray and five-suite comparisons use the 0.5.0 release candidate through #238.
The later comparisons measure the checkout-local cache fix in #240 and the resolved-signature
fix in #241. Each comparison uses a pinned workload on the same machine with the same Python
environment. The workstation runs use WSL 2 Linux. The hosted runs use Ubuntu 24.04.
All use CPython 3.12.15.
[Candidate source](https://github.com/dariuszpanas/pyrn/tree/5bde96cb8322a9782ce614019f879a2ef6b7098b)

## django-ray on 16 physical cores

The workstation runs use an AMD Ryzen 9 5950X, with affinity set to one hardware thread per
physical core. The comparison uses django-ray revision `d0719b0`, pytest 9.2.0, pytest-xdist
3.8.0, and kubectl 1.35.8 for the tooling tests. The selection is the project's
`make test-xdist` lane, `not real_ray and not live_cluster and not postgresql`, including
tooling. [django-ray source and test commands](https://github.com/dariuszpanas/django-ray/blob/d0719b0cab789a55228b72446e08e5cab5fe0509/Makefile)

Each invocation used 16 workers and all six runs matched all 12,673 node IDs and outcomes
with 12,646 passed and 27 skipped. Each pyrn sample started with a fresh state directory and ran
with result caching and symbol tracing disabled. The two pyrn versions ran in opposite order
for the two comparisons. Times are end-to-end, including test collection and receipt writing.

| Runner | Elapsed samples | Median |
| --- | ---: | ---: |
| pytest-xdist `-n 16` | 40.831 s, 38.824 s | 39.828 s |
| pyrn 0.4.0 cold | 27.132 s, 24.214 s | 25.673 s |
| pyrn 0.5.0 candidate cold | 24.923 s, 23.295 s | 24.109 s |

The candidate took 39.5% less wall time than xdist and 6.1% less than pyrn 0.4.0. The full
checkout collects 13,057 cases, including separate PostgreSQL (324 cases), local Ray (56), and
live-cluster (4) lanes with their own prerequisites. [django-ray CI lanes](https://github.com/dariuszpanas/django-ray/blob/d0719b0cab789a55228b72446e08e5cab5fe0509/.github/workflows/ci.yml)

The original published table used an anonymized 12,001-case Django and Ray suite on a
16-physical-core workstation. Its exact source revisions are unknown. A fresh comparison on
the historical public django-ray revision `76ec3213` covered 13,234 cases using the same worker
and marker settings. The candidate's cold runs took 42.779 s and 41.915 s. The two pytest-xdist
runs took 66.228 s and 64.615 s with identical outcomes. The 0.1.0 source from the original docs
commit selected a different set of cases and hit local-Ray ownership errors on this checkout,
so its runs are ineligible for the performance comparison.
[Historical benchmark report](https://github.com/dariuszpanas/pyrn/blob/af93ffba5830e0c4aef6b81927b20462fe849aa7/docs/benchmarks.md)
· [Historical public workload source](https://github.com/dariuszpanas/django-ray/tree/76ec3213fdc8811d998fe964b1e18f2d1a453ad8)

## django-ray SQLite on four hosted vCPUs

The benchmark uses the SQLite test lane at django-ray revision `d0719b0`. The lane excludes live
clusters, real Ray, tooling, and PostgreSQL-only tests. All profiles matched the serial pytest
node IDs and outcomes across 8,145 cases, with 8,123 passed and 22 skipped.

Times are end-to-end command times, including collection. Both pyrn versions were built in
release mode with the same Rust toolchain on the same 4-vCPU runner. Each cold pyrn run
used a fresh state directory, with the two versions run in opposite order for the two
comparisons. The pyrn profiles in this table have result caching and symbol tracing disabled.
Version 0.4.0 reported four workers. The candidate reported five, including the additional
dedicated serial worker for django-ray's configured serial markers.

| Profile | Elapsed wall time |
| --- | ---: |
| Serial pytest 9.2.0 | 187.086 s |
| pytest-xdist 3.8.0, four workers | 77.442 s |
| pyrn 0.4.0 cold, two runs | 71.307 s, 65.032 s |
| pyrn 0.5.0 candidate cold, two runs | 89.788 s, 86.128 s |
| pyrn 0.5.0 candidate daemon, first request | 90.702 s |
| pyrn 0.5.0 candidate daemon, repeated request | 91.632 s |

The candidate's median cold time was **87.958 s**, 29.0% longer than 0.4.0's **68.170 s** and
13.6% longer than the measured pytest-xdist run. The daemon took another 1.033 s to start, measured
separately from its test requests. [Hosted django-ray comparison](https://github.com/dariuszpanas/pyrn/actions/runs/48159544193/job/147808225610)

## Verify CAS on five public suites

These runs use `--role verify --tier strict --cache --trace-granularity symbol`. Each cold run
starts with an empty result cache. The warm run repeats the command with the same cache and
inputs. Each command requested four workers. The FastAPI harness moves generated logs and
coverage shards outside the checkout between runs to keep the input fingerprint steady.

Wall times and worker counts in this table come from the pyrn run reports. Cold counts are
collected pytest cases. Warm cache hits count static test families. A family can cover multiple
parametrized cases.

| Suite | Workload revision | pytest | Workers reported | Cold cases | Cold wall | Warm wall | Warm cache hits |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Rich | `3a109ccd` | 9.2.0 | 4 | 981 | 5.150 s | 1.664 s | 637 |
| Flask | `49943b5a` | 9.1.1 | 4 | 494 | 2.928 s | 1.827 s | 0 |
| FastAPI | `0124309e` | 9.1.1 | 4 | 5,281 | 43.038 s | 62.043 s | 0 |
| Pydantic | `37dc34b4` | 9.1.1 | 1 | 13,573 | 62.419 s | 60.594 s | 0 |
| django-ray | `d0719b0` | 9.2.0 | 5 | 8,145 | 100.322 s | 99.163 s | 0 |

The pinned Rich checkout has a test that edits the shared `box.ASCII` object. The unmodified cold
run failed four later tests after that mutation. The measured retry kept all 981 cases and gave
the mutating test its own copy of the box. The 637 warm hits covered 911 cases that passed in
the cold run. The remaining 70 cases reran with the same outcomes.
[Workload patch](https://github.com/dariuszpanas/pyrn/blob/fc82d0a4d888294ba6a1a853fcda5c7cf6adc450/scripts/benchmark-rich-isolation.patch)

Flask reported dynamic pytest plugin registration. FastAPI, Pydantic, and django-ray required
session finalization. Work to improve cache reuse remains open. [Issue #219](https://github.com/dariuszpanas/pyrn/issues/219)

A separate FastAPI comparison used `--no-logfire -p no:inline_snapshot` with both binaries.
The baseline before #238 recorded zero hits, and the candidate reused 23 test families covering
44 passing cases. The other 5,237 cases reran with identical outcomes. The candidate's warm run
took 51.378 s, compared with the baseline's 45.717 s.
[Hosted FastAPI comparison](https://github.com/dariuszpanas/pyrn/actions/runs/48161921626)

### FastAPI with resolved annotations

The #241 comparison used FastAPI at `0124309e`, pytest 9.1.1, and four workers. Both builds
used Verify CAS and symbol tracing with `--no-logfire -p no:inline_snapshot`. Each row reports
the median end-to-end command time across two cold and warm pairs. All 5,281 case IDs and
outcomes matched after accounting for cached passing cases.

| Profile | Median cold elapsed | Median warm elapsed | Warm test family hits | Passing cases reused |
| --- | ---: | ---: | ---: | ---: |
| Before #241 | 36.170 s | 50.467 s | 23 | 44 |
| With #241 | 34.370 s | 48.858 s | 188–218 | 386–454 |

The fixed binary's separate run with the standard plugins still required session finalization
and recorded zero warm hits. [Hosted signature comparison](https://github.com/dariuszpanas/pyrn/actions/runs/48191492644)

### Rich with a checkout-local cache

A separate comparison ran the same 981 Rich cases at `3a109ccd` with four workers, pytest
9.2.0, and the same fixture-local copy of the shared table border. Both versions used Verify
CAS and symbol tracing with `--cache-dir .pyrn-cache` inside the checkout. The table uses the
median wall times from pyrn's run reports over two cold and warm pairs per version.

| Profile | Median cold wall | Median warm wall | Warm test family hits | Passing cases reused |
| --- | ---: | ---: | ---: | ---: |
| Before #240 | 4.909 s | 3.352 s | 0 | 0 |
| With #240 | 4.218 s | 1.435 s | 636 | 910 |

All 981 case outcomes matched, including the 910 cached passes. The fixed binary also reused
636 test families on a warm run using the cache directory created by the baseline.
[Checkout-local cache fix](https://github.com/dariuszpanas/pyrn/pull/240)
· [Hosted comparison](https://github.com/dariuszpanas/pyrn/actions/runs/48177504685)

## Performance trade-offs

Runtime fingerprinting and dependency tracing let Verify CAS reuse passing results when their
inputs match. Those checks add work when cached results are unavailable, and required session
completion can prevent reuse.

FastAPI and Pydantic also ran with both result caching and symbol tracing disabled. Both
configurations used four workers for FastAPI and one for Pydantic. FastAPI matched case IDs and
outcomes across the two configurations. Pydantic's outcome counts matched by base nodeid, and
some parameter IDs contained process-local object addresses.

| Suite | Plain first run | Plain repeat | Verify CAS cold | Verify CAS warm |
| --- | ---: | ---: | ---: | ---: |
| FastAPI | 43.266 s | 53.217 s | 43.038 s | 62.043 s |
| Pydantic | 61.866 s | 47.122 s | 62.419 s | 60.594 s |

In the measured repeats, the Verify CAS path took 8.826 s longer on FastAPI and
13.472 s longer on Pydantic. Both suites recorded zero warm hits.

Some of these features may gain optional flags in a future release. The choice of flags and their
defaults is still open.

## Reproducing the measurements

Install the suite's pinned test dependencies and run each comparison on the same machine.
For the workstation comparison, use one logical CPU per physical core. Set `cpus` to the
verified affinity list for your machine. Install dependencies with
`uv sync --frozen --extra postgres` and install kubectl. Use the same selection for pytest-xdist
and each pyrn version. Give each pyrn sample
a fresh state directory and compare case IDs and outcomes before comparing timings.

```sh
markers='not real_ray and not live_cluster and not postgresql'
taskset -c "$cpus" .venv/bin/python -m pytest -n 16 --max-worker-restart=0 tests -m "$markers"
state=$(mktemp -d)
taskset -c "$cpus" pyrn run --repo . --python .venv/bin/python --workers 16 \
  --role verify --tier strict --cache-dir "$state" --json-out "$state/report.json" \
  tests -m "$markers"
```

The pyrn report includes per-worker collection, test execution, and database setup timings
alongside SQLite template hits. Use these fields to investigate differences in elapsed time.

For a cold and warm CAS pair, start with an empty cache directory and run the same command twice.

```sh
pyrn run --repo . --workers 4 --role verify --tier strict --cache \
  --trace-granularity symbol --cache-dir /path/to/benchmark-cache tests
```

Each hosted artifact includes the raw timings, test outcomes, dependency versions, and runner
details. The workflow records the pinned source revisions and setup commands.
[Benchmark workflow](https://github.com/dariuszpanas/pyrn/blob/76dc11babf30721ae24be6b12aea4e811756112f/.github/workflows/benchmarks-0-5-hosted.yml)
· [django-ray, Flask, FastAPI, and Pydantic results](https://github.com/dariuszpanas/pyrn/actions/runs/48159544193)
· [Rich retry](https://github.com/dariuszpanas/pyrn/actions/runs/48160827561)
