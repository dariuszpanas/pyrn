# Benchmarks

The 0.5.0 release candidate includes the changes through #238. The measurements use pinned
public test suites on GitHub-hosted Ubuntu 24.04 with CPython 3.12.15. Each suite's comparison
profiles share a runner, checkout, and Python environment. All parallel commands requested four
workers.
[Candidate source](https://github.com/dariuszpanas/pyrn/tree/5bde96cb8322a9782ce614019f879a2ef6b7098b)

## django-ray execution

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
inputs. The FastAPI harness moves generated logs and coverage shards outside the checkout between
runs to keep the input fingerprint steady.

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

Install the suite's pinned test dependencies and run each comparison on the same machine. For a
cold and warm CAS pair, start with an empty cache directory and run the same command twice.

```sh
pyrn run --repo . --workers 4 --role verify --tier strict --cache \
  --trace-granularity symbol --cache-dir /path/to/benchmark-cache tests
```

Each hosted artifact includes the raw timings, test outcomes, dependency versions, and runner
details. The workflow records the pinned source revisions and setup commands.
[Benchmark workflow](https://github.com/dariuszpanas/pyrn/blob/76dc11babf30721ae24be6b12aea4e811756112f/.github/workflows/benchmarks-0-5-hosted.yml)
· [django-ray, Flask, FastAPI, and Pydantic results](https://github.com/dariuszpanas/pyrn/actions/runs/48159544193)
· [Rich retry](https://github.com/dariuszpanas/pyrn/actions/runs/48160827561)
