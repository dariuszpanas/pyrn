# Benchmarks

<!-- Refresh these two snapshots in place. Link historical comparisons to their reports. -->

## Released pyrn 0.5.0

Measured with the published Windows standalone binary. [v0.5.0 release](https://github.com/dariuszpanas/pyrn/releases/tag/v0.5.0)

| Suite | Cases | pytest-xdist | Cold | Warm | Warm cases reused |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Flask](https://github.com/pallets/flask/tree/49943b5a94413a530761350f04e896f76e8d620e) | 494 | 4.14 s | 2.29 s | 2.17 s | 0 |
| [Rich](https://github.com/Textualize/rich/tree/3a109ccdffe5b2d0e30684a304fbd388e99ce57b) | 1,007 | 6.32 s | 4.81 s | 4.60 s | 0 |
| [Pydantic](https://github.com/pydantic/pydantic/tree/37dc34b4f001191b4f3db707cc52bac95baf17f0) | 12,844 | 31.77 s | 17.16 s | 20.16 s | 0 |
| [FastAPI](https://github.com/fastapi/fastapi/tree/0124309edd2a59c8413716739e267c4f4e6e2d14) | 5,222 | 28.75 s | 26.31 s | 24.77 s | 0 |
| [django-ray](https://github.com/dariuszpanas/django-ray/tree/901c5c5e8856b29b165f1834e9774e753721280e) | 12,675 | 100.52 s | 85.18 s | 90.03 s | 0 |

## Unreleased

Measured on December 10, 2026, using the runner source at `e0c84db`.
[Source revision](https://github.com/dariuszpanas/pyrn/tree/e0c84db2f6302dd264a157b2428e9f231fd764ba) ·
[Unreleased changes](changelog.md#unreleased)

| Suite | Cases | pytest-xdist | Cold | Warm | Warm cases reused |
| --- | ---: | ---: | ---: | ---: | ---: |
| Flask | 494 | 4.14 s | 3.38 s | 2.13 s | 207 |
| Rich | 1,007 | 6.32 s | 5.44 s | 2.13 s | 661 |
| Pydantic | 12,844 | 31.77 s | 15.45 s | 13.07 s | 1,619 |
| FastAPI | 5,222 | 28.75 s | 29.60 s | 27.39 s | 0 |
| django-ray | 12,675 | 100.52 s | 78.84 s | 64.96 s | 2,891 |

FastAPI changed cache partitions between runs, leaving the warm run with zero reuse even though
the cold run seeded results. Changing the suite's generated `log.txt` reproduced the partition
change. [FastAPI log investigation](https://github.com/dariuszpanas/pyrn/issues/344)

## Benchmark setup

The two Windows tables use the same five workload profiles. Each command ran alone on native Windows with
16 workers pinned to one hardware thread per physical core on a Ryzen 9 5950X. The comparisons
used CPython 3.12.15, pytest 9.1.1 or 9.2.0, and pytest-xdist 3.8.0. Measured time includes
collection and writing the outcome report.

Pyrn used `--role verify --tier strict --cache --trace-granularity symbol`. Each cold run started
with fresh cache state. Its warm run reused that state. Warm reuse counts individual passing
pytest cases, including parametrized cases. Both builds matched all 32,242 reference
outcomes in their cold samples and again in their warm samples, including skips and
expected failures. Pyrn reported zero worker restarts.

The Rich profile copies the shared table box before a test changes it. The Pydantic profile
restores temporary imports after the export test and disables the Devtools, Hypothesis pytest,
inline-snapshot, and Faker plugins. FastAPI used `--no-logfire --inline-snapshot=disable`
and grouped xdist scheduling. The django-ray default lane includes tooling with Ray
authentication disabled and real-Ray, live-cluster, and PostgreSQL tests excluded.
[Profile details and historical measurements](https://github.com/dariuszpanas/pyrn/blob/e0c84db2f6302dd264a157b2428e9f231fd764ba/docs/benchmarks.md) ·
[Cache reuse investigation](https://github.com/dariuszpanas/pyrn/issues/219)

## 24 workers on Colab v5e1

Measured on December 11, 2026, using a release build of unreleased pyrn at `45d3d84`.
Both runners used the same Ubuntu 24.04 Colab v5e1 VM. Its AMD EPYC 7B13 exposed
**12 physical cores and 24 logical CPUs**, with two SMT threads per core. Each invocation
ran alone, requested 24 workers, and used the same affinity across all 24 logical CPUs.
[Source revision](https://github.com/dariuszpanas/pyrn/tree/45d3d84082549e0259b7affd8aa1b7f54984bbe3)

| Suite | Cases | pytest-xdist | Pyrn cold | Pyrn warm | Warm cases reused |
| --- | ---: | ---: | ---: | ---: | ---: |
| Flask | 494 | 4.83 s | 2.33 s | 1.10 s | 125–127 |
| Rich | 981 | 7.06 s | 4.01 s | 1.34 s | 911 |
| FastAPI | 5,222 | 34.00 s | 19.85 s | 17.61 s | 2,271–2,294 |
| Pydantic | 13,573 | 42.21 s | 21.82 s | 19.98 s | 1,890–2,149 |
| django-ray | 12,675 | 93.49 s | 45.13 s | 39.95 s | 0 |

Each row reports median wall times from two pytest-xdist controls and two pyrn cold/warm
pairs. Each cold run started with fresh cache state. Its warm run reused that state.
Wall time includes collection and outcome report writing. Build and dependency setup ran
before timing. The runs used CPython 3.12.15, pytest 9.1.1 or 9.2.0, and pytest-xdist 3.8.0.
Pyrn ran with `--role verify --tier strict --cache --trace-granularity symbol`.

All 32,945 normalized case IDs and outcomes matched the xdist controls, including skips
and expected failures. Pyrn recorded zero worker restarts. All cold pyrn runs used 24
workers. Warm runs used 22 for Flask, 18–19 for Rich, and 24 for the other suites.

The Linux run used the workload revisions linked in the Windows table and collected each
project's Linux test inventory. FastAPI disabled logfire and inline-snapshot, used xdist
`loadgroup`, and moved generated log and coverage files aside between samples. Pydantic
built its matching `pydantic-core` from source, included its Linux documentation tests,
disabled the Pretty terminal reporter, and used xdist `loadfile`. Django-ray ran the same
SQLite lane with an init subreaper and used `/dev/shm` for temporary test files in both runners.
