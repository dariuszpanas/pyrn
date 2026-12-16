# Benchmarks

## Unreleased PyRN 0.8.0

With one worker per physical core, PyRN ran **32,945 cases in 100.59 seconds**
without result caching. pytest-xdist took **142.54 seconds** on the same host.
PyRN used 29.4% less time at 12 workers and 40.6% less at 24 workers.
Twelve workers gave the fastest total for both runners.

[The previous development build](https://github.com/dariuszpanas/pyrn/pull/574)
took 189.85 seconds uncached at 12 workers. It collected FastAPI, Pydantic
and django-ray in full on each worker. [The revised runner](https://github.com/dariuszpanas/pyrn/pull/578)
collected independent batches on all five suites. **No warm run reused a
test result.** FastAPI still took longer than xdist in the ordinary profile.

### One worker per core

Times include startup, collection, execution and report writing. Serial
pytest ran once per suite. All other columns show the median of two runs
per suite. Totals use unrounded times.

| Suite | Cases | Serial pytest | PyRN without cache | pytest-xdist | PyRN cold | PyRN warm |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Flask | 494 | 2.32 s | 1.34 s | 2.95 s | 1.54 s | 1.62 s |
| Rich | 981 | 6.58 s | 3.45 s | 4.98 s | 3.70 s | 3.42 s |
| Pydantic | 13,573 | 61.44 s | 19.11 s | 32.46 s | 20.04 s | 18.28 s |
| FastAPI | 5,222 | 112.39 s | 34.96 s | 27.70 s | 40.17 s | 40.32 s |
| django-ray | 12,675 | 313.89 s | 41.73 s | 74.47 s | 43.79 s | 42.58 s |
| **Total** | **32,945** | **496.62 s** | **100.59 s** | **142.54 s** | **109.23 s** | **106.23 s** |

### Two workers per core

Both runners used the same 24 hardware threads. All 24 workers executed
tests except on warm Flask runs, which had 23 work units. No workers
restarted in either profile.

| Suite | PyRN without cache | pytest-xdist | PyRN cold | PyRN warm |
| --- | ---: | ---: | ---: | ---: |
| Flask | 1.77 s | 4.23 s | 2.12 s | 2.17 s |
| Rich | 3.88 s | 6.41 s | 4.03 s | 3.80 s |
| Pydantic | 19.92 s | 40.71 s | 21.40 s | 20.45 s |
| FastAPI | 36.84 s | 32.40 s | 42.78 s | 42.80 s |
| django-ray | 40.78 s | 89.92 s | 43.49 s | 41.99 s |
| **Total** | **103.19 s** | **173.67 s** | **113.82 s** | **111.22 s** |

### What changed for collection

In the 12-worker uncached runs, PyRN scheduled 154 work units for FastAPI,
121 for Pydantic and 250 for django-ray. A hook that only reports progress
can now run on individual batches. A hook that checks a suite total still
needs every worker to see the full selection.

We checked that second case by adding a collection hook to FastAPI for both
runners. Each worker had to see all 5,222 cases exactly once before running
its share. PyRN collected the directory once per worker and assigned pending
groups as workers became free. In the 12-worker trials, nine workers shared
one large file of subprocess tests. Normalized IDs and outcomes matched
the original FastAPI selection in all eight trials.

| Workers | pytest-xdist | PyRN without cache |
| ---: | ---: | ---: |
| 12 | 27.62 s | 27.75 s |
| 24 | 32.36 s | 31.99 s |

The gaps were under half a second in both directions. These separate trials
do not establish a consistent winner. They are excluded from the totals above.

### Cold cache overhead

We rebuilt [the earlier revision](https://github.com/dariuszpanas/pyrn/commit/a75b3063fa4ae4e0665cb4f370364dbf0de15bb5)
on the same host to measure the cost of enabling `--cache` with 12 workers.
Each value below is the difference between cold and uncached medians, with
the same test IDs and outcomes in both builds.

| Suite | Earlier build | Revised build |
| --- | ---: | ---: |
| Flask | +2.38 s | +0.20 s |
| Rich | +3.98 s | +0.25 s |

Flask changed the pytest plugin registry. PyRN stopped tracing for cache
storage across the worker pool. On Rich, every selected test depended on
a working-directory lookup at import time, so PyRN could skip that tracing
from the start. In the revised build, cache lookups still took about 55 ms
per suite. Parsing and graph construction took 23 ms for Flask and 54 ms
for Rich. These counters explain part of the overhead. Worker startup and
reporting also contribute to elapsed time.

### Why the warm runs repeated tests

A warm run starts a new process with the previous cache and no edits.
Flask and Rich had the constraints above. The other three suites had
different [cache diagnostics](caching.md).

- A Pydantic plugin iterated the environment during startup. PyRN recorded
  this for every case and skipped detailed tracing for cache storage.
- FastAPI required session finalization before PyRN could accept results.
- On django-ray, PyRN could not verify the Python audit callbacks in a worker.

### Small suites and startup

With plugin autoload disabled, we alternated four runs each of
`python -m pytest -q` and `pyrn run --quiet --json-out report.json`
on 12 cores. The medians include the first run. PyRN chose the worker
count automatically. Neither command used result caching.

| Cases | pytest | PyRN | PyRN worker budget by run |
| ---: | ---: | ---: | --- |
| 3 | 374 ms | 472 ms | 1, 1, 1, 1 |
| 240 | 628 ms | 790 ms | 2, 1, 1, 1 |

The three assertions shared one module. The larger sample used 24 modules
with ten short assertions each. Both samples include process startup.

### Development build and controls

- We built [`57970ec`](https://github.com/dariuszpanas/pyrn/commit/57970ec83fedaeb8dea1d4258e8584777f10db96)
  with `cargo build --release --locked -p pyrn-cli`. Its source tree matches
  [`3faf61b` on main](https://github.com/dariuszpanas/pyrn/commit/3faf61bdbe7081312da42a9b7a9876489c0ae313).
  The manifest still reported 0.7.0. The [released build](#released-pyrn-070)
  ran on a different VM. Compare each build with its own xdist controls.
- On December 16, 2026 (UTC), a dedicated Google Colab v5e1 TPU instance
  supplied 12 AMD EPYC 7B13 host cores with 24 hardware threads and no CPU
  quota. We pinned commands to the same CPUs and ran one at a time. The
  TPU did no test computation.
- We kept the [suite revisions](#results-by-suite) and
  [suite settings](#suite-settings) below. We used CPython 3.12.15,
  pytest 9.1.1 or 9.2.0 and pytest-xdist 3.8.0. Both runners loaded the
  Pydantic profile that normalizes unstable parameter IDs and rejects
  collisions. The serial control used the same recorder with `-n 0`.
- Each series ran xdist, uncached PyRN, two cold and warm pairs, uncached
  PyRN and xdist. PyRN used `--role verify --tier strict`. Only the pairs
  added `--cache --trace-granularity symbol`. Each cold and uncached run
  started with separate empty state.
- All 80 paired measurements and five serial controls agreed on normalized
  test IDs and outcomes. Each full run had **32,362 passes, 545 skips and
  38 expected failures**. PyRN also recorded nine skipped FastAPI modules
  and three skipped Pydantic modules separately.

## Released PyRN 0.7.0

With one worker per physical core, [PyRN 0.7.0](https://github.com/dariuszpanas/pyrn/releases/tag/v0.7.0)
ran **32,945 cases across five suites in 91.60 seconds cold and 84.46 seconds
warm**. The same suites took 145.12 seconds with pytest-xdist. That works out
to 36.9% less time cold and 41.8% less time warm.

| Workers | pytest-xdist | PyRN cold | PyRN warm | Cold savings | Warm savings |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 12 | 145.12 s | 91.60 s | 84.46 s | 53.52 s | 60.67 s |
| 24 | 173.42 s | 91.74 s | 84.35 s | 81.69 s | 89.07 s |

Savings compare each PyRN run with pytest-xdist at the same worker count.
Using both hardware threads per core changed the PyRN totals by less than
0.15 seconds, a smaller difference than the variation between samples. At
24 workers, django-ray finished sooner while Flask and FastAPI took longer.

### Results by suite

A cold run starts with an empty PyRN result cache. The warm run repeats the
same tests without edits. The last column counts passing cases served from
cache, including individual parameters. A range shows the two observed counts.
Each suite links to the revision we tested.

| Suite | Workers | pytest-xdist | PyRN cold | PyRN warm | Warm cases reused |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Flask](https://github.com/pallets/flask/tree/49943b5a94413a530761350f04e896f76e8d620e) (494) | 12 | 3.50 s | 1.79 s | 0.94 s | 191–199 |
| | 24 | 4.23 s | 2.23 s | 1.12 s | 173–177 |
| [Rich](https://github.com/Textualize/rich/tree/3a109ccdffe5b2d0e30684a304fbd388e99ce57b) (981) | 12 | 5.48 s | 3.42 s | 1.77 s | 883 |
| | 24 | 6.41 s | 3.78 s | 1.45 s | 883 |
| [Pydantic](https://github.com/pydantic/pydantic/tree/37dc34b4f001191b4f3db707cc52bac95baf17f0) (13,573) | 12 | 32.63 s | 20.86 s | 19.16 s | 650–869 |
| | 24 | 40.57 s | 21.49 s | 19.81 s | 2,157–2,275 |
| [FastAPI](https://github.com/fastapi/fastapi/tree/0124309edd2a59c8413716739e267c4f4e6e2d14) (5,222) | 12 | 28.57 s | 17.48 s | 16.88 s | 16 |
| | 24 | 32.99 s | 18.72 s | 17.61 s | 16 |
| [django-ray](https://github.com/dariuszpanas/django-ray/tree/901c5c5e8856b29b165f1834e9774e753721280e) (12,675) | 12 | 74.94 s | 48.04 s | 45.71 s | 1,414–1,647 |
| | 24 | 89.22 s | 45.52 s | 44.37 s | 2,435–2,515 |

### How we measured

We run full benchmarks on dedicated Google Colab TPU instances. On December 15,
2026 (UTC), both tools used the **host CPUs** of one v5e1 instance running
Ubuntu 24.04.5. The AMD EPYC 7B13 exposed 12 physical cores and 24 logical
CPUs with no CPU quota. We pinned both runners to one thread per core for the
12-worker runs, then allowed both threads per core for the 24-worker runs.
The TPU itself performed no test computation.

- We verified the published Linux x86-64 binary against the release checksum.
  The suites used CPython 3.12.15, pytest 9.1.1 or 9.2.0 and pytest-xdist 3.8.0.
  PyRN used `--role verify --tier strict --cache --trace-granularity symbol`.
- For each suite and worker count, we ran one pytest-xdist control, two
  independent cold and warm pairs, then a second control. Commands ran one
  at a time. Each suite timing is the median of two wall times,
  including collection and report writing. We excluded setup and builds.
  Totals and savings use unrounded measurements.
- Across all 60 commands, each suite matched its pytest-xdist controls on
  normalized case IDs and outcomes. We verified **32,362 passes, 545 skips
  and 38 expected failures** per full run. For each cached test, we counted
  its passing cases from the corresponding cold run. There were no worker
  restarts.
- All cold runs used the requested worker count. With 24 workers requested,
  warm Flask runs used 20–21 workers and warm Rich runs used 21–22.
  All other warm runs used the requested count.

### Suite settings

Both runners used the same suite revisions and isolation adjustments.

- Rich copied `box.ASCII` for a table test. Pydantic restored `sys.modules`
  entries after checking exports.
- Pydantic included its Linux documentation tests and used a debug build of
  `pydantic-core` 2.50.0 from the same checkout. We disabled the devtools,
  Hypothesis, inline-snapshot, Faker and Pretty plugins. Pytest-xdist used
  `--dist=loadfile`.
- FastAPI used `--no-logfire -p no:inline_snapshot` and pytest-xdist used
  `--dist=loadgroup`. We moved generated log and coverage files out of the
  checkout between samples.
- The django-ray SQLite suite excluded real Ray, live clusters and PostgreSQL.
  Both runners used a Linux subreaper and stored temporary test files in
  `/dev/shm`.
