# Benchmarks

## Unreleased PyRN 0.8.0

On 12 physical cores, [PyRN at `a75b306`](https://github.com/dariuszpanas/pyrn/commit/a75b3063fa4ae4e0665cb4f370364dbf0de15bb5)
ran **32,945 cases in 189.85 seconds with result caching off**.
Serial pytest took 494.62 seconds and pytest-xdist took 141.39 seconds.
With `--cache`, PyRN took 197.65 seconds cold and 188.81 seconds warm.
**No warm run reused a result** in these five suites.

Without result caching, PyRN finished sooner than serial pytest on every
suite. It beat xdist on Flask and Rich. FastAPI and django-ray accounted
for most of the extra time relative to xdist.

### One worker per core

Times include startup, collection, execution and report writing. Each suite
used 12 workers except for serial pytest. We measured serial pytest and
uncached PyRN once each. The last three columns give the median of two
runs. Totals use unrounded times.

| Suite | Cases | Serial pytest | PyRN without cache | pytest-xdist | PyRN cold | PyRN warm |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Flask | 494 | 2.32 s | 1.27 s | 2.90 s | 3.72 s | 2.42 s |
| Rich | 981 | 6.58 s | 3.52 s | 5.33 s | 7.33 s | 7.23 s |
| Pydantic | 13,573 | 60.54 s | 36.54 s | 31.98 s | 37.11 s | 30.90 s |
| FastAPI | 5,222 | 111.94 s | 51.12 s | 27.87 s | 51.24 s | 49.89 s |
| django-ray | 12,675 | 313.24 s | 97.41 s | 73.32 s | 98.24 s | 98.36 s |
| **Total** | **32,945** | **494.62 s** | **189.85 s** | **141.39 s** | **197.65 s** | **188.81 s** |

### Two workers per core

Using both hardware threads per core gave each tool 24 workers. All five
suites used the requested worker count in both configurations. No worker
restarted. The extra workers increased total time for both runners.

| Suite | pytest-xdist | PyRN cold | PyRN warm |
| --- | ---: | ---: | ---: |
| Flask | 4.18 s | 3.93 s | 3.05 s |
| Rich | 6.43 s | 7.94 s | 8.16 s |
| Pydantic | 40.48 s | 41.28 s | 40.30 s |
| FastAPI | 32.33 s | 61.92 s | 61.49 s |
| django-ray | 87.77 s | 111.12 s | 110.79 s |
| **Total** | **171.19 s** | **226.19 s** | **223.80 s** |

### Why warm runs repeated the tests

A warm run starts a new process with the previous result cache and no edits.
Check the [cache diagnostics](caching.md) before attributing a faster
second run to reuse.

- Flask changed the pytest plugin registry during the run. PyRN could
  not establish that the next run would use the same hooks.
- Rich used the working directory at import time and accessed attributes
  dynamically. PyRN could not verify all those inputs.
- FastAPI, Pydantic and django-ray used hooks that inspected or changed
  the collected suite. Each worker collected the full selection before
  executing its share. Serving a subset from cache could change the
  collection seen by those hooks.

### Small suites and startup

With plugin autoload disabled, we alternated four runs of
`python -m pytest -q` and `pyrn run --quiet --json-out report.json` on the 12 cores.
The medians include the first run. PyRN chose the worker count automatically
and wrote a JSON report. Both commands ran without result caching.

| Cases | pytest | PyRN | PyRN worker budget by run |
| ---: | ---: | ---: | --- |
| 3 | 371 ms | 470 ms | 1, 1, 1, 1 |
| 240 | 629 ms | 783 ms | 2, 1, 1, 1 |

The three assertions shared one module. The larger sample had 24 modules
with ten tests each. Each generated test ran one short assertion.
These timings include process startup and plugin initialization.

### Development build and controls

- We built the CLI with `cargo build --release --locked -p pyrn-cli`.
  Its manifest still reported 0.7.0. We measured the
  [released binary](#released-pyrn-070) on a different VM. Use the xdist controls
  from the same run for comparisons.
- On December 16, 2026 (UTC), one dedicated Google Colab v5e1 TPU
  instance supplied 12 AMD EPYC 7B13 host cores with 24 hardware threads
  and no CPU quota. The TPU did no test computation. We pinned the
  processes to the same CPUs and ran one command at a time.
- We used the [same suite revisions](#results-by-suite) and
  [suite settings](#suite-settings) as the released benchmark, with
  CPython 3.12.15, pytest 9.1.1 or 9.2.0 and pytest-xdist 3.8.0.
  For this comparison both runners loaded the Pydantic profile that
  normalizes unstable parameter IDs and rejects collisions. The serial
  control ran pytest with the same recorder and `-n 0`.
- For each suite and worker count we ran xdist, two independent pairs
  of cold and warm PyRN runs, then xdist again. The paired PyRN runs used
  `--role verify --tier strict --cache --trace-granularity symbol`.
  Each cold run started with an empty result cache. The separate uncached
  pass used the same role and tier without `--cache`.
- One 12-worker Rich run failed its [broken pipe test](https://github.com/Textualize/rich/blob/3a109ccdffe5b2d0e30684a304fbd388e99ce57b/tests/test_console.py#L1005-L1022).
  We excluded that incomplete series and reran all six commands on a fresh
  checkout of the same revision, including both xdist controls.
- The 60 paired measurements and 10 single-pass controls agreed on
  normalized test IDs and outcomes. Each full run had **32,362 passes,
  545 skips and 38 expected failures**. PyRN also recorded nine skipped
  FastAPI modules and three skipped Pydantic modules separately.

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
