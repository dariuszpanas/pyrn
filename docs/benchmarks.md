# Benchmarks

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
