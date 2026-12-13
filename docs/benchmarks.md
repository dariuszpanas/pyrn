# Benchmarks

## Released PyRN 0.6.0

The [Windows x64 release](https://github.com/dariuszpanas/pyrn/releases/tag/v0.6.0)
ran five public suites on a Ryzen 9 5950X. With 16 workers, each physical core
contributed one hardware thread. With 32 workers, both threads were available.

Across all 32,242 cases, **PyRN with 16 workers finished about 2.5 seconds
sooner cold and 19.3 seconds sooner warm**. The best count varied by suite.
For example, django-ray finished 10.19 seconds sooner cold at 32 workers
and 6.19 seconds sooner warm at 16.

A cold run starts with an empty PyRN result cache. The warm run repeats the
same tests without edits. Reuse counts passing cases, including individual
parameters. The suite links point to the tested revisions.

| Suite | Workers | pytest-xdist | PyRN cold | PyRN warm | Cases reused |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Flask](https://github.com/pallets/flask/tree/49943b5a94413a530761350f04e896f76e8d620e) (494) | 16 | 4.14 s | 2.99 s | 2.63 s | 192 |
| | 32 | 7.07 s | 4.10 s | 3.59 s | 185 |
| [Rich](https://github.com/Textualize/rich/tree/3a109ccdffe5b2d0e30684a304fbd388e99ce57b) (1,007) | 16 | 6.48 s | 4.89 s | 2.84 s | 640 |
| | 32 | 9.85 s | 6.10 s | 4.11 s | 772 |
| [Pydantic](https://github.com/pydantic/pydantic/tree/37dc34b4f001191b4f3db707cc52bac95baf17f0) (12,844) | 16 | 27.95 s | 16.96 s | 16.72 s | 1,188 |
| | 32 | 42.59 s | 20.33 s | 21.50 s | 1,906 |
| [FastAPI](https://github.com/fastapi/fastapi/tree/0124309edd2a59c8413716739e267c4f4e6e2d14) (5,222) | 16 | 29.14 s | 28.40 s | 29.30 s | 16 |
| | 32 | 41.15 s | 35.46 s | 35.40 s | 25 |
| [django-ray](https://github.com/dariuszpanas/django-ray/tree/901c5c5e8856b29b165f1834e9774e753721280e) (12,675) | 16 | 88.88 s | 80.02 s | 69.18 s | 0 |
| | 32 | 114.20 s | 69.82 s | 75.37 s | 0 |
| **All suites** (32,242) | **16** | 156.60 s | 133.27 s | 120.68 s | 2,036 |
| | **32** | 214.87 s | 135.81 s | 139.96 s | 2,888 |

More cache hits can still mean a longer run. At 32 workers, Pydantic reused
1,906 cases but took 1.17 seconds longer warm than cold. PyRN still checks
dependencies and executes cache misses. On django-ray, both warm runs executed
the full selection.

### How we measured

- We timed one command at a time with explicit worker counts. Each suite timing
  comes from one run. Totals use the unrounded times. PyRN matched all
  pytest-xdist outcomes at each worker count with zero worker restarts.
- We used CPython 3.12.15, pytest 9.1.1 or 9.2.0, and pytest-xdist 3.8.0.
  PyRN used `--role verify --tier strict --cache --trace-granularity symbol`.
- FastAPI used grouped xdist scheduling, `--no-logfire` and
  `--inline-snapshot=disable`. We let Windows release loopback connections
  before each FastAPI run and excluded that wait from the timings.
- Both runners used the same test isolation adjustments. Rich copied
  `box.ASCII` for a table test. Pydantic restored `sys.modules` entries
  after checking exports. The django-ray SQLite suite excluded real Ray,
  live clusters and PostgreSQL.
