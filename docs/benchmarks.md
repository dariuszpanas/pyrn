# Benchmarks

Compare timings within each build. The two builds used different machines,
operating systems and test selections. A cold run starts with an
empty result cache. The first warm run repeats the same tests without edits.
Reuse counts individual passing cases, including parameters.

## Released pyrn 0.5.0

The [published Windows binary](https://github.com/dariuszpanas/pyrn/releases/tag/v0.5.0)
ran on a Ryzen 9 5950X with 16 workers on 16 physical cores.

| Suite | Cases | pytest-xdist | Cold | Warm | Warm cases reused |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Flask](https://github.com/pallets/flask/tree/49943b5a94413a530761350f04e896f76e8d620e) | 494 | 4.14 s | 2.29 s | 2.17 s | 0 |
| [Rich](https://github.com/Textualize/rich/tree/3a109ccdffe5b2d0e30684a304fbd388e99ce57b) | 1,007 | 6.32 s | 4.81 s | 4.60 s | 0 |
| [Pydantic](https://github.com/pydantic/pydantic/tree/37dc34b4f001191b4f3db707cc52bac95baf17f0) | 12,844 | 31.77 s | 17.16 s | 20.16 s | 0 |
| [FastAPI](https://github.com/fastapi/fastapi/tree/0124309edd2a59c8413716739e267c4f4e6e2d14) | 5,222 | 28.75 s | 26.31 s | 24.77 s | 0 |
| [django-ray](https://github.com/dariuszpanas/django-ray/tree/901c5c5e8856b29b165f1834e9774e753721280e) | 12,675 | 100.52 s | 85.18 s | 90.03 s | 0 |

## Unreleased

!!! note "Unreleased"
    [Build `b6a3fd8`](https://github.com/dariuszpanas/pyrn/tree/b6a3fd8412868795b9dd85091330d87fb01dfffe)
    ran on one Colab V5E1 instance with 12 physical CPU cores and 24 logical CPUs.
    The tests used the CPU only. [Unreleased changes](changelog.md#unreleased)

### 12 or 24 workers?

Across the three suites, 24 workers saved **6.77 seconds cold** and
**1.16 seconds warm**. Cold runs were faster on all three suites.
FastAPI took 0.70 seconds longer warm with 24 workers despite reusing
437 more cases. Django-ray’s 24-worker cold run saved no passing results,
so its first warm run executed the entire suite again.

| Suite | Measurement | 12 workers | 24 workers |
| --- | --- | ---: | ---: |
| **FastAPI** (5,222) | pytest-xdist | 28.951 s | 32.508 s |
|  | Cold | 18.796 s | 17.473 s |
|  | Warm | 17.788 s | 18.488 s |
|  | Warm cases reused | 1,017 | 1,454 |
| **Pydantic** (13,573) | pytest-xdist | 34.287 s | 41.354 s |
|  | Cold | 21.979 s | 20.305 s |
|  | Warm | 21.288 s | 19.937 s |
|  | Warm cases reused | 865 | 1,871 |
| **django-ray** (12,675) | pytest-xdist | 76.969 s | 87.456 s |
|  | Cold | 48.344 s | 44.574 s |
|  | Warm | 46.788 s | 46.276 s |
|  | Warm cases reused | 1,423 | 0 |

## How to read the results

The Linux comparison used the suite revisions linked above. It ran first
with one logical CPU per core, then with both hardware threads per core.
Each group used the same binary and environments, a fresh Pyrn result
cache and a fresh pytest-xdist reference with the same worker count.
All 31,470 case outcomes matched in both cold and warm runs at both counts.

Each figure is from one run. Commands ran one at a time. A warm run still
has to validate cached results and execute misses, so more hits do not
guarantee a shorter run.

Both builds used CPython 3.12.15, pytest 9.1.1 or 9.2.0, pytest-xdist 3.8.0
and `--role verify --tier strict --cache --trace-granularity symbol`.
FastAPI used grouped xdist scheduling and `--no-logfire`. Windows used
`--inline-snapshot=disable`. Linux used `-p no:inline_snapshot` and declared
`log.txt` as a generated output. The django-ray SQLite suite excluded
real Ray, live clusters and PostgreSQL.
