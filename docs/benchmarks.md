# Benchmarks

Compare Pyrn with pytest-xdist **within each table**. The machines, operating
systems and test selections differ between builds. A cold run starts with an
empty result cache. The first warm run repeats the same tests without edits.
Reuse counts individual passing cases, including parameters.

## Released pyrn 0.5.0

The [published Windows binary](https://github.com/dariuszpanas/pyrn/releases/tag/v0.5.0)
ran on a Ryzen 9 5950X with 16 physical cores.

| Suite | Cases | pytest-xdist | Cold | Warm | Warm cases reused |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Flask](https://github.com/pallets/flask/tree/49943b5a94413a530761350f04e896f76e8d620e) | 494 | 4.14 s | 2.29 s | 2.17 s | 0 |
| [Rich](https://github.com/Textualize/rich/tree/3a109ccdffe5b2d0e30684a304fbd388e99ce57b) | 1,007 | 6.32 s | 4.81 s | 4.60 s | 0 |
| [Pydantic](https://github.com/pydantic/pydantic/tree/37dc34b4f001191b4f3db707cc52bac95baf17f0) | 12,844 | 31.77 s | 17.16 s | 20.16 s | 0 |
| [FastAPI](https://github.com/fastapi/fastapi/tree/0124309edd2a59c8413716739e267c4f4e6e2d14) | 5,222 | 28.75 s | 26.31 s | 24.77 s | 0 |
| [django-ray](https://github.com/dariuszpanas/django-ray/tree/901c5c5e8856b29b165f1834e9774e753721280e) | 12,675 | 100.52 s | 85.18 s | 90.03 s | 0 |

## Unreleased

!!! note "Unreleased"
    [Build `94062fe`](https://github.com/dariuszpanas/pyrn/tree/94062fef4cdb91b6af16b1f263424aaf198824e4)
    ran on 16 physical Linux cores. This run covered four suites at the revisions
    linked above. Rich was outside its scope. [Unreleased changes](changelog.md#unreleased)

| Suite | Cases | pytest-xdist | Cold | Warm | Warm cases reused |
| --- | ---: | ---: | ---: | ---: | ---: |
| Flask | 494 | 2.719 s | 0.925 s | 1.069 s | 190 |
| Pydantic | 13,573 | 29.426 s | 18.177 s | 16.071 s | 1,307 |
| FastAPI | 5,222 | 23.166 s | 16.078 s | 16.898 s | 1,076 |
| django-ray | 12,675 | 73.268 s | 44.368 s | 42.508 s | 0 |

### Cache reuse after edits on 16 Linux cores

Changing FastAPI’s decimal encoder preserved 29 cached cases. Changing
Pydantic’s alias lookup preserved none. Both edits reran the affected tests
and exposed the same failures as pytest-xdist. Django-ray saved no results,
so there was no cached result to check after an edit.

## How to read the results

Each row shows a single cold and first warm pair. Commands ran one at a time
with a budget of 16 workers and one hardware thread per core. Pyrn used
`--role verify --tier strict --cache --trace-granularity symbol`.
Cold and warm outcomes matched pytest-xdist.

Both builds used CPython 3.12.15, pytest 9.1.1 or 9.2.0 and pytest-xdist 3.8.0.
FastAPI used `--no-logfire --inline-snapshot=disable` with grouped xdist
scheduling. The Linux run declared `log.txt` as a generated output. The
django-ray SQLite suite excluded real Ray, live clusters and PostgreSQL.
