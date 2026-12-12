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

### Cache reuse after edits on 16 Linux cores

These comparisons use the [same Unreleased build](https://github.com/dariuszpanas/pyrn/tree/94062fef4cdb91b6af16b1f263424aaf198824e4)
and the public revisions in the release table above. On a Linux x86-64 host with
22 physical cores and no CPU quota, each command ran alone with a budget of
16 workers on one hardware thread from each of 16 separate cores. The runner
used `--role verify --tier strict --cache --trace-granularity symbol`. Each
cold run started with an empty cache.

**Retained cases** were cache hits both immediately before and after the edit.
A new hit on the edited run does not count as retained. Each cached family
expands to the passing cases of the original reference, including parameters.
We compared the resulting case IDs and outcomes with fresh pytest-xdist runs
on the corresponding source, including skips, expected failures and errors.

The host ran CPython 3.12.15 with pytest 9.1.1 (9.2.0 for django-ray) and
pytest-xdist 3.8.0. Pydantic used the Linux export fixture and file-level
xdist scheduling. We normalized unstable addresses and two Pydantic parameter
representations, preserving multiplicity. These timings describe individual
runs. They do not establish a speedup or qualify native Windows.

#### Pydantic alias lookup

On [Pydantic](https://github.com/dariuszpanas/pyrn/issues/308), uppercasing
successful strings in `AliasPath.search_dict_for_path` reran the cached reader
and exposed three failures. All 13,573 outcomes matched the reference.
The preceding unchanged run reused 2,058 cases. **None survived the edit.**

| Independent cache | pytest-xdist | Cold | First warm | First warm cases reused | Families |
| --- | ---: | ---: | ---: | ---: | ---: |
| First | 29.426 s | 18.177 s | 16.071 s | 1,307 | 504 |
| Second | 28.972 s | 16.315 s | 16.247 s | 1,137 | 371 |

Of [632 distinct first-warm families](https://github.com/dariuszpanas/pyrn/issues/312),
243 hit in both runs. Both first warm runs reused 15 families in
`test_datetime.py` and 101 in `test_validators.py`. The latter dropped
to zero on the next unchanged run of the first comparison.

A third fresh cache reused 1,039 cases on the first warm run and 2,156 on
the next, including the lookup reader and two version tests. Each branch
below restored the same cache to the same path and checked the file hashes
before running. The comment changed an example without changing the parsed
syntax or its locations.

| Branch | Cases reused | Cases retained | Families retained | Failures |
| --- | ---: | ---: | ---: | ---: |
| Unchanged | 2,332 | 1,750 | 645 | 0 |
| Same-width comment | 0 | 0 | 0 | 0 |
| Uppercase successful strings | 0 | 0 | 0 | 3 |

All 13,573 cold traces included `AliasPath` class initialization. Only three
recorded entry to the method, while 777 recorded a read of the alias source.
Counting calls alone would miss those source dependencies. Of the 1,750
retained unchanged cases, 1,642 belonged to files with neither a recorded
method entry nor a direct alias source read across the six Pyrn runs.
That observation still leaves class initialization to account for.

#### FastAPI decimal encoder

The [original plugin settings](https://github.com/dariuszpanas/pyrn/issues/407)
were `--no-logfire --inline-snapshot=disable`, with `log.txt` declared as a
generated output. Both original runs used a fresh grouped reference and cache.
Disabling the plugin with `-p no:inline_snapshot` changes the profile.

| Profile | pytest-xdist | Cold | First warm | Cases reused | Families reused |
| --- | ---: | ---: | ---: | ---: | ---: |
| Original A | 23.166 s | 16.078 s | 16.898 s | 1,076 | 650 |
| Original B | 23.806 s | 16.080 s | 16.858 s | 1,113 | 696 |
| Plugin excluded | 23.470 s | 17.683 s | 16.485 s | 1,119 | 747 |

Each first warm run reused as many families as its cold run saved.
Of 879 families reused in either original run, 467 hit in both.

Adding `1.0` to the fractional result of
[`decimal_encoder`](https://github.com/dariuszpanas/pyrn/issues/314) reran
the cached reader and exposed the single expected failure. All 5,222 outcomes
matched on both versions. Original A retained 29 cases in 25 families. The
plugin-excluded comparison included a second unchanged pass with 1,289 hits
and retained 30 cases in 26 families across the edit.

Both decimal comparisons retained 16 release CLI cases and 13 Python types
tutorial cases. The extra case with the plugin excluded was `test_get_db`. In that
profile, `test_warn_duplicate_operation_id` lost its previous hit and
passed on rerun. Its cold trace recorded both the eager registry builder
and `jsonable_encoder`. The 13 retained tutorial cases also recorded the
builder, but none entered `jsonable_encoder`. The operation-ID case still
needs a narrower dependency proof.

A separate edit to the patch increment in `scripts/prepare_release.py`
reran all 16 previously cached CLI cases and exposed both expected failures.
Of 1,407 hits, 472 had also hit immediately before the edit, including the
13 tutorial cases. All outcomes matched fresh grouped pytest-xdist.

The [44 runtime telemetry cases](https://github.com/dariuszpanas/pyrn/issues/322)
ran together in each sample. The times below measure the worker's entire
active interval. The last column excludes that worker.

| Profile | Phase | Worker | Scheduled units | Active | Longest other worker |
| --- | --- | --- | ---: | ---: | ---: |
| Original A | Cold | w15 | 1 | 11.019 s | 12.487 s |
| Original A | Warm | w10 | 1 | 10.640 s | 12.179 s |
| Original B | Cold | w15 | 1 | 11.018 s | 12.493 s |
| Original B | Warm | w1 | 1 | 10.548 s | 12.183 s |

In these four observations, another worker ran longer. All 44 cases
executed and passed each time. No workers restarted.

#### Flask directory inventory

Changing [Flask's JSON configuration](https://github.com/dariuszpanas/pyrn/issues/401)
reran the cached JSON reader and exposed its failure. The TOML reader
remained cached. This held for all 19 config cases and the full 494-case suite
in both comparisons with the [earlier build](https://github.com/dariuszpanas/pyrn/tree/f1c6c5ac508da16542814ccc6ed723c20e4b146b).
Every outcome matched fresh grouped pytest-xdist. The edited suite reused
38 and 36 cases on the earlier build, and 45 on both candidate runs.

| Candidate comparison | Cold | First warm | Second warm | Edited | Edited cases also cached on second warm |
| --- | ---: | ---: | ---: | ---: | ---: |
| A | 0.925 s | 1.069 s | 0.817 s | 1.070 s | 39 |
| B | 0.971 s | 1.071 s | 0.868 s | 1.067 s | 43 |

All commands had the same 16-core allocation. The full-suite cold and warm
runs above used all 16 workers. After the edit the scheduler had 15 units
and started 15 workers. The focused file needed one. A separate check
requiring 16 active workers in every full-suite phase therefore failed.

In four additional comparisons we restored the same pre-edit cache for
each pair of branches. Each unchanged branch reused 309 cases and each
edited branch reused 45. Across all four pairs, 218 families consistently
lost reuse after the edit. Running the config file alone lost only the JSON
reader, going from eight hits to seven.

#### django-ray cache seeding

The [SQLite profile with stock filelock 4.3.1](https://github.com/dariuszpanas/pyrn/issues/406)
excluded real Ray, live cluster and PostgreSQL tests. The cold and warm
runs matched all 12,675 outcomes, with zero restarts. The fresh
reference took 73.268 s, cold took 44.368 s and warm took 42.508 s.
**Both runs saved zero results.** The migration edit was skipped because
there was no cached reader to invalidate.

The audit callback check passed and the runner saved traces. All 12,675
cold cases recorded listings under `src/django_ray`. A separate startup
probe traced them to the standard Python importer during Django setup in
`pytest_configure`. In a focused comparison, the earlier build hit the
migration reader on its first warm run and missed on the second. The
candidate missed on both. This remains an open regression.

### Windows snapshot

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

### FastAPI signature reuse across runs

To check how reliably a change preserves results, start each cold/warm pair
with an empty cache and count the test families reused in **every** warm run.
Each family includes all parameters of one test function. The same total hit
count can mask a change in which tests actually ran.

In the [Trio wait comparison](https://github.com/dariuszpanas/pyrn/pull/319#benchmark),
Verify checked that background threads stayed in the same lock wait while it
read a signature during collection. The number of families cached in both
warm runs rose from **556 to 899**. Of those 899, 151 missed both times on
the baseline. Their cold traces had flagged signature reflection on both
baseline runs and cleared that warning on both runs with the change.

| Build | Warm cases by run | Warm families by run | Families in both | Warm time |
| --- | ---: | ---: | ---: | ---: |
| `4ab2ed2` | 1,436 / 2,282 | 665 / 1,200 | 556 | 26.69–27.05 s |
| Observed Trio waits | 2,287 / 2,127 | 1,213 / 1,116 | 899 | 26.55–26.98 s |

These historical Windows runs used FastAPI `0124309e`, CPython 3.12.15,
Trio 0.32.0 and strict Verify with symbol tracing. Each pair ran serially with
16 workers on 16 physical cores. All 5,222 outcomes matched fresh pytest-xdist
3.8.0 and no worker restarted. Elapsed times overlapped. Worker assignment
still affects which tests hit the cache.

A later [bound method check](https://github.com/dariuszpanas/pyrn/pull/443)
verified eight more calls during collection, bringing the total to 1,800 of
1,915. The regression changed an imported annotation and confirmed that the
readers reran while an independent result stayed cached. These checks cover
signature reads. An [encoder edit](https://github.com/dariuszpanas/pyrn/issues/314)
can still invalidate most of the suite.

### FastAPI on 12 Linux cores

On December 11, 2026, each invocation ran alone on a Linux Colab v5e1 host with one
worker pinned per physical core. Five fresh caches with the
[updated worker](https://github.com/dariuszpanas/pyrn/tree/953178c5e615a150618f0aa4cbb24f4cf7d62772)
reused **844–981 passing cases** on the first warm run. In three earlier pairs at
[`cc51ef5`](https://github.com/dariuszpanas/pyrn/tree/cc51ef513d18a7afc497a159c54cbf98529bdb0e)
the cold run required session finalization each time, leaving no results to reuse.
The earlier warm runs took 15.202–16.855 s. Reuse recovered, but elapsed time increased.

| Pair | pytest-xdist | Cold | First warm | Cases reused | Cached test families |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 26.819 s | 18.104 s | 17.753 s | 938 | 566 |
| 2 | 27.170 s | 18.207 s | 18.908 s | 981 | 632 |
| 3 | 27.170 s | 18.856 s | 18.857 s | 974 | 602 |
| 4 | 27.174 s | 18.706 s | 18.107 s | 860 | 511 |
| 5 | 27.722 s | 18.260 s | 17.808 s | 844 | 565 |

Each pair used FastAPI `0124309e`, CPython 3.12.15, pytest 9.1.1, AnyIO 4.16.0,
inline-snapshot 0.37.0 and grouped pytest-xdist 3.8.0. Both runners used
`--no-logfire --inline-snapshot=disable`. Pyrn used strict Verify with symbol
tracing and [declared `log.txt` as a generated output](configuration.md).
All 5,222 cases matched the fresh reference in each pair. No workers restarted.
One cached family can cover several parametrized cases.

Across the five warm runs, 328 families were cached in every run. All 44 cases in
`tests/test_telemetry/test_runtime.py` ran on one worker per invocation.
The first pair reused 1,566 cases on its third unchanged run. After a decimal
encoder edit the cached reader reran and failed as expected, and only 14 cases
stayed cached. [Session completion](https://github.com/dariuszpanas/pyrn/pull/432)
· [Signature variability](https://github.com/dariuszpanas/pyrn/issues/317)
· [Telemetry placement](https://github.com/dariuszpanas/pyrn/issues/322)
· [Encoder edit](https://github.com/dariuszpanas/pyrn/issues/314)

### FastAPI telemetry on a cold run

The Unreleased scheduler can start one file earlier when several tests use a
helper that launches a subprocess. In FastAPI
[`0124309e`](https://github.com/fastapi/fastapi/tree/0124309edd2a59c8413716739e267c4f4e6e2d14),
all 44 cases in `tests/test_telemetry/test_runtime.py` still ran on one worker.
That worker handled six other units on cold runs with
[`963c4d1`](https://github.com/dariuszpanas/pyrn/tree/963c4d159466f879b97007801b943e2a52243c11).
Starting the file earlier gave it a worker to itself in both cold runs below.

| Scheduler in run order | pytest-xdist | Cold | Telemetry worker active, cold | First warm | Cases reused |
| --- | ---: | ---: | ---: | ---: | ---: |
| Unreleased | 29.977 s | 17.105 s | 12.729 s | 17.957 s | 1,173 |
| `963c4d1` | 29.527 s | 18.459 s | 14.384 s | 17.903 s | 1,246 |
| `963c4d1` | 30.379 s | 18.410 s | 14.353 s | 18.105 s | 1,043 |
| Unreleased | 29.476 s | 17.105 s | 12.897 s | 17.758 s | 1,308 |

The optimized builds ran serially on one Linux Colab v5e1 host, with one worker
per physical core (12). Each row started with a fresh grouped pytest-xdist 3.8.0
reference and an empty Pyrn cache. Both runners used CPython 3.12.15, pytest 9.1.1
and `--no-logfire --inline-snapshot=disable`. Pyrn used strict Verify with symbol
tracing and declared `log.txt` as a generated output. All 5,222 outcomes matched
in every comparison. No workers restarted.

On warm runs, timing history already gave that worker only the telemetry file.
Warm reuse varied. The two Unreleased runs shared 628 cached test families and
the two baseline runs shared 602. These four runs establish no warm speedup.
In the last row a second unchanged run reused 1,217 cases. Editing the decimal
encoder then reran its cached reader and produced the same single failure as
fresh pytest-xdist. Only 14 cases stayed cached.
[Telemetry placement on 16 physical cores](https://github.com/dariuszpanas/pyrn/issues/322)
and [encoder invalidation](https://github.com/dariuszpanas/pyrn/issues/314) remain open.

### FastAPI and Typer after independent edits

In FastAPI [`0124309e`](https://github.com/fastapi/fastapi/tree/0124309edd2a59c8413716739e267c4f4e6e2d14),
all 16 release CLI cases stayed cached across an edit to the decimal encoder
in both Unreleased runs. The previously cached decimal reader reran and failed.
Changing the CLI's own patch increment from one to two reran all 16 cases
and exposed two failures, one in the patch calculation and one in the CLI file update.

| Build in run order | Edit | First warm hits | CLI hits before edit | CLI hits after edit | Total hits after edit |
| --- | --- | ---: | ---: | ---: | ---: |
| Unreleased | Decimal encoder | 1,109 | 16 | 16 | 24 |
| Unreleased | CLI helper | 1,458 | 16 | 0 | 1,307 |
| [`76cb104`](https://github.com/dariuszpanas/pyrn/tree/76cb104c4a82ed49baf37539bfc74a51d1ca721c) | Decimal encoder | 1,155 | 0 | 0 | 14 |
| Unreleased | Decimal encoder | 1,302 | 16 | 16 | 26 |

Each row started with an empty cache. The baseline needed a second unchanged
run (1,319 hits) to cache the decimal reader before the edit. CLI hits count
individual cases in the 14 families in `tests/test_prepare_release.py`.
The test's direct parameter `current_version` shares its name with a Typer
command that the test never imports. Starting the file early alone left all
16 cases uncached. [Verifying the direct parameter](https://github.com/dariuszpanas/pyrn/issues/452)
allowed the live metadata check to proceed without renaming the parameter.

These Linux debug builds ran serially on 12 physical cores with CPython
3.12.15, pytest 9.1.1 and `--no-logfire --inline-snapshot=disable`. Pyrn
used strict Verify, symbol tracing and a declared `log.txt` output. All
5,222 outcomes matched fresh grouped pytest-xdist 3.8.0 for each source
state. No workers restarted. Warm hits varied and these runs establish no
overall speedup. The [eager encoder registry and 16-core comparison](https://github.com/dariuszpanas/pyrn/issues/314)
remain open.

### Independent helper tests after an encoder edit

A second comparison used the same FastAPI checkout and plugin options.
The scheduler can start one [existing batch of helper tests](execution-engine.md)
before unrelated imports accumulate on a worker. Retained cases were cached
immediately before the edit and after it. The tutorial column covers
`tests/test_tutorial/test_python_types/`.

| Build in run order | Tutorial hits on first warm run | Tutorial hits retained | CLI hits retained | All cases retained | Total hits after edit |
| --- | ---: | ---: | ---: | ---: | ---: |
| [`5991a5e`](https://github.com/dariuszpanas/pyrn/commit/5991a5eeb3952ffac3e0930ae3a0c54569908fd1) | 13 | 13 | 16 | 29 | 30 |
| Unreleased | 0 | — | — | — | — |
| Unreleased | 13 | 13 | 16 | 30 | 30 |
| Unreleased | 13 | 13 | 16 | 30 | 30 |
| `5991a5e` | 0 | 0 | 16 | 16 | 18 |

Each row started with an empty cache. The second row required full
session finalization on the first warm run and could not establish a
cached reader. Every completed decimal edit reran the cached decimal
reader and exposed its failure. The baselines cached that reader
on the first warm run. The two completed Unreleased comparisons needed
three and two warm runs respectively. The 13 tutorial cases cover 11
test families.

From a copy of the fourth row's pre-edit cache, changing
`get_person_name` to uppercase its result exposed the expected failure
in `test_tutorial010.py`. The other twelve tutorial cases and all 16 CLI
cases stayed cached. The same helper edit on the third row's cache
triggered full session finalization and reran the suite.

These serial Linux debug runs used 12 physical cores. All 5,222 outcomes
matched fresh grouped pytest-xdist for each source state. No workers
restarted. These observations do not establish a speedup or resolve the
[eager encoder registry dependency](https://github.com/dariuszpanas/pyrn/issues/314).

### Collection order on 12 Linux cores

The [collection change](https://github.com/dariuszpanas/pyrn/pull/436) increased
the number of FastAPI test families reused in all three first warm runs from
293 to 690. Pydantic stayed at 165 families and reused fewer individual cases
on average. The extra FastAPI hits did not produce a consistent speedup.

Each row covers three independent caches. The time columns show the shortest
and longest runs. A family is a test function including all its parameter values.

| Suite | Build | Cases reused on each first warm run | Families reused in all three runs | Cold time | First warm time |
| --- | --- | ---: | ---: | ---: | ---: |
| FastAPI | Before | 763 / 841 / 854 | 293 | 17.858–20.214 s | 17.708–18.459 s |
| FastAPI | After | 1,408 / 1,460 / 1,477 | 690 | 18.409–18.758 s | 17.857–18.309 s |
| Pydantic | Before | 918 / 981 / 626 | 165 | 18.858–19.358 s | 19.057–19.456 s |
| Pydantic | After | 548 / 722 / 664 | 165 | 19.911–20.160 s | 19.460–20.111 s |

The comparison used [the previous build](https://github.com/dariuszpanas/pyrn/tree/0b658dbadd4368b8c55b0c1018be39c7d0e574c2)
and [the combined changes](https://github.com/dariuszpanas/pyrn/tree/e4e10c229184da7ecc41fb5d924ce617c6e1dd56)
on one Colab v5e1 host. Each invocation ran alone with 12 workers on 12 physical
cores. We used strict Verify with symbol tracing, the FastAPI settings above and
Pydantic `37dc34b4` with the Linux profile below. Every cold and warm run matched
its fresh pytest-xdist reference across all 5,222 FastAPI or 13,573 Pydantic cases.
No workers restarted. The 44 FastAPI telemetry cases stayed on one worker in
each run.

After one more unchanged run in the second pair for each suite, we edited a
dependency of a cached test. The FastAPI decimal conversion edit exposed one
failure and left 14 cases cached. The Pydantic alias lookup edit exposed three
failures and left zero cases cached. Both edits matched fresh pytest-xdist runs.
[Encoder dependencies](https://github.com/dariuszpanas/pyrn/issues/314)
· [Alias dependencies](https://github.com/dariuszpanas/pyrn/issues/308)

### Dependency edits on 12 Linux cores

An earlier run at [`cc51ef5`](https://github.com/dariuszpanas/pyrn/tree/cc51ef513d18a7afc497a159c54cbf98529bdb0e)
used the same host and strict Verify settings. It excluded inline-snapshot with
`-p no:inline_snapshot` for FastAPI. Each edit was confined to a disposable checkout.
All 31,964 Linux cases across these four suites matched fresh pytest-xdist results before
and after editing, including the seven expected failures. No workers restarted.

| Suite | Cases | First warm cases reused | Edit | Cases reused after edit | Expected failures |
| --- | ---: | ---: | --- | ---: | ---: |
| [Flask](https://github.com/dariuszpanas/pyrn/issues/401) | 494 | 192 | Context template separator | 60 | 1 |
| [FastAPI](https://github.com/dariuszpanas/pyrn/issues/314) | 5,222 | 890 | Decimal conversion | 14 | 1 |
| [Pydantic](https://github.com/dariuszpanas/pyrn/issues/308) | 13,573 | 771 | Alias path lookup | 0 | 3 |
| [django-ray](https://github.com/dariuszpanas/pyrn/issues/406) | 12,675 | 1,790 | Migration ID in the wheel check | 1,709 | 2 |

Flask, FastAPI and Pydantic ran once more unchanged before the edit. Counts after
the edit include results saved by those runs. Pydantic still lost every hit after
the alias edit. The django-ray run used stock filelock 4.3.1 and the SQLite profile
described below. The Windows and Linux test inventories differ.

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
