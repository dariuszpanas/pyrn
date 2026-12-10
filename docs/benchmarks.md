# Benchmarks

The initial django-ray comparisons and the first five-suite Verify CAS comparison use the 0.5.0
candidate with the stock pytest temporary-path cleanup fix.
[Initial benchmark revision](https://github.com/dariuszpanas/pyrn/tree/5bde96cb8322a9782ce614019f879a2ef6b7098b)
· [Temporary-path cleanup change](https://github.com/dariuszpanas/pyrn/pull/238)

The local OSS comparison adds checkout-local cache reuse and resolved annotation tracking.
Separate hosted comparisons measure each change on a pinned workload with the same machine
and Python environment.
[Checkout-local cache fix](https://github.com/dariuszpanas/pyrn/pull/240)
· [Resolved annotation tracking](https://github.com/dariuszpanas/pyrn/pull/241)

The workstation comparisons use WSL 2 and native Windows. Hosted runs use Ubuntu 24.04.
The native Windows comparison covers all five suites with 16 physical cores.
[Unreleased native Windows comparison](#verify-cas-on-native-windows)

## django-ray on 16 physical cores

The workstation runs use an AMD Ryzen 9 5950X, with affinity set to one hardware thread per
physical core. The comparison uses django-ray revision `d0719b0`, pytest 9.2.0, pytest-xdist
3.8.0, and kubectl 1.35.8 for the tooling tests. The selection is the project's
`make test-xdist` lane, `not real_ray and not live_cluster and not postgresql`, including
tooling. [django-ray source and test commands](https://github.com/dariuszpanas/django-ray/blob/d0719b0cab789a55228b72446e08e5cab5fe0509/Makefile)

The django-ray qualification target requires Linux. The combined pyrn wheel also passed an
installed-wheel cache invalidation check from native Windows PowerShell.
[django-ray's Linux check](https://github.com/dariuszpanas/django-ray/blob/d0719b0cab789a55228b72446e08e5cab5fe0509/scripts/require_linux.py)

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

A later attempt with the combined candidate encountered test failures and subprocess timeouts.
The table uses the matched measurements above.

The original published table used an anonymized 12,001-case Django and Ray suite on a
16-physical-core workstation. Its exact source revisions are unknown. A fresh comparison on
the historical public django-ray revision `76ec3213` covered 13,234 cases using the same worker
and marker settings. The candidate's cold runs took 42.779 s and 41.915 s. The two pytest-xdist
runs took 66.228 s and 64.615 s with identical outcomes. The 0.1.0 source from the original docs
commit selected a different set of cases and hit local-Ray ownership errors on this checkout,
so its runs are ineligible for the performance comparison.
[Historical benchmark report](https://github.com/dariuszpanas/pyrn/blob/af93ffba5830e0c4aef6b81927b20462fe849aa7/docs/benchmarks.md)
· [Historical public workload source](https://github.com/dariuszpanas/django-ray/tree/76ec3213fdc8811d998fe964b1e18f2d1a453ad8)

### django-ray published wheel and source build

!!! note "Unreleased source comparison"
    The PyPI row uses the published 0.5.0 wheel. The source row uses unreleased `main` at
    [revision `521a49b`](https://github.com/dariuszpanas/pyrn/tree/521a49bf1b541706c741dc043870589f3c95ea9b).

A separate WSL 2 comparison used the same 12,673-case default lane at django-ray `d0719b0`,
including tooling. It used CPython 3.12.16, pytest 9.2.0, pytest-xdist 3.8.0, and kubectl 1.35.8.
Each invocation ran alone with 16 active workers and one hardware thread per physical core.
All runs matched all case IDs and outcomes, with 12,624 passes and 49 skips. The benchmark
processes used `RAY_AUTH_MODE=disabled` so the mocked Ray client pool was independent of
the workstation's Ray credentials. [Lane selection](https://github.com/dariuszpanas/django-ray/blob/d0719b0cab789a55228b72446e08e5cab5fe0509/Makefile#L140-L143)

Both pyrn builds used Verify strict mode with result caching and symbol tracing. Each cold run
started with a fresh state directory. The corresponding warm run kept that directory. Times
include collection and receipt writing.

| Runner | Cold elapsed | Warm elapsed | Warm result hits |
| --- | ---: | ---: | ---: |
| pytest-xdist `-n 16` | 78.841 s | | |
| Published pyrn 0.5.0 wheel (musl target) | 75.685 s | 74.364 s | 0 |
| Unreleased source build at `521a49b` (GNU target) | 45.141 s | 43.292 s | 0 |

The suite required session finalization for both pyrn builds. The wheel spent 13.926 s cold
and 14.282 s warm in dependency parsing. The source build spent 0.201 s and 0.206 s in that
phase. The comparison varies both revision and build target. [Linux wheel investigation](https://github.com/dariuszpanas/pyrn/issues/260)

### django-ray with the x86-64 musl allocator fix

!!! note "Unreleased"
    The allocator fix is for the next release. Both wheels were built from the same `main` revision,
    `4bc2438`, with mimalloc added to one build. [Unreleased changes](changelog.md#unreleased)

On the same 16 physical cores, both installed wheels produced the same impact plan for a change to
`src/django_ray/runner/ray_job.py`. The median of two serial runs per build went from 19.90 s to
0.80 s. The builds ran in opposite order for the two pairs. [Linux wheel investigation](https://github.com/dariuszpanas/pyrn/issues/260)

The full default lane ran serially under the same WSL 2 and pytest settings described above.
Each run used all 16 workers and matched the 12,673 case outcomes from pytest-xdist. Both
builds used Verify strict mode with result caching and symbol tracing.

| x86-64 musl wheel | Cold elapsed | Warm elapsed | Warm result hits |
| --- | ---: | ---: | ---: |
| Baseline | 74.179 s | 71.820 s | 0 |
| With mimalloc | 43.986 s | 43.829 s | 0 |

The suite required session finalization with either wheel.

### django-ray cache key preparation

!!! note "Unreleased"
    The two installed x86-64 musl wheels use the source tree at `35b3f30`, with the cache key
    optimization applied to one wheel. [Unreleased changes](changelog.md#unreleased)

The full default lane at django-ray `d0719b0` used the same WSL 2 environment and Verify strict
configuration. Two cold/warm pairs per wheel ran serially, alternating which wheel went first.
Each invocation used 16 active workers with one hardware thread per core. All 12,673 case IDs
and outcomes matched pytest-xdist, with 12,624 passes, 49 skips, and zero worker restarts.

| Installed wheel | Median cold elapsed | Median warm elapsed | Median cold CAS lookup | Median warm CAS lookup |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 44.87 s | 42.66 s | 3.13 s | 2.48 s |
| Skip unused keys | 42.18 s | 41.04 s | 0.41 s | 0.38 s |

The CAS lookup measurement includes key preparation. Both wheels required session finalization
and reused zero test results. [Issue #265](https://github.com/dariuszpanas/pyrn/issues/265)

### Verified method scopes in Flask and django-ray

!!! note "Unreleased"
    Both builds use unreleased `main` at
    [`3e8f3e4`](https://github.com/dariuszpanas/pyrn/tree/3e8f3e496b8723f066353c2354fbd6c20701384e).
    The candidate also attributes escaped reflective lookups and filesystem objects to the
    methods that ran. [Unreleased changes](changelog.md#unreleased)

The x86-64 musl builds ran serially in WSL 2 with 16 active workers on 16 physical cores,
using Verify strict mode with result caching and symbol tracing. Each cold run used fresh
state. The Flask rows report the median of two cold/warm pairs per build in opposite build
order. The django-ray rows report one pair per build in the full default lane at `d0719b0`.

| Suite | Build | Cold elapsed | Warm elapsed | Warm family hits | Passing cases reused |
| --- | --- | ---: | ---: | ---: | ---: |
| Flask `49943b5a` | Baseline | 1.200 s | 1.152 s | 17 | 28 |
| Flask `49943b5a` | Method scopes | 1.026 s | 1.078 s | 17 | 28 |
| django-ray `d0719b0` | Baseline | 39.959 s | 39.396 s | 0 | 0 |
| django-ray `d0719b0` | Method scopes | 40.215 s | 39.766 s | 0 | 0 |

All 494 Flask case IDs and all 12,673 django-ray case IDs matched pytest-xdist outcomes, with
zero worker restarts. Both django-ray builds required session finalization. A separate
diagnostic run isolated that guard and still found zero warm hits.
[Method-scope investigation](https://github.com/dariuszpanas/pyrn/issues/267)
· [Flagship cache reuse tracking](https://github.com/dariuszpanas/pyrn/issues/219)

### Django-ray reflective re-exports

!!! note "Unreleased"
    The candidate adds verification for passive re-exports of reflective helpers.
    [Unreleased changes](changelog.md#unreleased)
    · [Re-export investigation](https://github.com/dariuszpanas/pyrn/issues/282)

The x86-64 musl builds ran unmodified django-ray at `d0719b0` in WSL 2 with CPython 3.12.16
and pytest 9.2.0. The full default lane used `-m 'not real_ray and not live_cluster and not
postgresql'` and Verify strict caching with symbol tracing. Two cold/warm pairs per build
ran serially in opposite build order. All eight invocations used 16 active workers with one
hardware thread per physical core and matched 12,673 outcomes (12,624 passes and 49 skips),
with zero worker restarts.

| Build | Median cold elapsed | Median warm elapsed | Warm passing cases reused |
| --- | ---: | ---: | ---: |
| Baseline production code at `2d14175` | 40.71 s | 39.29 s | 0 |
| Verified re-exports | 41.57 s | 39.38 s | 0 |

The candidate's warm traces verified both admin aliases for all 12,673 cases. Session
finalization remained required in both builds. The cold samples ranged from 40.60 to 40.83 s
for the baseline and from 40.88 to 42.25 s for the candidate.

Both new pytest-xdist attempts failed the working-directory fingerprint test. Outcome parity
uses the previous clean pytest-xdist inventory at the same revision and worker count.
[Previous workstation comparison](#unreleased-workstation-comparison)
· [Django-ray fingerprint issue](https://github.com/dariuszpanas/django-ray/issues/875)

### Django-ray boot-time dataclass field reads

!!! note "Unreleased"
    The candidate verifies integer field reads in a boot-time dataclass validator.
    [Unreleased changes](changelog.md#unreleased)
    · [Field-read investigation](https://github.com/dariuszpanas/pyrn/issues/279)

The unmodified django-ray `d0719b0` default lane ran in WSL 2 under CPython 3.12.16 and
pytest 9.2.0. Each build and profile ran one empty-cache and warm pair serially using Verify
strict caching and symbol tracing. All eight invocations used 16 active workers on 16 physical
cores and matched 12,624 passes and 49 skips, with no worker restarts. Outcome parity uses the
same clean pytest-xdist inventory as the reflective re-export measurement.
[Django-ray fingerprint issue](https://github.com/dariuszpanas/django-ray/issues/875)

| Profile | Build | Cold elapsed | Warm elapsed | Warm passing cases reused |
| --- | --- | ---: | ---: | ---: |
| Standard | Baseline `c0787fe` | 42.16 s | 39.14 s | 0 |
| Standard | Verified field reads | 40.98 s | 39.50 s | 0 |
| Local completion control | Baseline `c0787fe` | 48.63 s | 56.02 s | 0 |
| Local completion control | Verified field reads | 48.44 s | 55.63 s | 2,991 |

The standard profile at `d0719b0` required session finalization. Both local control binaries classify
the two django-ray completion hooks as benign for this pinned profile and still execute them.
The candidate reused 1,238 passing test families in the control. Its warm control took 0.39 s
less than the baseline control in this single pair.
[Session completion follow-up](https://github.com/dariuszpanas/pyrn/issues/284)

The candidate's warm control spent 5.39 s loading traces and 11.05 s in the CAS store phase.
Its two trace snapshots totaled 109.5 MB. [Warm trace cost](https://github.com/dariuszpanas/pyrn/issues/285)

### Django-ray parallel trace indexing

!!! note "Unreleased diagnostic comparison"
    Both builds use the local completion control from the field-read comparison and record
    trace phase timings. [Unreleased changes](changelog.md#unreleased)
    · [Warm trace cost](https://github.com/dariuszpanas/pyrn/issues/285)

The unchanged django-ray `d0719b0` default lane ran one cold/warm pair per build, serially
in WSL 2 with CPython 3.12.16, pytest 9.2.0, and one hardware thread per physical core.
All four runs used 16 active workers, matched 12,624 passes and 49 skips, and had zero
worker restarts.

| Build | Cold elapsed | Warm elapsed | Warm passing cases reused |
| --- | ---: | ---: | ---: |
| Baseline `f65e366` | 49.84 s | 55.19 s | 2,525 |
| Parallel trace indexing | 43.44 s | 45.70 s | 2,759 |

| Warm index phase | Baseline | Parallel |
| --- | ---: | ---: |
| Build the lookup index | 5.342 s | 0.716 s |
| Rebuild the index after test execution | 5.307 s | 0.735 s |

The two index phases took 9.20 s less in the parallel build. The standard django-ray lane
at `d0719b0` required session completion. [Session completion follow-up](https://github.com/dariuszpanas/pyrn/issues/284)

### Django-ray conditional completion and shared traces

!!! note "Unreleased comparison"
    The two pyrn builds use unreleased source. The workload includes the merged
    django-ray test-harness change that registers finish hooks only for active lanes.
    [Unreleased changes](changelog.md#unreleased)
    · [Django-ray hook change](https://github.com/dariuszpanas/django-ray/pull/877)

The default django-ray lane used the tree of `5d25a05` with CPython 3.12.16, pytest 9.2.0,
and pytest-xdist 3.8.0 in WSL 2. One pytest-xdist reference and two cold/warm pairs per
pyrn build ran serially with 16 workers on 16 physical cores. Build order was reversed
for the second pair. All nine runs matched 12,624 passes and 49 skips. Each pyrn run used
16 active workers with zero restarts. The pytest-xdist reference took 78.18 s.

| Build | Median cold | Median warm | Median warm cache store | Warm passing cases reused |
| --- | ---: | ---: | ---: | ---: |
| Baseline `9e79aa1` | 44.94 s | 45.19 s | 5.68 s | 2,569–2,696 |
| Parallel shared trace merge | 44.12 s | 46.99 s | 4.70 s | 2,897–2,922 |

The warm cache store took less time in both candidate pairs. Warm elapsed times were
44.80–45.59 s for the baseline and 44.64–49.35 s for the candidate. Both builds reused
results with the default django-ray hooks after conditional registration.
[Shared trace merge](https://github.com/dariuszpanas/pyrn/issues/288)

Three replays per build used the same 12,673 prior records and 9,977 incoming records
on 16 physical cores. The Linux replay used the shipped CLI allocator. All replays
produced identical records.

| Replay environment | Baseline expansion and merge | Parallel expansion and merge |
| --- | ---: | ---: |
| WSL 2 with the Linux CLI allocator | 1.509 s | 0.192 s |
| Native Windows | 1.976 s | 0.395 s |

## Other OSS suites on 16 physical cores

Each invocation ran on its own on the same workstation with one hardware thread per physical core.
The comparisons use pytest-xdist 3.8.0 and the combined 0.5.0 candidate. Rich used pytest 9.2.0.
FastAPI, Flask, and Pydantic used pytest 9.1.1. Both runners used 16 workers
on the three suites in the table and matched every case ID and outcome. The Rich comparison uses
checkout-relative paths because pytest selected the `tests` directory as its root. The pyrn
commands used `--role verify --tier strict` and a fresh state directory for each cold sample,
with result caching and symbol tracing disabled. Times include collection and receipt writing.
The runners ran in opposite order for the two pairs.

| Suite | Workload revision | Cases | pytest-xdist samples | pyrn cold samples | Median xdist / pyrn |
| --- | --- | ---: | ---: | ---: | ---: |
| FastAPI | `0124309e` | 5,281 | 27.311 s, 27.967 s | 16.284 s, 16.450 s | 27.639 s / 16.367 s |
| Rich | `3a109ccd` | 981 | 5.106 s, 4.896 s | 2.842 s, 2.683 s | 5.001 s / 2.763 s |
| Flask | `49943b5a` | 494 | 2.274 s, 2.436 s | 0.977 s, 0.870 s | 2.355 s / 0.924 s |

The four-worker FastAPI comparison used four physical cores from the same affinity set and matched
the 5,281 case outcomes. Xdist took 33.962 s and 33.387 s, with a median of 33.675 s.
Pyrn took 28.235 s and 28.164 s, with a median of 28.200 s. The candidate used 16.3% less wall
time at four workers and 40.8% less at 16. Each xdist worker collected all 5,281 cases, for
21,124 collected IDs at four workers and 84,496 at 16.

| Suite | Verify CAS cold | Verify CAS warm | Warm family hits | Passing cases reused |
| --- | ---: | ---: | ---: | ---: |
| FastAPI | 19.334 s | 16.059 s | 0 | 0 |
| Rich | 3.327 s | 1.373 s | 637 | 911 |
| Flask | 1.226 s | 0.880 s | 0 | 0 |

Each pair requested 16 workers and matched the plain run's outcomes, including the cached
passes. Rich used 15 workers on the warm run after removing cached work. FastAPI required
session finalization and Flask reported dynamic plugin registration. FastAPI's first warm run
hit a teardown race between tests that share a static directory. The table uses the successful
cold and warm repeat.

On the Pydantic checkout at `37dc34b4`, pytest-xdist stopped before execution because its workers
reported different IDs for parameters whose representations included process-local addresses.
Pyrn completed all 13,573 cases with the requested worker budget of 16, but its scheduler grouped
244 files into one unit because of potential package-scoped fixture dependencies. The one active
worker took 61.919 s and 52.545 s with caching disabled. The standard Verify CAS cold and warm
runs took 76.382 s and 71.032 s, with zero warm cache hits.
[Pydantic workload](https://github.com/pydantic/pydantic/tree/37dc34b4f001191b4f3db707cc52bac95baf17f0)

A controlled Pydantic repeat normalized process-specific display IDs and disabled
`inline_snapshot` for both runners. Xdist used 16 workers and took 16.262 s and 15.739 s.
Pyrn still used one worker and took 62.677 s and 50.714 s. All 13,573 case outcomes matched
after accounting for one ID containing a runner-specific import path. The pytest fixture
inventory showed one package-scoped definition, `package_mocker`, with no collected tests
requesting it.

The WSL 2 scheduler grouped all 244 files when either `devtools` or `pytest-memray` remained
enabled. Discovery treated their setup and imports as potential package fixture registration.
Disabling both plugins restored 125 scheduling units and 16 workers. The timing comparison kept
the earlier display-ID and `inline_snapshot` controls. Both runners used the same Rust-backed
`pydantic-core` 2.50.0 extension and matched the 13,573 case outcomes in each profile.

| WSL 2 Pydantic control | pytest-xdist workers | pytest-xdist median | pyrn workers | pyrn median |
| --- | ---: | ---: | ---: | ---: |
| `devtools` and `pytest-memray` enabled | 16 | 16.001 s | 1 | 56.696 s |
| Both plugins disabled for diagnosis | 16 | 15.779 s | 16 | 17.165 s |

### Pydantic fixture scheduling on native Windows

On the same workstation, a native Windows comparison used pyrn at `d3b0d3a` and Pydantic at
`37dc34b4` with CPython 3.12.15, pytest 9.1.1, and `pydantic-core` 2.50.0. Pydantic's test
dependencies omit `pytest-memray` on Windows. The four serial invocations requested 16 workers
and used one hardware thread per physical core. Result caching and symbol tracing were disabled.
Both profiles matched all 12,844 case outcomes after accounting for process-local addresses and
two display IDs that included the worker's import path or serializer field order.

| Native Windows Pydantic profile | Active workers | Cold wall samples | Median |
| --- | ---: | ---: | ---: |
| Standard plugins | 1 | 64.649 s, 46.695 s | 55.672 s |
| `-p no:devtools` diagnostic | 16 | 10.742 s, 9.348 s | 10.045 s |

The diagnostic changed only the active `devtools` plugin. The standard profile grouped all
244 files into one unit, and the diagnostic scheduled 125 units.

#### Devtools enabled with Verify CAS

!!! note "Unreleased"
    Both builds in this comparison come from `main` after the 0.5.0 release.
    [Unreleased changes](changelog.md#unreleased)

Two cold and warm pairs per build ran serially on a Ryzen 9 5950X under native Windows.
Each invocation requested `-w 16`, with process affinity limited to one hardware thread per
physical core. Every pair started with a fresh state directory, and the warm run reused that
directory. Both binaries were built in release mode and ran with
`--role verify --tier strict --cache --trace-granularity symbol`, Devtools 0.12.2, and
Executing 2.2.0.
[Baseline source](https://github.com/dariuszpanas/pyrn/tree/e304f54de4cabf93a92bd5899ce58c798c072ca9)

Stock pytest reproduced an import-order failure when Pydantic's export test left entries in
`sys.modules`. Both builds ran the same Pydantic checkout with `test_public_internal` using
`monkeypatch.setitem(sys.modules, module_name, module)` so pytest restored those entries at
teardown. All 12,844 case outcomes matched across the runs.
[Original export test](https://github.com/pydantic/pydantic/blob/37dc34b4f001191b4f3db707cc52bac95baf17f0/tests/test_exports.py#L32-L47)

| Build | Active workers | Cold median | Warm median |
| --- | ---: | ---: | ---: |
| Main at `e304f54` | 1 | 81.438 s | 80.873 s |
| Main with the Devtools scheduling fix | 16 | 15.812 s | 14.483 s |

The baseline grouped all 244 files into one scheduling unit. The audited summary let the
scheduler distribute them across all 16 workers. Both builds recorded zero warm result-cache
hits because the suite required session finalization.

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

### Warm reuse on qualified suite profiles

!!! note "Unreleased measurements"
    Flask, Rich, and FastAPI use the native signature lookup build. The Pydantic
    row uses the later verified metaclass type evaluator. The django-ray row comes
    from a separate WSL 2 comparison using the shared trace merge build.
    [Unreleased changes](changelog.md#unreleased)

Each cold/warm pair ran serially with 16 active workers on 16 physical cores
and matched the recorded case IDs and outcomes with zero worker restarts.
Reused cases count passing parametrized cases individually. Each workload link
gives its revision, selection, and plugin or fixture settings.

| Suite profile | Host | Cases matched | pyrn cold | pyrn warm | Warm passing cases reused |
| --- | --- | ---: | ---: | ---: | ---: |
| [Flask](#flask-with-prefix-scoped-result-reuse) | Windows | 494 | 2.43 s | 2.08 s | 207 |
| [Rich](#rich-with-guarded-checkout-paths-on-native-windows) | Windows | 1,007 | 4.30–4.37 s | 2.30–3.92 s | 672–775 |
| [Pydantic](#pydantic-with-verified-metaclass-type-evaluation-on-native-windows) | Windows | 12,844 | 15.02 s | 14.67 s | 1,350–1,737 |
| [FastAPI](#fastapi-with-verified-annotation-lookups-on-native-windows) | Windows | 5,222 | 30.73 s | 29.46 s | 1,888–2,028 |
| [django-ray](#django-ray-conditional-completion-and-shared-traces) | WSL 2 | 12,673 | 44.12 s | 46.99 s | 2,897–2,922 |

Flask matched its prior native Windows inventory. Rich, Pydantic, FastAPI,
and django-ray matched the respective pytest-xdist outcome references.
The FastAPI, Pydantic, and django-ray times are medians from two cold/warm pairs per build.
Rich's two order-reversed comparisons took 2.30 s warm on main and 2.30–2.37 s with
the updated build. The displayed range also includes the first 3.92 s warm check.
[Cache tier guarantees](caching.md#what-a-cache-hit-verifies)

### Cache reuse after dependency edits

!!! note "Unreleased measurements"
    These native Windows checks used pyrn at `5affdda`.
    [Benchmark source revision](https://github.com/dariuszpanas/pyrn/tree/5affdda7c633775f1fe41f628bddaa5e312f38de)
    · [Unreleased changes](changelog.md#unreleased)

Each edit and its unchanged control started from the same warmed Verify CAS cache in the same
checkout. The runs used strict caching and symbol tracing, requested 16 workers, and pinned both
runners to one hardware thread per physical core. A cached family counts a passing test and all
of its parameterized cases together. The Rich profile used the fixture-local table adjustment.
[Workstation comparison](#unreleased-workstation-comparison)

| Suite and input change | Cases matched to pytest-xdist | Unchanged cached families | After-edit cached families |
| --- | ---: | ---: | ---: |
| Flask `49943b5` · Change the separator in `tests/templates/context_template.html` | 494 | 176 | 28 |
| Rich `3a109cc` · Change the `blend_rgb` default from `0.5` to `0.0` | 1,007 | 616 | 0 |
| Rich `3a109cc` · Set `COLUMNS=8` | 1,007 | 604 | 383 |

The affected tests passed from cache in the unchanged controls. The corresponding changes made
`test_context_processing`, `test_blend_rgb`, and `test_markup_switch` rerun and fail as expected.
All outcomes matched fresh pytest-xdist 3.8.0 runs, with zero pyrn worker restarts.

A recorded directory listing contributed to the broader Flask reruns. Rich's conservative
source closure invalidated every warm hit after the edit to `rich/color.py`. In the environment
probe, `test_blend_rgb` stayed cached. [Mutation evidence](https://github.com/dariuszpanas/pyrn/issues/219)
· [Rich source-edit investigation](https://github.com/dariuszpanas/pyrn/issues/305)

#### Rich source edits with verified initializer traces

!!! note "Unreleased measurements"
    The scoped build uses symbol traces to distinguish the package initializer's import-time
    dependencies from lazy imports inside functions that did not run.
    [Unreleased changes](changelog.md#unreleased) · [Issue #305](https://github.com/dariuszpanas/pyrn/issues/305)

The same Rich checkout ran two order-reversed comparisons on native Windows and 16 physical
cores. Each sample used 16 active workers with zero restarts. Each unchanged and edited control
started from the same warmed cache for that build. The sole edit changed `blend_rgb`'s default
`cross_fade` from `0.5` to `0.0`. Each control matched all 1,007 outcomes against pytest-xdist 3.8.0.
[Main runtime revision](https://github.com/dariuszpanas/pyrn/tree/5affdda7c633775f1fe41f628bddaa5e312f38de)
· [Pinned Rich source](https://github.com/Textualize/rich/blob/3a109ccdffe5b2d0e30684a304fbd388e99ce57b/rich/color.py#L580-L601)

| Build | Cold | First warm | Cached families, unchanged | Cached families, edited | After edit |
| --- | ---: | ---: | ---: | ---: | ---: |
| Main | 4.27–4.56 s | 2.22–3.95 s | 610–622 | 0 | 4.05–4.06 s |
| Verified initializer scope | 4.27 s | 2.19–2.21 s | 608–621 | 36 | 4.01 s |

Times are runner wall times. The scoped build kept `test_color_triplet.py::test_hex` cached
in both edited controls. In every edited run, `test_color.py::test_blend_rgb` reran and failed
as expected. [Initializer cache requirements](caching.md#reflective-namespaces-and-generic-declarations)

### Unreleased workstation comparison

!!! note "Unreleased"
    This earlier comparison used pyrn source at `79c3509`.
    [Trace snapshot change](https://github.com/dariuszpanas/pyrn/pull/278)
    · [Unreleased changes](changelog.md#unreleased)

Each suite ran two cold and warm pairs serially with Verify strict caching and symbol tracing,
using `--role verify --tier strict --cache --trace-granularity symbol`. Each cold run started
with an empty cache. Each warm run reused that cache. Both runners requested 16 workers, with
affinity set to one hardware thread per physical core. Flask used 15 active workers on warm
runs. Every other pyrn sample used 16 active workers. Each suite matched a fresh pytest-xdist
3.8.0 reference by case ID and outcome, with zero pyrn worker restarts.

| Suite | Host | Cases | pytest-xdist | pyrn cold | pyrn warm | Warm passing cases reused |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| django-ray `d0719b0` | WSL 2 | 12,673 | 74.05 s | 41.97 s | 39.66 s | 0 |
| Pydantic `37dc34b4` | Windows | 12,844 | 27.54 s | 16.57 s | 18.82 s | 0 |
| FastAPI `0124309e` | WSL 2 | 5,222 | 24.30 s | 17.76 s | 18.28 s | 851–1,022 |
| Rich `3a109ccd` | Windows | 1,007 | 6.68 s | 4.29 s | 2.23 s | 667–712 |
| Flask `49943b5a` | WSL 2 | 494 | 2.52 s | 1.15 s | 0.96 s | 206 |

The table shows process elapsed time with outcome recording enabled, including pyrn's detailed
JSON report. The pyrn times are medians. The native Windows runs used CPython 3.12.15, and WSL 2
used CPython 3.12.16. django-ray and Rich used pytest 9.2.0. The other suites used pytest 9.1.1.

- django-ray ran the full default lane with `-m 'not real_ray and not live_cluster and not
  postgresql'`. The standard profile required session finalization.
  [Django-ray eligibility investigation](https://github.com/dariuszpanas/pyrn/issues/279)
  · [Later re-export comparison](#django-ray-reflective-re-exports)
  · [Later field-read comparison](#django-ray-boot-time-dataclass-field-reads)
  · [Trace indexing comparison](#django-ray-parallel-trace-indexing)
  · [Conditional completion comparison](#django-ray-conditional-completion-and-shared-traces)
- Pydantic excluded Devtools, the Hypothesis pytest plugin, inline-snapshot, and Faker. The
  xdist control normalized process-specific display IDs during collection, and the comparison
  verified unique case IDs and matching outcomes.
  [Pydantic trace snapshot profile](#pydantic-trace-snapshots-on-native-windows)
  · [Checkout trace persistence comparison](#pydantic-checkout-trace-persistence-on-native-windows)
- FastAPI used `--no-logfire -p no:inline_snapshot`, with grouped xdist scheduling. The row
  uses first-warm samples. [FastAPI trace snapshot profile](#fastapi-parallel-trace-snapshots)
  · [Later native Windows timer comparison](#fastapi-signature-reuse-with-pytest-timeout-on-native-windows)
  · [Parallel dynamic edges](#fastapi-parallel-dynamic-edge-assembly-on-native-windows)
- The unmodified Rich checkout reproduced four order-dependent failures after a test mutated
  `box.ASCII`. Both runners used the documented fixture-local copy in a scratch checkout.
  [Rich workload patch](https://github.com/dariuszpanas/pyrn/blob/fc82d0a4d888294ba6a1a853fcda5c7cf6adc450/scripts/benchmark-rich-isolation.patch)

### 0.5.0 candidate comparison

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
session finalization. Work to improve cache reuse remains open. [Cache reuse tracking](https://github.com/dariuszpanas/pyrn/issues/219)

### Flask with stock pytest logging restoration

!!! note "Unreleased"
    The logging restoration fix is available on `main`. The 0.5.0 row uses the published
    binary. [Unreleased changes](changelog.md#unreleased)

On native Windows, the published 0.5.0 binary and a build with the logging restoration fix ran
Flask at revision 49943b5a with CPython 3.12.15 and pytest 9.1.1. Each build ran three cold and
warm pairs serially in Verify strict mode with result caching and symbol tracing enabled.
Each pair used a fresh state directory, and all 12 runs used 16 workers on 16 physical cores
and covered the same 494 passing cases. [Flask logging fixture](https://github.com/pallets/flask/blob/49943b5a94413a530761350f04e896f76e8d620e/tests/test_logging.py#L13-L31)

| Build | Median cold | Median warm | Warm family hits | Passing cases reused |
| --- | ---: | ---: | ---: | ---: |
| pyrn 0.5.0 | 1.923 s | 1.763 s | 0 | 0 |
| Main with the logging restoration fix | 2.090 s | 1.991 s | 17 | 28 |

The six logging tests executed in every run. The build with the fix reused 28 passing cases on
each warm run, and median warm wall time increased by 0.228 s relative to the published binary.

### Flask with function-local path aliases

!!! note "Unreleased"
    The path-alias fix is marked for the next release. The baseline uses main at `22d28ea`.
    [Unreleased changes](changelog.md#unreleased)

The pinned Flask workload at `49943b5a` ran on native Windows with CPython 3.12.15 and pytest
9.1.1. Three cold and warm pairs per build ran serially with 16 workers pinned to 16 physical
cores. Each pair started with an empty state directory and used Verify strict mode with result
caching and symbol tracing. All 494 passing case IDs matched across every run.
[Flask package discovery](https://github.com/pallets/flask/blob/49943b5a94413a530761350f04e896f76e8d620e/src/flask/sansio/scaffold.py#L717-L800)

| Build | Median cold | Median warm | Warm family hits | Passing cases reused |
| --- | ---: | ---: | ---: | ---: |
| Main at `22d28ea` | 2.188 s | 2.077 s | 17 | 28 |
| With function-local path aliases | 2.345 s | 2.080 s | 17 | 28 |

Analysis of the traces found the `call:reflect.dynamic_call` taint on 346 families with the
baseline and 30 with the fix. The `os.path.abspath(sys.prefix)` call in Flask's package
discovery still tainted 342 families. Warm reuse stayed at 28 passing cases.
[Path alias issue](https://github.com/dariuszpanas/pyrn/issues/253)

### Flask with interpreter-path cache checks

!!! note "Unreleased"
    The interpreter-path check is for the next release. [Unreleased changes](changelog.md#unreleased)

Flask at `49943b5a` ran on native Windows with CPython 3.12.15 and pytest 9.1.1. Each build ran
three cold and warm pairs serially using 16 workers on 16 physical cores. The pairs used Verify
strict mode with result caching and symbol tracing. Every run matched all 494 case outcomes.

| Build | Median cold | Median warm | Warm family hits | Passing cases reused |
| --- | ---: | ---: | ---: | ---: |
| Main at `140454b` | 2.227 s | 2.129 s | 17 | 28 |
| With interpreter-path cache checks | 2.234 s | 2.131 s | 17 | 28 |

A separate regression switches between equivalent virtual environments. The test that observes
`sys.prefix` runs and reports the changed outcome. The location-independent test can reuse its
pass until its imported dependency changes. [Interpreter path issue](https://github.com/dariuszpanas/pyrn/issues/263)

### Flask with prefix-scoped result reuse

!!! note "Unreleased"
    The comparison uses source builds of unreleased
    [`main` at `80625e8`](https://github.com/dariuszpanas/pyrn/tree/80625e899806aed87cd33aa042c28662c8101523).
    The candidate includes result keys scoped to the verified interpreter prefix.
    [Unreleased changes](changelog.md#unreleased)

The unchanged Flask workload at `49943b5a` ran in WSL 2 with pytest 9.1.1. CPython 3.12.3
exercised the Python wrapper for path normalization, and 3.12.16 exercised the direct native
binding. Two cold and warm pairs per x86-64 musl build and interpreter ran serially in
opposite build order. Each pair used fresh state,
`--role verify --tier strict --cache --trace-granularity symbol`, and 16 requested workers
pinned to 16 physical cores. All 16 runs matched the 494 pytest-xdist case IDs and outcomes
with zero restarts. The pytest-xdist 3.8.0 references took 2.822 s on Python 3.12.3 and 2.571 s
on Python 3.12.16. [CPython 3.12.3 path implementation](https://github.com/python/cpython/blob/v3.12.3/Lib/posixpath.py#L370-L387)

| CPython | Source build | Cold samples | Warm samples | Warm family hits | Passing cases reused |
| --- | --- | ---: | ---: | ---: | ---: |
| 3.12.3 | Main at `80625e8` | 1.530 s, 0.972 s | 1.127 s, 1.073 s | 17 | 28 |
| 3.12.3 | Prefix-scoped result reuse | 1.073 s, 0.974 s | 1.069 s, 0.919 s | 177–178 | 206–207 |
| 3.12.16 | Main at `80625e8` | 1.377 s, 1.079 s | 1.125 s, 1.125 s | 17 | 28 |
| 3.12.16 | Prefix-scoped result reuse | 1.124 s, 1.078 s | 0.976 s, 1.022 s | 177 | 206 |

Cold runs and baseline warm runs used all 16 workers. The candidate used 15–16 workers in
warm runs after serving 206–207 cases from the cache. The regression also verifies that
switching virtual environments or editing an imported dependency forces the affected
test to rerun. [Verified prefix normalization](https://github.com/dariuszpanas/pyrn/issues/269)

### FastAPI with stock pytest temporary-path cleanup

A separate FastAPI comparison used `--no-logfire -p no:inline_snapshot` with both binaries.
[Temporary-path cleanup change](https://github.com/dariuszpanas/pyrn/pull/238)
· [Hosted FastAPI comparison](https://github.com/dariuszpanas/pyrn/actions/runs/48161921626)

The baseline recorded zero hits. The build with the cleanup fix reused 23 test families covering
44 passing cases. The other 5,237 cases reran with identical outcomes. The candidate's warm run
took 51.378 s, compared with the baseline's 45.717 s.

### FastAPI with resolved annotations

The resolved annotation comparison used FastAPI at `0124309e`, pytest 9.1.1, and four workers.
[Resolved annotation tracking](https://github.com/dariuszpanas/pyrn/pull/241)
· [Hosted FastAPI comparison](https://github.com/dariuszpanas/pyrn/actions/runs/48191492644)

Both builds used Verify CAS and symbol tracing with `--no-logfire -p no:inline_snapshot`. Each row
reports the median end-to-end command time across two cold and warm pairs. All 5,281 case IDs and
outcomes matched after accounting for cached passing cases.

| Profile | Median cold elapsed | Median warm elapsed | Warm test family hits | Passing cases reused |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 36.170 s | 50.467 s | 23 | 44 |
| With resolved annotation tracking | 34.370 s | 48.858 s | 188–218 | 386–454 |

The fixed binary's separate run with the standard plugins still required session finalization
and recorded zero warm hits.

### FastAPI with pytest worker groups

!!! note "Unreleased"
    Pytest worker-group scheduling is an unreleased change.
    [Unreleased changes](changelog.md#unreleased)

One cold and warm pair per release build ran serially on native Windows with CPython 3.12.15
and pytest 9.1.1. Each run used 16 workers on 16 physical cores, the standard pytest plugins,
and Verify strict mode with result caching and symbol tracing. Both pairs matched 5,222 case
outcomes on FastAPI at `0124309e`. [FastAPI worker group declaration](https://github.com/fastapi/fastapi/blob/0124309edd2a59c8413716739e267c4f4e6e2d14/tests/utils.py#L23)

| Build | Cold elapsed | Warm elapsed | Workers used by the shared-directory group, cold / warm | Warm result hits |
| --- | ---: | ---: | ---: | ---: |
| Main at `521a49b` | 25.113 s | 23.214 s | 4 / 5 | 0 |
| With pytest worker groups | 24.696 s | 22.942 s | 1 / 1 | 0 |

The group covered 27 cases across 10 files. All 16 workers did work in each run. A separate repeat
hit telemetry subprocess timeouts and worker restarts. The standard plugins required session
finalization in both successful pairs. [Worker group issue](https://github.com/dariuszpanas/pyrn/issues/257)
· [Native telemetry timeouts](https://github.com/dariuszpanas/pyrn/issues/259)

### FastAPI shared trace persistence

!!! note "Unreleased diagnostic comparison"
    Shared trace persistence is an unreleased optimization. Both builds used the same local
    diagnostic change to allow reuse with inline-snapshot inactive.
    [Unreleased changes](changelog.md#unreleased)
    · [Inline-snapshot investigation](https://github.com/dariuszpanas/pyrn/issues/271)

FastAPI at `0124309e` ran with CPython 3.12.16, pytest 9.1.1, and
`--no-logfire --inline-snapshot=disable`. Each sample ran serially with 16 active workers on
16 physical cores in WSL 2. Each build ran two cold, first-warm, and repeat-warm sequences
in opposite build order. All 12 samples matched the 5,222 case outcomes from pytest-xdist
with `--dist=loadgroup` (5,210 passed, 11 skipped, one xfailed), with zero worker restarts.

| Phase | Baseline elapsed | Updated elapsed | Baseline cache persistence | Updated cache persistence |
| --- | ---: | ---: | ---: | ---: |
| Cold from an empty cache | 18.42 s | 17.84 s | 2.18 s | 2.21 s |
| First warm | 19.62 s | 18.82 s | 3.55 s | 2.70 s |
| Repeat warm | 21.82 s | 20.87 s | 3.74 s | 2.79 s |

The table reports medians. The updated build reused 821–927 passing cases across the four warm
runs. Repeat-warm trace loading still took 2.74 s at the median, compared with 2.79 s on the
baseline. [Trace overhead investigation](https://github.com/dariuszpanas/pyrn/issues/272)

### FastAPI loading checkout and shared traces

!!! note "Unreleased diagnostic comparison"
    Both builds used the inactive inline-snapshot diagnostic profile from the preceding comparison.
    [Unreleased changes](changelog.md#unreleased)
    · [Shared trace persistence](https://github.com/dariuszpanas/pyrn/pull/273)

FastAPI `0124309e` ran twice per build in opposite build order on the same WSL 2 host, with
CPython 3.12.16, pytest 9.1.1, and 16 active workers on 16 physical cores. Each round ran from an
empty cache, then ran first-warm and repeat-warm samples serially. All 12 samples matched
5,222 grouped pytest-xdist case outcomes with zero worker restarts.

| Phase | Baseline elapsed | Updated elapsed | Baseline trace load | Updated trace load |
| --- | ---: | ---: | ---: | ---: |
| Cold from an empty cache | 18.67 s | 18.28 s | 0 s | 0 s |
| First warm | 18.66 s | 19.17 s | 0.95 s | 0.96 s |
| Repeat warm | 20.81 s | 19.04 s | 2.78 s | 0.98 s |

The table reports medians. The updated build reused 777–950 passing cases on warm runs.
Repeat-warm cache persistence took 2.81 s at the median, compared with 2.80 s on the baseline.
[Trace overhead investigation](https://github.com/dariuszpanas/pyrn/issues/272)

### FastAPI with inline-snapshot excluded

!!! note "Unreleased"
    Both profiles used the same unreleased source build at `1c7f2b7`.
    [Unreleased changes](changelog.md#unreleased)
    · [Worktree trace loading](https://github.com/dariuszpanas/pyrn/pull/274)

FastAPI `0124309e` ran serially with CPython 3.12.16, pytest 9.1.1, inline-snapshot 0.37.0,
and 16 active workers on 16 physical cores in WSL 2. Both profiles used `--no-logfire`.
Each profile ran once under pytest-xdist 3.8.0 with `--dist=loadgroup` and twice under pyrn
with Verify strict caching and symbol tracing. Pyrn ran from an empty cache, then ran
first-warm and repeat-warm samples in each round. All runs matched the same 5,222 case
outcomes with zero worker restarts.

| Pytest flag | Xdist elapsed | Pyrn cold | Pyrn first warm | Pyrn repeat warm | Warm passing cases reused |
| --- | ---: | ---: | ---: | ---: | ---: |
| `--inline-snapshot=disable` | 25.50 s | 16.16 s | 14.75 s | 14.78 s | 0 |
| `-p no:inline_snapshot` | 24.12 s | 17.85 s | 18.78 s | 18.66 s | 627–869 |

Pyrn times are medians. The loaded plugin required session finalization even in disable mode.
Removing the plugin allowed result reuse in this comparison. The reuse profile spent about
3.6 s on trace loading and cache persistence per warm run and had higher warm elapsed times.
[Inline-snapshot investigation](https://github.com/dariuszpanas/pyrn/issues/271)

### FastAPI with verified inline-snapshot disable on native Windows

!!! note "Unreleased comparison"
    Both pyrn builds use source after the 0.5.0 release.
    [Unreleased changes](changelog.md#unreleased)
    · [Inline-snapshot completion](https://github.com/dariuszpanas/pyrn/issues/271)

FastAPI `0124309e` ran on native Windows with CPython 3.12.15, pytest 9.1.1,
inline-snapshot 0.37.0, Rich 14.3.2, and Trio 0.32.0. Both builds used
`--no-logfire --inline-snapshot=disable`, Verify strict caching, and symbol tracing.
Grouped pytest-xdist 3.8.0 took 31.17 s with the same pytest flags.

Each pyrn build ran one serial cold/warm pair on 16 physical cores. All four samples
used 16 workers, matched all 5,222 xdist outcomes, and had zero worker restarts.
The timed reruns started after the Windows loopback TCP `TIME_WAIT` count returned near
idle. Two background desktop processes together averaged about two logical CPUs during the
explicit-disable batch. An earlier warm attempt recorded 27 worker restarts and telemetry
subprocess timeouts.
[Native Windows worker exits](https://github.com/dariuszpanas/pyrn/issues/259)

| pyrn build | Cold elapsed | Warm elapsed | Warm passing cases reused |
| --- | ---: | ---: | ---: |
| Main `613ca8e` | 27.48 s | 25.55 s | 0 |
| Verified inline-snapshot disable | 29.83 s | 29.71 s | 415 |

The candidate reused 212 test families. Warm elapsed increased by 4.15 s. The warm
cache-store phase grew from 0.001 s to 2.322 s, and dependency graph construction grew
from 0.119 s to 0.677 s. [FastAPI warm cache overhead](https://github.com/dariuszpanas/pyrn/issues/295)

With `--inline-snapshot=report`, the candidate took 31.94 s cold and 27.56 s warm.
Both runs matched the same inventory and required full execution, with zero warm hits.
Inline-snapshot rejects active report mode under xdist, so these pyrn runs used the
grouped explicit-disable reference to check outcomes.

### FastAPI signature reuse with pytest-timeout on native Windows

!!! note "Unreleased comparison"
    The updated pyrn build verifies the stock pytest-timeout timer during resolved
    signature reads. [Unreleased changes](changelog.md#unreleased)
    · [Timer verification](https://github.com/dariuszpanas/pyrn/issues/297)

FastAPI `0124309e` ran on native Windows with CPython 3.12.15, pytest 9.1.1,
inline-snapshot 0.37.0, and pytest-timeout 2.4.0. Both builds used
`--no-logfire --inline-snapshot=disable`, Verify strict caching, and symbol tracing.
The suite's default 20-second pytest timeout stayed active.

The baseline ran two cold/warm pairs. The updated build ran one fresh pair on
the same workstation. All six invocations ran serially with 16 active workers on
16 physical cores, matched all 5,222 grouped pytest-xdist outcomes, and had zero
worker restarts. The loopback TCP connections returned near idle between runs.
[Grouped outcome reference](#fastapi-with-verified-inline-snapshot-disable-on-native-windows)

| pyrn build | Cold elapsed | Warm elapsed | Warm cache store | Warm passing cases reused |
| --- | ---: | ---: | ---: | ---: |
| Main `65721a3` (medians) | 29.93 s | 30.40 s | 2.585 s | 411–515 |
| Verified parked timer | 30.60 s | 30.50 s | 2.285 s | 822 |

The updated build reused 306 test families. A diagnostic pair using the baseline
with `--timeout=0` reused 821 passing cases in 30.04 s warm. The timer-enabled
run recovered similar reuse, with warm elapsed close to the timed baseline.
[Timer control](https://github.com/dariuszpanas/pyrn/issues/297)

### FastAPI parallel dynamic edge assembly on native Windows

!!! note "Unreleased comparison"
    The updated build assembles each test file's dynamic edges in parallel.
    [Unreleased changes](changelog.md#unreleased)
    · [Graph profiling](https://github.com/dariuszpanas/pyrn/issues/295)

Both builds replayed the same 5,222-case trace snapshot from FastAPI `0124309e` with
`pyrn plan --tier strict --changed fastapi/dependencies/utils.py --trace-in <snapshot>`.
The build order alternated across six measured runs per build on 16 physical cores.
Every replay selected the same 2,829 test nodes and reported identical impact decisions.
The graph timer starts after Python parsing and hashing.

| pyrn build | Median graph build | Median plan elapsed |
| --- | ---: | ---: |
| Main `35ec5a8` | 733 ms | 1,843 ms |
| Parallel dynamic edge assembly | 504 ms | 1,570 ms |

Each build also ran one fresh cold/warm pair with the [same FastAPI and pytest profile](#fastapi-signature-reuse-with-pytest-timeout-on-native-windows).
All four samples ran serially with 16 active workers on 16 physical cores, matched
all 5,222 grouped pytest-xdist outcomes, and had zero restarts. The Windows loopback
connections returned near idle before each invocation.

| pyrn build | Cold elapsed | Warm elapsed | Warm graph build | Warm cache store | Warm passing cases reused |
| --- | ---: | ---: | ---: | ---: | ---: |
| Main `35ec5a8` | 30.04 s | 30.44 s | 761 ms | 2.578 s | 797 |
| Parallel dynamic edge assembly | 29.90 s | 29.46 s | 474 ms | 2.020 s | 809 |

A repeat ran grouped pytest-xdist, a cold/warm pyrn pair on the same updated
build, and grouped pytest-xdist again. All four invocations matched 5,222
outcomes with zero worker exits or restarts. The pyrn pair took 29.74 s cold
and 29.63 s warm and reused 1,194 passing cases. The two xdist runs took
30.45 s and 32.61 s. Pre-run total CPU utilization was 10% and 21% for xdist,
and 9% for both pyrn invocations. The loopback `TIME_WAIT` count was at most
36 at each start. Recovery took about two minutes between invocations and
is excluded from the timings.
[Native Windows benchmark procedure](#reproducing-the-measurements)

### FastAPI with verified annotation lookups on native Windows

!!! note "Unreleased comparison"
    The updated build verifies resolved annotations with native class lookup and
    exact built-in generic aliases and unions on CPython 3.12.
    [Unreleased changes](changelog.md#unreleased)
    · [Signature trace investigation](https://github.com/dariuszpanas/pyrn/issues/301)

FastAPI `0124309e` used the [same Windows and pytest profile](#fastapi-signature-reuse-with-pytest-timeout-on-native-windows)
with the stock 20-second timer. Two serial cold/warm pairs per build used 16 active
workers on 16 physical cores. Build order was reversed for the second comparison.
All eight runs matched 5,222 grouped pytest-xdist outcomes, with zero worker restarts
and loopback TCP connections near idle at the start of each sample.

| pyrn build | Median cold | Median warm | Median cold cache store | Warm passing cases reused |
| --- | ---: | ---: | ---: | ---: |
| Main runtime `878a1c5` | 29.75 s | 29.64 s | 1.670 s | 839–842 |
| Verified native annotation lookups | 30.73 s | 29.46 s | 2.034 s | 1,888–2,028 |

A separate collection diagnostic observed 1,915 calls to the signature helper with
each worker implementation. Verified calls increased from 1,346 to 1,786.

### FastAPI parallel trace snapshots

!!! note "Unreleased"
    This comparison measures parallel compaction and expansion of large dynamic trace snapshots.
    [Trace snapshot change](https://github.com/dariuszpanas/pyrn/pull/278)
    · [Unreleased changes](changelog.md#unreleased)

FastAPI `0124309e` ran on WSL 2 with CPython 3.12.16, pytest 9.1.1, and 16 workers on 16
physical cores. Both builds used Verify strict caching, symbol tracing, and
`--no-logfire -p no:inline_snapshot`. The baseline used the production code at `1c7f2b7`.
Each build ran two serial cold, first-warm, and repeat-warm sequences in opposite build order.

A fresh pytest-xdist 3.8.0 run with `--dist=loadgroup` took 24.30 s using the same pytest
flags. All 12 pyrn samples matched its 5,222 outcomes, with 16 active workers and zero restarts.

| Phase | Baseline elapsed | Updated elapsed | Baseline cache persistence | Updated cache persistence |
| --- | ---: | ---: | ---: | ---: |
| Cold from an empty cache | 18.27 s | 17.76 s | 2.27 s | 1.97 s |
| First warm | 18.82 s | 18.28 s | 2.72 s | 2.35 s |
| Repeat warm | 18.74 s | 18.24 s | 2.74 s | 2.32 s |

The table reports medians. The updated build reused 819–1,022 passing cases in the warm
samples. [Trace processing issue](https://github.com/dariuszpanas/pyrn/issues/277)

### Rich with a checkout-local cache

A separate comparison ran the same 981 Rich cases at `3a109ccd` with four workers, pytest
9.2.0, and the same fixture-local copy of the shared table border.
[Checkout-local cache fix](https://github.com/dariuszpanas/pyrn/pull/240)
· [Hosted Rich comparison](https://github.com/dariuszpanas/pyrn/actions/runs/48177504685)

Both versions used Verify CAS and symbol tracing with `--cache-dir .pyrn-cache` inside the checkout.
The table uses the median wall times from pyrn's run reports over two cold and warm pairs per version.

| Profile | Median cold wall | Median warm wall | Warm test family hits | Passing cases reused |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 4.909 s | 3.352 s | 0 | 0 |
| With checkout-local cache reuse | 4.218 s | 1.435 s | 636 | 910 |

All 981 case outcomes matched, including the 910 cached passes. The fixed binary also reused
636 test families on a warm run using the cache directory created by the baseline.

### Rich with guarded checkout paths on native Windows

!!! note "Unreleased"
    Native Windows checkout-path verification is an unreleased change.
    [Unreleased changes](changelog.md#unreleased)

Rich revision `3a109ccd` ran on native Windows with CPython 3.12.15 and pytest 9.2.0.
Both release builds used Verify strict mode with result caching and symbol tracing. Each build
ran three cold and warm pairs serially with 16 workers on 16 physical cores. Cold runs started
with fresh state directories. Both builds used a fixture-local copy of `box.ASCII` in the
test that edits the border. Every run matched the same 984 passes and 23 skips.
[Rich table fixture](https://github.com/Textualize/rich/blob/3a109ccdffe5b2d0e30684a304fbd388e99ce57b/tests/test_table.py#L297-L309)

| Build | Median cold | Median warm | Warm family hits | Passing cases reused |
| --- | ---: | ---: | ---: | ---: |
| Main at `1da26d2` | 4.362 s | 4.277 s | 0 | 0 |
| With Windows checkout-path verification | 4.422 s | 2.445 s | 568–594 | 671–697 |

The three warm samples were 4.283 s, 4.277 s, and 4.233 s on main, and 2.369 s, 4.068 s,
and 2.445 s with the fix. The baseline conservatively tainted all 694 families because of
Rich's import-time `os.path.abspath(os.getcwd())` assignment. The fixed worker verified the
stock Windows normalization on the checkout's drive-qualified path.
[Windows cache reuse issue](https://github.com/dariuszpanas/pyrn/issues/255)

### Pydantic import tracing

The import tracing comparison used Pydantic at `37dc34b4` on Ubuntu 24.04 and requested four workers.
[Shared import tracing change](https://github.com/dariuszpanas/pyrn/pull/242)
· [Hosted Pydantic comparison](https://github.com/dariuszpanas/pyrn/actions/runs/48199641747)

Both binaries used one worker and ran standard Verify CAS with symbol tracing. Every run matched
the 13,573-case outcome inventory after normalizing process-specific IDs.

| Build | Cold elapsed | Warm elapsed | Median warm |
| --- | ---: | ---: | ---: |
| Baseline | 107.453 s, 82.679 s | 86.399 s, 84.184 s | 85.292 s |
| With shared import evidence | 83.398 s, 83.342 s | 82.394 s, 82.340 s | 82.367 s |

The candidate reduced warm elapsed time in both run orders. Both builds recorded zero cache hits.
The first baseline cold run took longer than the other cold samples.

### Pydantic trace snapshots on native Windows

!!! note "Unreleased"
    Parallel compaction and expansion of large trace snapshots is an unreleased change.
    [Unreleased changes](changelog.md#unreleased)
    · [Trace processing issue](https://github.com/dariuszpanas/pyrn/issues/277)

Pydantic `37dc34b4` ran unmodified under CPython 3.12.15, pytest 9.1.1, and pydantic-core
2.50.0. The baseline used the production code at `1c7f2b7`. Both builds used Verify strict
caching and symbol tracing with `-p no:devtools -p no:hypothesispytest -p no:inline_snapshot
-p no:faker`.

Two cold and warm pairs per build ran serially in opposite build order on 16 physical cores.
All eight samples used 16 workers with zero restarts and matched the same 12,844 normalized
outcomes (12,356 passed, 451 skipped, and 37 xfailed). Both builds reused zero results.
[Pydantic cache eligibility investigation](https://github.com/dariuszpanas/pyrn/issues/276)

| Phase | Baseline elapsed | Updated elapsed | Baseline cache persistence | Updated cache persistence |
| --- | ---: | ---: | ---: | ---: |
| Cold from an empty cache | 17.48 s | 16.57 s | 4.87 s | 3.67 s |
| Warm | 20.20 s | 18.82 s | 6.53 s | 5.25 s |

The table reports medians. Process elapsed time includes writing the detailed JSON report.
Median warm trace loading fell from 1.52 s to 1.32 s.

### Pydantic checkout trace persistence on native Windows

!!! note "Unreleased comparison"
    Both pyrn builds use source after the 0.5.0 release.
    [Unreleased changes](changelog.md#unreleased)
    · [Checkout trace export issue](https://github.com/dariuszpanas/pyrn/issues/290)

Pydantic `37dc34b4` used CPython 3.12.15, pytest 9.1.1, and pydantic-core 2.50.0.
Both pyrn builds used the same Verify strict settings and plugin flags as the snapshot
comparison above. The scratch Pydantic checkout used pytest's monkeypatch fixture to
restore the temporary `sys.modules` entries created by the export test. This removed
a test-order failure that also occurred in plain pytest.
[Original Pydantic export test](https://github.com/pydantic/pydantic/blob/37dc34b4f001191b4f3db707cc52bac95baf17f0/tests/test_exports.py#L32-L47)

A fresh pytest-xdist 3.8.0 reference took 29.85 s. Both pyrn builds ran
two serial cold and warm pairs in opposite build order, with 16 workers and process affinity
set to one hardware thread per physical core. All eight pyrn runs used
16 active workers,
matched all 12,844 xdist outcomes, and had zero worker restarts. Both builds reused
zero test results.

| Phase | Main `d8e63a5` elapsed | Updated elapsed | Main cache store | Updated cache store |
| --- | ---: | ---: | ---: | ---: |
| Cold from an empty cache | 14.47 s | 14.45 s | 2.03 s | 1.72 s |
| Warm | 14.16 s | 14.10 s | 2.56 s | 2.27 s |

The cache-store phase took less time in every matched pair. Warm elapsed ranged
from 13.971 s to 14.351 s on main and from 13.997 s to 14.196 s with the change.

Four additional serial replays per build built the checkout snapshot from the same
12,844 prior records and 12,844 incoming observations on 16 physical cores.
They produced byte-for-byte identical records. Median time for that operation
fell from 393 ms to 63 ms.

### Pydantic detailed JSON report output

!!! note "Unreleased comparison"
    Both builds use source after the 0.5.0 release.
    [Unreleased changes](changelog.md#unreleased)
    · [Detailed report issue](https://github.com/dariuszpanas/pyrn/issues/309)

Pydantic `37dc34b4` used the same native Windows interpreter, plugin selection, export
adjustment, and Verify strict settings as the [checkout trace comparison](#pydantic-checkout-trace-persistence-on-native-windows).
Main at `8e4f3f3` and the direct report writer each ran two serial cold and warm pairs in
opposite build order. Each invocation used 16 active workers, pinned to one hardware
thread per physical core. All eight runs matched all 12,844 outcomes from a fresh
30.34 s pytest-xdist 3.8.0 run, with zero pyrn worker restarts.

| Phase | Main elapsed | Direct report elapsed | Main time outside the runner | Direct report time outside the runner |
| --- | ---: | ---: | ---: | ---: |
| Cold from an empty cache | 14.83–19.01 s | 14.05–14.27 s | 2.33–2.39 s | 1.63–1.72 s |
| Warm | 14.37–15.16 s | 13.90–14.08 s | 2.17–2.49 s | 1.49–1.55 s |

The ranges span both samples. The outside-runner column subtracts the reported runner
wall time from process elapsed and includes writing `--json-out`. The slower main cold
sample spent 16.62 s inside the runner, compared with 12.43–12.55 s for the other cold
samples. Warm runs reused 1,207–1,422 passing cases on main and 1,256–1,533 with direct
serialization. Warm peak working sets for the pyrn process were 2,256–2,260 MiB on main
and 2,259–2,279 MiB with direct serialization.

Three isolated replays per writer encoded and saved the same 208 MiB warm report while
pinned to the same physical cores. The parsed reports matched in every pair. Median
encode-and-write time fell from 1.14 s to 0.47 s, and median replay peak working set fell
from 1,048 MiB to 594 MiB.

Changing the prefix returned by `Color.as_hex()` in `pydantic/color.py` made the
previously cached `tests/test_color.py::test_as_hex` rerun and fail. The edited report
matched all 12,844 fresh pytest-xdist outcomes, including six expected failures.
[Pinned color implementation](https://github.com/pydantic/pydantic/blob/37dc34b4f001191b4f3db707cc52bac95baf17f0/pydantic/color.py#L139-L155)

### Pydantic resolved annotations on native Windows

!!! note "Unreleased comparison"
    Both pyrn builds use source after the 0.5.0 release.
    [Unreleased changes](changelog.md#unreleased)
    · [Annotation tracing issue](https://github.com/dariuszpanas/pyrn/issues/292)

The Pydantic `37dc34b4` comparison used CPython 3.12.15, pytest 9.1.1, pydantic-core
2.50.0, and the Verify strict, symbol tracing, plugin, and export-order settings described
above. The original registry profile kept Pydantic's type registry expressions. A control
used expressions that produce the same type objects in three module registries to isolate
annotation tracing from the separate registry eligibility blocker.
[Registry eligibility issue](https://github.com/dariuszpanas/pyrn/issues/276)

The fresh pytest-xdist 3.8.0 reference took 28.92 s with the original registries. Each pyrn
build ran two cold and warm pairs per profile in opposite build order. All runs were serial
with 16 active workers on 16 physical cores, matched all 12,844 xdist outcomes, and had zero
worker restarts. Cold runs started with empty caches.

| Registry profile | pyrn build | Cold median | Warm median | Passing cases reused per warm run |
| --- | --- | ---: | ---: | ---: |
| Original expressions | Main `2b27df4` | 14.91 s | 14.70 s | 0, 0 |
| Original expressions | Resolved annotation tracing | 14.89 s | 14.82 s | 0, 0 |
| Equivalent type objects | Main `2b27df4` | 14.81 s | 14.69 s | 373, 543 |
| Equivalent type objects | Resolved annotation tracing | 15.07 s | 14.87 s | 1,043, 1,112 |

The additional reuse required isolating the registry blocker. Warm medians were within 0.2 s
of each other in both profiles. The dependency regression edits an imported annotation type
and confirms that the two affected cached cases rerun while the unrelated case remains cached.
[Cache tracing rules](caching.md)

### Pydantic passive type registries on native Windows

!!! note "Unreleased comparison"
    Both pyrn builds use source after the 0.5.0 release.
    [Unreleased changes](changelog.md#unreleased)
    · [Registry eligibility issue](https://github.com/dariuszpanas/pyrn/issues/276)

Pydantic `37dc34b4` ran with its original type registries, the export-order test fix
described above, CPython 3.12.15, pytest 9.1.1, and pydantic-core 2.50.0. Every lane
excluded the same plugins using `-p no:devtools -p no:hypothesispytest -p no:inline_snapshot
-p no:faker`. The fresh pytest-xdist 3.8.0 reference took 27.86 s.

Each pyrn build ran two Verify strict cold and warm pairs serially in opposite build order
with symbol tracing, 16 active workers, and affinity to 16 physical cores. Cold runs started
with empty result caches. All runs matched the 12,844 xdist outcomes and had zero worker
restarts. Two background desktop processes together averaged about two logical CPUs across
the batch.

| pyrn build | Cold median | Warm median | Passing cases reused per warm run |
| --- | ---: | ---: | ---: |
| Main `2721865` | 13.45 s | 13.53 s | 0, 0 |
| Verified passive type registries | 13.81 s | 13.96 s | 1,055, 1,275 |

The two warm runs reused results from 351 and 373 test families. Median warm elapsed was
0.43 s higher than main, and the warm cache-store phase took 0.11–0.13 s longer. The
regression changes an imported type and confirms that both dependent cases rerun while the
unrelated result stays cached. The constructor cases still run on warm passes.
[Cache tracing rules](caching.md)

### Pydantic with verified metaclass type evaluation on native Windows

!!! note "Unreleased comparison"
    The updated build verifies native metaclass lookup when the CPython 3.12
    typing evaluator returns an already-resolved class.
    [Unreleased changes](changelog.md#unreleased)
    · [Collection-order investigation](https://github.com/dariuszpanas/pyrn/issues/302)

Pydantic `37dc34b4` ran with the [same native Windows profile and original registries](#pydantic-passive-type-registries-on-native-windows).
Both builds ran two serial cold/warm pairs, in opposite build order, with 16 active
workers on 16 physical cores. All eight invocations matched the 12,844 pytest-xdist
outcomes and had zero worker restarts.

| pyrn build | Median cold | Median warm | Warm passing cases reused |
| --- | ---: | ---: | ---: |
| Native signature lookup baseline | 15.20 s | 14.72 s | 1,085–1,409 |
| Verified metaclass type evaluation | 15.02 s | 14.67 s | 1,350–1,737 |

The collection-order control retained both the resolved and independent warm results
after importing a native-metaclass class. A real forward reference still triggered the
reflective fallback in that control. The dependency-edit regression checks both the
direct and forwarded evaluator calls.

### Input stability checks on native Windows

!!! note "Unreleased comparison"
    The updated build checks indexed inputs before publishing cache results and traces, and
    invalidates bytecode and daemon imports after observed file version changes.
    [Unreleased changes](changelog.md#unreleased)
    · [Concurrent dependency edit](https://github.com/dariuszpanas/pyrn/issues/315)

The Verify strict comparisons used CPython 3.12.15 and 16 active workers on 16 physical
cores. Every run matched a fresh pytest-xdist 3.8.0 reference, and no pyrn worker restarted.
The builds were main `b32794a` and the input stability check at `a5adff9`. Flask, Rich, and
Pydantic ran two pairs per build in opposite build order. FastAPI used separate serial blocks with a loopback cooldown before each
sample. Each cold invocation started with an empty result cache.

| Suite | Cases | pytest-xdist | Main cold / warm | Updated cold / warm | Warm cases reused, main / updated |
| --- | ---: | ---: | ---: | ---: | ---: |
| Flask | 494 | 4.07–4.10 s | 2.42–2.57 s / 2.07–2.09 s | 2.42–2.94 s / 2.12–2.17 s | 207 / 207 |
| Rich | 1,007 | 6.45–6.83 s | 4.28–4.30 s / 2.25–2.27 s | 4.37–5.92 s / 2.29–2.38 s | 663–670 / 654–677 |
| Pydantic | 12,844 | 31.22–35.10 s | 13.91–17.08 s / 13.92–14.19 s | 14.63–18.81 s / 14.13–14.21 s | 1,423–1,597 / 1,377–1,402 |
| FastAPI | 5,222 | 31.20–42.01 s | 30.39 s / 28.93 s | 33.18 s / 28.69 s | 1,947 / 1,780 |

Pydantic's first cold pyrn invocation in each block took longer than the second. The
FastAPI reference also varied between blocks. Both builds reused 28 of 494 Flask cases
with a prestarted daemon. Main took 1.20 s with an empty result cache and 0.93 s on repeat.
The updated build took 1.20 s and 0.92 s respectively.

### Verify CAS on native Windows

!!! note "Unreleased comparison"
    The pyrn build uses `aa57a89`, including the package initializer lifetime fix.
    [Source revision](https://github.com/dariuszpanas/pyrn/tree/aa57a89f12876d4b53395b2d05c311306147dc81)
    · [Unreleased changes](changelog.md#unreleased)

Each invocation ran alone with 16 workers on 16 physical cores of the same Ryzen 9 5950X.
The comparisons used CPython 3.12.15, pytest-xdist 3.8.0, and Verify strict with symbol tracing.
Each pyrn cold sample started with an empty result cache. Its warm sample reused that
directory. All 32,242 cases across the five suites matched fresh pytest-xdist outcomes,
including skips and expected failures. The comparison normalized process-local addresses
and xdist worker-group suffixes in case IDs. Pyrn reported zero worker restarts. The times
include writing the outcome receipts.

| Suite | Matched cases | pytest-xdist | Pyrn cold | Pyrn warm | Warm passing cases reused |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Flask](#flask-with-prefix-scoped-result-reuse) | 494 | 4.06 s | 2.69 s | 2.17 s | 207 |
| [Rich](#rich-with-guarded-checkout-paths-on-native-windows) | 1,007 | 6.38 s | 4.38 s | 2.37 s | 664 |
| [Pydantic](#pydantic-with-verified-metaclass-type-evaluation-on-native-windows) | 12,844 | 31.39 s | 17.93 s | 14.78 s | 1,508 |
| [FastAPI](#fastapi-with-verified-annotation-lookups-on-native-windows) | 5,222 | 32.07 s | 33.15 s | 29.07 s | 1,975 |
| [django-ray](#django-ray-conditional-completion-and-shared-traces) | 12,675 | 87.46 s | 64.98–80.99 s | 70.57–75.22 s | 2,203–2,726 |

Flask, Rich, Pydantic, and FastAPI each report one cold and warm pair. Repeated FastAPI runs
on the same build can reuse different families depending on which signature calls each worker
encounters during collection. [FastAPI repeatability investigation](https://github.com/dariuszpanas/pyrn/issues/317) ·
[Earlier comparison at `bc037ce`](https://github.com/dariuszpanas/pyrn/pull/335)

The django-ray runs used the full default lane at `589cb1a`, including tooling, with pytest
9.2.0, Django 6.1.3, Ray 2.61.0, and kubectl 1.34.3. All five invocations recorded 12,611
passes and 64 skips. The conditional session hooks let pyrn seed the warm cache on this
selection. [Workload revision](https://github.com/dariuszpanas/django-ray/tree/589cb1acb530c687ae3675f5e3fad476dbb71744)

Both django-ray pairs matched the same fresh pytest-xdist reference. The first pair took
64.98 s cold and 70.57 s warm. The second took 80.99 s cold and 75.22 s warm. The CAS
storage phase took 4.63–5.52 s cold and 9.70–10.09 s warm.
[Django-ray cache storage investigation](https://github.com/dariuszpanas/pyrn/issues/337)

The pinned Django-ray tree includes fixes for two races encountered during native qualification.
A concurrent first write could leave an extended Windows path prefix, and a simulated heartbeat
could have the same timestamp as the queue event. [Result storage fix](https://github.com/dariuszpanas/django-ray/pull/879) ·
[Deterministic heartbeat test](https://github.com/dariuszpanas/django-ray/pull/881)

An initial xdist run at django-ray `d0719b0` with the workstation's default temporary root
failed ten Ray Data manifest tests when creating deeply nested temporary files. The matched
comparison used a short temporary root and cleared inherited Git configuration overrides
from the benchmark subprocesses for both runners. [Windows temporary paths](troubleshooting.md#windows-max_path-260-character-errors)

### Django-ray warm trace index replacement

!!! note "Unreleased diagnostic comparison"
    The control uses pyrn `aa57a89`. The change releases the previous trace index
    before writing and rebuilding the replacement.
    [Django-ray cache storage issue](https://github.com/dariuszpanas/pyrn/issues/337)

The full default Django-ray lane at `589cb1a` ran serially on native Windows with
one worker per physical core across 16 physical cores. Each warm invocation began with
a copy of the same cold cache, and the runner order was reversed for the second pair.
The updated build's cold run took 74.68 s. Each passing comparison matched the 12,675-case
pytest-xdist reference at 87.46 s. Every warm invocation reused 2,804 passing cases, and
there were zero worker restarts.

| Warm pair | Control elapsed | Updated elapsed | Control CAS storage | Updated CAS storage |
| --- | ---: | ---: | ---: | ---: |
| First | 73.37 s | 64.66 s | 8.21 s | 5.88 s |
| Second | 64.94 s | 61.12 s | 7.74 s | 5.64 s |

An earlier attempt at the second control failed because a Django-ray test depended on
import order. The control was repeated from the original cold cache copy.
[Django-ray test fix](https://github.com/dariuszpanas/django-ray/pull/883)

### Django-ray dependency edit on native Windows

This earlier control started from a warm native Windows cache at pyrn `9834c8b` and
django-ray `5d25a05`. Changing `EXPECTED_MIGRATION_LEAF` in `scripts/verify_wheel.py`
made the previously cached `test_release_boundary_tracks_latest_schema_migration`
rerun and fail.
`test_expired_is_a_terminal_workflow_summary_state` remained cached, and pyrn retained
920 of the original 924 cached families. [Edited dependency](https://github.com/dariuszpanas/django-ray/blob/5d25a05beb10dd65812025afeb5b2fe8941d8ae5/scripts/verify_wheel.py#L161-L164)

The edited samples matched all 12,673 outcomes with 16 workers, including two expected
release-boundary failures and a Windows filesystem race that occurred in both runners.
Pyrn took 61.11 s with zero worker restarts and pytest-xdist took 89.15 s.
[Django-ray filesystem race](https://github.com/dariuszpanas/django-ray/issues/878)

### FastAPI signature reads with parked Trio workers

!!! note "Unreleased comparison"
    Collection can reuse verified signature reads while Trio workers remain in observed
    native lock waits. [Unreleased changes](changelog.md#unreleased)
    · [Signature reuse investigation](https://github.com/dariuszpanas/pyrn/issues/317)

Two cold/warm pairs per build ran serially on native Windows with 16 active workers on
16 physical cores. The workload was FastAPI `0124309e` with CPython 3.12.15, pytest 9.1.1,
Trio 0.32.0, Verify strict symbol tracing, `--no-logfire`, and `--inline-snapshot=disable`.
Each pair started with an empty result cache. Loopback connections drained before each
invocation. All 5,222 case outcomes matched the fresh pytest-xdist 3.8.0 reference, which
took 29.58 s. Pyrn recorded zero worker restarts.
[Baseline source](https://github.com/dariuszpanas/pyrn/tree/4ab2ed27e04e6092ced7c428829d9762a2a80e32)

| Build | Pair | Cold elapsed | Warm elapsed | Warm passing cases reused | Warm families reused |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 1 | 27.84 s | 27.05 s | 1,436 | 665 |
| Baseline | 2 | 27.99 s | 26.69 s | 2,282 | 1,200 |
| Collection wait observation | 1 | 30.18 s | 26.98 s | 2,287 | 1,213 |
| Collection wait observation | 2 | 27.73 s | 26.55 s | 2,127 | 1,116 |

The candidate reused 899 of the same families on both warm runs. The baseline pairs shared
556. Of the 899 candidate families, 151 missed both baseline warm runs. They had a signature taint in both
baseline cold traces and had no signature taint in either candidate cold trace. The warm
case counts still varied with worker assignment.

In a one-worker control, the baseline reran a collection-time signature test with two
parked Trio workers. The candidate cached it. Changing its imported annotation from `int`
to `str` made the test rerun and fail while the independent test still hit the cache.

### FastAPI telemetry sharding control

!!! note "Unreleased diagnostic comparison"

    This comparison used pyrn source at `11159f4`. The second profile set
    `PYRN_SHARD_MODULE_FIXTURES=1` for the run.

FastAPI `0124309e` ran in Verify strict mode with symbol tracing, CPython 3.12.15,
and `--no-logfire --inline-snapshot=disable`. Each profile started with an empty
cache. The four invocations ran serially with 16 workers on 16 physical cores.
They matched all 5,222 outcomes from the fresh grouped pytest-xdist reference
at 29.58 s, with zero pyrn worker restarts.

| Profile | Cold | Warm | Warm cases reused | Workers running the telemetry file in the warm run | Longest warm worker |
| --- | ---: | ---: | ---: | ---: | ---: |
| Default | 30.97 s | 30.28 s | 1,935 | 1 | 20.44 s |
| Module fixture sharding opt-in | 30.67 s | 24.13 s | 2,208 | 4 | 14.01 s |

The default scheduler kept all 44 cases from
`tests/test_telemetry/test_runtime.py` on one worker.
Stock pytest collection reported only function-scoped fixtures for those cases.
Conservative plugin and async discovery still kept the file together.
The timings describe one cold and warm pair per profile.
[Fixture classification and benchmark evidence](https://github.com/dariuszpanas/pyrn/issues/322) ·
[Sharding options](configuration.md#runtime-cli-and-scheduler-variables)

With sharding enabled, changing the decimal encoder made its previously cached
test rerun and fail. The edited run matched all 5,222 fresh pytest-xdist outcomes
and retained four of 1,213 previously cached families.
[Encoder edit investigation](https://github.com/dariuszpanas/pyrn/issues/314)

### Package initializer lifecycle

!!! note "Unreleased diagnostic comparison"
    These results cover a synthetic package on the
    [package initializer fix](https://github.com/dariuszpanas/pyrn/pull/336).

On native Windows with CPython 3.12.15 and pytest 9.1.1, the suite ran serially with
a 16-worker budget and one hardware thread per physical core. Two files had 40 tests
sharing `__init__.py` hooks, and 40 tests were independent. The reference used
pytest-xdist with `--dist=loadgroup` and grouped the two package files.

| Run | Elapsed | Outcome |
| --- | ---: | --- |
| Grouped pytest-xdist | 2.80 s | 80 passed |
| Pyrn `bc037ce`, empty cache | 1.71 s | 78 passed, two package teardown errors |
| Pyrn with package initializer affinity, empty cache | 1.67 s | 80 passed |
| Pyrn with package initializer affinity, warm cache | 0.44 s | 80 passing results reused |
| Pyrn after editing the initializer's imported dependency | 1.15 s | 40 reran and failed as expected, 40 independent results reused |

The cold and warm candidate times are medians of three pairs. The grouped
pytest-xdist repeat took 2.67 s. The candidate ran the package on one worker,
matched fresh pytest-xdist outcomes before and after the edit, and had zero
worker restarts. The warm cache could also distinguish a request for one file
from a request for the full package. The one-file selection ran and reported
its own teardown error.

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

On native Windows, repeated FastAPI invocations can stall in asyncio's
loopback socket setup. Both pyrn and pytest-xdist reproduced the stall on
this workstation. Start each timed sample after the TCP `TIME_WAIT` count
for loopback connections returns near its idle level. Keep the wait outside
the measured process elapsed time, and check both runners for matching
outcomes and worker exits. [Windows FastAPI investigation](https://github.com/dariuszpanas/pyrn/issues/259)

```powershell
@(netstat.exe -n | Where-Object {
    $_ -match 'TIME_WAIT\s*$' -and $_ -match '127\.0\.0\.1:|\[::1\]:'
}).Count
```

Each hosted artifact includes the raw timings, test outcomes, dependency versions, and runner
details. The workflow records the pinned source revisions and setup commands.
[Benchmark workflow](https://github.com/dariuszpanas/pyrn/blob/76dc11babf30721ae24be6b12aea4e811756112f/.github/workflows/benchmarks-0-5-hosted.yml)
· [django-ray, Flask, FastAPI, and Pydantic results](https://github.com/dariuszpanas/pyrn/actions/runs/48159544193)
· [Rich retry](https://github.com/dariuszpanas/pyrn/actions/runs/48160827561)
