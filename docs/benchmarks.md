# Benchmarks

## PyRN 0.8.0

With one worker per physical core (12 workers), PyRN 0.8.0 ran **32,945 cases in 69.18 seconds**
without result caching, compared with **87.24 seconds** for `pytest-xdist` (**20.7% less time**,
**1.26x faster** than `pytest-xdist`, and **5.34x faster** than serial `pytest` at **369.52 seconds**).
With two workers per physical core (24 hardware threads), PyRN uncached dropped further to
**64.91 seconds** vs **94.23 seconds** for `pytest-xdist` (**31.1% less time**, **1.45x faster**),
beating `pytest-xdist` on **all five suites**.

All 80 paired runs and 5 serial controls matched 100% on normalized test IDs and outcomes with
**zero worker restarts**. **No warm run reused a cached result (`0` cache hits)** across the five
full framework suites because experimental `--cache` intentionally declines reuse when suites mutate
plugins, read `os.getcwd()` or iterate `os.environ` at startup, require session finalization, or
expose unverified audit callbacks. On small single-module suites (`3` cases), `--backend=auto`
automatically routes to the native `pytest` backend in **191.6 ms** vs **171.7 ms** for plain
`python -m pytest -q` (+19.9 ms overhead, **154 ms** faster than `--backend=pyrn`).

### One worker per core (12 workers)

Times include startup, collection, execution, and report writing on CPUs `0–11`. Serial `pytest`
ran once per suite; all other columns show the median of two runs per suite. Totals and savings
use unrounded medians. All 12/12 workers executed tests on every suite with 0 restarts.

| Suite | Cases | Serial pytest | PyRN without cache | pytest-xdist | PyRN cold | PyRN warm |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Flask | 494 | 1.57 s | 0.77 s | 1.35 s | 1.07 s | 1.15 s |
| Rich | 981 | 5.03 s | 2.75 s | 3.58 s | 2.93 s | 2.78 s |
| Pydantic | 13,573 | 51.78 s | 16.76 s | 20.54 s | 17.99 s | 16.64 s |
| FastAPI | 5,222 | 71.42 s | 15.91 s | 15.39 s | 26.12 s | 25.85 s |
| django-ray | 12,675 | 239.72 s | 32.99 s | 46.39 s | 35.16 s | 33.96 s |
| **Total** | **32,945** | **369.52 s** | **69.18 s** | **87.24 s** | **83.27 s** | **80.37 s** |

- **Unrounded 12-worker totals:** serial `pytest` `369.517 s`, PyRN without cache `69.183 s`,
  `pytest-xdist` `87.242 s`, PyRN cold `83.274 s`, PyRN warm `80.369 s`.
- **12-worker savings vs `pytest-xdist`:** PyRN without cache saved **18.06 s** (**20.7%**, 1.26x);
  PyRN cold saved **3.97 s** (**4.5%**); PyRN warm saved **6.87 s** (**7.9%**).
- **12-worker cold-cache overhead (`cold - uncached`) on Flask & Rich:** Flask **+0.30 s**
  (`cas_lookup_ms` 41–49 ms, parse+graph 23–25 ms), Rich **+0.18 s** (`cas_lookup_ms` 33–39 ms,
  parse+graph 48–53 ms).

### Two workers per core (24 workers)

Both runners used all 24 hardware threads (`CPUs 0–23`). All 24/24 workers executed tests on every
suite (including warm Flask with 25–26 work units), with 0 worker restarts.

| Suite | PyRN without cache | pytest-xdist | PyRN cold | PyRN warm |
| --- | ---: | ---: | ---: | ---: |
| Flask | 0.97 s | 1.93 s | 1.27 s | 1.21 s |
| Rich | 2.91 s | 4.15 s | 3.11 s | 2.95 s |
| Pydantic | 16.87 s | 23.93 s | 18.90 s | 18.21 s |
| FastAPI | 15.86 s | 17.00 s | 37.06 s | 36.06 s |
| django-ray | 28.30 s | 47.22 s | 30.86 s | 29.59 s |
| **Total** | **64.91 s** | **94.23 s** | **91.20 s** | **88.01 s** |

- **Unrounded 24-worker totals:** PyRN without cache `64.915 s`, `pytest-xdist` `94.232 s`,
  PyRN cold `91.202 s`, PyRN warm `88.012 s`.
- **24-worker savings vs `pytest-xdist`:** PyRN without cache saved **29.32 s** (**31.1%**, 1.45x)
  and outperformed `pytest-xdist` on **all five suites** (including FastAPI `15.86 s` vs `17.00 s`
  and django-ray `28.30 s` vs `47.22 s`); PyRN cold saved **3.03 s** (**3.2%**); PyRN warm saved
  **6.22 s** (**6.6%**).
- **12-worker vs 24-worker scaling:** PyRN without cache improved by **4.27 s** (`69.18 s` ->
  `64.91 s`, led by django-ray `32.99 s` -> `28.30 s`), while `pytest-xdist` slowed by **6.99 s**
  (`87.24 s` -> `94.23 s`).

### Collection batches and full-collection hook parity

In the 12-worker uncached runs, PyRN detected `collection_hook_scope = independent` across all five
suites and scheduled **37** work units for Flask, **88** for Rich, **121** for Pydantic, **154**
for FastAPI, and **250** for django-ray.

To verify suites whose `pytest_collection_finish` hook inspects the complete suite inventory, we
added a hook to FastAPI asserting `len(session.items) == 5222` exactly once per worker for both
runners. PyRN automatically switched to `collection_hook_scope = per_worker` and matched the
original FastAPI normalized IDs and outcomes in all 8 trials with 0 restarts (excluded from the
main totals above):

| Workers | pytest-xdist | PyRN without cache |
| ---: | ---: | ---: |
| 12 | 15.41 s | 18.33 s |
| 24 | 16.42 s | 20.74 s |

### Why the warm runs repeated tests

A warm run starts a fresh process against the previous `--cache` database with no edits. Because
PyRN's experimental `--cache` favors soundness over hit rate, all five full framework suites
declined reuse for specific recorded [cache diagnostics](caching.md):

- **Flask** dynamically mutated the pytest plugin registry; PyRN stopped cache-only tracing across
  the worker pool.
- **Rich** read the working directory at import time across every selected test; PyRN skipped
  cache-only tracing from the start.
- **Pydantic** loaded a plugin that iterated `os.environ` during startup; PyRN recorded this for
  every case and skipped detailed tracing for cache storage.
- **FastAPI** required session finalization before PyRN could accept cached results.
- **django-ray** registered Python audit callbacks that PyRN could not verify inside workers.

### Small suites and `--backend=auto` startup

With `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, CPython `3.12.16`, and `pytest 9.2.0` on 12 cores
(`CPUs 0–11`), we ran 5 alternated rounds starting from isolated cold directories and empty
`--cache-dir` paths (medians include run 1; neither tool used result caching):

| Cases (modules) | `python -m pytest -q` | `pyrn --quiet` (`--backend=auto`) | `pyrn --quiet --json-out` (`--backend=auto`) | `pyrn --quiet --backend=pytest` | `pyrn --quiet --backend=pytest --json-out` | `pyrn --quiet --backend=pyrn --json-out` | Auto worker budget |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 3 (1 mod) | 171.7 ms | 191.6 ms (`mode=pytest`) | 190.8 ms (`mode=pytest`) | 188.1 ms | 190.2 ms | 345.6 ms (`mode=cold`) | `1, 1, 1, 1, 1` |
| 240 (24 mods) | 294.7 ms | 530.8 ms (`mode=cold`) | 527.9 ms (`mode=cold`) | 395.6 ms | 398.0 ms | 539.1 ms (`mode=cold`) | `2, 1, 1, 1, 1` |

On the 3-case single-module suite, `--backend=auto` automatically delegated to the native `pytest`
backend (`mode=pytest`, `workers=1`), cutting startup overhead to **+19–20 ms** over plain
`python -m pytest -q` (**154 ms** faster than `--backend=pyrn`, with zero regression from
`--json-out`). On 24 modules (`240` cases), `--backend=auto` selected PyRN's worker pool
(`workers=[2, 1, 1, 1, 1]`), while explicit `--backend=pytest` completed in **395.6–398.0 ms**.

### Build, host, and controls (0.8.0)

- **PyRN build:** Built from release candidate commit
  [`46ff73e`](https://github.com/dariuszpanas/pyrn/commit/46ff73eb2181ba2ad4393258eac7452233db1eaa)
  via `cargo build --release --locked -p pyrn-cli` (`rustc 1.100.1`, `cargo 1.100.1`, `uv 0.13.15`;
  the subsequent release-prep commit changed only package version manifests and documentation).
  The [historical 0.7.0 run](#released-pyrn-070) below ran on a different VM instance—compare each
  release against its own same-host `pytest-xdist` controls.
- **Host / OS (December 17, 2026 UTC):** Dedicated Google Colab TPU `v5e1` instance (host CPUs
  only; TPU unused), Ubuntu 24.04.5 LTS (kernel `6.6.159+`), `AMD EPYC 7B13` with **12 physical
  cores (`0–11`) / 24 logical threads (`0–23`)**, `cgroup cpu.max = max 100000` (no CPU quota),
  47 GiB RAM, and 23 GiB `/dev/shm`. Commands ran one at a time pinned to identical CPUs.
- **Runtime & suite versions:** CPython `3.12.16`, `pytest 9.1.1` (Flask, Pydantic, FastAPI) or
  `pytest 9.2.0` (Rich, django-ray, small suites), and `pytest-xdist 3.8.0`, using the pinned
  [suite revisions](#results-by-suite) and [suite settings](#suite-settings) below plus `kubectl`
  v1.38.0 (`kustomize` v5.8.3) for django-ray.
- **Symmetric order & isolation:** Each suite and worker count ran `xdist_1`, `uncached_1`,
  `cold_1`, `warm_1`, `cold_2`, `warm_2`, `uncached_2`, `xdist_2` (plus 1x serial `pytest -n 0`
  with the same recorder at 12 workers). PyRN used `--role verify --tier strict` (adding
  `--cache --trace-granularity symbol` only on cold/warm pairs), with separate empty `--cache-dir`
  directories per uncached run and per cold/warm pair. An initial 24-worker django-ray series hit
  a 1-byte serialization flake (`decoded_bytes 1205 != 1206`) in `cold_2` and was replaced with a
  complete clean 8-run series.
- **100% parity across all 85 main runs:** Every run agreed identically on normalized test IDs and
  outcomes: **32,945 cases = 32,367 passed, 540 skipped, 38 xfailed, 0 failed, 0 errors** (`Flask`
  494 passed; `Rich` 956 passed, 25 skipped; `Pydantic` 13,055 passed, 481 skipped, 37 xfailed +
  3 skipped modules recorded separately; `FastAPI` 5,210 passed, 11 skipped, 1 xfailed + 9 skipped
  modules recorded separately; `django-ray` 12,652 passed, 23 skipped—5 more passing cases than
  the prior 545-skip 0.7.0 environment because optional extras were synced alongside `kubectl`).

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
