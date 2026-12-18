# Benchmarks

## PyRN 0.8.1

With one worker per physical core (12 workers, pre-warmed `.pyc`), PyRN 0.8.1 ran **32,945 cases in 67.77 seconds**
without result caching, compared with **86.20 seconds** for `pytest-xdist` (**21.4% less time**,
**1.27x faster**, faster on **all five suites**) and **69.09 seconds** for same-host PyRN 0.8.0 (**-1.9%**).
With two workers per physical core (24 hardware threads), PyRN 0.8.1 uncached dropped to **63.94 seconds**
vs **91.44 seconds** for `pytest-xdist` (**30.1% less time**, **1.43x faster** across all five suites)
and **64.52 seconds** for same-host PyRN 0.8.0 (**-0.9%**).

Under experimental `--cache`, skipping `CALL` monitoring on tainted/cache-blocked runs and skipping
unchanged warm all-skipped trace rewrites cut 5-suite totals by **-10.0% cold / -10.1% warm** at 12 workers
and **-21.5% cold / -20.9% warm** at 24 workers vs PyRN 0.8.0 (led by FastAPI `-35%` to `-52%` and Pydantic
warm `cas_store_ms` `118–130 ms -> 37–44 ms`). On `django-ray --tia --cache`, PyRN 0.8.1 cut the 8-file
`django_db` subset **6.0x** (`38.03 s -> 6.33 s`) and completed the full 12,675-test suite in **36.84 s**
cold / **34.95 s** warm (`0` failures) where 0.8.0 timed out past `240 s`. All 60/60 `pyrn-081` matrix runs
and all targeted checks exited `0` with 100% normalized ID and outcome parity and **0 worker restarts**.

### One worker per core (12 workers, 0.8.1)

Times include startup, collection, execution, and report writing on CPUs `0–11` with `.pyc` and
pytest assertion-rewritten bytecode pre-warmed before Slot 1. All columns show the median of two
interleaved samples per suite; totals and savings use unrounded medians. All 12/12 workers executed
tests on every PyRN run with 0 restarts.

| Suite | Cases | `pytest-xdist` | `0.8.0` unc | `0.8.1` unc | `0.8.0` cold | `0.8.1` cold | `0.8.0` warm | `0.8.1` warm |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Flask | 494 | 1.30 s | 0.84 s | **0.76 s** | 1.02 s | **0.99 s** | 1.13 s | **1.09 s** |
| Rich | 981 | 3.48 s | 2.78 s | **2.65 s** | 2.89 s | **2.83 s** | **2.73 s** | 2.75 s |
| Pydantic | 13,573 | 20.41 s | 16.93 s | **15.30 s** | 18.00 s | **17.00 s** | **16.62 s** | 16.67 s |
| FastAPI | 5,222 | 15.25 s | 15.95 s | **15.08 s** | 25.47 s\* | **16.63 s** | 25.44 s | **16.26 s** |
| django-ray | 12,675 | 45.76 s | **32.59 s** | 33.98 s | **34.95 s** | 36.65 s | **33.67 s** | 34.79 s |
| **Total** | **32,945** | **86.20 s** | 69.09 s | **67.77 s** | 82.34 s | **74.11 s** | 79.59 s | **71.56 s** |

*\*One baseline `0.8.0` FastAPI cold sample (`25.39 s`) hit 1 transient test failure; the second sample passed (`25.56 s`). All 12/12 `0.8.1` FastAPI runs passed with `0` failures.*

- **12-worker savings vs `pytest-xdist`:** PyRN 0.8.1 uncached saved **18.44 s (-21.4%, 1.27x)**
  across all five suites (Flask `1.70x`, Rich `1.31x`, Pydantic `1.33x`, FastAPI `1.01x`, django-ray `1.35x`).
- **12-worker savings vs `0.8.0`:** **-1.32 s (-1.9%)** uncached, **-8.23 s (-10.0%)** cold `--cache`,
  and **-8.03 s (-10.1%)** warm `--cache`.

### Two workers per core (24 workers, 0.8.1)

Both runners used all 24 hardware threads (`CPUs 0–23`). All 24/24 workers executed tests on every
PyRN run with 0 restarts.

| Suite | `pytest-xdist` | `0.8.0` unc | `0.8.1` unc | `0.8.0` cold | `0.8.1` cold | `0.8.0` warm | `0.8.1` warm |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Flask | 1.87 s | 0.94 s | **0.94 s** | **1.23 s** | 1.24 s | 1.24 s | **1.20 s** |
| Rich | 3.90 s | 2.90 s | **2.85 s** | 3.11 s | **2.99 s** | **2.90 s** | 2.90 s |
| Pydantic | 23.57 s | 16.85 s | **16.45 s** | 18.69 s | **18.40 s** | 18.21 s | **18.20 s** |
| FastAPI | 16.12 s | 15.84 s | **15.67 s** | 36.88 s | **17.74 s** | 35.70 s | **17.81 s** |
| django-ray | 45.98 s | **27.99 s** | 28.04 s | **30.23 s** | 30.43 s | 29.23 s | **28.93 s** |
| **Total** | **91.44 s** | 64.52 s | **63.94 s** | 90.14 s | **70.80 s** | 87.27 s | **69.04 s** |

- **24-worker savings vs `pytest-xdist`:** PyRN 0.8.1 uncached saved **27.50 s (-30.1%, 1.43x)**
  across all five suites (Flask `1.99x`, Rich `1.37x`, Pydantic `1.43x`, FastAPI `1.03x`, django-ray `1.64x`).
- **24-worker savings vs `0.8.0`:** **-0.58 s (-0.9%)** uncached, **-19.34 s (-21.5%)** cold `--cache`,
  and **-18.23 s (-20.9%)** warm `--cache`. On `django-ray`, 3-tier `ordinary -> mixed -> pure-transactional`
  scheduling brought 24w uncached into a dead tie (`+0.05 s`) and beat 0.8.0 on warm `--cache` (`-0.30 s`)
  while enforcing full transactional isolation (`0` failures).

### Django `--tia --cache` and clean cacheable-suite reuse (0.8.1)

| Workload (12 workers on `CPUs 0–11`) | PyRN 0.8.0 | PyRN 0.8.1 | Baseline / Comparison |
| --- | ---: | ---: | --- |
| `django-ray` 8-file `django_db` subset (`535` tests, `--tia --cache --base HEAD`) | 38.03 s | **6.33 s** (`0` fails) | **6.0x faster** than `0.8.0` (`+0.02 s` vs `--cache`) |
| `django-ray` full (`12,675` tests, cold `--tia --cache --base HEAD`) | `>240 s` timeout (20 fails) | **36.84 s** (`0` fails) | **>6.5x faster** than `0.8.0` |
| `django-ray` full (`12,675` tests, warm `--tia --cache --base HEAD`, edited file) | — | **34.95 s** (`0` fails) | `db_setup_total_ms = 0.26 s`, `0` restarts |
| Clean cacheable pure-Python suite (`360` tests, 24 modules, warm `--cache`) | — | **0.147 s** (`360/360` hits) | **11.50x** vs `pytest-xdist` (`1.695 s`), **8.92x** vs uncached (`1.315 s`), `0` workers |

### Build, host, and controls (0.8.1)

- **PyRN builds:** Both binaries were compiled on the same host with `cargo build --release --locked -p pyrn-cli`
  (`rustc 1.100.1`, `cargo 1.100.1`, `uv 0.13.15`): `0.8.0` from [`b186751`](https://github.com/dariuszpanas/pyrn/commit/b18675119ce9a938adea679ba98607eea738ba3b)
  and `0.8.1` from [`88a3314`](https://github.com/dariuszpanas/pyrn/commit/88a3314979540e91641505104f38cd443dc3699c)
  (no Rust or Python runtime code changed between `88a3314` and the `v0.8.1` release; the clean cacheable
  360-test showcase ran on [`a6b6426`](https://github.com/dariuszpanas/pyrn/commit/a6b6426221d93a19ccbfe1cdee40c2d193499d6b)
  on an identical TPU `v5e1` host).
- **Host / OS (December 18, 2026 UTC):** Dedicated Google Colab TPU `v5e1` instance (host CPUs only;
  TPU unused), Ubuntu 24.04.5 LTS (`Linux 6.6.159+`), `AMD EPYC 7B13` with **12 physical cores (`0–11`) /
  24 logical threads (`0–23`)**, `cgroup cpu.max = max 100000` (unthrottled), 47 GiB RAM, 23 GiB `/dev/shm`.
- **Runtime, pre-warm, and symmetric order:** CPython `3.12.16`, `pytest 9.1.1` (Flask, Pydantic, FastAPI)
  or `pytest 9.2.0` (Rich, django-ray, clean cache showcase), and `pytest-xdist 3.8.0`. Prior to Slot 1 on
  every suite, both standard `.pyc` files (`python -m compileall -q -j 0`) and pytest assertion-rewritten
  `.pyc` files (untimed `pytest --collect-only -q`) were pre-warmed so Slot 1 (`xdist_1`) and Slot 14
  (`xdist_2`) ran on equal footing. Each suite and worker count ran the symmetric 14-slot interleaved sequence
  `xdist_1 -> 080_unc_1 -> 081_unc_1 -> 080_cold_1 -> 080_warm_1 -> 081_cold_1 -> 081_warm_1 -> 081_cold_2 -> 081_warm_2 -> 080_cold_2 -> 080_warm_2 -> 081_unc_2 -> 080_unc_2 -> xdist_2`
  with `--role verify --tier strict` (adding `--cache --trace-granularity symbol` on cold/warm pairs) and fresh
  empty `--cache-dir` paths per uncached run and per `(cold, warm)` pair.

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
  no Rust or Python runtime code changed between `46ff73e` and the `v0.8.0` release).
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
