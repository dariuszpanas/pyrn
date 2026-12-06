#![forbid(unsafe_code)]

mod background_exception_tests;
mod bottleneck_diagnostics_tests;
mod collect_ignore_tests;
mod coverage_teardown_tests;
mod daemon_initial_conftest_tests;
mod daemon_lf_reruns_py311_tests;
mod daemon_marker_cache_tests;
mod daemon_pool_sharding_tests;
mod default_discovery_tests;
mod discovery_157_tests;
mod dynamic_taint_env_cas_tests;
mod env_fp_cache_tests;
mod integration_runner;
mod package_fixture_tests;
mod posix_isolation_permissions_tests;
mod pytest_addopts_cache_tests;
mod round2_runtime_tests;
mod round2_scheduler_tests;
mod round2_worker_tests;
mod scheduler_discovery_tests;
mod session_completion_tests;
mod supervisor_isolation_tests;
mod tia_asset_exec_tests;
mod worker_boot_overhead_tests;
mod worker_parity_tests;
mod worktree_cas_tests;
