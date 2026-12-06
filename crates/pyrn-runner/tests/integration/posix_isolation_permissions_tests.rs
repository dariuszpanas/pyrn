//! Security and multi-user isolation regression tests (`#147`):
//! - Per-UID default POSIX temp roots (`pyrn-<uid>`, `pr-<uid>`) and `0700` private directories
//! - Integrity, `0600` mode, and symlink-replace verification for `pyrn_worker_<hash>.py`
//! - 48-bit CSPRNG exclusive `WorkerSandbox` directories (`w<slot>-<12hex>`)
//! - Owner-only `0600` `daemon.json` state files, symlink/world-writable rejection, and loopback host enforcement

use pyrn_runner::{
    CacheLayout, DaemonRequest, DaemonResponse, DaemonServeConfig, DaemonStateFile,
    EMBEDDED_WORKER_PY, SlotRole, WorkerSandbox, daemon_status, daemon_stop, default_cache_root,
    prepare_short_sandbox_root, send_daemon_request, serve_daemon, short_sandbox_root,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

fn test_python() -> Option<String> {
    if let Ok(python) = std::env::var("PYRN_TEST_PYTHON")
        && !python.is_empty()
    {
        return Some(python);
    }
    ["python", "python3"]
        .into_iter()
        .find(|python| {
            std::process::Command::new(python)
                .args(["-c", "import pytest"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        })
        .map(str::to_owned)
}

#[test]
fn default_roots_and_48bit_exclusive_worker_sandboxes_are_isolated() {
    let cache_root = default_cache_root();
    let sandbox_root = short_sandbox_root();
    let cache_leaf = cache_root.file_name().unwrap().to_string_lossy();
    let sandbox_leaf = sandbox_root.file_name().unwrap().to_string_lossy();

    #[cfg(unix)]
    {
        assert!(
            cache_leaf.starts_with("pyrn-") && cache_leaf != "pyrn-cache",
            "Unix default_cache_root must be UID-namespaced, got {cache_root:?}"
        );
        assert!(
            sandbox_leaf.starts_with("pr-") && sandbox_leaf != "pr",
            "Unix short_sandbox_root must be UID-namespaced, got {sandbox_root:?}"
        );
        let prepared = prepare_short_sandbox_root().expect("prepare_short_sandbox_root");
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&prepared)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "prepared sandbox root must be 0700");
    }
    #[cfg(not(unix))]
    {
        assert_eq!(cache_leaf, "pyrn-cache");
        assert_eq!(sandbox_leaf, "pr");
        let _ = prepare_short_sandbox_root().expect("prepare_short_sandbox_root");
    }

    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path().join("sandboxes");
    let cov_dir = tmp.path().join("cov-shards");
    let mut seen = BTreeSet::new();
    let mut sandboxes = Vec::new();
    for _ in 0..32 {
        let sb = WorkerSandbox::create(&parent, 0, "w0-hermetic", Some(&cov_dir))
            .expect("create sandbox");
        let name = sb
            .tmp_dir
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let hex_part = name.strip_prefix("w0-").expect("w0- prefix");
        assert_eq!(
            hex_part.len(),
            12,
            "expected 48-bit (12-hex) entropy in {name}"
        );
        assert!(
            hex_part
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert!(seen.insert(name), "duplicate sandbox directory generated");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&sb.tmp_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "worker sandbox tmp_dir must be 0700");
        }
        sandboxes.push(sb);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_target = tmp.path().join("real_target");
        fs::create_dir_all(&real_target).unwrap();
        let sym_parent = tmp.path().join("sym_parent");
        symlink(&real_target, &sym_parent).unwrap();
        assert!(
            WorkerSandbox::create(&sym_parent, 0, "w0", None).is_err(),
            "symlinked sandbox parent must be rejected"
        );
    }
}

#[test]
fn cache_layout_verifies_worker_script_digest_permissions_and_rejects_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache_base = tmp.path().join("cache");
    fs::create_dir_all(&repo).unwrap();

    let layout = CacheLayout::prepare(
        Some(&cache_base),
        SlotRole::Verify,
        &repo,
        "python",
        "0123456789abcdef",
    )
    .expect("initial CacheLayout::prepare");
    assert_eq!(
        fs::read_to_string(&layout.worker_script).unwrap(),
        EMBEDDED_WORKER_PY
    );

    // 1. Tamper with different length -> must be healed atomically.
    fs::write(&layout.worker_script, "raise SystemExit('tampered')\n").unwrap();
    let healed_short = CacheLayout::prepare(
        Some(&cache_base),
        SlotRole::Verify,
        &repo,
        "python",
        "0123456789abcdef",
    )
    .expect("heal tampered short worker script");
    assert_eq!(
        fs::read_to_string(&healed_short.worker_script).unwrap(),
        EMBEDDED_WORKER_PY
    );

    // 2. Tamper with IDENTICAL byte length -> BLAKE3 check must catch and heal it!
    let mut same_len_tampered = EMBEDDED_WORKER_PY.as_bytes().to_vec();
    same_len_tampered[0] = if same_len_tampered[0] == b'#' {
        b' '
    } else {
        b'#'
    };
    fs::write(&layout.worker_script, &same_len_tampered).unwrap();
    let healed_same_len = CacheLayout::prepare(
        Some(&cache_base),
        SlotRole::Verify,
        &repo,
        "python",
        "0123456789abcdef",
    )
    .expect("heal same-length tampered worker script");
    assert_eq!(
        fs::read_to_string(&healed_same_len.worker_script).unwrap(),
        EMBEDDED_WORKER_PY
    );

    // 2b. Concurrent initial/tampered `CacheLayout::prepare` never creates an ENOENT unlink gap!
    let race_cache = tmp.path().join("race_cache");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let b = std::sync::Arc::clone(&barrier);
        let rc = race_cache.clone();
        let rp = repo.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            for _ in 0..8 {
                let l = CacheLayout::prepare(
                    Some(&rc),
                    SlotRole::Verify,
                    &rp,
                    "python",
                    "0123456789abcdef",
                )
                .expect("concurrent CacheLayout::prepare");
                let content = fs::read_to_string(&l.worker_script)
                    .expect("worker_script must never disappear mid-race");
                assert_eq!(content, EMBEDDED_WORKER_PY);
            }
        }));
    }
    for h in handles {
        h.join().expect("race thread succeeded");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        for dir in [&layout.project_dir, &layout.runtime_dir] {
            let mode = fs::symlink_metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "cache dir {dir:?} must be 0700");
        }
        let script_mode = fs::symlink_metadata(&layout.worker_script)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(script_mode, 0o600, "worker_script must be 0600");

        // 3. Widening worker_script permissions to 0644 triggers atomic 0600 re-materialization.
        fs::set_permissions(&layout.worker_script, fs::Permissions::from_mode(0o644)).unwrap();
        CacheLayout::prepare(
            Some(&cache_base),
            SlotRole::Verify,
            &repo,
            "python",
            "0123456789abcdef",
        )
        .expect("re-tighten 0644 worker_script");
        let re_mode = fs::symlink_metadata(&layout.worker_script)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(re_mode, 0o600);

        // 4. Planting a symlink at worker_script unlinks the symlink without modifying its target.
        let decoy = tmp.path().join("decoy.py");
        fs::write(&decoy, "DECOY = True\n").unwrap();
        fs::remove_file(&layout.worker_script).unwrap();
        symlink(&decoy, &layout.worker_script).unwrap();
        CacheLayout::prepare(
            Some(&cache_base),
            SlotRole::Verify,
            &repo,
            "python",
            "0123456789abcdef",
        )
        .expect("replace symlinked worker_script");
        assert!(
            !fs::symlink_metadata(&layout.worker_script)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&decoy).unwrap(), "DECOY = True\n");
        assert_eq!(
            fs::read_to_string(&layout.worker_script).unwrap(),
            EMBEDDED_WORKER_PY
        );

        // 5. Symlinked cache_base is rejected fail-closed.
        let sym_base = tmp.path().join("sym_cache_base");
        let real_base = tmp.path().join("real_cache_base");
        fs::create_dir_all(&real_base).unwrap();
        symlink(&real_base, &sym_base).unwrap();
        assert!(
            CacheLayout::prepare(
                Some(&sym_base),
                SlotRole::Verify,
                &repo,
                "python",
                "0123456789abcdef"
            )
            .is_err(),
            "symlinked cache_base must fail closed"
        );
    }
}

async fn wait_for_daemon(repo: &Path, cache: &Path, python: &str) {
    for _ in 0..100 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) =
            daemon_status(repo, python, SlotRole::Verify, Some(cache)).await
            && workers_total > 0
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("daemon did not become ready");
}

#[tokio::test]
async fn daemon_state_enforces_0600_permissions_rejects_symlinks_and_blocks_non_loopback_host() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/test_ok.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    if let Some(python) = test_python() {
        let cfg = DaemonServeConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            config_file: None,
            markers: None,
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cache.clone()),
            sqlite_template: false,
            extra_pytest_args: Vec::new(),
        };
        let handle = tokio::spawn(async move {
            serve_daemon(cfg).await.expect("serve daemon");
        });
        wait_for_daemon(&repo, &cache, &python).await;

        let layout = CacheLayout::prepare(Some(&cache), SlotRole::Verify, &repo, &python, "")
            .expect("layout");
        let meta = fs::symlink_metadata(&layout.daemon_state_path).expect("daemon.json metadata");
        assert!(!meta.file_type().is_symlink() && meta.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                meta.permissions().mode() & 0o777,
                0o600,
                "daemon.json containing bearer auth_token must be mode 0600"
            );
        }

        daemon_stop(&repo, &python, SlotRole::Verify, Some(&cache))
            .await
            .expect("stop daemon");
        tokio::time::timeout(Duration::from_secs(20), handle)
            .await
            .expect("daemon task joined")
            .unwrap();
    }

    // Verify non-loopback `host` in `daemon.json` is rejected before opening any TCP socket!
    let state_file = tmp.path().join("forged_daemon.json");
    let forged = serde_json::to_string_pretty(&DaemonStateFile {
        pid: 99999,
        host: "example.com".to_owned(),
        port: 9999,
        auth_token: "00112233445566778899aabbccddeeff".to_owned(),
        project_root: ".".to_owned(),
        role: SlotRole::Verify,
        workers: 1,
    })
    .unwrap();
    fs::write(&state_file, &forged).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&state_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let err = send_daemon_request(&state_file, |tok| DaemonRequest::Status { auth_token: tok })
        .await
        .expect_err("non-loopback host must fail closed");
    assert!(
        err.to_string().contains("non-loopback daemon host"),
        "unexpected error: {err:#}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        // World-writable `daemon.json` must be rejected.
        let loop_forged = forged.replace("example.com", "127.0.0.1");
        fs::write(&state_file, &loop_forged).unwrap();
        fs::set_permissions(&state_file, fs::Permissions::from_mode(0o666)).unwrap();
        let ww_err =
            send_daemon_request(&state_file, |tok| DaemonRequest::Status { auth_token: tok })
                .await
                .expect_err("world-writable daemon.json must fail closed");
        assert!(
            ww_err
                .to_string()
                .contains("refusing to read untrusted daemon state file"),
            "unexpected error: {ww_err:#}"
        );

        // Symlinked `daemon.json` must be rejected.
        fs::set_permissions(&state_file, fs::Permissions::from_mode(0o600)).unwrap();
        let sym_state = tmp.path().join("sym_daemon.json");
        symlink(&state_file, &sym_state).unwrap();
        let sym_err =
            send_daemon_request(&sym_state, |tok| DaemonRequest::Status { auth_token: tok })
                .await
                .expect_err("symlinked daemon.json must fail closed");
        assert!(
            sym_err
                .to_string()
                .contains("refusing to read symlink or non-file daemon state path"),
            "unexpected error: {sym_err:#}"
        );
    }
}
