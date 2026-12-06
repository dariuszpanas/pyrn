//! Linux/macOS integration tests for Unix standalone `pyrn self update` error propagation,
//! installer completeness validation, private temporary directory cleanup, and control flow
//! (issue #121).

use serde_json::Value;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::Duration;

const SUCCESS_MSG: &str = "Updated standalone pyrn installation via verified release installer.";
const EXPECTED_URL: &str = "https://dariuszpanas.github.io/pyrn/install.sh";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn run_output_retry_busy(cmd: &mut Command, context: &str) -> Output {
    for attempt in 0..10 {
        match cmd.output() {
            Ok(out) => return out,
            Err(err) if err.raw_os_error() == Some(26) && attempt < 9 => {
                // ETXTBSY can transiently occur on Linux immediately after copying an executable.
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => panic!("{context}: {err}"),
        }
    }
    unreachable!("loop either returns or panics on last attempt")
}

fn write_executable_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("chmod {}: {e}", path.display()));
}

fn assert_dir_empty(dir: &Path, context: &str) {
    let entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{context}: read_dir {}: {e}", dir.display()))
        .flatten()
        .map(|e| e.path())
        .collect();
    assert!(
        entries.is_empty(),
        "{context}: expected {} to have zero leftover temporary entries, found: {:?}",
        dir.display(),
        entries
    );
}

fn fake_curl_script() -> &'static str {
    r#"#!/bin/sh
set -eu

out=""
saw_fail=0
proto=""
proto_redir=""
url=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --fail|-f|-fsSL)
            saw_fail=1
            shift
            ;;
        --silent|--show-error|--location)
            shift
            ;;
        --proto)
            proto="$2"
            shift 2
            ;;
        --proto-redir)
            proto_redir="$2"
            shift 2
            ;;
        --connect-timeout|--max-time|--max-redirs|--max-filesize)
            shift 2
            ;;
        --output|-o)
            out="$2"
            shift 2
            ;;
        -*)
            shift
            ;;
        *)
            url="$1"
            shift
            ;;
    esac
done

[ -n "$out" ] || { printf 'fake curl: missing --output/-o\n' >&2; exit 90; }

mode="${FAKE_CURL_MODE:-}"
case "$mode" in
    http_error)
        printf 'curl: (22) The requested URL returned error: 404\n' >&2
        exit 22
        ;;
    dns_error)
        printf 'curl: (6) Could not resolve host: dariuszpanas.github.io\n' >&2
        exit 6
        ;;
    tls_partial_error)
        cat > "$out" <<'EOF'
#!/bin/sh
printf 'SHOULD_NOT_RUN\n' > "$TEST_MARKER"
EOF
        printf 'curl: (60) SSL certificate problem\n' >&2
        exit 60
        ;;
    empty)
        : > "$out"
        exit 0
        ;;
    whitespace)
        printf '   \n\t\r\n  ' > "$out"
        exit 0
        ;;
    comment_only)
        printf '#!/bin/sh\n# installer header only\n' > "$out"
        exit 0
        ;;
    html_error)
        printf '<!DOCTYPE html><html><body>502 Bad Gateway</body></html>\n' > "$out"
        exit 0
        ;;
    syntax_truncated)
        cat > "$out" <<'EOF'
#!/bin/sh
printf 'SHOULD_NOT_RUN\n' > "$TEST_MARKER"
if [ -n "${PYRN_INSTALL_DIR:-}" ]; then
  printf 'unclosed block\n'
EOF
        exit 0
        ;;
    truncated_real_install_sh)
        head -n 52 "$REAL_INSTALL_SH" > "$out"
        exit 0
        ;;
    installer_fails)
        cat > "$out" <<'EOF'
#!/bin/sh
printf 'simulated installer failure\n' >&2
exit 42
EOF
        exit 0
        ;;
    success_control)
        [ "$saw_fail" = 1 ] || { printf 'fake curl: missing --fail/-f\n' >&2; exit 91; }
        [ "$proto" = "=https" ] || { printf 'fake curl: unexpected --proto=%s\n' "$proto" >&2; exit 92; }
        [ "$proto_redir" = "=https" ] || { printf 'fake curl: unexpected --proto-redir=%s\n' "$proto_redir" >&2; exit 93; }
        [ "$url" = "https://dariuszpanas.github.io/pyrn/install.sh" ] || {
            printf 'fake curl: unexpected url=%s\n' "$url" >&2
            exit 94
        }
        if [ "${VERIFY_PRIVATE_PERMS:-0}" = 1 ]; then
            out_dir=$(dirname "$out")
            case "$out_dir" in
                "${TMPDIR%/}"/*) ;;
                *) printf 'fake curl: output dir %s not under TMPDIR %s\n' "$out_dir" "$TMPDIR" >&2; exit 95 ;;
            esac
            dir_perm=$(ls -ld "$out_dir" | awk '{print $1}')
            file_perm=$(ls -ld "$out" | awk '{print $1}')
            case "$dir_perm" in
                drwx------*) ;;
                *) printf 'fake curl: expected 0700 dir, got %s\n' "$dir_perm" >&2; exit 96 ;;
            esac
            case "$file_perm" in
                -rw-------*) ;;
                *) printf 'fake curl: expected 0600 file, got %s\n' "$file_perm" >&2; exit 97 ;;
            esac
        fi
        cat > "$out" <<'EOF'
#!/bin/sh
set -eu
printf 'dir=%s\nver=%s\nlauncher=%s\n' \
    "${PYRN_INSTALL_DIR:-}" \
    "${PYRN_VERSION:-}" \
    "${PYRN_LAUNCHER_BINARY:-}" > "$TEST_MARKER"
EOF
        exit 0
        ;;
    *)
        printf 'fake curl: unknown FAKE_CURL_MODE=%s\n' "$mode" >&2
        exit 99
        ;;
esac
"#
}

struct UnixStandaloneFixture {
    _root: tempfile::TempDir,
    standalone_dir: PathBuf,
    standalone_exe: PathBuf,
    original_bytes: Vec<u8>,
    tmp_dir: PathBuf,
    test_path: String,
    marker_path: PathBuf,
    real_install_sh: PathBuf,
}

impl UnixStandaloneFixture {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("temp fixture root");
        let standalone_dir = root.path().join("standalone-bin");
        let fake_bin = root.path().join("fake-bin");
        let tmp_dir = root.path().join("tmp");
        fs::create_dir_all(&standalone_dir).expect("create standalone dir");
        fs::create_dir_all(&fake_bin).expect("create fake-bin dir");
        fs::create_dir_all(&tmp_dir).expect("create isolated TMPDIR");

        let standalone_exe = standalone_dir.join("pyrn");
        fs::copy(env!("CARGO_BIN_EXE_pyrn"), &standalone_exe).expect("copy pyrn binary");
        crate::write_standalone_receipt(&standalone_exe, env!("CARGO_PKG_VERSION"));
        let original_bytes = fs::read(&standalone_exe).expect("read copied pyrn binary");

        let fake_curl = fake_bin.join("curl");
        write_executable_script(&fake_curl, fake_curl_script());

        let test_path = format!("{}:/usr/bin:/bin", fake_bin.display());
        let marker_path = root.path().join("marker.txt");
        let real_install_sh = workspace_root().join("docs").join("install.sh");
        assert!(
            real_install_sh.is_file(),
            "docs/install.sh must exist at {}",
            real_install_sh.display()
        );

        Self {
            _root: root,
            standalone_dir,
            standalone_exe,
            original_bytes,
            tmp_dir,
            test_path,
            marker_path,
            real_install_sh,
        }
    }

    fn run_update(&self, mode: &str, extra_args: &[&str]) -> Output {
        let _ = fs::remove_file(&self.marker_path);
        let mut cmd = Command::new(&self.standalone_exe);
        cmd.arg("--plain")
            .args(["self", "update"])
            .args(extra_args)
            .env("PATH", &self.test_path)
            .env("TMPDIR", &self.tmp_dir)
            .env("FAKE_CURL_MODE", mode)
            .env("TEST_MARKER", &self.marker_path)
            .env("REAL_INSTALL_SH", &self.real_install_sh);
        run_output_retry_busy(&mut cmd, &format!("pyrn self update ({mode})"))
    }
}

#[test]
fn unix_standalone_self_update_propagates_download_and_installer_failures_and_succeeds_on_control()
{
    let fx = UnixStandaloneFixture::new();

    let failure_cases = [
        ("http_error", "curl"),
        ("dns_error", "curl"),
        ("tls_partial_error", "curl"),
        ("empty", "empty"),
        ("whitespace", "whitespace"),
        ("comment_only", "no executable"),
        ("html_error", "HTML/XML"),
        ("syntax_truncated", "sh -n"),
        ("truncated_real_install_sh", "truncated"),
        ("installer_fails", "exited with status"),
    ];

    for (mode, expected_stderr_fragment) in failure_cases {
        let out = fx.run_update(mode, &[]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stderr_flat = stderr
            .replace('│', " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");

        assert!(
            !out.status.success(),
            "mode '{mode}' must fail self update, got exit 0:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            !stdout.contains(SUCCESS_MSG) && !stderr.contains(SUCCESS_MSG),
            "mode '{mode}' must never emit success message:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stderr_flat
                .to_ascii_lowercase()
                .contains(&expected_stderr_fragment.to_ascii_lowercase()),
            "mode '{mode}' stderr should mention '{expected_stderr_fragment}':\n{stderr}"
        );
        assert!(
            !fx.marker_path.exists(),
            "mode '{mode}' must never partially execute an unverified or failed installer"
        );
        assert_dir_empty(&fx.tmp_dir, &format!("after failure mode '{mode}'"));
        assert_eq!(
            fs::read(&fx.standalone_exe).expect("read executable after failure"),
            fx.original_bytes,
            "mode '{mode}' must leave existing executable intact"
        );
    }

    // Successful control: verifies HTTPS-only curl flags, private 0700/0600 staging,
    // PYRN_INSTALL_DIR/PYRN_VERSION forwarding, PYRN_LAUNCHER_* stripping, success message,
    // and full temporary directory cleanup.
    let _ = fs::remove_file(&fx.marker_path);
    let mut ok_cmd = Command::new(&fx.standalone_exe);
    ok_cmd
        .args(["--plain", "self", "update", "--version", "v0.4.1"])
        .env("PATH", &fx.test_path)
        .env("TMPDIR", &fx.tmp_dir)
        .env("FAKE_CURL_MODE", "success_control")
        .env("VERIFY_PRIVATE_PERMS", "1")
        .env("TEST_MARKER", &fx.marker_path)
        .env("REAL_INSTALL_SH", &fx.real_install_sh)
        .env("PYRN_LAUNCHER_BINARY", "/spoofed/bin/pyrn");
    let ok_out = run_output_retry_busy(&mut ok_cmd, "pyrn self update success_control");
    let ok_stdout = String::from_utf8_lossy(&ok_out.stdout);
    let ok_stderr = String::from_utf8_lossy(&ok_out.stderr);
    assert!(
        ok_out.status.success(),
        "control self update failed:\nstdout:\n{ok_stdout}\nstderr:\n{ok_stderr}"
    );
    assert!(
        ok_stdout.contains(SUCCESS_MSG),
        "control self update must emit success message, got:\nstdout:\n{ok_stdout}\nstderr:\n{ok_stderr}"
    );
    assert_dir_empty(&fx.tmp_dir, "after successful control update");

    let marker = fs::read_to_string(&fx.marker_path).expect("read control installer marker");
    let expected_dir = fs::canonicalize(&fx.standalone_dir).expect("canonicalize standalone dir");
    let actual_dir_raw = marker
        .lines()
        .find_map(|l| l.strip_prefix("dir="))
        .unwrap_or_else(|| panic!("missing dir= in marker:\n{marker}"));
    let actual_dir = fs::canonicalize(actual_dir_raw)
        .unwrap_or_else(|e| panic!("canonicalize dir '{actual_dir_raw}': {e}"));
    assert_eq!(actual_dir, expected_dir);
    assert!(
        marker.lines().any(|l| l == "ver=0.4.1"),
        "expected bare ver=0.4.1 in marker:\n{marker}"
    );
    assert!(
        marker.lines().any(|l| l == "launcher="),
        "expected stripped PYRN_LAUNCHER_BINARY in marker:\n{marker}"
    );
}

#[test]
fn unix_standalone_self_update_fails_cleanly_when_curl_is_missing() {
    let fx = UnixStandaloneFixture::new();
    let only_sh_dir = fx._root.path().join("only-sh");
    fs::create_dir_all(&only_sh_dir).expect("create only-sh dir");
    symlink("/bin/sh", only_sh_dir.join("sh")).expect("symlink /bin/sh");

    let mut cmd = Command::new(&fx.standalone_exe);
    cmd.args(["--plain", "self", "update"])
        .env("PATH", &only_sh_dir)
        .env("TMPDIR", &fx.tmp_dir);
    let out = run_output_retry_busy(&mut cmd, "pyrn self update without curl");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stderr_flat = stderr
        .replace('│', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    assert!(!out.status.success(), "missing curl must fail self update");
    assert!(!stdout.contains(SUCCESS_MSG) && !stderr.contains(SUCCESS_MSG));
    assert!(
        stderr_flat.contains("curl") && stderr_flat.contains("was not found on PATH"),
        "expected missing-curl guidance in stderr:\n{stderr}"
    );
    assert_dir_empty(&fx.tmp_dir, "after missing curl failure");
    assert_eq!(
        fs::read(&fx.standalone_exe).expect("read executable"),
        fx.original_bytes
    );
}

#[test]
fn unix_standalone_status_update_hint_propagates_download_failure_without_pipefail() {
    let fx = UnixStandaloneFixture::new();

    let mut status_cmd = Command::new(&fx.standalone_exe);
    status_cmd
        .args(["self", "status", "--json"])
        .env("PATH", &fx.test_path)
        .env("TMPDIR", &fx.tmp_dir);
    let status_out = run_output_retry_busy(&mut status_cmd, "self status --json");
    assert!(
        status_out.status.success(),
        "self status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let root: Value = serde_json::from_slice(&status_out.stdout).expect("parse self status json");
    let hint = root["status"]["update_hint"]
        .as_str()
        .expect("update_hint string");
    assert!(hint.contains(EXPECTED_URL), "hint missing URL: {hint}");
    assert!(!hint.contains("| sh"), "hint must not pipe to sh: {hint}");
    assert!(
        !hint.contains("pipefail"),
        "hint must not depend on pipefail: {hint}"
    );

    // Executing the exact status hint via POSIX `/bin/sh` propagates curl exit 22 and cleans TMPDIR.
    let fail_out = Command::new("/bin/sh")
        .args(["-c", hint])
        .env("PATH", &fx.test_path)
        .env("TMPDIR", &fx.tmp_dir)
        .env("FAKE_CURL_MODE", "http_error")
        .output()
        .expect("run status hint with http_error");
    assert_eq!(
        fail_out.status.code(),
        Some(22),
        "status hint must propagate curl exit 22, got {:?}\nstderr: {}",
        fail_out.status,
        String::from_utf8_lossy(&fail_out.stderr)
    );
    assert_dir_empty(&fx.tmp_dir, "after status hint http_error");

    // Empty download must also fail cleanly via the status hint.
    let empty_out = Command::new("/bin/sh")
        .args(["-c", hint])
        .env("PATH", &fx.test_path)
        .env("TMPDIR", &fx.tmp_dir)
        .env("FAKE_CURL_MODE", "empty")
        .output()
        .expect("run status hint with empty body");
    assert!(
        !empty_out.status.success(),
        "status hint must reject empty installer body"
    );
    assert_dir_empty(&fx.tmp_dir, "after status hint empty");

    // Successful control passes via the status hint and cleans TMPDIR.
    let _ = fs::remove_file(&fx.marker_path);
    let ok_out = Command::new("/bin/sh")
        .args(["-c", hint])
        .env("PATH", &fx.test_path)
        .env("TMPDIR", &fx.tmp_dir)
        .env("FAKE_CURL_MODE", "success_control")
        .env("TEST_MARKER", &fx.marker_path)
        .output()
        .expect("run status hint with success_control");
    assert!(
        ok_out.status.success(),
        "status hint control failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(
        fx.marker_path.is_file(),
        "status hint control must execute installer"
    );
    assert_dir_empty(&fx.tmp_dir, "after status hint success_control");
}
