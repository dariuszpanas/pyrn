//! Live interactive TTY progress indicator rendered on `stderr` during test execution.
//!
//! Automatically suppressed when `stderr` is not a TTY, or under `--plain`, `--json`, `--ndjson`,
//! `CI`/`GITHUB_ACTIONS`, or `TERM=dumb`/`unknown` so non-interactive pipes and structured outputs
//! remain 100% free of carriage-return or ANSI escape pollution.

use crate::protocol::TestOutcome;
use std::env;
use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SPINNER_FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const MIN_RENDER_INTERVAL_MS: u64 = 60;
const DEFAULT_PROGRESS_WIDTH: usize = 96;

/// Pure decision inputs governing whether live stderr progress is enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgressDecisionInputs {
    pub stderr_is_tty: bool,
    pub plain: bool,
    pub json: bool,
    pub ndjson: bool,
    pub ci_env: bool,
    pub dumb_term: bool,
}

/// Pure guard deciding whether live single-line stderr progress should be rendered.
#[must_use]
pub fn should_enable_live_progress(inputs: ProgressDecisionInputs) -> bool {
    inputs.stderr_is_tty
        && !inputs.plain
        && !inputs.json
        && !inputs.ndjson
        && !inputs.ci_env
        && !inputs.dumb_term
}

fn env_truthy(name: &str) -> bool {
    env::var(name).is_ok_and(|v| {
        let trimmed = v.trim();
        !trimmed.is_empty() && trimmed != "0" && !trimmed.eq_ignore_ascii_case("false")
    })
}

/// Detect whether the current CLI invocation should render live TTY progress on `stderr`.
#[must_use]
pub fn detect_live_progress_enabled(plain: bool, json: bool, ndjson: bool) -> bool {
    let dumb_term = env::var("TERM")
        .is_ok_and(|s| matches!(s.to_ascii_lowercase().as_str(), "dumb" | "unknown"));
    let ci_env = env_truthy("CI") || env_truthy("GITHUB_ACTIONS");
    should_enable_live_progress(ProgressDecisionInputs {
        stderr_is_tty: std::io::stderr().is_terminal(),
        plain,
        json,
        ndjson,
        ci_env,
        dumb_term,
    })
}

fn detect_progress_width() -> usize {
    env::var("TERMINAL_WIDTH")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .or_else(|| {
            env::var("COLUMNS")
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
        })
        .unwrap_or(DEFAULT_PROGRESS_WIDTH)
        .clamp(40, 140)
}

fn detect_use_color() -> bool {
    !env_truthy("NO_COLOR")
}

/// Immutable snapshot formatted into a single live progress line.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProgressSnapshot {
    pub elapsed_secs: f64,
    pub completed: usize,
    pub total_collected: usize,
    pub units_done: usize,
    pub units_total: usize,
    pub passed: usize,
    pub failed: usize,
    pub errors: usize,
    pub skipped: usize,
    pub xfailed: usize,
    pub xpassed: usize,
    pub active_workers: usize,
    pub total_workers: usize,
    pub latest_nodeid: Option<String>,
    pub collect_only: bool,
    pub spinner_frame: usize,
}

/// Format a single-line progress status string bounded to `max_width` visible characters.
#[must_use]
pub fn format_progress_line(snap: &ProgressSnapshot, max_width: usize, use_color: bool) -> String {
    let width = max_width.max(24);
    let spin = SPINNER_FRAMES[snap.spinner_frame % SPINNER_FRAMES.len()];

    if snap.collect_only {
        let plain = format!(
            "{spin} collecting {} tests  units {}/{}  w:{}/{}  {:.1}s",
            snap.total_collected,
            snap.units_done,
            snap.units_total.max(snap.units_done),
            snap.active_workers,
            snap.total_workers,
            snap.elapsed_secs.max(0.0),
        );
        let clipped = truncate_right(&plain, width);
        return if use_color {
            format!("\x1b[36m{clipped}\x1b[0m")
        } else {
            clipped
        };
    }

    let denom = snap.total_collected.max(snap.completed);
    let mut extras_plain = String::new();
    if snap.errors > 0 {
        extras_plain.push_str(&format!(" {} errors", snap.errors));
    }
    if snap.skipped > 0 {
        extras_plain.push_str(&format!(" {} skipped", snap.skipped));
    }
    if snap.xfailed > 0 {
        extras_plain.push_str(&format!(" {} xfailed", snap.xfailed));
    }
    if snap.xpassed > 0 {
        extras_plain.push_str(&format!(" {} xpassed", snap.xpassed));
    }
    let head_plain = format!(
        "{spin} {}/{}  {} passed {} failed{}  w:{}/{}  {:.1}s",
        snap.completed,
        denom,
        snap.passed,
        snap.failed,
        extras_plain,
        snap.active_workers,
        snap.total_workers,
        snap.elapsed_secs.max(0.0),
    );
    let head_len = head_plain.chars().count();

    let node_suffix = if head_len + 4 < width {
        snap.latest_nodeid
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|nid| truncate_nodeid(nid, width - head_len - 2))
    } else {
        None
    };

    if !use_color {
        let mut out = head_plain;
        if let Some(ref tail) = node_suffix {
            out.push_str("  ");
            out.push_str(tail);
        }
        return truncate_right(&out, width);
    }

    if head_len > width {
        let clipped = truncate_right(&head_plain, width);
        return format!("\x1b[36m{clipped}\x1b[0m");
    }

    let fail_color = if snap.failed > 0 {
        "\x1b[1;31m"
    } else {
        "\x1b[2m"
    };
    let mut extras_styled = String::new();
    if snap.errors > 0 {
        extras_styled.push_str(&format!(" \x1b[1;31m{} errors\x1b[0m", snap.errors));
    }
    if snap.skipped > 0 {
        extras_styled.push_str(&format!(" \x1b[33m{} skipped\x1b[0m", snap.skipped));
    }
    if snap.xfailed > 0 {
        extras_styled.push_str(&format!(" \x1b[33m{} xfailed\x1b[0m", snap.xfailed));
    }
    if snap.xpassed > 0 {
        extras_styled.push_str(&format!(" \x1b[1;33m{} xpassed\x1b[0m", snap.xpassed));
    }
    let mut styled = format!(
        "\x1b[36m{spin}\x1b[0m \x1b[1m{}/{}\x1b[0m  \x1b[32m{} passed\x1b[0m {fail_color}{} failed\x1b[0m{extras_styled}  \x1b[2mw:{}/{}  {:.1}s\x1b[0m",
        snap.completed,
        denom,
        snap.passed,
        snap.failed,
        snap.active_workers,
        snap.total_workers,
        snap.elapsed_secs.max(0.0),
    );
    if let Some(ref tail) = node_suffix {
        styled.push_str("  \x1b[2m");
        styled.push_str(tail);
        styled.push_str("\x1b[0m");
    }
    styled
}

fn truncate_right(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_owned();
    }
    if max_chars <= 1 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

fn truncate_nodeid(nodeid: &str, max_chars: usize) -> String {
    let count = nodeid.chars().count();
    if count <= max_chars {
        return nodeid.to_owned();
    }
    if max_chars <= 1 {
        return nodeid.chars().take(max_chars).collect();
    }
    // Keep the trailing `<file>::<test_name>` tail since it is the most informative part.
    let keep = max_chars - 1;
    let tail: String = nodeid.chars().skip(count.saturating_sub(keep)).collect();
    format!("…{tail}")
}

/// Thread-safe live stderr progress tracker shared across worker tasks.
pub struct LiveProgress {
    enabled: bool,
    use_color: bool,
    max_width: usize,
    collect_only: bool,
    total_workers: usize,
    units_total: usize,
    start: Instant,
    completed: AtomicUsize,
    total_collected: AtomicUsize,
    units_done: AtomicUsize,
    passed: AtomicUsize,
    failed: AtomicUsize,
    errors: AtomicUsize,
    skipped: AtomicUsize,
    xfailed: AtomicUsize,
    xpassed: AtomicUsize,
    active_workers: AtomicUsize,
    spinner_tick: AtomicUsize,
    last_render_ms: AtomicU64,
    rendered_any: AtomicBool,
    latest_nodeid: Mutex<Option<String>>,
    write_lock: Mutex<()>,
}

/// RAII guard decrementing `active_workers` when a worker finishes or aborts a unit.
pub struct WorkerBusyGuard {
    progress: Arc<LiveProgress>,
}

impl Drop for WorkerBusyGuard {
    fn drop(&mut self) {
        if self.progress.enabled {
            self.progress.active_workers.fetch_sub(1, Ordering::AcqRel);
            self.progress.render(false);
        }
    }
}

impl LiveProgress {
    /// Construct a new progress renderer (becomes a zero-overhead no-op when `enabled == false`).
    #[must_use]
    pub fn new(
        enabled: bool,
        total_workers: usize,
        units_total: usize,
        collect_only: bool,
        start: Instant,
    ) -> Self {
        Self {
            enabled,
            use_color: detect_use_color(),
            max_width: detect_progress_width(),
            collect_only,
            total_workers,
            units_total,
            start,
            completed: AtomicUsize::new(0),
            total_collected: AtomicUsize::new(0),
            units_done: AtomicUsize::new(0),
            passed: AtomicUsize::new(0),
            failed: AtomicUsize::new(0),
            errors: AtomicUsize::new(0),
            skipped: AtomicUsize::new(0),
            xfailed: AtomicUsize::new(0),
            xpassed: AtomicUsize::new(0),
            active_workers: AtomicUsize::new(0),
            spinner_tick: AtomicUsize::new(0),
            last_render_ms: AtomicU64::new(0),
            rendered_any: AtomicBool::new(false),
            latest_nodeid: Mutex::new(None),
            write_lock: Mutex::new(()),
        }
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Mark a worker active until the returned guard is dropped.
    pub fn worker_busy_guard(self: &Arc<Self>) -> WorkerBusyGuard {
        if self.enabled {
            self.active_workers.fetch_add(1, Ordering::AcqRel);
            self.render(false);
        }
        WorkerBusyGuard {
            progress: Arc::clone(self),
        }
    }

    pub fn on_unit_collected(&self, count: usize) {
        if !self.enabled {
            return;
        }
        self.total_collected.fetch_add(count, Ordering::Relaxed);
        self.render(false);
    }

    pub fn on_test_started(&self, nodeid: &str) {
        if !self.enabled {
            return;
        }
        if let Ok(mut g) = self.latest_nodeid.lock() {
            *g = Some(nodeid.to_owned());
        }
        self.render(false);
    }

    pub fn on_test_finished(&self, outcome: TestOutcome, nodeid: &str) {
        if !self.enabled {
            return;
        }
        self.completed.fetch_add(1, Ordering::Relaxed);
        match outcome {
            TestOutcome::Passed | TestOutcome::Cached | TestOutcome::Flaky => {
                self.passed.fetch_add(1, Ordering::Relaxed);
            }
            TestOutcome::Skipped => {
                self.skipped.fetch_add(1, Ordering::Relaxed);
            }
            TestOutcome::Xfailed => {
                self.xfailed.fetch_add(1, Ordering::Relaxed);
            }
            TestOutcome::Xpassed => {
                self.xpassed.fetch_add(1, Ordering::Relaxed);
            }
            TestOutcome::Error => {
                self.errors.fetch_add(1, Ordering::Relaxed);
            }
            TestOutcome::Failed | TestOutcome::TimedOut | TestOutcome::Crashed => {
                self.failed.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Ok(mut g) = self.latest_nodeid.lock() {
            *g = Some(nodeid.to_owned());
        }
        self.render(false);
    }

    pub fn on_unit_finished(&self) {
        if !self.enabled {
            return;
        }
        self.units_done.fetch_add(1, Ordering::Relaxed);
        self.render(false);
    }

    /// Periodic spinner/elapsed-time refresh while slow tests are executing.
    pub fn tick_render(&self) {
        if !self.enabled {
            return;
        }
        self.render(true);
    }

    /// Clear the active progress line from `stderr` before printing the final Rich summary.
    pub fn finish(&self) {
        if !self.enabled {
            return;
        }
        if let Ok(_guard) = self.write_lock.lock()
            && self.rendered_any.swap(false, Ordering::AcqRel)
        {
            let mut stderr = std::io::stderr().lock();
            let _ = write!(stderr, "\r\x1b[2K");
            let _ = stderr.flush();
        }
    }

    fn render(&self, force: bool) {
        let elapsed_ms = self.start.elapsed().as_millis() as u64;
        if !force {
            let prev = self.last_render_ms.load(Ordering::Relaxed);
            if prev != 0 && elapsed_ms.saturating_sub(prev) < MIN_RENDER_INTERVAL_MS {
                return;
            }
        }
        let Ok(_guard) = self.write_lock.lock() else {
            return;
        };
        let prev = self.last_render_ms.load(Ordering::Relaxed);
        if !force && prev != 0 && elapsed_ms.saturating_sub(prev) < MIN_RENDER_INTERVAL_MS {
            return;
        }
        self.last_render_ms
            .store(elapsed_ms.max(1), Ordering::Relaxed);
        let frame = self.spinner_tick.fetch_add(1, Ordering::Relaxed);

        let snap = ProgressSnapshot {
            elapsed_secs: self.start.elapsed().as_secs_f64(),
            completed: self.completed.load(Ordering::Relaxed),
            total_collected: self.total_collected.load(Ordering::Relaxed),
            units_done: self.units_done.load(Ordering::Relaxed),
            units_total: self.units_total,
            passed: self.passed.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            skipped: self.skipped.load(Ordering::Relaxed),
            xfailed: self.xfailed.load(Ordering::Relaxed),
            xpassed: self.xpassed.load(Ordering::Relaxed),
            active_workers: self.active_workers.load(Ordering::Relaxed),
            total_workers: self.total_workers,
            latest_nodeid: self.latest_nodeid.lock().ok().and_then(|g| g.clone()),
            collect_only: self.collect_only,
            spinner_frame: frame,
        };
        let line = format_progress_line(&snap, self.max_width, self.use_color);
        let mut stderr = std::io::stderr().lock();
        let _ = write!(stderr, "\r\x1b[2K{line}");
        let _ = stderr.flush();
        self.rendered_any.store(true, Ordering::Release);
    }
}

impl Drop for LiveProgress {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Lightweight client-side TTY spinner displayed while awaiting a `--daemon` RPC response.
pub struct DaemonProgressGuard {
    stop: Arc<AtomicBool>,
    rendered_any: Arc<AtomicBool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl DaemonProgressGuard {
    /// Start a live stderr spinner when `enabled == true`; returns a no-op guard otherwise.
    #[must_use]
    pub fn start(enabled: bool, collect_only: bool) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let rendered_any = Arc::new(AtomicBool::new(false));
        if !enabled {
            return Self {
                stop,
                rendered_any,
                task: None,
            };
        }

        let stop_bg = Arc::clone(&stop);
        let rendered_bg = Arc::clone(&rendered_any);
        let use_color = detect_use_color();
        let start = Instant::now();
        let label = if collect_only {
            "collecting via warm daemon"
        } else {
            "running via warm daemon"
        };
        let task = tokio::spawn(async move {
            let mut tick = 0usize;
            while !stop_bg.load(Ordering::Acquire) {
                let spin = SPINNER_FRAMES[tick % SPINNER_FRAMES.len()];
                tick = tick.wrapping_add(1);
                let elapsed = start.elapsed().as_secs_f64();
                let line = if use_color {
                    format!("\x1b[36m{spin}\x1b[0m {label}… \x1b[2m{elapsed:.1}s\x1b[0m")
                } else {
                    format!("{spin} {label}… {elapsed:.1}s")
                };
                if !stop_bg.load(Ordering::Acquire) {
                    let mut stderr = std::io::stderr().lock();
                    let _ = write!(stderr, "\r\x1b[2K{line}");
                    let _ = stderr.flush();
                    rendered_bg.store(true, Ordering::Release);
                }
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
        });
        Self {
            stop,
            rendered_any,
            task: Some(task),
        }
    }

    /// Stop the spinner task and clear the stderr progress line cleanly.
    pub fn finish(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
        if self.rendered_any.swap(false, Ordering::AcqRel) {
            let mut stderr = std::io::stderr().lock();
            let _ = write!(stderr, "\r\x1b[2K");
            let _ = stderr.flush();
        }
    }
}

impl Drop for DaemonProgressGuard {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' && chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if c.is_ascii_alphabetic() {
                        break;
                    }
                }
                continue;
            }
            out.push(ch);
        }
        out
    }

    #[test]
    fn suppression_guards_disable_progress_for_non_tty_plain_json_ndjson_ci_and_dumb_term() {
        let interactive = ProgressDecisionInputs {
            stderr_is_tty: true,
            plain: false,
            json: false,
            ndjson: false,
            ci_env: false,
            dumb_term: false,
        };
        assert!(should_enable_live_progress(interactive));

        assert!(!should_enable_live_progress(ProgressDecisionInputs {
            stderr_is_tty: false,
            ..interactive
        }));
        assert!(!should_enable_live_progress(ProgressDecisionInputs {
            plain: true,
            ..interactive
        }));
        assert!(!should_enable_live_progress(ProgressDecisionInputs {
            json: true,
            ..interactive
        }));
        assert!(!should_enable_live_progress(ProgressDecisionInputs {
            ndjson: true,
            ..interactive
        }));
        assert!(!should_enable_live_progress(ProgressDecisionInputs {
            ci_env: true,
            ..interactive
        }));
        assert!(!should_enable_live_progress(ProgressDecisionInputs {
            dumb_term: true,
            ..interactive
        }));
    }

    #[test]
    fn format_progress_line_truncates_long_nodeid_and_respects_no_color_and_counts() {
        let snap = ProgressSnapshot {
            elapsed_secs: 4.25,
            completed: 18,
            total_collected: 42,
            units_done: 3,
            units_total: 8,
            passed: 15,
            failed: 2,
            errors: 0,
            skipped: 1,
            xfailed: 0,
            xpassed: 0,
            active_workers: 4,
            total_workers: 6,
            latest_nodeid: Some(
                "tests/deeply/nested/integration/test_super_long_module_name.py::TestSuite::test_long_case_name[param-alpha]".to_owned(),
            ),
            collect_only: false,
            spinner_frame: 2,
        };

        let no_color = format_progress_line(&snap, 80, false);
        assert!(
            !no_color.contains('\x1b'),
            "NO_COLOR progress must contain zero ANSI escapes: {no_color:?}"
        );
        assert!(
            no_color.chars().count() <= 80,
            "visible width {} exceeded 80: {no_color}",
            no_color.chars().count()
        );
        assert!(no_color.contains("18/42"));
        assert!(no_color.contains("15 passed"));
        assert!(no_color.contains("2 failed"));
        assert!(no_color.contains("1 skipped"));
        assert!(no_color.contains("w:4/6"));
        assert!(no_color.contains("4.2s") || no_color.contains("4.3s"));
        assert!(no_color.contains('…'));

        let colored = format_progress_line(&snap, 80, true);
        assert!(colored.contains("\x1b["));
        let visible = strip_ansi(&colored);
        assert!(
            visible.chars().count() <= 80,
            "colored visible width {} exceeded 80: {visible}",
            visible.chars().count()
        );

        let collect_snap = ProgressSnapshot {
            collect_only: true,
            total_collected: 75,
            units_done: 2,
            units_total: 5,
            active_workers: 2,
            total_workers: 4,
            elapsed_secs: 0.8,
            ..ProgressSnapshot::default()
        };
        let collect_line = format_progress_line(&collect_snap, 80, false);
        assert!(collect_line.contains("collecting 75 tests"));
        assert!(collect_line.contains("units 2/5"));

        let xfail_snap = ProgressSnapshot {
            completed: 5,
            total_collected: 5,
            passed: 1,
            failed: 1,
            errors: 1,
            skipped: 0,
            xfailed: 1,
            xpassed: 1,
            active_workers: 1,
            total_workers: 1,
            ..ProgressSnapshot::default()
        };
        let xfail_line = format_progress_line(&xfail_snap, 120, false);
        assert!(xfail_line.contains("1 errors"), "{xfail_line}");
        assert!(xfail_line.contains("1 xfailed"), "{xfail_line}");
        assert!(xfail_line.contains("1 xpassed"), "{xfail_line}");
    }
}
