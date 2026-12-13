//! Interactive redraws and line-oriented CI progress on stderr.

use crate::protocol::{TestOutcome, TestRecord};
use crate::terminal::{output_width, wrap_result};
use std::collections::{BTreeMap, HashMap};
use std::env;
use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

const SPINNER_FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const MIN_RENDER_INTERVAL_MS: u64 = 60;
const SPINNER_INTERVAL: Duration = Duration::from_millis(120);
const LOG_INTERVAL: Duration = Duration::from_secs(5);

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

/// Detect a non-interactive destination. The CLI also checks the selected output mode.
#[must_use]
pub fn detect_log_progress_enabled() -> bool {
    !detect_live_progress_enabled(false, false, false)
}

fn detect_use_color() -> bool {
    !env_truthy("NO_COLOR")
}

/// One run's line-oriented progress. Clones share elapsed time and the set of
/// verbose outcomes actually written, including across cache fallback passes.
#[derive(Clone, Debug)]
pub struct LogProgress {
    start: Instant,
    streamed: Option<Arc<Mutex<HashMap<String, TestOutcome>>>>,
}

impl LogProgress {
    #[must_use]
    pub fn new(verbose: bool) -> Self {
        Self {
            start: Instant::now(),
            streamed: verbose.then(Default::default),
        }
    }

    /// Leave late cache hits, resolved retries and synthetic errors for the
    /// final report. A changed outcome must always be shown again.
    #[must_use]
    pub fn was_streamed(&self, record: &TestRecord) -> bool {
        self.streamed.as_ref().is_some_and(|rows| {
            rows.lock()
                .is_ok_and(|rows| rows.get(&record.nodeid) == Some(&record.outcome))
        })
    }

    pub(crate) fn fallback(&self) {
        self.status("rerunning selection without cached results");
    }

    fn status(&self, message: &str) {
        let elapsed = self.start.elapsed().as_secs_f64();
        write_line(
            &mut std::io::stderr().lock(),
            &format!("pyrn [{elapsed:.1}s] {message}"),
        );
    }

    fn result(
        &self,
        writer: &mut impl Write,
        outcome: TestOutcome,
        nodeid: &str,
        duration_ms: f64,
        width: usize,
    ) {
        let Some(rows) = &self.streamed else { return };
        let elapsed = self.start.elapsed().as_secs_f64();
        let line = format_result(elapsed, nodeid, outcome, duration_ms, width);
        if write_line(writer, &line)
            && let Ok(mut rows) = rows.lock()
        {
            rows.insert(nodeid.to_owned(), outcome);
        }
    }
}

fn write_line(writer: &mut impl Write, line: &str) -> bool {
    writeln!(writer, "{line}")
        .and_then(|()| writer.flush())
        .is_ok()
}

/// Keep parameter IDs readable without allowing embedded controls or line breaks.
#[must_use]
pub fn safe_nodeid(nodeid: &str) -> String {
    let mut text = String::with_capacity(nodeid.len());
    for ch in nodeid.chars() {
        if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
            text.extend(ch.escape_default());
        } else {
            text.push(ch);
        }
    }
    text
}

fn format_result(
    elapsed: f64,
    nodeid: &str,
    outcome: TestOutcome,
    duration_ms: f64,
    width: usize,
) -> String {
    let label = match outcome {
        TestOutcome::TimedOut => "TIMED OUT".to_owned(),
        TestOutcome::Xfailed => "XFAIL".to_owned(),
        TestOutcome::Xpassed => "XPASS".to_owned(),
        other => other.as_str().to_ascii_uppercase(),
    };
    let nodeid = safe_nodeid(nodeid);
    wrap_result(
        &format!("pyrn [{elapsed:.1}s] {nodeid}"),
        &label,
        &format!("({duration_ms:.1}ms)"),
        width,
    )
    .concat()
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
    let head_len = head_plain.width();

    let node_suffix = if head_len + 4 < width {
        snap.latest_nodeid
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|nid| truncate_nodeid(&safe_nodeid(nid), width - head_len - 2))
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

fn truncate_right(text: &str, width: usize) -> String {
    if text.width() <= width {
        return text.to_owned();
    }
    let mut used = 1;
    for (index, grapheme) in text.grapheme_indices(true) {
        used += grapheme.width();
        if used > width {
            return format!("{}…", &text[..index]);
        }
    }
    text.to_owned()
}

fn truncate_nodeid(nodeid: &str, width: usize) -> String {
    if nodeid.width() <= width {
        return nodeid.to_owned();
    }
    // Keep the trailing `<file>::<test_name>` tail since it is the most informative part.
    let mut used = 1;
    for (index, grapheme) in nodeid.grapheme_indices(true).rev() {
        used += grapheme.width();
        if used > width {
            return format!("…{}", &nodeid[index + grapheme.len()..]);
        }
    }
    nodeid.to_owned()
}

/// Thread-safe live stderr progress tracker shared across worker tasks.
pub struct LiveProgress {
    enabled: bool,
    log: Option<LogProgress>,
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
    finished: AtomicBool,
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
            log: None,
            use_color: detect_use_color(),
            max_width: output_width(true),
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
            finished: AtomicBool::new(false),
            latest_nodeid: Mutex::new(None),
            write_lock: Mutex::new(()),
        }
    }

    pub(crate) fn for_run(
        cfg: &crate::RunConfig,
        workers: usize,
        units: usize,
        start: Instant,
    ) -> Self {
        let enabled = !cfg.ndjson && (cfg.live_progress || cfg.log_progress.is_some());
        let mut progress = Self::new(enabled, workers, units, cfg.collect_only, start);
        if enabled && let Some(log) = &cfg.log_progress {
            let action = if cfg.collect_only {
                "collecting"
            } else {
                "running"
            };
            log.status(&format!("{action} | units {units} | workers {workers}"));
            progress.log = Some(log.clone());
        }
        progress
    }

    pub(crate) fn tick_interval(&self) -> Duration {
        if self.log.is_some() {
            LOG_INTERVAL
        } else {
            SPINNER_INTERVAL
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
        if !self.enabled || self.log.is_some() {
            return;
        }
        if let Ok(mut g) = self.latest_nodeid.lock() {
            *g = Some(nodeid.to_owned());
        }
        self.render(false);
    }

    pub fn on_test_finished(&self, outcome: TestOutcome, nodeid: &str) {
        self.on_worker_result(outcome, nodeid, 0.0, false);
    }

    // TTY progress already counted the original attempt. For line-oriented logs
    // keep only the latest outcome per case until inline verification finishes.
    pub(crate) fn record_inline_retry(
        &self,
        pending: &mut BTreeMap<String, (TestOutcome, f64)>,
        record: &TestRecord,
    ) {
        if self.log.is_some() {
            pending.insert(record.nodeid.clone(), (record.outcome, record.total_ms));
        }
    }

    pub(crate) fn on_worker_result(
        &self,
        outcome: TestOutcome,
        nodeid: &str,
        duration_ms: f64,
        deferred: bool,
    ) {
        if !self.enabled {
            return;
        }
        if let Some(log) = &self.log {
            // Cache decisions may still be invalidated. Failed attempts can become flaky.
            if outcome == TestOutcome::Cached || deferred || self.finished.load(Ordering::Relaxed) {
                return;
            }
            // Routine CI updates need only the counters. Serialize individual
            // verbose rows with their status so the counts follow the output.
            let verbose = log.streamed.is_some();
            if !verbose && !self.advance_log(outcome) {
                return;
            }
            let Ok(_guard) = self.write_lock.lock() else {
                return;
            };
            if self.finished.load(Ordering::Relaxed) {
                return;
            }
            if verbose {
                let show_status = self.advance_log(outcome);
                log.result(
                    &mut std::io::stderr(),
                    outcome,
                    nodeid,
                    duration_ms,
                    self.max_width,
                );
                if !show_status {
                    return;
                }
            }
            self.log_status(log);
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
            other => {
                self.record_problem(other);
            }
        }
        if let Ok(mut g) = self.latest_nodeid.lock() {
            *g = Some(nodeid.to_owned());
        }
        self.render(false);
    }

    fn record_problem(&self, outcome: TestOutcome) -> bool {
        match outcome {
            TestOutcome::Error => self.errors.fetch_add(1, Ordering::Relaxed) == 0,
            TestOutcome::Failed | TestOutcome::TimedOut | TestOutcome::Crashed => {
                self.failed.fetch_add(1, Ordering::Relaxed) == 0
            }
            _ => false,
        }
    }

    // Between heartbeats only the first result, failure and error need a status line.
    fn advance_log(&self, outcome: TestOutcome) -> bool {
        let first = self.completed.fetch_add(1, Ordering::Relaxed) == 0;
        self.record_problem(outcome) || first
    }

    pub(crate) fn on_collection_error(&self) {
        if let Some(log) = &self.log
            && let Ok(_guard) = self.write_lock.lock()
            && !self.finished.load(Ordering::Relaxed)
            && self.record_problem(TestOutcome::Error)
        {
            self.log_status(log);
        }
    }

    fn log_status(&self, log: &LogProgress) {
        let done = self.units_done.load(Ordering::Relaxed);
        let units = self.units_total.max(done);
        let active = self.active_workers.load(Ordering::Relaxed);
        let workers = self.total_workers;
        let errors = self.errors.load(Ordering::Relaxed);
        let counts = if self.collect_only {
            format!("{} collected", self.total_collected.load(Ordering::Relaxed))
        } else {
            let completed = self.completed.load(Ordering::Relaxed);
            let failed = self.failed.load(Ordering::Relaxed);
            format!("{completed} completed, {failed} failed")
        };
        log.status(&format!(
            "{counts}, {errors} errors | units {done}/{units} | workers {active}/{workers}"
        ));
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
            && !self.finished.swap(true, Ordering::Relaxed)
            && self.rendered_any.swap(false, Ordering::AcqRel)
        {
            let mut stderr = std::io::stderr().lock();
            let _ = write!(stderr, "\r\x1b[2K");
            let _ = stderr.flush();
        }
    }

    fn render(&self, force: bool) {
        if let Some(log) = &self.log {
            if force
                && let Ok(_guard) = self.write_lock.lock()
                && !self.finished.load(Ordering::Relaxed)
            {
                self.log_status(log);
            }
            return;
        }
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
        if self.finished.load(Ordering::Relaxed) {
            return;
        }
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
        Self::start_with_log(enabled, collect_only, None)
    }

    pub(crate) fn start_with_log(
        enabled: bool,
        collect_only: bool,
        log: Option<LogProgress>,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let rendered_any = Arc::new(AtomicBool::new(false));
        if !enabled && log.is_none() {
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
        // The daemon returns its complete report in a single RPC response.
        if let Some(log) = &log {
            log.status(label);
        }
        let task = tokio::spawn(async move {
            if let Some(log) = log {
                loop {
                    tokio::time::sleep(LOG_INTERVAL).await;
                    if stop_bg.load(Ordering::Acquire) {
                        return;
                    }
                    log.status(label);
                }
            }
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
                tokio::time::sleep(SPINNER_INTERVAL).await;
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
    fn ndjson_disables_both_kinds_of_progress() {
        let cfg = crate::RunConfig {
            ndjson: true,
            live_progress: true,
            log_progress: Some(LogProgress::new(true)),
            ..Default::default()
        };
        let progress = LiveProgress::for_run(&cfg, 1, 1, Instant::now());
        assert!(!progress.is_enabled());
        progress.on_test_finished(TestOutcome::Passed, "test.py::test_ok");
        assert_eq!(progress.completed.load(Ordering::Relaxed), 0);
    }

    fn test_record() -> TestRecord {
        TestRecord {
            nodeid: "test.py::test_ok".to_owned(),
            outcome: TestOutcome::Passed,
            total_ms: 1.5,
            setup_ms: 0.0,
            call_ms: 1.5,
            teardown_ms: 0.0,
            worker_id: "w0".to_owned(),
            lane: crate::protocol::ResourceLane::Hermetic,
            fast_path: false,
            attempts: 1,
            longrepr: None,
        }
    }

    #[test]
    fn verbose_log_flushes_only_delivered_outcomes_and_keeps_changed_results_visible() {
        let mut record = test_record();
        let mut writer = std::io::BufWriter::new(Vec::new());
        let quiet = LogProgress::new(false);
        quiet.result(
            &mut writer,
            record.outcome,
            &record.nodeid,
            record.total_ms,
            96,
        );
        assert!(writer.get_ref().is_empty());
        assert!(!quiet.was_streamed(&record));

        let verbose = LogProgress::new(true);
        let final_report = verbose.clone();
        let mut full = &mut [0u8; 0][..];
        verbose.result(
            &mut full,
            record.outcome,
            &record.nodeid,
            record.total_ms,
            96,
        );
        assert!(!final_report.was_streamed(&record));
        verbose.result(
            &mut writer,
            record.outcome,
            &record.nodeid,
            record.total_ms,
            96,
        );
        let output = std::str::from_utf8(writer.get_ref()).unwrap();
        assert!(output.starts_with("pyrn ["));
        assert!(
            output.ends_with("s] test.py::test_ok PASSED (1.5ms)\n"),
            "{output}"
        );
        assert!(final_report.was_streamed(&record));
        record.outcome = TestOutcome::Failed;
        assert!(!final_report.was_streamed(&record));
    }

    #[test]
    fn large_suites_get_bounded_status_updates_between_heartbeats() {
        let mut progress = LiveProgress::new(true, 4, 10, false, Instant::now());
        progress.log = Some(LogProgress::new(false));
        assert!(progress.advance_log(TestOutcome::Passed));
        // A stalled heartbeat writer must not block routine completions.
        std::thread::scope(|scope| {
            let guard = progress.write_lock.lock().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let progress = &progress;
            scope.spawn(move || {
                for _ in 0..10_000 {
                    progress.on_worker_result(TestOutcome::Passed, "test_ok", 1.0, false);
                }
                let _ = tx.send(());
            });
            let result = rx.recv_timeout(Duration::from_secs(5));
            drop(guard);
            result.expect("routine updates waited for the progress writer");
        });
        assert!(progress.advance_log(TestOutcome::Failed));
        assert!(!progress.advance_log(TestOutcome::Crashed));
        assert!(progress.advance_log(TestOutcome::Error));
        assert!(!progress.advance_log(TestOutcome::Error));
        assert_eq!(progress.completed.load(Ordering::Relaxed), 10_005);
        assert_eq!(progress.failed.load(Ordering::Relaxed), 2);
        assert_eq!(progress.errors.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn inline_retries_count_only_the_resolved_outcome_in_logs() {
        let mut progress = LiveProgress::new(true, 1, 2, false, Instant::now());
        let mut record = test_record();
        record.outcome = TestOutcome::Failed;
        let mut pending = BTreeMap::new();
        progress.record_inline_retry(&mut pending, &record);
        assert!(pending.is_empty(), "TTY already counted the first attempt");

        progress.log = Some(LogProgress::new(false));
        assert!(progress.advance_log(TestOutcome::Passed));
        progress.on_worker_result(record.outcome, &record.nodeid, record.total_ms, true);
        progress.record_inline_retry(&mut pending, &record);
        record.outcome = TestOutcome::Flaky;
        progress.record_inline_retry(&mut pending, &record);
        assert_eq!(pending.len(), 1);
        for (nodeid, (outcome, duration_ms)) in pending {
            assert_eq!(outcome, TestOutcome::Flaky);
            progress.on_worker_result(outcome, &nodeid, duration_ms, false);
        }
        assert_eq!(progress.completed.load(Ordering::Relaxed), 2);
        assert_eq!(progress.failed.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn log_ignores_provisional_attempts_and_stops_at_finish() {
        let mut progress = LiveProgress::new(true, 2, 4, false, Instant::now());
        progress.log = Some(LogProgress::new(true));
        assert_eq!(progress.tick_interval(), Duration::from_secs(5));
        progress.on_worker_result(TestOutcome::Failed, "test_retry", 1.0, true);
        progress.on_worker_result(TestOutcome::Cached, "test_hit", 0.0, false);
        progress.finish();
        progress.on_worker_result(TestOutcome::Passed, "test_late", 2.0, false);
        progress.tick_render();
        assert_eq!(progress.completed.load(Ordering::Relaxed), 0);
        assert_eq!(progress.failed.load(Ordering::Relaxed), 0);
        assert!(!progress.rendered_any.load(Ordering::Relaxed));
    }

    #[test]
    fn verbose_log_wraps_complete_ids_and_escapes_embedded_controls() {
        let id = "test.py::test_界界界[hello\r\n\u{1b}[31m👩‍💻\u{2028}]";
        let clean = safe_nodeid(id);
        assert!(!clean.contains(['\r', '\n', '\u{1b}', '\u{2028}']));
        assert!(clean.contains(r"hello\r\n"));
        let line = format_result(2.5, id, TestOutcome::TimedOut, 50.0, 32);
        assert!(line.lines().count() > 1);
        assert!(line.lines().all(|row| row.width() <= 32));
        assert!(line.replace("\n  ", "").contains(&clean));
        assert!(line.ends_with("TIMED OUT (50.0ms)"), "{line}");
        assert_eq!(truncate_nodeid("abc界👩‍💻", 5), "…界👩‍💻");
        assert_eq!(truncate_right("界e\u{301}界界", 4), "界e\u{301}…");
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
