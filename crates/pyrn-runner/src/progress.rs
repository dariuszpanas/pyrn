//! Interactive redraws and line-oriented CI progress on stderr.

use crate::protocol::{DaemonOutputStream, DaemonStreamEvent, TestOutcome, TestRecord};
use crate::terminal::output_width;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::env;
use std::io::{IsTerminal, Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

mod log;
#[cfg(test)]
mod tty_tests;
use log::{Completion, Layout};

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

/// CI log destinations can appear interactive under a pseudo-terminal.
#[must_use]
pub fn in_ci() -> bool {
    env_truthy("CI") || env_truthy("GITHUB_ACTIONS")
}

/// Detect whether the current CLI invocation should render live TTY progress on `stderr`.
#[must_use]
pub fn detect_live_progress_enabled(plain: bool, json: bool, ndjson: bool) -> bool {
    let dumb_term = env::var("TERM")
        .is_ok_and(|s| matches!(s.to_ascii_lowercase().as_str(), "dumb" | "unknown"));
    should_enable_live_progress(ProgressDecisionInputs {
        stderr_is_tty: std::io::stderr().is_terminal(),
        plain,
        json,
        ndjson,
        ci_env: in_ci(),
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
    layout: Layout,
    streamed: Option<Arc<Mutex<HashMap<String, TestOutcome>>>>,
}

impl LogProgress {
    #[must_use]
    pub fn new(verbose: bool) -> Self {
        Self {
            start: Instant::now(),
            layout: Layout::Stream {
                wrap: crate::terminal::has_explicit_width(),
            },
            streamed: verbose.then(Default::default),
        }
    }

    /// Style only an interactive stderr. Logs and explicit plain output stay portable.
    #[must_use]
    pub fn for_cli(verbose: bool, plain: bool) -> Self {
        let mut log = Self::new(verbose);
        if detect_live_progress_enabled(false, false, false) {
            log.layout = Layout::Terminal {
                color: !plain && detect_use_color(),
                soft_wrap: crate::terminal::stream_width(true) == Some(output_width(true)),
            };
        }
        log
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
        self.update(message, None);
    }

    fn update(&self, message: &str, completion: Option<Completion>) {
        let line = self
            .layout
            .status(self.start.elapsed().as_secs_f64(), message, completion);
        write_line(&mut std::io::stderr().lock(), &line);
    }

    fn result(
        &self,
        writer: &mut impl Write,
        outcome: TestOutcome,
        nodeid: &str,
        duration_ms: f64,
        width: usize,
        completion: Option<Completion>,
    ) {
        let Some(rows) = &self.streamed else { return };
        let line = self
            .layout
            .result(nodeid, outcome, duration_ms, width, completion);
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

fn decrement_nonzero(counter: &AtomicUsize) -> bool {
    let mut cur = counter.load(Ordering::Relaxed);
    while cur > 0 {
        match counter.compare_exchange_weak(cur, cur - 1, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(next) => cur = next,
        }
    }
    false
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

fn test_percent(completed: usize, total: usize, estimated: bool) -> Option<usize> {
    if total == 0 {
        return None;
    }
    let percent = (completed as u128 * 100 / total as u128).min(if estimated { 99 } else { 100 });
    Some(percent as usize)
}

/// Longest-running active unit surfaced during the tail of a run.
#[derive(Clone, Debug, PartialEq)]
pub struct ActiveStraggler {
    pub file: String,
    pub elapsed_secs: f64,
}

/// Immutable snapshot formatted into a single live progress line.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProgressSnapshot {
    pub elapsed_secs: f64,
    pub completed: usize,
    /// True while the denominator still includes estimates from discovery.
    pub estimated: bool,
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
    /// Active post-test lifecycle phase (e.g. `"finalizing sessions"`, `"merging coverage"`).
    pub phase: Option<String>,
    /// Longest-running active unit when few workers remain or the run is in its tail.
    pub straggler: Option<ActiveStraggler>,
    pub collect_only: bool,
    pub spinner_frame: usize,
}

fn straggler_basename(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty())
        .unwrap_or(path)
}

fn format_straggler_plain(straggler: &ActiveStraggler) -> String {
    let name = safe_nodeid(straggler_basename(&straggler.file));
    format!("{name} {:.1}s", straggler.elapsed_secs.max(0.0))
}

fn format_straggler_fitted(straggler: &ActiveStraggler, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let name = safe_nodeid(straggler_basename(&straggler.file));
    let suffix = format!(" {:.1}s", straggler.elapsed_secs.max(0.0));
    let full = format!("{name}{suffix}");
    if full.width() <= width {
        return full;
    }
    let suffix_w = suffix.width();
    if width >= suffix_w + 4 {
        format!("{}{suffix}", truncate_right(&name, width - suffix_w))
    } else {
        truncate_right(&full, width)
    }
}

enum TailSlot<'a> {
    Phase(&'a str),
    Straggler(&'a ActiveStraggler),
    NodeId(&'a str),
    None,
}

/// Format one interactive redraw, measuring display cells before applying any styles.
#[must_use]
pub fn format_progress_line(snap: &ProgressSnapshot, max_width: usize, use_color: bool) -> String {
    const CYAN: &str = "\x1b[1;36m";
    const DIM: &str = "\x1b[2m";
    const RED: &str = "\x1b[1;31m";
    const YELLOW: &str = "\x1b[33m";

    if max_width == 0 {
        return String::new();
    }
    let phase = snap.phase.as_deref().filter(|s| !s.is_empty());
    if let Some(label) = phase
        && !snap.collect_only
        && snap.completed == 0
        && snap.total_collected == 0
    {
        return format_phase_line(
            label,
            snap.elapsed_secs,
            snap.spinner_frame,
            max_width,
            use_color,
        );
    }
    let tail = if let Some(label) = phase {
        TailSlot::Phase(label)
    } else if let Some(straggler) = snap
        .straggler
        .as_ref()
        .filter(|s| !snap.collect_only && !s.file.is_empty())
    {
        TailSlot::Straggler(straggler)
    } else if let Some(id) = snap
        .latest_nodeid
        .as_deref()
        .filter(|s| !snap.collect_only && !s.is_empty())
    {
        TailSlot::NodeId(id)
    } else {
        TailSlot::None
    };

    let spin = SPINNER_FRAMES[snap.spinner_frame % SPINNER_FRAMES.len()];
    let percent = if snap.collect_only {
        None
    } else {
        test_percent(snap.completed, snap.total_collected, snap.estimated)
    };
    let lead = match percent {
        Some(value) => format!("{spin} {value}%"),
        None => spin.to_owned(),
    };
    let elapsed = format!("{:.1}s", snap.elapsed_secs.max(0.0));
    let mut fields = Vec::with_capacity(8);
    if snap.collect_only {
        fields.push((
            format!("collecting {} tests", snap.total_collected),
            "\x1b[1m",
        ));
        fields.push((
            format!(
                "  units {}/{}",
                snap.units_done,
                snap.units_total.max(snap.units_done)
            ),
            DIM,
        ));
    } else {
        let total = snap.total_collected.max(snap.completed);
        fields.push((format!("{}/{total}", snap.completed), "\x1b[1m"));
        fields.push((format!("  {} passed", snap.passed), "\x1b[32m"));
        let failed_style = if snap.failed > 0 { RED } else { DIM };
        fields.push((format!(" {} failed", snap.failed), failed_style));
        for (count, name, style) in [
            (snap.errors, "errors", RED),
            (snap.skipped, "skipped", YELLOW),
            (snap.xfailed, "xfailed", YELLOW),
            (snap.xpassed, "xpassed", "\x1b[1;33m"),
        ] {
            if count > 0 {
                fields.push((format!(" {count} {name}"), style));
            }
        }
    }
    let mut line = String::new();
    let mut span = |text: &str, style: &str| {
        if use_color && !style.is_empty() && !text.is_empty() {
            line.push_str(style);
            line.push_str(text);
            line.push_str("\x1b[0m");
        } else {
            line.push_str(text);
        }
    };
    let counts_width = fields.iter().map(|(text, _)| text.width()).sum::<usize>();
    let head_width = lead.width() + 1 + counts_width + 2 + elapsed.width();
    if head_width > max_width {
        if let TailSlot::Phase(label) = tail {
            return format_phase_line(
                label,
                snap.elapsed_secs,
                snap.spinner_frame,
                max_width,
                use_color,
            );
        }
        // Keep the percentage at the front even when only a compact status fits.
        let mut compact = format!("{lead} {}", fields[0].0);
        if snap.failed > 0 {
            compact.push_str(&format!(" {} failed", snap.failed));
        }
        if snap.errors > 0 {
            compact.push_str(&format!(" {} errors", snap.errors));
        }
        if compact.width() + 1 + elapsed.width() <= max_width {
            compact.push(' ');
            compact.push_str(&elapsed);
        }
        let style = if snap.failed > 0 || snap.errors > 0 {
            RED
        } else {
            CYAN
        };
        span(&truncate_right(&compact, max_width), style);
        return line;
    }

    let mut spare = max_width - head_width;
    if let TailSlot::Phase(label) = tail
        && spare < 5
    {
        return format_phase_line(
            label,
            snap.elapsed_secs,
            snap.spinner_frame,
            max_width,
            use_color,
        );
    }
    let workers = format!("  w:{}/{}", snap.active_workers, snap.total_workers);
    let workers_min_leftover = match tail {
        TailSlot::Phase(_) => 5,
        _ => 0,
    };
    if workers.width() + workers_min_leftover <= spare {
        spare -= workers.width();
        fields.push((workers, DIM));
    }
    span(&lead, CYAN);
    span(" ", "");
    // Reserve part of the trailing label before sizing the optional bar. Both the
    // bar and the headline use test progress, including the cap for estimates.
    let reserve = match tail {
        TailSlot::Phase(label) => safe_nodeid(label).width().saturating_add(1).min(24),
        TailSlot::Straggler(_) => 24,
        TailSlot::NodeId(_) => 12,
        TailSlot::None => 0,
    };
    let bar_width = spare.saturating_sub(reserve + 2).min(16);
    if let Some(percent) = percent
        && bar_width >= 8
    {
        let filled = bar_width * percent / 100;
        span(&"━".repeat(filled), "\x1b[36m");
        span(&"─".repeat(bar_width - filled), DIM);
        span("  ", "");
        spare -= bar_width + 2;
    }
    for (text, style) in fields {
        span(&text, style);
    }
    span(&format!("  {elapsed}"), DIM);
    match tail {
        TailSlot::Phase(label) if spare >= 5 => {
            let text = format!("{}…", safe_nodeid(label));
            span("  ", "");
            span(&truncate_right(&text, spare - 2), CYAN);
        }
        TailSlot::Straggler(straggler) if spare >= 5 => {
            span("  ", "");
            span(&format_straggler_fitted(straggler, spare - 2), YELLOW);
        }
        TailSlot::NodeId(id) if spare >= 5 => {
            span("  ", "");
            span(&truncate_nodeid(&safe_nodeid(id), spare - 2), DIM);
        }
        _ => {}
    }
    line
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

/// Bounded channel capacity for incremental daemon streaming events.
pub(crate) const DAEMON_STREAM_CHANNEL_CAPACITY: usize = 2048;
/// Reserve headroom for authoritative state transitions when a client lags behind.
const DAEMON_STREAM_COSMETIC_RESERVE: usize = 512;
/// Target maximum payload size per coalesced `OutputChunk` wire frame.
const OUTPUT_CHUNK_TARGET_BYTES: usize = 32 * 1024;
/// In-memory budget for lossless `-s` output before spilling overflow to an anonymous temp file.
const OUTPUT_MEM_LIMIT_BYTES: usize = 4 * 1024 * 1024;
const SPOOL_STREAM_STDOUT: u8 = 0;
const SPOOL_STREAM_STDERR: u8 = 1;

fn for_each_utf8_chunk(mut text: &str, max_bytes: usize, mut f: impl FnMut(&str)) {
    let limit = max_bytes.max(4);
    while !text.is_empty() {
        if text.len() <= limit {
            f(text);
            break;
        }
        let mut end = limit;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let (head, tail) = text.split_at(end);
        f(head);
        text = tail;
    }
}

struct SpoolFile {
    file: std::fs::File,
    read_pos: u64,
    write_pos: u64,
}

impl SpoolFile {
    fn create() -> std::io::Result<Self> {
        Ok(Self {
            file: tempfile::tempfile()?,
            read_pos: 0,
            write_pos: 0,
        })
    }

    fn is_empty(&self) -> bool {
        self.read_pos >= self.write_pos
    }

    fn append(&mut self, stream: DaemonOutputStream, text: &str) -> std::io::Result<()> {
        let len = u32::try_from(text.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "spool chunk too large")
        })?;
        let tag = match stream {
            DaemonOutputStream::Stdout => SPOOL_STREAM_STDOUT,
            DaemonOutputStream::Stderr => SPOOL_STREAM_STDERR,
        };
        let mut header = [0u8; 5];
        header[0] = tag;
        header[1..5].copy_from_slice(&len.to_le_bytes());
        self.file.seek(SeekFrom::Start(self.write_pos))?;
        self.file.write_all(&header)?;
        self.file.write_all(text.as_bytes())?;
        self.write_pos += 5 + u64::from(len);
        Ok(())
    }

    fn pop(&mut self) -> std::io::Result<Option<(DaemonOutputStream, String)>> {
        if self.is_empty() {
            return Ok(None);
        }
        self.file.seek(SeekFrom::Start(self.read_pos))?;
        let mut header = [0u8; 5];
        self.file.read_exact(&mut header)?;
        let stream = match header[0] {
            SPOOL_STREAM_STDOUT => DaemonOutputStream::Stdout,
            _ => DaemonOutputStream::Stderr,
        };
        let len = u32::from_le_bytes([header[1], header[2], header[3], header[4]]) as usize;
        let mut buf = vec![0u8; len];
        self.file.read_exact(&mut buf)?;
        self.read_pos += 5 + len as u64;
        let text = String::from_utf8(buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(Some((stream, text)))
    }
}

struct OutputSpoolState {
    mem_queue: VecDeque<(DaemonOutputStream, String)>,
    mem_bytes: usize,
    spool: Option<SpoolFile>,
    senders_closed: bool,
    receiver_closed: bool,
}

enum OutputPop {
    Chunk(DaemonOutputStream, String),
    Empty,
    Closed,
}

struct OutputSpool {
    state: Mutex<OutputSpoolState>,
    notify: tokio::sync::Notify,
    mem_limit_bytes: usize,
}

impl std::fmt::Debug for OutputSpool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutputSpool")
            .field("mem_limit_bytes", &self.mem_limit_bytes)
            .finish()
    }
}

impl OutputSpool {
    fn new(mem_limit_bytes: usize) -> Self {
        Self {
            state: Mutex::new(OutputSpoolState {
                mem_queue: VecDeque::new(),
                mem_bytes: 0,
                spool: None,
                senders_closed: false,
                receiver_closed: false,
            }),
            notify: tokio::sync::Notify::new(),
            mem_limit_bytes,
        }
    }

    fn push(&self, stream: DaemonOutputStream, text: &str) {
        if text.is_empty() {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.receiver_closed {
            return;
        }
        let mut pushed = false;
        for_each_utf8_chunk(text, OUTPUT_CHUNK_TARGET_BYTES, |slice| {
            if state.spool.is_none() && state.mem_bytes + slice.len() <= self.mem_limit_bytes {
                if let Some((last_stream, last_text)) = state.mem_queue.back_mut()
                    && *last_stream == stream
                    && last_text.len() + slice.len() <= OUTPUT_CHUNK_TARGET_BYTES
                {
                    last_text.push_str(slice);
                } else {
                    state.mem_queue.push_back((stream, slice.to_owned()));
                }
                state.mem_bytes += slice.len();
                pushed = true;
                return;
            }
            if state.spool.is_none() {
                match SpoolFile::create() {
                    Ok(spool) => state.spool = Some(spool),
                    Err(_) => {
                        state.mem_queue.push_back((stream, slice.to_owned()));
                        state.mem_bytes += slice.len();
                        pushed = true;
                        return;
                    }
                }
            }
            if let Some(spool) = state.spool.as_mut()
                && spool.append(stream, slice).is_ok()
            {
                pushed = true;
            }
        });
        drop(state);
        if pushed {
            self.notify.notify_waiters();
        }
    }

    fn try_pop(&self) -> OutputPop {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.receiver_closed {
            return OutputPop::Closed;
        }
        if let Some((stream, text)) = state.mem_queue.pop_front() {
            state.mem_bytes = state.mem_bytes.saturating_sub(text.len());
            return OutputPop::Chunk(stream, text);
        }
        if let Some(spool) = state.spool.as_mut() {
            match spool.pop() {
                Ok(Some((stream, text))) => {
                    if spool.is_empty() {
                        state.spool = None;
                    }
                    return OutputPop::Chunk(stream, text);
                }
                Ok(None) | Err(_) => {
                    state.spool = None;
                }
            }
        }
        if state.senders_closed {
            OutputPop::Closed
        } else {
            OutputPop::Empty
        }
    }

    async fn pop_async(&self) -> Option<DaemonStreamEvent> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.try_pop() {
                OutputPop::Chunk(stream, text) => {
                    return Some(DaemonStreamEvent::OutputChunk { stream, text });
                }
                OutputPop::Empty => notified.await,
                OutputPop::Closed => return None,
            }
        }
    }

    fn close_senders(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.senders_closed = true;
        drop(state);
        self.notify.notify_waiters();
    }

    fn close_receiver(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.receiver_closed = true;
        state.mem_queue.clear();
        state.mem_bytes = 0;
        state.spool = None;
        drop(state);
        self.notify.notify_waiters();
    }

    #[cfg(test)]
    fn debug_stats(&self) -> (usize, bool) {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (state.mem_bytes, state.spool.is_some())
    }
}

#[derive(Debug)]
struct DaemonStreamSenderInner {
    tx: tokio::sync::mpsc::Sender<DaemonStreamEvent>,
    output: Arc<OutputSpool>,
}

impl Drop for DaemonStreamSenderInner {
    fn drop(&mut self) {
        self.output.close_senders();
    }
}

/// Non-blocking sender forwarding live pool progress events (bounded/lossy) and `-s` output
/// chunks (lossless with bounded-RAM disk spillover) over a warm daemon connection.
#[derive(Clone, Debug)]
pub(crate) struct DaemonStreamSender {
    inner: Arc<DaemonStreamSenderInner>,
}

impl DaemonStreamSender {
    pub(crate) fn emit(&self, event: DaemonStreamEvent) {
        if let DaemonStreamEvent::OutputChunk { stream, text } = event {
            self.emit_output(stream, &text);
            return;
        }
        if matches!(event, DaemonStreamEvent::TestStarted { .. })
            && self.inner.tx.capacity() < DAEMON_STREAM_COSMETIC_RESERVE
        {
            return;
        }
        let _ = self.inner.tx.try_send(event);
    }

    pub(crate) fn emit_output(&self, stream: DaemonOutputStream, text: &str) {
        self.inner.output.push(stream, text);
    }

    #[cfg(test)]
    fn output_debug_stats(&self) -> (usize, bool) {
        self.inner.output.debug_stats()
    }
}

pub(crate) struct DaemonStreamReceiver {
    ev_rx: tokio::sync::mpsc::Receiver<DaemonStreamEvent>,
    output: Arc<OutputSpool>,
    ev_closed: bool,
    out_closed: bool,
    prefer_output: bool,
}

impl DaemonStreamReceiver {
    pub(crate) async fn recv(&mut self) -> Option<DaemonStreamEvent> {
        loop {
            if self.ev_closed && self.out_closed {
                return None;
            }
            if self.ev_closed {
                match self.output.pop_async().await {
                    Some(ev) => return Some(ev),
                    None => {
                        self.out_closed = true;
                        return None;
                    }
                }
            }
            if self.out_closed {
                match self.ev_rx.recv().await {
                    Some(ev) => return Some(ev),
                    None => {
                        self.ev_closed = true;
                        return None;
                    }
                }
            }
            self.prefer_output = !self.prefer_output;
            if self.prefer_output {
                if let OutputPop::Chunk(stream, text) = self.output.try_pop() {
                    return Some(DaemonStreamEvent::OutputChunk { stream, text });
                }
                if let Ok(ev) = self.ev_rx.try_recv() {
                    return Some(ev);
                }
            } else {
                if let Ok(ev) = self.ev_rx.try_recv() {
                    return Some(ev);
                }
                if let OutputPop::Chunk(stream, text) = self.output.try_pop() {
                    return Some(DaemonStreamEvent::OutputChunk { stream, text });
                }
            }
            tokio::select! {
                ev = self.ev_rx.recv() => match ev {
                    Some(ev) => return Some(ev),
                    None => self.ev_closed = true,
                },
                out = self.output.pop_async() => match out {
                    Some(ev) => return Some(ev),
                    None => self.out_closed = true,
                },
            }
        }
    }

    #[cfg(test)]
    fn try_recv(&mut self) -> Option<DaemonStreamEvent> {
        if let Ok(ev) = self.ev_rx.try_recv() {
            return Some(ev);
        }
        if let OutputPop::Chunk(stream, text) = self.output.try_pop() {
            return Some(DaemonStreamEvent::OutputChunk { stream, text });
        }
        None
    }
}

impl Drop for DaemonStreamReceiver {
    fn drop(&mut self) {
        self.output.close_receiver();
    }
}

pub(crate) fn daemon_stream_channel(capacity: usize) -> (DaemonStreamSender, DaemonStreamReceiver) {
    daemon_stream_channel_with_output_mem_limit(capacity, OUTPUT_MEM_LIMIT_BYTES)
}

fn daemon_stream_channel_with_output_mem_limit(
    capacity: usize,
    mem_limit_bytes: usize,
) -> (DaemonStreamSender, DaemonStreamReceiver) {
    let (tx, ev_rx) = tokio::sync::mpsc::channel::<DaemonStreamEvent>(capacity);
    let output = Arc::new(OutputSpool::new(mem_limit_bytes));
    let sender = DaemonStreamSender {
        inner: Arc::new(DaemonStreamSenderInner {
            tx,
            output: Arc::clone(&output),
        }),
    };
    let receiver = DaemonStreamReceiver {
        ev_rx,
        output,
        ev_closed: false,
        out_closed: false,
        prefer_output: false,
    };
    (sender, receiver)
}

/// Format a single-line interactive spinner for coarse daemon lifecycle phases
/// (for example `"connecting to warm daemon"`, `"discovering"`, or `"recycling workers"`).
#[must_use]
pub fn format_phase_line(
    label: &str,
    elapsed_secs: f64,
    spinner_frame: usize,
    max_width: usize,
    use_color: bool,
) -> String {
    if max_width == 0 {
        return String::new();
    }
    let spin = SPINNER_FRAMES[spinner_frame % SPINNER_FRAMES.len()];
    let elapsed = format!("{:.1}s", elapsed_secs.max(0.0));
    let clean = safe_nodeid(label);
    let plain = format!("{spin} {clean}… {elapsed}");
    if plain.width() > max_width {
        let truncated = truncate_right(&plain, max_width);
        return if use_color {
            format!("\x1b[36m{truncated}\x1b[0m")
        } else {
            truncated
        };
    }
    if use_color {
        format!("\x1b[36m{spin}\x1b[0m {clean}… \x1b[2m{elapsed}\x1b[0m")
    } else {
        plain
    }
}

/// Build the update before writing to unbuffered stderr. A separate erase
/// can reach the terminal a frame early and briefly blank the progress line.
fn write_tty_line(writer: &mut impl Write, line: &str) -> std::io::Result<()> {
    let frame = format!("\r{line}\x1b[K");
    writer.write_all(frame.as_bytes())?;
    writer.flush()
}

#[derive(Default)]
struct Collection {
    total: usize,
    // None for collection-only progress. An empty map means all units have
    // reported and replacement workers must not count those tests again.
    pending: Option<HashMap<String, usize>>,
    // Authoritative override populated from daemon `RunPlan` / `CollectionUpdated` events.
    estimated_override: Option<bool>,
}

#[derive(Clone, Debug)]
struct ActiveUnit {
    file: String,
    started: Instant,
}

/// Thread-safe live stderr progress tracker shared across worker tasks.
pub struct LiveProgress {
    enabled: bool,
    log: Option<LogProgress>,
    /// Optional live verbose line writer rendered cleanly above the interactive TTY progress bar.
    tty_verbose: Option<LogProgress>,
    /// Optional non-blocking daemon event forwarder used on the warm daemon server.
    daemon_stream: Option<DaemonStreamSender>,
    use_color: bool,
    max_width: usize,
    collect_only: bool,
    total_workers: AtomicUsize,
    units_total: AtomicUsize,
    start: Instant,
    completed: AtomicUsize,
    collection: Mutex<Collection>,
    units_done: AtomicUsize,
    passed: AtomicUsize,
    failed: AtomicUsize,
    errors: AtomicUsize,
    skipped: AtomicUsize,
    xfailed: AtomicUsize,
    xpassed: AtomicUsize,
    active_workers: AtomicUsize,
    active_units: Mutex<HashMap<String, ActiveUnit>>,
    spinner_tick: AtomicUsize,
    last_render_ms: AtomicU64,
    rendered_any: AtomicBool,
    finished: AtomicBool,
    plan_received: AtomicBool,
    phase: Mutex<Option<String>>,
    latest_nodeid: Mutex<Option<String>>,
    write_lock: Mutex<()>,
}

/// RAII guard decrementing `active_workers` when a worker finishes or aborts a unit.
pub struct WorkerBusyGuard {
    progress: Arc<LiveProgress>,
    worker_id: Option<String>,
}

impl Drop for WorkerBusyGuard {
    fn drop(&mut self) {
        if self.progress.enabled || self.progress.daemon_stream.is_some() {
            let worker_id = self.worker_id.take();
            if self.progress.enabled
                && let Some(ref wid) = worker_id
                && let Ok(mut units) = self.progress.active_units.lock()
            {
                units.remove(wid);
            }
            let active = self
                .progress
                .active_workers
                .fetch_sub(1, Ordering::AcqRel)
                .saturating_sub(1);
            if self.progress.enabled {
                self.progress.render(false);
            }
            if let Some(tx) = &self.progress.daemon_stream {
                tx.emit(DaemonStreamEvent::UnitFinished {
                    worker_id: worker_id.unwrap_or_default(),
                    units_done: self.progress.units_done.load(Ordering::Relaxed),
                    units_total: self.progress.units_total.load(Ordering::Relaxed),
                    active_workers: active,
                });
            }
        }
    }
}

/// RAII guard owning the background progress tick task and clearing stderr on drop.
pub(crate) struct ProgressTickerGuard {
    progress: Arc<LiveProgress>,
    ticker: Option<tokio::task::JoinHandle<()>>,
}

impl ProgressTickerGuard {
    pub(crate) fn start(progress: Arc<LiveProgress>) -> Self {
        let ticker = if progress.is_enabled() {
            let interval = progress.tick_interval();
            let weak = Arc::downgrade(&progress);
            Some(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    let Some(p) = weak.upgrade() else {
                        break;
                    };
                    p.tick_render();
                }
            }))
        } else {
            None
        };
        Self { progress, ticker }
    }

    pub(crate) fn progress(&self) -> &Arc<LiveProgress> {
        &self.progress
    }

    pub(crate) fn finish(&mut self) {
        if let Some(handle) = self.ticker.take() {
            handle.abort();
        }
        self.progress.finish();
    }
}

impl Drop for ProgressTickerGuard {
    fn drop(&mut self) {
        self.finish();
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
            tty_verbose: None,
            daemon_stream: None,
            use_color: detect_use_color(),
            max_width: output_width(true),
            collect_only,
            total_workers: AtomicUsize::new(total_workers),
            units_total: AtomicUsize::new(units_total),
            start,
            completed: AtomicUsize::new(0),
            collection: Mutex::default(),
            units_done: AtomicUsize::new(0),
            passed: AtomicUsize::new(0),
            failed: AtomicUsize::new(0),
            errors: AtomicUsize::new(0),
            skipped: AtomicUsize::new(0),
            xfailed: AtomicUsize::new(0),
            xpassed: AtomicUsize::new(0),
            active_workers: AtomicUsize::new(0),
            active_units: Mutex::new(HashMap::new()),
            spinner_tick: AtomicUsize::new(0),
            last_render_ms: AtomicU64::new(0),
            rendered_any: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            plan_received: AtomicBool::new(true),
            phase: Mutex::new(None),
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
        if enabled {
            if cfg.live_progress {
                if let Some(log) = &cfg.log_progress {
                    progress.tty_verbose = Some(log.clone());
                }
            } else if let Some(log) = &cfg.log_progress {
                let action = if cfg.collect_only {
                    "collecting"
                } else {
                    "running"
                };
                log.status(&format!("{action} | units {units} | workers {workers}"));
                progress.log = Some(log.clone());
            }
        }
        progress
    }

    /// Construct a server-side silent tracker that forwards pool transitions to a daemon client.
    pub(crate) fn for_daemon_server(
        workers: usize,
        units: usize,
        collect_only: bool,
        start: Instant,
        sender: DaemonStreamSender,
    ) -> Self {
        let mut progress = Self::new(false, workers, units, collect_only, start);
        progress.daemon_stream = Some(sender);
        progress
    }

    /// Construct a cold-run progress tracker that renders coarse lifecycle phases
    /// (`discovering`, `verifying fixtures`, `booting N workers`, `finalizing sessions`,
    /// `merging coverage`) around active test execution.
    pub(crate) fn for_cold_run(cfg: &crate::RunConfig, start: Instant) -> Self {
        let enabled =
            !cfg.collect_only && !cfg.ndjson && (cfg.live_progress || cfg.log_progress.is_some());
        let mut progress = Self::new(enabled, 0, 0, cfg.collect_only, start);
        progress.plan_received.store(false, Ordering::Relaxed);
        if let Ok(mut phase) = progress.phase.lock() {
            *phase = Some("discovering".to_owned());
        }
        if enabled {
            if cfg.live_progress {
                if let Some(log) = &cfg.log_progress {
                    progress.tty_verbose = Some(log.clone());
                }
                progress.render(true);
            } else if let Some(log) = &cfg.log_progress {
                progress.log = Some(log.clone());
            }
        }
        progress
    }

    /// Start a cold-run progress tracker + background tick guard when interactive TTY or
    /// `--progress log` is enabled (returns `None` for `--collect-only`, `--ndjson`, or disabled).
    pub(crate) fn start_cold_run(
        cfg: &crate::RunConfig,
        start: Instant,
    ) -> Option<ProgressTickerGuard> {
        if cfg.collect_only || cfg.ndjson || (!cfg.live_progress && cfg.log_progress.is_none()) {
            return None;
        }
        let progress = Arc::new(Self::for_cold_run(cfg, start));
        Some(ProgressTickerGuard::start(progress))
    }

    /// Update the coarse lifecycle phase shown before workers are running or during
    /// post-test finalization and coverage merge.
    pub(crate) fn set_phase(&self, label: &str) {
        if !self.enabled || self.finished.load(Ordering::Relaxed) {
            return;
        }
        let changed = if let Ok(mut phase) = self.phase.lock() {
            if phase.as_deref() == Some(label) {
                false
            } else {
                *phase = Some(label.to_owned());
                true
            }
        } else {
            false
        };
        if !changed {
            return;
        }
        if let Some(log) = &self.log {
            if label != "discovering"
                && let Ok(_guard) = self.write_lock.lock()
                && !self.finished.load(Ordering::Relaxed)
            {
                log.status(label);
                self.last_render_ms.store(
                    self.start.elapsed().as_millis() as u64 + 1,
                    Ordering::Relaxed,
                );
            }
        } else {
            self.render(true);
        }
    }

    /// Store worker count, unit count, and per-unit test estimates ahead of activating
    /// the running progress bar once the first worker becomes ready.
    pub(crate) fn prepare_run_plan(
        &self,
        workers: usize,
        units: usize,
        estimates: HashMap<String, usize>,
    ) {
        self.total_workers.store(workers, Ordering::Relaxed);
        self.units_total.store(units, Ordering::Relaxed);
        if !estimates.is_empty()
            && let Ok(mut counts) = self.collection.lock()
        {
            *counts = Collection {
                total: estimates.values().sum(),
                pending: Some(estimates),
                estimated_override: None,
            };
        }
    }

    /// Transition from pre-run phase spinner (`discovering` / `verifying fixtures` / `booting`)
    /// into active test execution progress. Idempotent after the first worker activates it.
    pub(crate) fn activate_run_plan(&self) {
        if !self.enabled || self.finished.load(Ordering::Relaxed) {
            return;
        }
        if self.plan_received.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Ok(mut phase) = self.phase.lock() {
            *phase = None;
        }
        if let Some(log) = &self.log {
            if let Ok(_guard) = self.write_lock.lock()
                && !self.finished.load(Ordering::Relaxed)
            {
                let action = if self.collect_only {
                    "collecting"
                } else {
                    "running"
                };
                let units = self.units_total.load(Ordering::Relaxed);
                let workers = self.total_workers.load(Ordering::Relaxed);
                log.status(&format!("{action} | units {units} | workers {workers}"));
                self.last_render_ms.store(
                    self.start.elapsed().as_millis() as u64 + 1,
                    Ordering::Relaxed,
                );
            }
        } else {
            self.render(true);
        }
    }

    fn current_phase(&self) -> Option<String> {
        self.phase.lock().ok().and_then(|g| g.clone())
    }

    fn active_straggler(&self, completion: Completion) -> Option<ActiveStraggler> {
        if self.collect_only || !self.plan_received.load(Ordering::Acquire) {
            return None;
        }
        let units = self.active_units.lock().ok()?;
        if units.is_empty() {
            return None;
        }
        let active = self.active_workers.load(Ordering::Relaxed).max(units.len());
        let percent = test_percent(completion.completed, completion.total, completion.estimated);
        if active > 2 && !percent.is_some_and(|p| p >= 75) {
            return None;
        }
        let longest = units
            .values()
            .min_by(|a, b| a.started.cmp(&b.started).then_with(|| a.file.cmp(&b.file)))?;
        Some(ActiveStraggler {
            file: longest.file.clone(),
            elapsed_secs: longest.started.elapsed().as_secs_f64(),
        })
    }

    /// Construct a client-side live progress renderer driven by streamed `DaemonStreamEvent`s.
    pub(crate) fn for_daemon_client(cfg: &crate::RunConfig, start: Instant) -> Self {
        let enabled = !cfg.ndjson && (cfg.live_progress || cfg.log_progress.is_some());
        let mut progress = Self::new(enabled, 0, 0, cfg.collect_only, start);
        progress.plan_received.store(false, Ordering::Relaxed);
        if let Ok(mut phase) = progress.phase.lock() {
            *phase = Some("connecting to warm daemon".to_owned());
        }
        if enabled {
            if cfg.live_progress {
                if let Some(log) = &cfg.log_progress {
                    progress.tty_verbose = Some(log.clone());
                }
                progress.render(true);
            } else if let Some(log) = &cfg.log_progress {
                progress.log = Some(log.clone());
            }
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

    pub(crate) fn tracks_collection(&self) -> bool {
        self.enabled || self.daemon_stream.is_some()
    }

    pub(crate) fn is_daemon_streaming(&self) -> bool {
        self.daemon_stream.is_some()
    }

    /// Mark a worker active until the returned guard is dropped.
    pub fn worker_busy_guard(self: &Arc<Self>) -> WorkerBusyGuard {
        if self.enabled {
            self.active_workers.fetch_add(1, Ordering::AcqRel);
            self.render(false);
        }
        WorkerBusyGuard {
            progress: Arc::clone(self),
            worker_id: None,
        }
    }

    /// Mark a worker active on a specific unit, emitting `UnitStarted` when streaming from a daemon.
    pub(crate) fn worker_busy_guard_for_unit(
        self: &Arc<Self>,
        worker_id: &str,
        file: &str,
    ) -> WorkerBusyGuard {
        if self.enabled || self.daemon_stream.is_some() {
            if self.enabled
                && !worker_id.is_empty()
                && !file.is_empty()
                && let Ok(mut units) = self.active_units.lock()
            {
                units.insert(
                    worker_id.to_owned(),
                    ActiveUnit {
                        file: file.to_owned(),
                        started: Instant::now(),
                    },
                );
            }
            let active = self.active_workers.fetch_add(1, Ordering::AcqRel) + 1;
            if self.enabled {
                self.render(false);
            }
            if let Some(tx) = &self.daemon_stream {
                tx.emit(DaemonStreamEvent::UnitStarted {
                    worker_id: worker_id.to_owned(),
                    file: file.to_owned(),
                    active_workers: active,
                });
            }
        }
        WorkerBusyGuard {
            progress: Arc::clone(self),
            worker_id: Some(worker_id.to_owned()),
        }
    }

    pub fn on_unit_collected(&self, count: usize) {
        if !self.enabled {
            return;
        }
        if let Ok(mut counts) = self.collection.lock() {
            counts.total += count;
        }
        self.render(false);
    }

    pub(crate) fn set_estimates(&mut self, estimates: HashMap<String, usize>) {
        if !estimates.is_empty() {
            self.collection = Mutex::new(Collection {
                total: estimates.values().sum(),
                pending: Some(estimates),
                estimated_override: None,
            });
        }
    }

    /// Substitute the actual item count once per scheduled unit. An already
    /// collected test sent to a replacement worker is still the same test.
    pub(crate) fn collected(&self, id: &str, count: usize) {
        if !self.enabled && self.daemon_stream.is_none() {
            return;
        }
        let mut updated = None;
        if let Ok(mut counts) = self.collection.lock() {
            if let Some(units) = &mut counts.pending {
                let Some(estimate) = units.remove(id) else {
                    return;
                };
                counts.total -= estimate;
            }
            counts.total += count;
            let estimated = counts
                .pending
                .as_ref()
                .is_some_and(|units| !units.is_empty());
            updated = Some((counts.total, estimated));
        }
        if self.enabled {
            self.render(false);
        }
        if let (Some(tx), Some((total_collected, estimated))) = (&self.daemon_stream, updated) {
            tx.emit(DaemonStreamEvent::CollectionUpdated {
                total_collected,
                estimated,
                units_total: self.units_total.load(Ordering::Relaxed),
            });
        }
    }

    // If collection itself crashed, its replacement(s) still have to collect.
    pub(crate) fn replace_pending(&self, id: &str, replacements: &[String]) {
        let n = replacements.len();
        if n > 1 {
            self.units_total.fetch_add(n - 1, Ordering::Relaxed);
        }
        let mut updated = None;
        if let Ok(mut counts) = self.collection.lock()
            && let Some(units) = &mut counts.pending
            && let Some(previous) = units.remove(id)
        {
            let revised = if n == 0 { 0 } else { previous.max(n) };
            for (i, key) in replacements.iter().enumerate() {
                units.insert(key.clone(), revised / n + usize::from(i < revised % n));
            }
            let estimated = !units.is_empty();
            counts.total = counts.total - previous + revised;
            updated = Some((counts.total, estimated));
        }
        if let (Some(tx), Some((total_collected, estimated))) = (&self.daemon_stream, updated) {
            tx.emit(DaemonStreamEvent::CollectionUpdated {
                total_collected,
                estimated,
                units_total: self.units_total.load(Ordering::Relaxed),
            });
        }
    }

    fn completion(&self) -> Completion {
        let completed = self.completed.load(Ordering::Relaxed);
        let counts = self.collection.lock().unwrap_or_else(|e| e.into_inner());
        Completion {
            completed,
            total: counts.total,
            estimated: counts.estimated_override.unwrap_or_else(|| {
                counts
                    .pending
                    .as_ref()
                    .is_some_and(|units| !units.is_empty())
            }),
        }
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

    pub(crate) fn on_worker_test_started(&self, worker_id: &str, nodeid: &str) {
        if let Some(tx) = &self.daemon_stream {
            tx.emit(DaemonStreamEvent::TestStarted {
                worker_id: worker_id.to_owned(),
                nodeid: nodeid.to_owned(),
            });
        }
        self.on_test_started(nodeid);
    }

    pub fn on_test_finished(&self, outcome: TestOutcome, nodeid: &str) {
        self.on_worker_result(outcome, nodeid, 0.0, false);
    }

    // TTY progress already counted the original attempt. For line-oriented logs
    // and daemon event streams keep only the latest outcome per case until inline
    // verification finishes.
    pub(crate) fn record_inline_retry(
        &self,
        pending: &mut BTreeMap<String, (TestOutcome, f64)>,
        record: &TestRecord,
    ) {
        if self.log.is_some() || self.tty_verbose.is_some() || self.daemon_stream.is_some() {
            pending.insert(record.nodeid.clone(), (record.outcome, record.total_ms));
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn on_worker_result_event(
        &self,
        outcome: TestOutcome,
        nodeid: &str,
        duration_ms: f64,
        worker_id: &str,
        fast_path: bool,
        deferred: bool,
        resolved_retry: bool,
    ) {
        if let Some(tx) = &self.daemon_stream {
            tx.emit(DaemonStreamEvent::TestFinished {
                nodeid: nodeid.to_owned(),
                outcome,
                duration_ms,
                worker_id: worker_id.to_owned(),
                fast_path,
                deferred,
                resolved_retry,
            });
        }
        if resolved_retry {
            self.apply_resolved_retry(outcome, nodeid, duration_ms);
        } else {
            self.on_worker_result(outcome, nodeid, duration_ms, deferred);
        }
    }

    pub(crate) fn emit_worker_fault(
        &self,
        worker_id: &str,
        kind: &str,
        nodeid: Option<String>,
        requeued: usize,
    ) {
        if let Some(tx) = &self.daemon_stream {
            tx.emit(DaemonStreamEvent::WorkerFault {
                worker_id: worker_id.to_owned(),
                kind: kind.to_owned(),
                nodeid,
                requeued,
            });
        }
    }

    pub(crate) fn emit_teardown_error(&self, nodeid: &str, worker_id: &str) {
        if let Some(tx) = &self.daemon_stream {
            tx.emit(DaemonStreamEvent::TestFinished {
                nodeid: nodeid.to_owned(),
                outcome: TestOutcome::Error,
                duration_ms: 0.0,
                worker_id: worker_id.to_owned(),
                fast_path: false,
                deferred: false,
                resolved_retry: false,
            });
        }
    }

    /// Apply a settled inline rerun without double-counting TTY totals.
    pub(crate) fn apply_resolved_retry(
        &self,
        outcome: TestOutcome,
        nodeid: &str,
        duration_ms: f64,
    ) {
        if !self.enabled {
            return;
        }
        if self.log.is_some() {
            self.on_worker_result(outcome, nodeid, duration_ms, false);
            return;
        }
        if outcome == TestOutcome::Flaky {
            let decremented_failed = decrement_nonzero(&self.failed);
            if !decremented_failed {
                let _ = decrement_nonzero(&self.errors);
            }
            self.passed.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut g) = self.latest_nodeid.lock() {
            *g = Some(nodeid.to_owned());
        }
        if let Some(verbose_log) = &self.tty_verbose {
            self.print_tty_verbose_and_redraw(verbose_log, outcome, nodeid, duration_ms);
        } else {
            self.render(false);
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
            if deferred || self.finished.load(Ordering::Relaxed) {
                return;
            }
            if outcome == TestOutcome::Cached {
                // Worker hits are included in the collected total. Count the
                // work here but leave the verdict to the final cache check.
                self.completed.fetch_add(1, Ordering::Relaxed);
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
                    Some(self.completion()),
                );
                if matches!(log.layout, Layout::Terminal { .. }) {
                    self.last_render_ms.store(
                        self.start.elapsed().as_millis() as u64 + 1,
                        Ordering::Relaxed,
                    );
                    return;
                }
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
        if !deferred
            && outcome != TestOutcome::Cached
            && let Some(verbose_log) = &self.tty_verbose
        {
            self.print_tty_verbose_and_redraw(verbose_log, outcome, nodeid, duration_ms);
            return;
        }
        self.render(false);
    }

    fn print_tty_verbose_and_redraw(
        &self,
        verbose_log: &LogProgress,
        outcome: TestOutcome,
        nodeid: &str,
        duration_ms: f64,
    ) {
        let Ok(_guard) = self.write_lock.lock() else {
            return;
        };
        if self.finished.load(Ordering::Relaxed) {
            return;
        }
        let mut stderr = std::io::stderr().lock();
        if self.rendered_any.swap(false, Ordering::AcqRel) {
            let _ = write!(stderr, "\r\x1b[2K");
        }
        verbose_log.result(
            &mut stderr,
            outcome,
            nodeid,
            duration_ms,
            self.max_width,
            Some(self.completion()),
        );
        self.render_tty_locked(&mut stderr);
    }

    /// Apply one streamed daemon event to this client-side progress renderer.
    pub(crate) fn apply_daemon_event(&self, event: &DaemonStreamEvent) {
        if let DaemonStreamEvent::OutputChunk { stream, text } = event {
            self.write_passthrough_chunk(*stream, text);
            return;
        }
        if !self.enabled {
            return;
        }
        match event {
            DaemonStreamEvent::Phase { label } => {
                if !self.plan_received.load(Ordering::Acquire) || label == "finalizing" {
                    self.set_phase(label);
                }
            }
            DaemonStreamEvent::RunPlan {
                workers,
                total_units,
                estimated_tests,
                ..
            } => {
                self.total_workers.store(*workers, Ordering::Relaxed);
                self.units_total.store(*total_units, Ordering::Relaxed);
                if let Ok(mut counts) = self.collection.lock() {
                    counts.total = *estimated_tests;
                    counts.estimated_override = Some(!self.collect_only && *estimated_tests > 0);
                }
                if let Ok(mut p) = self.phase.lock() {
                    *p = None;
                }
                let first_plan = !self.plan_received.swap(true, Ordering::AcqRel);
                if let Some(log) = &self.log {
                    if first_plan
                        && let Ok(_guard) = self.write_lock.lock()
                        && !self.finished.load(Ordering::Relaxed)
                    {
                        let action = if self.collect_only {
                            "collecting"
                        } else {
                            "running"
                        };
                        log.status(&format!(
                            "{action} | units {total_units} | workers {workers}"
                        ));
                        self.last_render_ms.store(
                            self.start.elapsed().as_millis() as u64 + 1,
                            Ordering::Relaxed,
                        );
                    }
                } else {
                    self.render(true);
                }
            }
            DaemonStreamEvent::UnitStarted {
                worker_id,
                file,
                active_workers,
            } => {
                if !worker_id.is_empty()
                    && !file.is_empty()
                    && let Ok(mut units) = self.active_units.lock()
                {
                    units.insert(
                        worker_id.clone(),
                        ActiveUnit {
                            file: file.clone(),
                            started: Instant::now(),
                        },
                    );
                }
                self.active_workers
                    .store(*active_workers, Ordering::Relaxed);
                if !file.is_empty()
                    && self.log.is_none()
                    && let Ok(mut g) = self.latest_nodeid.lock()
                    && g.is_none()
                {
                    *g = Some(file.clone());
                }
                self.render(false);
            }
            DaemonStreamEvent::CollectionUpdated {
                total_collected,
                estimated,
                units_total,
            } => {
                self.units_total.store(*units_total, Ordering::Relaxed);
                if let Ok(mut counts) = self.collection.lock() {
                    counts.total = *total_collected;
                    counts.estimated_override = Some(*estimated);
                }
                self.render(false);
            }
            DaemonStreamEvent::TestStarted { nodeid, .. } => {
                self.on_test_started(nodeid);
            }
            DaemonStreamEvent::TestFinished {
                nodeid,
                outcome,
                duration_ms,
                deferred,
                resolved_retry,
                ..
            } => {
                if *resolved_retry {
                    self.apply_resolved_retry(*outcome, nodeid, *duration_ms);
                } else {
                    self.on_worker_result(*outcome, nodeid, *duration_ms, *deferred);
                }
            }
            DaemonStreamEvent::CollectionError { count } => {
                if self.log.is_some() {
                    for _ in 0..*count {
                        self.on_collection_error();
                    }
                } else {
                    self.errors.fetch_add(*count, Ordering::Relaxed);
                    self.render(false);
                }
            }
            DaemonStreamEvent::UnitFinished {
                worker_id,
                units_done,
                units_total,
                active_workers,
            } => {
                if let Ok(mut units) = self.active_units.lock() {
                    if !worker_id.is_empty() {
                        units.remove(worker_id);
                    }
                    if *active_workers == 0 {
                        units.clear();
                    }
                }
                self.units_done.store(*units_done, Ordering::Relaxed);
                self.units_total.store(*units_total, Ordering::Relaxed);
                self.active_workers
                    .store(*active_workers, Ordering::Relaxed);
                self.render(false);
            }
            DaemonStreamEvent::WorkerFault { .. } | DaemonStreamEvent::OutputChunk { .. } => {}
        }
    }

    /// Write a live `-s` / `--capture=no` output chunk without colliding with an active TTY bar.
    pub(crate) fn write_passthrough_chunk(&self, stream: DaemonOutputStream, text: &str) {
        if text.is_empty() {
            return;
        }
        let _guard = self.write_lock.lock().ok();
        if self.enabled
            && self.log.is_none()
            && !self.finished.load(Ordering::Relaxed)
            && self.rendered_any.swap(false, Ordering::AcqRel)
        {
            let mut stderr = std::io::stderr().lock();
            let _ = write!(stderr, "\r\x1b[2K");
            let _ = stderr.flush();
        }
        match stream {
            DaemonOutputStream::Stdout => {
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(text.as_bytes());
                let _ = out.flush();
            }
            DaemonOutputStream::Stderr => {
                let mut err = std::io::stderr().lock();
                let _ = err.write_all(text.as_bytes());
                let _ = err.flush();
            }
        }
    }

    /// Capture an immutable progress snapshot (used by rendering and tests).
    #[must_use]
    pub fn snapshot(&self) -> ProgressSnapshot {
        let counts = self.completion();
        let phase = self.current_phase();
        let straggler = if phase.is_none() {
            self.active_straggler(counts)
        } else {
            None
        };
        ProgressSnapshot {
            elapsed_secs: self.start.elapsed().as_secs_f64(),
            completed: counts.completed,
            total_collected: counts.total,
            estimated: counts.estimated,
            units_done: self.units_done.load(Ordering::Relaxed),
            units_total: self.units_total.load(Ordering::Relaxed),
            passed: self.passed.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            skipped: self.skipped.load(Ordering::Relaxed),
            xfailed: self.xfailed.load(Ordering::Relaxed),
            xpassed: self.xpassed.load(Ordering::Relaxed),
            active_workers: self.active_workers.load(Ordering::Relaxed),
            total_workers: self.total_workers.load(Ordering::Relaxed),
            latest_nodeid: self.latest_nodeid.lock().ok().and_then(|g| g.clone()),
            phase,
            straggler,
            collect_only: self.collect_only,
            spinner_frame: self.spinner_tick.load(Ordering::Relaxed),
        }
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
        if let Some(tx) = &self.daemon_stream {
            tx.emit(DaemonStreamEvent::CollectionError { count: 1 });
        }
        if let Some(log) = &self.log
            && let Ok(_guard) = self.write_lock.lock()
            && !self.finished.load(Ordering::Relaxed)
            && self.record_problem(TestOutcome::Error)
        {
            self.log_status(log);
        }
    }

    fn format_log_status(&self) -> (String, Option<Completion>) {
        let done = self.units_done.load(Ordering::Relaxed);
        let units = self.units_total.load(Ordering::Relaxed).max(done);
        let active = self.active_workers.load(Ordering::Relaxed);
        let workers = self.total_workers.load(Ordering::Relaxed);
        let errors = self.errors.load(Ordering::Relaxed);
        let completion = self.completion();
        let counts = if self.collect_only {
            format!("{} collected", completion.total)
        } else {
            let completed = completion.completed;
            let failed = self.failed.load(Ordering::Relaxed);
            format!("{completed} completed, {failed} failed")
        };
        let mut message = format!(
            "{counts}, {errors} errors | units {done}/{units} | workers {active}/{workers}"
        );
        if let Some(straggler) = self.active_straggler(completion) {
            message.push_str(" | ");
            message.push_str(&format_straggler_plain(&straggler));
        }
        (message, (!self.collect_only).then_some(completion))
    }

    fn log_status(&self, log: &LogProgress) {
        let (message, completion) = self.format_log_status();
        log.update(&message, completion);
    }

    pub fn on_unit_finished(&self) {
        if !self.enabled && self.daemon_stream.is_none() {
            return;
        }
        let done = self.units_done.fetch_add(1, Ordering::Relaxed) + 1;
        if self.enabled {
            self.render(false);
        }
        if let Some(tx) = &self.daemon_stream {
            tx.emit(DaemonStreamEvent::UnitFinished {
                worker_id: String::new(),
                units_done: done,
                units_total: self.units_total.load(Ordering::Relaxed),
                active_workers: self.active_workers.load(Ordering::Relaxed),
            });
        }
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

    fn render_tty_locked(&self, stderr: &mut std::io::StderrLock<'_>) {
        let elapsed_ms = self.start.elapsed().as_millis() as u64;
        self.last_render_ms
            .store(elapsed_ms.max(1), Ordering::Relaxed);
        let frame = self.spinner_tick.fetch_add(1, Ordering::Relaxed);
        let max_w = self.max_width.saturating_sub(1);

        let line = if !self.plan_received.load(Ordering::Acquire) {
            let label = self
                .current_phase()
                .unwrap_or_else(|| "connecting to warm daemon".to_owned());
            format_phase_line(
                &label,
                self.start.elapsed().as_secs_f64(),
                frame,
                max_w,
                self.use_color,
            )
        } else {
            let mut snap = self.snapshot();
            snap.spinner_frame = frame;
            format_progress_line(&snap, max_w, self.use_color)
        };
        let _ = write_tty_line(stderr, &line);
        self.rendered_any.store(true, Ordering::Release);
    }

    fn render(&self, force: bool) {
        if let Some(log) = &self.log {
            if force
                && let Ok(_guard) = self.write_lock.lock()
                && !self.finished.load(Ordering::Relaxed)
            {
                // A terminal streaming results already shows progress. Keep
                // heartbeats for pauses without interrupting active output.
                let last = self.last_render_ms.load(Ordering::Relaxed);
                if last > 0 && self.start.elapsed().as_millis() < u128::from(last) + 1000 {
                    return;
                }
                if let Some(label) = self.current_phase() {
                    log.status(&label);
                } else if !self.plan_received.load(Ordering::Acquire) {
                    log.status("connecting to warm daemon");
                } else {
                    self.log_status(log);
                }
                self.last_render_ms.store(
                    self.start.elapsed().as_millis() as u64 + 1,
                    Ordering::Relaxed,
                );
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
        let mut stderr = std::io::stderr().lock();
        self.render_tty_locked(&mut stderr);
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
                    let _ = write_tty_line(&mut stderr, &line);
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
            None,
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
            None,
        );
        assert!(!final_report.was_streamed(&record));
        verbose.result(
            &mut writer,
            record.outcome,
            &record.nodeid,
            record.total_ms,
            96,
            None,
        );
        let output = std::str::from_utf8(writer.get_ref()).unwrap();
        assert_eq!(output, "test.py::test_ok PASSED (1.5ms)\n");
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
    fn log_counts_worker_hits_but_keeps_provisional_outcomes_out_of_stream() {
        let mut progress = LiveProgress::new(true, 2, 4, false, Instant::now());
        progress.log = Some(LogProgress::new(true));
        assert_eq!(progress.tick_interval(), Duration::from_secs(5));
        progress.collected("unit", 1);
        progress.on_worker_result(TestOutcome::Failed, "test_retry", 1.0, true);
        progress.on_worker_result(TestOutcome::Cached, "test_hit", 0.0, false);
        assert!(
            progress
                .log
                .as_ref()
                .unwrap()
                .streamed
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .is_empty()
        );
        progress.finish();
        progress.on_worker_result(TestOutcome::Passed, "test_late", 2.0, false);
        progress.tick_render();
        assert_eq!(progress.completed.load(Ordering::Relaxed), 1);
        assert_eq!(progress.failed.load(Ordering::Relaxed), 0);
        assert!(!progress.rendered_any.load(Ordering::Relaxed));
    }

    #[test]
    fn verbose_log_wraps_complete_ids_and_escapes_embedded_controls() {
        let id = "test.py::test_界界界[hello\r\n\u{1b}[31m👩‍💻\u{2028}]";
        let clean = safe_nodeid(id);
        assert!(!clean.contains(['\r', '\n', '\u{1b}', '\u{2028}']));
        assert!(clean.contains(r"hello\r\n"));
        let row = Layout::Stream { wrap: false }.result(id, TestOutcome::TimedOut, 50.0, 32, None);
        assert_eq!(row, format!("{clean} TIMED OUT (50.0ms)"));
        let line = Layout::Stream { wrap: true }.result(id, TestOutcome::TimedOut, 50.0, 32, None);
        assert!(line.lines().count() > 1);
        assert!(line.lines().all(|row| row.width() <= 32));
        assert!(line.replace("\n  ", "").contains(&clean));
        assert!(line.ends_with("TIMED OUT (50.0ms)"), "{line}");
        assert_eq!(truncate_nodeid("abc界👩‍💻", 5), "…界👩‍💻");
        assert_eq!(truncate_right("界e\u{301}界界", 4), "界e\u{301}…");
    }

    #[test]
    fn terminal_rows_keep_the_selector_at_the_left_and_progress_at_the_right() {
        let id = "tests/test_api.py::test_界[e\u{301}👩‍💻]";
        let mut progress = Completion {
            completed: 7,
            total: 10,
            estimated: true,
        };
        for width in 24..=180 {
            let row = |color| {
                Layout::Terminal {
                    color,
                    soft_wrap: false,
                }
                .result(id, TestOutcome::Passed, 5123.4, width, Some(progress))
            };
            let colored = row(true);
            let plain = row(false);
            assert_eq!(strip_ansi(&colored), plain);
            assert!(colored.contains("\x1b[1;32mPASSED\x1b[0m"), "{colored:?}");
            assert!(colored.contains("\x1b[2m5123.4ms\x1b[0m"));
            assert!(!plain.contains(['\x1b', '\r']));
            assert!(plain.replace("\n  ", "").starts_with(id));
            assert!(plain.ends_with("5123.4ms │  70%"), "{plain}");
            assert!(plain.lines().all(|line| line.width() <= width), "{plain}");
            assert_eq!(plain.lines().last().unwrap().width(), width - 1);
            if width >= 70 {
                assert!(colored.starts_with(id));
                assert_eq!(plain.lines().count(), 1);
            }
        }
        let partial = Some(Completion {
            completed: 2,
            total: 3,
            estimated: true,
        });
        let log = Layout::Stream { wrap: true };
        let row = log.result(id, TestOutcome::Passed, 0.5, 100, partial);
        assert!(row.ends_with(" (0.5ms) 66%"), "{row}");
        assert_eq!(
            log.status(1.2, "running", partial),
            "pyrn [1.2s] running | 66%"
        );
        progress.estimated = false;
        progress.completed = 10;
        let terminal = Layout::Terminal {
            color: true,
            soft_wrap: true,
        };
        let failed = terminal.result(id, TestOutcome::Failed, 0.5, 100, Some(progress));
        assert!(failed.contains("\x1b[1;31mFAILED"));
        assert!(strip_ansi(&failed).ends_with("0.5ms │ 100%"));
        let stream = log.result(id, TestOutcome::Failed, 0.5, 100, Some(progress));
        assert_eq!(stream, format!("{id} FAILED (0.5ms) 100%"));
        let long = format!("test_api.py::test_billing[{}]", "界".repeat(90));
        let row = terminal.result(&long, TestOutcome::Passed, 12.0, 80, Some(progress));
        assert!(row.starts_with(&format!("{long}\n  ")));
        assert_eq!(strip_ansi(&row).lines().last().unwrap().width(), 79);
        let stream = log.result(
            &"a".repeat(60),
            TestOutcome::Passed,
            12.0,
            80,
            Some(progress),
        );
        assert!(stream.ends_with("\n  PASSED (12.0ms) 100%"));
    }

    #[test]
    fn replace_estimates_once_for_parameter_expansion_retries_and_bisection() {
        let mut progress = LiveProgress::new(true, 2, 2, false, Instant::now());
        progress.log = Some(LogProgress::new(false));
        progress.set_estimates(HashMap::from([("a".into(), 1), ("b".into(), 1)]));
        progress.collected("a", 3);
        progress.collected("recover-1", 2);
        assert_eq!(progress.completion().total, 4);
        progress.advance_log(TestOutcome::Passed);
        assert_eq!(
            progress.completion(),
            Completion {
                completed: 1,
                total: 4,
                estimated: true
            }
        );
        progress.replace_pending("b", &["left".into(), "right".into()]);
        assert_eq!(progress.units_total.load(Ordering::Relaxed), 3);
        assert_eq!(progress.completion().total, 5);
        progress.replace_pending("left", &["retry".into()]);
        progress.collected("retry", 2);
        progress.collected("retry", 2);
        assert_eq!(progress.completion().total, 6);
        progress.replace_pending("right", &[]);
        assert_eq!(
            progress.completion(),
            Completion {
                completed: 1,
                total: 5,
                estimated: false
            }
        );
        assert_eq!(test_percent(0, 0, false), None);
        assert_eq!(test_percent(usize::MAX, usize::MAX, true), Some(99));
        assert_eq!(test_percent(2, 3, false), Some(66));
    }

    #[test]
    fn progress_bar_and_percent_follow_tests_across_collection_estimates() {
        let mut snap = ProgressSnapshot {
            completed: 10,
            total_collected: 40,
            units_done: 3,
            units_total: 4,
            passed: 10,
            ..ProgressSnapshot::default()
        };
        let plain = format_progress_line(&snap, 96, false);
        assert!(
            plain.starts_with("⠋ 25% ━━━━────────────  10/40"),
            "{plain}"
        );
        let colored = format_progress_line(&snap, 96, true);
        assert_eq!(strip_ansi(&colored), plain);
        assert!(colored.contains("\x1b[36m━━━━\x1b[0m"));
        assert!(colored.contains("\x1b[2m────────────\x1b[0m"));
        assert!(colored.contains("\x1b[32m  10 passed\x1b[0m"));

        snap.estimated = true;
        assert!(format_progress_line(&snap, 24, false).starts_with("⠋ 25% 10/40"));
        snap.total_collected = 10;
        let pending = format_progress_line(&snap, 96, false);
        assert!(pending.starts_with("⠋ 99% "), "{pending}");
        assert_eq!(pending.matches('━').count(), 15);
        assert_eq!(pending.matches('─').count(), 1);
        snap.estimated = false;
        let done = format_progress_line(&snap, 96, false);
        assert!(done.starts_with("⠋ 100% "), "{done}");
        assert_eq!(done.matches('━').count(), 16);
        assert!(!done.contains('─'));

        snap.total_collected = 0;
        snap.completed = 0;
        snap.passed = 0;
        assert!(!format_progress_line(&snap, 96, false).contains(['%', '━', '─']));
    }

    #[test]
    fn redraw_stays_on_one_line_and_preserves_the_tail_of_wide_test_ids() {
        let snap = ProgressSnapshot {
            completed: 2,
            total_collected: 4,
            passed: 1,
            failed: 1,
            elapsed_secs: 2.5,
            latest_nodeid: Some(format!("bad\r\n\x1b[2K{}::test_界👩‍💻", "界".repeat(36))),
            ..ProgressSnapshot::default()
        };
        for width in 0..=180 {
            let plain = format_progress_line(&snap, width, false);
            let styled = format_progress_line(&snap, width, true);
            assert_eq!(strip_ansi(&styled), plain);
            assert!(plain.width() <= width, "{width}: {plain}");
            assert!(!plain.contains(['\n', '\r', '\x1b']));
            if width >= 12 {
                assert!(plain.starts_with("⠋ 50% "), "{width}: {plain}");
            }
        }
        let narrow = format_progress_line(&snap, 24, false);
        assert!(!narrow.contains(['━', '─']));
        assert!(narrow.contains("1 failed"));
        let medium = format_progress_line(&snap, 36, false);
        assert_eq!(medium, "⠋ 50% 2/4  1 passed 1 failed  2.5s");
        let wide = format_progress_line(&snap, 80, true);
        assert!(wide.contains("\x1b[1;31m 1 failed\x1b[0m"));
        assert!(wide.contains('…'));
        assert!(strip_ansi(&wide).ends_with("test_界👩‍💻"));
    }

    #[test]
    fn format_progress_line_truncates_long_nodeid_and_respects_no_color_and_counts() {
        let snap = ProgressSnapshot {
            elapsed_secs: 4.25,
            completed: 18,
            total_collected: 42,
            estimated: false,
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
            phase: None,
            straggler: None,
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
        assert_eq!(visible, no_color);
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
        assert!(!collect_line.contains(['%', '━', '─']));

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

    #[test]
    fn format_phase_line_handles_color_width_and_control_escaping() {
        let plain = format_phase_line("connecting to warm daemon", 1.25, 0, 80, false);
        assert_eq!(plain, "⠋ connecting to warm daemon… 1.2s");
        let colored = format_phase_line("connecting to warm daemon", 1.25, 0, 80, true);
        assert!(colored.contains("\x1b[36m⠋\x1b[0m"));
        assert_eq!(strip_ansi(&colored), plain);

        let narrow = format_phase_line("recycling workers", 0.5, 1, 14, false);
        assert!(narrow.width() <= 14, "{narrow}");
        assert!(narrow.ends_with('…'), "{narrow}");

        let escaped = format_phase_line("bad\r\n\x1b[2Kphase", 0.1, 0, 80, false);
        assert!(!escaped.contains(['\r', '\n', '\x1b']), "{escaped:?}");
    }

    #[test]
    fn daemon_client_progress_updates_from_streamed_events_and_deduplicates_verbose_rows() {
        let verbose_log = LogProgress::new(true);
        let cfg = crate::RunConfig {
            live_progress: true,
            log_progress: Some(verbose_log.clone()),
            ..crate::RunConfig::default()
        };
        let progress = LiveProgress::for_daemon_client(&cfg, Instant::now());
        assert!(progress.is_enabled());
        assert!(!progress.plan_received.load(Ordering::Relaxed));

        progress.apply_daemon_event(&DaemonStreamEvent::Phase {
            label: "discovering".to_owned(),
        });
        assert!(!progress.plan_received.load(Ordering::Relaxed));

        progress.apply_daemon_event(&DaemonStreamEvent::RunPlan {
            workers: 3,
            total_units: 2,
            files_discovered: 2,
            estimated_tests: 4,
        });
        assert!(progress.plan_received.load(Ordering::Relaxed));
        let snap = progress.snapshot();
        assert_eq!(snap.total_workers, 3);
        assert_eq!(snap.units_total, 2);
        assert_eq!(snap.total_collected, 4);
        assert!(snap.estimated);

        progress.apply_daemon_event(&DaemonStreamEvent::UnitStarted {
            worker_id: "w0-hermetic".to_owned(),
            file: "tests/test_a.py".to_owned(),
            active_workers: 1,
        });
        assert_eq!(progress.snapshot().active_workers, 1);
        assert_eq!(
            progress.snapshot().latest_nodeid.as_deref(),
            Some("tests/test_a.py")
        );

        progress.apply_daemon_event(&DaemonStreamEvent::CollectionUpdated {
            total_collected: 3,
            estimated: false,
            units_total: 2,
        });
        progress.apply_daemon_event(&DaemonStreamEvent::TestStarted {
            worker_id: "w0-hermetic".to_owned(),
            nodeid: "tests/test_a.py::test_pass".to_owned(),
        });
        progress.apply_daemon_event(&DaemonStreamEvent::TestFinished {
            nodeid: "tests/test_a.py::test_pass".to_owned(),
            outcome: TestOutcome::Passed,
            duration_ms: 4.2,
            worker_id: "w0-hermetic".to_owned(),
            fast_path: true,
            deferred: false,
            resolved_retry: false,
        });
        // Provisional failure followed by flaky retry resolution must not double-count `completed`.
        progress.apply_daemon_event(&DaemonStreamEvent::TestFinished {
            nodeid: "tests/test_a.py::test_flaky".to_owned(),
            outcome: TestOutcome::Failed,
            duration_ms: 5.0,
            worker_id: "w0-hermetic".to_owned(),
            fast_path: false,
            deferred: true,
            resolved_retry: false,
        });
        assert_eq!(progress.snapshot().completed, 2);
        assert_eq!(progress.snapshot().failed, 1);
        progress.apply_daemon_event(&DaemonStreamEvent::TestFinished {
            nodeid: "tests/test_a.py::test_flaky".to_owned(),
            outcome: TestOutcome::Flaky,
            duration_ms: 8.0,
            worker_id: "w0-hermetic".to_owned(),
            fast_path: false,
            deferred: false,
            resolved_retry: true,
        });
        progress.apply_daemon_event(&DaemonStreamEvent::UnitFinished {
            worker_id: "w0-hermetic".to_owned(),
            units_done: 1,
            units_total: 2,
            active_workers: 0,
        });

        let snap = progress.snapshot();
        assert_eq!(snap.completed, 2);
        assert_eq!(snap.passed, 2);
        assert_eq!(snap.failed, 0);
        assert_eq!(snap.total_collected, 3);
        assert!(!snap.estimated);
        assert_eq!(snap.units_done, 1);
        assert_eq!(snap.active_workers, 0);

        let mut pass_rec = test_record();
        pass_rec.nodeid = "tests/test_a.py::test_pass".to_owned();
        pass_rec.outcome = TestOutcome::Passed;
        assert!(verbose_log.was_streamed(&pass_rec));
        let mut flaky_rec = test_record();
        flaky_rec.nodeid = "tests/test_a.py::test_flaky".to_owned();
        flaky_rec.outcome = TestOutcome::Flaky;
        assert!(verbose_log.was_streamed(&flaky_rec));
        flaky_rec.outcome = TestOutcome::Failed;
        assert!(!verbose_log.was_streamed(&flaky_rec));
        progress.finish();
    }

    #[test]
    fn daemon_server_progress_forwards_events_and_never_blocks_when_full() {
        let (tx, mut rx) = daemon_stream_channel(4);
        let mut progress = LiveProgress::for_daemon_server(2, 2, false, Instant::now(), tx);
        assert!(!progress.is_enabled());
        assert!(progress.tracks_collection());
        progress.set_estimates(HashMap::from([("u0".into(), 2), ("u1".into(), 2)]));
        let progress = Arc::new(progress);

        {
            let _guard = progress.worker_busy_guard_for_unit("w0-hermetic", "tests/test_a.py");
            progress.collected("u0", 3);
            progress.on_worker_result_event(
                TestOutcome::Passed,
                "tests/test_a.py::test_one",
                1.2,
                "w0-hermetic",
                true,
                false,
                false,
            );
            progress.on_unit_finished();
        }

        let mut received = Vec::new();
        while let Some(ev) = rx.try_recv() {
            received.push(ev);
        }
        assert!(matches!(
            &received[0],
            DaemonStreamEvent::UnitStarted {
                active_workers: 1,
                ..
            }
        ));
        assert!(matches!(
            &received[1],
            DaemonStreamEvent::CollectionUpdated {
                total_collected: 5,
                estimated: true,
                ..
            }
        ));
        assert!(matches!(
            &received[2],
            DaemonStreamEvent::TestFinished {
                outcome: TestOutcome::Passed,
                ..
            }
        ));

        // Flooding with a full channel must never block.
        for i in 0..128 {
            progress.on_worker_result_event(
                TestOutcome::Passed,
                &format!("tests/test_a.py::test_{i}"),
                0.5,
                "w0-hermetic",
                false,
                false,
                false,
            );
        }
    }

    #[tokio::test]
    async fn daemon_output_spool_preserves_all_chunks_when_event_channel_is_full_and_spills_to_disk()
     {
        let (tx, mut rx) = daemon_stream_channel_with_output_mem_limit(4, 256);

        // Saturate the bounded progress event channel completely.
        for i in 0..64 {
            tx.emit(DaemonStreamEvent::TestFinished {
                nodeid: format!("tests/test_burst.py::test_{i}"),
                outcome: TestOutcome::Passed,
                duration_ms: 0.1,
                worker_id: "w0".to_owned(),
                fast_path: false,
                deferred: false,
                resolved_retry: false,
            });
        }

        // Now push a large burst of stdout/stderr chunks (including multibyte UTF-8 and a
        // >32 KiB single chunk) while the progress channel is full and well past the 256-byte
        // in-memory budget so the spool overflows to disk.
        let mut expected_stdout = String::new();
        let mut expected_stderr = String::new();
        for i in 0..120 {
            let line = format!("out-{i:04}-🔥café\n");
            expected_stdout.push_str(&line);
            if i % 2 == 0 {
                tx.emit_output(DaemonOutputStream::Stdout, &line);
            } else {
                tx.emit(DaemonStreamEvent::OutputChunk {
                    stream: DaemonOutputStream::Stdout,
                    text: line,
                });
            }
            if i % 10 == 0 {
                let err_line = format!("err-{i:04}-é\n");
                expected_stderr.push_str(&err_line);
                tx.emit_output(DaemonOutputStream::Stderr, &err_line);
            }
        }
        let oversized = "αβγδε".repeat(8000); // > 70 KiB multibyte UTF-8
        expected_stdout.push_str(&oversized);
        tx.emit_output(DaemonOutputStream::Stdout, &oversized);

        let (mem_bytes, has_spool) = tx.output_debug_stats();
        assert!(
            mem_bytes <= 256,
            "in-memory output buffer exceeded budget: {mem_bytes}"
        );
        assert!(
            has_spool,
            "expected overflow chunks to spill to temp spool file"
        );

        let stats_probe = tx.clone();
        drop(tx);

        let mut got_stdout = String::new();
        let mut got_stderr = String::new();
        let mut got_progress = 0usize;
        // Drop the last sender after probing so receiver can observe EOF.
        drop(stats_probe);
        while let Some(ev) = rx.recv().await {
            match ev {
                DaemonStreamEvent::OutputChunk {
                    stream: DaemonOutputStream::Stdout,
                    text,
                } => {
                    assert!(text.len() <= OUTPUT_CHUNK_TARGET_BYTES);
                    got_stdout.push_str(&text);
                }
                DaemonStreamEvent::OutputChunk {
                    stream: DaemonOutputStream::Stderr,
                    text,
                } => {
                    assert!(text.len() <= OUTPUT_CHUNK_TARGET_BYTES);
                    got_stderr.push_str(&text);
                }
                _ => got_progress += 1,
            }
        }
        assert_eq!(got_progress, 4);
        assert_eq!(got_stdout, expected_stdout);
        assert_eq!(got_stderr, expected_stderr);

        // Dropping receiver mid-stream must immediately clear memory/spool and stop accepting data.
        let (tx2, rx2) = daemon_stream_channel_with_output_mem_limit(4, 128);
        for i in 0..40 {
            tx2.emit_output(DaemonOutputStream::Stdout, &format!("before-drop-{i:04}\n"));
        }
        assert!(tx2.output_debug_stats().1);
        drop(rx2);
        assert_eq!(tx2.output_debug_stats(), (0, false));
        for i in 0..40 {
            tx2.emit_output(DaemonOutputStream::Stdout, &format!("after-drop-{i:04}\n"));
        }
        assert_eq!(tx2.output_debug_stats(), (0, false));
    }

    #[test]
    fn cold_run_phase_transitions_cover_priming_booting_running_finalizing_and_merging() {
        let disabled_ndjson = crate::RunConfig {
            ndjson: true,
            live_progress: true,
            log_progress: Some(LogProgress::new(false)),
            ..crate::RunConfig::default()
        };
        assert!(!LiveProgress::for_cold_run(&disabled_ndjson, Instant::now()).is_enabled());

        let disabled_collect = crate::RunConfig {
            collect_only: true,
            live_progress: true,
            log_progress: Some(LogProgress::new(false)),
            ..crate::RunConfig::default()
        };
        assert!(!LiveProgress::for_cold_run(&disabled_collect, Instant::now()).is_enabled());

        let cfg = crate::RunConfig {
            live_progress: true,
            ..crate::RunConfig::default()
        };
        let progress = LiveProgress::for_cold_run(&cfg, Instant::now());
        assert!(progress.is_enabled());
        assert!(!progress.plan_received.load(Ordering::Relaxed));
        assert_eq!(progress.current_phase().as_deref(), Some("discovering"));

        progress.set_phase("verifying fixtures");
        assert_eq!(
            progress.current_phase().as_deref(),
            Some("verifying fixtures")
        );
        assert!(!progress.plan_received.load(Ordering::Relaxed));

        progress.set_phase("booting 4 workers");
        assert_eq!(
            progress.current_phase().as_deref(),
            Some("booting 4 workers")
        );
        progress.prepare_run_plan(4, 2, HashMap::from([("u0".into(), 2), ("u1".into(), 2)]));
        // Preparing estimates ahead of the first worker Hello keeps the booting phase visible.
        assert!(!progress.plan_received.load(Ordering::Relaxed));
        assert_eq!(
            progress.current_phase().as_deref(),
            Some("booting 4 workers")
        );

        progress.activate_run_plan();
        assert!(progress.plan_received.load(Ordering::Relaxed));
        assert_eq!(progress.current_phase(), None);
        let running = progress.snapshot();
        assert_eq!(running.total_workers, 4);
        assert_eq!(running.units_total, 2);
        assert_eq!(running.total_collected, 4);
        assert!(running.estimated);

        progress.collected("u0", 2);
        progress.collected("u1", 2);
        for i in 0..4 {
            progress.on_test_finished(TestOutcome::Passed, &format!("tests/test_a.py::test_{i}"));
        }

        for phase in ["finalizing sessions", "merging coverage"] {
            progress.set_phase(phase);
            let mut snap = progress.snapshot();
            assert_eq!(snap.phase.as_deref(), Some(phase));
            assert_eq!(snap.straggler, None);
            snap.elapsed_secs = 12.4;

            let wide_plain = format_progress_line(&snap, 110, false);
            let wide_color = format_progress_line(&snap, 110, true);
            assert_eq!(strip_ansi(&wide_color), wide_plain);
            assert!(!wide_plain.contains(['\x1b', '\r', '\n']), "{wide_plain:?}");
            assert!(wide_plain.contains("4/4"), "{wide_plain}");
            assert!(wide_plain.contains(&format!("{phase}…")), "{wide_plain}");

            let narrow_plain = format_progress_line(&snap, 32, false);
            assert!(narrow_plain.width() <= 32, "{narrow_plain}");
            assert!(
                narrow_plain.contains(&format!("{phase}…")),
                "{narrow_plain}"
            );

            for width in 0..=140 {
                let plain = format_progress_line(&snap, width, false);
                let styled = format_progress_line(&snap, width, true);
                assert_eq!(strip_ansi(&styled), plain);
                assert!(plain.width() <= width, "{width}: {plain}");
                assert!(!plain.contains(['\x1b', '\r', '\n']));
            }
        }
        progress.finish();
    }

    #[test]
    fn straggler_tracking_and_formatting_respect_tail_threshold_width_and_zero_escapes() {
        let mut raw = LiveProgress::new(true, 4, 4, false, Instant::now());
        raw.set_estimates(HashMap::from([
            ("u0".into(), 10),
            ("u1".into(), 10),
            ("u2".into(), 10),
            ("u3".into(), 10),
        ]));
        let progress = Arc::new(raw);

        let g0 = progress.worker_busy_guard_for_unit("w0", "tests/test_fast.py");
        let g1 = progress.worker_busy_guard_for_unit("w1", "tests/integration/test_slow_cli.py");
        let g2 = progress.worker_busy_guard_for_unit("w2", "tests/test_mid.py");

        // Backdate w1 so it is deterministically the longest-running unit without sleeping.
        let now = Instant::now();
        if let Ok(mut units) = progress.active_units.lock() {
            if let Some(u0) = units.get_mut("w0") {
                u0.started = now.checked_sub(Duration::from_millis(500)).unwrap_or(now);
            }
            if let Some(u1) = units.get_mut("w1") {
                u1.started = now
                    .checked_sub(Duration::from_millis(14_240))
                    .unwrap_or(now);
            }
            if let Some(u2) = units.get_mut("w2") {
                u2.started = now.checked_sub(Duration::from_millis(3_100)).unwrap_or(now);
            }
        }

        // 3/4 active workers at 25% progress -> not in the tail yet.
        progress.completed.store(10, Ordering::Relaxed);
        assert_eq!(progress.snapshot().straggler, None);

        // 3/4 active workers at 75% progress -> surfaces the longest-running active straggler.
        progress.completed.store(30, Ordering::Relaxed);
        let tail_at_75 = progress
            .snapshot()
            .straggler
            .expect("expected straggler at 75% progress");
        assert_eq!(tail_at_75.file, "tests/integration/test_slow_cli.py");
        assert!(tail_at_75.elapsed_secs >= 14.0);

        // Drop two workers so only 1/4 remains active -> surfaces straggler even below 75%.
        progress.completed.store(10, Ordering::Relaxed);
        drop(g0);
        drop(g2);
        let lone = progress
            .snapshot()
            .straggler
            .expect("expected straggler when 1/4 workers active");
        assert_eq!(lone.file, "tests/integration/test_slow_cli.py");

        // Verify `--progress log` periodic status line includes straggler with zero ANSI escapes.
        let (log_msg, completion) = progress.format_log_status();
        let log_line = Layout::Stream { wrap: false }.status(18.4, &log_msg, completion);
        assert!(log_line.contains("workers 1/4"), "{log_line}");
        assert!(log_line.contains("test_slow_cli.py 14."), "{log_line}");
        assert!(!log_line.contains(['\x1b', '\r']), "{log_line:?}");

        drop(g1);
        assert_eq!(progress.snapshot().straggler, None);

        // Verify interactive progress line formatting, truncation, and zero escapes in plain mode.
        let snap = ProgressSnapshot {
            elapsed_secs: 18.4,
            completed: 92,
            total_collected: 100,
            passed: 92,
            active_workers: 1,
            total_workers: 8,
            latest_nodeid: Some("tests/test_fast_unrelated.py::test_last_fast".to_owned()),
            straggler: Some(ActiveStraggler {
                file: "tests/integration/test_slow_cli.py".to_owned(),
                elapsed_secs: 14.24,
            }),
            ..ProgressSnapshot::default()
        };
        let wide_plain = format_progress_line(&snap, 100, false);
        let wide_color = format_progress_line(&snap, 100, true);
        assert_eq!(strip_ansi(&wide_color), wide_plain);
        assert!(
            wide_plain.contains("test_slow_cli.py 14.2s"),
            "{wide_plain}"
        );
        assert!(
            !wide_plain.contains("test_fast_unrelated"),
            "straggler must replace stale latest_nodeid in tail: {wide_plain}"
        );
        assert!(!wide_plain.contains(['\x1b', '\r', '\n']));

        let long_straggler = ActiveStraggler {
            file: "tests/deep/test_extremely_long_integration_straggler_module.py".to_owned(),
            elapsed_secs: 14.24,
        };
        let fitted = format_straggler_fitted(&long_straggler, 18);
        assert!(fitted.width() <= 18, "{fitted}");
        assert!(fitted.ends_with("… 14.2s"), "{fitted}");

        let hostile_snap = ProgressSnapshot {
            straggler: Some(ActiveStraggler {
                file: format!("dir/bad\r\n\x1b[2K{}test_界👩‍💻.py", "界".repeat(16)),
                elapsed_secs: 9.8,
            }),
            ..snap
        };
        for width in 0..=180 {
            let plain = format_progress_line(&hostile_snap, width, false);
            let styled = format_progress_line(&hostile_snap, width, true);
            assert_eq!(strip_ansi(&styled), plain);
            assert!(plain.width() <= width, "{width}: {plain}");
            assert!(!plain.contains(['\x1b', '\r', '\n']));
        }
        progress.finish();
    }
}
