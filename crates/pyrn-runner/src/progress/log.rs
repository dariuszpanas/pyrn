//! Append-only result lines. Keep the test selector free of prefixes and styling.
use super::{TestOutcome, safe_nodeid, test_percent};
use crate::terminal::{result_parts, wrap_text};
use unicode_width::UnicodeWidthStr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Completion {
    pub(super) completed: usize,
    pub(super) total: usize,
    pub(super) estimated: bool,
}

impl Completion {
    fn label(self) -> Option<String> {
        let value = test_percent(self.completed, self.total, self.estimated)?;
        Some(format!("{value}%"))
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Layout {
    Stream { wrap: bool },
    Terminal { color: bool, soft_wrap: bool },
}

const DIM: &str = "\x1b[2m";
const ACCENT: &str = "\x1b[1;36m";

impl Layout {
    fn paint(self, text: &str, style: &str) -> String {
        if matches!(self, Self::Terminal { color: true, .. }) {
            format!("{style}{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    pub(super) fn status(
        self,
        elapsed: f64,
        message: &str,
        completion: Option<Completion>,
    ) -> String {
        let percent = completion.and_then(Completion::label);
        if matches!(self, Self::Stream { .. }) {
            let suffix = percent.map(|p| format!(" | {p}")).unwrap_or_default();
            return format!("pyrn [{elapsed:.1}s] {message}{suffix}");
        }
        let badge = self.paint(percent.as_deref().unwrap_or("pyrn"), ACCENT);
        let detail = message.replace(" | ", "  ·  ");
        format!(
            "{badge}  {}",
            self.paint(&format!("{detail}  ·  {elapsed:.1}s"), DIM)
        )
    }

    pub(super) fn result(
        self,
        nodeid: &str,
        outcome: TestOutcome,
        duration_ms: f64,
        width: usize,
        completion: Option<Completion>,
    ) -> String {
        let id = safe_nodeid(nodeid);
        let (label, style) = match outcome {
            TestOutcome::Passed => ("PASSED", "\x1b[1;32m"),
            TestOutcome::Failed => ("FAILED", "\x1b[1;31m"),
            TestOutcome::Error => ("ERROR", "\x1b[1;31m"),
            TestOutcome::TimedOut => ("TIMED OUT", "\x1b[1;31m"),
            TestOutcome::Crashed => ("CRASHED", "\x1b[1;31m"),
            TestOutcome::Cached => ("CACHED", ACCENT),
            TestOutcome::Skipped => ("SKIPPED", "\x1b[33m"),
            TestOutcome::Xfailed => ("XFAIL", "\x1b[33m"),
            TestOutcome::Xpassed => ("XPASS", "\x1b[1;33m"),
            TestOutcome::Flaky => ("FLAKY", "\x1b[1;33m"),
        };
        let percent = completion.and_then(Completion::label);
        let width = width.clamp(24, 4096);
        let Self::Terminal { soft_wrap, .. } = self else {
            // Avoid padding in CI logs and preserve the familiar duration syntax.
            let mut timing = format!("({duration_ms:.1}ms)");
            if let Some(p) = percent {
                timing.push(' ');
                timing.push_str(&p);
            }
            let wrap = matches!(self, Self::Stream { wrap: true });
            return result_parts(&id, label, &timing, wrap.then_some(width)).concat();
        };

        // Leave the last column free to avoid auto-wrap joining adjacent
        // results on copy. At the terminal's native width, let it soft-wrap
        // long selectors so copying the whole ID never inserts indentation.
        let width = width - 1;
        let mut line = if soft_wrap { id } else { wrap_text(&id, width) };
        let mut used = last_width(&line);
        let time = format!("{duration_ms:.1}ms");
        // Reserve a stable right edge for the separator and percentage.
        let rail = percent.as_ref().map_or(0, |_| 3 + 4);
        let suffix = label.len() + 1 + time.len() + rail;
        if used + 2 + suffix <= width {
            line.push_str("  ");
            used += 2;
        } else {
            line.push_str("\n  ");
            used = 2;
        }
        line.push_str(&self.paint(label, style));
        used += label.len();
        if used + 1 + time.len() + rail > width {
            line.push('\n');
            used = 0;
        }
        let pad = width.saturating_sub(used + time.len() + rail);
        line.push_str(&" ".repeat(pad));
        line.push_str(&self.paint(&time, DIM));
        if let Some(p) = percent {
            line.push_str(&self.paint(" │ ", DIM));
            line.push_str(&self.paint(&format!("{p:>4}"), ACCENT));
        }
        line
    }
}

fn last_width(line: &str) -> usize {
    line.rsplit('\n').next().unwrap_or_default().width()
}
