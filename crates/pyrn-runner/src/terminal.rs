//! Terminal layout shared by live progress and the final CLI report.

use std::env;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

/// Prefer explicit widths, then measure only the stream being written.
/// Redirected output must not inherit the width of a different, attached TTY.
#[must_use]
pub fn output_width(stderr: bool) -> usize {
    resolve_width(
        env::var("TERMINAL_WIDTH").ok().as_deref(),
        env::var("COLUMNS").ok().as_deref(),
        || stream_width(stderr),
    )
}

/// Whether the user requested a fixed width, including for redirected rows.
#[must_use]
pub fn has_explicit_width() -> bool {
    parse_width(
        env::var("TERMINAL_WIDTH").ok().as_deref(),
        env::var("COLUMNS").ok().as_deref(),
    )
    .is_some()
}

#[cfg(any(unix, windows))]
pub(crate) fn stream_width(stderr: bool) -> Option<usize> {
    let size = if stderr {
        terminal_size::terminal_size_of(std::io::stderr())
    } else {
        terminal_size::terminal_size_of(std::io::stdout())
    };
    size.map(|(width, _)| usize::from(width.0))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn stream_width(_stderr: bool) -> Option<usize> {
    None
}

fn resolve_width(
    terminal_width: Option<&str>,
    columns: Option<&str>,
    detect: impl FnOnce() -> Option<usize>,
) -> usize {
    parse_width(terminal_width, columns)
        .or_else(detect)
        .filter(|&width| width > 0)
        .unwrap_or(96)
        // Keep bordered tables usable and bound allocations for padded rows.
        .clamp(24, 4096)
}

fn parse_width(terminal_width: Option<&str>, columns: Option<&str>) -> Option<usize> {
    [terminal_width, columns]
        .into_iter()
        .flatten()
        .filter_map(|value| value.trim().parse::<usize>().ok())
        .find(|&width| width > 0)
}

/// Render a complete result on one line unless a width is requested.
#[must_use]
pub fn result_parts(nodeid: &str, label: &str, timing: &str, width: Option<usize>) -> [String; 3] {
    match width {
        Some(width) => wrap_result(nodeid, label, timing, width),
        None => [format!("{nodeid} "), label.to_owned(), format!(" {timing}")],
    }
}

/// Wrap a verbose row before applying any ANSI styles. The three parts can be
/// styled independently (test ID, outcome, timing) or concatenated as-is.
#[must_use]
pub fn wrap_result(nodeid: &str, label: &str, timing: &str, width: usize) -> [String; 3] {
    let mut prefix = wrap_text(nodeid, width);
    let last_width = prefix.rsplit('\n').next().unwrap_or_default().width();
    let suffix = label.width() + 1 + timing.width();
    // Prefer to keep the outcome and duration together on a continuation line.
    prefix.push_str(if last_width + 1 + suffix > width {
        "\n  "
    } else {
        " "
    });
    let gap = if suffix + 2 > width { "\n  " } else { " " };
    [prefix, label.to_owned(), format!("{gap}{timing}")]
}

// Measure display cells and never split a grapheme cluster.
pub(crate) fn wrap_text(text: &str, width: usize) -> String {
    if text.len() <= width {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut used = 0;
    for grapheme in text.graphemes(true) {
        if grapheme.ends_with('\n') {
            used = 0;
        } else {
            let cells = grapheme.width();
            if used > 0 && used + cells > width {
                out.push('\n');
                used = 0;
                if width >= 2 + cells {
                    out.push_str("  ");
                    used = 2;
                }
            }
            used += cells;
        }
        out.push_str(grapheme);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_width_precedes_detection_and_supports_wide_terminals() {
        assert_eq!(resolve_width(Some("220"), Some("80"), || None), 220);
        assert_eq!(resolve_width(None, Some(" 196 "), || Some(80)), 196);
        assert_eq!(resolve_width(None, None, || Some(184)), 184);
        assert_eq!(resolve_width(None, None, || None), 96);
    }

    #[test]
    fn ignore_invalid_widths_and_bound_panel_allocations() {
        assert_eq!(resolve_width(Some("0"), Some("78"), || None), 78);
        assert_eq!(resolve_width(Some("-2"), Some("bad"), || Some(39)), 39);
        assert_eq!(resolve_width(Some(""), Some("0"), || Some(0)), 96);
        assert_eq!(resolve_width(Some("1"), None, || None), 24);
        assert_eq!(resolve_width(Some("999999"), None, || None), 4096);
    }

    #[test]
    fn continuation_lines_respect_display_cells_and_grapheme_boundaries() {
        let text = "abc界e\u{301}👩‍💻 tail";
        let wrapped = wrap_text(text, 6);
        assert!(wrapped.starts_with("abc界e\u{301}\n  👩‍💻"));
        assert!(wrapped.lines().all(|line| line.width() <= 6));
        assert_eq!(wrapped.replace("\n  ", ""), text);
        assert_eq!(wrap_text("界界\n界界", 4), "界界\n界界");
    }

    #[test]
    fn result_outcome_and_timing_move_to_a_continuation_together() {
        let line = wrap_result("test.py::test_demo", "TIMED OUT", "(123.4ms)", 24).concat();
        assert_eq!(line, "test.py::test_demo\n  TIMED OUT (123.4ms)");
    }
}
