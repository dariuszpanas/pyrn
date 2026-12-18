//! Rich terminal presentation for `pyrn` powered by `fast-rich`.
//!
//! Renders rounded Unicode panels, aligned tables, styled verdict badges, and structured help
//! pages while respecting `NO_COLOR`, `FORCE_COLOR`, `GITHUB_ACTIONS`, `--plain`, and TTY state.

use crate::self_manage::SelfStatus;
use clap::{Command, ValueEnum};
use fast_rich::{
    Padding, Panel, Style, Text,
    console::RenderContext,
    padding::PaddingSpec,
    panel::BorderStyle,
    renderable::Renderable,
    style::Color,
    table::{Cell, Column, ColumnWidth, Row, Table},
    text::{Alignment, Overflow, Span},
};
use pyrn_core::{CacheStats, ExecVerdict, PyrnConfig, ReplaySummary, SlotRole, TestPlan};
use pyrn_runner::{
    BottleneckHint, BottleneckSeverity, DoctorReport, LogProgress, QualifyDivergenceKind,
    QualifyLegSummary, QualifyReport, RunReport, TestOutcome, TestRecord, WorkerStats,
    analyze_plan_bottlenecks,
    progress::{in_ci, safe_nodeid},
    terminal::{has_explicit_width, output_width, result_parts},
};
use std::collections::BTreeMap;
use std::env;
use std::io::IsTerminal;
use std::path::Path;
use unicode_width::UnicodeWidthStr;

/// Failure traceback presentation style for `pyrn run --tb`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum TracebackStyle {
    /// Compact trailing traceback (expands to full untruncated output under `-vv`).
    #[default]
    Auto,
    /// Shorter compact trailing traceback snippet.
    Short,
    /// Complete untruncated traceback and captured output sections.
    #[value(alias = "full")]
    Long,
    /// Ask pytest to format a native Python traceback.
    Native,
    /// Single-line failure summary per failing test.
    Line,
    /// Suppress failure tracebacks (show failure headers only).
    No,
}

fn split_longrepr_sections(longrepr: &str) -> (&str, Option<&str>) {
    if longrepr.starts_with("--- Captured ") {
        return ("", Some(longrepr));
    }
    if let Some(idx) = longrepr.find("\n--- Captured ") {
        let tb = &longrepr[..idx];
        let sections = &longrepr[idx + 1..];
        return (tb, Some(sections));
    }
    (longrepr, None)
}

fn extract_one_line_summary(tb_part: &str) -> Option<String> {
    let last_non_empty = tb_part
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())?;
    let last_e = tb_part
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| l.starts_with("E "))
        .map(|l| l.trim_start_matches('E').trim());
    if let Some(e_msg) = last_e
        && !e_msg.is_empty()
        && last_non_empty != e_msg
        && !last_non_empty.starts_with("E ")
    {
        return Some(format!("{last_non_empty} — {e_msg}"));
    }
    Some(last_non_empty.to_owned())
}

fn push_traceback_lines(body: &mut Text, tb_part: &str, max_tail_lines: Option<usize>) {
    let lines: Vec<&str> = tb_part.lines().collect();
    if lines.is_empty() {
        return;
    }
    let start = match max_tail_lines {
        Some(limit) => lines.len().saturating_sub(limit),
        None => 0,
    };
    if start > 0 {
        body.push_styled(
            format!("  ... ({start} earlier lines omitted; use --tb=long or -vv for full)\n"),
            Style::new().dim(),
        );
    }
    for line in &lines[start..] {
        let style = if line.trim_start().starts_with("E ") {
            Style::new().foreground(Color::Red)
        } else {
            Style::new().dim()
        };
        body.push_styled(format!("  {line}\n"), style);
    }
}

fn push_captured_sections(body: &mut Text, sections: &str, max_tail_lines: Option<usize>) {
    let lines: Vec<&str> = sections.lines().collect();
    if lines.is_empty() {
        return;
    }
    let start = match max_tail_lines {
        Some(limit) => lines.len().saturating_sub(limit),
        None => 0,
    };
    if start > 0 {
        body.push_styled(
            format!(
                "  ... ({start} earlier captured lines omitted; use --tb=long or -vv for full)\n"
            ),
            Style::new().dim(),
        );
    }
    for line in &lines[start..] {
        let trimmed = line.trim_start();
        let style = if trimmed.starts_with("--- Captured ") && trimmed.ends_with(" ---") {
            Style::new().foreground(Color::Cyan).bold()
        } else {
            Style::new().dim()
        };
        body.push_styled(format!("  {line}\n"), style);
    }
}

fn outcome_badge(outcome: TestOutcome) -> (&'static str, Style) {
    match outcome {
        TestOutcome::Passed => ("PASSED", Style::new().foreground(Color::Green).bold()),
        TestOutcome::Cached => ("CACHED", Style::new().foreground(Color::Cyan).bold()),
        TestOutcome::Failed => ("FAILED", Style::new().foreground(Color::Red).bold()),
        TestOutcome::Error => ("ERROR", Style::new().foreground(Color::Red).bold()),
        TestOutcome::TimedOut => ("TIMED OUT", Style::new().foreground(Color::Red).bold()),
        TestOutcome::Crashed => ("CRASHED", Style::new().foreground(Color::Red).bold()),
        TestOutcome::Skipped => ("SKIPPED", Style::new().foreground(Color::Yellow)),
        TestOutcome::Xfailed => ("XFAIL", Style::new().foreground(Color::Yellow)),
        TestOutcome::Xpassed => ("XPASS", Style::new().foreground(Color::Yellow).bold()),
        TestOutcome::Flaky => ("FLAKY", Style::new().foreground(Color::Yellow).bold()),
    }
}

/// Styled Rich output renderer targeting either stdout or stderr.
pub struct RichOutput {
    /// Keep completed CI progress rows out of the final verbose listing.
    pub streamed: Option<LogProgress>,
    verbose_width: Option<usize>,
    context: RenderContext,
    styled: bool,
    colors: bool,
    border: BorderStyle,
    buffer: String,
}

fn env_flag(name: &str) -> bool {
    env::var_os(name).is_some_and(|v| !v.is_empty() && v != "0")
}

impl RichOutput {
    /// Create a renderer for stdout or stderr, honoring `--plain`, `NO_COLOR`, and terminal width.
    #[must_use]
    pub fn new(stderr: bool, plain: bool) -> Self {
        let terminal = if stderr {
            std::io::stderr().is_terminal()
        } else {
            std::io::stdout().is_terminal()
        };
        let width = output_width(stderr);
        let dumb = env::var("TERM")
            .is_ok_and(|s| matches!(s.to_ascii_lowercase().as_str(), "dumb" | "unknown"));
        let forced =
            env_flag("GITHUB_ACTIONS") || env_flag("FORCE_COLOR") || env_flag("CLICOLOR_FORCE");
        let styled = !plain && !dumb && (terminal || forced);
        let colors = styled && !env_flag("NO_COLOR");
        Self {
            streamed: None,
            verbose_width: (has_explicit_width() || (terminal && !in_ci())).then_some(width),
            context: RenderContext {
                width,
                height: None,
            },
            styled,
            colors,
            border: if plain {
                BorderStyle::Ascii
            } else {
                BorderStyle::Rounded
            },
            buffer: String::new(),
        }
    }

    #[must_use]
    pub fn finish(self) -> String {
        self.buffer
    }

    fn append_span(&mut self, text: &str, style: &Style) {
        let prefix = if self.styled {
            sgr(style, self.colors)
        } else {
            String::new()
        };
        if prefix.is_empty() || text.is_empty() {
            self.buffer.push_str(text);
        } else {
            self.buffer.push_str("\x1b[");
            self.buffer.push_str(&prefix);
            self.buffer.push('m');
            self.buffer.push_str(text);
            self.buffer.push_str("\x1b[0m");
        }
    }

    fn append(&mut self, item: &impl Renderable) {
        for segment in item.render(&self.context) {
            for span in segment.spans {
                self.append_span(&span.text, &span.style);
            }
            if segment.newline {
                self.buffer.push('\n');
            }
        }
    }

    fn render_coverage(&mut self, report: &RunReport) {
        let Some(table) = report
            .coverage_term_report
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        else {
            return;
        };
        let table = table.trim_end_matches(['\r', '\n']);
        let style = if report.coverage_threshold_error.is_some() {
            Style::new().foreground(Color::Red).bold()
        } else {
            Style::new().foreground(Color::Cyan).bold()
        };

        // Reserve one border and one padding cell per side. Keep coverage.py's
        // columns together even when only a single missing-line list overflows.
        let width = self.context.width;
        if table
            .lines()
            .all(|line| line.width() <= width.saturating_sub(4))
        {
            let body = Text::plain(table.replace("\r\n", "\n")).no_wrap();
            self.append(&self.panel("Coverage Report", body, style));
            return;
        }

        let rule = self.border.to_box().top.mid;
        let mut heading = format!("{rule}{rule} Coverage Report ");
        let pad = width.saturating_sub(heading.width());
        heading.extend(std::iter::repeat_n(rule, pad));
        self.append_span(&heading, &style);
        self.buffer.push('\n');
        self.buffer.push_str(table);
        self.buffer.push('\n');
        self.append_span(&rule.to_string().repeat(width), &style);
        self.buffer.push('\n');
    }

    fn panel(
        &self,
        title: &str,
        item: impl Renderable + Send + Sync + 'static,
        style: Style,
    ) -> Panel {
        Panel::renderable(item)
            .title(title)
            .title_align(Alignment::Left)
            .title_style(style)
            .border_style(self.border)
            .style(style)
            .expand(true)
            .padding(1, 0)
    }

    fn kv_table(&self, rows: Vec<(&'static str, Text)>) -> Table {
        let mut table = Table::new()
            .show_header(false)
            .show_border(false)
            .show_edge(false)
            .show_row_lines(false)
            .pad_edge(false)
            .padding(1)
            .expand(true);
        let key_cap = rows
            .iter()
            .map(|(k, _)| k.width())
            .max()
            .unwrap_or(18)
            .clamp(18, 24);
        table.add_column(
            Column::new("")
                .width(ColumnWidth::Fixed((self.context.width / 3).min(key_cap)))
                .overflow(Overflow::Wrap)
                .style(Style::new().dim()),
        );
        table.add_column(Column::new("").overflow(Overflow::Wrap));
        for (k, v) in rows {
            table.add_row_obj(Row::cells([Cell::Text(Text::from(k)), Cell::Text(v)]));
        }
        table
    }

    /// Render a framed error box to stderr.
    pub fn render_error(&mut self, title: &str, message: &str) {
        let text = Text::from(message.to_owned());
        self.append(&self.panel(title, text, Style::new().foreground(Color::Red).bold()));
    }

    /// Render Rich command help matching framed Options / Commands panels.
    pub fn render_help(&mut self, cmd: &Command) {
        let mut usage_cmd = cmd.clone();
        let usage = usage_cmd.render_usage().to_string();
        let mut usage_text = Text::new();
        usage_text.push_styled(usage, Style::new().bold());
        self.append(&Padding::new(usage_text, PaddingSpec::new(1, 1, 0, 1)));

        if let Some(about) = cmd.get_about() {
            self.append(&Padding::new(
                Text::from(about.to_string()),
                PaddingSpec::new(1, 1, 1, 1),
            ));
        }

        // Options panel
        let mut opt_rows: Vec<(String, String)> = Vec::new();
        for arg in cmd.get_arguments() {
            let id = arg.get_id().as_str();
            if arg.is_hide_set() || arg.is_positional() || matches!(id, "help" | "version") {
                continue;
            }
            let mut flag = String::new();
            if let Some(short) = arg.get_short() {
                flag.push('-');
                flag.push(short);
                if arg.get_long().is_some() {
                    flag.push_str(", ");
                }
            }
            if let Some(long) = arg.get_long() {
                flag.push_str("--");
                flag.push_str(long);
            }
            if arg.get_action().takes_values() {
                let vn = arg
                    .get_value_names()
                    .and_then(|v| v.first())
                    .map(|s| s.as_str().to_string())
                    .unwrap_or_else(|| arg.get_id().as_str().to_ascii_uppercase());
                flag.push(' ');
                flag.push_str(&vn);
            }
            let help = arg.get_help().map(ToString::to_string).unwrap_or_default();
            opt_rows.push((flag, help));
        }
        opt_rows.push((
            "-h, --help".to_owned(),
            "Show this message and exit.".to_owned(),
        ));
        if cmd.get_version().is_some() {
            opt_rows.push((
                "-V, --version".to_owned(),
                "Show the installed pyrn version and exit.".to_owned(),
            ));
        }

        if !opt_rows.is_empty() {
            let max_flag = opt_rows
                .iter()
                .map(|(f, _)| f.len())
                .max()
                .unwrap_or(16)
                .clamp(14, 34);
            let mut table = Table::new()
                .show_header(false)
                .show_border(false)
                .show_edge(false)
                .show_row_lines(false)
                .pad_edge(false)
                .padding(1)
                .expand(true);
            table.add_column(
                Column::new("")
                    .width(ColumnWidth::Fixed(max_flag + 1))
                    .no_wrap(true)
                    .style(Style::parse("bold cyan")),
            );
            table.add_column(Column::new("").overflow(Overflow::Wrap));
            for (f, h) in opt_rows {
                table.add_row_obj(Row::cells([
                    Cell::Text(Text::from(f)),
                    Cell::Text(Text::from(h)),
                ]));
            }
            self.append(&self.panel("Options", table, Style::new().dim()));
        }

        // Commands panel
        let subcommands: Vec<&Command> = cmd
            .get_subcommands()
            .filter(|s| !s.is_hide_set() && s.get_name() != "help")
            .collect();
        if !subcommands.is_empty() {
            let max_name = subcommands
                .iter()
                .map(|s| s.get_name().len())
                .max()
                .unwrap_or(12)
                .clamp(12, 20);
            let mut table = Table::new()
                .show_header(false)
                .show_border(false)
                .show_edge(false)
                .show_row_lines(false)
                .pad_edge(false)
                .padding(1)
                .expand(true);
            table.add_column(
                Column::new("")
                    .width(ColumnWidth::Fixed(max_name + 2))
                    .no_wrap(true)
                    .style(Style::parse("bold yellow")),
            );
            table.add_column(Column::new("").overflow(Overflow::Wrap));
            for sc in subcommands {
                let about = sc.get_about().map(ToString::to_string).unwrap_or_default();
                table.add_row_obj(Row::cells([
                    Cell::Text(Text::from(sc.get_name().to_owned())),
                    Cell::Text(Text::from(about)),
                ]));
            }
            self.append(&self.panel("Commands", table, Style::new().dim()));
        }

        let mut footer = Text::new();
        footer.push_styled("Docs: ", Style::new().dim());
        footer.push_styled(
            "https://dariuszpanas.github.io/pyrn/commands.html",
            Style::parse("cyan"),
        );
        self.append(&Padding::new(footer, PaddingSpec::new(0, 1, 1, 1)));
    }

    fn append_verbose_result(&mut self, rec: &TestRecord) {
        let (label, style) = outcome_badge(rec.outcome);
        let [nodeid, outcome, timing] = result_parts(
            &safe_nodeid(&rec.nodeid),
            label,
            &format!("({:.1}ms)", rec.total_ms),
            self.verbose_width,
        );
        self.buffer.push_str(&nodeid);
        self.append_span(&outcome, &style);
        self.append_span(&timing, &Style::new().dim());
        self.buffer.push('\n');
    }

    fn append_collection_skips(&mut self, report: &RunReport, verbose: u8) {
        if verbose == 0 || report.collection_skips.is_empty() {
            return;
        }
        for (nodeid, reason) in &report.collection_skips {
            self.buffer.push_str(&safe_nodeid(nodeid));
            self.append_span(" SKIPPED ", &Style::new().foreground(Color::Yellow));
            self.buffer.push_str(&safe_nodeid(reason));
            self.buffer.push('\n');
        }
        self.buffer.push('\n');
    }

    /// Render a Rich summary + diagnostics report for `pyrn run`.
    #[allow(clippy::too_many_arguments)]
    pub fn render_run_report(
        &mut self,
        report: &RunReport,
        cache_seeded: usize,
        top_slow: usize,
        show_failures: usize,
        verbose: u8,
        tb: TracebackStyle,
        tia_zero_impact: bool,
    ) {
        self.append_collection_skips(report, verbose);
        if verbose >= 1 && !report.results.is_empty() {
            let mut sorted: Vec<_> = report
                .results
                .iter()
                .filter(|record| {
                    !self
                        .streamed
                        .as_ref()
                        .is_some_and(|p| p.was_streamed(record))
                })
                .collect();
            sorted.sort_by(|a, b| a.nodeid.cmp(&b.nodeid));
            for rec in &sorted {
                self.append_verbose_result(rec);
            }
            if !sorted.is_empty() {
                self.buffer.push('\n');
            }
        }

        let is_empty_non_tia = !tia_zero_impact
            && report.total_collected == 0
            && report.tests_cached == 0
            && report.collection_errors.is_empty();
        let (verdict_label, border_style) = if is_empty_non_tia && report.exit_code != 0 {
            (
                "NO TESTS COLLECTED",
                Style::new().foreground(Color::Yellow).bold(),
            )
        } else {
            match report.verdict {
                ExecVerdict::Pass => ("PASSED", Style::new().foreground(Color::Green).bold()),
                ExecVerdict::Flaky => ("FLAKY", Style::new().foreground(Color::Yellow).bold()),
                ExecVerdict::Failed => ("FAILED", Style::new().foreground(Color::Red).bold()),
                ExecVerdict::TimedOut => ("TIMED OUT", Style::new().foreground(Color::Red).bold()),
                ExecVerdict::ConfigError => ("ERROR", Style::new().foreground(Color::Red).bold()),
            }
        };

        let mut outcome_text = Text::new();
        outcome_text.push_styled(
            format!("{} passed", report.passed),
            Style::new().foreground(Color::Green).bold(),
        );
        if report.tests_cached > 0 {
            outcome_text.push_styled(
                format!(" · {} cached", report.tests_cached),
                Style::new().foreground(Color::Cyan).bold(),
            );
        }
        let total_fail = report.failed + report.errors + report.timed_out + report.crashed;
        if total_fail > 0 {
            outcome_text.push_styled(
                format!(
                    " · {} failed ({} err, {} timeout, {} crash)",
                    report.failed, report.errors, report.timed_out, report.crashed
                ),
                Style::new().foreground(Color::Red).bold(),
            );
        } else {
            outcome_text.push_styled(" · 0 failed", Style::new().dim());
        }
        if report.skipped > 0 {
            outcome_text.push_styled(
                format!(" · {} skipped", report.skipped),
                Style::new().foreground(Color::Yellow),
            );
        }
        if report.xfailed > 0 {
            outcome_text.push_styled(
                format!(" · {} xfailed", report.xfailed),
                Style::new().foreground(Color::Yellow),
            );
        }
        if report.xpassed > 0 {
            outcome_text.push_styled(
                format!(" · {} xpassed", report.xpassed),
                Style::new().foreground(Color::Yellow).bold(),
            );
        }
        if report.flaky > 0 {
            outcome_text.push_styled(
                format!(" · {} flaky", report.flaky),
                Style::new().foreground(Color::Yellow).bold(),
            );
        }
        outcome_text.push_styled(
            format!(
                "  (executed={}, deselected={})",
                report.total_collected, report.deselected
            ),
            Style::new().dim(),
        );

        let mut timing_text = Text::new();
        timing_text.push_styled(
            format!("{:.2}s wall", report.wall_ms as f64 / 1000.0),
            Style::new().bold(),
        );
        if let Some(ms) = report.daemon_queue_ms {
            timing_text.push_styled(format!(" · queued {ms}ms"), Style::new().dim());
        }
        timing_text.push_styled(
            format!(
                "  |  discovery {}ms · pool {}ms · collect {:.2}s · db {:.2}s (tpl={}) · restarts {}",
                report.discovery_ms,
                report.pool_ready_ms,
                report.collect_total_ms / 1000.0,
                report.db_setup_total_ms / 1000.0,
                report.db_template_hits,
                report.worker_restarts,
            ),
            Style::new().dim(),
        );

        let mut rows: Vec<(&str, Text)> = vec![
            (
                "Verdict",
                Text::from_spans([
                    Span::styled(verdict_label, border_style),
                    Span::styled(
                        format!(
                            "  ({} · role={} · tier={} · workers={} [{}])",
                            report.mode,
                            report.role.as_str(),
                            report.tier.as_str(),
                            report.workers_requested,
                            report.worker_limit_reason,
                        ),
                        Style::new().dim(),
                    ),
                ]),
            ),
            ("Outcomes", outcome_text),
            ("Timing", timing_text),
        ];

        if let Some(ref hybrid) = report.hybrid_lane {
            let style = if hybrid.skipped_reason.is_some() {
                Style::new().foreground(Color::Yellow)
            } else {
                Style::new().foreground(Color::Cyan)
            };
            rows.push((
                "Hybrid",
                Text::from_spans([Span::styled(hybrid.format_summary(), style)]),
            ));
        }
        if let Some(ref cov) = report.coverage_file {
            rows.push((
                "Coverage",
                Text::from_spans([Span::styled(
                    format!("sysmon merged -> {cov}"),
                    Style::new().foreground(Color::Cyan),
                )]),
            ));
        }
        if !report.coverage_reports.is_empty() {
            rows.push((
                "Cov Reports",
                Text::from_spans([Span::styled(
                    report.coverage_reports.join(" · "),
                    Style::new().foreground(Color::Cyan),
                )]),
            ));
        }
        if let Some(ref cov_err) = report.coverage_threshold_error {
            rows.push((
                "Cov Gate",
                Text::from_spans([Span::styled(
                    cov_err.clone(),
                    Style::new().foreground(Color::Red).bold(),
                )]),
            ));
        }
        if cache_seeded > 0 {
            rows.push((
                "CAS Cache",
                Text::from_spans([Span::styled(
                    format!("seeded {cache_seeded} passing entries"),
                    Style::new().foreground(Color::Cyan),
                )]),
            ));
        }
        if is_empty_non_tia {
            rows.push((
                "Warning",
                Text::from_spans([Span::styled(
                    format!(
                        "no tests collected (deselected={}; exit={})",
                        report.deselected, report.exit_code
                    ),
                    Style::new().foreground(Color::Yellow).bold(),
                )]),
            ));
        } else if tia_zero_impact
            && report.total_collected == 0
            && report.tests_cached == 0
            && report.collection_errors.is_empty()
        {
            let tia_note = if report.deselected > 0 {
                format!(
                    "0 impacted tests matching filter ({} deselected; nothing to run)",
                    report.deselected
                )
            } else {
                "0 impacted tests (nothing to run)".to_owned()
            };
            rows.push((
                "TIA",
                Text::from_spans([Span::styled(
                    tia_note,
                    Style::new().foreground(Color::Green),
                )]),
            ));
        }

        let summary_table = self.kv_table(rows);
        let title = format!("pyrn run · {}", report.role.as_str());
        self.append(&self.panel(&title, summary_table, border_style));
        self.render_coverage(report);

        // Failures / Faults / Flakes panel
        let effective_tb = if tb == TracebackStyle::Auto && verbose >= 2 {
            TracebackStyle::Long
        } else {
            tb
        };
        let failures: Vec<&TestRecord> = report
            .results
            .iter()
            .filter(|r| r.outcome.is_failure() || r.outcome == TestOutcome::Flaky)
            .collect();
        if !failures.is_empty() {
            let mut body = Text::new();
            for (idx, rec) in failures.iter().take(show_failures).enumerate() {
                if idx > 0 {
                    body.push("\n");
                }
                let badge_style = if rec.outcome == TestOutcome::Flaky {
                    Style::new().foreground(Color::Yellow).bold()
                } else {
                    Style::new().foreground(Color::Red).bold()
                };
                body.push_styled(format!("[{:?}] ", rec.outcome), badge_style);
                body.push_styled(rec.nodeid.clone(), Style::new().bold());
                body.push_styled(
                    format!(
                        " ({:.1}ms, {}, attempts={})\n",
                        rec.total_ms, rec.worker_id, rec.attempts
                    ),
                    Style::new().dim(),
                );
                if let Some(ref lr) = rec.longrepr {
                    let (tb_part, sections_part) = split_longrepr_sections(lr);
                    match effective_tb {
                        TracebackStyle::No => {}
                        TracebackStyle::Line => {
                            if let Some(summary) = extract_one_line_summary(tb_part) {
                                body.push_styled(
                                    format!("  {summary}\n"),
                                    Style::new().foreground(Color::Red),
                                );
                            }
                        }
                        TracebackStyle::Short => {
                            push_traceback_lines(&mut body, tb_part, Some(8));
                            if let Some(secs) = sections_part {
                                push_captured_sections(&mut body, secs, Some(8));
                            }
                        }
                        TracebackStyle::Auto => {
                            push_traceback_lines(&mut body, tb_part, Some(14));
                            if let Some(secs) = sections_part {
                                push_captured_sections(&mut body, secs, Some(16));
                            }
                        }
                        TracebackStyle::Long | TracebackStyle::Native => {
                            push_traceback_lines(&mut body, tb_part, None);
                            if let Some(secs) = sections_part {
                                push_captured_sections(&mut body, secs, None);
                            }
                        }
                    }
                }
            }
            if failures.len() > show_failures {
                let omitted = failures.len() - show_failures;
                body.push_styled(
                    format!(
                        "... ({omitted} more omitted). Use --show-failures {} to show all.\n",
                        failures.len()
                    ),
                    Style::new().dim(),
                );
            }
            let ftitle = format!("Failures / Faults / Flakes ({})", failures.len());
            self.append(&self.panel(&ftitle, body, Style::new().foreground(Color::Red).bold()));
        }

        // Collection errors panel
        self.render_collection_errors_panel(&report.collection_errors, show_failures, verbose, tb);
        self.render_pytest_warnings(report, verbose);

        // Slow diagnostics panel
        if top_slow > 0 && !report.results.is_empty() {
            self.render_slow_diagnostics(report, top_slow);
        }

        // Actionable bottleneck & refactoring hints (suppressed when empty)
        self.render_bottlenecks_panel(&report.bottlenecks);
    }

    /// Show warnings after failures. Repeated calls from different tests often
    /// point at the same deprecated API, so group by the location of the warning.
    fn render_pytest_warnings(&mut self, report: &RunReport, verbose: u8) {
        let mut total = report.warnings_dropped;
        let mut groups = BTreeMap::new();
        for warning in &report.warnings {
            total = total.saturating_add(warning.count);
            let key = (
                &warning.filename,
                warning.lineno,
                &warning.category,
                &warning.message,
            );
            let (count, nodeid) = groups
                .entry(key)
                .or_insert((0usize, warning.nodeid.as_str()));
            *count = count.saturating_add(warning.count);
            if *nodeid != warning.nodeid {
                *nodeid = "";
            }
        }
        if total == 0 {
            return;
        }
        let title = format!("Pytest warnings ({total})");
        if report.warnings_suppressed {
            self.buffer.push_str(&format!("{title}\n"));
            return;
        }
        let mut body = Text::new();
        let limit = if verbose == 0 { 10 } else { usize::MAX };
        for ((filename, line, category, message), (count, nodeid)) in groups.iter().take(limit) {
            body.push_styled(
                format!("{}:{line}", safe_nodeid(filename)),
                Style::new().bold(),
            );
            if *count > 1 {
                body.push(format!(" ({count} times)"));
            }
            if verbose > 0 && !nodeid.is_empty() {
                body.push_styled(format!(" · {}", safe_nodeid(nodeid)), Style::new().dim());
            }
            body.push(format!(
                "\n  {}: {}\n",
                safe_nodeid(category),
                safe_nodeid(message)
            ));
        }
        if groups.len() > limit {
            body.push(format!(
                "{} more warning groups. Use -v to see them.\n",
                groups.len() - limit
            ));
        }
        if report.warnings_dropped > 0 {
            body.push(format!(
                "{} additional warnings exceeded the report limit.\n",
                report.warnings_dropped
            ));
        }
        self.append(&self.panel(&title, body, Style::new().foreground(Color::Yellow)));
    }

    /// Render a compact `Optimization Hints` panel when one or more genuine bottlenecks fired.
    pub fn render_bottlenecks_panel(&mut self, hints: &[BottleneckHint]) {
        if hints.is_empty() {
            return;
        }
        let has_warn = hints.iter().any(|h| h.severity == BottleneckSeverity::Warn);
        let border_style = if has_warn {
            Style::new().foreground(Color::Yellow).bold()
        } else {
            Style::new().foreground(Color::Cyan).bold()
        };

        let mut table = Table::new()
            .show_header(false)
            .show_border(false)
            .show_edge(false)
            .show_row_lines(false)
            .pad_edge(false)
            .padding(1)
            .expand(true);
        table.add_column(Column::new("").width(ColumnWidth::Fixed(5)).no_wrap(true));
        table.add_column(Column::new("").overflow(Overflow::Wrap));

        for (idx, hint) in hints.iter().enumerate() {
            let (badge_label, badge_style) = match hint.severity {
                BottleneckSeverity::Warn => ("WARN", Style::new().foreground(Color::Yellow).bold()),
                BottleneckSeverity::Info => ("INFO", Style::new().foreground(Color::Cyan).bold()),
            };
            let mut detail = Text::new();
            detail.push_styled(hint.code.clone(), Style::new().bold());
            detail.push_styled(" · ", Style::new().dim());
            detail.push(hint.summary.clone());
            detail.push("\n");
            detail.push_styled(format!("Cause: {}\n", hint.cause), Style::new().dim());
            detail.push_styled("Hint:  ", Style::new().foreground(Color::Cyan).bold());
            detail.push(hint.suggestion.clone());
            if idx + 1 < hints.len() {
                detail.push("\n");
            }
            table.add_row_obj(Row::cells([
                Cell::Text(Text::from_spans([Span::styled(badge_label, badge_style)])),
                Cell::Text(detail),
            ]));
        }

        let title = format!("Optimization Hints ({})", hints.len());
        self.append(&self.panel(&title, table, border_style));
    }

    fn render_slow_diagnostics(&mut self, report: &RunReport, top_n: usize) {
        let total_setup_ms: f64 = report.results.iter().map(|r| r.setup_ms).sum();
        let total_call_ms: f64 = report.results.iter().map(|r| r.call_ms).sum();
        let total_teardown_ms: f64 = report.results.iter().map(|r| r.teardown_ms).sum();
        let total_phase_ms = total_setup_ms + total_call_ms + total_teardown_ms;

        let balance = summarize_worker_balance(&report.worker_stats, report.wall_ms);

        let mut diag_rows = vec![
            (
                "Summed test phase time",
                Text::from(format!(
                    "setup {:.2}s ({:.1}%) · call {:.2}s ({:.1}%) · teardown {:.2}s ({:.1}%)",
                    total_setup_ms / 1000.0,
                    pct(total_setup_ms, total_phase_ms),
                    total_call_ms / 1000.0,
                    pct(total_call_ms, total_phase_ms),
                    total_teardown_ms / 1000.0,
                    pct(total_teardown_ms, total_phase_ms),
                )),
            ),
            (
                "Worker balance",
                Text::from(format!(
                    "active={} · median {:.2}s · max {:.2}s ({}) · tail_skew {:.2}s · efficiency {:.1}%",
                    balance.active_count,
                    balance.median_ms / 1000.0,
                    balance.max_ms / 1000.0,
                    balance.straggler_id,
                    balance.tail_skew_ms / 1000.0,
                    balance.efficiency_pct,
                )),
            ),
        ];

        let mut by_file: BTreeMap<String, (f64, usize)> = BTreeMap::new();
        for r in report
            .results
            .iter()
            .filter(|r| r.outcome != TestOutcome::Cached)
        {
            let f = r.nodeid.split("::").next().unwrap_or(&r.nodeid).to_owned();
            let entry = by_file.entry(f).or_insert((0.0, 0));
            entry.0 += r.total_ms;
            entry.1 += 1;
        }
        let mut file_vec: Vec<(String, f64, usize)> =
            by_file.into_iter().map(|(f, (ms, n))| (f, ms, n)).collect();
        file_vec.sort_by(|a, b| b.1.total_cmp(&a.1));

        let mut by_test: Vec<&TestRecord> = report
            .results
            .iter()
            .filter(|r| r.outcome != TestOutcome::Cached)
            .collect();
        by_test.sort_by(|a, b| b.total_ms.total_cmp(&a.total_ms));

        if !by_test.is_empty() {
            let mut top_tests = Text::new();
            for (idx, rec) in by_test.iter().take(top_n).enumerate() {
                if idx > 0 {
                    top_tests.push("\n");
                }
                top_tests.push_styled(
                    format!("{:7.1}ms ", rec.total_ms),
                    Style::parse("bold yellow"),
                );
                top_tests.push(rec.nodeid.clone());
            }
            diag_rows.push(("Slowest tests", top_tests));
        }

        if !file_vec.is_empty() {
            let mut top_files = Text::new();
            for (idx, (f, ms, n)) in file_vec.iter().take(top_n).enumerate() {
                if idx > 0 {
                    top_files.push("\n");
                }
                top_files.push_styled(format!("{:7.1}ms ", ms), Style::parse("bold cyan"));
                top_files.push_styled(format!("({n:>4} tests) "), Style::new().dim());
                top_files.push(f.clone());
            }
            diag_rows.push(("Slowest files", top_files));
        }

        self.append(&self.panel("Diagnostics", self.kv_table(diag_rows), Style::new().dim()));
    }

    /// Render `pyrn plan` output.
    pub fn render_plan_report(&mut self, plan: &TestPlan, role: SlotRole, all_files: bool) {
        let imp = &plan.impact;
        let mut rows: Vec<(&str, Text)> = vec![
            (
                "Mode",
                Text::from(format!(
                    "pure in-memory TIA · tier={} · role={}",
                    imp.effective_tier.as_str(),
                    role.as_str()
                )),
            ),
            (
                "Selected",
                Text::from_spans([
                    Span::styled(
                        format!("{}/{} files", imp.impacted_test_files, imp.total_test_files),
                        Style::new().foreground(Color::Green).bold(),
                    ),
                    Span::styled(
                        {
                            let reduction = if imp.reduction_pct > 0.05 {
                                format!("-{:.1}%", imp.reduction_pct)
                            } else {
                                "0.0%".to_owned()
                            };
                            format!(
                                " ({}/{} nodes · {} reduction · {} symbol-pruned · {} tainted)",
                                imp.impacted_test_nodes,
                                imp.total_test_nodes,
                                reduction,
                                imp.symbol_pruned_edges,
                                imp.tainted_test_nodes,
                            )
                        },
                        Style::new().dim(),
                    ),
                ]),
            ),
            (
                "Timing",
                Text::from(format!(
                    "parse {:.1}ms · graph {:.1}ms · impact {:.2}ms · env={} · proj={}",
                    plan.parse_and_hash_ms,
                    plan.graph_build_ms,
                    imp.eval_ms,
                    &plan.env_fingerprint[..16.min(plan.env_fingerprint.len())],
                    &plan.project_fingerprint[..16.min(plan.project_fingerprint.len())],
                )),
            ),
        ];
        if !imp.full_fallback_reasons.is_empty() {
            rows.push((
                "Fallback",
                Text::from_spans([Span::styled(
                    imp.full_fallback_reasons.join("; "),
                    Style::new().foreground(Color::Yellow),
                )]),
            ));
        }
        if !imp.excluded_changed_files.is_empty() {
            let excl_limit = if all_files {
                imp.excluded_changed_files.len()
            } else {
                8
            };
            let mut excl_text = Text::new();
            for (idx, p) in imp
                .excluded_changed_files
                .iter()
                .take(excl_limit)
                .enumerate()
            {
                if idx > 0 {
                    excl_text.push("\n");
                }
                excl_text.push_styled(p.clone(), Style::new().dim());
            }
            if imp.excluded_changed_files.len() > excl_limit {
                excl_text.push_styled(
                    format!(
                        "\n... (+{} more excluded; pass --all-files or --json)",
                        imp.excluded_changed_files.len() - excl_limit
                    ),
                    Style::new().dim(),
                );
            }
            rows.push(("Excluded", excl_text));
        }
        if !imp.dynamic_import_sources.is_empty() {
            let dyn_limit = if all_files {
                imp.dynamic_import_sources.len()
            } else {
                10
            };
            let mut dyn_text = Text::new();
            for (idx, src) in imp
                .dynamic_import_sources
                .iter()
                .take(dyn_limit)
                .enumerate()
            {
                if idx > 0 {
                    dyn_text.push("\n");
                }
                dyn_text.push_styled(
                    src.module.clone(),
                    Style::new().foreground(Color::Yellow).bold(),
                );
                let reasons = src.reasons.join(", ");
                let test_word = if src.affected_test_count == 1 {
                    "test file"
                } else {
                    "test files"
                };
                dyn_text.push_styled(
                    format!(
                        " ({reasons} · reaches {} {test_word})",
                        src.affected_test_count
                    ),
                    Style::new().dim(),
                );
            }
            if imp.dynamic_import_sources.len() > dyn_limit {
                dyn_text.push_styled(
                    format!(
                        "\n... (+{} more; pass --all-files or --json)",
                        imp.dynamic_import_sources.len() - dyn_limit
                    ),
                    Style::new().dim(),
                );
            }
            let has_asset_fanout = imp.impacted.iter().any(|file| {
                file.reasons.iter().any(|reason| {
                    reason.starts_with("dynamic_asset_exec_suspect:")
                        || reason.starts_with("deleted_dynamic_asset_exec_suspect:")
                })
            });
            if has_asset_fanout {
                dyn_text.push_styled(
                    "\nTo narrow asset selection, run the full suite with --trace-granularity symbol --trace-out FILE, then plan with --trace-in FILE.",
                    Style::new().dim(),
                );
            }
            let sample = imp.dynamic_import_sources[0].module.as_str();
            dyn_text.push_styled(
                format!(
                    "\nOnly for a verified safe module, use --exempt-dynamic-import {sample} or [tia].exempt_dynamic_imports in .pyrn.toml"
                ),
                Style::new().dim(),
            );
            rows.push(("Dynamic imports", dyn_text));
        }
        let limit = if all_files {
            plan.selected_files.len()
        } else {
            30
        };
        if !plan.selected_files.is_empty() {
            let reasons_by_file: BTreeMap<&str, &[String]> = imp
                .impacted
                .iter()
                .map(|i| (i.test_file.as_str(), i.reasons.as_slice()))
                .collect();
            let mut file_text = Text::new();
            for (idx, f) in plan.selected_files.iter().take(limit).enumerate() {
                if idx > 0 {
                    file_text.push("\n");
                }
                match imp.selected_nodeids_by_file.get(f) {
                    Some(ids) if all_files || ids.len() == 1 => file_text.push(ids.join("\n")),
                    Some(ids) => file_text.push(format!("{f}  ({} tests selected)", ids.len())),
                    None => file_text.push(f.clone()),
                }
                if let Some(reasons) = reasons_by_file.get(f.as_str())
                    && !reasons.is_empty()
                {
                    let summary = if reasons.len() <= 2 {
                        reasons.join(", ")
                    } else {
                        format!(
                            "{}, {} (+{} more)",
                            reasons[0],
                            reasons[1],
                            reasons.len() - 2
                        )
                    };
                    file_text.push_styled(format!("  [{summary}]"), Style::new().dim());
                }
            }
            if plan.selected_files.len() > limit {
                file_text.push_styled(
                    format!(
                        "\n... (+{} more; pass --all-files or --json)",
                        plan.selected_files.len() - limit
                    ),
                    Style::new().dim(),
                );
            }
            rows.push(("Files", file_text));
        }
        self.append(&self.panel(
            "pyrn plan",
            self.kv_table(rows),
            Style::new().foreground(Color::Yellow).bold(),
        ));
        let bottlenecks = analyze_plan_bottlenecks(&plan.impact);
        self.render_bottlenecks_panel(&bottlenecks);
    }

    /// Render `pyrn doctor` output.
    pub fn render_doctor_report(
        &mut self,
        report: &DoctorReport,
        top_slow_files: &[(String, f64)],
    ) {
        let daemon_text = if report.daemon_running {
            Text::from_spans([Span::styled(
                format!(
                    "RUNNING (pid={:?}, workers={:?})",
                    report.daemon_pid, report.daemon_workers
                ),
                Style::new().foreground(Color::Green).bold(),
            )])
        } else {
            Text::from_spans([Span::styled(
                "stopped (start with `pyrn daemon start --repo .`)",
                Style::new().dim(),
            )])
        };
        let sysmon_style = if report.sys_monitoring_available {
            Style::new().foreground(Color::Green).bold()
        } else {
            Style::new().foreground(Color::Yellow)
        };
        let mut rows = vec![
            ("Repository", Text::from(report.project_root.clone())),
            (
                "Worker budget",
                Text::from(report.worker_budget_explanation.clone()),
            ),
            (
                "Python env",
                Text::from_spans([
                    Span::styled(report.python_exe.clone(), Style::new().bold()),
                    Span::styled(
                        format!(
                            " (Python={}, pytest={}, coverage={}, sys.monitoring=",
                            report.python_version.as_deref().unwrap_or("unknown"),
                            report.pytest_version.as_deref().unwrap_or("missing"),
                            report
                                .coverage_version
                                .as_deref()
                                .unwrap_or("not installed"),
                        ),
                        Style::new().dim(),
                    ),
                    Span::styled(report.sys_monitoring_available.to_string(), sysmon_style),
                    Span::styled(")", Style::new().dim()),
                ]),
            ),
            (
                "Discovery",
                Text::from(format!(
                    "pytest_config={} · testpaths={:?} · python_files={:?} · pure_autouse_guards={:?}",
                    report.pytest_config_source.as_deref().unwrap_or("none"),
                    report.testpaths,
                    report.python_files,
                    report.pure_autouse_guards
                )),
            ),
            (
                "Cache / DB",
                Text::from(format!(
                    "role={} · dir={} · sqlite_template_ready={}",
                    report.role.as_str(),
                    report.cache_dir,
                    report.sqlite_template_exists,
                )),
            ),
            ("Warm daemon", daemon_text),
        ];
        if !top_slow_files.is_empty() {
            let mut slow = Text::new();
            for (idx, (file, ms)) in top_slow_files.iter().enumerate() {
                if idx > 0 {
                    slow.push("\n");
                }
                slow.push_styled(format!("{ms:8.1} ms  "), Style::parse("bold cyan"));
                slow.push(file.clone());
            }
            rows.push(("Slowest history", slow));
        }
        self.append(&self.panel(
            "pyrn doctor",
            self.kv_table(rows),
            Style::new().foreground(Color::Cyan).bold(),
        ));
    }

    /// Render `pyrn cache status` output.
    pub fn render_cache_status(
        &mut self,
        role: SlotRole,
        db_path: &Path,
        db_bytes: u64,
        stats: &CacheStats,
    ) {
        let rows = vec![
            ("Role", Text::from(role.as_str())),
            ("DB path", Text::from(db_path.display().to_string())),
            (
                "DB size",
                Text::from(format!("{:.1} KiB", db_bytes as f64 / 1024.0)),
            ),
            (
                "Entries",
                Text::from(format!(
                    "{} total ({} agent, {} verify) · {} passed, {} failed, {} skipped\ncounted per static AST nodeid (parametrized = 1)",
                    stats.total_entries,
                    stats.agent_entries,
                    stats.verify_entries,
                    stats.passed_entries,
                    stats.failed_entries,
                    stats.skipped_entries
                )),
            ),
            (
                "Projects",
                Text::from(format!("{} distinct project(s)", stats.distinct_projects)),
            ),
            (
                "Cache hits",
                if stats.total_hits > 0 {
                    Text::from(format!(
                        "{} recorded (not incremented on read-only CAS lookups)",
                        stats.total_hits
                    ))
                } else {
                    Text::from("not tracked (read-only lock-free CAS lookups)")
                },
            ),
            (
                "Empty-collect",
                Text::from(format!(
                    "{} entries ({} cumulative hits)",
                    stats.empty_collection_entries, stats.empty_collection_hits
                )),
            ),
        ];
        self.append(&self.panel(
            "pyrn cache status",
            self.kv_table(rows),
            Style::new().foreground(Color::Cyan).bold(),
        ));
    }

    fn render_collection_errors_panel(
        &mut self,
        errors: &[String],
        show_failures: usize,
        verbose: u8,
        tb_style: TracebackStyle,
    ) {
        if errors.is_empty() {
            return;
        }
        let effective_tb = if verbose >= 2 && tb_style == TracebackStyle::Auto {
            TracebackStyle::Long
        } else {
            tb_style
        };
        let limit = if verbose >= 2
            || matches!(effective_tb, TracebackStyle::Long | TracebackStyle::Native)
        {
            errors.len()
        } else {
            show_failures.max(1)
        };

        let mut body = Text::new();
        for (idx, err) in errors.iter().take(limit).enumerate() {
            if idx > 0 {
                body.push("\n");
            }
            let Some(header) = err.lines().next() else {
                continue;
            };
            body.push_styled(
                format!("{header}\n"),
                Style::new().foreground(Color::Red).bold(),
            );
            let after_header = &err[header.len()..];
            let rest = after_header
                .strip_prefix("\r\n")
                .or_else(|| after_header.strip_prefix('\n'))
                .unwrap_or(after_header);
            if rest.trim().is_empty() {
                continue;
            }
            let (tb_part, sections_part) = split_longrepr_sections(rest);
            match effective_tb {
                TracebackStyle::No => {}
                TracebackStyle::Line => {
                    if let Some(one_line) = extract_one_line_summary(tb_part) {
                        body.push_styled(
                            format!("  {one_line}\n"),
                            Style::new().foreground(Color::Red),
                        );
                    }
                }
                TracebackStyle::Short => {
                    push_traceback_lines(&mut body, tb_part, Some(8));
                    if let Some(secs) = sections_part {
                        push_captured_sections(&mut body, secs, Some(8));
                    }
                }
                TracebackStyle::Auto => {
                    push_traceback_lines(&mut body, tb_part, Some(14));
                    if let Some(secs) = sections_part {
                        push_captured_sections(&mut body, secs, Some(16));
                    }
                }
                TracebackStyle::Long | TracebackStyle::Native => {
                    push_traceback_lines(&mut body, tb_part, None);
                    if let Some(secs) = sections_part {
                        push_captured_sections(&mut body, secs, None);
                    }
                }
            }
        }
        if errors.len() > limit {
            let omitted = errors.len() - limit;
            body.push_styled(
                format!(
                    "... ({omitted} more collection errors omitted; use --show-failures or -vv to view all)\n"
                ),
                Style::new().dim(),
            );
        }
        let ctitle = format!("Collection Errors ({})", errors.len());
        self.append(&self.panel(&ctitle, body, Style::new().foreground(Color::Red).bold()));
    }

    /// Render `--collect-only` / `--co` output listing exact collected pytest nodeids.
    pub fn render_collect_only(
        &mut self,
        report: &RunReport,
        tia_zero_impact: bool,
        show_failures: usize,
        verbose: u8,
        tb_style: TracebackStyle,
    ) {
        for nid in &report.collected_nodeids {
            self.buffer.push_str(nid);
            self.buffer.push('\n');
        }
        if !report.collected_nodeids.is_empty() {
            self.buffer.push('\n');
        }
        self.append_collection_skips(report, verbose);
        let is_empty_non_tia = !tia_zero_impact
            && report.collected_nodeids.is_empty()
            && report.collection_errors.is_empty();
        let border_style = if !report.collection_errors.is_empty() {
            Style::new().foreground(Color::Red).bold()
        } else if is_empty_non_tia && report.exit_code != 0 {
            Style::new().foreground(Color::Yellow).bold()
        } else {
            Style::new().foreground(Color::Cyan).bold()
        };
        let mut rows = vec![
            (
                "Collected",
                Text::from(format!(
                    "{} test(s) (deselected={}, mode={})",
                    report.collected_nodeids.len(),
                    report.deselected,
                    report.mode
                )),
            ),
            (
                "Timing",
                Text::from(format!(
                    "{:.2}s wall (discovery {}ms · collect {:.2}s)",
                    report.wall_ms as f64 / 1000.0,
                    report.discovery_ms,
                    report.collect_total_ms / 1000.0
                )),
            ),
        ];
        if let Some(ref hybrid) = report.hybrid_lane {
            let style = if hybrid.skipped_reason.is_some() {
                Style::new().foreground(Color::Yellow)
            } else {
                Style::new().foreground(Color::Cyan)
            };
            rows.push((
                "Hybrid",
                Text::from_spans([Span::styled(hybrid.format_summary(), style)]),
            ));
        }
        if !report.collection_skips.is_empty() {
            rows.push((
                "Collection skips",
                Text::from(report.collection_skips.len().to_string()),
            ));
        }
        if let Some(schedule) = &report.schedule_diagnostics
            && schedule.worker_budget > 1
            && report.workers_requested == 1
            && schedule.scheduled_units > 0
        {
            let files = schedule.files_scheduled;
            let units = schedule.scheduled_units;
            rows.push((
                "Workers",
                Text::from(format!(
                    "1 selected from a budget of {} ({} {}, {} {})",
                    schedule.worker_budget,
                    files,
                    if files == 1 { "file" } else { "files" },
                    units,
                    if units == 1 { "unit" } else { "units" },
                )),
            ));
            if schedule.package_grouped_files > 1 {
                let roots = schedule.package_fixture_roots.join(", ");
                rows.push((
                    "Package grouping",
                    Text::from(format!(
                        "{} files may share package fixtures or setup hooks. Check conftest.py imports and calls for {}.",
                        schedule.package_grouped_files,
                        safe_nodeid(&roots)
                    )),
                ));
                for cause in &schedule.package_grouping_causes {
                    rows.push(("Grouping source", Text::from(safe_nodeid(cause))));
                }
            }
            if schedule.serial_external_files > 0 {
                rows.push((
                    "Serial lane",
                    Text::from(
                        "Check [runner].serial_markers for tests requiring exclusive access.",
                    ),
                ));
            }
        }
        if is_empty_non_tia {
            rows.push((
                "Warning",
                Text::from_spans([Span::styled(
                    format!(
                        "no tests collected (deselected={}; exit={})",
                        report.deselected, report.exit_code
                    ),
                    Style::new().foreground(Color::Yellow).bold(),
                )]),
            ));
        } else if tia_zero_impact
            && report.collected_nodeids.is_empty()
            && report.collection_errors.is_empty()
        {
            let tia_note = if report.deselected > 0 {
                format!(
                    "0 impacted tests matching filter ({} deselected; nothing to run)",
                    report.deselected
                )
            } else {
                "0 impacted tests (nothing to run)".to_owned()
            };
            rows.push((
                "TIA",
                Text::from_spans([Span::styled(
                    tia_note,
                    Style::new().foreground(Color::Green),
                )]),
            ));
        }
        self.append(&self.panel("pyrn run --collect-only", self.kv_table(rows), border_style));

        self.render_collection_errors_panel(
            &report.collection_errors,
            show_failures,
            verbose,
            tb_style,
        );
        self.render_pytest_warnings(report, verbose);
    }

    /// Render `pyrn config show` output.
    pub fn render_config_show(&mut self, project_root: &Path, source_file: &str, cfg: &PyrnConfig) {
        let rows = vec![
            ("Repository", Text::from(project_root.display().to_string())),
            ("Source", Text::from(source_file.to_owned())),
            (
                "pytest_config",
                Text::from(
                    cfg.pytest_config_source
                        .as_deref()
                        .unwrap_or("none")
                        .to_owned(),
                ),
            ),
            ("testpaths", Text::from(format!("{:?}", cfg.testpaths))),
            (
                "python_files",
                Text::from(format!("{:?}", cfg.python_files)),
            ),
            (
                "norecursedirs",
                Text::from(format!("{:?}", cfg.norecursedirs)),
            ),
            ("ignore", Text::from(format!("{:?}", cfg.ignore))),
            (
                "ignore_globs",
                Text::from(format!("{:?}", cfg.ignore_globs)),
            ),
            ("tia_exclude", Text::from(format!("{:?}", cfg.tia_exclude))),
            (
                "exempt_dynamic",
                Text::from(format!("{:?}", cfg.exempt_dynamic_imports)),
            ),
            (
                "source_roots",
                Text::from(format!("{:?}", cfg.source_roots)),
            ),
            (
                "pure_autouse",
                Text::from(format!("{:?}", cfg.pure_autouse_guards)),
            ),
            (
                "serial_markers",
                Text::from(format!("{:?}", cfg.serial_markers)),
            ),
            (
                "pytest_files",
                Text::from(format!("{:?}", cfg.pytest_files)),
            ),
            (
                "xdist_worker_id",
                Text::from(cfg.xdist_worker_id.to_string()),
            ),
            (
                "tainted_markers",
                Text::from(format!("{:?}", cfg.tainted_markers)),
            ),
            (
                "tainted_fixtures",
                Text::from(format!("{:?}", cfg.tainted_fixtures)),
            ),
            (
                "max_workers",
                Text::from(
                    cfg.max_workers
                        .map_or_else(|| "auto".to_owned(), |w| w.to_string()),
                ),
            ),
            (
                "worker_mem_mb",
                Text::from(
                    cfg.worker_mem_mb
                        .map_or_else(|| "300 (default)".to_owned(), |m| format!("{m} MiB")),
                ),
            ),
            (
                "TIA policies",
                Text::from(format!(
                    "symbol_level_tia={} · conftest={:?} · unknown_path={:?}",
                    cfg.symbol_level_tia, cfg.conftest_policy, cfg.unknown_path_policy
                )),
            ),
            (
                "env_allowlist",
                Text::from(format!("{:?}", cfg.env_allowlist_prefixes)),
            ),
        ];
        self.append(&self.panel(
            "pyrn config",
            self.kv_table(rows),
            Style::new().foreground(Color::Yellow).bold(),
        ));
    }

    /// Render `pyrn self status` output.
    pub fn render_self_status(&mut self, status: &SelfStatus) {
        let rows = vec![
            (
                "Version",
                Text::from_spans([Span::styled(status.version.clone(), Style::new().bold())]),
            ),
            ("Executable", Text::from(status.executable.clone())),
            ("Target", Text::from(status.target.clone())),
            ("Install owner", Text::from(status.install_owner.clone())),
            ("Update command", Text::from(status.update_hint.clone())),
        ];
        self.append(&self.panel(
            "pyrn self status",
            self.kv_table(rows),
            Style::new().foreground(Color::Cyan).bold(),
        ));
    }

    /// Render `pyrn replay-git` output.
    pub fn render_replay_git(&mut self, summary: &ReplaySummary) {
        let mut rows = vec![
            (
                "Scope",
                Text::from(format!(
                    "{} commits · tier={} · symbol_tia={}",
                    summary.commits_analyzed,
                    summary.tier.as_str(),
                    summary.symbol_level_tia
                )),
            ),
            (
                "Co-change recall",
                Text::from(format!(
                    "{}/{} ({:.1}%)",
                    summary.total_cochange_predicted_tests,
                    summary.total_cochange_existing_tests,
                    summary.cochange_recall_pct
                )),
            ),
            (
                "Node speedup",
                Text::from(format!(
                    "{:.2}x median ({:.1}% mean reduction)",
                    summary.median_speedup, summary.mean_reduction_pct
                )),
            ),
        ];
        if let Some(dur_sp) = summary.median_duration_speedup {
            rows.push((
                "Duration speedup",
                Text::from(format!(
                    "{:.2}x median ({:.1}% mean wall saved)",
                    dur_sp,
                    summary.mean_duration_reduction_pct.unwrap_or(0.0)
                )),
            ));
        }
        rows.push((
            "Fallbacks",
            Text::from(format!(
                "{} full · {} zero-impact",
                summary.full_fallback_commits, summary.zero_impact_commits
            )),
        ));
        self.append(&self.panel(
            "pyrn replay-git",
            self.kv_table(rows),
            Style::new().foreground(Color::Yellow).bold(),
        ));
        for row in &summary.rows {
            self.buffer.push_str(&format!(
                "  {} {:>4}/{:<4} files ({:>5.1}% red, {:>3} sym-pruned) [{}] {}\n",
                row.sha,
                row.impacted_test_files,
                row.total_test_files,
                row.reduction_pct,
                row.symbol_pruned_edges,
                row.effective_tier.as_str(),
                row.subject,
            ));
        }
    }

    /// Render `pyrn qualify` differential parity summary, divergences, and quarantine candidates.
    pub fn render_qualify_report(&mut self, report: &QualifyReport) {
        fn format_leg(leg: &QualifyLegSummary) -> String {
            let mut parts: Vec<String> = Vec::new();
            if leg.passed > 0 {
                parts.push(format!("{} passed", leg.passed));
            }
            if leg.failed > 0 {
                parts.push(format!("{} failed", leg.failed));
            }
            if leg.errors > 0 {
                parts.push(format!("{} errors", leg.errors));
            }
            if leg.skipped > 0 {
                parts.push(format!("{} skipped", leg.skipped));
            }
            if leg.xfailed > 0 {
                parts.push(format!("{} xfailed", leg.xfailed));
            }
            if leg.xpassed > 0 {
                parts.push(format!("{} xpassed", leg.xpassed));
            }
            if leg.timed_out > 0 {
                parts.push(format!("{} timed out", leg.timed_out));
            }
            if leg.crashed > 0 {
                parts.push(format!("{} crashed", leg.crashed));
            }
            if leg.collection_errors > 0 {
                parts.push(format!("{} collect err", leg.collection_errors));
            }
            let counts = if parts.is_empty() {
                "0 results".to_owned()
            } else {
                parts.join(", ")
            };
            format!(
                "{} collected · {} executed ({counts}) · exit {}",
                leg.total_collected, leg.total_executed, leg.exit_code
            )
        }

        let (border_style, parity_text) = if report.ok {
            (
                Style::new().foreground(Color::Green).bold(),
                Text::from_spans([Span::styled(
                    "QUALIFIED (100% parity)",
                    Style::new().foreground(Color::Green).bold(),
                )]),
            )
        } else if !report.divergences.is_empty() {
            let mut msg = format!("DIVERGED ({} divergence(s)", report.divergences.len());
            if report.false_greens > 0 {
                msg.push_str(&format!(", {} false green(s)", report.false_greens));
            }
            msg.push(')');
            (
                Style::new().foreground(Color::Red).bold(),
                Text::from_spans([Span::styled(
                    msg,
                    Style::new().foreground(Color::Red).bold(),
                )]),
            )
        } else if report.exit_code == 5 {
            (
                Style::new().foreground(Color::Yellow).bold(),
                Text::from_spans([Span::styled(
                    "NO TESTS COLLECTED (both backends exited 5)",
                    Style::new().foreground(Color::Yellow).bold(),
                )]),
            )
        } else {
            (
                Style::new().foreground(Color::Red).bold(),
                Text::from_spans([Span::styled(
                    format!(
                        "COLLECTION ERROR (both backends exited {})",
                        report.exit_code
                    ),
                    Style::new().foreground(Color::Red).bold(),
                )]),
            )
        };

        let mut node_summary = format!("{} matched", report.matched_nodes);
        if report.false_greens > 0 {
            node_summary.push_str(&format!(" · {} false green", report.false_greens));
        }
        if report.outcome_mismatches > 0 {
            node_summary.push_str(&format!(" · {} mismatch", report.outcome_mismatches));
        }
        if report.missing_in_pyrn > 0 {
            node_summary.push_str(&format!(" · {} missing", report.missing_in_pyrn));
        }
        if report.extra_in_pyrn > 0 {
            node_summary.push_str(&format!(" · {} extra", report.extra_in_pyrn));
        }

        let speedup_str = report
            .timing
            .speedup
            .map_or_else(|| "n/a".to_owned(), |s| format!("{s:.2}x"));
        let timing_summary = format!(
            "pytest {:.2}s ({}ms) · pyrn {:.2}s ({}ms) · speedup {speedup_str}",
            report.timing.pytest_ms as f64 / 1000.0,
            report.timing.pytest_ms,
            report.timing.pyrn_ms as f64 / 1000.0,
            report.timing.pyrn_ms,
        );

        let mut rows = vec![
            ("Parity", parity_text),
            ("Nodes", Text::from(node_summary)),
            ("pytest", Text::from(format_leg(&report.pytest))),
            ("pyrn", Text::from(format_leg(&report.pyrn))),
            ("Timing", Text::from(timing_summary)),
        ];
        if !report.quarantine_candidates.is_empty() {
            rows.push((
                "Quarantine",
                Text::from(format!(
                    "{} candidate file(s)",
                    report.quarantine_candidates.len()
                )),
            ));
        }
        self.append(&self.panel("pyrn qualify", self.kv_table(rows), border_style));

        if !report.divergences.is_empty() {
            const MAX_SHOWN: usize = 30;
            let mut body = Text::new();
            for div in report.divergences.iter().take(MAX_SHOWN) {
                let (badge, style) = match div.kind {
                    QualifyDivergenceKind::FalseGreen => {
                        ("FALSE GREEN", Style::new().foreground(Color::Red).bold())
                    }
                    QualifyDivergenceKind::MissingInPyrn => {
                        ("MISSING", Style::new().foreground(Color::Red).bold())
                    }
                    QualifyDivergenceKind::ExtraInPyrn => {
                        ("EXTRA", Style::new().foreground(Color::Yellow).bold())
                    }
                    QualifyDivergenceKind::OutcomeMismatch => {
                        ("MISMATCH", Style::new().foreground(Color::Red).bold())
                    }
                    QualifyDivergenceKind::CountMismatch => {
                        ("COUNT", Style::new().foreground(Color::Yellow).bold())
                    }
                    QualifyDivergenceKind::CollectionErrorMismatch => {
                        ("COLLECT", Style::new().foreground(Color::Red).bold())
                    }
                    QualifyDivergenceKind::ExitCodeMismatch => {
                        ("EXIT", Style::new().foreground(Color::Red).bold())
                    }
                };
                body.push_styled(format!("[{badge}] "), style);
                if !div.nodeid.is_empty() {
                    body.push_styled(safe_nodeid(&div.nodeid), Style::new().bold());
                    body.push(" — ");
                }
                body.push(format!("{}\n", div.detail));
            }
            if report.divergences.len() > MAX_SHOWN {
                body.push_styled(
                    format!(
                        "... ({} more omitted; pass --json for complete output)\n",
                        report.divergences.len() - MAX_SHOWN
                    ),
                    Style::new().dim(),
                );
            }
            self.append(&self.panel(
                "Divergences",
                body,
                Style::new().foreground(Color::Red).bold(),
            ));
        }

        if !report.quarantine_candidates.is_empty() {
            let mut body = Text::new();
            for cand in &report.quarantine_candidates {
                let kinds = cand
                    .kinds
                    .iter()
                    .map(|k| k.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                body.push_styled(safe_nodeid(&cand.path), Style::new().bold());
                body.push(format!(
                    " ({} divergence(s): {kinds})",
                    cand.divergence_count
                ));
                if cand.has_false_green {
                    body.push_styled(" [FALSE GREEN]", Style::new().foreground(Color::Red).bold());
                }
                body.push("\n");
            }
            self.append(&self.panel(
                "Quarantine Candidates",
                body,
                Style::new().foreground(Color::Yellow).bold(),
            ));
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct WorkerBalance<'a> {
    active_count: usize,
    median_ms: f64,
    max_ms: f64,
    straggler_id: &'a str,
    tail_skew_ms: f64,
    efficiency_pct: f64,
}

fn summarize_worker_balance<'a>(
    worker_stats: &'a [WorkerStats],
    wall_ms: u64,
) -> WorkerBalance<'a> {
    let active: Vec<&WorkerStats> = worker_stats
        .iter()
        .filter(|w| w.units_run > 0 || w.tests_run > 0)
        .collect();
    if active.is_empty() {
        return WorkerBalance {
            active_count: 0,
            median_ms: 0.0,
            max_ms: 0.0,
            straggler_id: "-",
            tail_skew_ms: 0.0,
            efficiency_pct: 0.0,
        };
    }

    let mut sorted: Vec<f64> = active.iter().map(|w| w.wall_active_ms).collect();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    let median_ms = if sorted.len().is_multiple_of(2) {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    } else {
        sorted[mid]
    };

    let max_stat = active
        .iter()
        .copied()
        .max_by(|a, b| {
            a.wall_active_ms
                .total_cmp(&b.wall_active_ms)
                .then_with(|| b.worker_id.cmp(&a.worker_id))
        })
        .expect("active workers list is non-empty");
    let max_ms = max_stat.wall_active_ms;
    let tail_skew_ms = (max_ms - median_ms).max(0.0);
    let efficiency_pct = if wall_ms > 0 {
        let sum_active: f64 = active.iter().map(|w| w.wall_active_ms).sum();
        (sum_active / (wall_ms as f64 * active.len() as f64)) * 100.0
    } else {
        0.0
    };

    WorkerBalance {
        active_count: active.len(),
        median_ms,
        max_ms,
        straggler_id: max_stat.worker_id.as_str(),
        tail_skew_ms,
        efficiency_pct,
    }
}

fn pct(part: f64, total: f64) -> f64 {
    if total > 0.0 {
        (part / total) * 100.0
    } else {
        0.0
    }
}

fn sgr(style: &Style, colors: bool) -> String {
    let mut bits: Vec<String> = Vec::new();
    for (on, code) in [
        (style.bold, "1"),
        (style.dim, "2"),
        (style.italic, "3"),
        (style.underline, "4"),
        (style.reverse, "7"),
    ] {
        if on {
            bits.push(code.to_owned());
        }
    }
    if colors && let Some(c) = style.foreground {
        match c {
            Color::Black => bits.push("30".to_owned()),
            Color::Red => bits.push("31".to_owned()),
            Color::Green => bits.push("32".to_owned()),
            Color::Yellow => bits.push("33".to_owned()),
            Color::Blue => bits.push("34".to_owned()),
            Color::Magenta => bits.push("35".to_owned()),
            Color::Cyan => bits.push("36".to_owned()),
            Color::White => bits.push("37".to_owned()),
            Color::Rgb { r, g, b } => bits.push(format!("38;2;{r};{g};{b}")),
            _ => {}
        }
    }
    bits.join(";")
}

#[cfg(test)]
mod width_tests {
    use super::*;
    use pyrn_runner::{ConfidenceTier, ResourceLane, empty_report};

    fn record(nodeid: String, outcome: TestOutcome) -> TestRecord {
        TestRecord {
            nodeid,
            outcome,
            setup_ms: 0.0,
            call_ms: 42.0,
            teardown_ms: 0.0,
            total_ms: 42.0,
            worker_id: "w0".to_owned(),
            lane: ResourceLane::Hermetic,
            fast_path: false,
            attempts: 1,
            longrepr: None,
        }
    }

    fn render(records: Vec<TestRecord>, width: usize, verbose: u8, tb: TracebackStyle) -> String {
        let mut report = empty_report(
            "cold",
            SlotRole::Verify,
            ConfidenceTier::FullVerified,
            1,
            "test",
            42,
            0,
        );
        report.total_collected = records.len();
        report.results = records;
        let mut out = RichOutput::new(false, true);
        out.context.width = width;
        out.verbose_width = Some(width);
        out.render_run_report(&report, 0, 0, 3, verbose, tb, false);
        out.finish()
    }

    #[test]
    fn failure_panel_reports_the_count_beyond_the_limit() {
        let failures = |count| {
            (0..count)
                .map(|index| record(format!("test_f.py::test_{index}"), TestOutcome::Failed))
                .collect()
        };
        let limited = render(failures(5), 120, 0, TracebackStyle::Auto);
        assert!(limited.contains("2 more omitted"), "{limited}");
        assert!(limited.contains("--show-failures 5"), "{limited}");
        assert!(!limited.contains("test_f.py::test_3"), "{limited}");
        let complete = render(failures(3), 120, 0, TracebackStyle::Auto);
        assert!(!complete.contains("more omitted"), "{complete}");
    }

    #[test]
    fn verbose_rows_keep_long_unicode_parameter_ids_outcomes_and_durations() {
        let prefix = format!("tests/test_cli.py::test_typer[{}", "入力".repeat(30));
        let a = format!("{prefix}-a]");
        let b = format!("{prefix}-b]");
        for verbose in [1, 2] {
            for width in [24, 41, 96, 216] {
                let rendered = render(
                    vec![
                        record(b.clone(), TestOutcome::Cached),
                        record(a.clone(), TestOutcome::Passed),
                    ],
                    width,
                    verbose,
                    TracebackStyle::Auto,
                );
                assert!(!rendered.contains('\x1b'));
                let (listing, summary) = rendered.split_once("\n\n").unwrap();
                assert!(summary.contains("PASSED"), "{summary}");
                assert!(
                    listing.lines().all(|line| line.width() <= width),
                    "{listing}"
                );
                let joined = listing.replace("\n  ", "");
                assert!(joined.contains(&a));
                assert!(joined.contains(&b));
                assert!(joined.contains("PASSED (42.0ms)"));
                assert!(joined.contains("CACHED (42.0ms)"));
                if width == 216 {
                    assert_eq!(listing, format!("{a} PASSED (42.0ms)\n{b} CACHED (42.0ms)"));
                } else {
                    assert!(listing.contains("\n  "));
                }
            }
        }
    }

    #[test]
    fn narrow_failure_panels_preserve_exception_and_full_capture_when_requested() {
        let exception = format!("AssertionError:{}-exception_end", "界".repeat(80));
        let capture = format!("capture_start-{}-capture_end", "x".repeat(120));
        let mut failure = record(
            "tests/test_cli.py::test_failure".to_owned(),
            TestOutcome::Failed,
        );
        failure.longrepr = Some(format!(
            "first_frame\n{}E {exception}\n--- Captured stdout call ---\n{capture}",
            "another_frame\n".repeat(15),
        ));
        for (verbose, tb) in [(1, TracebackStyle::Long), (2, TracebackStyle::Auto)] {
            let rendered = render(vec![failure.clone()], 42, verbose, tb);
            let text = rendered
                .lines()
                .map(|line| line.trim_matches('|').trim())
                .collect::<String>();
            assert!(text.contains("first_frame"));
            assert!(text.contains(&exception));
            assert!(text.contains(&capture));
        }
    }

    #[test]
    fn explicit_short_tracebacks_stay_short_for_collection_errors_under_double_verbose() {
        let error = format!(
            "Collection failed\nfirst_frame\n{}E ImportError: missing_dependency",
            "another_frame\n".repeat(10),
        );
        let mut out = RichOutput::new(false, true);
        out.context.width = 80;
        out.render_collection_errors_panel(&[error], 1, 2, TracebackStyle::Short);
        let text = out.finish();
        assert!(!text.contains("first_frame"));
        assert!(text.contains("earlier lines omitted"));
        assert!(text.contains("ImportError: missing_dependency"));
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;
    use pyrn_core::ConfidenceTier;

    fn report(role: SlotRole) -> RunReport {
        pyrn_runner::empty_report("cold", role, ConfidenceTier::FullVerified, 1, "test", 10, 0)
    }

    #[test]
    fn coverage_fits_exactly_or_keeps_the_entire_table_unwrapped() {
        let row = "src/very/deep/nested/包/runner/cancellation_recovery.py     412     14     86      5  95.82%   12-18, 44-50, 91-97, 152->158, 164, 171-180, 212, 354-359";
        let table = format!(
            "Name                                                       Stmts   Miss Branch BrPart   Cover   Missing\n\
             {row}\n\
             TOTAL                                                        412     14     86      5  95.82%\n\
             \n1 file skipped due to complete coverage.\n"
        );
        let mut report = report(SlotRole::Verify);
        report.coverage_term_report = Some(table.clone());
        report.coverage_threshold_error = Some("95.82% below 99%".into());

        // Redirected output keeps the same Unicode borders as the role summary.
        let mut out = RichOutput::new(false, false);
        out.styled = false;
        out.context.width = row.width() + 4;
        out.render_run_report(&report, 0, 0, 20, 0, TracebackStyle::Auto, false);
        let rendered = out.finish();
        let (summary, coverage) = rendered.split_once("╭─ Coverage Report ").unwrap();
        assert!(summary.contains("pyrn run · verify"));
        assert!(summary.contains("95.82% below 99%"));
        assert!(!rendered.contains('\x1b'));
        assert!(coverage.contains(&format!("│ {row} │")));
        assert!(coverage.contains("│ TOTAL"));
        assert!(coverage.contains("│ 1 file skipped due to complete coverage."));

        for width in [40, row.width() + 3] {
            let mut out = RichOutput::new(false, true);
            out.context.width = width;
            out.render_coverage(&report);
            let rendered = out.finish();
            assert!(rendered.starts_with("-- Coverage Report --"));
            assert_eq!(rendered.lines().next().unwrap().width(), width);
            assert!(rendered.ends_with(&format!("\n{table}{}\n", "-".repeat(width))));
        }
    }

    #[test]
    fn coverage_styling_reflects_the_threshold_in_both_layouts() {
        let mut report = report(SlotRole::Agent);
        report.coverage_term_report = Some(
            "Name          Stmts   Miss  Cover\r\nTOTAL             4      1    75%\r\n".into(),
        );
        for width in [32, 80] {
            for (error, color) in [(None, "36"), (Some("75% below 90%"), "31")] {
                report.coverage_threshold_error = error.map(str::to_owned);
                let mut out = RichOutput::new(false, false);
                out.context.width = width;
                out.styled = true;
                out.colors = true;
                out.render_coverage(&report);
                let rendered = out.finish();
                assert!(rendered.starts_with(&format!("\x1b[1;{color}m")));
                assert!(rendered.contains("TOTAL             4      1    75%"));
            }
        }
    }

    #[test]
    fn absent_or_blank_coverage_leaves_no_empty_section() {
        let mut report = report(SlotRole::Agent);
        for table in [None, Some(" \n\r\n".into())] {
            report.coverage_term_report = table;
            let mut out = RichOutput::new(false, true);
            out.render_coverage(&report);
            assert!(out.finish().is_empty());
        }
    }
}

#[cfg(test)]
mod diagnostics_tests {
    use super::*;
    use pyrn_core::ConfidenceTier;
    use pyrn_runner::{ResourceLane, empty_report};

    fn active_worker(id: &str, wall_active_ms: f64) -> WorkerStats {
        WorkerStats {
            worker_id: id.to_owned(),
            wall_active_ms,
            tests_run: 1,
            units_run: 1,
            ..WorkerStats::default()
        }
    }

    fn idle_worker(id: &str, wall_active_ms: f64) -> WorkerStats {
        WorkerStats {
            worker_id: id.to_owned(),
            wall_active_ms,
            tests_run: 0,
            units_run: 0,
            ..WorkerStats::default()
        }
    }

    fn sample_record(nodeid: &str, setup_ms: f64, call_ms: f64, teardown_ms: f64) -> TestRecord {
        TestRecord {
            nodeid: nodeid.to_owned(),
            outcome: TestOutcome::Passed,
            setup_ms,
            call_ms,
            teardown_ms,
            total_ms: setup_ms + call_ms + teardown_ms,
            worker_id: "w0".to_owned(),
            lane: ResourceLane::Hermetic,
            fast_path: false,
            attempts: 1,
            longrepr: None,
        }
    }

    fn render_diagnostics_report(
        results: Vec<TestRecord>,
        worker_stats: Vec<WorkerStats>,
        wall_ms: u64,
        width: usize,
    ) -> String {
        let mut report = empty_report(
            "cold",
            SlotRole::Agent,
            ConfidenceTier::FullVerified,
            worker_stats.len().max(1),
            "test",
            wall_ms,
            0,
        );
        report.total_collected = results.len();
        report.passed = results.len();
        report.results = results;
        report.worker_stats = worker_stats;
        let mut out = RichOutput::new(false, true);
        out.context.width = width;
        out.render_run_report(&report, 0, 5, 20, 0, TracebackStyle::Auto, false);
        out.finish()
    }

    #[test]
    fn even_worker_balance_averages_middle_two_and_ignores_idle_workers() {
        let two_active = vec![active_worker("w0", 2_000.0), active_worker("w1", 8_000.0)];
        let base = summarize_worker_balance(&two_active, 8_000);
        assert_eq!(base.active_count, 2);
        assert_eq!(base.median_ms, 5_000.0);
        assert_eq!(base.max_ms, 8_000.0);
        assert_eq!(base.straggler_id, "w1");
        assert_eq!(base.tail_skew_ms, 3_000.0);
        assert!((base.efficiency_pct - 62.5).abs() < 1e-9);

        // Adding an empty/idle worker (zero or even nonzero wall_active_ms) must not alter
        // active count, median, max, straggler_id, tail skew, or efficiency.
        let mut with_idle_zero = two_active.clone();
        with_idle_zero.push(idle_worker("w2", 0.0));
        assert_eq!(summarize_worker_balance(&with_idle_zero, 8_000), base);

        let mut with_idle_noisy = two_active.clone();
        with_idle_noisy.push(idle_worker("w2", 15_000.0));
        assert_eq!(summarize_worker_balance(&with_idle_noisy, 8_000), base);

        // Four active workers in unsorted order: [1s, 2s, 6s, 10s] -> median 4.00s, skew 6.00s.
        let four_active = vec![
            active_worker("w3", 10_000.0),
            active_worker("w0", 1_000.0),
            active_worker("w2", 6_000.0),
            active_worker("w1", 2_000.0),
            idle_worker("w4", 25_000.0),
        ];
        let four = summarize_worker_balance(&four_active, 10_000);
        assert_eq!(four.active_count, 4);
        assert_eq!(four.median_ms, 4_000.0);
        assert_eq!(four.max_ms, 10_000.0);
        assert_eq!(four.straggler_id, "w3");
        assert_eq!(four.tail_skew_ms, 6_000.0);

        // Verify rendered output for both [2s, 8s] and [2s, 8s] + idle worker.
        let rec = vec![sample_record("test_a.py::test_one", 100.0, 200.0, 50.0)];
        for workers in [two_active, with_idle_zero, with_idle_noisy] {
            let rendered = render_diagnostics_report(rec.clone(), workers, 8_000, 120);
            assert!(
                rendered.contains(
                    "active=2 · median 5.00s · max 8.00s (w1) · tail_skew 3.00s · efficiency 62.5%"
                ),
                "{rendered}"
            );
        }
    }

    #[test]
    fn odd_and_empty_worker_counts_report_exact_median_and_skew() {
        // Single active worker: median == max, skew == 0.
        let one_worker = [active_worker("w0", 3_500.0)];
        let single = summarize_worker_balance(&one_worker, 3_500);
        assert_eq!(single.active_count, 1);
        assert_eq!(single.median_ms, 3_500.0);
        assert_eq!(single.max_ms, 3_500.0);
        assert_eq!(single.straggler_id, "w0");
        assert_eq!(single.tail_skew_ms, 0.0);

        // Three active workers (unsorted) + idle worker: [1s, 4s, 9s] -> median 4.00s, skew 5.00s.
        let three_workers = [
            active_worker("w2", 9_000.0),
            idle_worker("w3", 0.0),
            active_worker("w0", 1_000.0),
            active_worker("w1", 4_000.0),
        ];
        let three = summarize_worker_balance(&three_workers, 9_000);
        assert_eq!(three.active_count, 3);
        assert_eq!(three.median_ms, 4_000.0);
        assert_eq!(three.max_ms, 9_000.0);
        assert_eq!(three.straggler_id, "w2");
        assert_eq!(three.tail_skew_ms, 5_000.0);

        // Empty or idle-only worker lists report zeroed balance with "-" straggler.
        for workers in [
            vec![],
            vec![idle_worker("w0", 0.0), idle_worker("w1", 5_000.0)],
        ] {
            let empty = summarize_worker_balance(&workers, 2_000);
            assert_eq!(empty.active_count, 0);
            assert_eq!(empty.median_ms, 0.0);
            assert_eq!(empty.max_ms, 0.0);
            assert_eq!(empty.straggler_id, "-");
            assert_eq!(empty.tail_skew_ms, 0.0);
            assert_eq!(empty.efficiency_pct, 0.0);

            let rendered = render_diagnostics_report(
                vec![sample_record("test_a.py::test_one", 10.0, 20.0, 10.0)],
                workers,
                2_000,
                120,
            );
            assert!(
                rendered.contains(
                    "active=0 · median 0.00s · max 0.00s (-) · tail_skew 0.00s · efficiency 0.0%"
                ),
                "{rendered}"
            );
        }
    }

    #[test]
    fn diagnostics_panel_renders_summed_test_phase_time_with_exact_phase_totals() {
        let records = vec![
            sample_record("test_a.py::test_one", 400.0, 2_500.0, 600.0),
            sample_record("test_b.py::test_two", 600.0, 4_500.0, 1_400.0),
        ];
        // Totals: setup = 1.00s (10.0%), call = 7.00s (70.0%), teardown = 2.00s (20.0%).
        let workers = vec![active_worker("w0", 2_000.0), active_worker("w1", 8_000.0)];

        let expected_phases = "setup 1.00s (10.0%) · call 7.00s (70.0%) · teardown 2.00s (20.0%)";
        for width in [80, 96, 140] {
            let rendered =
                render_diagnostics_report(records.clone(), workers.clone(), 8_000, width);
            assert!(
                rendered.contains("Summed test phase time"),
                "expected unwrapped heading at width {width}:\n{rendered}"
            );
            assert!(
                !rendered.contains("CPU breakdown"),
                "old heading must not appear:\n{rendered}"
            );
            if width >= 96 {
                assert!(
                    rendered.contains(expected_phases),
                    "expected unwrapped phase totals at width {width}:\n{rendered}"
                );
            } else {
                let collapsed = rendered
                    .lines()
                    .map(|line| line.trim_matches('|').trim())
                    .collect::<Vec<_>>()
                    .join(" ");
                assert!(
                    collapsed.contains(expected_phases),
                    "expected phase totals at width {width}:\n{rendered}"
                );
            }
        }
    }

    #[test]
    fn tia_filtered_zero_impact_renders_green_notice_in_run_and_collect_only() {
        let mut rep = pyrn_runner::empty_report(
            "cold",
            SlotRole::Agent,
            pyrn_runner::ConfidenceTier::StrictImpacted,
            1,
            "requested",
            15,
            2,
        );
        rep.deselected = 3;

        let mut run_out = RichOutput::new(false, true);
        run_out.render_run_report(&rep, 0, 5, 10, 0, TracebackStyle::Auto, true);
        let run_text = run_out.finish();
        assert!(
            run_text.contains("PASSED")
                && run_text
                    .contains("0 impacted tests matching filter (3 deselected; nothing to run)"),
            "expected filtered TIA zero-impact run summary:\n{run_text}"
        );
        assert!(!run_text.contains("NO TESTS COLLECTED"));
        assert!(!run_text.contains("no tests collected"));

        let mut co_out = RichOutput::new(false, true);
        co_out.render_collect_only(&rep, true, 10, 0, TracebackStyle::Auto);
        let co_text = co_out.finish();
        assert!(
            co_text.contains("0 impacted tests matching filter (3 deselected; nothing to run)"),
            "expected filtered TIA zero-impact collect-only summary:\n{co_text}"
        );
        assert!(!co_text.contains("no tests collected"));
    }
}
