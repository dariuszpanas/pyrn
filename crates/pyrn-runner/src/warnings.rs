//! Merge bounded pytest warning batches across workers and session boundaries.

use crate::protocol::{RunReport, WarningRecord};

const MAX_GROUPS: usize = 256;

#[derive(Default)]
pub(crate) struct WarningSummary {
    pub records: Vec<WarningRecord>,
    pub dropped: usize,
    pub suppressed: bool,
}

fn key(w: &WarningRecord) -> (u8, &str, usize, &str, &str, &str) {
    // Keep startup diagnostics available to deduplicate even when later
    // collection or test warnings fill the report.
    let phase = match w.when.as_str() {
        "config" => 0,
        "collect" => 1,
        "runtest" => 2,
        _ => 3,
    };
    (
        phase,
        &w.filename,
        w.lineno,
        &w.category,
        &w.message,
        &w.nodeid,
    )
}

impl WarningSummary {
    pub fn take(report: &mut RunReport) -> Self {
        Self {
            records: std::mem::take(&mut report.warnings),
            dropped: std::mem::take(&mut report.warnings_dropped),
            suppressed: std::mem::take(&mut report.warnings_suppressed),
        }
    }

    pub fn merge(&mut self, other: Self) {
        self.record(other.records, other.dropped, other.suppressed);
    }

    pub fn record(&mut self, warnings: Vec<WarningRecord>, dropped: usize, suppressed: bool) {
        self.record_unit(warnings, dropped, suppressed, false);
    }

    pub(crate) fn record_unit(
        &mut self,
        warnings: Vec<WarningRecord>,
        dropped: usize,
        suppressed: bool,
        shared_inventory: bool,
    ) {
        self.suppressed |= suppressed && (!warnings.is_empty() || dropped > 0);
        self.dropped = self.dropped.saturating_add(dropped);
        for warning in warnings {
            if warning.count == 0 {
                continue;
            }
            // Mirror the worker's character bounds before retaining a record.
            if !matches!(
                warning.when.as_str(),
                "config" | "collect" | "runtest" | "sessionfinish"
            ) || warning.nodeid.chars().count() > 1024
                || warning.filename.chars().count() > 1024
                || warning.category.chars().count() > 128
                || warning.message.chars().count() > 2048
            {
                self.dropped = self.dropped.saturating_add(warning.count);
                continue;
            }
            match self
                .records
                .binary_search_by(|w| key(w).cmp(&key(&warning)))
            {
                Ok(index) => {
                    let count = &mut self.records[index].count;
                    // Every worker runs the same configuration hooks. Preserve
                    // repeated emissions in a batch without multiplying by jobs.
                    *count = if warning.when == "config"
                        || (shared_inventory && warning.when == "collect")
                    {
                        (*count).max(warning.count)
                    } else {
                        count.saturating_add(warning.count)
                    };
                }
                Err(index) if index < MAX_GROUPS => {
                    // A stable ordering makes the retained subset independent
                    // of the order in which concurrent workers finish.
                    if self.records.len() == MAX_GROUPS
                        && let Some(last) = self.records.pop()
                    {
                        self.dropped = self.dropped.saturating_add(last.count);
                    }
                    self.records.insert(index, warning);
                }
                Err(_) => self.dropped = self.dropped.saturating_add(warning.count),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn warning(when: &str, lineno: usize, count: usize) -> WarningRecord {
        WarningRecord {
            when: when.to_owned(),
            nodeid: String::new(),
            category: "DeprecationWarning".to_owned(),
            message: "old API".to_owned(),
            filename: "tests/conftest.py".to_owned(),
            lineno,
            count,
        }
    }

    #[test]
    fn warnings_round_trip_and_leave_empty_reports_unchanged() {
        let report = crate::empty_report(
            "cold",
            crate::SlotRole::Agent,
            crate::ConfidenceTier::StrictImpacted,
            1,
            "test",
            0,
            0,
        );
        let json = serde_json::to_value(report).unwrap();
        for key in ["warnings", "warnings_dropped", "warnings_suppressed"] {
            assert!(json.get(key).is_none());
        }
        let mut report: RunReport = serde_json::from_value(json).unwrap();
        assert!(report.warnings.is_empty());
        assert_eq!(report.warnings_dropped, 0);
        assert!(!report.warnings_suppressed);
        report.warnings.push(warning("config", 5, 2));
        report.warnings_dropped = 3;
        report.warnings_suppressed = true;
        let decoded: RunReport =
            serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
        assert_eq!(decoded.warnings, report.warnings);
        assert_eq!(decoded.warnings_dropped, 3);
        assert!(decoded.warnings_suppressed);
    }

    #[test]
    fn repeat_config_once_but_count_each_test_warning() {
        let mut summary = WarningSummary::default();
        for count in [1, 2, 1] {
            summary.record(
                vec![
                    warning("config", 5, count),
                    warning("runtest", 7, count),
                    warning("sessionfinish", 7, count),
                ],
                0,
                false,
            );
        }
        assert_eq!(
            summary.records,
            [
                warning("config", 5, 2),
                warning("runtest", 7, 4),
                warning("sessionfinish", 7, 4),
            ]
        );
    }

    #[test]
    fn retained_and_omitted_counts_survive_batch_merges() {
        let mut summary = WarningSummary::default();
        let rows = (1..=MAX_GROUPS).map(|i| warning("collect", i, 2)).collect();
        summary.record(rows, 1, true);
        summary.record(
            vec![warning("collect", 0, 3), warning("collect", MAX_GROUPS, 4)],
            2,
            false,
        );
        assert_eq!(summary.records.len(), MAX_GROUPS);
        assert_eq!(summary.records[0].count, 3);
        assert_eq!(summary.dropped, 9);
        assert!(summary.suppressed);
    }
}
