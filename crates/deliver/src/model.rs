//! Snapshots built by the workers, and the documents built from them.
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use opsagent_core::connection::ConnectionStatus;
use opsagent_core::finding::{FindingKey, Severity};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::mail_safe::mail_safe_text;

/// Mirrors `finding_events.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Opened,
    Seen,
    Reopened,
    Flapping,
    Escalated,
    Deescalated,
    Resolved,
}

/// Mirrors `findings.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Open,
    Flapping,
    Accepted,
    Snoozed,
    Resolved,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingSnapshot {
    pub id: Uuid,
    pub key: FindingKey,
    pub severity: Severity,
    pub status: FindingStatus,
    pub title: String,
    pub cost_monthly_usd: Option<f64>,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    /// Events written for this finding since the window start, oldest first.
    pub events_since: Vec<EventKind>,
    /// When an urgent alert told the customer about it.
    pub alerted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    pub id: Uuid,
    pub display_name: String,
    pub status: ConnectionStatus,
    pub status_reason: Option<String>,
    pub posture_score: Option<f64>,
    pub prev_posture_score: Option<f64>,
    /// Open findings now.
    pub counts_by_severity: SeverityCounts,
    pub first_scan_at: Option<DateTime<Utc>>,
    pub last_scan_at: Option<DateTime<Utc>>,
    /// The last scan ended partial.
    pub partial: bool,
    /// The newest successful restore test AWS Backup reports for this account, when the role
    /// may read it (template 5 on). `None`: none on record, or not readable.
    pub last_restore_test_on: Option<NaiveDate>,
    /// The organisation's IANA zone.
    pub timezone: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpendSnapshot {
    pub this_week_usd: f64,
    pub last_week_usd: f64,
    /// (day, amount, baseline) in USD.
    pub anomalies: Vec<(NaiveDate, f64, f64)>,
}

/// Weekly inputs that do not come from findings or spend.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WeeklyExtras {
    pub last_restore_test_on: Option<NaiveDate>,
    pub untagged_spend_pct: Option<f64>,
    /// Write candidates the agent would have run (v2 preview), one line each.
    pub would_have_done: Vec<String>,
}

/// A briefing or weekly line: title only, never evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub id: Uuid,
    pub severity: Severity,
    pub title: String,
    /// Local `HH:MM` of the urgent alert already sent about it (briefing only).
    pub alerted: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Health {
    pub status: ConnectionStatus,
    pub reason: Option<String>,
    pub partial: bool,
    /// No scan in the last 48 hours.
    pub stale: bool,
}

/// Section totals before the 10-item cap, plus open findings now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DailyCounts {
    pub new_critical_high: usize,
    pub escalated: usize,
    pub resolved_critical: usize,
    pub open: SeverityCounts,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Briefing {
    FirstScan {
        counts: SeverityCounts,
        /// Top open findings with their links, under the counts.
        top: Vec<(Item, String)>,
        link: String,
    },
    Daily {
        new_critical_high: Vec<Item>,
        escalated: Vec<Item>,
        resolved_critical: Vec<Item>,
        health: Option<Health>,
        counts: DailyCounts,
        /// Top open findings with their links, under the counts.
        top: Vec<(Item, String)>,
        link: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpendSection {
    pub this_week_usd: f64,
    pub last_week_usd: f64,
    pub delta_usd: f64,
    pub anomalies: Vec<(NaiveDate, f64, f64)>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CostAction {
    pub id: Uuid,
    pub title: String,
    pub savings_monthly_usd: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PostureDelta {
    pub score: Option<f64>,
    pub delta: Option<f64>,
}

/// One security check's findings: open now, and opened or resolved in the window. Every check
/// that has an open finding gets a row, so the report and the items awaiting a decision add up.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckDelta {
    /// The check's customer-facing name, as the checks page words it.
    pub name: String,
    pub open: usize,
    pub opened: usize,
    pub resolved: usize,
    /// The worst severity among its open findings; `None` when none is open.
    pub worst: Option<Severity>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackupStatus {
    /// Open check 04 findings.
    pub open_issues: usize,
    pub last_restore_test_on: Option<NaiveDate>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Weekly {
    pub connection_name: String,
    /// The first and last day the report covers, as the header states them.
    pub week_from: NaiveDate,
    pub week_to: NaiveDate,
    pub first_week: bool,
    /// `None`: spend is not collected yet (rendered "not tracked yet", never $0.00).
    pub spend: Option<SpendSection>,
    pub recommended_cost_action: Option<CostAction>,
    pub posture: PostureDelta,
    /// One row per security check with an open finding or movement this week, check id order.
    pub checks: Vec<CheckDelta>,
    pub backups: BackupStatus,
    /// Open check 05 findings, most severe first.
    pub certificates: Vec<Item>,
    pub untagged_spend_pct: Option<f64>,
    /// Open critical and high findings, most severe first, at most 10.
    pub awaiting_decision: Vec<Item>,
    pub would_have_done: Vec<String>,
    pub inventory: SeverityCounts,
    /// `None` for recipients who cannot open the dashboard (non-members, the org summary).
    pub link: Option<String>,
    /// Member recipients only; `None` hides the human-review line.
    pub human_review_url: Option<String>,
    /// Set per non-member recipient; rendered in the footer.
    pub unsubscribe_url: Option<String>,
}

impl Briefing {
    /// For mail: the same briefing with every title unable to become a link.
    pub fn mail_safe(&self) -> Self {
        let mut b = self.clone();
        match &mut b {
            Briefing::FirstScan { top, .. } => top.iter_mut().for_each(|(i, _)| i.mail_safe()),
            Briefing::Daily {
                new_critical_high,
                escalated,
                resolved_critical,
                top,
                ..
            } => new_critical_high
                .iter_mut()
                .chain(escalated)
                .chain(resolved_critical)
                .chain(top.iter_mut().map(|(i, _)| i))
                .for_each(Item::mail_safe),
        }
        b
    }

    /// The connection's dashboard page.
    pub fn link(&self) -> &str {
        match self {
            Briefing::FirstScan { link, .. } | Briefing::Daily { link, .. } => link,
        }
    }
}

impl Weekly {
    /// For mail: the same report with the connection name and every title unable to become
    /// a link.
    pub fn mail_safe(&self) -> Self {
        let mut w = self.clone();
        w.connection_name = mail_safe_text(&w.connection_name);
        if let Some(a) = &mut w.recommended_cost_action {
            a.title = mail_safe_text(&a.title);
        }
        let items = w.certificates.iter_mut().chain(&mut w.awaiting_decision);
        items.for_each(Item::mail_safe);
        for line in &mut w.would_have_done {
            *line = mail_safe_text(line);
        }
        w
    }
}

impl Item {
    fn mail_safe(&mut self) {
        self.title = mail_safe_text(&self.title);
    }

    pub fn of(f: &FindingSnapshot) -> Self {
        Self {
            id: f.id,
            severity: f.severity,
            title: f.title.clone(),
            alerted: None,
        }
    }
}

/// The days a weekly covers: "15–21 October 2026", "29 November – 5 December 2026",
/// "29 December 2026 – 4 January 2027".
pub fn period_label(from: NaiveDate, to: NaiveDate) -> String {
    if from.year() == to.year() && from.month() == to.month() {
        format!("{}–{}", from.format("%-d"), to.format("%-d %B %Y"))
    } else if from.year() == to.year() {
        format!("{} – {}", from.format("%-d %B"), to.format("%-d %B %Y"))
    } else {
        format!("{} – {}", from.format("%-d %B %Y"), to.format("%-d %B %Y"))
    }
}

pub fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

/// Most severe first; stable otherwise.
pub fn by_severity(items: &mut [Item]) {
    items.sort_by(|a, b| b.severity.weight().total_cmp(&a.severity.weight()));
}

pub fn connection_link(link_base: &str, id: Uuid) -> String {
    format!("{}/connections/{id}", link_base.trim_end_matches('/'))
}

/// A finding's page.
pub fn finding_link(link_base: &str, id: Uuid) -> String {
    format!("{}/findings/{id}", link_base.trim_end_matches('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(y: i32, m: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, day).unwrap()
    }

    #[test]
    fn period_label_names_the_days_once_across_months_and_years() {
        assert_eq!(
            period_label(d(2026, 10, 19), d(2026, 10, 25)),
            "19–25 October 2026"
        );
        assert_eq!(
            period_label(d(2026, 11, 29), d(2026, 12, 5)),
            "29 November – 5 December 2026"
        );
        assert_eq!(
            period_label(d(2026, 12, 29), d(2027, 1, 4)),
            "29 December 2026 – 4 January 2027"
        );
    }
}
