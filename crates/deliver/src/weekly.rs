//! Weekly report (delivery.md Weekly report sections).
use chrono::{DateTime, Datelike, Duration, NaiveDate, Utc};
use opsagent_core::finding::Severity;

use crate::model::{
    by_severity, connection_link, BackupStatus, CheckDelta, ConnectionSnapshot, CostAction,
    EventKind, FindingSnapshot, FindingStatus, Item, PostureDelta, SpendSection, SpendSnapshot,
    Weekly, WeeklyExtras,
};

const AWAITING_MAX: usize = 10;

/// The security checks the weekly reports on, with the names the checks page uses. Check 01
/// (cost) and 07 (GPUs) are cost, not security; 04 and 05 have their own rows below.
const SECURITY_CHECKS: [(&str, &str); 7] = [
    ("02", "IAM hygiene"),
    ("03", "Public exposure"),
    ("06", "Logging and detection"),
    ("11", "Encryption at rest"),
    ("12", "Instance hardening"),
    ("13", "Credential depth"),
    ("14", "IAM role trust policies"),
];

/// The Sunday the seven days ending at `now` end on: the header's "week ending" date.
pub fn week_ending(now: DateTime<Utc>) -> NaiveDate {
    now.date_naive() - Duration::days(i64::from(now.weekday().num_days_from_sunday()))
}

/// One row per check with an open finding or movement in the window, in check id order. A check
/// with nothing wrong now but findings resolved this week still gets its row: the report says
/// what changed, not only what stands.
fn check_rows(findings: &[FindingSnapshot]) -> Vec<CheckDelta> {
    let is_open =
        |f: &FindingSnapshot| matches!(f.status, FindingStatus::Open | FindingStatus::Flapping);
    SECURITY_CHECKS
        .iter()
        .filter_map(|(id, name)| {
            let of_check = || findings.iter().filter(|f| f.key.check_id == *id);
            let open: Vec<&FindingSnapshot> = of_check().filter(|f| is_open(f)).collect();
            let opened = of_check()
                .filter(|f| f.events_since.contains(&EventKind::Opened))
                .count();
            let resolved = of_check()
                .filter(|f| f.events_since.contains(&EventKind::Resolved))
                .count();
            let worst = open
                .iter()
                .map(|f| f.severity)
                .max_by(|a, b| a.weight().total_cmp(&b.weight()));
            (!open.is_empty() || opened > 0 || resolved > 0).then(|| CheckDelta {
                name: (*name).to_string(),
                open: open.len(),
                opened,
                resolved,
                worst,
            })
        })
        .collect()
}

pub fn build_weekly(
    conn: &ConnectionSnapshot,
    findings: &[FindingSnapshot],
    spend: Option<&SpendSnapshot>,
    extras: &WeeklyExtras,
    now: DateTime<Utc>,
    link_base: &str,
) -> Weekly {
    // Flapping is live, as in the daily briefing.
    let open =
        |f: &&FindingSnapshot| matches!(f.status, FindingStatus::Open | FindingStatus::Flapping);
    let check = |id: &'static str| move |f: &&FindingSnapshot| f.key.check_id == id;
    let items = |it: &mut dyn Iterator<Item = &FindingSnapshot>| {
        let mut v: Vec<Item> = it.map(Item::of).collect();
        by_severity(&mut v);
        v
    };
    let mut awaiting = items(
        &mut findings
            .iter()
            .filter(open)
            .filter(|f| matches!(f.severity, Severity::Critical | Severity::High)),
    );
    awaiting.truncate(AWAITING_MAX);
    Weekly {
        connection_name: conn.display_name.clone(),
        week_ending: week_ending(now),
        first_week: conn
            .first_scan_at
            .is_none_or(|t| now - t < Duration::days(7)),
        spend: spend.map(|s| SpendSection {
            this_week_usd: s.this_week_usd,
            last_week_usd: s.last_week_usd,
            delta_usd: s.this_week_usd - s.last_week_usd,
            anomalies: s.anomalies.clone(),
        }),
        recommended_cost_action: findings
            .iter()
            .filter(open)
            .filter_map(|f| f.cost_monthly_usd.map(|c| (f, c)))
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(f, c)| CostAction {
                id: f.id,
                title: f.title.clone(),
                savings_monthly_usd: c,
            }),
        posture: PostureDelta {
            score: conn.posture_score,
            delta: conn
                .posture_score
                .zip(conn.prev_posture_score)
                .map(|(a, b)| a - b),
        },
        checks: check_rows(findings),
        backups: BackupStatus {
            open_issues: findings.iter().filter(check("04")).filter(open).count(),
            last_restore_test_on: extras.last_restore_test_on,
        },
        certificates: items(&mut findings.iter().filter(check("05")).filter(open)),
        untagged_spend_pct: extras.untagged_spend_pct,
        awaiting_decision: awaiting,
        would_have_done: extras.would_have_done.clone(),
        inventory: conn.counts_by_severity,
        link: Some(connection_link(link_base, conn.id)),
        human_review_url: Some(format!(
            "{}/settings/human-review",
            link_base.trim_end_matches('/')
        )),
        unsubscribe_url: None,
    }
}
