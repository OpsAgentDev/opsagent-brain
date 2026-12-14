//! Weekly report (delivery.md Weekly report sections).
use std::collections::BTreeMap;

use chrono::{DateTime, Duration, NaiveDate, Utc};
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

/// The seven days the report covers, as the header names them: the seven days ending at `now`,
/// so a send that slips past midnight names the days it actually read, not a Sunday.
pub fn week_period(now: DateTime<Utc>) -> (NaiveDate, NaiveDate) {
    (
        now.date_naive() - Duration::days(7),
        now.date_naive() - Duration::days(1),
    )
}

/// Days of stored spend the weekly needs: its two weeks and the 30 days before them, which are
/// a flagged day's baseline.
pub const SPEND_READ_DAYS: i64 = 44;

/// At most this many spike days are named; the rest would only repeat the dashboard.
const ANOMALIES_MAX: usize = 3;

/// Stored daily spend (day, USD; one entry per service and day) turned into the weekly's spend
/// section: the seven days ending at `now` against the seven before, and check 01's flagged
/// spike days within them with their own total and the mean of the 30 days before.
///
/// Detection stays check 01's (it flags the day and writes the finding); this only presents it.
/// Days the provider has not settled yet are simply absent, so the newest day may be partial.
/// `None` when nothing is stored: the row reads "not tracked yet", never `$0.00`.
pub fn spend_snapshot(
    totals: &[(NaiveDate, f64)],
    flagged: &[NaiveDate],
    now: DateTime<Utc>,
) -> Option<SpendSnapshot> {
    if totals.is_empty() {
        return None;
    }
    let mut by_day: BTreeMap<NaiveDate, f64> = BTreeMap::new();
    for (day, amount) in totals {
        *by_day.entry(*day).or_default() += amount;
    }
    let anchor = now.date_naive();
    let window = |first: i64, last: i64| -> f64 {
        (first..=last)
            .filter_map(|back| by_day.get(&(anchor - Duration::days(back))))
            .sum()
    };
    let this_week = window(0, 6);
    let last_week = window(7, 13);
    let mut anomalies: Vec<(NaiveDate, f64, f64)> = flagged
        .iter()
        .copied()
        .filter(|day| *day <= anchor && *day > anchor - Duration::days(7))
        .map(|day| {
            let prior: Vec<f64> = (1..=30)
                .filter_map(|back| by_day.get(&(day - Duration::days(back))).copied())
                .collect();
            let baseline = if prior.is_empty() {
                0.0
            } else {
                prior.iter().sum::<f64>() / prior.len() as f64
            };
            (day, by_day.get(&day).copied().unwrap_or(0.0), baseline)
        })
        .collect();
    anomalies.sort_by_key(|(day, _, _)| *day);
    anomalies.truncate(ANOMALIES_MAX);
    Some(SpendSnapshot {
        this_week_usd: this_week,
        last_week_usd: last_week,
        anomalies,
    })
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
        week_from: week_period(now).0,
        week_to: week_period(now).1,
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
