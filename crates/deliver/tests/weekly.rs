mod common;

use chrono::{Duration, NaiveDate, TimeZone, Utc};
use common::*;
use opsagent_core::finding::Severity;
use opsagent_deliver::model::{
    EventKind, FindingStatus, SeverityCounts, SpendSnapshot, WeeklyExtras,
};
use opsagent_deliver::weekly::{build_weekly, spend_snapshot};
use opsagent_deliver::{render_slack, render_text};

fn spend() -> SpendSnapshot {
    SpendSnapshot {
        this_week_usd: 1250.5,
        last_week_usd: 1000.0,
        anomalies: vec![(NaiveDate::from_ymd_opt(2026, 10, 19).unwrap(), 400.0, 150.0)],
    }
}

fn extras() -> WeeklyExtras {
    WeeklyExtras {
        last_restore_test_on: NaiveDate::from_ymd_opt(2026, 9, 30),
        untagged_spend_pct: Some(12.5),
        would_have_done: vec!["Delete unattached volume vol-1".into()],
    }
}

#[test]
fn recommended_cost_action_is_largest_open_saving() {
    let mut small = finding("01", Severity::Low, FindingStatus::Open, &[], "small");
    small.cost_monthly_usd = Some(10.0);
    let mut big = finding("01", Severity::High, FindingStatus::Open, &[], "big");
    big.cost_monthly_usd = Some(300.0);
    let mut gone = finding("01", Severity::High, FindingStatus::Resolved, &[], "gone");
    gone.cost_monthly_usd = Some(900.0);
    let w = build_weekly(
        &conn(),
        &[small, big, gone],
        Some(&spend()),
        &extras(),
        now(),
        LINK_BASE,
    );
    let action = w.recommended_cost_action.expect("action");
    assert_eq!(action.title, "big");
    assert_eq!(action.savings_monthly_usd, 300.0);
    assert_eq!(
        w.human_review_url.as_deref(),
        Some(&*format!("{LINK_BASE}/settings/human-review"))
    );
}

#[test]
fn weekly_text_has_every_section_with_delta_signs() {
    let fs = vec![
        finding(
            "02",
            Severity::High,
            FindingStatus::Open,
            &[EventKind::Opened],
            "admin user",
        ),
        finding(
            "04",
            Severity::Medium,
            FindingStatus::Open,
            &[],
            "no backup plan",
        ),
        finding(
            "05",
            Severity::High,
            FindingStatus::Open,
            &[],
            "cert expires in 20 days",
        ),
    ];
    let w = build_weekly(&conn(), &fs, Some(&spend()), &extras(), now(), LINK_BASE);
    assert_eq!(w.spend.as_ref().map(|s| s.delta_usd), Some(250.5));
    assert_eq!(w.posture.delta, Some(-5.0));
    let iam = w
        .checks
        .iter()
        .find(|c| c.name == "IAM hygiene")
        .expect("iam row");
    assert_eq!((iam.open, iam.opened, iam.resolved), (1, 1, 0));
    let t = render_text(&w);
    for needle in [
        "(15–21 October 2026)",
        "Spend",
        "+$250.50",
        "2026-10-19",
        "Recommended cost action",
        "Posture score",
        "-5",
        "Open now: 2 critical",
        "IAM hygiene: 1 open (1 new, 0 resolved this week)",
        "Backup coverage",
        "2026-09-30",
        "Certificate expiry",
        "cert expires in 20 days",
        "Untagged spend",
        "12.5%",
        "Awaiting your decision",
        "admin user",
        "would have done",
        "Delete unattached volume vol-1",
        "Request a human review",
        "/settings/human-review",
    ] {
        assert!(t.contains(needle), "missing {needle:?} in:\n{t}");
    }
}

#[test]
fn every_check_with_an_open_finding_gets_a_row_so_the_sections_add_up() {
    // A logging gap (06) is critical and listed under "awaiting", so the security section must
    // carry a logging row too: the report's counts and the items below it reconcile.
    let fs = vec![
        finding("02", Severity::High, FindingStatus::Open, &[], "admin user"),
        finding(
            "06",
            Severity::Critical,
            FindingStatus::Open,
            &[],
            "Audit trail is effectively off",
        ),
        finding(
            "06",
            Severity::High,
            FindingStatus::Open,
            &[],
            "Threat detection is off in 17 regions",
        ),
    ];
    let w = build_weekly(
        &conn(),
        &fs,
        None,
        &WeeklyExtras::default(),
        now(),
        LINK_BASE,
    );
    let names: Vec<_> = w.checks.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["IAM hygiene", "Logging and detection"]);
    assert_eq!(w.checks[1].open, 2);
    assert_eq!(w.checks[1].worst, Some(Severity::Critical));
    assert_eq!(w.awaiting_decision.len(), 3);
    let t = render_text(&w);
    assert!(t.contains("Logging and detection: 2 open"), "{t}");
}

#[test]
fn a_check_cleared_this_week_still_reports_its_resolutions() {
    let fs = vec![
        finding(
            "03",
            Severity::High,
            FindingStatus::Resolved,
            &[EventKind::Resolved],
            "bucket",
        ),
        finding("02", Severity::Low, FindingStatus::Open, &[], "old key"),
    ];
    let w = build_weekly(
        &conn(),
        &fs,
        None,
        &WeeklyExtras::default(),
        now(),
        LINK_BASE,
    );
    let exposure = w
        .checks
        .iter()
        .find(|c| c.name == "Public exposure")
        .expect("row");
    assert_eq!(
        (exposure.open, exposure.opened, exposure.resolved),
        (0, 0, 1)
    );
    assert!(render_text(&w).contains("Public exposure: 0 open (0 new, 1 resolved this week)"));
}

#[test]
fn the_header_names_the_seven_days_the_report_reads() {
    // Sent on Monday 26 October: the seven days it read are 19 to 25 October.
    let monday = Utc.with_ymd_and_hms(2026, 10, 26, 9, 0, 0).unwrap();
    let w = build_weekly(
        &conn(),
        &[],
        None,
        &WeeklyExtras::default(),
        monday,
        LINK_BASE,
    );
    assert_eq!(
        (w.week_from, w.week_to),
        (
            NaiveDate::from_ymd_opt(2026, 10, 19).unwrap(),
            NaiveDate::from_ymd_opt(2026, 10, 25).unwrap()
        )
    );
    assert!(render_text(&w).contains("(19–25 October 2026)"));
    // A send that slips past midnight names the days it read, not the Sunday before them.
    let late = Utc.with_ymd_and_hms(2026, 10, 27, 2, 0, 0).unwrap();
    let w = build_weekly(
        &conn(),
        &[],
        None,
        &WeeklyExtras::default(),
        late,
        LINK_BASE,
    );
    assert!(render_text(&w).contains("(20–26 October 2026)"));
}

#[test]
fn spend_drop_shows_minus_sign() {
    let mut s = spend();
    s.this_week_usd = 900.0;
    let w = build_weekly(&conn(), &[], Some(&s), &extras(), now(), LINK_BASE);
    assert!(render_text(&w).contains("-$100.00"));
}

#[test]
fn new_connection_says_baselines_forming() {
    let mut c = conn();
    c.first_scan_at = Some(now() - Duration::days(2));
    let w = build_weekly(&c, &[], Some(&spend()), &extras(), now(), LINK_BASE);
    assert!(w.first_week);
    assert!(render_text(&w).contains("first week; baselines forming"));
}

#[test]
fn flapping_findings_count_as_live() {
    let mut iam = finding(
        "02",
        Severity::Critical,
        FindingStatus::Flapping,
        &[],
        "root used",
    );
    iam.cost_monthly_usd = Some(5.0);
    let backup = finding(
        "04",
        Severity::High,
        FindingStatus::Flapping,
        &[],
        "job failed",
    );
    let cert = finding(
        "05",
        Severity::Critical,
        FindingStatus::Flapping,
        &[],
        "cert 3 days",
    );
    let w = build_weekly(
        &conn(),
        &[iam, backup, cert],
        Some(&spend()),
        &extras(),
        now(),
        LINK_BASE,
    );
    assert_eq!(w.checks.len(), 1);
    assert_eq!(w.checks[0].name, "IAM hygiene");
    assert_eq!(w.checks[0].open, 1);
    assert_eq!(w.backups.open_issues, 1);
    assert_eq!(w.certificates.len(), 1);
    assert_eq!(w.awaiting_decision.len(), 3);
    assert_eq!(
        w.recommended_cost_action.expect("action").title,
        "root used"
    );
}

fn day(d: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 10, d).unwrap()
}

#[test]
fn spend_sums_the_two_weeks_from_stored_days_and_drops_nothing() {
    // now() is 22 Oct: this week is 16-22, last week 9-15. Two services on one day still count
    // as one day.
    let totals = vec![
        (day(9), 5.0),
        (day(15), 5.0),
        (day(16), 10.0),
        (day(16), 2.5),
        (day(20), 7.5),
        (day(8), 999.0), // the day before last week: outside both windows
    ];
    let s = spend_snapshot(&totals, &[], now()).expect("spend");
    assert_eq!(s.last_week_usd, 10.0);
    assert_eq!(s.this_week_usd, 20.0);
    assert_eq!(s.this_week_usd - s.last_week_usd, 10.0);
    assert!(s.anomalies.is_empty());
}

#[test]
fn spend_names_a_flagged_day_with_its_total_and_the_thirty_day_mean() {
    let mut totals: Vec<(NaiveDate, f64)> = (9..=22).map(|d| (day(d), 10.0)).collect();
    totals.push((day(18), 40.0)); // 50 that day, against 10 a day before it
    let s = spend_snapshot(&totals, &[day(18)], now()).expect("spend");
    assert_eq!(s.anomalies, vec![(day(18), 50.0, 10.0)]);
}

#[test]
fn spend_ignores_flagged_days_outside_the_week_and_caps_the_rest() {
    let totals: Vec<(NaiveDate, f64)> = (9..=22).map(|d| (day(d), 1.0)).collect();
    let flagged = [
        day(8), // last week: the mail reports this week's spikes
        day(16),
        day(17),
        day(18),
        day(19),
    ];
    let s = spend_snapshot(&totals, &flagged, now()).expect("spend");
    assert_eq!(s.anomalies.len(), 3);
    assert_eq!(s.anomalies[0].0, day(16));
}

#[test]
fn no_stored_spend_leaves_the_section_unset_not_zero() {
    assert_eq!(spend_snapshot(&[], &[], now()), None);
}

#[test]
fn a_capped_awaiting_list_says_how_many_more_are_open() {
    let mut c = conn();
    c.counts_by_severity = opsagent_deliver::model::SeverityCounts {
        critical: 12,
        ..Default::default()
    };
    let fs: Vec<_> = (0..12)
        .map(|i| {
            finding(
                "02",
                Severity::Critical,
                FindingStatus::Open,
                &[],
                &format!("admin {i}"),
            )
        })
        .collect();
    let w = build_weekly(&c, &fs, None, &WeeklyExtras::default(), now(), LINK_BASE);
    assert_eq!(w.awaiting_decision.len(), 10);
    let t = render_text(&w);
    assert!(t.contains("and 2 more open on the dashboard"), "{t}");
    // Without a dashboard link (a non-member recipient) the count is still named.
    let mut no_link = w.clone();
    no_link.link = None;
    assert!(render_text(&no_link).contains("and 2 more open\n"));
}

#[test]
fn slack_drops_certificates_before_the_items_that_need_the_reader() {
    // Too long for one message: certificate items go first, the awaiting list stays, and the
    // note says the rest is on the dashboard.
    let certs: Vec<_> = (0..80)
        .map(|i| {
            finding(
                "05",
                Severity::High,
                FindingStatus::Open,
                &[],
                &format!("certificate {i} expires soon and is attached to nothing"),
            )
        })
        .collect();
    let criticals: Vec<_> = (0..5)
        .map(|i| {
            finding(
                "02",
                Severity::Critical,
                FindingStatus::Open,
                &[],
                &format!("admin {i}"),
            )
        })
        .collect();
    let mut c = conn();
    c.counts_by_severity = SeverityCounts {
        critical: 5,
        ..Default::default()
    };
    let all: Vec<_> = certs.into_iter().chain(criticals).collect();
    let w = build_weekly(&c, &all, None, &WeeklyExtras::default(), now(), LINK_BASE);
    let t = render_slack(&w);
    assert!(t.len() <= opsagent_deliver::SLACK_MAX, "len {}", t.len());
    assert!(t.contains("Awaiting your decision"), "{t}");
    assert!(t.contains("admin 4"), "last item kept: {t}");
    assert!(t.contains("truncated; full report on the dashboard"), "{t}");
    assert!(!t.contains("certificate 79"), "certificate dropped: {t}");
}
