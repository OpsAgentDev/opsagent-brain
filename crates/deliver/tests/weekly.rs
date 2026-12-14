mod common;

use chrono::{Duration, NaiveDate, TimeZone, Utc};
use common::*;
use opsagent_core::finding::Severity;
use opsagent_deliver::model::{EventKind, FindingStatus, SpendSnapshot, WeeklyExtras};
use opsagent_deliver::render_text;
use opsagent_deliver::weekly::build_weekly;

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
        "week ending 18 October 2026",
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
fn the_week_ends_on_the_sunday_before_the_send() {
    // The weekly runs on a Monday: the seven days it reports end on the Sunday.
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
        w.week_ending,
        NaiveDate::from_ymd_opt(2026, 10, 25).unwrap()
    );
    assert!(render_text(&w).contains("week ending 25 October 2026"));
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
