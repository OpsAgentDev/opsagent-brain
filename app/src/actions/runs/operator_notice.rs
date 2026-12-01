//! The nightly operator notice, mailed to the contact address once every night: new
//! sign-ups and waitlist entries over the last 24 hours, then dead jobs and failed runs,
//! the mail sent on a day near the mail plan's daily stop, the day's counted failures
//! (`day_counts`), and scans skipped for billing (a read-only organisation). On a Monday (UTC) the mail opens with the week's marketing numbers. The subject says whether anything failed.
//! Counts and job kinds, plus the slug of an organisation whose scans were skipped: a slug is the
//! name its own links show, and it is what lets the founder fix a gated organisation without a
//! database read. Never its display name, a member's address or a connection's account.
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use opsagent_core::run::RunStatus;
use opsagent_ledger::{
    effects::with_effect, redis, ChunkOutcome, LedgerError, RunChunkedOptions, RunRow,
};
use serde_json::json;
use uuid::Uuid;

use super::{
    classify::{lerr, LResult},
    one_chunk_run,
    week_counts::{is_monday, WeekCounts},
};
use crate::{
    actions::{ai::CreditTally, day_counts, uow::UnitOfWork},
    error::AppResult,
    mailers::{branded, counting::reportable_days, Mail, Mailer},
};

/// (job kind, count), by kind.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Failures {
    pub dead_jobs: Vec<(String, i64)>,
    pub failed_runs: Vec<(String, i64)>,
    /// Runs skipped because the organisation has no plan (`partial_reason = billing`).
    pub skipped_billing: Vec<(String, i64)>,
    /// How many organisations those skips belong to: one stale test organisation must not read as
    /// everybody being gated.
    pub skipped_billing_orgs: i64,
    /// The same skips per organisation, by kind, oldest slug first. A slug only: see the module
    /// note on what the mail may name.
    pub skipped_billing_by_org: Vec<OrgSkips>,
}

/// One organisation's skipped runs, by kind. `slug` is what its own links show.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OrgSkips {
    pub slug: String,
    pub by_kind: Vec<(String, i64)>,
}

impl Failures {
    fn is_empty(&self) -> bool {
        self.dead_jobs.is_empty() && self.failed_runs.is_empty()
    }
}

/// New accounts over the window, across all organisations.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Signups {
    pub users: i64,
    pub organisations: i64,
    pub waitlist: i64,
}

/// Reads the night's counts across all organisations; aggregates only.
#[async_trait]
pub trait FailureCounts: Send + Sync {
    async fn since(&self, since: DateTime<Utc>) -> AppResult<Failures>;
    async fn signups_since(&self, since: DateTime<Utc>) -> AppResult<Signups>;
    /// The 7 days ending at `until`.
    async fn week_until(&self, until: DateTime<Utc>) -> AppResult<WeekCounts>;
}

#[derive(Clone)]
pub struct OperatorNotice {
    failures: Arc<dyn FailureCounts>,
    /// The day counters `CountingMailer` and `DayCounter` write.
    mail_counts: Arc<dyn CreditTally>,
    uow: Arc<dyn UnitOfWork>,
    redis: redis::Client,
    mailer: Arc<dyn Mailer>,
    contact_to: String,
}

impl OperatorNotice {
    pub fn new(
        failures: Arc<dyn FailureCounts>,
        mail_counts: Arc<dyn CreditTally>,
        uow: Arc<dyn UnitOfWork>,
        redis: redis::Client,
        mailer: Arc<dyn Mailer>,
        contact_to: String,
    ) -> Self {
        Self {
            failures,
            mail_counts,
            uow,
            redis,
            mailer,
            contact_to,
        }
    }

    /// Runs (or resumes) the night's run `run_id`; its schedule slot is the once-per-night.
    pub async fn run(&self, run_id: Uuid, opts: RunChunkedOptions) -> LResult<RunStatus> {
        let send = |run: RunRow| async move { self.send(&run).await };
        one_chunk_run(&*self.uow, &self.redis, run_id, opts, send).await
    }

    async fn send(&self, run: &RunRow) -> LResult<ChunkOutcome> {
        let since = run.key.scheduled_at - Duration::hours(24);
        let found = self.failures.since(since).await.map_err(lerr)?;
        let signups = self.failures.signups_since(since).await.map_err(lerr)?;
        // The run's slot, not the clock: a resumed run reads the same two days.
        let today = run.key.scheduled_at.date_naive();
        let mail_days = reportable_days(&*self.mail_counts, today)
            .await
            .map_err(lerr)?;
        let mut days: Vec<String> = mail_days.iter().map(|d| d.line()).collect();
        let counted = day_counts::lines(&*self.mail_counts, today).await;
        days.extend(counted.map_err(lerr)?);
        let subject = if !found.is_empty() || !days.is_empty() {
            "OpsAgent: failures in the last 24 hours"
        } else if !found.skipped_billing.is_empty() {
            // Not a failure, but scans did not run: it must not read as a quiet night.
            "OpsAgent: nightly notice, scans skipped for billing"
        } else {
            "OpsAgent: nightly notice, nothing failed"
        };
        let mut text = body(&signups, &found, &days);
        if is_monday(run.key.scheduled_at) {
            let week = self.failures.week_until(run.key.scheduled_at).await;
            text = format!("{}\n\n{text}", week.map_err(lerr)?.line());
        }
        let mail = Mail {
            to: self.contact_to.clone(),
            subject: subject.into(),
            html: Some(branded(subject, &text, None)),
            text,
            idempotency_key: Some(format!("operator_notice:{}", run.id)),
            ..Default::default()
        };
        with_effect(
            self.uow.ledger(),
            run.id,
            "operator_notice",
            true,
            || async {
                self.mailer.send(mail).await.map_err(|_| {
                    tracing::error!(error_code = "mail_failed", "operator notice mail failed");
                    LedgerError::Job {
                        code: "mail_failed".into(),
                        retry: true,
                    }
                })?;
                Ok(None)
            },
        )
        .await?;
        Ok(outcome(true))
    }
}

fn outcome(mailed: bool) -> ChunkOutcome {
    ChunkOutcome {
        stats: json!({ "mailed": mailed }),
        ..Default::default()
    }
}

fn line(label: &str, by_kind: &[(String, i64)]) -> String {
    let total: i64 = by_kind.iter().map(|(_, n)| n).sum();
    if by_kind.is_empty() {
        // Nothing to break down: "Dead jobs: 0" reads right, "Dead jobs: 0 ()" does not.
        return format!("{label}: {total}");
    }
    let kinds: Vec<_> = by_kind.iter().map(|(k, n)| format!("{k} {n}")).collect();
    format!("{label}: {total} ({})", kinds.join(", "))
}

/// The skip line, with the organisation count and, when the rows name one, the organisations
/// themselves: "34 in 1 organisation (acme: watch_scan 30, full_scan 2)" tells the founder which
/// account stopped scanning, where a bare count leaves them reading the database.
/// Runs with no organisation (global jobs) count in the total but not in the organisation count.
fn skip_line(f: &Failures) -> String {
    if f.skipped_billing.is_empty() {
        return "Scans skipped for billing: 0".into();
    }
    let total: i64 = f.skipped_billing.iter().map(|(_, n)| n).sum();
    let kinds = f
        .skipped_billing
        .iter()
        .map(|(k, n)| format!("{k} {n}"))
        .collect::<Vec<_>>()
        .join(", ");
    if f.skipped_billing_orgs <= 0 {
        return format!("Scans skipped for billing: {total} ({kinds})");
    }
    let noun = if f.skipped_billing_orgs == 1 {
        "organisation"
    } else {
        "organisations"
    };
    // The kinds again only when no row named its organisation (a global job, or a reader that
    // does not answer the per-organisation one).
    let inside = orgs_line(&f.skipped_billing_by_org).unwrap_or(kinds);
    format!(
        "Scans skipped for billing: {total} in {} {noun} ({inside})",
        f.skipped_billing_orgs
    )
}

/// At most this many organisations are named; the rest are counted, so the mail stays short when
/// several trial accounts lapse on the same night.
const NAMED_ORGS: usize = 5;

/// `slug: kind n, kind n` per organisation, joined with `; `, or none when no row named one.
fn orgs_line(orgs: &[OrgSkips]) -> Option<String> {
    if orgs.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = orgs
        .iter()
        .take(NAMED_ORGS)
        .map(|o| {
            let kinds = o
                .by_kind
                .iter()
                .map(|(k, n)| format!("{k} {n}"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{}: {kinds}", o.slug)
        })
        .collect();
    if orgs.len() > NAMED_ORGS {
        parts.push(format!("and {} more", orgs.len() - NAMED_ORGS));
    }
    Some(parts.join("; "))
}

/// `days`: the per-day lines (mail, then counted failures), one each.
fn body(s: &Signups, f: &Failures, days: &[String]) -> String {
    let days: String = days.iter().map(|d| format!("{d}\n")).collect();
    format!(
        "In the last 24 hours:\n\nSign-ups: {} users, {} organisations. Waitlist: {}.\n{}\n{}\n{}\n{days}\nDetails are in the logs.",
        s.users,
        s.organisations,
        s.waitlist,
        line("Dead jobs", &f.dead_jobs),
        line("Failed runs", &f.failed_runs),
        skip_line(f)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mailers::counting::DayCount;

    fn k(s: &str, n: i64) -> (String, i64) {
        (s.into(), n)
    }

    #[test]
    fn body_counts_by_kind_and_handles_an_empty_side() {
        let f = Failures {
            dead_jobs: vec![k("full_scan", 2), k("verify", 1)],
            failed_runs: vec![],
            skipped_billing: vec![],
            skipped_billing_orgs: 0,
            skipped_billing_by_org: vec![],
        };
        let text = body(&Signups::default(), &f, &[]);
        // No body in a panic message: it carries a count read from the database, and CodeQL's
        // cleartext-logging rule treats a formatted panic as a log sink (see PR 165).
        assert!(text.contains("Dead jobs: 3 (full_scan 2, verify 1)"));
        assert!(text.contains("Failed runs: 0"));
        assert!(text.contains("Scans skipped for billing: 0"));
        assert!(text.ends_with("Scans skipped for billing: 0\n\nDetails are in the logs."));
        assert!(text.contains("Sign-ups: 0 users, 0 organisations. Waitlist: 0.\nDead jobs"));
        assert!(!f.is_empty() && Failures::default().is_empty());
    }

    #[test]
    fn skips_name_the_organisations_they_come_from() {
        let one = Failures {
            skipped_billing: vec![k("watch_scan", 203)],
            skipped_billing_orgs: 1,
            ..Default::default()
        };
        assert!(body(&Signups::default(), &one, &[])
            .contains("Scans skipped for billing: 203 in 1 organisation (watch_scan 203)"));
        let many = Failures {
            skipped_billing: vec![k("watch_scan", 190), k("full_scan", 4)],
            skipped_billing_orgs: 3,
            ..Default::default()
        };
        assert!(body(&Signups::default(), &many, &[]).contains(
            "Scans skipped for billing: 194 in 3 organisations (watch_scan 190, full_scan 4)"
        ));
    }

    #[test]
    fn skips_name_the_organisation_itself_when_the_rows_say_which() {
        let one = Failures {
            skipped_billing: vec![k("watch_scan", 30), k("full_scan", 2)],
            skipped_billing_orgs: 1,
            skipped_billing_by_org: vec![OrgSkips {
                slug: "acme".into(),
                by_kind: vec![k("watch_scan", 30), k("full_scan", 2)],
            }],
            ..Default::default()
        };
        assert!(body(&Signups::default(), &one, &[]).contains(
            "Scans skipped for billing: 32 in 1 organisation (acme: watch_scan 30, full_scan 2)"
        ));

        let several = Failures {
            skipped_billing: vec![k("watch_scan", 190), k("full_scan", 4)],
            skipped_billing_orgs: 2,
            skipped_billing_by_org: vec![
                OrgSkips {
                    slug: "acme".into(),
                    by_kind: vec![k("watch_scan", 190)],
                },
                OrgSkips {
                    slug: "beta".into(),
                    by_kind: vec![k("full_scan", 4)],
                },
            ],
            ..Default::default()
        };
        assert!(body(&Signups::default(), &several, &[]).contains(
            "Scans skipped for billing: 194 in 2 organisations (acme: watch_scan 190; beta: full_scan 4)"
        ));
    }

    #[test]
    fn more_organisations_than_the_mail_names_are_counted() {
        let orgs: Vec<OrgSkips> = (0..7)
            .map(|i| OrgSkips {
                slug: format!("o{i}"),
                by_kind: vec![k("watch_scan", 1)],
            })
            .collect();
        let f = Failures {
            skipped_billing: vec![k("watch_scan", 7)],
            skipped_billing_orgs: 7,
            skipped_billing_by_org: orgs,
            ..Default::default()
        };
        let text = body(&Signups::default(), &f, &[]);
        // No body in a panic message: it carries counts read from the database, and CodeQL's
        // cleartext-logging rule treats a formatted panic as a log sink (see PR 165).
        assert!(text.contains("in 7 organisations (o0: watch_scan 1;"));
        assert!(text.contains("; and 2 more)"));
        assert!(!text.contains("o5:"));
    }

    #[test]
    fn body_has_one_line_per_reported_mail_day() {
        let day = DayCount {
            day: chrono::NaiveDate::from_ymd_opt(2026, 11, 18).unwrap(),
            sent: 80.into(),
            refused: 2.into(),
        };
        let billing = "Billing on 2026-11-18: 2 organisations could not be processed.";
        let text = body(
            &Signups::default(),
            &Failures::default(),
            &[day.line(), billing.into()],
        );
        let line = "Mail on 2026-11-18: 80 sent, 2 not sent. The Resend plan stops at 100 a day.";
        assert!(text.contains(&format!("\n{line}\n{billing}\n\nDetails")));
    }
}
