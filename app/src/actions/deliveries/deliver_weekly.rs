//! `deliver_weekly` (delivery.md): a connection run emails the weekly to its route's
//! recipients (the owners when none are set) and posts it to its Slack channel; an
//! organisation run (no connection) emails one summary of every connection to the owners.
//! Opt-in non-members get the unsubscribe footer; members do not.
use chrono::{DateTime, NaiveDate, Utc};
use opsagent_core::{connection::Connection, org::org_web_base, run::RunStatus};
use opsagent_deliver::{
    model::{FindingSnapshot, SpendSnapshot, Weekly, WeeklyExtras},
    render_html, render_notice, render_slack, render_text,
    repo::{SENT, WEEKLY},
    route::Recipient,
    weekly::{build_weekly, spend_snapshot, SPEND_READ_DAYS},
    NoticeEmail,
};
use opsagent_ledger::{run_chunked, ChunkOutcome, LedgerError, RunChunkedOptions, RunRow};
use rust_decimal::prelude::ToPrimitive;
use uuid::Uuid;

use super::{
    delivery_out::Out,
    outcome,
    snapshots::{deliverable, live_connection, route},
    Kit,
};
use crate::{
    actions::recipients::tokens::unsubscribe_url,
    actions::runs::classify::{lerr, LResult},
    mailers::{magic_link::mail_safe_name, Mail},
};

const EMAIL: &str = "email";
const SLACK: &str = "slack";
const SUMMARY: &str = "summary";
/// Check 01 and the variant of the cost-spike findings it writes; a flagged day is one finding,
/// its `resource_identity` `cost:<date>`.
const COST_CHECK: &str = "01";
const COST_ANOMALY: &str = "cost_anomaly";
const COST_PREFIX: &str = "cost:";

#[derive(Clone)]
pub struct DeliverWeekly {
    kit: Kit,
}

impl DeliverWeekly {
    pub fn new(kit: Kit) -> Self {
        Self { kit }
    }

    /// Runs (or resumes) weekly run `run_id`: chunks `email`, `slack` for a connection,
    /// `summary` for an organisation. The run row must exist.
    pub async fn run(&self, run_id: Uuid, opts: RunChunkedOptions) -> LResult<RunStatus> {
        let storage = self.kit.uow.ledger();
        let run = storage.load_run(run_id).await?;
        if !matches!(run.status, RunStatus::Queued | RunStatus::Running) {
            return Ok(run.status); // duplicate delivery of a finished run
        }
        let chunks = match run.key.connection_id {
            Some(_) => vec![EMAIL.to_owned(), SLACK.to_owned()],
            None => vec![SUMMARY.to_owned()],
        };
        run_chunked(
            storage,
            &self.kit.redis,
            run_id,
            chunks,
            opts,
            |chunk, _| self.step(&run, chunk),
        )
        .await
    }

    async fn step(&self, run: &RunRow, chunk: String) -> LResult<ChunkOutcome> {
        let org = run.key.organisation_id.ok_or(LedgerError::NotFound)?;
        let out = Out {
            kit: &self.kit,
            run,
            organisation_id: org,
            connection_id: run.key.connection_id,
            kind: WEEKLY,
        };
        if chunk == SUMMARY {
            return self.summary(&out).await;
        }
        let r = &*self.kit.uow;
        let Some(c) = live_connection(r, run).await? else {
            return Ok(outcome("skipped", "not_deliverable"));
        };
        let w = self.weekly(&c).await?;
        let integration = r.integrations().active_slack(org).await.map_err(lerr)?;
        let rt = route(r, &c, integration.is_some()).await.map_err(lerr)?;
        if chunk == EMAIL {
            let to = match rt.recipients {
                v if v.is_empty() => r.recipients().owners(org).await.map_err(lerr)?,
                v => v,
            };
            for rc in &to {
                let mail = self.weekly_mail(&w, rc);
                out.email(&format!("weekly:{}", rc.id), mail, rc.member, SENT, None)
                    .await?;
            }
            return Ok(outcome(EMAIL, "done"));
        }
        if let (Some(i), Some(ch)) = (&integration, &rt.slack_channel) {
            if let Err(e) = out.slack(WEEKLY, i, &c, ch, &render_slack(&w)).await? {
                if let Some(retry) = out.retry_later(&e) {
                    return Err(retry);
                }
            }
        }
        Ok(outcome(SLACK, "done"))
    }

    /// The weekly for `c` over the last 7 days.
    async fn weekly(&self, c: &Connection) -> LResult<Weekly> {
        let now = self.kit.clock.now();
        let d = self.kit.uow.deliveries();
        let (org, id) = (c.organisation_id, c.id);
        let slug = self.kit.uow.orgs().get(org).await.map_err(lerr)?;
        let link_base = org_web_base(
            &self.kit.web_base_url,
            &slug.ok_or(LedgerError::NotFound)?.slug,
        );
        let conn = d.connection_snapshot(org, id, now).await.map_err(lerr)?;
        let findings = d
            .finding_snapshots(org, id, now - chrono::Duration::days(7))
            .await
            .map_err(lerr)?;
        let spend = self.spend(org, id, &findings, now).await?;
        // shortcut: untagged spend and write candidates are not stored yet; those rows read
        // "not tracked yet". Fill them when the scan persists them.
        let extras = WeeklyExtras {
            last_restore_test_on: conn.last_restore_test_on,
            ..Default::default()
        };
        Ok(build_weekly(
            &conn,
            &findings,
            spend.as_ref(),
            &extras,
            now,
            &link_base,
        ))
    }

    /// The connection's stored daily spend over the weekly's two weeks and their baselines, plus
    /// the days check 01 flagged in the last seven. `None` when nothing is stored, so the mail
    /// says "not tracked yet" rather than a zero.
    async fn spend(
        &self,
        org: Uuid,
        id: Uuid,
        findings: &[FindingSnapshot],
        now: DateTime<Utc>,
    ) -> LResult<Option<SpendSnapshot>> {
        let since = now.date_naive() - chrono::Duration::days(SPEND_READ_DAYS);
        let rows = self
            .kit
            .uow
            .resources()
            .costs(org, id, since)
            .await
            .map_err(lerr)?;
        let totals: Vec<(NaiveDate, f64)> = rows
            .iter()
            .filter_map(|row| row.amount_usd.to_f64().map(|usd| (row.day, usd)))
            .collect();
        let flagged: Vec<NaiveDate> = findings
            .iter()
            .filter(|f| f.key.check_id == COST_CHECK && f.key.variant == COST_ANOMALY)
            .filter_map(|f| {
                f.key
                    .resource_identity
                    .strip_prefix(COST_PREFIX)
                    .and_then(|day| day.parse().ok())
            })
            .collect();
        Ok(spend_snapshot(&totals, &flagged, now))
    }

    fn weekly_mail(&self, w: &Weekly, to: &Recipient) -> Mail {
        let k = &self.kit;
        let mut w = w.mail_safe();
        if !k.human_review_enabled {
            w.human_review_url = None;
        }
        let mut list_unsubscribe = None;
        if to.member {
            w.unsubscribe_url = None;
        } else {
            // Non-members cannot open the dashboard: no link to it, no human-review line.
            w.link = None;
            w.human_review_url = None;
            let url = unsubscribe_url(&k.web_base_url, &k.unsubscribe_key, to.id);
            w.unsubscribe_url = Some(url.clone());
            // A recurring mail to someone who never signed in: the header lets their client
            // unsubscribe without scrolling to the footer.
            list_unsubscribe = Some(url);
        }
        let (text, html) = (render_text(&w), render_html(&w));
        Mail {
            to: to.email.clone(),
            subject: format!(
                "OpsAgent weekly report: {}",
                mail_safe_name(&w.connection_name)
            ),
            text,
            html: Some(html),
            idempotency_key: None,
            reply_to: None,
            list_unsubscribe,
        }
    }

    /// One email to each owner with every deliverable connection's weekly, in creation order;
    /// skipped with fewer than two, where it would only repeat the connection's own weekly.
    async fn summary(&self, out: &Out<'_>) -> LResult<ChunkOutcome> {
        let (r, org) = (&*self.kit.uow, out.organisation_id);
        if r.orgs().is_deleted(org).await.map_err(lerr)? {
            return Ok(outcome("skipped", "organisation_deleted"));
        }
        let all = r.connections().list(org).await.map_err(lerr)?;
        let mut live: Vec<_> = all.into_iter().filter(deliverable).collect();
        match live.len() {
            0 => return Ok(outcome("skipped", "no_connections")),
            // The connection's own weekly already reaches the owners; a summary would repeat it.
            1 => return Ok(outcome("skipped", "single_connection")),
            _ => {}
        }
        live.sort_by_key(|c| c.created_at);
        let mut parts = Vec::new();
        for c in &live {
            let mut w = self.weekly(c).await?;
            w.link = None;
            w.human_review_url = None;
            parts.push(render_text(&w.mail_safe()));
        }
        let o = r.orgs().get(org).await.map_err(lerr)?;
        let name = o.as_ref().map(|o| o.name.clone()).unwrap_or_default();
        let dashboard = match &o {
            Some(o) => format!(
                "{}/dashboard",
                org_web_base(&self.kit.web_base_url, &o.slug)
            ),
            None => return Ok(outcome("skipped", "organisation_deleted")),
        };
        let name = mail_safe_name(&name);
        let subject = format!("OpsAgent weekly summary: {name}");
        let html_text = parts.join("\n----\n\n");
        let text = format!("{html_text}\nDashboard: {dashboard}\n");
        let html = render_notice(&NoticeEmail {
            preheader: format!("Weekly summary for {name}"),
            heading: format!("Weekly summary: {name}"),
            paragraphs: html_text
                .lines()
                .filter(|l| !l.trim().is_empty() && *l != "----")
                .map(str::to_string)
                .collect(),
            button: Some(("Open the dashboard".into(), dashboard)),
            footnote: None,
            unsubscribe_url: None,
            code: None,
        });
        for o in r.recipients().owners(org).await.map_err(lerr)? {
            let mail = Mail {
                to: o.email,
                subject: subject.clone(),
                text: text.clone(),
                html: Some(html.clone()),
                ..Default::default()
            };
            out.email(&format!("summary:{}", o.id), mail, o.member, SENT, None)
                .await?;
        }
        Ok(outcome(SUMMARY, "done"))
    }
}
