//! `deliver_weekly` (Plan 2 Task 10): idempotent effects, owner summary, unsubscribe footer.
use chrono::Utc;
use opsagent_brain::{
    actions::recipients::tokens::{email_hash, unsubscribe_token, unsubscribe_url},
    adapters::db::Pg,
};
use opsagent_core::org::{OrganisationsRepo, Role};
use opsagent_core::run::RunStatus;
use opsagent_ledger::{harness, JobKind, RunChunkedOptions};
use serde_json::json;
use serial_test::serial;
use uuid::Uuid;
use wiremock::MockServer;

use super::deliver_briefing::{
    mock_post, new_run, posted, rows, scan, slack_on, sql, stats, world, World,
};
use crate::requests::support::*;

async fn user(ctx: &TestApp, email: &str) -> Uuid {
    let id = Uuid::new_v4();
    sql(
        ctx,
        "INSERT INTO users (id, email) VALUES ($1, $2)",
        vec![id.into(), email.into()],
    )
    .await;
    id
}

/// An active organisation-level recipient; `member_id` set makes it a member recipient.
async fn recipient(ctx: &TestApp, w: &World, email: &str, member_id: Option<Uuid>) -> Uuid {
    let id = Uuid::new_v4();
    sql(
        ctx,
        "INSERT INTO recipients (id, organisation_id, email, member_id, status) \
         VALUES ($1, $2, $3, $4, 'active')",
        vec![id.into(), w.org.into(), email.into(), member_id.into()],
    )
    .await;
    id
}

async fn weekly(ctx: &TestApp, w: &World, conn: Option<Uuid>) -> (Uuid, RunStatus) {
    let id = new_run(
        ctx,
        w.org,
        conn,
        JobKind::DeliverWeekly.as_str(),
        Utc::now(),
    )
    .await;
    let status = actions(ctx)
        .unwrap()
        .deliveries
        .deliver_weekly
        .run(id, RunChunkedOptions::default())
        .await
        .unwrap();
    (id, status)
}

#[tokio::test]
#[serial]
async fn killed_after_the_email_and_resumed_sends_one_email_and_one_post() {
    serve(|req, ctx| async move {
        let w = world(&req, &ctx, "weekly@example.com").await;
        let mail = prepare(&ctx);
        let slack = MockServer::start().await;
        slack_on(&ctx, &w, &slack).await;
        mock_post(&slack, json!({"ok": true, "ts": "9.9"}), 1).await;
        scan(&ctx, &w, Utc::now()).await;
        let id = new_run(&ctx, w.org, Some(w.conn), JobKind::DeliverWeekly.as_str(), Utc::now()).await;
        // Killed after each chunk's checkpoint: after `email`, then after `slack`.
        let runs = harness::kill_after_each_checkpoint(|ks| {
            let ctx = ctx.clone();
            async move {
                let opts = RunChunkedOptions {
                    after_checkpoint: Some(ks),
                    ..Default::default()
                };
                actions(&ctx).unwrap().deliveries.deliver_weekly.run(id, opts).await
            }
        })
        .await
        .unwrap();
        assert_eq!(runs, 3);
        // A crash after both effects but before any checkpoint: the ledger stops repeats.
        sql(
            &ctx,
            r#"UPDATE runs SET status = 'queued', checkpoint = '{"chunks_done": [], "cursor": null, "stats": {}}' WHERE id = $1"#,
            vec![id.into()],
        )
        .await;
        let status = actions(&ctx).unwrap().deliveries.deliver_weekly.run(id, RunChunkedOptions::default())
            .await
            .unwrap();
        assert_eq!(status, RunStatus::Done);

        let sent = mail.sent();
        assert_eq!(sent.len(), 1, "owners are the default recipients");
        assert_eq!(sent[0].to, "weekly@example.com");
        assert_eq!(
            sent[0].idempotency_key.as_deref(),
            Some(format!("{id}:weekly:{}", w.owner).as_str())
        );
        assert!(sent[0].html.as_deref().unwrap().contains("<html"));
        assert!(!sent[0].text.contains("Unsubscribe"), "an owner is a member");
        let texts = posted(&slack).await;
        assert_eq!(texts.len(), 1);
        assert!(texts[0].contains("OpsAgent weekly report"), "{}", texts[0]);
        let st: Vec<_> = rows(&ctx, &w)
            .await
            .into_iter()
            .map(|d| (d.kind, d.channel, d.status))
            .collect();
        let want = |c: &str| ("weekly".to_owned(), c.to_owned(), "sent".to_owned());
        assert_eq!(st, [want("email"), want("slack")]);
    })
    .await;
}

#[tokio::test]
#[serial]
async fn organisation_summary_goes_only_to_owners() {
    serve(|req, ctx| async move {
        let w = world(&req, &ctx, "boss@example.com").await;
        let mail = prepare(&ctx);
        let u = user(&ctx, "member@example.com").await;
        let m = Pg::new(&ctx.db).add_member(w.org, u, Role::Member)
            .await
            .unwrap();
        recipient(&ctx, &w, "member@example.com", Some(m.id)).await;
        recipient(&ctx, &w, "optin@example.com", None).await;
        scan(&ctx, &w, Utc::now()).await;

        // One connection: its own weekly already says it all, so no summary.
        let (one, status) = weekly(&ctx, &w, None).await;
        assert_eq!(status, RunStatus::Done);
        assert!(mail.sent().is_empty(), "summary skipped for a single connection");
        assert_eq!(stats(&ctx, one).await["skipped"], "single_connection");

        sql(
            &ctx,
            "INSERT INTO connections (id, organisation_id, provider, external_account_id, status, display_name, \
             recipients) \
             VALUES ($1, $2, 'aws', $1::text, 'connected', 'second', '[]')",
            vec![Uuid::new_v4().into(), w.org.into()],
        )
        .await;
        let (_, status) = weekly(&ctx, &w, None).await;
        assert_eq!(status, RunStatus::Done);
        let sent = mail.sent();
        let to: Vec<_> = sent.iter().map(|m| m.to.as_str()).collect();
        assert_eq!(to, ["boss@example.com"]);
        assert!(
            sent[0].subject.contains("weekly summary"),
            "{}",
            sent[0].subject
        );
        assert!(
            sent[0].text.contains("OpsAgent weekly report"),
            "{}",
            sent[0].text
        );
    })
    .await;
}

#[tokio::test]
#[serial]
async fn non_member_mail_has_the_unsubscribe_link_and_members_do_not() {
    serve(|req, ctx| async move {
        let w = world(&req, &ctx, "lead@example.com").await;
        let mail = prepare(&ctx);
        let u = user(&ctx, "dev@example.com").await;
        let m = Pg::new(&ctx.db).add_member(w.org, u, Role::Member).await.unwrap();
        recipient(&ctx, &w, "dev@example.com", Some(m.id)).await;
        let outside = recipient(&ctx, &w, "client@example.com", None).await;
        recipient(&ctx, &w, "gone@example.com", None).await;
        sql(
            &ctx,
            "INSERT INTO email_suppressions (id, email_hash, reason) VALUES ($1, $2, 'unsubscribed')",
            vec![Uuid::new_v4().into(), email_hash("gone@example.com").into()],
        )
        .await;
        scan(&ctx, &w, Utc::now()).await;

        weekly(&ctx, &w, Some(w.conn)).await;
        let sent = mail.sent();
        let to: Vec<_> = sent.iter().map(|m| m.to.as_str()).collect();
        assert_eq!(to, ["dev@example.com", "client@example.com"]);
        let s = state(&ctx).unwrap().config.clone();
        let url = unsubscribe_url(&s.web_base_url, s.unsubscribe_key(), outside);
        assert!(sent[1].text.contains(&url), "{}", sent[1].text);
        assert!(sent[1].html.as_deref().unwrap().contains(&url));
        // The header rides along for the client's own unsubscribe button, and only for the
        // recipient who has one.
        assert_eq!(sent[1].list_unsubscribe.as_deref(), Some(url.as_str()));
        assert_eq!(sent[0].list_unsubscribe, None);
        assert!(!sent[0].text.contains("nsubscribe"), "{}", sent[0].text);
        assert!(!sent[0].html.as_deref().unwrap().contains("nsubscribe"));
        for out in [&sent[0].text, sent[0].html.as_ref().unwrap()] {
            assert!(out.contains("/o/"), "member: {out}");
            assert!(out.contains("/settings/human-review"), "member: {out}");
        }
        for out in [&sent[1].text, sent[1].html.as_ref().unwrap()] {
            assert!(!out.contains("/settings/human-review"), "non-member: {out}");
        }
        let st: Vec<_> = rows(&ctx, &w)
            .await
            .into_iter()
            .map(|d| (d.target, d.status))
            .collect();
        assert!(
            st.contains(&("gone@example.com".into(), "suppressed".into())),
            "{st:?}"
        );
    })
    .await;
}

/// Org A's footer unsubscribes the address (a global `unsubscribed` row); it is a member of
/// org B (`w`), so B's member weekly and owner summary still reach it.
#[tokio::test]
#[serial]
async fn member_mail_ignores_an_unsubscribe_from_another_organisation() {
    serve(|req, ctx| async move {
        let w = world(&req, &ctx, "lead@example.com").await;
        let mail = prepare(&ctx);
        let a = Uuid::new_v4();
        sql(
            &ctx,
            "INSERT INTO organisations (id, name, slug) VALUES ($1, 'A', $2)",
            vec![a.into(), format!("a-{}", a.simple()).into()],
        )
        .await;
        let in_a = Uuid::new_v4();
        sql(
            &ctx,
            "INSERT INTO recipients (id, organisation_id, email, status) \
             VALUES ($1, $2, 'dev@example.com', 'active')",
            vec![in_a.into(), a.into()],
        )
        .await;
        let s = state(&ctx).unwrap().config.clone();
        let token = unsubscribe_token(s.unsubscribe_key(), in_a);
        let unsubscribe = &actions(&ctx).unwrap().recipients.unsubscribe;
        unsubscribe.run(&token).await.unwrap();
        let u = user(&ctx, "dev@example.com").await;
        let m = Pg::new(&ctx.db)
            .add_member(w.org, u, Role::Member)
            .await
            .unwrap();
        recipient(&ctx, &w, "dev@example.com", Some(m.id)).await;
        scan(&ctx, &w, Utc::now()).await;

        weekly(&ctx, &w, Some(w.conn)).await;
        let to: Vec<_> = mail.sent().iter().map(|m| m.to.clone()).collect();
        assert_eq!(to, ["dev@example.com"]);
    })
    .await;
}

/// Only `unsubscribed` is waived for members: any other suppression still blocks them.
#[tokio::test]
#[serial]
async fn other_suppressions_still_block_a_member() {
    serve(|req, ctx| async move {
        let w = world(&req, &ctx, "lead@example.com").await;
        let mail = prepare(&ctx);
        let u = user(&ctx, "dev@example.com").await;
        let m = Pg::new(&ctx.db)
            .add_member(w.org, u, Role::Member)
            .await
            .unwrap();
        recipient(&ctx, &w, "dev@example.com", Some(m.id)).await;
        // shortcut: no bounce reason exists yet (CHECK allows unsubscribed/ignored/confirm_blocked),
        // so `ignored` stands in; add a bounce case when bounces are recorded.
        sql(
            &ctx,
            "INSERT INTO email_suppressions (id, organisation_id, email_hash, reason, expires_at) \
             VALUES ($1, $2, $3, 'ignored', now() + interval '1 day')",
            vec![
                Uuid::new_v4().into(),
                w.org.into(),
                email_hash("dev@example.com").into(),
            ],
        )
        .await;
        scan(&ctx, &w, Utc::now()).await;

        weekly(&ctx, &w, Some(w.conn)).await;
        assert!(mail.sent().is_empty());
        let st: Vec<_> = rows(&ctx, &w)
            .await
            .into_iter()
            .map(|d| (d.target, d.status))
            .collect();
        assert!(
            st.contains(&("dev@example.com".into(), "suppressed".into())),
            "{st:?}"
        );
    })
    .await;
}

/// Launch readiness K1: with human review switched off the weekly never offers one.
#[tokio::test]
#[serial]
async fn weekly_offers_no_human_review_while_it_is_switched_off() {
    serve_with(
        |c| c.human_review_enabled = false,
        |req, ctx| async move {
            let w = world(&req, &ctx, "lead@example.com").await;
            let mail = prepare(&ctx);
            scan(&ctx, &w, Utc::now()).await;
            weekly(&ctx, &w, Some(w.conn)).await;
            let sent = mail.sent();
            assert_eq!(sent.len(), 1, "{sent:?}");
            for out in [&sent[0].text, sent[0].html.as_ref().unwrap()] {
                assert!(out.contains("/o/"), "{out}");
                assert!(!out.contains("human review"), "{out}");
                assert!(!out.contains("/settings/human-review"), "{out}");
            }
        },
    )
    .await;
}

/// Stored spend feeds the weekly: this week against last, and the day check 01 flagged.
#[tokio::test]
#[serial]
async fn weekly_spend_comes_from_stored_cost_and_names_the_flagged_day() {
    serve(|req, ctx| async move {
        use chrono::{Duration, Utc};
        let w = world(&req, &ctx, "spend@example.com").await;
        let mail = prepare(&ctx);
        recipient(&ctx, &w, "spend@example.com", None).await;
        // A month-old first scan: the first week's mail reports baselines instead of spend.
        scan(&ctx, &w, Utc::now() - Duration::days(30)).await;

        let today = Utc::now().date_naive();
        let (this_day, last_day) = (today - Duration::days(1), today - Duration::days(8));
        for (day, usd) in [(this_day, 20.0), (last_day, 10.0)] {
            sql(
                &ctx,
                "INSERT INTO cost_daily (organisation_id, connection_id, day, service, amount_usd) \
                 VALUES ($1, $2, $3::date, 'Amazon Elastic Compute Cloud - Compute', $4)",
                vec![w.org.into(), w.conn.into(), day.to_string().into(), usd.into()],
            )
            .await;
        }
        sql(
            &ctx,
            "INSERT INTO findings (id, organisation_id, connection_id, check_id, resource_identity, \
             variant, severity, status, title) \
             VALUES ($1, $2, $3, '01', $4, 'cost_anomaly', 'medium', 'open', $5)",
            vec![
                Uuid::new_v4().into(),
                w.org.into(),
                w.conn.into(),
                format!("cost:{this_day}").into(),
                format!("Cost spike on {this_day}").into(),
            ],
        )
        .await;

        weekly(&ctx, &w, Some(w.conn)).await;
        let sent = mail.sent();
        let text = &sent[0].text;
        assert!(
            text.contains("Spend: $20.00 this week vs $10.00 last week (+$10.00)"),
            "{text}"
        );
        assert!(
            text.contains(&format!("Anomaly {this_day}: $20.00 vs baseline $10.00")),
            "{text}"
        );
        let html = sent[0].html.as_deref().unwrap();
        assert!(html.contains("$20.00 this week vs $10.00 last week"), "{html}");
    })
    .await;
}

/// The posture score is compared with the one a full scan recorded a week before the send.
#[tokio::test]
#[serial]
async fn weekly_posture_delta_compares_with_last_week() {
    serve(|req, ctx| async move {
        use chrono::{Duration, Utc};
        let w = world(&req, &ctx, "posture@example.com").await;
        let mail = prepare(&ctx);
        recipient(&ctx, &w, "posture@example.com", None).await;
        scan(&ctx, &w, Utc::now() - Duration::days(30)).await;
        // A full scan eight days ago recorded 90; nothing is open now, so the score is 100.
        sql(
            &ctx,
            "INSERT INTO runs (id, organisation_id, connection_id, job_type, scheduled_at, status, \
             finished_at, checkpoint) \
             VALUES ($1, $2, $3, 'full_scan', $4, 'done', $4, '{\"stats\": {\"score\": 90}}')",
            vec![
                Uuid::new_v4().into(),
                w.org.into(),
                w.conn.into(),
                (Utc::now() - Duration::days(8)).into(),
            ],
        )
        .await;

        weekly(&ctx, &w, Some(w.conn)).await;
        let sent = mail.sent();
        assert!(
            sent[0].text.contains("Posture score: 100 (+10)"),
            "{}",
            sent[0].text
        );
        assert!(
            sent[0].html.as_deref().unwrap().contains("100 (+10)"),
            "{}",
            sent[0].html.as_deref().unwrap()
        );
    })
    .await;
}

/// The weekly names the last successful restore test the newest full scan recorded.
#[tokio::test]
#[serial]
async fn weekly_names_the_restore_test_the_scan_recorded() {
    serve(|req, ctx| async move {
        use chrono::{Duration, Utc};
        let w = world(&req, &ctx, "restore@example.com").await;
        let mail = prepare(&ctx);
        recipient(&ctx, &w, "restore@example.com", None).await;
        scan(&ctx, &w, Utc::now() - Duration::days(30)).await;
        sql(
            &ctx,
            "INSERT INTO runs (id, organisation_id, connection_id, job_type, scheduled_at, status, \
             finished_at, checkpoint) \
             VALUES ($1, $2, $3, 'full_scan', $4, 'done', $4, \
             '{\"stats\": {\"restore_test_on\": \"2026-12-02\"}}')",
            vec![
                Uuid::new_v4().into(),
                w.org.into(),
                w.conn.into(),
                (Utc::now() - Duration::days(1)).into(),
            ],
        )
        .await;

        weekly(&ctx, &w, Some(w.conn)).await;
        let sent = mail.sent();
        assert!(
            sent[0]
                .text
                .contains("last successful restore test 2026-12-02"),
            "{}",
            sent[0].text
        );
        assert!(
            sent[0]
                .html
                .as_deref()
                .unwrap()
                .contains("last successful restore test 2026-12-02"),
            "{}",
            sent[0].html.as_deref().unwrap()
        );
    })
    .await;
}
