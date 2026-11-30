//! Billing API and the Stripe webhook (Plan 6 Task 2).
use axum_test::{TestResponse, TestServer};
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use opsagent_brain::adapters::db::Pg;
use opsagent_core::billing::{BillingRepo, BillingStatus as B, SubscriptionState, Tier};
use sea_orm::{ConnectionTrait, Statement};
use serde_json::{json, Value};
use serial_test::serial;
use sha2::Sha256;
use uuid::Uuid;
use wiremock::{
    matchers::{body_string_contains, method, path},
    Mock, MockServer, ResponseTemplate,
};

use super::support::*;

const SECRET: &str = "whsec_test";

/// Stripe configured, pointed at `api`.
pub fn stripe_on(api: String) -> impl FnOnce(&mut opsagent_brain::config::Config) {
    move |c| {
        c.stripe_secret_key = "sk_test_x".into();
        c.stripe_webhook_secret = SECRET.into();
        c.stripe_price_starter = "price_starter".into();
        c.stripe_price_team = "price_team".into();
        c.stripe_price_scale = "price_scale".into();
        c.stripe_api_base = api;
    }
}

pub fn at(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap()
}

fn sign(body: &str, t: i64) -> String {
    let mut m = Hmac::<Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
    m.update(format!("{t}.{body}").as_bytes());
    let hex: String = m
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("t={t},v1={hex}")
}

async fn post_raw(req: &TestServer, body: &str, sig: &str) -> TestResponse {
    req.post("/v1/webhooks/stripe")
        .add_header("Stripe-Signature", sig)
        .add_header("Content-Type", "application/json")
        .bytes(body.to_owned().into())
        .await
}

/// Posts `event` signed now and returns whatever Stripe would see.
pub async fn deliver_any(req: &TestServer, event: &Value) -> TestResponse {
    let body = event.to_string();
    post_raw(req, &body, &sign(&body, Utc::now().timestamp())).await
}

/// Posts `event` signed now and asserts Stripe gets a 200 (anything else is retried).
pub async fn deliver(req: &TestServer, event: &Value) -> TestResponse {
    let res = deliver_any(req, event).await;
    assert_eq!(res.status_code(), 200, "{}: {}", event["id"], res.text());
    res
}

pub fn event(id: &str, kind: &str, created: i64, object: Value) -> Value {
    json!({ "id": id, "object": "event", "type": kind, "created": at(created).timestamp(),
        "data": { "object": object } })
}

/// A subscription event; the period sits on the item (Stripe-Version 2025-09-30.clover).
fn sub_event(id: &str, kind: &str, created: i64, status: &str, qty: i32, period_end: i64) -> Value {
    let item = json!({ "id": "si_1", "quantity": qty, "price": { "id": "price_team" },
        "current_period_start": at(0).timestamp(), "current_period_end": at(period_end).timestamp() });
    let object = json!({ "id": "sub_1", "object": "subscription", "customer": "cus_1",
        "status": status, "trial_end": at(14 * 86_400).timestamp(), "items": { "data": [item] } });
    event(id, kind, created, object)
}

fn invoice_event(id: &str, kind: &str, created: i64) -> Value {
    event(
        id,
        kind,
        created,
        json!({ "id": "in_1", "object": "invoice", "customer": "cus_1",
            "total_excluding_tax": created * 100,
            "parent": { "subscription_details": { "subscription": "sub_1" } } }),
    )
}

/// Signs in an owner and creates an org whose Stripe customer is `cus_1`; (csrf, slug, id).
pub async fn org_with_customer(req: &TestServer, ctx: &TestApp) -> (String, String, Uuid) {
    let mail = prepare(ctx);
    let t = sign_in(req, &mail, "owner@example.com").await;
    let org = create_org(req, &t, "Acme").await;
    let id: Uuid = org["id"].as_str().unwrap().parse().unwrap();
    Pg::new(&ctx.db).set_customer(id, "cus_1").await.unwrap();
    (t, slug(&org), id)
}

async fn status_of(ctx: &TestApp, org: Uuid) -> B {
    Pg::new(&ctx.db).billing(org).await.unwrap().status
}

async fn get_billing(req: &TestServer, org: &str) -> Value {
    let res = req.get(&format!("/v1/orgs/{org}/billing")).await;
    assert_eq!(res.status_code(), 200, "{}", res.text());
    res.json()
}

async fn checkout(req: &TestServer, csrf: &str, org: &str, body: Value) -> TestResponse {
    req.post(&format!("/v1/orgs/{org}/billing/checkout"))
        .add_header("X-CSRF-Token", csrf)
        .json(&body)
        .await
}

async fn portal(req: &TestServer, csrf: &str, org: &str) -> TestResponse {
    req.post(&format!("/v1/orgs/{org}/billing/portal"))
        .add_header("X-CSRF-Token", csrf)
        .await
}

#[tokio::test]
#[serial]
async fn checkout_owner_only_and_returns_url() {
    let api = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/customers"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "cus_new" })))
        .expect(1)
        .mount(&api)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/checkout/sessions"))
        .and(body_string_contains("customer=cus_new"))
        .and(body_string_contains("price%5D=price_team"))
        .and(body_string_contains("trial_period_days%5D=14"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "url": "https://checkout.test/s" })),
        )
        .expect(2)
        .mount(&api)
        .await;
    serve_with(stripe_on(api.uri()), |mut req, ctx| async move {
        let mail = prepare(&ctx);
        let t = sign_in(&req, &mail, "owner@example.com").await;
        let org = slug(&create_org(&req, &t, "Acme").await);
        let b = get_billing(&req, &org).await;
        assert_eq!(b["status"], "none");
        assert_eq!(b["enforced"], false);
        let res = checkout(&req, &t, &org, json!({})).await;
        assert_eq!(res.status_code(), 200, "{}", res.text());
        assert_eq!(res.json::<Value>()["url"], "https://checkout.test/s");
        // The customer is created once, on first use, and reused after.
        let res = checkout(&req, &t, &org, json!({ "tier": "team" })).await;
        assert_eq!(res.status_code(), 200, "{}", res.text());
        // Both clicks carry one idempotency key, so Stripe hands back the same session.
        let seen = api.received_requests().await.unwrap();
        let keys: Vec<_> = seen
            .iter()
            .filter(|r| r.url.path() == "/v1/checkout/sessions")
            .map(|r| r.headers.get("idempotency-key").unwrap().clone())
            .collect();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0], keys[1]);
        // Stripe returns the buyer to the organisation's own billing page.
        let body = String::from_utf8_lossy(&seen.last().unwrap().body).into_owned();
        let back = format!("%2Fo%2F{org}%2Fsettings%2Fbilling%3Fstatus%3Dsuccess");
        assert!(body.contains(&back), "{body}");
        let bad = checkout(&req, &t, &org, json!({ "tier": "gold" })).await;
        assert_eq!(bad.status_code(), 422, "{}", bad.text());

        let tm = as_member(&mut req, &ctx, &mail, &org, "member@example.com").await;
        assert_eq!(get_billing(&req, &org).await["status"], "none");
        assert_eq!(
            checkout(&req, &tm, &org, json!({})).await.status_code(),
            403
        );
        assert_eq!(portal(&req, &tm, &org).await.status_code(), 403);
    })
    .await;
}

#[tokio::test]
#[serial]
async fn one_trial_per_creator_even_after_deleting_the_organisation() {
    let api = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/customers"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "cus_second" })))
        .mount(&api)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/checkout/sessions"))
        .and(body_string_contains("trial_period_days"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "url": "https://checkout.test/t" })),
        )
        .expect(1)
        .mount(&api)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/checkout/sessions"))
        .and(|r: &wiremock::Request| !String::from_utf8_lossy(&r.body).contains("trial"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "url": "https://checkout.test/n" })),
        )
        .expect(1)
        .mount(&api)
        .await;
    serve_with(stripe_on(api.uri()), |req, ctx| async move {
        // The organisation's own customer id does not cost it the trial.
        let (t, first, first_id) = org_with_customer(&req, &ctx).await;
        assert_eq!(get_billing(&req, &first).await["trial_available"], true);
        let res = checkout(&req, &t, &first, json!({})).await;
        assert_eq!(res.status_code(), 200, "{}", res.text());
        assert_eq!(res.json::<Value>()["url"], "https://checkout.test/t");

        // The trial really started, and ended; deleting the organisation does not refund it.
        let trial = SubscriptionState {
            subscription_id: "sub_t".into(),
            status: B::TrialEnded,
            tier: Some(Tier::Team),
            quantity: 1,
            trial_ends_at: Some(at(10)),
            current_period_start: Some(at(0)),
            current_period_end: Some(at(10)),
            cancel_at_period_end: false,
        };
        let pg = Pg::new(&ctx.db);
        assert!(pg
            .apply_subscription(first_id, &trial, at(20))
            .await
            .unwrap());
        assert_eq!(delete_org(&req, &t, &first).await.status_code(), 204);
        let second = slug(&create_org(&req, &t, "Second").await);
        assert_eq!(get_billing(&req, &second).await["trial_available"], false);
        let res = checkout(&req, &t, &second, json!({})).await;
        assert_eq!(res.status_code(), 200, "{}", res.text());
        assert_eq!(res.json::<Value>()["url"], "https://checkout.test/n");
    })
    .await;
}

#[tokio::test]
#[serial]
async fn abandoned_checkout_on_one_org_leaves_the_trial_on_another() {
    let api = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/customers"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "cus_b" })))
        .mount(&api)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/checkout/sessions"))
        .and(body_string_contains("trial_period_days"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "url": "https://checkout.test/t" })),
        )
        .expect(2)
        .mount(&api)
        .await;
    serve_with(stripe_on(api.uri()), |req, ctx| async move {
        let (t, a, _) = org_with_customer(&req, &ctx).await;
        let res = checkout(&req, &t, &a, json!({})).await;
        assert_eq!(res.status_code(), 200, "{}", res.text());
        // Never completed: organisation B still has the trial, and A keeps it too.
        let b = slug(&create_org(&req, &t, "Beta").await);
        assert_eq!(get_billing(&req, &b).await["trial_available"], true);
        let res = checkout(&req, &t, &b, json!({})).await;
        assert_eq!(res.status_code(), 200, "{}", res.text());
        assert_eq!(get_billing(&req, &a).await["trial_available"], true);
    })
    .await;
}

#[tokio::test]
#[serial]
async fn checkout_after_cancel_buys_the_tier_without_trial() {
    let api = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/checkout/sessions"))
        .and(body_string_contains("price%5D=price_starter"))
        .and(|r: &wiremock::Request| !String::from_utf8_lossy(&r.body).contains("trial"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "url": "https://checkout.test/s" })),
        )
        .expect(1)
        .mount(&api)
        .await;
    serve_with(stripe_on(api.uri()), |req, ctx| async move {
        let (t, org, _) = org_with_customer(&req, &ctx).await;
        deliver(
            &req,
            &sub_event(
                "evt_1",
                "customer.subscription.created",
                10,
                "active",
                1,
                30,
            ),
        )
        .await;
        // Subscribed: the Portal, not a second Checkout.
        let dup = checkout(&req, &t, &org, json!({ "tier": "starter" })).await;
        assert_eq!(dup.status_code(), 409, "{}", dup.text());
        deliver(
            &req,
            &sub_event(
                "evt_2",
                "customer.subscription.deleted",
                20,
                "canceled",
                1,
                30,
            ),
        )
        .await;
        assert_eq!(get_billing(&req, &org).await["status"], "canceled");
        let res = checkout(&req, &t, &org, json!({ "tier": "starter" })).await;
        assert_eq!(res.status_code(), 200, "{}", res.text());
    })
    .await;
}

#[tokio::test]
#[serial]
async fn portal_requires_customer() {
    let api = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/billing_portal/sessions"))
        .and(body_string_contains("customer=cus_1"))
        .and(body_string_contains("settings%2Fbilling"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "url": "https://portal.test/p" })),
        )
        .expect(1)
        .mount(&api)
        .await;
    serve_with(stripe_on(api.uri()), |req, ctx| async move {
        let mail = prepare(&ctx);
        let t = sign_in(&req, &mail, "owner@example.com").await;
        let org = create_org(&req, &t, "Acme").await;
        let res = portal(&req, &t, &slug(&org)).await;
        assert_eq!(res.status_code(), 409, "{}", res.text());
        assert_eq!(res.json::<Value>()["code"], "no_customer");
        let id: Uuid = org["id"].as_str().unwrap().parse().unwrap();
        Pg::new(&ctx.db).set_customer(id, "cus_1").await.unwrap();
        let res = portal(&req, &t, &slug(&org)).await;
        assert_eq!(res.status_code(), 200, "{}", res.text());
        assert_eq!(res.json::<Value>()["url"], "https://portal.test/p");
    })
    .await;
}

#[tokio::test]
#[serial]
async fn webhook_bad_signature_400_no_write() {
    serve_with(
        stripe_on("http://127.0.0.1:9".into()),
        |req, ctx| async move {
            let (_, _, org) = org_with_customer(&req, &ctx).await;
            let body = sub_event(
                "evt_1",
                "customer.subscription.created",
                10,
                "active",
                1,
                30,
            )
            .to_string();
            let now = Utc::now().timestamp();
            let tampered = body.replace("active", "trialing");
            for (b, sig) in [
                (tampered.as_str(), sign(&body, now)),
                (body.as_str(), sign(&body, now - 301)),
                (body.as_str(), "v1=00".to_owned()),
            ] {
                let res = post_raw(&req, b, &sig).await;
                assert_eq!(res.status_code(), 400, "{}", res.text());
            }
            let missing = req
                .post("/v1/webhooks/stripe")
                .bytes(body.clone().into())
                .await;
            assert_eq!(missing.status_code(), 400);
            let sql = Statement::from_string(
                ctx.db.get_database_backend(),
                "SELECT count(*)::int8 AS n FROM stripe_events",
            );
            let row = ctx.db.query_one_raw(sql).await.unwrap().unwrap();
            assert_eq!(row.try_get::<i64>("", "n").unwrap(), 0);
            assert_eq!(status_of(&ctx, org).await, B::None);
        },
    )
    .await;
}

#[tokio::test]
#[serial]
async fn webhook_duplicate_event_noop() {
    serve_with(
        stripe_on("http://127.0.0.1:9".into()),
        |req, ctx| async move {
            let (_, org_slug, org) = org_with_customer(&req, &ctx).await;
            let first = sub_event(
                "evt_1",
                "customer.subscription.created",
                10,
                "active",
                2,
                30,
            );
            assert_eq!(deliver(&req, &first).await.status_code(), 200);
            // The same event id again, whatever it says, changes nothing.
            let again = sub_event(
                "evt_1",
                "customer.subscription.created",
                20,
                "canceled",
                1,
                30,
            );
            assert_eq!(deliver(&req, &again).await.status_code(), 200);
            let b = get_billing(&req, &org_slug).await;
            assert_eq!(
                (b["status"].as_str(), b["quantity"].as_i64()),
                (Some("active"), Some(2))
            );
            assert_eq!(b["tier"], "team");
            assert_eq!(b["limits"]["members"], 5);
            assert_eq!(b["over_limit"], false);
            assert_eq!(status_of(&ctx, org).await, B::Active);
            // Unknown customers and unhandled types are acknowledged and ignored.
            let mut stranger = sub_event(
                "evt_2",
                "customer.subscription.updated",
                30,
                "canceled",
                1,
                30,
            );
            stranger["data"]["object"]["customer"] = "cus_unknown".into();
            assert_eq!(deliver(&req, &stranger).await.status_code(), 200);
            let other = event("evt_3", "charge.refunded", 40, json!({ "id": "ch_1" }));
            assert_eq!(deliver(&req, &other).await.status_code(), 200);
            assert_eq!(status_of(&ctx, org).await, B::Active);
        },
    )
    .await;
}

#[tokio::test]
#[serial]
async fn subscription_updated_out_of_order_ignored() {
    serve_with(
        stripe_on("http://127.0.0.1:9".into()),
        |req, ctx| async move {
            let (_, org_slug, _) = org_with_customer(&req, &ctx).await;
            let kind = "customer.subscription.updated";
            deliver(&req, &sub_event("evt_new", kind, 200, "active", 3, 60)).await;
            let res = deliver(&req, &sub_event("evt_old", kind, 100, "trialing", 1, 30)).await;
            assert_eq!(res.status_code(), 200);
            // Same second: the one with the earlier period end is the older.
            deliver(&req, &sub_event("evt_tie", kind, 200, "trialing", 1, 30)).await;
            let b = get_billing(&req, &org_slug).await;
            assert_eq!(
                (b["status"].as_str(), b["quantity"].as_i64()),
                (Some("active"), Some(3))
            );
            assert_eq!(b["current_period_end"], json!(at(60)));
        },
    )
    .await;
}

#[tokio::test]
#[serial]
async fn a_trial_starting_mails_the_owners_once() {
    serve_with(
        stripe_on("http://127.0.0.1:9".into()),
        |req, ctx| async move {
            let (_, _, org) = org_with_customer(&req, &ctx).await;
            let mail = prepare(&ctx);
            // Created just now, as Stripe sends it: the notice run is due at once.
            let trialing = |id: &str, secs_ago: i64| {
                let mut e = sub_event(id, "customer.subscription.updated", 0, "trialing", 1, 30);
                e["created"] = (Utc::now().timestamp() - secs_ago).into();
                e
            };
            // The webhook answers 200; the run it queued sends the mail.
            deliver(&req, &trialing("evt_1", 10)).await;
            assert_eq!(status_of(&ctx, org).await, B::Trialing);
            ctx.drain_jobs().await;
            // A later event of the same trial, and Stripe's redelivery, mail nobody again.
            deliver(&req, &trialing("evt_2", 5)).await;
            deliver(&req, &trialing("evt_1", 10)).await;
            ctx.drain_jobs().await;
            let m = mail.sent();
            assert_eq!(m.len(), 1);
            assert_eq!(
                (m[0].to.as_str(), m[0].subject.as_str()),
                ("owner@example.com", "Your OpsAgent trial has started")
            );
            let until = at(14 * 86_400).format("%-d %B %Y");
            let text = &m[0].text;
            assert!(
                text.starts_with(&format!("Your free trial runs until {until}."))
                    && text.contains("US$299 a month per connected cloud account, plus tax")
                    && text.contains("The trial covers one cloud account.")
                    && text.ends_with("/settings/billing"),
                "{text}"
            );
        },
    )
    .await;
}

#[tokio::test]
#[serial]
async fn deleted_while_trialing_is_trial_ended() {
    serve_with(
        stripe_on("http://127.0.0.1:9".into()),
        |req, ctx| async move {
            let (_, _, org) = org_with_customer(&req, &ctx).await;
            deliver(
                &req,
                &sub_event(
                    "evt_1",
                    "customer.subscription.created",
                    10,
                    "trialing",
                    1,
                    30,
                ),
            )
            .await;
            assert_eq!(status_of(&ctx, org).await, B::Trialing);
            deliver(
                &req,
                &sub_event(
                    "evt_2",
                    "customer.subscription.deleted",
                    20,
                    "canceled",
                    1,
                    30,
                ),
            )
            .await;
            assert_eq!(status_of(&ctx, org).await, B::TrialEnded);
            // A paying subscription deleted is canceled.
            deliver(
                &req,
                &sub_event(
                    "evt_3",
                    "customer.subscription.created",
                    30,
                    "active",
                    1,
                    30,
                ),
            )
            .await;
            deliver(
                &req,
                &sub_event(
                    "evt_4",
                    "customer.subscription.deleted",
                    40,
                    "canceled",
                    1,
                    30,
                ),
            )
            .await;
            assert_eq!(status_of(&ctx, org).await, B::Canceled);
        },
    )
    .await;
}

#[tokio::test]
#[serial]
async fn payment_failed_sets_past_due_since() {
    serve_with(
        stripe_on("http://127.0.0.1:9".into()),
        |req, ctx| async move {
            let (_, _, org) = org_with_customer(&req, &ctx).await;
            deliver(
                &req,
                &sub_event(
                    "evt_1",
                    "customer.subscription.created",
                    10,
                    "active",
                    1,
                    30,
                ),
            )
            .await;
            deliver(&req, &invoice_event("evt_2", "invoice.payment_failed", 20)).await;
            deliver(&req, &invoice_event("evt_3", "invoice.payment_failed", 25)).await;
            let b = Pg::new(&ctx.db).billing(org).await.unwrap();
            assert_eq!((b.status, b.past_due_since), (B::PastDue, Some(at(20))));
        },
    )
    .await;
}

#[tokio::test]
#[serial]
async fn payment_succeeded_clears_past_due_and_paused() {
    serve_with(
        stripe_on("http://127.0.0.1:9".into()),
        |req, ctx| async move {
            let (_, _, org) = org_with_customer(&req, &ctx).await;
            // A trial's $0 invoice does not end the trial.
            deliver(
                &req,
                &sub_event(
                    "evt_0",
                    "customer.subscription.created",
                    5,
                    "trialing",
                    1,
                    30,
                ),
            )
            .await;
            deliver(
                &req,
                &invoice_event("evt_1", "invoice.payment_succeeded", 6),
            )
            .await;
            assert_eq!(status_of(&ctx, org).await, B::Trialing);
            deliver(
                &req,
                &sub_event(
                    "evt_2",
                    "customer.subscription.updated",
                    10,
                    "past_due",
                    1,
                    30,
                ),
            )
            .await;
            deliver(
                &req,
                &invoice_event("evt_3", "invoice.payment_succeeded", 20),
            )
            .await;
            let b = Pg::new(&ctx.db).billing(org).await.unwrap();
            assert_eq!((b.status, b.past_due_since), (B::Active, None));
            // billing_sync's paused, cleared the same way.
            let paused = SubscriptionState {
                subscription_id: "sub_1".into(),
                status: B::Paused,
                tier: Some(Tier::Team),
                quantity: 1,
                trial_ends_at: None,
                current_period_start: Some(at(0)),
                current_period_end: Some(at(30)),
                cancel_at_period_end: false,
            };
            Pg::new(&ctx.db)
                .apply_subscription(org, &paused, at(30))
                .await
                .unwrap();
            deliver(
                &req,
                &invoice_event("evt_4", "invoice.payment_succeeded", 40),
            )
            .await;
            let b = Pg::new(&ctx.db).billing(org).await.unwrap();
            assert_eq!((b.status, b.past_due_since), (B::Active, None));
            // The newest paid invoice's total is the MRR; a failed one changes nothing.
            deliver(&req, &invoice_event("evt_5", "invoice.payment_failed", 50)).await;
            let sql = "SELECT invoice_cents FROM organisations WHERE id = $1";
            let st =
                Statement::from_sql_and_values(ctx.db.get_database_backend(), sql, [org.into()]);
            let row = ctx.db.query_one_raw(st).await.unwrap().unwrap();
            assert_eq!(
                row.try_get::<Option<i64>>("", "invoice_cents").unwrap(),
                Some(4000)
            );
        },
    )
    .await;
}

#[tokio::test]
#[serial]
async fn billing_503_when_unconfigured() {
    serve(|req, ctx| async move {
        let mail = prepare(&ctx);
        let t = sign_in(&req, &mail, "owner@example.com").await;
        let org = slug(&create_org(&req, &t, "Acme").await);
        let res = req.get(&format!("/v1/orgs/{org}/billing")).await;
        assert_eq!(res.status_code(), 503);
        assert_eq!(res.json::<Value>()["code"], "billing_unavailable");
        assert_eq!(checkout(&req, &t, &org, json!({})).await.status_code(), 503);
        assert_eq!(portal(&req, &t, &org).await.status_code(), 503);
        let body = invoice_event("evt_1", "invoice.payment_failed", 1).to_string();
        let res = post_raw(&req, &body, &sign(&body, Utc::now().timestamp())).await;
        assert_eq!(res.status_code(), 503);
    })
    .await;
}

#[tokio::test]
#[serial]
async fn invoice_failure_before_renewal_keeps_the_new_period() {
    serve_with(
        stripe_on("http://127.0.0.1:9".into()),
        |req, ctx| async move {
            let (_, org_slug, org) = org_with_customer(&req, &ctx).await;
            deliver(
                &req,
                &sub_event(
                    "evt_1",
                    "customer.subscription.created",
                    10,
                    "active",
                    1,
                    30,
                ),
            )
            .await;
            // The renewal invoice fails (T+1) and Stripe delivers that before the renewal (T).
            deliver(&req, &invoice_event("evt_3", "invoice.payment_failed", 101)).await;
            deliver(
                &req,
                &sub_event(
                    "evt_2",
                    "customer.subscription.updated",
                    100,
                    "active",
                    1,
                    60,
                ),
            )
            .await;
            let b = Pg::new(&ctx.db).billing(org).await.unwrap();
            assert_eq!((b.status, b.past_due_since), (B::PastDue, Some(at(101))));
            let page = get_billing(&req, &org_slug).await;
            assert_eq!(page["current_period_end"], json!(at(60)));
        },
    )
    .await;
}

#[tokio::test]
#[serial]
async fn checkout_completed_mismatch_is_ignored() {
    serve_with(
        stripe_on("http://127.0.0.1:9".into()),
        |req, ctx| async move {
            let (t, _, org) = org_with_customer(&req, &ctx).await;
            let other = create_org(&req, &t, "Other").await;
            let other: Uuid = other["id"].as_str().unwrap().parse().unwrap();
            let session = |id: &str, org: String, customer: &str| {
                event(
                    id,
                    "checkout.session.completed",
                    10,
                    json!({ "id": "cs_1",
                "object": "checkout.session", "client_reference_id": org, "customer": customer }),
                )
            };
            // Another organisation's customer, a customer that differs from the stored one, and an
            // organisation that does not exist: acknowledged, nothing written.
            deliver(&req, &session("evt_1", other.to_string(), "cus_1")).await;
            deliver(&req, &session("evt_2", org.to_string(), "cus_other")).await;
            deliver(&req, &session("evt_3", Uuid::new_v4().to_string(), "cus_9")).await;
            let repo = Pg::new(&ctx.db);
            assert_eq!(repo.billing(other).await.unwrap().customer_id, None);
            assert_eq!(
                repo.billing(org).await.unwrap().customer_id.as_deref(),
                Some("cus_1")
            );
            // A matching session fills a missing customer.
            deliver(&req, &session("evt_4", other.to_string(), "cus_2")).await;
            assert_eq!(
                repo.billing(other).await.unwrap().customer_id.as_deref(),
                Some("cus_2")
            );
        },
    )
    .await;
}

/// Signs in an owner of an org with an active subscription `sub_1`; (csrf, slug, id).
async fn subscribed_org(req: &TestServer, ctx: &TestApp, status: B) -> (String, String, Uuid) {
    let (t, slug, id) = org_with_customer(req, ctx).await;
    let s = SubscriptionState {
        subscription_id: "sub_1".into(),
        status,
        tier: Some(Tier::Team),
        quantity: 1,
        trial_ends_at: None,
        current_period_start: Some(at(0)),
        current_period_end: Some(at(30 * 86_400)),
        cancel_at_period_end: false,
    };
    let repo = Pg::new(&ctx.db);
    assert!(repo.apply_subscription(id, &s, at(10)).await.unwrap());
    (t, slug, id)
}

async fn delete_org(req: &TestServer, csrf: &str, slug: &str) -> TestResponse {
    req.delete(&format!("/v1/orgs/{slug}"))
        .add_header("X-CSRF-Token", csrf)
        .await
}

async fn is_deleted(ctx: &TestApp, org: Uuid) -> bool {
    use opsagent_core::org::OrganisationsRepo;
    Pg::new(&ctx.db).is_deleted(org).await.unwrap()
}

/// `DELETE /v1/subscriptions/sub_1` answers `status`, `n` times.
async fn cancel_mock(api: &MockServer, status: u16, n: u64) {
    Mock::given(method("DELETE"))
        .and(path("/v1/subscriptions/sub_1"))
        .and(wiremock::matchers::header_exists("Idempotency-Key"))
        .respond_with(ResponseTemplate::new(status).set_body_json(json!({ "id": "sub_1" })))
        .expect(n)
        .mount(api)
        .await;
}

#[tokio::test]
#[serial]
async fn delete_org_cancels_subscription_first() {
    let api = MockServer::start().await;
    cancel_mock(&api, 200, 1).await;
    serve_with(stripe_on(api.uri()), |req, ctx| async move {
        let (t, slug, id) = subscribed_org(&req, &ctx, B::Trialing).await;
        let res = delete_org(&req, &t, &slug).await;
        assert_eq!(res.status_code(), 204, "{}", res.text());
        assert!(is_deleted(&ctx, id).await);
    })
    .await;
    api.verify().await;

    // Nothing to cancel: an ended subscription, or none at all.
    let api = MockServer::start().await;
    cancel_mock(&api, 200, 0).await;
    serve_with(stripe_on(api.uri()), |mut req, ctx| async move {
        let (t, ended, id) = subscribed_org(&req, &ctx, B::Canceled).await;
        assert_eq!(delete_org(&req, &t, &ended).await.status_code(), 204);
        assert!(is_deleted(&ctx, id).await);
        req.clear_cookies();
        let mail = prepare(&ctx);
        let t = sign_in(&req, &mail, "plain@example.com").await;
        let org = create_org(&req, &t, "Plain").await;
        assert_eq!(delete_org(&req, &t, &slug(&org)).await.status_code(), 204);
    })
    .await;
    api.verify().await;
}

#[tokio::test]
#[serial]
async fn delete_org_tolerates_stripe_404() {
    let api = MockServer::start().await;
    cancel_mock(&api, 404, 1).await;
    serve_with(stripe_on(api.uri()), |req, ctx| async move {
        let (t, slug, id) = subscribed_org(&req, &ctx, B::Active).await;
        let res = delete_org(&req, &t, &slug).await;
        assert_eq!(res.status_code(), 204, "{}", res.text());
        assert!(is_deleted(&ctx, id).await);
    })
    .await;
    api.verify().await;
}

#[tokio::test]
#[serial]
async fn delete_org_fails_502_when_stripe_down() {
    let api = MockServer::start().await;
    cancel_mock(&api, 500, 1).await;
    serve_with(stripe_on(api.uri()), |req, ctx| async move {
        let (t, slug, id) = subscribed_org(&req, &ctx, B::Active).await;
        let res = delete_org(&req, &t, &slug).await;
        assert_eq!(res.status_code(), 502, "{}", res.text());
        assert_eq!(res.json::<Value>()["code"], "billing_unavailable");
        assert!(!is_deleted(&ctx, id).await);
    })
    .await;
    api.verify().await;
}

#[tokio::test]
#[serial]
async fn invoice_for_another_subscription_ignored_and_cancel_beats_newer_payment() {
    serve_with(
        stripe_on("http://127.0.0.1:9".into()),
        |req, ctx| async move {
            let (_, _, org) = org_with_customer(&req, &ctx).await;
            let created = sub_event(
                "evt_1",
                "customer.subscription.created",
                10,
                "active",
                1,
                30,
            );
            deliver(&req, &created).await;
            let mut other = invoice_event("evt_2", "invoice.payment_failed", 20);
            other["data"]["object"]["parent"]["subscription_details"]["subscription"] =
                "sub_other".into();
            deliver(&req, &other).await;
            assert_eq!(status_of(&ctx, org).await, B::Active);
            deliver(&req, &invoice_event("evt_3", "invoice.payment_failed", 30)).await;
            assert_eq!(status_of(&ctx, org).await, B::PastDue);
            // Created before the failed payment, delivered after it: the cancel still wins.
            let deleted = sub_event(
                "evt_4",
                "customer.subscription.deleted",
                25,
                "canceled",
                1,
                30,
            );
            deliver(&req, &deleted).await;
            assert_eq!(status_of(&ctx, org).await, B::Canceled);
        },
    )
    .await;
}

#[tokio::test]
#[serial]
async fn second_live_subscription_is_cancelled_and_the_stored_one_kept() {
    let api = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/v1/subscriptions/sub_2"))
        .and(wiremock::matchers::header(
            "Idempotency-Key",
            "billing:cancel:sub_2",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "sub_2" })))
        .expect(1)
        .mount(&api)
        .await;
    serve_with(stripe_on(api.uri()), |req, ctx| async move {
        let (_, _, org) = org_with_customer(&req, &ctx).await;
        let first = sub_event(
            "evt_1",
            "customer.subscription.created",
            10,
            "active",
            1,
            30,
        );
        deliver(&req, &first).await;
        let second = |id: &str, kind: &str, created: i64, status: &str| {
            let mut ev = sub_event(id, kind, created, status, 1, 30);
            ev["data"]["object"]["id"] = "sub_2".into();
            ev
        };
        deliver(
            &req,
            &second("evt_2", "customer.subscription.created", 20, "active"),
        )
        .await;
        // Its own deletion afterwards is not applied either.
        deliver(
            &req,
            &second("evt_3", "customer.subscription.deleted", 30, "canceled"),
        )
        .await;
        let b = Pg::new(&ctx.db).billing(org).await.unwrap();
        let sub = b.subscription.unwrap().subscription_id;
        assert_eq!((sub.as_str(), b.status), ("sub_1", B::Active));
    })
    .await;
    api.verify().await;
}

/// Stores subscription `sub_1` on `tier` with `status`, as an event created at `at(created)`.
async fn subscribed(ctx: &TestApp, org: Uuid, status: B, tier: Tier, created: i64) {
    let s = SubscriptionState {
        subscription_id: "sub_1".into(),
        status,
        tier: Some(tier),
        quantity: 1,
        trial_ends_at: (status == B::Trialing).then(|| at(14 * 86_400)),
        current_period_start: Some(at(0)),
        current_period_end: Some(at(30 * 86_400)),
        cancel_at_period_end: false,
    };
    let repo = Pg::new(&ctx.db);
    assert!(repo.apply_subscription(org, &s, at(created)).await.unwrap());
}

/// Stripe's `sub_1` item `si_1`, and `n` price swaps to `price`, prorated now.
async fn expect_price_swap(api: &MockServer, price: &str, n: u64) {
    let sub = json!({ "id": "sub_1", "items": { "data": [{ "id": "si_1" }] } });
    Mock::given(method("GET"))
        .and(path("/v1/subscriptions/sub_1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sub))
        .mount(api)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/subscriptions/sub_1"))
        .and(body_string_contains("items%5B0%5D%5Bid%5D=si_1"))
        .and(body_string_contains(format!(
            "items%5B0%5D%5Bprice%5D={price}"
        )))
        .and(body_string_contains("proration_behavior=create_prorations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "sub_1" })))
        .expect(n)
        .mount(api)
        .await;
}

async fn change_plan(req: &TestServer, csrf: &str, org: &str, tier: &str) -> TestResponse {
    req.post(&format!("/v1/orgs/{org}/billing/plan"))
        .add_header("X-CSRF-Token", csrf)
        .json(&json!({ "tier": tier }))
        .await
}

async fn plan_audits(ctx: &TestApp) -> Vec<Value> {
    let sql = "SELECT metadata FROM audit_events WHERE action = 'billing.plan' ORDER BY created_at";
    let rows = ctx
        .db
        .query_all_raw(Statement::from_string(sea_orm::DbBackend::Postgres, sql))
        .await
        .unwrap();
    rows.iter()
        .map(|r| r.try_get("", "metadata").unwrap())
        .collect()
}

#[tokio::test]
#[serial]
async fn plan_upgrades_a_trial_and_keeps_it_trialing() {
    let api = MockServer::start().await;
    expect_price_swap(&api, "price_scale", 1).await;
    serve_with(stripe_on(api.uri()), |req, ctx| async move {
        let (t, org, id) = org_with_customer(&req, &ctx).await;
        subscribed(&ctx, id, B::Trialing, Tier::Team, 10).await;
        let res = change_plan(&req, &t, &org, "scale").await;
        assert_eq!(res.status_code(), 200, "{}", res.text());
        let b: Value = res.json();
        assert_eq!(
            (b["status"].as_str(), b["tier"].as_str()),
            (Some("trialing"), Some("scale"))
        );
        assert_eq!(b["limits"]["ai_credits"], 15000);
        assert_eq!(get_billing(&req, &org).await, b);
        assert_eq!(
            plan_audits(&ctx).await,
            [json!({ "from": "team", "to": "scale" })]
        );
        // Stored at once: asking again is no longer an upgrade.
        let again = change_plan(&req, &t, &org, "scale").await;
        assert_eq!(again.status_code(), 409, "{}", again.text());
        assert_eq!(again.json::<Value>()["code"], "not_an_upgrade");
    })
    .await;
    api.verify().await;
}

#[tokio::test]
#[serial]
async fn plan_upgrades_an_active_subscription() {
    let api = MockServer::start().await;
    expect_price_swap(&api, "price_team", 1).await;
    serve_with(stripe_on(api.uri()), |req, ctx| async move {
        let (t, org, id) = org_with_customer(&req, &ctx).await;
        subscribed(&ctx, id, B::Active, Tier::Starter, 10).await;
        let res = change_plan(&req, &t, &org, "team").await;
        assert_eq!(res.status_code(), 200, "{}", res.text());
        let b: Value = res.json();
        assert_eq!(
            (b["status"].as_str(), b["tier"].as_str()),
            (Some("active"), Some("team"))
        );
    })
    .await;
    api.verify().await;
}

#[tokio::test]
#[serial]
async fn plan_refuses_non_upgrades_unknown_tiers_and_non_owners() {
    let api = MockServer::start().await;
    expect_price_swap(&api, "", 0).await;
    serve_with(stripe_on(api.uri()), |mut req, ctx| async move {
        let (t, org, id) = org_with_customer(&req, &ctx).await;
        let code = |res: &TestResponse| {
            (
                res.status_code().as_u16(),
                res.json::<Value>()["code"].clone(),
            )
        };
        let res = change_plan(&req, &t, &org, "team").await;
        assert_eq!(code(&res), (409, json!("no_subscription")));
        let mut created = 10;
        for status in [B::PastDue, B::Paused, B::Canceled] {
            subscribed(&ctx, id, status, Tier::Starter, created).await;
            created += 10;
            let res = change_plan(&req, &t, &org, "scale").await;
            assert_eq!(code(&res), (409, json!("no_subscription")), "{status:?}");
        }
        subscribed(&ctx, id, B::Active, Tier::Team, created).await;
        for tier in ["team", "starter"] {
            let res = change_plan(&req, &t, &org, tier).await;
            assert_eq!(code(&res), (409, json!("not_an_upgrade")), "{tier}");
        }
        let res = change_plan(&req, &t, &org, "gold").await;
        assert_eq!(res.status_code(), 422, "{}", res.text());
        assert!(plan_audits(&ctx).await.is_empty());

        let mail = prepare(&ctx);
        let tm = as_member(&mut req, &ctx, &mail, &org, "member@example.com").await;
        assert_eq!(
            change_plan(&req, &tm, &org, "scale").await.status_code(),
            403
        );
    })
    .await;
    api.verify().await;
}
