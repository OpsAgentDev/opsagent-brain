//! Billing-exempt organisations (billing.md items 19 to 23): the staff endpoint, the gate, and
//! the billing view.
use axum_test::{TestResponse, TestServer};
use opsagent_brain::{adapters::db::ledger_storage::stmt, config::Config};
use sea_orm::ConnectionTrait;
use serde_json::{json, Value};
use serial_test::serial;
use uuid::Uuid;

use super::{
    billing::stripe_on,
    billing_gate::{enforced, owner_org},
    support::*,
};

/// A made-up token for the test config; not a real secret.
const TOKEN: &str = "test-staff-token-not-a-secret";

fn staff_on(c: &mut Config) {
    enforced(c);
    c.staff_api_token = Some(TOKEN.into());
}

fn staff_and_stripe(c: &mut Config) {
    staff_on(c);
    stripe_on("http://127.0.0.1:1".into())(c);
}

async fn put_exempt(
    staff: &TestServer,
    slug: &str,
    token: Option<&str>,
    body: Value,
) -> TestResponse {
    let mut r = staff.put(&format!("/v1/staff/orgs/{slug}/billing-exempt"));
    if let Some(t) = token {
        r = r.add_header("Authorization", format!("Bearer {t}"));
    }
    r.json(&body).await
}

async fn set(staff: &TestServer, slug: &str, exempt: bool) {
    let res = put_exempt(staff, slug, Some(TOKEN), json!({ "exempt": exempt })).await;
    assert_eq!(res.status_code(), 200, "{}", res.text());
}

async fn new_connection(req: &TestServer, csrf: &str, org: &str) -> TestResponse {
    let body = json!({ "provider": "fake", "display_name": "acct" });
    req.post(&format!("/v1/orgs/{org}/connections"))
        .add_header("X-CSRF-Token", csrf)
        .json(&body)
        .await
}

/// `(action, metadata)` of every `billing.exempt_set` audit row of the organisation, oldest first.
async fn audit_rows(ctx: &TestApp, org: Uuid) -> Vec<(String, Value)> {
    let sql = "SELECT action, metadata FROM audit_events WHERE organisation_id = $1 \
               AND action = 'billing.exempt_set' ORDER BY created_at, id";
    let rows = ctx.db.query_all_raw(stmt(sql, vec![org.into()])).await;
    let rows = rows.unwrap();
    let col = |r: &sea_orm::QueryResult| {
        let action: String = r.try_get("", "action").unwrap();
        (action, r.try_get::<Value>("", "metadata").unwrap())
    };
    rows.iter().map(col).collect()
}

#[tokio::test]
#[serial]
async fn exempt_organisation_connects_and_writes_without_billing() {
    serve_with(staff_on, |req, ctx| async move {
        let staff = ctx.server();
        let (t, org, id) = owner_org(&req, &prepare(&ctx)).await;
        // Not exempt: read-only until checkout.
        let res = new_connection(&req, &t, &org).await;
        assert_eq!(res.status_code(), 402, "{}", res.text());
        assert_eq!(res.json::<Value>()["code"], "billing_required");

        set(&staff, &org, true).await;
        let res = new_connection(&req, &t, &org).await;
        assert_eq!(res.status_code(), 201, "{}", res.text());
        // No trial limit either: a second live connection is fine.
        let res = new_connection(&req, &t, &org).await;
        assert_eq!(res.status_code(), 201, "{}", res.text());
        let rename = req
            .patch(&format!("/v1/orgs/{org}"))
            .add_header("X-CSRF-Token", &t)
            .json(&json!({ "name": "Acme 2" }))
            .await;
        assert_eq!(rename.status_code(), 200, "{}", rename.text());
        // Nothing else of the billing state moved.
        let row = ctx
            .db
            .query_one_raw(stmt(
                "SELECT billing_status, stripe_customer_id, stripe_subscription_id \
                 FROM organisations WHERE id = $1",
                vec![id.into()],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<String>("", "billing_status").unwrap(), "none");
        let customer = row.try_get::<Option<String>>("", "stripe_customer_id");
        let subscription = row.try_get::<Option<String>>("", "stripe_subscription_id");
        assert_eq!((customer.unwrap(), subscription.unwrap()), (None, None));

        // Clearing the flag puts the organisation back under the normal rules.
        set(&staff, &org, false).await;
        let res = new_connection(&req, &t, &org).await;
        assert_eq!(res.status_code(), 402, "{}", res.text());
        assert_eq!(res.json::<Value>()["code"], "billing_required");
        // The flag is per organisation: another one was never exempt.
        let other = create_org(&req, &t, "Other").await;
        let res = new_connection(&req, &t, &slug(&other)).await;
        assert_eq!(res.status_code(), 402, "{}", res.text());
    })
    .await;
}

#[tokio::test]
#[serial]
async fn staff_route_is_off_without_a_token_and_refuses_a_wrong_one() {
    // No STAFF_API_TOKEN: the route does not exist, whatever the caller sends.
    serve_with(enforced, |req, ctx| async move {
        let (_, org, id) = owner_org(&req, &prepare(&ctx)).await;
        let staff = ctx.server();
        for token in [None, Some(TOKEN), Some("")] {
            let res = put_exempt(&staff, &org, token, json!({ "exempt": true })).await;
            assert_eq!(res.status_code(), 404, "{token:?}: {}", res.text());
        }
        assert!(audit_rows(&ctx, id).await.is_empty());
    })
    .await;

    serve_with(staff_on, |req, ctx| async move {
        let (t, org, id) = owner_org(&req, &prepare(&ctx)).await;
        let staff = ctx.server();
        for token in [
            None,
            Some(""),
            Some("wrong"),
            Some("test-staff-token-not-a-secre"),
        ] {
            let res = put_exempt(&staff, &org, token, json!({ "exempt": true })).await;
            assert_eq!(res.status_code(), 401, "{token:?}: {}", res.text());
            assert!(!res.text().contains(TOKEN));
        }
        // Another scheme with the right secret is not a bearer token.
        let res = staff
            .put(&format!("/v1/staff/orgs/{org}/billing-exempt"))
            .add_header("Authorization", format!("Basic {TOKEN}"))
            .json(&json!({ "exempt": true }))
            .await;
        assert_eq!(res.status_code(), 401, "{}", res.text());
        // The organisation's own owner session is not staff auth either.
        let res = req
            .put(&format!("/v1/staff/orgs/{org}/billing-exempt"))
            .add_header("X-CSRF-Token", &t)
            .json(&json!({ "exempt": true }))
            .await;
        assert_eq!(res.status_code(), 401, "{}", res.text());
        assert!(audit_rows(&ctx, id).await.is_empty());
    })
    .await;
}

#[tokio::test]
#[serial]
async fn staff_sets_the_flag_and_every_call_is_audited_without_the_token() {
    serve_with(staff_on, |req, ctx| async move {
        let (_, org, id) = owner_org(&req, &prepare(&ctx)).await;
        let staff = ctx.server();
        let res = put_exempt(&staff, &org, Some(TOKEN), json!({ "exempt": true })).await;
        assert_eq!(res.status_code(), 200, "{}", res.text());
        assert_eq!(res.json::<Value>(), json!({ "billing_exempt": true }));
        set(&staff, &org, false).await;
        let rows = audit_rows(&ctx, id).await;
        let metas: Vec<_> = rows.iter().map(|(_, m)| m.clone()).collect();
        assert_eq!(
            metas,
            [json!({ "exempt": true }), json!({ "exempt": false })]
        );
        assert!(!format!("{rows:?}").contains(TOKEN));

        // Unknown organisation: 404, and no row is written.
        let res = put_exempt(
            &staff,
            "no-such-org",
            Some(TOKEN),
            json!({ "exempt": true }),
        )
        .await;
        assert_eq!(res.status_code(), 404, "{}", res.text());
        // A body that is not exactly `{"exempt": bool}` is refused before anything changes.
        for body in [
            json!({}),
            json!({ "exempt": "yes" }),
            json!({ "exempt": true, "x": 1 }),
        ] {
            let res = put_exempt(&staff, &org, Some(TOKEN), body.clone()).await;
            assert!(
                res.status_code().is_client_error(),
                "{body}: {}",
                res.text()
            );
        }
        assert_eq!(audit_rows(&ctx, id).await.len(), 2);
    })
    .await;
}

#[tokio::test]
#[serial]
async fn the_billing_view_reports_billing_exempt() {
    serve_with(staff_and_stripe, |req, ctx| async move {
        let staff = ctx.server();
        let (_, org, _) = owner_org(&req, &prepare(&ctx)).await;
        let view = |req: &TestServer| req.get(&format!("/v1/orgs/{org}/billing"));
        let res = view(&req).await;
        assert_eq!(res.status_code(), 200, "{}", res.text());
        let v = res.json::<Value>();
        assert_eq!(
            (&v["billing_exempt"], &v["status"]),
            (&json!(false), &json!("none"))
        );
        set(&staff, &org, true).await;
        let v = view(&req).await.json::<Value>();
        // Exempt is a flag, not a billing state: the status is still `none`.
        assert_eq!(
            (&v["billing_exempt"], &v["status"]),
            (&json!(true), &json!("none"))
        );
    })
    .await;
}
