use sea_orm::ConnectionTrait;
use serial_test::serial;

#[tokio::test]
#[serial]
async fn healthz_returns_ok() {
    crate::requests::support::serve(|request, _ctx| async move {
        let res = request.get("/healthz").await;
        assert_eq!(res.status_code(), 200);
        assert_eq!(
            res.json::<serde_json::Value>(),
            serde_json::json!({"status": "ok"})
        );
    })
    .await;
}

#[tokio::test]
#[serial]
async fn readyz_returns_ok_when_deps_up() {
    crate::requests::support::serve(|request, _ctx| async move {
        let res = request.get("/readyz").await;
        assert_eq!(res.status_code(), 200);
        let body = res.json::<serde_json::Value>();
        // Nothing is due on a fresh database, so the scheduler reads as healthy, not as unknown.
        assert_eq!(body["scheduler"]["stale"], serde_json::json!(false));
    })
    .await;
}

#[tokio::test]
#[serial]
async fn readyz_reports_a_stale_scheduler_and_stays_ready() {
    // A run left due by more than the grace means the scheduler stopped; readiness itself must stay
    // 200, because a stale scheduler must not pull the API's tasks out of the load balancer.
    crate::requests::support::serve(|request, ctx| async move {
        ctx.db
            .execute_unprepared(
                "INSERT INTO schedules (id, job_type, cron_local, timezone, enabled, next_due_at) \
                 VALUES (gen_random_uuid(), 'stale_probe', '0 3 * * *', 'UTC', true, now() - interval '20 minutes')",
            )
            .await
            .unwrap();
        let res = request.get("/readyz").await;
        assert_eq!(res.status_code(), 200);
        let body = res.json::<serde_json::Value>();
        assert_eq!(body["scheduler"]["stale"], serde_json::json!(true));
        ctx.db
            .execute_unprepared("DELETE FROM schedules WHERE job_type = 'stale_probe'")
            .await
            .unwrap();
    })
    .await;
}

#[tokio::test]
#[serial]
async fn readyz_returns_503_when_redis_down() {
    // Port 1 is never listening; boot only needs Redis lazily, readyz must report 503.
    let down = |c: &mut opsagent_brain::config::Config| c.redis_url = "redis://127.0.0.1:1".into();
    crate::requests::support::serve_with(down, |request, _ctx| async move {
        let res = request.get("/readyz").await;
        assert_eq!(res.status_code(), 503);
    })
    .await;
}
