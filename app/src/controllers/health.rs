use std::{fmt::Display, future::Future, time::Duration};

use axum::{extract::State, http::StatusCode, routing::get, Json, Router};
use chrono::Utc;
use serde_json::{json, Value};
use tokio::time::timeout;

use crate::state::AppState;

const DEP_TIMEOUT: Duration = Duration::from_secs(2);
/// How late a scheduled run may be before the scheduler counts as stale. The scheduler ticks every
/// 60 s and collapses missed slots, so ten minutes means it has stopped, not that it is busy.
const SCHEDULER_GRACE: Duration = Duration::from_secs(600);

async fn healthz() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

/// The legacy `/_ping` and `/_health`, kept because they answered before the switch.
async fn legacy_ok() -> Json<Value> {
    Json(json!({"ok": true}))
}

/// Runs one dependency check under a timeout; logs the cause on failure.
async fn check<T, E: Display>(what: &str, fut: impl Future<Output = Result<T, E>>) -> bool {
    match timeout(DEP_TIMEOUT, fut).await {
        Ok(Ok(_)) => true,
        Ok(Err(e)) => {
            tracing::warn!(dependency = what, error = %e, "readiness check failed");
            false
        }
        Err(_) => {
            tracing::warn!(dependency = what, "readiness check timed out");
            false
        }
    }
}

async fn ready(app: &AppState) -> bool {
    check("postgres", app.db.ping()).await
        && check("redis", async {
            let mut conn = app.redis.get_multiplexed_async_connection().await?;
            opsagent_ledger::redis::cmd("PING")
                .query_async::<String>(&mut conn)
                .await
        })
        .await
}

fn status(ok: bool) -> StatusCode {
    if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

/// Whether the scheduler has stopped advancing: a run that should have started more than
/// `SCHEDULER_GRACE` ago is still due. `None` when the read itself failed, so a database blip is not
/// reported as a stopped scheduler. Deliberately **not** part of `ready`: a stale scheduler must
/// never pull the API's tasks out of the load balancer, so this rides in the body for an external
/// probe to read (`"scheduler": {"stale": true}`).
async fn scheduler_stale(app: &AppState) -> Option<bool> {
    let cutoff = Utc::now() - chrono::Duration::from_std(SCHEDULER_GRACE).ok()?;
    match timeout(DEP_TIMEOUT, app.deps.uow.schedules().due_ids(cutoff)).await {
        Ok(Ok(due)) => Some(!due.is_empty()),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "scheduler freshness check failed");
            None
        }
        Err(_) => {
            tracing::warn!("scheduler freshness check timed out");
            None
        }
    }
}

async fn readyz(State(app): State<AppState>) -> (StatusCode, Json<Value>) {
    let ok = ready(&app).await;
    let stale = scheduler_stale(&app).await;
    let body = json!({
        "status": if ok { "ok" } else { "unavailable" },
        "scheduler": {"stale": stale},
    });
    (status(ok), Json(body))
}

/// The legacy `/_readiness` shape (`{"ok": bool}`) over the same checks as `/readyz`.
async fn legacy_readiness(State(app): State<AppState>) -> (StatusCode, Json<Value>) {
    let ok = ready(&app).await;
    (status(ok), Json(json!({"ok": ok})))
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/_ping", get(legacy_ok))
        .route("/_health", get(legacy_ok))
        .route("/_readiness", get(legacy_readiness))
}
