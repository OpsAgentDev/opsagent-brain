//! The staff API (billing.md item 21): `PUT /v1/staff/orgs/{org}/billing-exempt`. Outside the
//! organisation scope and session auth: a static bearer token (`middleware::staff`). It is a
//! plain axum route, not an OpenAPI one, so the public `openapi.json` does not list it.
use axum::{
    extract::{Path, State},
    routing::put,
    Json, Router,
};
use serde::{Deserialize, Serialize};

use crate::{
    api_error::{ApiError, ApiJson},
    middleware::staff::StaffAuth,
    state::AppState,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExemptIn {
    exempt: bool,
}

#[derive(Serialize)]
struct ExemptOut {
    billing_exempt: bool,
}

/// 200 with the new value once set. 404 when `STAFF_API_TOKEN` is unset or the organisation is unknown; 401 for a
/// missing or wrong token.
async fn set_billing_exempt(
    _: StaffAuth,
    State(app): State<AppState>,
    Path(org): Path<String>,
    ApiJson(body): ApiJson<ExemptIn>,
) -> Result<Json<ExemptOut>, ApiError> {
    app.actions
        .billing
        .set_exempt
        .run(&org, body.exempt)
        .await?;
    Ok(Json(ExemptOut {
        billing_exempt: body.exempt,
    }))
}

pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/v1/staff/orgs/{org}/billing-exempt",
        put(set_billing_exempt),
    )
}
