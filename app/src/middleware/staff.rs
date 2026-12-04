//! The staff API's bearer token (billing.md item 21): one static secret, `STAFF_API_TOKEN`.
//! Unset, the routes do not exist (404); a missing or wrong token is a bare 401.
use axum::{
    extract::FromRequestParts,
    http::{header, request::Parts},
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{api_error::ApiError, state::AppState};

/// Proof that the request carried the staff token. Reject-first: taken before the body is read.
pub struct StaffAuth;

/// `given` equals `expected` in constant time. Both are hashed first, so the comparison takes
/// the same time whatever their lengths.
fn token_matches(given: &str, expected: &str) -> bool {
    let (given, expected) = (Sha256::digest(given), Sha256::digest(expected));
    given.ct_eq(&expected).into()
}

fn bearer(parts: &Parts) -> Option<&str> {
    let value = parts.headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(token)
}

impl FromRequestParts<AppState> for StaffAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &AppState) -> Result<Self, ApiError> {
        let Some(expected) = app.config.staff_api_token.as_deref() else {
            return Err(ApiError::not_found());
        };
        match bearer(parts).is_some_and(|given| token_matches(given, expected)) {
            true => Ok(Self),
            false => Err(ApiError::unauthenticated()),
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::http::Request;

    use super::*;

    fn parts(authorization: Option<&str>) -> Parts {
        let mut req = Request::builder().uri("/");
        if let Some(v) = authorization {
            req = req.header(header::AUTHORIZATION, v);
        }
        req.body(()).unwrap().into_parts().0
    }

    #[test]
    fn only_the_exact_token_matches() {
        assert!(token_matches("s3cret", "s3cret"));
        for wrong in ["", "s3cre", "s3cret ", "S3cret", "s3cret2", "xxxxxx"] {
            assert!(!token_matches(wrong, "s3cret"), "{wrong:?}");
        }
    }

    #[test]
    fn bearer_reads_the_token_of_a_bearer_header_only() {
        assert_eq!(bearer(&parts(Some("Bearer abc"))), Some("abc"));
        assert_eq!(bearer(&parts(Some("bearer abc"))), Some("abc"));
        for bad in [None, Some("abc"), Some("Basic abc"), Some("Bearer")] {
            assert_eq!(bearer(&parts(bad)), None, "{bad:?}");
        }
    }
}
