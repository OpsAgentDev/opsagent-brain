use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use opsagent_core::resource::{Provider, Resource};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use uuid::Uuid;

pub mod aws;
pub mod fake;
pub mod registry;

pub use registry::Registry;

#[derive(Debug, thiserror::Error)]
pub enum ConnectorError {
    #[error("unknown connector: {0}")]
    Unknown(String),
    #[error("account not found")]
    NotFound,
    #[error("fixture error: {0}")]
    Fixture(String),
    #[error("invalid credentials: {0}")]
    InvalidCredentials(String),
    #[error("provider error: {0}")]
    Provider(String),
    /// A provider API error, with the provider's error code when it sent one. `message` is the
    /// provider's text and can name the customer's role and account: it is never displayed,
    /// so logging or wrapping this error shows the code only.
    #[error("provider API error {}", code.as_deref().unwrap_or("without a code"))]
    Api {
        code: Option<String>,
        message: String,
    },
    /// The customer session itself is unusable (expired, invalid, or denied everywhere).
    #[error("auth error: {0}")]
    Auth(String),
    #[error("template error: {0}")]
    Template(String),
}
pub type Result<T> = std::result::Result<T, ConnectorError>;

impl ConnectorError {
    /// Stable code for logs and run reasons; never the provider's message.
    pub fn code(&self) -> &str {
        match self {
            Self::Api { code: Some(c), .. } => c,
            // No code: the request never got an answer (timeout, connection reset).
            Self::Api { code: None, .. } => "network",
            Self::Provider(_) => "provider_error",
            Self::NotFound => "not_found",
            Self::InvalidCredentials(_) => "invalid_credentials",
            Self::Auth(_) => "auth",
            Self::Template(_) => "template",
            Self::Fixture(_) => "fixture",
            Self::Unknown(_) => "unknown_connector",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Inventory,
    CostDaily,
    Metrics,
    IamReport,
    PublicAccess,
    Backups,
    Certificates,
    Logging,
    Gpu,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyOutcome {
    pub assume_with_ok: bool,
    pub assume_without_denied: bool,
    pub account_matches: bool,
    pub extra_grants: Vec<String>,
    pub missing_grants: Vec<String>,
    /// The role template version the grants were judged against; `None` when no role was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_version: Option<String>,
}

/// Who a provider call is made for. AWS puts it in the session name and session tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallContext {
    pub organisation_id: Uuid,
    pub run_id: Uuid,
    pub trigger: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerraformState {
    pub bucket: String,
    pub prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credentials {
    AwsRole {
        role_arn: String,
        external_id: String,
        /// `TerraformStateBucket` / `TerraformStatePrefix` the stack was launched with.
        terraform_state: Option<TerraformState>,
        /// The role template version the connection was made with.
        template_version: String,
        context: CallContext,
    },
    Fake {
        account: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CostRow {
    pub date: NaiveDate,
    pub service: String,
    pub amount_usd: f64,
}

/// Empty vectors mean "all".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scope {
    pub regions: Vec<String>,
    pub services: Vec<String>,
}

/// A service call that failed during inventory; the rest of the inventory still returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceError {
    pub service: String,
    pub region: String,
    pub code: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct InventoryResult {
    pub resources: Vec<Resource>,
    /// The newest completed restore-testing job's completion time, when the role may read it
    /// (`backup:ListRestoreJobs`, template 5 on). `None`: never tested, or not readable.
    pub restore_test_on: Option<DateTime<Utc>>,
    pub partial_errors: Vec<ServiceError>,
    /// Services the scope asked for that were not read because the role is not known to hold
    /// the permission (a role made before the template that added it). Not an error: the scan
    /// must still not resolve what an earlier read found.
    pub skipped: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricQuery {
    pub resource_identity: String,
    pub metric: String,
    pub hours: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricPoint {
    pub at: DateTime<Utc>,
    pub value: f64,
}

/// `iam:SimulatePrincipalPolicy` outcome for the restore actions, one list per decision.
/// `unknown` holds actions the simulation could not decide (see `Connector::simulate_restore`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationResult {
    pub allowed: Vec<String>,
    pub denied: Vec<String>,
    #[serde(default)]
    pub unknown: Vec<String>,
}

#[async_trait]
pub trait Connector: Send + Sync {
    fn provider(&self) -> Provider;
    fn capabilities(&self) -> BTreeSet<Capability>;
    async fn verify(&self, creds: &Credentials) -> Result<VerifyOutcome>;
    async fn inventory(&self, creds: &Credentials, scope: &Scope) -> Result<InventoryResult>;
    async fn cost_daily(&self, creds: &Credentials, days: u32) -> Result<Vec<CostRow>>;
    async fn metrics(&self, creds: &Credentials, q: MetricQuery) -> Result<Vec<MetricPoint>>;
    /// Whether `role_arn` may run a restore (backup, KMS grant and decrypt, RDS, EC2).
    /// Contract, per action: an explicit deny is `denied` whatever the context; an action whose
    /// own evaluation lacks context values is `unknown`; otherwise its decision (an implicit
    /// deny is `denied`). A role that does not exist or is in another account makes every
    /// action `unknown` (Ok). AccessDenied on OpsAgent's own simulate call is
    /// `Err(ConnectorError::Api { code: "AccessDenied" })`, as are other provider failures.
    async fn simulate_restore(
        &self,
        _creds: &Credentials,
        _role_arn: &str,
    ) -> Result<SimulationResult> {
        Err(ConnectorError::Provider(
            "simulate_restore: not supported".into(),
        ))
    }
}
