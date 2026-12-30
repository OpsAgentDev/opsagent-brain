//! Wiring in one place: every adapter and every action is built here, once per process.
use std::{sync::Arc, time::Duration};

use migration::{Migrator, MigratorTrait};
use opsagent_connectors::{aws::AwsOutbound, Registry};
use opsagent_core::{
    billing::BillingProvider,
    model::ModelProvider,
    repo::{Clock, SystemClock},
};
use opsagent_ledger::{redis, JobKind};
use opsagent_secrets::{CachingKek, EnvKek, Kek};
use sea_orm::{ConnectOptions, Database, DatabaseConnection};

use axum::{middleware::from_fn_with_state, Router};

use crate::{
    actions::{
        ai, auth, billing, connections, contact, day_counts, deliveries, findings, human_reviews,
        integrations, members, oauth, orgs, recipients, resources, retention, runs, status,
        uow::UnitOfWork, waitlist, Actions, ClientMetadataSource, ConnectorSource, RateLimiter,
    },
    adapters::{
        client_metadata::HttpClientMetadata,
        db::{Pg, PgContact, PgContactRows, PgFailures, PgStatus, PgWaitlist},
        model::{
            anthropic::AnthropicModels, fake::FakeModels, openai::OpenAiModels, ModelProviders,
        },
        pg_queue::PgQueue,
        rate_limiter::RedisRateLimiter,
        s3::S3Store,
        slack::{HttpSlack, SlackClient},
        stripe::StripeBilling,
        turnstile::{self, ChallengeVerifier, CloudflareTurnstile, NoChallenge},
    },
    config::{Config, ConnectorMode, ModelMode, ModelSettings},
    controllers,
    error::{AppError, AppResult},
    jobs::{
        BillingGated, BillingSyncJob, ContactsExportJob, DeliverAlertJob, DeliverBriefingJob,
        DeliverReviewNoticeJob, DeliverRevokedNoticeJob, DeliverWeeklyJob, FullScanJob, JobHandler,
        OperatorNoticeJob, RetentionJob, Scheduler, VerifyJob, WatchScanJob, WorkerRunner,
    },
    mailers::{self, Mailer},
    mcp, middleware,
    state::{AppState, Inner, OAuthUrls},
    tools::{self, Prompt, PromptRegistry, ResourceRegistry, ResourceSource, Tool, ToolRegistry},
};

/// security.md: unwrapped DEKs stay in memory for at most 10 minutes.
const DEK_TTL: Duration = Duration::from_secs(600);

/// The adapters actions are built from.
#[derive(Clone)]
pub struct Deps {
    pub config: Config,
    pub db: DatabaseConnection,
    pub uow: Arc<dyn UnitOfWork>,
    /// The scheduler tick's own 2-connection pool: one connection holds the advisory-lock
    /// transaction for the whole tick, the other does the per-schedule work.
    pub scheduler_uow: Arc<dyn UnitOfWork>,
    /// Leases and per-connection claims (`opsagent_ledger::lease`), and the rate limiter.
    pub redis: redis::Client,
    pub limiter: Arc<dyn RateLimiter>,
    /// Today's credits on OpsAgent's model key (`AI_DAILY_CREDIT_LIMIT`).
    pub credit_tally: Arc<dyn ai::CreditTally>,
    pub kek: Arc<dyn Kek>,
    pub registry: Registry,
    pub mailer: Arc<dyn Mailer>,
    pub slack: Arc<dyn SlackClient>,
    /// Stripe; unusable (and unused) while `STRIPE_SECRET_KEY` is empty.
    pub billing: Arc<dyn BillingProvider>,
    /// The bot check on the anonymous mail-sending forms.
    pub challenge: Arc<dyn ChallengeVerifier>,
    /// The chat-model adapters; both serve `FakeModels::demo` when `OPSAGENT_MODEL_PROVIDER=fake`.
    pub models: ModelProviders,
    pub clock: Arc<dyn Clock>,
    /// Fetches Client ID Metadata Documents.
    pub client_metadata: Arc<dyn ClientMetadataSource>,
    /// The WebAuthn relying party for `WEB_BASE_URL`.
    pub webauthn: Arc<webauthn_rs::Webauthn>,
}

fn internal(e: impl std::fmt::Display) -> AppError {
    AppError::Internal(e.to_string())
}

async fn connect(c: &Config, min: u32, max: u32, lazy: bool) -> AppResult<DatabaseConnection> {
    let mut opts = ConnectOptions::new(c.database_url.clone());
    opts.min_connections(min)
        .max_connections(max)
        .connect_timeout(Duration::from_millis(c.db_connect_timeout_ms))
        .idle_timeout(Duration::from_millis(c.db_idle_timeout_ms))
        .sqlx_logging(c.db_logging)
        .connect_lazy(lazy);
    Database::connect(opts).await.map_err(internal)
}

/// The one pool's size: `DB_MAX_CONNECTIONS`, and with a worker in the process at least one
/// connection per job in flight plus one to poll.
pub fn pool_size(c: &Config, worker: bool) -> u32 {
    let jobs = u32::try_from(c.worker_concurrency + 1).unwrap_or(u32::MAX);
    if worker {
        c.db_max_connections.max(jobs)
    } else {
        c.db_max_connections
    }
}

/// The process's one pool on `DATABASE_URL`, sized by `pool_size`.
pub async fn pool(c: &Config, worker: bool) -> AppResult<DatabaseConnection> {
    connect(c, c.db_min_connections, pool_size(c, worker), false).await
}

/// Connects the app pool (migrating when `DB_AUTO_MIGRATE`), then every adapter and action
/// over it. `worker`: the process also runs `worker(state)` (`start --worker`,
/// `--server-and-worker`).
pub async fn boot(config: Config, worker: bool) -> AppResult<AppState> {
    let db = pool(&config, worker).await?;
    if config.db_auto_migrate {
        Migrator::up(&db, None).await.map_err(internal)?;
    }
    Ok(assemble(deps(config, db).await?))
}

/// Builds every adapter over the app pool `db`; tests replace doubles before `assemble`.
/// Jobs are enqueued on the run's transaction (`Tx::queue`), so there is no queue adapter.
pub async fn deps(config: Config, db: DatabaseConnection) -> AppResult<Deps> {
    // Lazy: only the scheduler process ever ticks.
    let scheduler = connect(&config, 0, 2, true).await?;
    // A `rediss://` connection panics without a process-wide rustls provider (the tree enables both
    // ring and aws-lc-rs). aws-lc-rs is rustls's own default and the only one with post-quantum key
    // exchange (`ring::default_provider` is deprecated for that reason). Err: one is already installed.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let redis = redis::Client::open(config.redis_url.as_str()).map_err(internal)?;
    let limiter = Arc::new(RedisRateLimiter::new(redis.clone()));
    let kek: Arc<dyn Kek> = Arc::new(CachingKek::new(
        EnvKek::from_env().map_err(internal)?,
        DEK_TTL,
    ));
    let outbound = AwsOutbound {
        principal_arn: config.aws_outbound_role_arn.clone(),
        ..Default::default()
    };
    let registry = Registry::new(outbound, config.connectors == ConnectorMode::Fake);
    let slack = HttpSlack::new(&config.slack_api_base_url)
        .map_err(|_| internal("slack: HTTP client could not be built"))?;
    let billing = StripeBilling::new(config.stripe_settings())
        .map_err(|_| internal("stripe: HTTP client could not be built"))?;
    Ok(Deps {
        billing: Arc::new(billing),
        challenge: challenge(&config)?,
        models: models(&config.model_settings())?,
        webauthn: Arc::new(crate::webauthn::build(&config.web_base_url)?),
        // Wrapped once, here, so every send in the app is counted once.
        mailer: Arc::new(mailers::counting::CountingMailer::new(
            mailers::from_config(&config).map_err(internal)?,
            limiter.clone(),
            Arc::new(SystemClock),
        )),
        config,
        uow: Arc::new(Pg::new(db.clone())),
        db,
        scheduler_uow: Arc::new(Pg::new(scheduler)),
        credit_tally: limiter.clone(),
        limiter,
        redis,
        kek,
        registry,
        slack: Arc::new(slack),
        clock: Arc::new(SystemClock),
        client_metadata: Arc::new(HttpClientMetadata),
    })
}

/// Cloudflare when a secret is set, else nothing (production config requires the secret).
fn challenge(c: &Config) -> AppResult<Arc<dyn ChallengeVerifier>> {
    let Some(secret) = &c.turnstile_secret_key else {
        return Ok(Arc::new(NoChallenge));
    };
    let cf = CloudflareTurnstile::new(&c.turnstile_api_base, secret, turnstile::TIMEOUT)
        .map_err(|_| internal("turnstile: HTTP client could not be built"))?;
    Ok(Arc::new(cf))
}

fn models(s: &ModelSettings) -> AppResult<ModelProviders> {
    crate::adapters::model::set_limits(s.limits);
    if s.mode == ModelMode::Fake {
        let fake: Arc<dyn ModelProvider> = Arc::new(FakeModels::demo());
        return Ok(ModelProviders {
            anthropic: fake.clone(),
            openai: fake,
        });
    }
    Ok(ModelProviders {
        anthropic: Arc::new(AnthropicModels::new(&s.anthropic_version)),
        openai: Arc::new(OpenAiModels::new()),
    })
}

/// The state over `deps`, with every action built from them, once. Under `test-support` the
/// mailer, Slack client, billing provider and model providers sit in cells
/// `AppState::set_mailer`/`set_slack`/`set_billing`/`set_models` swap.
pub fn assemble(#[allow(unused_mut)] mut deps: Deps) -> AppState {
    #[cfg(feature = "test-support")]
    let swaps = {
        use crate::adapters::test_doubles::{Swappable, Swaps};
        let swaps = Swaps {
            mailer: Swappable::new(deps.mailer.clone()),
            slack: Swappable::new(deps.slack.clone()),
            billing: Swappable::new(deps.billing.clone()),
            models: Swappable::new(deps.models.anthropic.clone()),
        };
        deps.mailer = swaps.mailer.clone();
        deps.slack = swaps.slack.clone();
        deps.billing = swaps.billing.clone();
        // One cell for both providers: a test swaps in one double for whichever is called.
        deps.models = ModelProviders {
            anthropic: swaps.models.clone(),
            openai: swaps.models.clone(),
        };
        swaps
    };
    let urls = OAuthUrls::new(&deps.config.api_base_url);
    let actions = Arc::new(build_actions(&deps, &urls));
    let tools = Arc::new(build_tools(&deps, &actions));
    let chat = Arc::new(ai::ChatTurn::new(
        deps.uow.clone(),
        actions.ai.access.clone(),
        tools.clone(),
        deps.clock.clone(),
    ));
    AppState(Arc::new(Inner {
        tools,
        chat,
        resources: Arc::new(build_resources(&deps, &actions)),
        prompts: Arc::new(build_prompts(&deps, &actions)),
        oauth_urls: urls,
        deps,
        actions,
        #[cfg(feature = "test-support")]
        swaps,
    }))
}

pub fn build_actions(d: &Deps, urls: &OAuthUrls) -> Actions {
    let resolve_client = oauth::ResolveClient::new(d.uow.clone(), d.client_metadata.clone());
    let dispatcher = Arc::new(runs::RunDispatcher::new(d.uow.clone()));
    let connectors: Arc<dyn ConnectorSource> = Arc::new(d.registry.clone());
    let counter = day_counts::DayCounter::new(d.credit_tally.clone(), d.clock.clone());
    let full_scan = runs::FullScan::new(
        d.uow.clone(),
        d.redis.clone(),
        d.kek.clone(),
        connectors.clone(),
        d.clock.clone(),
        counter.clone(),
    );
    // One guard for recipient confirms and delivery mail.
    let guard = Arc::new(recipients::MailGuard::new(d.uow.clone(), d.limiter.clone()));
    let gate = billing::BillingGate::new(d.config.billing_enforced, d.clock.clone());
    Actions {
        waitlist: waitlist::Waitlist {
            join: waitlist::JoinWaitlist::new(
                Arc::new(PgWaitlist(d.db.clone())),
                d.limiter.clone(),
                d.mailer.clone(),
                d.clock.clone(),
                d.config.web_base_url.clone(),
                d.config.signup_allowed_domains.is_wildcard(),
            ),
            verify: waitlist::VerifyWaitlist::new(
                Arc::new(PgWaitlist(d.db.clone())),
                d.clock.clone(),
            ),
            announce: waitlist::AnnounceWaitlist::new(
                Arc::new(PgWaitlist(d.db.clone())),
                d.mailer.clone(),
                d.clock.clone(),
                d.config.signup_allowed_domains.clone(),
                d.config.web_base_url.clone(),
                waitlist::SEND_GAP,
            ),
        },
        contact: contact::Contact {
            send: contact::SendContact::new(
                Arc::new(PgContact(d.db.clone())),
                d.limiter.clone(),
                d.mailer.clone(),
                d.clock.clone(),
                d.config.contact_to.clone(),
            ),
        },
        status: status::GetStatus::new(Arc::new(PgStatus(d.db.clone())), d.clock.clone()),
        ai: build_ai(d, guard.clone()),
        human_reviews: human_reviews::HumanReviews {
            request: human_reviews::RequestReview::new(
                d.config.human_review_enabled,
                d.uow.clone(),
                d.mailer.clone(),
                d.billing.clone(),
                d.clock.clone(),
                billing::BillingSettings::new(&d.config),
                d.config.contact_to.clone(),
            ),
            list: human_reviews::ListReviews::new(d.uow.clone()),
            deliver_notice: human_reviews::DeliverReviewNotice::new(
                d.uow.clone(),
                d.redis.clone(),
                d.mailer.clone(),
                d.config.contact_to.clone(),
            ),
        },
        retention: retention::Retention::new(d.uow.clone(), d.redis.clone(), d.clock.clone()),
        billing: {
            let s = billing::BillingSettings::new(&d.config);
            billing::Billing {
                get_billing: billing::GetBilling::new(d.uow.clone(), s.clone()),
                checkout: billing::StartCheckout::new(
                    d.uow.clone(),
                    d.billing.clone(),
                    d.clock.clone(),
                    s.clone(),
                ),
                change_plan: billing::ChangePlan::new(d.uow.clone(), d.billing.clone(), s.clone()),
                portal: billing::OpenPortal::new(d.uow.clone(), d.billing.clone(), s.clone()),
                set_exempt: billing::SetBillingExempt::new(d.uow.clone()),
                webhook: billing::HandleWebhook::new(
                    d.uow.clone(),
                    d.billing.clone(),
                    d.clock.clone(),
                    s.clone(),
                    counter.clone(),
                ),
                sync: billing::BillingSync::new(
                    d.uow.clone(),
                    d.redis.clone(),
                    d.billing.clone(),
                    (d.mailer.clone(), guard.clone()),
                    d.clock.clone(),
                    s,
                    counter,
                ),
                gate: gate.clone(),
                skip_gated: billing::SkipGatedRun::new(
                    d.uow.clone(),
                    d.redis.clone(),
                    gate.clone(),
                ),
            }
        },
        auth: auth::Auth {
            request_magic_link: auth::RequestMagicLink::new(
                d.uow.clone(),
                (d.limiter.clone(), d.config.magic_link_hourly_cap),
                d.mailer.clone(),
                d.config.web_base_url.clone(),
                d.clock.clone(),
                d.config.session_secret.clone(),
                d.config.signup_allowed_domains.clone(),
            ),
            redeem_magic_link: auth::RedeemMagicLink::new(d.uow.clone(), d.clock.clone()),
            verify_code: auth::VerifyCode::new(
                d.uow.clone(),
                d.limiter.clone(),
                d.clock.clone(),
                d.config.session_secret.clone(),
            ),
            sign_in_github: auth::SignInGithub::new(
                d.uow.clone(),
                d.config.signup_allowed_domains.clone(),
            ),
            sign_in_google: auth::SignInGoogle::new(
                d.uow.clone(),
                d.config.signup_allowed_domains.clone(),
            ),
            current_user: auth::CurrentUser::new(d.uow.clone()),
            accept_terms: auth::AcceptTerms::new(d.uow.clone(), d.clock.clone()),
            update_name: auth::UpdateName::new(d.uow.clone()),
            update_marketing_ok: auth::UpdateMarketingOk::new(d.uow.clone()),
            request_email_change: auth::RequestEmailChange::new(
                d.uow.clone(),
                (d.limiter.clone(), d.config.magic_link_hourly_cap),
                d.mailer.clone(),
                d.clock.clone(),
                d.config.session_secret.clone(),
                d.config.signup_allowed_domains.clone(),
            ),
            confirm_email_change: auth::ConfirmEmailChange::new(
                d.uow.clone(),
                d.limiter.clone(),
                d.mailer.clone(),
                d.config.web_base_url.clone(),
                d.clock.clone(),
                d.config.session_secret.clone(),
            ),
            delete_account: auth::DeleteAccount::new(
                d.uow.clone(),
                d.clock.clone(),
                d.mailer.clone(),
            ),
            passkeys: auth::Passkeys::new(d.uow.clone(), d.webauthn.clone(), d.clock.clone()),
        },
        orgs: orgs::Orgs {
            resolve_scope: orgs::ResolveOrgScope::new(d.uow.clone()),
            create_org: orgs::CreateOrg::new(d.uow.clone(), d.kek.clone(), d.limiter.clone()),
            list_orgs: orgs::ListOrgs::new(d.uow.clone()),
            get_org: orgs::GetOrg,
            update_org: orgs::UpdateOrg::new(d.uow.clone(), d.clock.clone()),
            delete_org: orgs::DeleteOrg::new(
                d.uow.clone(),
                d.clock.clone(),
                d.billing.clone(),
                d.config.stripe_configured(),
                (d.mailer.clone(), guard.clone()),
            ),
            is_owner_anywhere: orgs::IsOwnerAnywhere::new(d.uow.clone()),
            list_audit: orgs::ListAudit::new(d.uow.clone()),
            export_org: orgs::ExportOrg::new(d.uow.clone(), d.limiter.clone(), d.clock.clone()),
        },
        members: members::Members {
            list_members: members::ListMembers::new(d.uow.clone()),
            invite_member: members::InviteMember::new(
                d.uow.clone(),
                d.mailer.clone(),
                d.config.web_base_url.clone(),
                d.clock.clone(),
                gate.clone(),
                d.limiter.clone(),
            ),
            accept_invite: members::AcceptInvite::new(d.uow.clone(), d.clock.clone(), gate.clone()),
            remove_member: members::RemoveMember::new(d.uow.clone(), d.clock.clone()),
            list_invites: members::ListInvites::new(d.uow.clone(), d.clock.clone()),
            revoke_invite: members::RevokeInvite::new(d.uow.clone()),
            change_role: members::ChangeRole::new(d.uow.clone()),
        },
        findings: findings::Findings {
            list_findings: findings::ListFindings::new(d.uow.clone()),
            get_finding: findings::GetFinding::new(d.uow.clone()),
            change_finding_status: findings::ChangeFindingStatus::new(
                d.uow.clone(),
                d.clock.clone(),
                gate.clone(),
            ),
            report_explanation: findings::ReportExplanation::new(d.uow.clone()),
        },
        resources: resources::Resources {
            list_resources: resources::ListResources::new(d.uow.clone()),
            get_costs: resources::GetCosts::new(d.uow.clone()),
        },
        connections: connections::Connections {
            create_connection: connections::CreateConnection::new(
                d.uow.clone(),
                d.kek.clone(),
                d.registry.clone(),
                gate.clone(),
                connections::QuickCreate::new(&d.config),
            ),
            quick_create: connections::QuickCreate::new(&d.config),
            list_connections: connections::ListConnections::new(d.uow.clone()),
            get_connection: connections::GetConnection::new(d.uow.clone()),
            update_connection: connections::UpdateConnection::new(d.uow.clone(), d.clock.clone()),
            request_verify: connections::RequestVerify::new(
                d.uow.clone(),
                d.kek.clone(),
                dispatcher.clone(),
                d.clock.clone(),
            ),
            reconnect_link: connections::ReconnectLink::new(
                d.uow.clone(),
                d.kek.clone(),
                d.registry.clone(),
            ),
            disconnect_connection: connections::DisconnectConnection::new(
                d.uow.clone(),
                d.clock.clone(),
            ),
        },
        runs: runs::Runs {
            request_manual_scan: runs::RequestManualScan::new(
                d.uow.clone(),
                dispatcher.clone(),
                d.clock.clone(),
                gate.clone(),
            ),
            list_runs: runs::ListRuns::new(d.uow.clone()),
            get_run: runs::GetRun::new(d.uow.clone()),
            verify_connection: runs::VerifyConnection::new(
                d.uow.clone(),
                d.redis.clone(),
                d.kek.clone(),
                connectors,
                dispatcher.clone(),
                d.clock.clone(),
                gate.clone(),
            ),
            scheduler_tick: Arc::new(runs::SchedulerTick::new(
                d.scheduler_uow.clone(),
                dispatcher.clone(),
                gate.clone(),
            )),
            deliver_revoked_notice: runs::DeliverRevokedNotice::new(
                d.uow.clone(),
                d.redis.clone(),
                d.mailer.clone(),
                guard.clone(),
                d.config.web_base_url.clone(),
            ),
            operator_notice: runs::OperatorNotice::new(
                Arc::new(PgFailures(d.db.clone())),
                d.credit_tally.clone(),
                d.uow.clone(),
                d.redis.clone(),
                d.mailer.clone(),
                d.config.contact_to.clone(),
                d.config.operator_notice_frequency,
            ),
            contacts_export: runs::ContactsExport::new(
                Arc::new(PgContactRows(d.db.clone())),
                Arc::new(S3Store::new(&d.config.crm_export_bucket)),
                d.uow.clone(),
                d.redis.clone(),
                d.config.crm_export_enabled,
            ),
            dispatcher,
            scan_now: runs::ScanNow::new(d.uow.clone(), full_scan.clone(), d.clock.clone()),
            watch_scan: full_scan.clone().watch(),
            full_scan,
        },
        recipients: recipients(d, guard.clone()),
        integrations: integrations(d, gate.clone()),
        deliveries: deliveries(d, guard),
        oauth: oauth::OAuth {
            register_client: oauth::RegisterClient::new(
                d.uow.clone(),
                d.limiter.clone(),
                d.clock.clone(),
            ),
            start_authorization: oauth::StartAuthorization::new(
                d.uow.clone(),
                resolve_client.clone(),
                d.limiter.clone(),
                urls.resource.clone(),
            ),
            get_consent: oauth::GetConsent::new(d.uow.clone()),
            decide_consent: oauth::DecideConsent::new(d.uow.clone(), urls.issuer.clone()),
            exchange_code: oauth::ExchangeCode::new(d.uow.clone()),
            refresh_grant: oauth::RefreshGrant::new(d.uow.clone()),
            revoke_token: oauth::RevokeToken::new(d.uow.clone()),
            list_agents: oauth::ListAgents::new(d.uow.clone()),
            revoke_agent: oauth::RevokeAgent::new(d.uow.clone()),
            authenticate_bearer: oauth::AuthenticateBearer::new(
                d.uow.clone(),
                orgs::ResolveOrgScope::new(d.uow.clone()),
            ),
            touch_grant: oauth::TouchGrant::new(d.uow.clone()),
            resolve_client,
        },
    }
}

/// Every tool, the only registry of tool names: a new tool is one file and one line here.
pub fn build_tools(d: &Deps, a: &Actions) -> ToolRegistry {
    let web = || d.config.web_base_url.clone();
    let triage = |kind| -> Arc<dyn Tool> {
        Arc::new(tools::TriageFindingTool::new(
            kind,
            a.findings.change_finding_status.clone(),
            a.findings.get_finding.clone(),
            web(),
        ))
    };
    let tools: Vec<Arc<dyn Tool>> = vec![
        Arc::new(tools::ListConnectionsTool::new(
            a.connections.list_connections.clone(),
            a.runs.list_runs.clone(),
        )),
        Arc::new(tools::ListFindingsTool::new(
            a.findings.list_findings.clone(),
            web(),
        )),
        Arc::new(tools::GetFindingTool::new(
            a.findings.get_finding.clone(),
            web(),
        )),
        Arc::new(tools::ListResourcesTool::new(
            a.resources.list_resources.clone(),
        )),
        Arc::new(tools::GetScanTool::new(a.runs.get_run.clone())),
        Arc::new(tools::RunCheckTool::new(
            a.runs.request_manual_scan.clone(),
            d.clock.clone(),
        )),
        Arc::new(tools::GetCostAnomaliesTool::new(
            a.findings.list_findings.clone(),
            d.clock.clone(),
            web(),
        )),
        triage(tools::Triage::Accept),
        triage(tools::Triage::Snooze),
        triage(tools::Triage::Reopen),
        Arc::new(tools::ConnectCloudAccountTool::new(
            a.connections.create_connection.clone(),
            a.connections.quick_create.clone(),
        )),
        Arc::new(tools::VerifyConnectionTool::new(
            a.connections.request_verify.clone(),
            a.connections.get_connection.clone(),
        )),
    ];
    ToolRegistry::new(tools, d.uow.clone())
}

/// Every resource, the only registry of URIs.
pub fn build_resources(d: &Deps, a: &Actions) -> ResourceRegistry {
    let sources: Vec<Arc<dyn ResourceSource>> = vec![
        Arc::new(tools::resources::LatestScans::new(a.runs.list_runs.clone())),
        Arc::new(tools::resources::LatestInventory::new(
            a.resources.list_resources.clone(),
        )),
        Arc::new(tools::resources::OpenFindings::new(
            a.findings.list_findings.clone(),
            d.config.web_base_url.clone(),
        )),
    ];
    ResourceRegistry::new(sources, d.uow.clone())
}

/// Every prompt, the only registry of prompt names.
pub fn build_prompts(d: &Deps, a: &Actions) -> PromptRegistry {
    let list = || a.connections.list_connections.clone();
    let prompts: Vec<Arc<dyn Prompt>> = vec![
        Arc::new(tools::prompts::TriageOvernight::new(list())),
        Arc::new(tools::prompts::WeeklyPosture::new(list())),
        Arc::new(tools::prompts::FixFinding::new(
            a.findings.get_finding.clone(),
        )),
    ];
    PromptRegistry::new(prompts, d.uow.clone())
}

fn build_ai(d: &Deps, guard: Arc<recipients::MailGuard>) -> ai::Ai {
    let access = Arc::new(ai::AiAccess::new(
        d.uow.clone(),
        d.kek.clone(),
        d.models.clone(),
        Arc::new(crate::adapters::dns::SystemResolver),
        (
            ai::Notices::new(d.uow.clone(), d.mailer.clone(), guard),
            ai::DailyLimit::new(
                d.credit_tally.clone(),
                d.limiter.clone(),
                d.clock.clone(),
                d.config.ai_daily_credit_limit,
            ),
        ),
        d.clock.clone(),
        ai::AiSettings::new(&d.config),
    ));
    ai::Ai {
        set_ceiling: ai::SetCeiling::new(access.clone()),
        put_key: ai::PutKey::new(access.clone()),
        list_key_models: ai::ListKeyModels::new(access.clone()),
        patch_key: ai::PatchKey::new(access.clone()),
        delete_key: ai::DeleteKey::new(access.clone()),
        topup: ai::StartTopup::new(access.clone(), d.billing.clone()),
        explain: ai::ExplainFinding::new(d.uow.clone(), access.clone(), d.clock.clone()),
        chat_sessions: ai::ChatSessions::new(d.uow.clone(), d.clock.clone()),
        access,
    }
}

fn recipients(d: &Deps, guard: Arc<recipients::MailGuard>) -> recipients::Recipients {
    recipients::Recipients {
        list_recipients: recipients::ListRecipients::new(d.uow.clone()),
        create_recipient: recipients::CreateRecipient::new(
            d.uow.clone(),
            guard.clone(),
            d.mailer.clone(),
            &d.config.web_base_url,
            d.clock.clone(),
        ),
        delete_recipient: recipients::DeleteRecipient::new(d.uow.clone()),
        confirm_recipient: recipients::ConfirmRecipient::new(
            d.uow.clone(),
            guard.clone(),
            d.clock.clone(),
        ),
        unsubscribe: recipients::Unsubscribe::new(
            d.uow.clone(),
            d.config.unsubscribe_key(),
            d.clock.clone(),
        ),
        mail_guard: guard,
    }
}

fn integrations(d: &Deps, gate: billing::BillingGate) -> integrations::Integrations {
    let slack = integrations::SlackSettings {
        client_id: d.config.slack_client_id.clone(),
        client_secret: d.config.slack_client_secret.clone(),
        api_base_url: d.config.api_base_url.clone(),
    };
    integrations::Integrations {
        start_slack_install: integrations::StartSlackInstall::new(
            slack.clone(),
            d.uow.clone(),
            gate,
        ),
        finish_slack_install: integrations::FinishSlackInstall::new(
            d.uow.clone(),
            d.kek.clone(),
            d.slack.clone(),
            slack,
        ),
        list_slack_channels: integrations::ListSlackChannels::new(
            d.uow.clone(),
            d.kek.clone(),
            d.slack.clone(),
            d.clock.clone(),
        ),
        list_integrations: integrations::ListIntegrations::new(d.uow.clone()),
        delete_integration: integrations::DeleteIntegration::new(
            d.uow.clone(),
            d.kek.clone(),
            d.slack.clone(),
        ),
    }
}

fn deliveries(d: &Deps, guard: Arc<recipients::MailGuard>) -> deliveries::Deliveries {
    let kit = deliveries::Kit {
        uow: d.uow.clone(),
        redis: d.redis.clone(),
        kek: d.kek.clone(),
        mailer: d.mailer.clone(),
        slack: d.slack.clone(),
        guard,
        clock: d.clock.clone(),
        web_base_url: d.config.web_base_url.clone(),
        unsubscribe_key: d.config.unsubscribe_key().to_owned(),
        human_review_enabled: d.config.human_review_enabled,
    };
    deliveries::Deliveries {
        list_deliveries: deliveries::ListDeliveries::new(d.uow.clone()),
        get_delivery: deliveries::GetDelivery::new(d.uow.clone()),
        preview_briefing: deliveries::PreviewBriefing::new(
            d.uow.clone(),
            d.config.web_base_url.clone(),
            d.clock.clone(),
        ),
        deliver_briefing: deliveries::DeliverBriefing::new(kit.clone()),
        deliver_weekly: deliveries::DeliverWeekly::new(kit.clone()),
        deliver_alert: deliveries::DeliverAlert::new(kit.clone()),
        deliver_briefing_now: deliveries::DeliverBriefingNow::new(kit),
    }
}

/// The job runner with every job handler, the only registry of job kinds. The queue and
/// the job work share the state's one pool (`pool_size` with a worker).
pub fn worker(state: &AppState) -> WorkerRunner {
    let (runs, deliveries) = (&state.actions.runs, &state.actions.deliveries);
    // Scans and deliveries stop for a billing-gated organisation; verify and the global jobs never do.
    let skip = Arc::new(state.actions.billing.skip_gated.clone());
    let gated = |inner: Arc<dyn JobHandler>| -> Arc<dyn JobHandler> {
        Arc::new(BillingGated {
            inner,
            skip: skip.clone(),
        })
    };
    let handlers: Vec<Arc<dyn JobHandler>> = vec![
        Arc::new(VerifyJob(Arc::new(runs.verify_connection.clone()))),
        gated(Arc::new(FullScanJob(Arc::new(runs.full_scan.clone())))),
        gated(Arc::new(WatchScanJob(Arc::new(runs.watch_scan.clone())))),
        gated(Arc::new(DeliverBriefingJob(Arc::new(
            deliveries.deliver_briefing.clone(),
        )))),
        gated(Arc::new(DeliverWeeklyJob(Arc::new(
            deliveries.deliver_weekly.clone(),
        )))),
        gated(Arc::new(DeliverAlertJob(Arc::new(
            deliveries.deliver_alert.clone(),
        )))),
        Arc::new(RetentionJob(Arc::new(state.actions.retention.clone()))),
        Arc::new(BillingSyncJob(Arc::new(state.actions.billing.sync.clone()))),
        Arc::new(DeliverReviewNoticeJob(Arc::new(
            state.actions.human_reviews.deliver_notice.clone(),
        ))),
        Arc::new(DeliverRevokedNoticeJob(
            Arc::new(runs.deliver_revoked_notice.clone()),
            JobKind::DeliverRevokedNotice,
        )),
        Arc::new(DeliverRevokedNoticeJob(
            Arc::new(runs.deliver_revoked_notice.clone()),
            JobKind::DeliverClaimedNotice,
        )),
        Arc::new(DeliverRevokedNoticeJob(
            Arc::new(runs.deliver_revoked_notice.clone()),
            JobKind::DeliverScansFailingNotice,
        )),
        Arc::new(OperatorNoticeJob(Arc::new(runs.operator_notice.clone()))),
        Arc::new(ContactsExportJob(Arc::new(runs.contacts_export.clone()))),
    ];
    let source = Arc::new(PgQueue(state.db.clone()));
    WorkerRunner::new(source, handlers, &state.config, state.clock.clone())
}

/// The scheduler loop: the state's `SchedulerTick` every 60 s.
pub fn scheduler(state: &AppState) -> Scheduler {
    Scheduler {
        tick: state.actions.runs.scheduler_tick.clone(),
        every: Duration::from_secs(60),
    }
}

/// Health, `/v1` and `/openapi.json` on the shell's middleware stack (`middleware::stack`),
/// merged with OAuth, discovery and `/mcp` (behind its bearer layer) on the public one
/// (`middleware::public_stack`).
pub fn router(state: AppState) -> AppResult<Router> {
    state.config.api_ready().map_err(internal)?;
    let routes = controllers::health::routes()
        .merge(controllers::openapi::routes())
        .merge(controllers::staff::routes());
    #[cfg(feature = "test-support")]
    let routes = routes.merge(controllers::test_routes::routes());
    let shell = middleware::stack(routes.with_state(state.clone()), &state)?;
    let mcp = Router::new()
        .nest_service("/mcp", mcp::service(&state))
        .route_layer(from_fn_with_state(state.clone(), mcp::auth::layer));
    let public = controllers::oauth::routes()
        .with_state(state.clone())
        .merge(mcp);
    Ok(shell.merge(middleware::public_stack(public, &state)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_worker_process_gets_a_connection_per_job_plus_one() {
        let mut c = Config::from_vars(|k| (k == "APP_ENV").then(|| "test".into())).unwrap();
        (c.db_max_connections, c.worker_concurrency) = (2, 4);
        assert_eq!((pool_size(&c, false), pool_size(&c, true)), (2, 5));
        c.db_max_connections = 10;
        assert_eq!(pool_size(&c, true), 10);
    }
}
