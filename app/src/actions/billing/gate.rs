//! Billing gating (billing.md, Gating; PRD 7.9), all of it off unless `BILLING_ENFORCED`: an
//! organisation not in good standing is read-only and gets no scheduled work, a trial has one
//! billable connection, and a tier's member and integration limits hold for new ones.
use std::sync::Arc;

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use opsagent_core::{
    billing::{plan_limits, BillingStatus, PlanLimits},
    connection::{Connection, ConnectionStatus as S},
    repo::Clock,
};
use uuid::Uuid;

use crate::{
    actions::uow::Repos,
    error::{AppError, AppResult},
};

pub const BILLING_REQUIRED: &str = "billing_required";
pub const TRIAL_LIMIT: &str = "trial_limit";
pub const PLAN_LIMIT: &str = "plan_limit";

fn payment_required(code: &'static str, detail: &str) -> AppError {
    AppError::Refused {
        status: StatusCode::PAYMENT_REQUIRED,
        code,
        detail: detail.into(),
    }
}

/// An organisation's members and active integrations, against its tier's limits.
pub(super) struct Usage {
    pub members: usize,
    pub integrations: usize,
}

impl Usage {
    pub async fn of(repos: &dyn Repos, organisation_id: Uuid) -> AppResult<Self> {
        let members = repos.orgs().members(organisation_id).await?.len();
        let integrations = repos.integrations().list(organisation_id).await?;
        let integrations = integrations.iter().filter(|i| i.status == "active").count();
        Ok(Self {
            members,
            integrations,
        })
    }

    /// More members or active integrations than `l` allows.
    pub fn over(&self, l: PlanLimits) -> bool {
        let over = |cap: Option<u32>, n: usize| cap.is_some_and(|c| n > c as usize);
        over(l.members, self.members) || over(l.integrations, self.integrations)
    }
}

/// What a plan-limit check is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seat {
    /// A new invite: members plus pending invites must stay under the member limit.
    Invite,
    /// An accepted invite: members must stay under the member limit.
    Member,
    /// A Slack install: it replaces the one Slack integration, so only "already over" refuses.
    Integration,
}

/// The checks take the repositories to read from, so a caller can run them inside its
/// transaction (`AcceptInvite`, the verify outcome) or on the pool.
#[derive(Clone)]
pub struct BillingGate {
    enforced: bool,
    clock: Arc<dyn Clock>,
}

impl BillingGate {
    pub fn new(enforced: bool, clock: Arc<dyn Clock>) -> Self {
        Self { enforced, clock }
    }

    pub fn enforced(&self) -> bool {
        self.enforced
    }

    /// `true` when the organisation's scans, deliveries and writes are stopped: enforced and
    /// not in good standing (`OrgBilling::in_good_standing`, which an exempt organisation
    /// always is).
    pub async fn gated(&self, r: &dyn Repos, organisation_id: Uuid) -> AppResult<bool> {
        if !self.enforced {
            return Ok(false);
        }
        let b = r.billing().billing(organisation_id).await?;
        Ok(!b.in_good_standing(self.clock.now()))
    }

    /// 402 `billing_required` when `gated`.
    pub async fn require_writable(&self, r: &dyn Repos, organisation_id: Uuid) -> AppResult<()> {
        match self.gated(r, organisation_id).await? {
            true => Err(payment_required(
                BILLING_REQUIRED,
                "This organisation is read-only until billing is set up.",
            )),
            false => Ok(()),
        }
    }

    /// The trial's stored period start when enforced and trialing (`None` otherwise).
    async fn trial_since(
        &self,
        r: &dyn Repos,
        organisation_id: Uuid,
    ) -> AppResult<Option<DateTime<Utc>>> {
        if !self.enforced {
            return Ok(None);
        }
        let b = r.billing().billing(organisation_id).await?;
        if b.exempt || b.status != BillingStatus::Trialing {
            return Ok(None);
        }
        let since = b.subscription.and_then(|s| s.current_period_start);
        Ok(Some(since.unwrap_or_else(|| self.clock.now())))
    }

    /// `true` when connecting `account` (`provider:account`) would make the trialing
    /// organisation pay for more than one distinct account this period; reconnecting the
    /// account it already has is allowed.
    pub async fn trial_refuses_account(
        &self,
        r: &dyn Repos,
        organisation_id: Uuid,
        account: &str,
    ) -> AppResult<bool> {
        let Some(since) = self.trial_since(r, organisation_id).await? else {
            return Ok(false);
        };
        let mut paid = r
            .billing()
            .billable_accounts(organisation_id, Some(since))
            .await?;
        paid.retain(|a| a != account);
        Ok(!paid.is_empty())
    }

    /// 402 `trial_limit` when the trialing organisation already has a live connection
    /// (`connected`, `degraded`, `revoked`, or one still `pending` or `verifying`).
    pub async fn require_connection_room(
        &self,
        r: &dyn Repos,
        organisation_id: Uuid,
    ) -> AppResult<()> {
        if self.trial_since(r, organisation_id).await?.is_none() {
            return Ok(());
        }
        let live = |c: &Connection| {
            matches!(
                c.status,
                S::Connected | S::Degraded | S::Revoked | S::Pending | S::Verifying
            )
        };
        match r
            .connections()
            .list(organisation_id)
            .await?
            .iter()
            .any(live)
        {
            true => Err(trial_limit()),
            false => Ok(()),
        }
    }

    /// 402 `plan_limit` when the organisation is over its tier's member or integration limit,
    /// or `seat` would take it past its member limit.
    pub async fn require_plan_room(
        &self,
        r: &dyn Repos,
        organisation_id: Uuid,
        seat: Seat,
    ) -> AppResult<()> {
        if !self.enforced {
            return Ok(());
        }
        let b = r.billing().billing(organisation_id).await?;
        if b.exempt {
            return Ok(());
        }
        let Some(limits) = b.subscription.and_then(|s| s.tier).map(plan_limits) else {
            return Ok(());
        };
        let u = Usage::of(r, organisation_id).await?;
        let seats = match seat {
            Seat::Invite => {
                let pending = r.orgs().pending_invites(organisation_id, self.clock.now());
                Some(u.members + pending.await? as usize)
            }
            Seat::Member => Some(u.members),
            Seat::Integration => None,
        };
        let full = seats.is_some_and(|n| limits.members.is_some_and(|c| n >= c as usize));
        match u.over(limits) || full {
            true => Err(payment_required(
                PLAN_LIMIT,
                "Your plan's member or integration limit is reached; upgrade to add more.",
            )),
            false => Ok(()),
        }
    }
}

/// 402 `trial_limit`.
pub fn trial_limit() -> AppError {
    payment_required(
        TRIAL_LIMIT,
        "A trial covers one connection; subscribe to add more.",
    )
}

#[cfg(test)]
mod tests {
    use opsagent_core::billing::{BillingRepo, BillingStatus, SubscriptionState, Tier};

    use super::*;
    use crate::{
        actions::orgs::test_support::owned_org,
        adapters::memory::{FixedClock, MemStore},
    };

    fn gate(enforced: bool) -> BillingGate {
        BillingGate::new(enforced, Arc::new(FixedClock(Utc::now())))
    }

    async fn org(store: &MemStore) -> Uuid {
        owned_org(store, "boss@example.com", "Acme").await.1.id
    }

    /// An organisation whose subscription is `status` on `tier`.
    async fn subscribe(store: &MemStore, org: Uuid, status: BillingStatus, tier: Tier) {
        let sub = SubscriptionState {
            subscription_id: "sub_1".into(),
            status,
            tier: Some(tier),
            quantity: 1,
            trial_ends_at: None,
            current_period_start: Some(Utc::now()),
            current_period_end: None,
            cancel_at_period_end: false,
        };
        store
            .apply_subscription(org, &sub, Utc::now())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn exempt_is_never_gated_and_has_no_limits() {
        let store = MemStore::default();
        let id = org(&store).await;
        let g = gate(true);
        assert!(
            g.gated(&store, id).await.unwrap(),
            "status none is read-only"
        );
        assert!(g.require_writable(&store, id).await.is_err());

        store.set_exempt(id, true).await.unwrap();
        assert!(!g.gated(&store, id).await.unwrap());
        g.require_writable(&store, id).await.unwrap();
        g.require_connection_room(&store, id).await.unwrap();
        g.require_plan_room(&store, id, Seat::Invite).await.unwrap();
        assert!(!g.trial_refuses_account(&store, id, "aws:2").await.unwrap());
        // The stored billing state is untouched.
        let b = BillingRepo::billing(&store, id).await.unwrap();
        assert_eq!(b.status, BillingStatus::None);
        assert!(b.subscription.is_none() && b.customer_id.is_none());

        store.set_exempt(id, false).await.unwrap();
        assert!(
            g.gated(&store, id).await.unwrap(),
            "clearing restores the gate"
        );
    }

    #[tokio::test]
    async fn exempt_skips_the_trial_and_plan_limits_of_a_subscription() {
        let store = MemStore::default();
        let id = org(&store).await;
        let g = gate(true);
        for (status, tier) in [
            (BillingStatus::Trialing, Tier::Team),
            (BillingStatus::Active, Tier::Starter),
            (BillingStatus::Canceled, Tier::Starter),
        ] {
            subscribe(&store, id, status, tier).await;
            store.set_exempt(id, true).await.unwrap();
            assert!(!g.gated(&store, id).await.unwrap(), "{status:?}");
            g.require_connection_room(&store, id).await.unwrap();
            g.require_plan_room(&store, id, Seat::Member).await.unwrap();
        }
    }

    #[tokio::test]
    async fn the_flag_is_a_no_op_while_billing_is_not_enforced() {
        let store = MemStore::default();
        let id = org(&store).await;
        store.set_exempt(id, true).await.unwrap();
        assert!(!gate(false).gated(&store, id).await.unwrap());
    }

    #[tokio::test]
    async fn set_exempt_refuses_an_unknown_organisation() {
        let err = MemStore::default().set_exempt(Uuid::new_v4(), true).await;
        assert!(matches!(err, Err(opsagent_core::repo::RepoError::NotFound)));
    }
}
