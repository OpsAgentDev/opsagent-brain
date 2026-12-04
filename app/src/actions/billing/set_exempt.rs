//! Staff sets or clears an organisation's billing-exempt flag (billing.md items 19 to 21).
use std::sync::Arc;

use opsagent_core::audit::AuditEntry;
use serde_json::json;

use crate::{
    actions::uow::UnitOfWork,
    error::{AppError, AppResult},
};

/// The audit action of a flag change.
pub const AUDIT_ACTION: &str = "billing.exempt_set";

/// Sets `billing_exempt` on a live organisation, found by slug, with a `billing.exempt_set`
/// audit row (organisation and new value, no secret) in the same transaction. Nothing else of
/// the billing state changes.
pub struct SetBillingExempt {
    uow: Arc<dyn UnitOfWork>,
}

impl SetBillingExempt {
    pub fn new(uow: Arc<dyn UnitOfWork>) -> Self {
        Self { uow }
    }

    /// `NotFound` for an unknown or deleted organisation.
    pub async fn run(&self, slug: &str, exempt: bool) -> AppResult<()> {
        let tx = self.uow.begin().await?;
        let org = tx.orgs().by_slug(slug).await?;
        let org = org.ok_or(AppError::NotFound)?;
        tx.billing().set_exempt(org.id, exempt).await?;
        let target = ("organisation", org.id.to_string());
        let entry = AuditEntry::system(org.id, AUDIT_ACTION, target, "success");
        tx.audit()
            .record(entry.with_meta(json!({ "exempt": exempt })))
            .await?;
        tx.commit().await?;
        tracing::info!(organisation_id = %org.id, exempt, "billing exempt flag set");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use opsagent_core::{audit::Actor, billing::BillingRepo};

    use super::*;
    use crate::{actions::orgs::test_support::owned_org, adapters::memory::MemStore};

    #[tokio::test]
    async fn sets_and_clears_the_flag_with_one_audit_row_each() {
        let store = MemStore::default();
        let (_, org) = owned_org(&store, "boss@example.com", "Acme").await;
        let set = SetBillingExempt::new(Arc::new(store.clone()));
        set.run(&org.slug, true).await.unwrap();
        assert!(BillingRepo::billing(&store, org.id).await.unwrap().exempt);
        set.run(&org.slug, false).await.unwrap();
        assert!(!BillingRepo::billing(&store, org.id).await.unwrap().exempt);
        let rows: Vec<_> = store
            .audit_entries()
            .into_iter()
            .filter(|e| e.action == AUDIT_ACTION)
            .collect();
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[0].organisation_id, Some(org.id));
        assert_eq!(rows[0].actor, Actor::System);
        assert_eq!(rows[0].meta, json!({ "exempt": true }));
        assert_eq!(rows[1].meta, json!({ "exempt": false }));
    }

    #[tokio::test]
    async fn an_unknown_organisation_changes_and_audits_nothing() {
        let store = MemStore::default();
        let set = SetBillingExempt::new(Arc::new(store.clone()));
        let err = set.run("no-such-org", true).await.unwrap_err();
        assert!(matches!(err, AppError::NotFound), "{err:?}");
        assert!(store.audit_entries().is_empty());
    }
}
