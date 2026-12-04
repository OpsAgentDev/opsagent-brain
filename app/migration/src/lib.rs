#![allow(elided_lifetimes_in_paths)]
#![allow(clippy::wildcard_imports)]
pub use sea_orm_migration::prelude::*;

mod m20261022_000001_tenancy;
mod m20261022_000002_connections;
mod m20261022_000003_ledger;
mod m20261022_000004_inventory;
mod m20261022_000005_audit;
mod m20261022_000006_finding_stability;
mod m20261022_000007_customer_finding_events;
mod m20261022_000008_deliveries;
mod m20261022_000009_email_suppressions;
mod m20261022_000010_delivery_status;
mod m20261023_000011_jobs;
mod m20261024_000012_oauth;
mod m20261024_000013_magic_link_return_to;
mod m20261027_000014_waitlist;
mod m20261028_000015_contact;
mod m20261028_000016_sign_in;
mod m20261028_000017_urgent_alerts;
mod m20261028_000018_resource_history_run_idx;
mod m20261028_000019_retention;
mod m20261028_000020_audit_purge;
mod m20261029_000021_billing;
mod m20261030_000022_dashboard_ai;
mod m20261031_000023_ai_connections;
mod m20261102_000024_human_reviews;
mod m20261103_000025_human_review_payment;
mod m20261106_000026_magic_link_name;
mod m20261109_000027_findings_list_order;
mod m20261109_000028_cancel_at_period_end;
mod m20261109_000029_waitlist_announced;
mod m20261110_000030_user_deleted_at;
mod m20261110_000031_waitlist_verified;
mod m20261113_000032_user_terms_accepted_at;
mod m20261116_000033_session_user_id;
mod m20261117_000034_delivery_fallback_reason;
mod m20261118_000035_oauth_grant_scope;
mod m20261121_000038_audit_org_time_index;
mod m20261121_000039_magic_link_new_email;
mod m20261123_000040_org_signup_source;
mod m20261123_000041_user_marketing_ok;
mod m20261128_000042_cost_daily;
mod m20261130_000043_invoice_cents;
mod m20261204_000044_billing_exempt;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20261022_000001_tenancy::Migration),
            Box::new(m20261022_000002_connections::Migration),
            Box::new(m20261022_000003_ledger::Migration),
            Box::new(m20261022_000004_inventory::Migration),
            Box::new(m20261022_000005_audit::Migration),
            Box::new(m20261022_000006_finding_stability::Migration),
            Box::new(m20261022_000007_customer_finding_events::Migration),
            Box::new(m20261022_000008_deliveries::Migration),
            Box::new(m20261022_000009_email_suppressions::Migration),
            Box::new(m20261022_000010_delivery_status::Migration),
            Box::new(m20261023_000011_jobs::Migration),
            Box::new(m20261024_000012_oauth::Migration),
            Box::new(m20261024_000013_magic_link_return_to::Migration),
            Box::new(m20261027_000014_waitlist::Migration),
            Box::new(m20261028_000015_contact::Migration),
            Box::new(m20261028_000016_sign_in::Migration),
            Box::new(m20261028_000017_urgent_alerts::Migration),
            Box::new(m20261028_000018_resource_history_run_idx::Migration),
            Box::new(m20261028_000019_retention::Migration),
            Box::new(m20261028_000020_audit_purge::Migration),
            Box::new(m20261029_000021_billing::Migration),
            Box::new(m20261030_000022_dashboard_ai::Migration),
            Box::new(m20261031_000023_ai_connections::Migration),
            Box::new(m20261102_000024_human_reviews::Migration),
            Box::new(m20261103_000025_human_review_payment::Migration),
            Box::new(m20261106_000026_magic_link_name::Migration),
            Box::new(m20261109_000027_findings_list_order::Migration),
            Box::new(m20261109_000028_cancel_at_period_end::Migration),
            Box::new(m20261109_000029_waitlist_announced::Migration),
            Box::new(m20261110_000030_user_deleted_at::Migration),
            Box::new(m20261110_000031_waitlist_verified::Migration),
            Box::new(m20261113_000032_user_terms_accepted_at::Migration),
            Box::new(m20261116_000033_session_user_id::Migration),
            Box::new(m20261117_000034_delivery_fallback_reason::Migration),
            Box::new(m20261118_000035_oauth_grant_scope::Migration),
            Box::new(m20261121_000038_audit_org_time_index::Migration),
            Box::new(m20261121_000039_magic_link_new_email::Migration),
            Box::new(m20261123_000040_org_signup_source::Migration),
            Box::new(m20261123_000041_user_marketing_ok::Migration),
            Box::new(m20261128_000042_cost_daily::Migration),
            Box::new(m20261130_000043_invoice_cents::Migration),
            Box::new(m20261204_000044_billing_exempt::Migration),
            // inject-above (do not remove this comment)
        ]
    }
}
