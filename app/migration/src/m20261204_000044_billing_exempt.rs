use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

// Billing-exempt organisations (billing.md items 19 to 23): only staff set it, through
// `PUT /v1/staff/orgs/{org}/billing-exempt`. An exempt organisation is never gated.
const UP: &str =
    "ALTER TABLE organisations ADD COLUMN billing_exempt boolean NOT NULL DEFAULT false;";

const DOWN: &str = "ALTER TABLE organisations DROP COLUMN billing_exempt;";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        m.get_connection().execute_unprepared(UP).await.map(|_| ())
    }

    async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
        m.get_connection()
            .execute_unprepared(DOWN)
            .await
            .map(|_| ())
    }
}
