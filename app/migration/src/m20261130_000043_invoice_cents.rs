use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

// The last paid subscription invoice after discounts, before tax, for the weekly MRR line; a
// comped plan's $0 invoice counts $0. NULL until the next invoice is paid.
const UP: &str = "ALTER TABLE organisations ADD COLUMN invoice_cents bigint, \
  ADD COLUMN invoice_event_at timestamptz;";

const DOWN: &str =
    "ALTER TABLE organisations DROP COLUMN invoice_cents, DROP COLUMN invoice_event_at;";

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
