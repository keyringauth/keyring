use laravel::db::Transaction;

// When a user verified their address, for the tests whose users verify one.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("users", |table| {
            table.timestamp("email_verified_at").nullable();
        })
        .await
}
