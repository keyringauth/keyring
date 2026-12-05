use laravel::db::AnyTransaction;

// When a user verified their address, for the tests whose users verify one.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("users", |table| {
            table.timestamp("email_verified_at").nullable();
        })
        .await
}
