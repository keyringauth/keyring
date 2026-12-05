use laravel::db::AnyTransaction;

// The password reset tokens of a new Laravel app, which the PHP contract app
// has too, and Keyring's password resets keep their links in.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("password_reset_tokens", |table| {
            table.string("email").primary();
            table.string("token");
            table.timestamp("created_at").nullable();
        })
        .await
}
