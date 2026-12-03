use laravel::db::AnyTransaction;

// The users table of a new Laravel app. Keyring's own tables come with its
// service provider's migrations.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            table.string("email").unique();
            table.timestamp("email_verified_at").nullable();
            table.string("password").nullable();
            table.string("remember_token").length(100).nullable();
            table.timestamps();
        })
        .await
}
