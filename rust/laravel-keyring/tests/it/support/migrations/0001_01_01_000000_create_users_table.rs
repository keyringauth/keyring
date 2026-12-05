use laravel::db::AnyTransaction;

// The users table of a new Laravel app, with an `email` the tests' user
// provider fails for, to see what a failing provider leaves behind.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("email").unique();
            table.string("password").nullable();
            table.string("remember_token").length(100).nullable();
        })
        .await
}
