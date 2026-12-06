use laravel::db::AnyTransaction;

// A handle the user signs in with, for the tests whose provider finds users
// by it rather than by their address.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("users", |table| {
            table.string("handle").nullable();
        })
        .await
}
