use laravel::db::AnyTransaction;

// laravel/passkeys' table, empty, for the import test that leaves a passkey
// behind in it. Made here rather than in the test, as MySQL commits the
// test's transaction on a CREATE TABLE.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("passkeys", |table| {
            table.id();
            table.string("name");
        })
        .await
}
