use laravel::db::AnyTransaction;

// laravel/passkeys' table, as its migration makes it, for the import tests.
// Made here rather than in a test, as MySQL commits the test's transaction
// on a CREATE TABLE.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("passkeys", |table| {
            table.id();
            table.foreign_id("user_id");
            table.string("name");
            table.string("credential_id");
            table.json("credential");
            table.timestamp("last_used_at").nullable();
            table.timestamps();
        })
        .await
}
