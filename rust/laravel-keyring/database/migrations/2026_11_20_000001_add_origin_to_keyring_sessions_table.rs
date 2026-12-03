use laravel::db::AnyTransaction;

// The record a session started on, kept on every record it moves to, so the
// session keeps its handle. Records from before it have none, and need none.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("keyring_sessions", |table| {
            table.string("origin").length(64).nullable();
        })
        .await
}
