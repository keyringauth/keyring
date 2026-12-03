use laravel::db::AnyTransaction;

// Who is signed in to a session as its user, for impersonation: their ID,
// the table it's one of, and the record of their own session, parked until
// they stop.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("keyring_sessions", |table| {
            table.string("impersonator_id").nullable();
            table.string("impersonator_type").nullable();
            table.string("impersonator_session").length(64).nullable();
        })
        .await
}
