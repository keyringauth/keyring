use laravel::db::AnyTransaction;

// The hash of the password a hold was placed over, so a change away from it
// and straight back doesn't count as a new one, and when the hold was
// lifted, so that's still known for a while after the password changes.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("keyring_password_holds", |table| {
            table.string("password").nullable();
            table.timestamp("lifted_at").nullable();

            table
                .index(["lifted_at"])
                .name("keyring_password_holds_lifted_at_index");
        })
        .await
}
