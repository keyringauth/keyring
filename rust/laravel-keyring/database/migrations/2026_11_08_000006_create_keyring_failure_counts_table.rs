use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("keyring_failure_counts", |table| {
            table.ulid("id").primary();
            table.string("authenticatable_type");
            table.big_integer("authenticatable_id").unsigned();
            table.string("factor").length(64);
            // The authenticator's ID, or the factor's key for one with no
            // row of its own, like the password.
            table.string("authenticator").length(64);
            // Failures in a row from browsers the account hasn't signed in
            // from, and from those it has. Together they never pass the cap.
            table.integer("failures").unsigned().default(0);
            table.integer("known_failures").unsigned().default(0);
            // When each of the two was refused until the count is cleared.
            table.timestamp("locked_at").nullable();
            table.timestamp("known_locked_at").nullable();
            table.timestamps();

            table
                .index(["authenticatable_type", "authenticatable_id"])
                .name("keyring_failure_counts_owner_index");
            // One row per account and authenticator, so two first failures
            // at once can't each start a count.
            table
                .unique(["authenticatable_type", "authenticatable_id", "authenticator"])
                .name("keyring_failure_counts_authenticator_unique");
        })
        .await
}
