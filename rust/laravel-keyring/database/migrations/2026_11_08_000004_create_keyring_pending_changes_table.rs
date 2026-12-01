use laravel::db::AnyTransaction;

// Email changes waiting for confirmation, and the record that lets one be
// undone afterwards, as the PHP package's `PendingChange` keeps them: the
// addresses encrypted, the previous one's keyed hash beside it so it can be
// found while it's reserved, and the tokens as SHA-256 hashes.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("keyring_pending_changes", |table| {
            table.ulid("id").primary();
            table.string("authenticatable_type");
            table.big_integer("authenticatable_id").unsigned();
            table.string("attribute").length(64);
            table.text("value");
            table.text("previous_value").nullable();
            table
                .string("previous_value_hash")
                .length(64)
                .nullable()
                .index();
            table.string("confirm_token").length(64);
            table.string("current_token").length(64).nullable();
            table.string("revert_token").length(64);
            table.timestamp("confirmed_at").nullable();
            table.timestamp("current_confirmed_at").nullable();
            table.timestamp("applied_at").nullable();
            table.timestamp("reverted_at").nullable();
            table.timestamp("cancelled_at").nullable();
            table.timestamp("signed_in_at").nullable();
            table.timestamp("expires_at");
            table.timestamp("revertable_until").nullable();
            table.timestamps();

            table
                .index(["authenticatable_type", "authenticatable_id"])
                .name("keyring_pending_changes_owner_index");
        })
        .await
}
