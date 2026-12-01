use laravel::db::AnyTransaction;

// When each account last lost or replaced a sign-in method it had for
// `authenticator_changes.established_after`, or its recovery codes: until
// that long after, it can't do so again. And when its first password was
// set from a session, which isn't established until that long after. One
// row per user, as the PHP package's table has it.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("keyring_sign_in_changes", |table| {
            table.ulid("id").primary();
            table.string("authenticatable_type");
            table.big_integer("authenticatable_id").unsigned();
            table.timestamp("changed_at").nullable().index();
            table.timestamp("password_set_at").nullable().index();
            table.timestamps();

            table
                .index(["authenticatable_type", "authenticatable_id"])
                .name("keyring_sign_in_changes_owner_index");
            table
                .unique(["authenticatable_type", "authenticatable_id"])
                .name("keyring_sign_in_changes_owner_unique");
        })
        .await
}
