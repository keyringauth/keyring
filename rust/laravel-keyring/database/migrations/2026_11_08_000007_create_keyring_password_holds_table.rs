use laravel::db::AnyTransaction;

// Users held until they choose a new password, one row each, as the PHP
// package's `PasswordHolds` keeps them.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("keyring_password_holds", |table| {
            table.ulid("id").primary();
            table.string("authenticatable_type");
            table.big_integer("authenticatable_id").unsigned();
            table.string("reason").nullable();
            table.timestamps();

            table
                .index(["authenticatable_type", "authenticatable_id"])
                .name("keyring_password_holds_owner_index");
            table
                .unique(["authenticatable_type", "authenticatable_id"])
                .name("keyring_password_holds_owner_unique");
        })
        .await
}
