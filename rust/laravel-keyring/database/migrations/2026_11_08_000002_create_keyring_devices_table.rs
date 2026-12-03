use laravel::db::AnyTransaction;

// The browsers each account has signed in from, known by the device cookie,
// whose token is kept here as its SHA-256.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("keyring_devices", |table| {
            table.ulid("id").primary();
            table.string("authenticatable_type");
            table.big_integer("authenticatable_id").unsigned();
            table.string("token_hash").length(64).index();
            table.string("name").nullable();
            table.text("user_agent").nullable();
            table.string("ip").length(45).nullable();
            table.json("location").nullable();
            table.timestamp("first_seen_at").nullable();
            table.timestamp("last_seen_at").nullable();
            table.timestamp("trusted_until").nullable();
            table.timestamp("revoked_at").nullable();
            table.timestamps();

            table
                .index(["authenticatable_type", "authenticatable_id"])
                .name("keyring_devices_owner_index");
            table
                .unique(["authenticatable_type", "authenticatable_id", "token_hash"])
                .name("keyring_devices_owner_token_unique");
        })
        .await
}
