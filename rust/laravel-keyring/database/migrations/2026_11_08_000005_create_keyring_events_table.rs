use laravel::db::AnyTransaction;

// The security log: what happened to each account, written as the PHP
// package's `SecurityLog` writes it.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("keyring_events", |table| {
            table.ulid("id").primary();
            table.nullable_morphs("authenticatable");
            table.string("type").length(64).index();
            table.string("severity").length(16).default("info");
            table.string("factor").length(64).nullable();
            table.string("device_id").length(26).nullable();
            table.string("ip").length(45).nullable();
            table.text("user_agent").nullable();
            // What one request wrote, read together.
            table.string("request_id").length(64).nullable().index();
            table.json("meta").nullable();
            table.timestamp("seen_at").nullable();
            table.timestamp("created_at").index();

            // Recent events of one type for a user, checked on every login.
            table
                .index([
                    "authenticatable_type",
                    "authenticatable_id",
                    "type",
                    "created_at",
                ])
                .name("keyring_events_owner_type_index");
        })
        .await
}
