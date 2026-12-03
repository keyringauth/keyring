use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("keyring_sessions", |table| {
            table.string("id").length(64).primary();
            table.string("user_id");
            table.string("user_type");
            table.string("guard");
            table.string("device_id").length(26).nullable().index();
            table.tiny_integer("assurance").unsigned().default(0);
            table.string("ip").length(45).nullable();
            table.text("user_agent").nullable();
            table.integer("authenticated_at").unsigned();
            table.integer("last_activity_at").unsigned();
            table.integer("expires_at").unsigned().index();
            table.integer("revoked_at").unsigned().nullable();
            table.string("replaced_by").length(64).nullable();
            table.integer("replaced_at").unsigned().nullable();
            table.boolean("remembered").default(false);

            table.index(["user_type", "user_id"]);
        })
        .await
}
