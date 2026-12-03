use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("keyring_authenticators", |table| {
            table.ulid("id").primary();
            table.string("authenticatable_type");
            table.big_integer("authenticatable_id").unsigned();
            table.string("factor").length(64);
            table.string("name");
            table.text("secret").nullable();
            // WebAuthn allows longer IDs, but real keys stay well under this,
            // and it keeps the unique index within MySQL's limit.
            table.string("credential_id").length(512).nullable().unique();
            table.text("public_key").nullable();
            table.big_integer("sign_count").unsigned().default(0);
            table.uuid("aaguid").nullable();
            // How the AAGUID was checked against a trusted root: the
            // attestation type. Null when it's only what the key reported.
            table.string("attestation").length(16).nullable();
            table.json("transports").nullable();
            table.json("meta").nullable();
            table.boolean("is_default").default(false);
            table.timestamp("confirmed_at").nullable();
            table.timestamp("last_used_at").nullable();
            table.timestamps();

            table
                .index(["authenticatable_type", "authenticatable_id"])
                .name("keyring_authenticators_owner_index");
            table
                .index(["authenticatable_type", "authenticatable_id", "factor"])
                .name("keyring_authenticators_owner_factor_index");
        })
        .await
}
