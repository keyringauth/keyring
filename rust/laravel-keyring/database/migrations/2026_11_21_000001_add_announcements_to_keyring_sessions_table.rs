use laravel::db::AnyTransaction;

// What a sweep needs to announce every session that ends: when each record's
// end was announced, why it ended, how often a listener failed for it and
// when to try again.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("keyring_sessions", |table| {
            table.integer("announced_at").unsigned().nullable();
            table.string("end_reason").length(32).nullable();
            table.tiny_integer("announce_attempts").unsigned().default(0);
            table.integer("announce_after").unsigned().nullable();

            // What the sweep looks for, oldest first: records that expired,
            // records that idled out, and revocations not yet announced.
            table
                .index(["revoked_at", "replaced_by", "expires_at"])
                .name("keyring_sessions_sweep_expired_index");
            table
                .index(["revoked_at", "replaced_by", "remembered", "last_activity_at"])
                .name("keyring_sessions_sweep_idle_index");
            table
                .index(["announced_at", "revoked_at"])
                .name("keyring_sessions_sweep_unannounced_index");
        })
        .await?;

    // Records revoked before now count as announced, so the first sweep
    // doesn't announce them again.
    tx.query("UPDATE keyring_sessions SET announced_at = revoked_at WHERE revoked_at IS NOT NULL")
        .statement()
        .await?;

    Ok(())
}
