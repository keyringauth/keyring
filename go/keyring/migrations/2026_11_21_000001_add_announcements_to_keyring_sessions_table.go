package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// addAnnouncementsToKeyringSessionsTable adds what a sweep needs to announce
// every session that ends: when each record's end was announced, why it
// ended, how often a listener failed for it and when to try again.
func addAnnouncementsToKeyringSessionsTable(ctx context.Context) error {
	err := schema.Alter(ctx, "keyring_sessions", func(table *schema.Blueprint) {
		table.Integer("announced_at").Unsigned().Nullable()
		table.String("end_reason").Length(32).Nullable()
		table.TinyInteger("announce_attempts").Unsigned().Default(0)
		table.Integer("announce_after").Unsigned().Nullable()

		// What the sweep looks for, oldest first: records that expired,
		// records that idled out, and revocations not yet announced.
		table.Index("revoked_at", "replaced_by", "expires_at").Name("keyring_sessions_sweep_expired_index")
		table.Index("revoked_at", "replaced_by", "remembered", "last_activity_at").Name("keyring_sessions_sweep_idle_index")
		table.Index("announced_at", "revoked_at").Name("keyring_sessions_sweep_unannounced_index")
	})
	if err != nil {
		return err
	}

	// Records revoked before now count as announced, so the first sweep
	// doesn't announce them again.
	_, err = db.Exec(ctx, "update keyring_sessions set announced_at = revoked_at where revoked_at is not null")

	return err
}
