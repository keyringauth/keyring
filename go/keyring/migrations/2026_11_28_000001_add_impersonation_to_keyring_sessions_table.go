package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// addImpersonationToKeyringSessionsTable adds who is signed in to a session
// as its user, for impersonation: their ID, the table it's one of, and the
// record of their own session, parked until they stop.
func addImpersonationToKeyringSessionsTable(ctx context.Context) error {
	return schema.Alter(ctx, "keyring_sessions", func(table *schema.Blueprint) {
		table.String("impersonator_id").Nullable()
		table.String("impersonator_type").Nullable()
		table.String("impersonator_session").Length(64).Nullable()
	})
}
