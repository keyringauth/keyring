package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// addOriginToKeyringSessionsTable adds the record a session started on,
// kept on every record it moves to, so the session keeps its handle.
// Records from before it have none, and need none.
func addOriginToKeyringSessionsTable(ctx context.Context) error {
	return schema.Alter(ctx, "keyring_sessions", func(table *schema.Blueprint) {
		table.String("origin").Length(64).Nullable()
	})
}
