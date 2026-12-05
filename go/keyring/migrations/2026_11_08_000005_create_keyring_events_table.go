package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// createKeyringEventsTable creates the security log: what happened to each
// account, and to sign-in attempts that named none.
func createKeyringEventsTable(ctx context.Context) error {
	return schema.Create(ctx, "keyring_events", func(table *schema.Blueprint) {
		table.ULID("id").Primary()
		table.NullableMorphs("authenticatable")
		table.String("type").Length(64).Index()
		table.String("severity").Length(16).Default("info")
		table.String("factor").Length(64).Nullable()
		table.String("device_id").Length(26).Nullable()
		table.String("ip").Length(45).Nullable()
		table.Text("user_agent").Nullable()
		// What one request wrote, read together.
		table.String("request_id").Length(64).Nullable().Index()
		table.JSON("meta").Nullable()
		timestamp(table, "seen_at").Nullable()
		timestamp(table, "created_at").Index()

		// Recent events of one type for a user, checked on every login.
		table.Index("authenticatable_type", "authenticatable_id", "type", "created_at").Name("keyring_events_owner_type_index")
	})
}
