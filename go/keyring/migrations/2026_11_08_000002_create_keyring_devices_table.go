package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// createKeyringDevicesTable creates the browsers each user has signed in
// from, known by the device cookie, whose token is kept as its SHA-256.
func createKeyringDevicesTable(ctx context.Context) error {
	return schema.Create(ctx, "keyring_devices", func(table *schema.Blueprint) {
		table.ULID("id").Primary()
		owner(table, "keyring_devices_owner_index")
		table.String("token_hash").Length(64).Index()
		table.String("name").Nullable()
		table.Text("user_agent").Nullable()
		table.String("ip").Length(45).Nullable()
		table.JSON("location").Nullable()
		timestamp(table, "first_seen_at").Nullable()
		timestamp(table, "last_seen_at").Nullable()
		timestamp(table, "trusted_until").Nullable()
		timestamp(table, "revoked_at").Nullable()
		timestamps(table)

		table.Unique("authenticatable_type", "authenticatable_id", "token_hash").Name("keyring_devices_owner_token_unique")
	})
}
