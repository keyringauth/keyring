package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// createKeyringSessionsTable creates the session registry: a record for
// each signed-in session, with its times as Unix seconds.
//
// The PHP package names this table after keyring.sessions.table, on the
// connection keyring.sessions.connection names. Keyring for Go keeps it as
// keyring_sessions on the application's database, as those settings start.
func createKeyringSessionsTable(ctx context.Context) error {
	return schema.Create(ctx, "keyring_sessions", func(table *schema.Blueprint) {
		table.String("id").Length(64).Primary()
		table.String("user_id")
		table.String("user_type")
		table.String("guard")
		table.String("device_id").Length(26).Nullable().Index()
		table.TinyInteger("assurance").Unsigned().Default(0)
		table.String("ip").Length(45).Nullable()
		table.Text("user_agent").Nullable()
		table.Integer("authenticated_at").Unsigned()
		table.Integer("last_activity_at").Unsigned()
		table.Integer("expires_at").Unsigned().Index()
		table.Integer("revoked_at").Unsigned().Nullable()
		table.String("replaced_by").Length(64).Nullable()
		table.Integer("replaced_at").Unsigned().Nullable()
		table.Boolean("remembered").Default(false)

		table.Index("user_type", "user_id")
	})
}
