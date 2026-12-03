package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// createKeyringPasswordHoldsTable creates the users held until they choose a
// new password, one row each.
func createKeyringPasswordHoldsTable(ctx context.Context) error {
	return schema.Create(ctx, "keyring_password_holds", func(table *schema.Blueprint) {
		table.ULID("id").Primary()
		owner(table, "keyring_password_holds_owner_index")
		table.String("reason").Nullable()
		timestamps(table)

		table.Unique("authenticatable_type", "authenticatable_id").Name("keyring_password_holds_owner_unique")
	})
}
