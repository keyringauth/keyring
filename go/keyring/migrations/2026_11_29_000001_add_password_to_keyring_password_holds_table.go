package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// addPasswordToKeyringPasswordHoldsTable adds the hash of the password a
// hold was placed over, so a change away from it and straight back doesn't
// count as a new one, and when the hold was lifted, so that's still known
// for a while after the password changes.
func addPasswordToKeyringPasswordHoldsTable(ctx context.Context) error {
	return schema.Alter(ctx, "keyring_password_holds", func(table *schema.Blueprint) {
		table.String("password").Nullable()
		timestamp(table, "lifted_at").Nullable().Index()
	})
}
