package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// createKeyringSignInChangesTable creates, one row per user, when each
// account last lost or replaced a sign-in method it had for
// authenticator_changes.established_after, or its recovery codes: until
// that long after, it can't do so again. And when its first password was
// set from a session, which isn't established until that long after.
func createKeyringSignInChangesTable(ctx context.Context) error {
	return schema.Create(ctx, "keyring_sign_in_changes", func(table *schema.Blueprint) {
		table.ULID("id").Primary()
		owner(table, "keyring_sign_in_changes_owner_index")
		timestamp(table, "changed_at").Nullable().Index()
		timestamp(table, "password_set_at").Nullable().Index()
		timestamps(table)

		table.Unique("authenticatable_type", "authenticatable_id").Name("keyring_sign_in_changes_owner_unique")
	})
}
