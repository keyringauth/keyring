package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// createKeyringPendingChangesTable creates the email changes waiting to be
// confirmed, and the records that let one be undone afterwards: the
// addresses encrypted, the previous one's keyed hash beside it so it can be
// found while it's reserved, and the tokens as SHA-256 hashes.
func createKeyringPendingChangesTable(ctx context.Context) error {
	return schema.Create(ctx, "keyring_pending_changes", func(table *schema.Blueprint) {
		table.ULID("id").Primary()
		owner(table, "keyring_pending_changes_owner_index")
		table.String("attribute").Length(64)
		table.Text("value")
		table.Text("previous_value").Nullable()
		table.String("previous_value_hash").Length(64).Nullable().Index()
		table.String("confirm_token").Length(64)
		table.String("current_token").Length(64).Nullable()
		table.String("revert_token").Length(64)
		timestamp(table, "confirmed_at").Nullable()
		timestamp(table, "current_confirmed_at").Nullable()
		timestamp(table, "applied_at").Nullable()
		timestamp(table, "reverted_at").Nullable()
		timestamp(table, "cancelled_at").Nullable()
		timestamp(table, "signed_in_at").Nullable()
		timestamp(table, "expires_at")
		timestamp(table, "revertable_until").Nullable()
		timestamps(table)
	})
}
