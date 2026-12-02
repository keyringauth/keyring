package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// createKeyringFailureCountsTable creates the counts of failed attempts in a
// row at each of an account's authenticators.
func createKeyringFailureCountsTable(ctx context.Context) error {
	return schema.Create(ctx, "keyring_failure_counts", func(table *schema.Blueprint) {
		table.ULID("id").Primary()
		owner(table, "keyring_failure_counts_owner_index")
		table.String("factor").Length(64)
		// The authenticator's ID, or the factor's key for one with no row
		// of its own, like the password.
		table.String("authenticator").Length(64)
		// Failures in a row from browsers the account hasn't signed in
		// from, and from those it has. Together they never pass the cap.
		table.Integer("failures").Unsigned().Default(0)
		table.Integer("known_failures").Unsigned().Default(0)
		// When each of the two was refused until the count is cleared.
		timestamp(table, "locked_at").Nullable()
		timestamp(table, "known_locked_at").Nullable()
		timestamps(table)

		// One row per account and authenticator, so two first failures at
		// once can't each start a count.
		table.Unique("authenticatable_type", "authenticatable_id", "authenticator").Name("keyring_failure_counts_authenticator_unique")
	})
}
