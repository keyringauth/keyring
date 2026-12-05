package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// createKeyringAuthenticatorsTable creates the sign-in methods each user
// has set up beyond a password: TOTP apps, passkeys and security keys,
// recovery codes and the rest.
func createKeyringAuthenticatorsTable(ctx context.Context) error {
	return schema.Create(ctx, "keyring_authenticators", func(table *schema.Blueprint) {
		table.ULID("id").Primary()
		owner(table, "keyring_authenticators_owner_index")
		table.String("factor").Length(64)
		table.String("name")
		table.Text("secret").Nullable()
		// WebAuthn allows longer IDs, but real keys stay well under this,
		// and it keeps the unique index within MySQL's limit.
		table.String("credential_id").Length(512).Nullable().Unique()
		table.Text("public_key").Nullable()
		table.BigInteger("sign_count").Unsigned().Default(0)
		table.UUID("aaguid").Nullable()
		// How the AAGUID was checked against a trusted root: the
		// attestation type. Null when it's only what the key reported.
		table.String("attestation").Length(16).Nullable()
		table.JSON("transports").Nullable()
		table.JSON("meta").Nullable()
		table.Boolean("is_default").Default(false)
		timestamp(table, "confirmed_at").Nullable()
		timestamp(table, "last_used_at").Nullable()
		timestamps(table)

		table.Index("authenticatable_type", "authenticatable_id", "factor").Name("keyring_authenticators_owner_factor_index")
	})
}
