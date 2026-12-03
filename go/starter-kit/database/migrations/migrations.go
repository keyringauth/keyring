// Package migrations holds the application's own tables: the users,
// sessions, cache and password reset tables of a new Laravel application.
// Keyring adds its own.
package migrations

import (
	"go.laravel.com/cache"
	"go.laravel.com/db"
	"go.laravel.com/session"
)

// All are the application's migrations, which migrate runs in name order
// with Keyring's.
var All = []db.Migration{
	{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable},
	{Name: "0001_01_01_000001_create_sessions_table", Run: session.CreateTable},
	{Name: "0001_01_01_000002_create_cache_table", Run: cache.CreateTables},
	{Name: "0001_01_01_000003_create_password_reset_tokens_table", Run: createPasswordResetTokensTable},
}
