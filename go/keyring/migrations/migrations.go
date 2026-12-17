// Package migrations holds Keyring's tables, one migration for each of the
// PHP package's, under the same names, so a database that either side
// migrated has the same tables: the same columns, types, lengths,
// nullability, defaults, indexes and index names, on SQLite, PostgreSQL
// and MySQL 8.4 (on MySQL, Laravel for Go's Timestamp creates datetime
// columns where PHP creates timestamp; Keyring reads and writes either).
// MariaDB's uuid type isn't checked yet.
//
// Keyring registers them itself, so an application's migrate runs them with
// its own. A database the PHP package migrated already has them in its
// migrations table, under these names, so migrate skips them there. One is
// the Go port's own: Laravel's password_reset_tokens, which a PHP
// application has from Laravel's first migration and a Laravel for Go one
// doesn't, created only where it's missing.
package migrations

import (
	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// All are Keyring's migrations, which Keyring registers with the
// application.
var All = []db.Migration{
	{Name: "2026_11_08_000001_create_keyring_authenticators_table", Run: createKeyringAuthenticatorsTable},
	{Name: "2026_11_08_000002_create_keyring_devices_table", Run: createKeyringDevicesTable},
	{Name: "2026_11_08_000003_create_keyring_sessions_table", Run: createKeyringSessionsTable},
	{Name: "2026_11_08_000004_create_keyring_pending_changes_table", Run: createKeyringPendingChangesTable},
	{Name: "2026_11_08_000005_create_keyring_events_table", Run: createKeyringEventsTable},
	{Name: "2026_11_08_000006_create_keyring_failure_counts_table", Run: createKeyringFailureCountsTable},
	{Name: "2026_11_08_000007_create_keyring_password_holds_table", Run: createKeyringPasswordHoldsTable},
	{Name: "2026_11_20_000001_add_origin_to_keyring_sessions_table", Run: addOriginToKeyringSessionsTable},
	{Name: "2026_11_21_000001_add_announcements_to_keyring_sessions_table", Run: addAnnouncementsToKeyringSessionsTable},
	{Name: "2026_11_27_000001_create_keyring_sign_in_changes_table", Run: createKeyringSignInChangesTable},
	{Name: "2026_11_28_000001_add_impersonation_to_keyring_sessions_table", Run: addImpersonationToKeyringSessionsTable},
	{Name: "2026_11_29_000001_add_password_to_keyring_password_holds_table", Run: addPasswordToKeyringPasswordHoldsTable},
	// The Go port's own: Laravel's password_reset_tokens, where the
	// application has none.
	{Name: "2026_12_03_000001_create_password_reset_tokens_table_if_missing", Run: createPasswordResetTokensTableIfMissing},
}

// timestamp adds a timestamp that keeps whole seconds, as Laravel's PHP
// timestamp() does: timestamp(0) on PostgreSQL. The connection's own time
// precision, microseconds unless DB_TIME_PRECISION says otherwise, would
// give the PHP package's tables another type there.
//
// Keyring truncates every time it writes to these columns to the second, as
// PHP's Y-m-d H:i:s writes it. Laravel binds a time at the connection's
// precision, which PostgreSQL would round to the column's whole second
// rather than truncate, and which SQLite, whose datetime has no precision of
// its own, would keep as text with a fraction PHP doesn't read.
func timestamp(table *schema.Blueprint, name string) *db.Column {
	return table.Timestamp(name).Precision(0)
}

// timestamps adds nullable created_at and updated_at timestamps of whole
// seconds, as Laravel's PHP timestamps() does.
func timestamps(table *schema.Blueprint) {
	timestamp(table, "created_at").Nullable()
	timestamp(table, "updated_at").Nullable()
}

// owner adds the authenticatable_type and authenticatable_id columns of the
// user a row belongs to, and an index on both by the name the PHP package
// gives it, as morphs('authenticatable', index) does.
func owner(table *schema.Blueprint, index string) {
	table.String("authenticatable_type")
	table.ForeignID("authenticatable_id")
	table.Index("authenticatable_type", "authenticatable_id").Name(index)
}
