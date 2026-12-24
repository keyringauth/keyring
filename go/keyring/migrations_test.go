package keyring_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/schema"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/migrations"
)

// The tables, and the names of their indexes, as the PHP package's
// migrations leave them, so either side can use a database the other
// migrated.
var tables = map[string][]string{
	"keyring_authenticators": {
		"keyring_authenticators_credential_id_unique",
		"keyring_authenticators_owner_factor_index",
		"keyring_authenticators_owner_index",
	},
	"keyring_devices": {
		"keyring_devices_owner_index",
		"keyring_devices_owner_token_unique",
		"keyring_devices_token_hash_index",
	},
	"keyring_events": {
		"keyring_events_authenticatable_type_authenticatable_id_index",
		"keyring_events_created_at_index",
		"keyring_events_owner_type_index",
		"keyring_events_request_id_index",
		"keyring_events_type_index",
	},
	"keyring_failure_counts": {
		"keyring_failure_counts_authenticator_unique",
		"keyring_failure_counts_owner_index",
	},
	"keyring_password_holds": {
		"keyring_password_holds_lifted_at_index",
		"keyring_password_holds_owner_index",
		"keyring_password_holds_owner_unique",
	},
	"keyring_pending_changes": {
		"keyring_pending_changes_owner_index",
		"keyring_pending_changes_previous_value_hash_index",
	},
	"keyring_sessions": {
		"keyring_sessions_device_id_index",
		"keyring_sessions_expires_at_index",
		"keyring_sessions_sweep_expired_index",
		"keyring_sessions_sweep_idle_index",
		"keyring_sessions_sweep_unannounced_index",
		"keyring_sessions_user_type_user_id_index",
	},
	"keyring_sign_in_changes": {
		"keyring_sign_in_changes_changed_at_index",
		"keyring_sign_in_changes_owner_index",
		"keyring_sign_in_changes_owner_unique",
		"keyring_sign_in_changes_password_set_at_index",
	},
}

func TestTheMigrationsCreateThePHPPackagesTablesAndIndexes(t *testing.T) {
	parallel(t)

	client := newMigratedApp(t, keyring.New[user]())
	ctx := client.Context()

	for table, want := range tables {
		indexes, err := schema.Indexes(ctx, table)
		if err != nil {
			t.Fatalf("%s: %v", table, err)
		}

		var names []string
		for _, index := range indexes {
			if !index.Primary {
				names = append(names, index.Name)
			}
		}
		slices.Sort(names)

		if !slices.Equal(names, want) {
			t.Errorf("%s has the indexes %v, want %v", table, names, want)
		}
	}
}

func TestTheSessionsTableHasEveryColumnTheMigrationsAdd(t *testing.T) {
	parallel(t)

	client := newMigratedApp(t, keyring.New[user]())

	columns, err := schema.Columns(client.Context(), "keyring_sessions")
	if err != nil {
		t.Fatal(err)
	}

	var names []string
	for _, column := range columns {
		names = append(names, column.Name)
	}

	want := []string{
		"id", "user_id", "user_type", "guard", "device_id", "assurance", "ip", "user_agent",
		"authenticated_at", "last_activity_at", "expires_at", "revoked_at", "replaced_by",
		"replaced_at", "remembered", "origin", "announced_at", "end_reason", "announce_attempts",
		"announce_after", "impersonator_id", "impersonator_type", "impersonator_session",
	}
	if !slices.Equal(names, want) {
		t.Errorf("keyring_sessions has the columns %v, want %v", names, want)
	}
}

func TestNullableColumnsAreNullableAndTheRestArent(t *testing.T) {
	parallel(t)

	client := newMigratedApp(t, keyring.New[user]())

	columns, err := schema.Columns(client.Context(), "keyring_pending_changes")
	if err != nil {
		t.Fatal(err)
	}

	required := []string{
		"id", "authenticatable_type", "authenticatable_id", "attribute", "value",
		"confirm_token", "revert_token", "expires_at",
	}
	for _, column := range columns {
		if want := !slices.Contains(required, column.Name); column.Nullable != want {
			t.Errorf("keyring_pending_changes.%s is nullable: %v, want %v", column.Name, column.Nullable, want)
		}
	}
}

// Every migration in migrations/ is registered, under its file's name, and
// nothing else is. The PHP package's suite checks that each of its
// migrations has a twin there.
func TestEveryMigrationIsRegisteredUnderItsFilesName(t *testing.T) {
	parallel(t)

	files, err := filepath.Glob("migrations/*.go")
	if err != nil {
		t.Fatal(err)
	}

	var want, got []string
	for _, file := range files {
		if name := strings.TrimSuffix(filepath.Base(file), ".go"); name != "migrations" && !strings.HasSuffix(name, "_test") {
			want = append(want, name)
		}
	}
	for _, migration := range migrations.All {
		got = append(got, migration.Name)
	}
	slices.Sort(want)
	slices.Sort(got)

	if len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("migrations.All registers %v, want the files' %v", got, want)
	}
}

// A Laravel for Go application has no password_reset_tokens of its own, as a
// PHP one has from Laravel's first migration: Keyring adds Laravel's,
// where it's missing, so resets and changes have it.
func TestPasswordResetTokensIsCreatedWhereTheApplicationHasNone(t *testing.T) {
	parallel(t)

	database := os.Getenv("KEYRING_TEST_DATABASE_URL")
	if database == "" {
		database = "sqlite::memory:"
	}
	client := laraveltest.New(t, laravel.Options{
		Drivers:    testDrivers,
		Packages:   []laravel.Package{passwords(passwordAction{})},
		Migrations: []db.Migration{{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable}},
	}, laraveltest.Env(map[string]string{"DATABASE_URL": database, "BCRYPT_ROUNDS": "4"}), laraveltest.RefreshDatabase)

	columns, err := schema.Columns(client.Context(), "password_reset_tokens")
	if err != nil {
		t.Fatal(err)
	}
	type column struct {
		name     string
		nullable bool
	}
	var got []column
	for _, found := range columns {
		got = append(got, column{found.Name, found.Nullable})
	}
	if want := []column{{"email", false}, {"token", false}, {"created_at", true}}; !slices.Equal(got, want) {
		t.Errorf("password_reset_tokens has %+v, want %+v", got, want)
	}

	// A change forgets the links in it, and isn't answered 500 once saved.
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.PutJSON("/user/password", changing(password, fresh)).AssertOK()
}

// On MySQL, PHP's migrations create TIMESTAMP columns where Laravel for Go's
// schema builder creates DATETIME columns. Keyring reads and writes PHP's
// TIMESTAMP columns seamlessly on a shared MySQL database.
func TestMySQLReadsAndWritesPHPTimestampColumns(t *testing.T) {
	if !isMySQLURL(os.Getenv("KEYRING_TEST_DATABASE_URL")) {
		t.Skip("MySQL-only interoperability test: set KEYRING_TEST_DATABASE_URL to a mysql:// URL")
	}

	client := newApp(t, quick(), withDDL)
	client.FreezeSecond()
	// Convert keyring_events' datetime columns to MySQL's TIMESTAMP type,
	// matching what PHP's 2026_11_08_000005_create_keyring_events_table creates.
	if _, err := db.Exec(client.Context(), "alter table keyring_events modify seen_at timestamp null, modify created_at timestamp not null"); err != nil {
		t.Fatal(err)
	}

	owner := &user{ID: createUser(t, client, "taylor@example.test")}
	k := keyring.From[user](client.Context())
	wantAt := client.Now().UTC().Truncate(time.Second)

	written := k.Record(client.Context(), keyring.Entry[user]{Type: "second_factor_failed", User: owner, Factor: "totp"})
	if written == nil {
		t.Fatal("Record returned nil on TIMESTAMP columns")
	}

	got, err := k.Activity(client.Context(), owner, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != written.ID || !got[0].CreatedAt.UTC().Equal(wantAt) || got[0].SeenAt != nil {
		t.Fatalf("Activity on TIMESTAMP columns = %+v, want ID=%s CreatedAt=%v SeenAt=nil", got, written.ID, wantAt)
	}

	alerts := k.PullAlerts(client.Context(), owner, nil)
	if len(alerts) != 1 || alerts[0].SeenAt == nil || !alerts[0].SeenAt.UTC().Equal(wantAt) {
		t.Fatalf("PullAlerts on TIMESTAMP columns = %+v, want SeenAt=%v", alerts, wantAt)
	}
}
