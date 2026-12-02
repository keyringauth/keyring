package keyring_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.laravel.com/schema"

	"github.com/keyringphp/keyring/go/keyring"
	"github.com/keyringphp/keyring/go/keyring/migrations"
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
	client := newApp(t, keyring.New[user]())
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
	client := newApp(t, keyring.New[user]())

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
	client := newApp(t, keyring.New[user]())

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

func TestEveryPHPMigrationHasAGoTwin(t *testing.T) {
	files, err := filepath.Glob("../../database/migrations/*.php")
	if err != nil || len(files) == 0 {
		t.Fatalf("found no PHP migrations: %v", err)
	}

	var want, got []string
	for _, file := range files {
		want = append(want, strings.TrimSuffix(filepath.Base(file), ".php"))
	}
	for _, migration := range migrations.All {
		got = append(got, migration.Name)
	}
	slices.Sort(want)
	slices.Sort(got)

	if !slices.Equal(got, want) {
		t.Errorf("the Go migrations are %v, want the PHP package's %v", got, want)
	}
}
