package keyring_test

import (
	"path/filepath"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	keyring "keyringauth.com/go"
)

// Keyring reads session state from the writer, as the PHP package's
// registry reads with useWritePdo() and the Rust crate's with
// use_write_connection(): a read replica a moment behind would miss a
// session that's open, or one that just ended. The replica here is a
// second SQLite file that has nothing in it, not even the tables, so a
// read that reaches it finds nothing (or fails).

// replicated is an application on the SQLite file writer, whose reads go
// to the SQLite file reader, when one is given. It isn't wrapped in a
// transaction (laraveltest's RefreshDatabase drops read hosts, and reads
// in a transaction go to the writer anyway), so each test has its own
// files.
func replicated(t testing.TB, writer, reader string, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	env := map[string]string{"DATABASE_URL": "sqlite://" + writer, "BCRYPT_ROUNDS": "4"}
	if reader != "" {
		env["DB_READ_HOSTS"] = "sqlite://" + reader
	}

	return laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver, postgres.Driver},
		Packages: []laravel.Package{quick()},
		Migrations: []db.Migration{
			{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable},
			{Name: "0001_01_01_000003_create_password_reset_tokens_table", Run: createPasswordResetTokensTable},
		},
	}, append([]laraveltest.Option{laraveltest.Env(env)}, with...)...)
}

// withReplica is an application whose writer has Keyring's tables and a
// record open on it, and whose read replica is empty, with the writer's
// own application to look at it with.
func withReplica(t testing.TB, expiresIn int64, with ...laraveltest.Option) (app, writer *laraveltest.Client) {
	t.Helper()

	dir := t.TempDir()
	writerFile, readerFile := filepath.Join(dir, "writer.sqlite"), filepath.Join(dir, "reader.sqlite")
	writer = replicated(t, writerFile, "")
	writer.Command("migrate").AssertSuccessful()
	writer.FreezeSecond()

	ctx := writer.Context()
	now := writer.Now().Unix()
	if err := db.Table("keyring_sessions").Insert(ctx, db.Values{
		"id": "on-the-writer", "user_id": "1", "user_type": keyring.From[user](ctx).Config().SessionUserType, "guard": "web",
		"authenticated_at": now - 60, "last_activity_at": now - 60, "expires_at": now + expiresIn,
	}); err != nil {
		t.Fatal(err)
	}

	app = replicated(t, writerFile, readerFile, with...)
	app.FreezeSecond()

	return app, writer
}

// endedOnTheWriter is the record's end reason on the writer, or "" while
// it's open.
func endedOnTheWriter(t testing.TB, writer *laraveltest.Client) string {
	t.Helper()

	reason, err := db.Table("keyring_sessions").Where("id", "=", "on-the-writer").Value[*string](writer.Context(), "end_reason")
	if err != nil {
		t.Fatal(err)
	}
	if reason == nil {
		return ""
	}

	return *reason
}

func TestSigningEveryoneOutFindsTheSessionsOnTheWriter(t *testing.T) {
	parallel(t)

	var said []keyring.EveryoneSignedOut
	app, writer := withReplica(t, 3600, everyoneSignedOut(&said))

	app.Command("keyring:sign-out --all --force").AssertSuccessful()

	if reason := endedOnTheWriter(t, writer); reason != "everyone_signed_out" {
		t.Errorf("the record on the writer ended as %q, want everyone_signed_out", reason)
	}
}

func TestTheSweepEndsAndAnnouncesTheSessionsOnTheWriter(t *testing.T) {
	parallel(t)

	var announced []keyring.RegisteredSessionEnded
	app, writer := withReplica(t, -1, announcements(&announced))

	app.Command("keyring:sweep").AssertSuccessful().
		AssertErrorOutputContains("Ended 1 timed-out sessions")

	if reason := endedOnTheWriter(t, writer); reason != "expired" {
		t.Errorf("the record on the writer ended as %q, want expired", reason)
	}
	if len(announced) != 1 || announced[0].Reason != "expired" {
		t.Errorf("the sweep announced %+v, want the record it ended", announced)
	}
}

// A request announces what it ended after its transaction, with no reads
// sent to the writer for it: the announcement still finds the record.
func TestAnAnnouncementFindsTheRecordOnTheWriter(t *testing.T) {
	parallel(t)

	var announced []keyring.RegisteredSessionEnded
	app, writer := withReplica(t, 3600, announcements(&announced))

	ended, err := keyring.EndSessionForTest(app.Context(), "on-the-writer")
	if err != nil || !ended {
		t.Fatalf("ending the record said %t, %v", ended, err)
	}

	if len(announced) != 1 || announced[0].Reason != "revoked" {
		t.Errorf("the end announced %+v, want the record", announced)
	}
	announcedAt, err := db.Table("keyring_sessions").Where("id", "=", "on-the-writer").Value[*int64](writer.Context(), "announced_at")
	if err != nil || announcedAt == nil {
		t.Errorf("the record on the writer was announced at %v (%v)", announcedAt, err)
	}
}

// Signing out everywhere else finds the sessions to end on the writer: a
// replica a moment behind would leave one that just opened signed in.
func TestSigningOutElsewhereFindsTheSessionsOnTheWriter(t *testing.T) {
	parallel(t)

	app, writer := withReplica(t, 3600)

	count, err := keyring.RevokeOthersForTest(app.Context(), &user{ID: 1}, "")
	if err != nil || count != 1 {
		t.Fatalf("signing out elsewhere ended %d, %v, want the record on the writer", count, err)
	}
	if reason := endedOnTheWriter(t, writer); reason != "revoked" {
		t.Errorf("the record on the writer ended as %q, want revoked", reason)
	}
}

// A second start from a session finds the impersonation the first parked
// on the writer, and ends it.
func TestASecondImpersonationFindsTheFirstOnTheWriter(t *testing.T) {
	parallel(t)

	app, writer := withReplica(t, 3600)
	ctx := writer.Context()
	now := writer.Now().Unix()
	if err := db.Table("keyring_sessions").Insert(ctx, db.Values{
		"id": "impersonating", "user_id": "2", "user_type": keyring.From[user](ctx).Config().SessionUserType, "guard": "web",
		"impersonator_session": "on-the-writer", "authenticated_at": now, "last_activity_at": now, "expires_at": now + 3600,
	}); err != nil {
		t.Fatal(err)
	}

	count, err := keyring.EndParkedByForTest(app.Context(), &user{ID: 1}, "on-the-writer")
	if err != nil || count != 1 {
		t.Fatalf("the second start ended %d, %v, want the first's impersonation", count, err)
	}
	reason, err := db.Table("keyring_sessions").Where("id", "=", "impersonating").Value[*string](ctx, "end_reason")
	if err != nil || reason == nil || *reason != "revoked" {
		t.Errorf("the impersonation on the writer ended as %v (%v), want revoked", reason, err)
	}
}

// A hold placed a moment ago holds the user, however far behind the
// replica is.
func TestAHoldIsFoundOnTheWriter(t *testing.T) {
	parallel(t)

	app, writer := withReplica(t, 3600)
	hash := "$2y$04$hash"
	held := &user{ID: 1, Email: "taylor@example.test", Password: &hash}

	if placed, err := keyring.From[user](writer.Context()).RequirePasswordChange(writer.Context(), held, ""); err != nil || !placed {
		t.Fatalf("placing the hold said %t, %v", placed, err)
	}

	found, err := keyring.From[user](app.Context()).RequiresPasswordChange(app.Context(), held)
	if err != nil || !found {
		t.Errorf("the hold on the writer was found %t, %v", found, err)
	}
}

// The prune and the import read from the writer too, and still run with
// a replica that has nothing.
func TestPruningAndImportingWorkWithAnEmptyReplica(t *testing.T) {
	parallel(t)

	app, _ := withReplica(t, 3600)

	app.Command("keyring:prune").AssertSuccessful()
	app.Command("keyring:import fortify").AssertSuccessful()
}
