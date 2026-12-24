package keyring_test

import (
	"context"
	"database/sql"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"
	"go.laravel.com/str"

	keyring "keyringauth.com/go"
)

// The PHP package and Keyring for Go serving the same users on one
// PostgreSQL or MySQL database: each side's changes to a user's sessions
// lock the user's row, so they wait for each other. These tests play the
// PHP side with SQL of its own on a second connection, so they need what
// each side writes to be committed: they run on a schema or database of
// their own, outside RefreshDatabase's transaction, and only on PostgreSQL
// or MySQL (SQLite has no row locks).

// sharedApp returns an application with Keyring installed on a new schema
// (PostgreSQL) or temporary database (MySQL) on KEYRING_TEST_DATABASE_URL,
// migrated and committed as it goes, and a connection of its own to play
// the PHP side. It skips the test on SQLite.
func sharedApp(t *testing.T, k *keyring.Keyring[user], with ...laraveltest.Option) (*laraveltest.Client, *phpSide) {
	t.Helper()

	base := os.Getenv("KEYRING_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("the PHP side's row lock needs PostgreSQL or MySQL: set KEYRING_TEST_DATABASE_URL")
	}

	var dbURL, dbName string
	var admin *db.DB
	var err error
	useMySQL := isMySQLURL(base)

	if useMySQL {
		admin, err = db.Open(db.Config{URL: base}, mysql.Driver)
		if err != nil {
			t.Fatal(err)
		}
		dbName = "keyring_row_" + strings.ToLower(str.Random(12))
		if _, err := admin.Exec(context.Background(), "create database `"+dbName+"`"); err != nil {
			_ = admin.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = admin.Exec(context.Background(), "drop database if exists `"+dbName+"`")
			_ = admin.Close()
		})
		dbURL = withMySQLDatabase(t, base, dbName)
	} else {
		admin, err = db.Open(db.Config{URL: base}, postgres.Driver)
		if err != nil {
			t.Fatal(err)
		}
		schemaName := "keyring_row_" + strings.ToLower(str.Random(12))
		if _, err := admin.Exec(context.Background(), "create schema "+schemaName); err != nil {
			_ = admin.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = admin.Exec(context.Background(), "drop schema "+schemaName+" cascade")
			_ = admin.Close()
		})
		separator := "?"
		if strings.Contains(base, "?") {
			separator = "&"
		}
		dbURL = base + separator + "search_path=" + schemaName
	}

	client := laraveltest.New(t, laravel.Options{
		Drivers:    []db.Driver{postgres.Driver, mysql.Driver},
		Packages:   []laravel.Package{k},
		Migrations: []db.Migration{{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable}},
	}, append(with, laraveltest.Env(map[string]string{"DATABASE_URL": dbURL, "BCRYPT_ROUNDS": "4"}))...)
	client.Command("migrate --force").AssertSuccessful()

	conn, err := db.From(client.Context()).Pool().Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	php := &phpSide{t: t, conn: conn, watch: admin.Pool(), mysql: useMySQL, dbName: dbName, userType: "pgsql:users"}
	if useMySQL {
		php.userType = "mysql:users"
		php.mariaDB = db.From(client.Context()).Dialect() == db.MariaDB
		if php.mariaDB {
			php.userType = "mariadb:users"
		}
		if err := conn.QueryRowContext(context.Background(), "select connection_id()").Scan(&php.pid); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := conn.QueryRowContext(context.Background(), "select pg_backend_pid()").Scan(&php.pid); err != nil {
			t.Fatal(err)
		}
	}

	return client, php
}

var pgPlaceholder = regexp.MustCompile(`\$\d+`)

// phpSide is the PHP package on a connection of its own.
type phpSide struct {
	t        *testing.T
	conn     *sql.Conn
	pid      int64
	mysql    bool
	mariaDB  bool
	dbName   string
	userType string
	// watch is a connection of the test's own, to see who waits on a lock.
	watch *sql.DB
}

func (p *phpSide) rebind(query string) string {
	if !p.mysql {
		return query
	}

	return pgPlaceholder.ReplaceAllString(query, "?")
}

func (p *phpSide) exec(query string, args ...any) {
	p.t.Helper()

	if _, err := p.conn.ExecContext(context.Background(), p.rebind(query), args...); err != nil {
		p.t.Error(err)
	}
}

// holdUser begins a transaction that locks the user's row, as the PHP
// package's RowLock::hold($user).
func (p *phpSide) holdUser(id int64) {
	p.t.Helper()

	p.exec("begin")
	p.exec("select id from users where id = $1 for update", id)
}

// signIn stores a record for the user, as a PHP sign in does, and returns
// its ID.
func (p *phpSide) signIn(id int64, now int64) string {
	p.t.Helper()

	record := str.Random(40)
	p.exec(`insert into keyring_sessions (id, user_id, user_type, guard, assurance, authenticated_at, last_activity_at,
			expires_at, remembered)
		values ($1, $2, $3, 'web', 1, $4, $5, $6, false)`, record, itoa(id), p.userType, now, now, now+3600)

	return record
}

// signOutEverywhere ends every open record of the user's, as the PHP
// package's signOutEverywhere() with its database registry: the user's row,
// then a locking read of their open records in ID order, then the update.
func (p *phpSide) signOutEverywhere(id int64, now int64) error {
	ctx := context.Background()
	tx, err := p.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, p.rebind("select id from users where id = $1 for update"), id); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, p.rebind(`select id from keyring_sessions
		where user_type = $1 and user_id = $2 and revoked_at is null and replaced_by is null
		order by id for update`), p.userType, itoa(id))
	if err != nil {
		return err
	}
	var found []string
	for rows.Next() {
		var record string
		if err := rows.Scan(&record); err != nil {
			return err
		}
		found = append(found, record)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, record := range found {
		if _, err := tx.ExecContext(ctx, p.rebind(`update keyring_sessions set revoked_at = $1, end_reason = 'signed_out_everywhere'
			where id = $2 and revoked_at is null and replaced_by is null`), now, record); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// waitingOnALock reports, within a few seconds, whether a connection
// waits on a lock: the PHP side's when php is true, or any other when it's
// false. It stops early once done is closed, as the side that would wait
// has finished.
func (p *phpSide) waitingOnALock(php bool, done <-chan struct{}) bool {
	p.t.Helper()

	var query string
	var args []any
	if p.mysql {
		// Who waits, by connection: MySQL keeps it in performance_schema,
		// and MariaDB, which has no data_lock_waits there, where MySQL 5.7
		// did.
		waits := `performance_schema.data_lock_waits w
			join performance_schema.threads t on t.THREAD_ID = w.REQUESTING_THREAD_ID
			join information_schema.processlist c on c.ID = t.PROCESSLIST_ID`
		if p.mariaDB {
			waits = `information_schema.innodb_lock_waits w
				join information_schema.innodb_trx t on t.trx_id = w.requesting_trx_id
				join information_schema.processlist c on c.ID = t.trx_mysql_thread_id`
		}
		if php {
			query = "select count(*) from " + waits + " where c.ID = ?"
			args = []any{p.pid}
		} else {
			query = "select count(*) from " + waits + " where c.DB = ? and c.ID <> ?"
			args = []any{p.dbName, p.pid}
		}
	} else {
		query = "select count(*) from pg_stat_activity where wait_event_type = 'Lock' and datname = current_database() and pid <> $1"
		if php {
			query = "select count(*) from pg_stat_activity where wait_event_type = 'Lock' and pid = $1"
		}
		args = []any{p.pid}
	}
	pause := 20 * time.Millisecond
	if p.mariaDB {
		// It answers from a cache it only renews when nobody has read it
		// for a tenth of a second, so the pause comes before each look: the
		// first could otherwise see a wait from an earlier one.
		pause = 150 * time.Millisecond
	}
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
		time.Sleep(pause)
		select {
		case <-done:
			return false
		default:
		}

		var waiting int
		if err := p.watch.QueryRowContext(context.Background(), query, args...).Scan(&waiting); err != nil {
			p.t.Error(err)

			return false
		}
		if waiting > 0 {
			return true
		}
	}

	return false
}

func TestASignOutEverywhereOnThePHPSideEndsASessionMovingHere(t *testing.T) {
	client, php := sharedApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/confirm").AssertOK()

	// The PHP side signs out everywhere while the confirm here is part way
	// through moving the session to a new record: the old one names the
	// new, which isn't stored yet.
	signedOut := make(chan error, 1)
	var started atomic.Bool
	keyring.OnMovingRecordForTest(t.Cleanup, func(context.Context) {
		if started.Swap(true) {
			return
		}
		go func() { signedOut <- php.signOutEverywhere(id, client.Now().Unix()) }()
		if !php.waitingOnALock(true, nil) {
			t.Error("the PHP side's sign out everywhere didn't wait for the move")
		}
	})

	b.PostJSON("/confirm/password", map[string]any{"password": password})
	select {
	case err := <-signedOut:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the PHP side's sign out everywhere never finished")
	}

	// It waited for the user's row, then found the new record and ended it.
	// Without the row it waits on the old record, skips it once it has
	// moved, and never sees the new one, which stays open.
	if open := openRecords(t, client); len(open) != 0 {
		t.Errorf("records %v are open after signing out everywhere", open)
	}
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
}

func TestSigningOutEverywhereWaitsForThePHPSidesRowLock(t *testing.T) {
	client, php := sharedApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	// The PHP side signs in, holding the user's row, as its sign in kept to
	// sessions.max does.
	php.holdUser(id)
	theirs := php.signIn(id, client.Now().Unix())

	done := make(chan struct{})
	go func() {
		defer close(done)
		b.DeleteJSON("/user/sessions").AssertOK()
	}()
	if !php.waitingOnALock(false, done) {
		t.Error("signing out everywhere didn't wait for the user's row")
	}
	php.exec("commit")
	<-done

	if reason := endReasonOf(t, client, theirs); reason != "signed_out_everywhere" {
		t.Errorf("the PHP side's session ended for %q, want signed_out_everywhere", reason)
	}
	if !signedIn(t, b) {
		t.Error("the browser that signed out everywhere else was signed out")
	}
}

// The other request ends a session while this sign-in is counting it.
// The sign-in must keep the other request's reason and end the rest.
func TestASignInAtTheLimitWaitsForASessionBeingEnded(t *testing.T) {
	client, php := sharedApp(t, quick(func(cfg *keyring.Config) { cfg.Sessions.Max = 1 }))
	id := createUser(t, client, "taylor@example.test")
	now := client.Now().Unix()
	first := php.signIn(id, now)
	second := php.signIn(id, now)
	php.exec("begin")
	php.exec("update keyring_sessions set revoked_at = $1, end_reason = 'signed_out' where id = $2", now, first)

	b := browser(client, "Browser 1")
	done := make(chan struct{})
	var status int
	go func() {
		defer close(done)
		status = signIn(b, "taylor@example.test", password).Status
	}()
	waited := php.waitingOnALock(false, done)
	php.exec("commit")
	<-done

	if !waited || status != 200 {
		t.Fatalf("the sign-in waited=%t, status=%d, want true and 200", waited, status)
	}
	if reason := endReasonOf(t, client, first); reason != "signed_out" {
		t.Errorf("the first session ended for %q, want signed_out", reason)
	}
	if reason := endReasonOf(t, client, second); reason != "session_limit" {
		t.Errorf("the second session ended for %q, want session_limit", reason)
	}
	if open := openRecords(t, client); len(open) != 1 || !signedIn(t, b) {
		t.Error("only the new session should still be signed in")
	}
}

func TestASignInKeptToTheSessionLimitWaitsForThePHPSidesRowLock(t *testing.T) {
	client, php := sharedApp(t, quick(func(cfg *keyring.Config) { cfg.Sessions.Max = 1 }))
	id := createUser(t, client, "taylor@example.test")

	php.holdUser(id)
	theirs := php.signIn(id, client.Now().Unix())

	b := browser(client, "Browser 1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		signIn(b, "taylor@example.test", password).AssertOK()
	}()
	if !php.waitingOnALock(false, done) {
		t.Error("the sign in didn't wait for the user's row")
	}
	php.exec("commit")
	<-done

	// It counted the PHP side's session, and ended it to keep to one.
	if reason := endReasonOf(t, client, theirs); reason != "session_limit" {
		t.Errorf("the PHP side's session ended for %q, want session_limit", reason)
	}
	if open := openRecords(t, client); len(open) != 1 {
		t.Errorf("records %v are open, want the limit of 1", open)
	}
}

// The PHP side's email change holds the user's row: a reset waits for it,
// then finds the address the link went to gone, and is refused rather
// than proving the new one.
func TestAResetWaitsForThePHPSidesEmailChangeAndIsRefused(t *testing.T) {
	client, php := sharedApp(t, passwords(passwordAction{}))
	id := createUser(t, client, "taylor@example.test")
	before := passwordHash(t, client, "taylor@example.test")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	php.holdUser(id)
	php.exec("update users set email = 'elsewhere@example.test' where id = $1", id)

	var status int
	done := make(chan struct{})
	go func() {
		defer close(done)
		status = browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).Status
	}()
	if !php.waitingOnALock(false, done) {
		t.Error("the reset didn't wait for the user's row")
	}
	php.exec("commit")
	<-done

	if status != 422 {
		t.Errorf("the reset answered %d, want 422", status)
	}
	if passwordHash(t, client, "elsewhere@example.test") != before {
		t.Error("the password changed")
	}
}

// The PHP side, or the application, saves the user while an emailed link is
// being pressed here. A transaction that read the user before waiting for
// their row fails on MariaDB, which refuses to lock a row that changed since
// the transaction's first plain read (innodb_snapshot_isolation, on from
// 11.6.2), so the row is locked before anything reads it.
func TestPressingAnEmailChangeLinkWhileTheUserIsSavedGoesThrough(t *testing.T) {
	const notice = "Your email address is being changed"
	client, php := sharedApp(t, emailChanges())
	fake := mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	askFor(t, signedInBrowser(t, client, "Browser 1"), "new@example.test")

	pressWhileSaved := func(link, name string) {
		t.Helper()

		php.holdUser(id)
		php.exec("update users set name = $1 where id = $2", name, id)
		var status int
		done := make(chan struct{})
		go func() {
			defer close(done)
			status = pressLink(t, browser(client, "Mail"), link).Status
		}()
		if !php.waitingOnALock(false, done) {
			t.Error("the link didn't wait for the user's row")
		}
		php.exec("commit")
		<-done
		if status != 200 {
			t.Errorf("pressing the link answered %d, want 200", status)
		}
	}

	pressLink(t, browser(client, "Mail"), changeLinkIn(t, fake, "taylor@example.test", notice, "/confirm/")).AssertOK()
	pressWhileSaved(changeLinkIn(t, fake, "new@example.test", "Confirm your new email address", "/confirm/"), "Saved once")
	if email := addressOf(t, client, id); email != "new@example.test" {
		t.Errorf("the address is %s after confirming", email)
	}

	pressWhileSaved(changeLinkIn(t, fake, "taylor@example.test", notice, "/revert/"), "Saved twice")
	if email := addressOf(t, client, id); email != "taylor@example.test" {
		t.Errorf("the address is %s after undoing", email)
	}
}

func TestAChangeFailsRatherThanGoingOnWithoutTheUsersRow(t *testing.T) {
	client, php := sharedApp(t, quick())
	keyring.WaitForUserRowForTest(t.Cleanup, time.Second)
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")

	php.holdUser(id)
	t.Cleanup(func() { php.exec("rollback") })
	started := time.Now()
	b.DeleteJSON("/user/sessions").AssertStatus(500)

	// It waited a second for the row to sign the others out, and a second
	// to move this session on, then ended the record it couldn't move
	// (rotateSession). The other browser's is left as it was.
	if waited := time.Since(started); waited < 2*time.Second || waited > 5*time.Second {
		t.Errorf("it waited %s for the row, want a second each time", waited)
	}
	if open := openRecords(t, client); len(open) != 1 || open[0] != recordOn(t, client, "Browser 2") {
		t.Errorf("records %v are open, want the other browser's alone", open)
	}
}

func TestAnOpenInsertReferringToTheUserHoldsUpNoSignInOrConfirm(t *testing.T) {
	client, php := sharedApp(t, quick())
	if php.mysql {
		t.Skip("FOR NO KEY UPDATE is PostgreSQL-only; MySQL uses FOR UPDATE")
	}
	keyring.WaitForUserRowForTest(t.Cleanup, time.Second)
	id := createUser(t, client, "taylor@example.test")
	php.exec("create table imports (id bigserial primary key, user_id bigint not null references users (id))")

	// A long import of the user's rows, still open: each insert holds a
	// key share lock on the user's row, as its foreign key needs.
	php.exec("begin")
	php.exec("insert into imports (user_id) values ($1)", id)
	t.Cleanup(func() { php.exec("rollback") })

	// Neither waits for it: the row lock is FOR NO KEY UPDATE. FOR UPDATE
	// waits out the second, then the sign in fails, and the confirm signs
	// the browser out, as it ends the record it couldn't move.
	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.test", password).AssertOK()
	b.GetJSON("/confirm").AssertOK()
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()
	if !signedIn(t, b) {
		t.Error("the confirm signed the browser out")
	}
}

// insertRecord stores an open record of the user's on device, with this
// ID, as the PHP side signing in on it would.
func (p *phpSide) insertRecord(id string, user int64, device string, now int64) {
	p.t.Helper()

	p.exec(`insert into keyring_sessions (id, user_id, user_type, guard, device_id, assurance, authenticated_at,
			last_activity_at, expires_at, remembered)
		values ($1, $2, $3, 'web', $4, 1, $5, $6, $7, false)`, id, itoa(user), p.userType, device, now, now, now+3600)
}

// A browser notes activity without holding the user's row. Run change
// while that write is open and report whether it had to wait for it.
func (p *phpSide) notingActivity(record string, change func() error) bool {
	p.t.Helper()
	p.exec("begin")
	p.exec("update keyring_sessions set last_activity_at = last_activity_at + 1 where id = $1", record)

	done := make(chan struct{})
	var err error
	go func() {
		defer close(done)
		err = change()
	}()
	waited := p.waitingOnALock(false, done)
	p.exec("commit")
	<-done
	if err != nil {
		p.t.Fatal(err)
	}

	return waited
}

func TestCheckingASessionUnderTheUserRowDoesNotWaitForActivity(t *testing.T) {
	k := quick()
	client, php := sharedApp(t, k)
	owner := &user{ID: createUser(t, client, "taylor@example.test")}
	b := signedInBrowser(t, client, "Browser 1")
	res := b.GetJSON("/user/sessions")
	res.AssertOK()
	id, _ := res.Request.Session().Value[string]("keyring.session")
	if id != recordOn(t, client, "Browser 1") {
		t.Fatal("the request didn't carry the browser's session")
	}

	waited := php.notingActivity(id, func() error {
		return keyring.HoldingUserRowForTest(client.Context(), owner, func(ctx context.Context) error {
			return k.StillSignedInForTest(ctx, res.Request, owner)
		})
	})
	if waited {
		t.Error("checking the current session waited for an activity update")
	}
}

func TestEndingOneSessionWaitsForActivity(t *testing.T) {
	client, php := sharedApp(t, quick())
	owner := &user{ID: createUser(t, client, "taylor@example.test")}
	record := php.signIn(owner.ID, client.Now().Unix())
	var ended bool
	waited := php.notingActivity(record, func() error {
		var err error
		ended, err = keyring.RevokeSessionForTest(client.Context(), owner, record)
		return err
	})
	if reason := endReasonOf(t, client, record); !waited || !ended || reason != "revoked" {
		t.Fatalf("the session waited=%t, ended=%t, reason=%q, want true, true, revoked", waited, ended, reason)
	}
}

func TestRevokingAnEarlierRecordWaitsForActivityOnItsSuccessor(t *testing.T) {
	client, php := sharedApp(t, quick())
	owner := &user{ID: createUser(t, client, "taylor@example.test")}
	record := php.signIn(owner.ID, client.Now().Unix())
	if err := moveRecord(client.Context(), record, "successor"); err != nil {
		t.Fatal(err)
	}
	var ended bool
	waited := php.notingActivity("successor", func() error {
		var err error
		ended, err = keyring.RevokeSessionForTest(client.Context(), owner, record)
		return err
	})
	if reason := endReasonOf(t, client, "successor"); !waited || !ended || reason != "revoked" {
		t.Fatalf("the successor waited=%t, ended=%t, reason=%q, want true, true, revoked", waited, ended, reason)
	}
}

func TestEndingSessionsOnADeviceWaitsForActivity(t *testing.T) {
	for name, moved := range map[string]bool{"still on the device": false, "moved off the device": true} {
		t.Run(name, func(t *testing.T) {
			client, php := sharedApp(t, quick())
			owner := &user{ID: createUser(t, client, "taylor@example.test")}
			record := str.Random(40)
			php.insertRecord(record, owner.ID, "device-1", client.Now().Unix())
			want := "device_limit"
			if moved {
				want = "device_revoked"
				if err := moveRecord(client.Context(), record, "successor"); err != nil {
					t.Fatal(err)
				}
				record = "successor"
				php.exec("update keyring_sessions set device_id = null where id = $1", record)
			}
			waited := php.notingActivity(record, func() error {
				return keyring.EndOnDevicesForTest(client.Context(), owner, []string{"device-1"}, moved)
			})
			if reason := endReasonOf(t, client, record); !waited || reason != want {
				t.Fatalf("ending the session waited=%t, reason=%q, want true and %s", waited, reason, want)
			}
		})
	}
}

func TestSigningOutEverywhereWaitsForActivityAndAnnouncesEachSessionOnce(t *testing.T) {
	var announced []keyring.RegisteredSessionEnded
	client, php := sharedApp(t, quick(), announcements(&announced))
	owner := &user{ID: createUser(t, client, "taylor@example.test")}
	now := client.Now().Unix()
	// The first update rolls back with the second on a stale snapshot.
	for _, id := range []string{"a", "b"} {
		php.insertRecord(id, owner.ID, "device-"+id, now)
	}
	var ended int
	waited := php.notingActivity("b", func() error {
		var err error
		ended, err = keyring.RevokeOthersForTest(client.Context(), owner, "")
		return err
	})
	if !waited || ended != 2 || len(announced) != 2 {
		t.Fatalf("signing out waited=%t, ended=%d, announcements=%d, want true, 2, 2", waited, ended, len(announced))
	}
	for i, id := range []string{"a", "b"} {
		event := announced[i]
		if event.DeviceID == nil || *event.DeviceID != "device-"+id || event.Reason != "revoked" || endReasonOf(t, client, id) != "revoked" {
			t.Errorf("want one revocation for device-%s, got %+v", id, event)
		}
	}
}

func TestRevokingSessionsDoesNotWaitForAnotherUser(t *testing.T) {
	client, php := sharedApp(t, quick())
	owner := &user{ID: createUser(t, client, "taylor@example.test")}
	other := createUser(t, client, "other@example.test")
	now := client.Now().Unix()
	own, theirs := php.signIn(owner.ID, now), php.signIn(other, now)
	waited := php.notingActivity(theirs, func() error {
		_, err := keyring.RevokeOthersForTest(client.Context(), owner, "")
		return err
	})
	if reason := endReasonOf(t, client, own); waited || reason != "revoked" {
		t.Errorf("the owner's revocation waited=%t, reason=%q, want false and revoked", waited, reason)
	}
	if open := openRecords(t, client); len(open) != 1 || open[0] != theirs {
		t.Errorf("sessions left open = %v, want [%s]", open, theirs)
	}
}

func TestEndingSessionsOnADeviceLocksTheRecordsInIDOrder(t *testing.T) {
	client, php := sharedApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	now := client.Now().Unix()
	// Stored in the other order, so a read without ORDER BY finds b first.
	b, a := strings.Repeat("b", 40), strings.Repeat("a", 40)
	php.insertRecord(b, id, "device-1", now)
	php.insertRecord(a, id, "device-1", now)

	// The PHP side locks both records in ID order, as its revokeFound()
	// does, and has a so far.
	php.exec("begin")
	php.exec("select id from keyring_sessions where id = $1 for update", a)

	done := make(chan error, 1)
	go func() {
		done <- keyring.EndOnDevicesForTest(client.Context(), &user{ID: id}, []string{"device-1"}, false)
	}()
	if !php.waitingOnALock(false, nil) {
		t.Fatal("ending the device's sessions didn't wait for the PHP side")
	}

	// Waiting on a, it holds neither, so the PHP side gets b. In the other
	// order it holds b, and the two deadlock.
	php.exec("select id from keyring_sessions where id = $1 for update", b)
	php.exec("commit")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if open := openRecords(t, client); len(open) != 0 {
		t.Errorf("records %v are open on the device", open)
	}
}

func TestEndingOneSessionWaitsForThePHPSidesRowLock(t *testing.T) {
	client, php := sharedApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	signedInBrowser(t, client, "Browser 1")
	record := recordOn(t, client, "Browser 1")

	php.holdUser(id)
	done := make(chan struct{})
	var revoked bool
	var err error
	go func() {
		defer close(done)
		revoked, err = keyring.RevokeSessionForTest(client.Context(), &user{ID: id}, record)
	}()
	if !php.waitingOnALock(false, done) {
		t.Error("ending the session didn't wait for the user's row")
	}
	php.exec("commit")
	<-done

	if err != nil || !revoked {
		t.Errorf("ending the session gave %t, %v", revoked, err)
	}
}

func TestEndingSessionsOnADeviceWaitsForThePHPSidesRowLock(t *testing.T) {
	client, php := sharedApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	record := strings.Repeat("a", 40)
	php.insertRecord(record, id, "device-1", client.Now().Unix())

	php.holdUser(id)
	done := make(chan struct{})
	var err error
	go func() {
		defer close(done)
		err = keyring.EndOnDevicesForTest(client.Context(), &user{ID: id}, []string{"device-1"}, false)
	}()
	if !php.waitingOnALock(false, done) {
		t.Error("ending the device's sessions didn't wait for the user's row")
	}
	php.exec("commit")
	<-done

	if err != nil {
		t.Fatal(err)
	}
	if reason := endReasonOf(t, client, record); reason != "device_limit" {
		t.Errorf("the record ended for %q, want device_limit", reason)
	}
}

// lockTimeout is PostgreSQL's lock_timeout or MySQL's
// innodb_lock_wait_timeout on ctx's connection.
func lockTimeout(t testing.TB, ctx context.Context) string {
	t.Helper()

	if isMySQL(ctx) {
		seconds, err := db.SelectOne[int64](ctx, "select cast(@@session.innodb_lock_wait_timeout as signed)")
		if err != nil {
			t.Fatal(err)
		}

		return itoa(seconds) + "s"
	}

	timeout, err := db.SelectOne[string](ctx, "select current_setting('lock_timeout')")
	if err != nil {
		t.Fatal(err)
	}

	return timeout
}

func setLockTimeout7s(ctx context.Context) error {
	if isMySQL(ctx) {
		_, err := db.Exec(ctx, "set session innodb_lock_wait_timeout = 7")

		return err
	}
	_, err := db.Exec(ctx, "select set_config('lock_timeout', '7s', true)")

	return err
}

// The wait for the row is the row lock's alone: the transaction it runs
// in is left as it was, a wait of its own included.
func TestTheWaitForTheUsersRowIsPutBackOnceItIsLocked(t *testing.T) {
	parallel(t)

	client, _ := sharedApp(t, quick())
	id := createUser(t, client, "taylor@example.test")

	var during, after string
	err := db.Transaction(client.Context(), func(ctx context.Context) error {
		if err := setLockTimeout7s(ctx); err != nil {
			return err
		}
		err := keyring.HoldingUserRowForTest(ctx, &user{ID: id}, func(ctx context.Context) error {
			during = lockTimeout(t, ctx)

			return nil
		})
		after = lockTimeout(t, ctx)

		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	if during != "7s" || after != "7s" {
		t.Errorf("lock_timeout was %q while holding the row and %q after, want 7s as it was", during, after)
	}
}

// A wait that runs out puts it back too. On PostgreSQL the failed lock
// rolls the setting back with it; on MySQL the setting is the
// connection's, and Keyring puts it back itself.
func TestTheWaitForTheUsersRowIsPutBackWhenItRunsOut(t *testing.T) {
	client, php := sharedApp(t, quick())
	keyring.WaitForUserRowForTest(t.Cleanup, 200*time.Millisecond)
	id := createUser(t, client, "taylor@example.test")
	php.holdUser(id)
	t.Cleanup(func() { php.exec("rollback") })

	var locked error
	var after string
	err := db.Transaction(client.Context(), func(ctx context.Context) error {
		if err := setLockTimeout7s(ctx); err != nil {
			return err
		}
		locked = keyring.HoldingUserRowForTest(ctx, &user{ID: id}, func(context.Context) error { return nil })
		after = lockTimeout(t, ctx)

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if locked == nil || !strings.Contains(locked.Error(), "couldn't lock user") {
		t.Errorf("holding the row gave %v, want it to run out", locked)
	}
	if after != "7s" {
		t.Errorf("lock_timeout was %q after, want 7s as it was", after)
	}
}

func TestAContestedMoveWaitsForThePHPSidesRowLockToEndWhereTheRecordWent(t *testing.T) {
	client, php := sharedApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	signedInBrowser(t, client, "Browser 1")
	record := recordOn(t, client, "Browser 1")
	taylor := &user{ID: id}
	moved, err := keyring.MoveRecordForTest(client.Context(), taylor, record)
	if err != nil || moved == "" {
		t.Fatalf("the first move gave %q, %v", moved, err)
	}

	// A second move of the same record finds it moved on without it, and
	// the PHP side takes the user's row before it ends where it went.
	keyring.OnContestingForTest(t.Cleanup, func(context.Context) { php.holdUser(id) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err = keyring.MoveRecordForTest(client.Context(), taylor, record)
	}()
	if !php.waitingOnALock(false, done) {
		t.Error("ending where the record went didn't wait for the user's row")
	}
	php.exec("commit")
	<-done

	if err != nil {
		t.Fatal(err)
	}
	if reason := endReasonOf(t, client, moved); reason != "contested" {
		t.Errorf("the record it went to ended for %q, want contested", reason)
	}
}

func TestAPasswordChangeWaitsForThePHPSidesRowLock(t *testing.T) {
	client, php := sharedApp(t, passwords(passwordAction{}))
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	elsewhere := signedInBrowser(t, client, "Browser 2")

	// The PHP side holds the user's row, as its own change does.
	php.holdUser(id)

	done := make(chan struct{})
	go func() {
		defer close(done)
		b.PutJSON("/user/password", changing(password, fresh)).AssertOK()
	}()
	if !php.waitingOnALock(false, done) {
		t.Error("the change didn't wait for the user's row")
	}
	if matchesStored(t, client, fresh) {
		t.Error("the change was saved while the PHP side held the row")
	}
	php.exec("commit")
	<-done

	if !matchesStored(t, client, fresh) {
		t.Error("the change wasn't saved once the row was let go")
	}
	if signedIn(t, elsewhere) {
		t.Error("the other browser is still signed in")
	}
}
