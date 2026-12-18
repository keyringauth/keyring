package keyring_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/cookie"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/queue"
	"go.laravel.com/schema"
	"go.laravel.com/str"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/migrations"
)

// user is the application's user, as a new Laravel application's model
// has it.
type user struct {
	ID              int64
	Name            string
	Email           string
	EmailVerifiedAt *time.Time
	Password        *string
	RememberToken   *string
	CreatedAt       *time.Time
	UpdatedAt       *time.Time
}

// Updating guards each save of a user, as an application's user model
// does with Keyring installed.
func (u *user) Updating(ctx context.Context, values db.Values) error {
	return keyring.From[user](ctx).GuardChanges(ctx, u, values)
}

func (u user) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }

func (u user) AuthPassword() string { return textOf(u.Password) }

func (u user) AuthRememberToken() string { return textOf(u.RememberToken) }

func (u user) HasVerifiedEmail() bool { return u.EmailVerifiedAt != nil }

func (u user) EmailForVerification() string { return u.Email }

// textOf is a *string field's value, or "" for nil.
func textOf(text *string) string {
	if text == nil {
		return ""
	}

	return *text
}

// authenticatable gives a user type a test declares in a function, which
// can't have methods of its own, the methods auth.Authenticatable asks
// for, for the tests that never sign it in.
type authenticatable struct{}

func (authenticatable) AuthIdentifier() string    { return "" }
func (authenticatable) AuthPassword() string      { return "" }
func (authenticatable) AuthRememberToken() string { return "" }

// assertCSRFMismatch checks ValidateCSRFToken refused the request's CSRF
// token: Laravel for Go's 403 with X-CSRF-Error: token-mismatch, where PHP
// answers 419.
func assertCSRFMismatch(res *webtest.Response) *webtest.Response {
	return res.AssertStatus(http.StatusForbidden).AssertHeader("X-CSRF-Error", "token-mismatch")
}

// password is every test user's password.
const password = "correct horse battery staple"

// wrong is a password that's never right.
const wrong = "not the password"

// testDrivers are the database drivers the tests run against: SQLite by
// default, or PostgreSQL / MySQL when KEYRING_TEST_DATABASE_URL names one.
var testDrivers = []db.Driver{sqlite.Driver, postgres.Driver, mysql.Driver}

// textCast is the SQL type name for CAST(expr AS ...): char on MySQL and
// MariaDB, text on SQLite and PostgreSQL.
func textCast(ctx context.Context) string {
	switch db.From(ctx).Dialect() {
	case db.MySQL, db.MariaDB:
		return "char"
	default:
		return "text"
	}
}

// isMySQL reports whether ctx's connection is MySQL or MariaDB.
func isMySQL(ctx context.Context) bool {
	dialect := db.From(ctx).Dialect()

	return dialect == db.MySQL || dialect == db.MariaDB
}

// isMySQLURL reports whether a database URL targets MySQL or MariaDB.
func isMySQLURL(database string) bool {
	lower := strings.ToLower(database)

	return strings.HasPrefix(lower, "mysql://") || strings.HasPrefix(lower, "mariadb://")
}

// withMySQLDatabase returns a copy of base pointing at dbName.
func withMySQLDatabase(t testing.TB, base, dbName string) string {
	t.Helper()

	parsed, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parsing KEYRING_TEST_DATABASE_URL: %v", err)
	}
	parsed.Path = "/" + dbName

	return parsed.String()
}

// createTempMySQLDatabase creates an isolated MySQL database with a random
// name and drops it when t finishes.
func createTempMySQLDatabase(t testing.TB, base, prefix string) (string, string) {
	t.Helper()

	admin, err := db.Open(db.Config{URL: base}, mysql.Driver)
	if err != nil {
		t.Fatal(err)
	}
	name := prefix + strings.ToLower(str.Random(12))
	if _, err := admin.Exec(context.Background(), "create database `"+name+"`"); err != nil {
		_ = admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "drop database if exists `"+name+"`")
		_ = admin.Close()
	})

	return withMySQLDatabase(t, base, name), name
}

// withDDLOption marks a test that executes DDL (DROP TABLE, ALTER TABLE,
// CREATE TABLE, CREATE TRIGGER). On MySQL, DDL implicitly commits the
// transaction and would mutate RefreshDatabase's shared database, so
// newAppFrom gives the test a temporary MySQL database of its own.
type withDDLOption struct{}

func (withDDLOption) Install(testing.TB, *laravel.Options) {}

var withDDL laraveltest.Option = withDDLOption{}

// compactJSON compacts a JSON string pointer on MySQL, where JSON columns
// return canonical spaced output ({"a": 1}). On SQLite and PostgreSQL it
// returns the value unchanged so exact formatting is still checked.
func compactJSON(ctx context.Context, raw *string) *string {
	if raw == nil || !isMySQL(ctx) {
		return raw
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, []byte(*raw)); err != nil {
		return raw
	}
	out := buf.String()

	return &out
}

// sameJSON reports whether got matches want. On SQLite and PostgreSQL it
// checks exact string equality (preserving PHP key order and formatting);
// on MySQL, whose JSON column sorts object keys by length then name, it
// compares the parsed JSON values.
func sameJSON(ctx context.Context, got, want string) bool {
	if !isMySQL(ctx) {
		return got == want
	}
	var a, b any
	if err := json.Unmarshal([]byte(got), &a); err != nil {
		return false
	}
	if err := json.Unmarshal([]byte(want), &b); err != nil {
		return false
	}

	return reflect.DeepEqual(a, b)
}

// newApp returns an application with Keyring installed, on SQLite in
// memory, or on the PostgreSQL or MySQL database KEYRING_TEST_DATABASE_URL
// names, with Keyring's tables and a users table migrated.
//
// On SQLite each test's database loads a schema dump of what the
// migrations leave, made once by running them, rather than running every
// migration again: under the race detector the migrations were half of the
// suite's time. The tests of the migrations themselves use
// newMigratedApp, which runs them.
func newApp(t testing.TB, k *keyring.Keyring[user], with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	return newAppFrom(t, k, true, with...)
}

// newMigratedApp is newApp with every migration run for the test, even on
// SQLite, for the tests of the migrations.
func newMigratedApp(t testing.TB, k *keyring.Keyring[user], with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	return newAppFrom(t, k, false, with...)
}

func newAppFrom(t testing.TB, k *keyring.Keyring[user], dumped bool, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	database := os.Getenv("KEYRING_TEST_DATABASE_URL")
	if database == "" {
		database = "sqlite::memory:"
	}

	var needsDDL bool
	var filtered []laraveltest.Option
	for _, opt := range with {
		if _, ok := opt.(withDDLOption); ok {
			needsDDL = true
			continue
		}
		filtered = append(filtered, opt)
	}

	if needsDDL && isMySQLURL(database) {
		tempURL, _ := createTempMySQLDatabase(t, database, "keyring_ddl_")
		opts := append([]laraveltest.Option{
			laraveltest.Env(map[string]string{"DATABASE_URL": tempURL, "BCRYPT_ROUNDS": "4"}),
		}, filtered...)
		client := laraveltest.New(t, laravel.Options{
			Drivers:  testDrivers,
			Packages: []laravel.Package{k},
			Middleware: func(m *laravel.Middleware, _ *config.Config) {
				m.Proxies = []string{testPeer}
			},
			Migrations: appMigrations,
		}, opts...)
		client.Command("migrate --force").AssertSuccessful()

		return client
	}

	var dump fs.FS
	if dumped && strings.HasPrefix(database, "sqlite:") {
		dump = migratedSQLiteSchema(t)
	}

	opts := append([]laraveltest.Option{
		laraveltest.Env(map[string]string{"DATABASE_URL": database, "BCRYPT_ROUNDS": "4"}),
		laraveltest.RefreshDatabase,
	}, filtered...)

	return laraveltest.New(t, laravel.Options{
		Drivers:  testDrivers,
		Packages: []laravel.Package{k},
		// The test client's own address is a trusted proxy, so a request
		// with X-Forwarded-For came through one, as a HeaderLocator needs.
		// No test sends one otherwise.
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Proxies = []string{testPeer}
		},
		Migrations: appMigrations,
		Schema:     dump,
	}, opts...)
}

// appMigrations are the application's own migrations that newApp runs
// beside Keyring's.
var appMigrations = []db.Migration{
	{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable},
	{Name: "0001_01_01_000002_create_jobs_table", Run: queue.CreateTables},
	{Name: "0001_01_01_000003_create_password_reset_tokens_table", Run: createPasswordResetTokensTable},
}

// sqliteSchema is the schema dump migratedSQLiteSchema makes once.
var sqliteSchema struct {
	once sync.Once
	dump fs.FS
	err  error
}

// migratedSQLiteSchema is a schema dump of a SQLite database that
// newApp's migrations and Keyring's ran on, with the rows of its
// migrations table, as the application's default connection's
// default-schema.sql. RefreshDatabase loads it in place of the migrations
// it records, and runs any migration a test adds besides.
func migratedSQLiteSchema(t testing.TB) fs.FS {
	t.Helper()

	sqliteSchema.once.Do(func() {
		sqliteSchema.dump, sqliteSchema.err = dumpMigratedSQLite()
	})
	if sqliteSchema.err != nil {
		t.Fatalf("making the SQLite schema dump: %v", sqliteSchema.err)
	}

	return sqliteSchema.dump
}

func dumpMigratedSQLite() (fs.FS, error) {
	ctx := context.Background()
	conn, err := db.Open(db.Config{URL: "sqlite::memory:"}, sqlite.Driver)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if _, err := (db.Migrator{DB: conn, Migrations: slices.Concat(appMigrations, migrations.All)}).Migrate(ctx); err != nil {
		return nil, err
	}

	ctx = conn.Context(ctx)
	// The tables and indexes in the order SQLite made them, which is an
	// order they can be made in again, leaving out SQLite's own.
	objects, err := db.Select[struct {
		SQL string `db:"sql"`
	}](ctx, "select sql from sqlite_master where sql is not null and name not like 'sqlite\\_%' escape '\\' order by rowid")
	if err != nil {
		return nil, err
	}
	ran, err := db.Select[struct {
		Migration string `db:"migration"`
		Batch     int64  `db:"batch"`
	}](ctx, "select migration, batch from migrations order by id")
	if err != nil {
		return nil, err
	}

	var dump strings.Builder
	for _, object := range objects {
		dump.WriteString(object.SQL + ";\n")
	}
	for _, row := range ran {
		fmt.Fprintf(&dump, "insert into migrations (migration, batch) values ('%s', %d);\n", strings.ReplaceAll(row.Migration, "'", "''"), row.Batch)
	}

	return fstest.MapFS{"default-schema.sql": {Data: []byte(dump.String())}}, nil
}

// parallel runs the test alongside the package's other parallel tests, on
// SQLite, where each test has a database in memory of its own. On
// PostgreSQL every test shares the one database, each in a transaction of
// its own, so tests that add the same user at once wait on each other's
// unique keys and deadlock, and the tests run one at a time there.
//
// A test that sets one of the package's hooks (the ...ForTest functions
// that take t.Cleanup), changes slog.Default, or times real waits mustn't
// call it: Go runs the serial tests before the parallel ones, so they never
// overlap. The race detector catches a parallel test that sets a hook, but
// not one that calls slog.SetDefault, an atomic store, so watch for that.
func parallel(t *testing.T) {
	t.Helper()

	if os.Getenv("KEYRING_TEST_DATABASE_URL") == "" {
		t.Parallel()
	}
}

// testPeer is the address the test client sends from.
const testPeer = "192.0.2.1"

// quick is Keyring for a test: refusals aren't held back, so the tests
// don't wait out the timebox, unless a test changes it back.
func quick(configure ...func(cfg *keyring.Config)) *keyring.Keyring[user] {
	return keyring.New[user](append([]func(cfg *keyring.Config){func(cfg *keyring.Config) {
		cfg.Timebox = 0
	}}, configure...)...)
}

func createUsersTable(ctx context.Context) error {
	return schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("name")
		table.String("email").Unique()
		table.Timestamp("email_verified_at").Precision(0).Nullable()
		table.String("password").Nullable()
		table.RememberToken()
		table.Timestamp("created_at").Precision(0).Nullable()
		table.Timestamp("updated_at").Precision(0).Nullable()
	})
}

// createPasswordResetTokensTable creates a new Laravel application's
// password reset tokens, which Keyring's password resets keep their links
// in.
func createPasswordResetTokensTable(ctx context.Context) error {
	return schema.Create(ctx, "password_reset_tokens", func(table *schema.Blueprint) {
		table.String("email").Primary()
		table.String("token")
		table.Timestamp("created_at").Precision(0).Nullable()
	})
}

// createUser adds a user with the address and the test password, and
// returns their ID.
func createUser(t testing.TB, client *laraveltest.Client, email string) int64 {
	t.Helper()

	hashed, err := hash.Make(client.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	id, err := db.Table("users").InsertGetID(client.Context(), db.Values{
		"name": "Taylor", "email": email, "password": hashed, "email_verified_at": now, "created_at": now, "updated_at": now,
	})
	if err != nil {
		t.Fatal(err)
	}

	return id
}

// addTotp gives the user a confirmed authenticator app, added daysAgo days
// ago, as the contract app's hook does.
func addTotp(t testing.TB, client *laraveltest.Client, id int64, daysAgo int) string {
	t.Helper()

	at := date.Now(client.Context()).UTC().Truncate(time.Second).AddDate(0, 0, -daysAgo)
	authenticator := strings.ToLower(str.ULID())
	err := db.Table("keyring_authenticators").Insert(client.Context(), db.Values{
		"id": authenticator, "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"factor": "totp", "name": "Authenticator app", "secret": "encrypted", "meta": `{"algorithm":"sha1"}`,
		"confirmed_at": at, "created_at": at, "updated_at": at,
	})
	if err != nil {
		t.Fatal(err)
	}

	return authenticator
}

// browser is one browser, with a cookie jar and a user agent of its own.
func browser(client *laraveltest.Client, agent string) *laraveltest.Client {
	return client.NewBrowser().WithHeader("User-Agent", agent).WithHeader("Accept", "application/json")
}

// signIn posts the address and password to /login.
func signIn(b *laraveltest.Client, email, pass string) *webtest.Response {
	return b.PostJSON("/login", map[string]any{"email": email, "password": pass})
}

// signedIn reports whether the browser is signed in, asked the way a
// frontend would.
func signedIn(t testing.TB, b *laraveltest.Client) bool {
	t.Helper()

	res := b.GetJSON("/user/sessions")
	switch res.Status {
	case 200:
		return true
	case 401:
		return false
	}
	t.Fatalf("GET /user/sessions answered %d", res.Status)

	return false
}

// sessionRow is a keyring_sessions row as a test reads it.
type sessionRow struct {
	ID              string  `db:"id"`
	UserID          string  `db:"user_id"`
	UserType        string  `db:"user_type"`
	Guard           string  `db:"guard"`
	DeviceID        *string `db:"device_id"`
	Assurance       int64   `db:"assurance"`
	IP              *string `db:"ip"`
	UserAgent       *string `db:"user_agent"`
	AuthenticatedAt int64   `db:"authenticated_at"`
	LastActivityAt  int64   `db:"last_activity_at"`
	ExpiresAt       int64   `db:"expires_at"`
	RevokedAt       *int64  `db:"revoked_at"`
	Remembered      bool    `db:"remembered"`
	EndReason       *string `db:"end_reason"`
	AnnouncedAt     *int64  `db:"announced_at"`
	Origin          *string `db:"origin"`
}

// sessionRows are the keyring_sessions rows, oldest first.
func sessionRows(t testing.TB, client *laraveltest.Client) []sessionRow {
	t.Helper()

	rows, err := db.Select[sessionRow](client.Context(), `select id, user_id, user_type, guard, device_id, assurance, ip,
		user_agent, authenticated_at, last_activity_at, expires_at, revoked_at, remembered, end_reason, announced_at,
		origin from keyring_sessions order by authenticated_at, id`)
	if err != nil {
		t.Fatal(err)
	}

	return rows
}

// sessionCookie is the name of the application's session cookie.
func sessionCookie(client *laraveltest.Client) string {
	return config.From(client.Context()).Session.Cookie
}

// site is a URL on the site the test client's requests go to.
func site(path string) string {
	return "http://example.com" + path
}

// copyOf is another browser holding a copy of the cookie a response set,
// as whoever kept or stole it would send it back.
func copyOf(t testing.TB, client *laraveltest.Client, set *http.Cookie, agent string) *laraveltest.Client {
	t.Helper()

	if set == nil {
		t.Fatal("there's no cookie to copy")
	}
	encrypter, err := crypt.From(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	copied := browser(client, agent)
	copied.SetCookie(set.Name, cookie.Encrypt(encrypter, set.Name, set.Value))

	return copied
}
