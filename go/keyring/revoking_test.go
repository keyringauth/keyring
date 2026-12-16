package keyring_test

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	keyring "keyringauth.com/go"
)

// listed are the sessions GET /user/sessions lists to the browser.
func listed(t testing.TB, b *laraveltest.Client) []map[string]any {
	t.Helper()

	return b.GetJSON("/user/sessions").AssertOK().JSON[map[string][]map[string]any]()["sessions"]
}

// ownHandle is the handle of the browser's own session.
func ownHandle(t testing.TB, b *laraveltest.Client) string {
	t.Helper()

	for _, session := range listed(t, b) {
		if session["current"] == true {
			return session["id"].(string)
		}
	}
	t.Fatal("no session is listed as the browser's own")

	return ""
}

// recordOn is the ID of the record the browser with this user agent signed
// in on.
func recordOn(t testing.TB, client *laraveltest.Client, agent string) string {
	t.Helper()

	for _, row := range sessionRows(t, client) {
		if row.UserAgent != nil && *row.UserAgent == agent && row.Origin == nil {
			return row.ID
		}
	}
	t.Fatalf("no record was signed in on %s", agent)

	return ""
}

// openRecords are the IDs of the records that haven't ended, oldest first.
func openRecords(t testing.TB, client *laraveltest.Client) []string {
	t.Helper()

	var open []string
	for _, row := range sessionRows(t, client) {
		if row.RevokedAt == nil {
			open = append(open, row.ID)
		}
	}

	return open
}

// moveRecord moves a record on to a new one called to, as a request of the
// session's own that confirmed would, without Keyring's lock on the owner,
// as a process whose cache doesn't share it could.
func moveRecord(ctx context.Context, id, to string) error {
	now := time.Now().Unix()
	if _, err := db.Exec(ctx, "update keyring_sessions set replaced_by = ?, replaced_at = ?, revoked_at = ? where id = ?", to, now, now, id); err != nil {
		return err
	}
	_, err := db.Exec(ctx, `insert into keyring_sessions (id, origin, user_id, user_type, guard, device_id, assurance, ip,
			user_agent, authenticated_at, last_activity_at, expires_at, remembered)
		select ?, coalesce(origin, id), user_id, user_type, guard, device_id, assurance, ip, user_agent, authenticated_at,
			last_activity_at, expires_at, remembered from keyring_sessions where id = ?`, to, id)

	return err
}

// refuseEnding has the database refuse to end records the way condition,
// an SQL condition on the new row, picks out.
func refuseEnding(t testing.TB, client *laraveltest.Client, condition string) {
	t.Helper()

	statements := []string{`create function keyring_refuse_ending() returns trigger as $$
			begin
				if ` + condition + ` then raise exception 'no ending'; end if;
				return new;
			end
		$$ language plpgsql`,
		`create trigger keyring_refuse_ending before update on keyring_sessions
			for each row execute function keyring_refuse_ending()`,
	}
	if onSQLite() {
		statements = []string{`create trigger keyring_refuse_ending before update on keyring_sessions
			when ` + condition + ` begin select raise(abort, 'no ending'); end`}
	} else if isMySQL(client.Context()) {
		statements = []string{`create trigger keyring_refuse_ending before update on keyring_sessions
			for each row begin if ` + condition + ` then signal sqlstate '45000' set message_text = 'no ending'; end if; end`}
	}
	for _, statement := range statements {
		if _, err := db.Exec(client.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
}

// loggedOf are the log's entries of one type, oldest first.
func loggedOf(t testing.TB, client *laraveltest.Client, kind string) []eventRow {
	t.Helper()

	var found []eventRow
	for _, row := range events(t, client) {
		if row.Type == kind {
			found = append(found, row)
		}
	}

	return found
}

func TestEndingOneOtherSessionSignsThatBrowserOutAlone(t *testing.T) {
	var announced []keyring.RegisteredSessionEnded
	client := newApp(t, quick(), announcements(&announced), withDDL)
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	first := signedInBrowser(t, client, "Browser 1")
	second := signedInBrowser(t, client, "Browser 2")
	third := signedInBrowser(t, client, "Browser 3")
	theirs := ownHandle(t, second)

	first.DeleteJSON("/user/sessions/" + theirs).AssertOK().AssertExactJSON(map[string]any{
		"status":  "session-revoked",
		"message": "That session has been signed out.",
	})

	var ended sessionRow
	for _, row := range sessionRows(t, client) {
		if row.ID == recordOn(t, client, "Browser 2") {
			ended = row
		}
	}
	if ended.EndReason == nil || *ended.EndReason != "revoked" || ended.AnnouncedAt == nil || *ended.AnnouncedAt != client.Now().Unix() {
		t.Errorf("the record is %+v, want it ended as revoked and announced", ended)
	}
	if len(announced) != 1 || announced[0].Handle != theirs || announced[0].Reason != "revoked" {
		t.Errorf("ending it announced %+v", announced)
	}
	revoked := loggedOf(t, client, "sessions_revoked")
	if len(revoked) != 1 || *revoked[0].AuthenticatableID != id || revoked[0].Severity != "info" || text(revoked[0].Meta) != `{"count":1}` {
		t.Errorf("ending it was logged as %+v", revoked)
	}

	assertSignedOut(t, second.GetJSON("/user/sessions"))
	if !signedIn(t, first) || !signedIn(t, third) {
		t.Error("another browser was signed out")
	}
	// The browser's own next request logs its end, as the PHP package's
	// middleware does.
	if logged := loggedOf(t, client, "session_ended"); len(logged) != 1 || text(logged[0].Meta) != `{"reason":"revoked"}` {
		t.Errorf("the browser's end was logged as %+v", logged)
	}

	left := listed(t, first)
	if len(left) != 2 || left[0]["id"] == theirs || left[1]["id"] == theirs {
		t.Errorf("the list holds %v, want the other two", left)
	}

	// It has ended, so it's not there to end again.
	first.DeleteJSON("/user/sessions/" + theirs).AssertNotFound()
}

func TestEndingTheCurrentSessionIsSigningOut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	first := signedInBrowser(t, client, "Browser 1")
	second := signedInBrowser(t, client, "Browser 2")
	mine := ownHandle(t, first)

	first.DeleteJSON("/user/sessions/"+mine).AssertNoContent().AssertHeader("Clear-Site-Data", `"cache", "storage"`)

	if signedIn(t, first) {
		t.Error("the browser is still signed in")
	}
	if !signedIn(t, second) {
		t.Error("the other browser was signed out")
	}
	if reason := endReasonOf(t, client, recordOn(t, client, "Browser 1")); reason != "logged_out" {
		t.Errorf("the record ended for %q, want logged_out", reason)
	}
	assertTypes(t, events(t, client), "signed_in", "signed_in", "signed_out")
}

func TestSomeoneElsesSessionAndOneThatNeverExistedAreA404(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	stranger := createUser(t, client, "stranger@example.test")
	id := createUser(t, client, "taylor@example.test")
	theirs := browser(client, "Browser 1")
	signIn(theirs, "stranger@example.test", password).AssertOK()
	mine := signedInBrowser(t, client, "Browser 2")
	handle := ownHandle(t, theirs)
	nobodys := strings.Repeat("0", 64)

	mine.DeleteJSON("/user/sessions/" + handle).AssertNotFound()
	mine.DeleteJSON("/user/sessions/" + nobodys).AssertNotFound()
	// Nothing that isn't shaped like a handle is looked for, a record's
	// own ID included.
	mine.DeleteJSON("/user/sessions/" + recordOn(t, client, "Browser 1")).AssertNotFound()

	if !signedIn(t, theirs) {
		t.Error("the stranger was signed out")
	}
	refused := loggedOf(t, client, "access_refused")
	if len(refused) != 2 {
		t.Fatalf("%d refusals were logged, want one for each handle", len(refused))
	}
	for i, want := range []string{handle, nobodys} {
		if *refused[i].AuthenticatableID != id || refused[i].Severity != "warning" ||
			!sameJSON(client.Context(), text(refused[i].Meta), `{"resource":"session","id":"`+want+`"}`) {
			t.Errorf("refusal %d was logged as %+v", i, refused[i])
		}
	}
	for _, row := range events(t, client) {
		if *row.AuthenticatableID == stranger && row.Type != "signed_in" {
			t.Errorf("the stranger's log has a %s", row.Type)
		}
	}
}

func TestAnythingNotShapedLikeAHandleIsA404BeforeAskingToConfirm(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	client.Travel(16 * time.Minute)

	for _, malformed := range []string{"not-a-handle", strings.Repeat("A", 64), strings.Repeat("0", 63), strings.Repeat("0", 65)} {
		b.DeleteJSON("/user/sessions/" + malformed).AssertNotFound()
	}

	// One shaped like a handle is asked to confirm first.
	assertConfirmRequired(t, b.DeleteJSON("/user/sessions/"+strings.Repeat("0", 64)))
	if refused := loggedOf(t, client, "access_refused"); len(refused) != 0 {
		t.Errorf("refusals were logged before a confirm: %+v", refused)
	}
}

func TestSigningOutEverywhereElseKeepsThisSessionAlone(t *testing.T) {
	parallel(t)

	var announced []keyring.RegisteredSessionEnded
	client := newApp(t, quick(), announcements(&announced), withDDL)
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	first := signedInBrowser(t, client, "Browser 1")
	second := signedInBrowser(t, client, "Browser 2")
	third := signedInBrowser(t, client, "Browser 3")
	sent := first.GetJSON("/user/sessions").AssertOK()
	mine := ownHandle(t, first)
	copied := copyOf(t, client, sent.Cookie(sessionCookie(client)), "Browser 1")
	record := recordOn(t, client, "Browser 1")

	first.DeleteJSON("/user/sessions").AssertOK().AssertExactJSON(map[string]any{
		"status":  "sessions-revoked",
		"message": "You've been signed out everywhere else.",
	})

	assertSignedOut(t, second.GetJSON("/user/sessions"))
	assertSignedOut(t, third.GetJSON("/user/sessions"))

	// This session carries on, on a new ID and record, under its handle.
	left := listed(t, first)
	if len(left) != 1 || left[0]["id"] != mine || left[0]["current"] != true {
		t.Errorf("the list holds %v, want this session alone under its handle", left)
	}
	if open := openRecords(t, client); len(open) != 1 || open[0] == record {
		t.Errorf("the open records are %v, want one new one", open)
	}
	// A copy of its cookie from before doesn't get to stay.
	if signedIn(t, copied) {
		t.Error("a copy of the browser's cookie from before is still signed in")
	}

	everywhere := 0
	for _, row := range sessionRows(t, client) {
		if row.EndReason != nil && *row.EndReason == "signed_out_everywhere" {
			everywhere++
			if row.AnnouncedAt == nil {
				t.Errorf("record %s wasn't noted as announced", row.ID)
			}
		}
	}
	if everywhere != 2 {
		t.Errorf("%d records ended as signed_out_everywhere, want 2", everywhere)
	}
	reasons := 0
	for _, e := range announced {
		if e.Reason == "signed_out_everywhere" {
			reasons++
		}
	}
	if reasons != 2 {
		t.Errorf("signing out everywhere else announced %+v", announced)
	}
	if revoked := loggedOf(t, client, "sessions_revoked"); len(revoked) != 1 || text(revoked[0].Meta) != `{"count":2}` {
		t.Errorf("signing out everywhere else was logged as %+v", revoked)
	}
	if contested := loggedOf(t, client, "session_contested"); len(contested) != 0 {
		t.Errorf("moving this session was taken for a contest: %+v", contested)
	}
}

func TestSigningOutEverywhereElseClosesTheWaysBackIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Features.Devices = true
	}))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	first := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"remember_token": "the old token"}); err != nil {
		t.Fatal(err)
	}
	trusted := client.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	if _, err := db.Table("keyring_devices").Update(client.Context(), db.Values{"trusted_until": trusted}); err != nil {
		t.Fatal(err)
	}
	var kept string
	for _, row := range sessionRows(t, client) {
		if row.ID == recordOn(t, client, "Browser 1") {
			kept = *row.DeviceID
		}
	}
	client.Travel(time.Minute)
	before := client.Now().UTC().Add(-time.Minute).Truncate(time.Second)

	first.DeleteJSON("/user/sessions").AssertOK()

	token, err := db.Table("users").Where("id", "=", id).Value[*string](client.Context(), "remember_token")
	if err != nil {
		t.Fatal(err)
	}
	if token == nil || *token == "the old token" || len(*token) != 60 {
		t.Errorf("the remember token is %v, want a new one of 60 characters", token)
	}

	type device struct {
		ID           string     `db:"id"`
		TrustedUntil *time.Time `db:"trusted_until"`
		UpdatedAt    time.Time  `db:"updated_at"`
	}
	devices, err := db.Select[device](client.Context(), "select id, trusted_until, updated_at from keyring_devices")
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 2 {
		t.Fatalf("there are %d devices, want 2", len(devices))
	}
	for _, d := range devices {
		if (d.ID == kept) != (d.TrustedUntil != nil) {
			t.Errorf("device %s is trusted until %v, want only this browser's still trusted", d.ID, d.TrustedUntil)
		}
		// Updated as Eloquent's update() touches updated_at, the one kept
		// left as it was.
		want := client.Now().UTC().Truncate(time.Second)
		if d.ID == kept {
			want = before
		}
		if !d.UpdatedAt.Equal(want) {
			t.Errorf("device %s was updated at %v, want %v", d.ID, d.UpdatedAt, want)
		}
	}

	// No browser counts as known for the rate limits until it signs in
	// again.
	sum := sha1.Sum([]byte(`user:App\Models\User:` + itoa(id)))
	since, found, err := cache.Get[int64](client.Context(), "keyring:known-since:"+hex.EncodeToString(sum[:]))
	if err != nil || !found || since != client.Now().Unix() {
		t.Errorf("the account's browsers were forgotten at %d (%v, %v), want now", since, found, err)
	}
}

func TestSigningOutEverywhereElseEndsTheUsersSessionsUnderAnotherTypeForTheSameTable(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	first := signedInBrowser(t, client, "Browser 1")
	now := client.Now().Unix()
	for stray, userType := range map[string]string{"stray": "pgsql:users", "another-users": "sqlite:teams"} {
		err := db.Table("keyring_sessions").Insert(client.Context(), db.Values{
			"id": stray, "user_id": itoa(id), "user_type": userType, "guard": "web", "assurance": 1,
			"authenticated_at": now, "last_activity_at": now, "expires_at": now + 3600, "remembered": false,
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	first.DeleteJSON("/user/sessions").AssertOK()

	if reason := endReasonOf(t, client, "stray"); reason != "signed_out_everywhere" {
		t.Errorf("the user's record under another type ended for %q, want signed_out_everywhere", reason)
	}
	// Another table's user with the same ID is someone else.
	if reason := endReasonOf(t, client, "another-users"); reason != "" {
		t.Errorf("another user's record ended for %q", reason)
	}
	if revoked := loggedOf(t, client, "sessions_revoked"); len(revoked) != 1 || text(revoked[0].Meta) != `{"count":1}` {
		t.Errorf("signing out everywhere else was logged as %+v", revoked)
	}
}

func TestAFailedSignOutEverywhereStillGivesANewRememberTokenAndMovesOn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), withDDL)
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	other := signedInBrowser(t, client, "Browser 2")
	record := recordOn(t, client, "Browser 1")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"remember_token": "the old token"}); err != nil {
		t.Fatal(err)
	}

	// The registry fails as the others are signed out.
	refuseEnding(t, client, "new.end_reason = 'signed_out_everywhere'")

	b.DeleteJSON("/user/sessions").AssertStatus(500)

	// The token changed all the same, so no remember cookie brings another
	// browser back, and this browser moved on to a new record.
	token, err := db.Table("users").Where("id", "=", id).Value[string](client.Context(), "remember_token")
	if err != nil || token == "the old token" {
		t.Errorf("the remember token is %q (%v), want a new one", token, err)
	}
	moved, err := db.Table("keyring_sessions").Where("id", "=", record).Value[*string](client.Context(), "replaced_by")
	if err != nil || moved == nil {
		t.Errorf("the browser's record moved to %v (%v), want a new one", moved, err)
	}
	if !signedIn(t, b) {
		t.Error("the browser was signed out")
	}
	// What failed to end didn't, and nothing said it had.
	if !signedIn(t, other) {
		t.Error("the other browser was signed out")
	}
	if revoked := loggedOf(t, client, "sessions_revoked"); len(revoked) != 0 {
		t.Errorf("a failed sign out was logged as %+v", revoked)
	}
}

// On SQLite, which locks no user's row, what ended before the failure stays
// ended, and is announced. On PostgreSQL the revocation holds the user's
// row in a transaction, as the PHP package's database registry does, and
// the failure rolls it back whole: nothing ended, so nothing is announced.
func TestWhatWasEndedBeforeAFailureIsStillAnnounced(t *testing.T) {
	parallel(t)

	var announced []keyring.RegisteredSessionEnded
	client := newApp(t, quick(), announcements(&announced), withDDL)
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")
	signedInBrowser(t, client, "Browser 3")
	others := []string{recordOn(t, client, "Browser 2"), recordOn(t, client, "Browser 3")}
	// The others end in the order of their IDs, and the second fails.
	last := max(others[0], others[1])
	refuseEnding(t, client, "new.end_reason = 'signed_out_everywhere' and new.id = '"+last+"'")

	b.DeleteJSON("/user/sessions").AssertStatus(500)

	first := min(others[0], others[1])
	ended := 0
	for _, row := range sessionRows(t, client) {
		if row.ID == first && onSQLite() && (row.AnnouncedAt == nil || *row.AnnouncedAt != client.Now().Unix()) {
			t.Errorf("the record that ended is %+v, want it noted as announced", row)
		}
		if row.EndReason != nil && *row.EndReason == "signed_out_everywhere" {
			ended++
		}
	}
	if !onSQLite() {
		if ended != 0 || len(announced) != 0 {
			t.Errorf("%d records ended and %+v were announced, want the failure to roll them all back", ended, announced)
		}

		return
	}
	if ended != 1 {
		t.Errorf("%d records ended, want the one before the failure", ended)
	}
	if len(announced) != 1 || announced[0].Reason != "signed_out_everywhere" {
		t.Errorf("the failure announced %+v", announced)
	}
}

func TestAFailedMoveToANewRecordEndsTheOneTheBrowserIsOn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), withDDL)
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")

	// The registry fails as the session moves to a new record.
	refuseMoves(t, client)

	b.DeleteJSON("/user/sessions").AssertStatus(500)

	// Rather than a copy of the session and this browser both carrying on
	// on the old record, neither does.
	if open := openRecords(t, client); len(open) != 0 {
		t.Errorf("records %v are open", open)
	}
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
}

func TestEndingASessionFollowsARecordThatMovedWhileItLooked(t *testing.T) {
	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	first := signedInBrowser(t, client, "Browser 1")
	second := signedInBrowser(t, client, "Browser 2")
	theirs := ownHandle(t, second)
	record := recordOn(t, client, "Browser 2")

	// The session moves on between finding where it is and ending it.
	var moved atomic.Bool
	keyring.OnRevokingLatestForTest(t.Cleanup, func(ctx context.Context) {
		if !moved.Swap(true) {
			if err := moveRecord(ctx, record, "successor"); err != nil {
				t.Error(err)
			}
		}
	})

	first.DeleteJSON("/user/sessions/" + theirs).AssertOK()

	if reason := endReasonOf(t, client, "successor"); reason != "revoked" {
		t.Errorf("the record it moved to ended for %q, want revoked", reason)
	}
	if open := openRecords(t, client); len(open) != 1 || open[0] != recordOn(t, client, "Browser 1") {
		t.Errorf("the open records are %v, want the first browser's alone", open)
	}
}

func TestAConfirmWaitsForTheSessionsRevocation(t *testing.T) {
	client := newApp(t, quick())
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	first := signedInBrowser(t, client, "Browser 1")
	second := signedInBrowser(t, client, "Browser 2")
	theirs := ownHandle(t, second)
	second.GetJSON("/confirm").AssertOK()

	// The session's own browser confirms, which moves its record, while
	// it's being ended.
	confirmed := make(chan struct{})
	var waited atomic.Bool
	keyring.OnRevokingLatestForTest(t.Cleanup, func(context.Context) {
		go func() {
			defer close(confirmed)
			second.PostJSON("/confirm/password", map[string]any{"password": password})
		}()
		select {
		case <-confirmed:
			t.Error("the confirm moved the record while it was being ended")
		case <-time.After(300 * time.Millisecond):
			waited.Store(true)
		}
	})

	first.DeleteJSON("/user/sessions/" + theirs).AssertOK()
	<-confirmed

	if !waited.Load() {
		t.Fatal("the revocation never paused")
	}
	// It waited, then found the record ended: there's nothing to carry on.
	if open := openRecords(t, client); len(open) != 1 || open[0] != recordOn(t, client, "Browser 1") {
		t.Errorf("the open records are %v, want the first browser's alone", open)
	}
	if signedIn(t, second) {
		t.Error("the browser whose session ended is still signed in")
	}
}

func TestSigningOutEverywhereElseEndsWhereASessionMovedWhileItLooked(t *testing.T) {
	var announced []keyring.RegisteredSessionEnded
	client := newApp(t, quick(), announcements(&announced), withDDL)
	createUser(t, client, "taylor@example.test")
	first := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")
	kept, other := recordOn(t, client, "Browser 1"), recordOn(t, client, "Browser 2")

	// The other session moves on between finding the records and ending
	// them.
	var moved atomic.Bool
	keyring.OnRevokingFoundForTest(t.Cleanup, func(ctx context.Context) {
		if !moved.Swap(true) {
			if err := moveRecord(ctx, other, "successor"); err != nil {
				t.Error(err)
			}
		}
	})

	first.DeleteJSON("/user/sessions").AssertOK()

	if reason := endReasonOf(t, client, "successor"); reason != "signed_out_everywhere" {
		t.Errorf("the record it moved to ended for %q, want signed_out_everywhere", reason)
	}
	for _, id := range openRecords(t, client) {
		if id == kept || id == other || id == "successor" {
			t.Errorf("record %s is still open", id)
		}
	}
	// The record that moved isn't announced: its session carried on on the
	// one it moved to, which is.
	if len(announced) != 1 || announced[0].Reason != "signed_out_everywhere" {
		t.Errorf("signing out announced %+v", announced)
	}
	if revoked := loggedOf(t, client, "sessions_revoked"); len(revoked) != 1 || text(revoked[0].Meta) != `{"count":1}` {
		t.Errorf("signing out everywhere else was logged as %+v", revoked)
	}
}

func TestSigningOutEverywhereElseEndsTrustWithDevicesOffToo(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	first := signedInBrowser(t, client, "Browser 1")
	// Trusted while devices were on.
	now := client.Now().UTC().Truncate(time.Second)
	err := db.Table("keyring_devices").Insert(client.Context(), db.Values{
		"id": "01kbz0000000000000000000aa", "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"token_hash": strings.Repeat("a", 64), "first_seen_at": now, "last_seen_at": now,
		"trusted_until": now.Add(24 * time.Hour), "created_at": now, "updated_at": now,
	})
	if err != nil {
		t.Fatal(err)
	}

	first.DeleteJSON("/user/sessions").AssertOK()

	trusted, err := db.Table("keyring_devices").WhereNotNull("trusted_until").Exists(client.Context())
	if err != nil || trusted {
		t.Errorf("a device is still trusted (%v)", err)
	}
}

// carriedOn are the IDs of the records still in use: neither ended nor
// moved on.
func carriedOn(t testing.TB, client *laraveltest.Client) []string {
	t.Helper()

	ids, err := db.Table("keyring_sessions").WhereNull("revoked_at").WhereNull("replaced_by").OrderBy("id").Pluck[string](client.Context(), "id")
	if err != nil {
		t.Fatal(err)
	}

	return ids
}

func TestEndingASessionFollowsARecordThatWasResumedWhileItLooked(t *testing.T) {
	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	first := signedInBrowser(t, client, "Browser 1")
	second := signedInBrowser(t, client, "Browser 2")
	theirs := ownHandle(t, second)
	record := recordOn(t, client, "Browser 2")

	// "Remember me" carries the session on to a new record between finding
	// where it is and ending it: the old record names the new one, but
	// isn't ended, as the PHP package's resume() leaves it.
	var resumed atomic.Bool
	keyring.OnRevokingLatestForTest(t.Cleanup, func(ctx context.Context) {
		if resumed.Swap(true) {
			return
		}
		now := time.Now().Unix()
		if _, err := db.Exec(ctx, "update keyring_sessions set replaced_by = 'resumed', replaced_at = ? where id = ?", now, record); err != nil {
			t.Error(err)
		}
		if _, err := db.Exec(ctx, `insert into keyring_sessions (id, origin, user_id, user_type, guard, device_id, assurance,
				ip, user_agent, authenticated_at, last_activity_at, expires_at, remembered)
			select 'resumed', coalesce(origin, id), user_id, user_type, guard, device_id, 0, ip, user_agent,
				authenticated_at, last_activity_at, expires_at, true from keyring_sessions where id = ?`, record); err != nil {
			t.Error(err)
		}
	})

	first.DeleteJSON("/user/sessions/" + theirs).AssertOK()

	// The record it was carried on to ended, rather than the one it left.
	if reason := endReasonOf(t, client, "resumed"); reason != "revoked" {
		t.Errorf("the record it was carried on to ended for %q, want revoked", reason)
	}
	if open := carriedOn(t, client); len(open) != 1 || open[0] != recordOn(t, client, "Browser 1") {
		t.Errorf("the records in use are %v, want the first browser's alone", open)
	}
}

func TestMovingARecordLeavesAnotherUsersAlone(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	taylor := createUser(t, client, "taylor@example.test")
	createUser(t, client, "stranger@example.test")
	signedInBrowser(t, client, "Browser 1")
	theirs := browser(client, "Browser 2")
	signIn(theirs, "stranger@example.test", password).AssertOK()
	record := recordOn(t, client, "Browser 2")

	// A session of Taylor's asks to move the stranger's record, as one
	// whose guard was handed a record ID from elsewhere would.
	moved, err := keyring.MoveRecordForTest(client.Context(), &user{ID: taylor}, record)
	if err != nil {
		t.Fatal(err)
	}
	if moved != "" {
		t.Errorf("the stranger's record moved to %s for Taylor", moved)
	}

	// Neither moved nor ended: the stranger carries on.
	if open := carriedOn(t, client); len(open) != 2 {
		t.Errorf("the records in use are %v, want both browsers'", open)
	}
	if !signedIn(t, theirs) {
		t.Error("the stranger was signed out")
	}
}

// reportsInto keeps every error the application reports, to read what
// each says.
func reportsInto(reported *[]error) laraveltest.Option {
	var mu sync.Mutex

	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Errors.Report = func(_ context.Context, err error) {
			mu.Lock()
			defer mu.Unlock()
			*reported = append(*reported, err)
		}
	})
}

// anyReported reports whether an error reported says text.
func anyReported(reported []error, text string) bool {
	return slices.ContainsFunc(reported, func(err error) bool { return strings.Contains(err.Error(), text) })
}

// trustEveryDevice trusts every device for a day.
func trustEveryDevice(t testing.TB, client *laraveltest.Client) {
	t.Helper()

	trusted := client.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	if _, err := db.Table("keyring_devices").Update(client.Context(), db.Values{"trusted_until": trusted}); err != nil {
		t.Fatal(err)
	}
}

// trustedDevices are the IDs of the devices still trusted.
func trustedDevices(t testing.TB, client *laraveltest.Client) []string {
	t.Helper()

	ids, err := db.Table("keyring_devices").WhereNotNull("trusted_until").OrderBy("id").Pluck[string](client.Context(), "id")
	if err != nil {
		t.Fatal(err)
	}

	return ids
}

// deviceOf is the device the browser with this user agent signed in on.
func deviceOf(t testing.TB, client *laraveltest.Client, agent string) string {
	t.Helper()

	record := recordOn(t, client, agent)
	for _, row := range sessionRows(t, client) {
		if row.ID == record && row.DeviceID != nil {
			return *row.DeviceID
		}
	}
	t.Fatalf("%s signed in on no device", agent)

	return ""
}

// refuseTrustChanges has the database refuse to change a device's trust.
func refuseTrustChanges(t testing.TB, client *laraveltest.Client) {
	t.Helper()

	statements := []string{`create function keyring_refuse_trust() returns trigger as $$
			begin
				raise exception 'no trust change';
			end
		$$ language plpgsql`,
		`create trigger keyring_refuse_trust before update on keyring_devices
			for each row execute function keyring_refuse_trust()`,
	}
	if onSQLite() {
		statements = []string{`create trigger keyring_refuse_trust before update on keyring_devices
			begin select raise(abort, 'no trust change'); end`}
	} else if isMySQL(client.Context()) {
		statements = []string{`create trigger keyring_refuse_trust before update on keyring_devices
			for each row begin signal sqlstate '45000' set message_text = 'no trust change'; end`}
	}
	for _, statement := range statements {
		if _, err := db.Exec(client.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAFailedSignOutEverywhereStillEndsTheDevicesTrust(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices), withDDL)
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")
	kept := deviceOf(t, client, "Browser 1")
	trustEveryDevice(t, client)
	refuseEnding(t, client, "new.end_reason = 'signed_out_everywhere'")

	b.DeleteJSON("/user/sessions").AssertStatus(500)

	if trusted := trustedDevices(t, client); !slices.Equal(trusted, []string{kept}) {
		t.Errorf("the trusted devices are %v, want this browser's %s alone", trusted, kept)
	}
}

func TestAFailedSignOutEverywhereReportsWhatElseFailed(t *testing.T) {
	var reported []error
	client := newApp(t, quick(withDevices).FindUsersWith(brokenRememberTokens{}), reportsInto(&reported), withDDL)
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")
	rememberUser(t, client, id)
	trustEveryDevice(t, client)
	refuseEnding(t, client, "new.end_reason = 'signed_out_everywhere'")
	refuseTrustChanges(t, client)

	b.DeleteJSON("/user/sessions").AssertStatus(500)

	// The revocation's failure is the one answered; the others are
	// reported rather than lost.
	if !anyReported(reported, "no ending") {
		t.Errorf("the revocation's failure wasn't reported: %v", reported)
	}
	if !anyReported(reported, "the users table can't be written") {
		t.Errorf("the remember token's failure wasn't reported: %v", reported)
	}
	if !anyReported(reported, "no trust change") {
		t.Errorf("the devices' failure wasn't reported: %v", reported)
	}
}

// forgetfulCache is a cache that can't keep when an account's browsers
// were forgotten.
type forgetfulCache struct {
	*cache.MemoryStore
}

func (c forgetfulCache) Put(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if strings.Contains(key, "known-since") {
		return errors.New("the cache can't be written")
	}

	return c.MemoryStore.Put(ctx, key, value, ttl)
}

func TestTheDevicesTrustEndsEvenWhenTheBrowsersCantBeForgotten(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Cache = forgetfulCache{cache.NewMemoryStore()}
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")
	kept := deviceOf(t, client, "Browser 1")
	trustEveryDevice(t, client)

	b.DeleteJSON("/user/sessions").AssertStatus(500)

	if trusted := trustedDevices(t, client); !slices.Equal(trusted, []string{kept}) {
		t.Errorf("the trusted devices are %v, want this browser's %s alone", trusted, kept)
	}
	// The other sessions ended all the same.
	if open := carriedOn(t, client); len(open) != 1 {
		t.Errorf("the records %v carry on, want this browser's new one alone", open)
	}
}

func TestEndingARecordLeavesAnotherUsersAlone(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	taylor := createUser(t, client, "taylor@example.test")
	createUser(t, client, "stranger@example.test")
	signedInBrowser(t, client, "Browser 1")
	theirs := browser(client, "Browser 2")
	signIn(theirs, "stranger@example.test", password).AssertOK()
	record := recordOn(t, client, "Browser 2")

	// Ending one of Taylor's sessions finds the stranger's record, as one
	// a record of Taylor's had been moved on to from elsewhere would. The
	// PHP package's revoke() would end it; Keyring for Go doesn't.
	ended, err := keyring.RevokeSessionForTest(client.Context(), &user{ID: taylor}, record)
	if err != nil {
		t.Fatal(err)
	}
	if ended {
		t.Error("the stranger's record ended for Taylor")
	}
	if reason := endReasonOf(t, client, record); reason != "" {
		t.Errorf("the stranger's record ended for %q", reason)
	}
	if !signedIn(t, theirs) {
		t.Error("the stranger was signed out")
	}
}

func TestSigningOutEverywhereElseWaitsForTheLockOnTheUsersSessions(t *testing.T) {
	keyring.WaitForOwnerForTest(t.Cleanup, 200*time.Millisecond)
	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	other := signedInBrowser(t, client, "Browser 2")

	// Another change to Taylor's sessions holds the lock throughout.
	release, err := keyring.HoldOwnerForTest(client.Context(), &user{ID: id})
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	// Not a 423, which a Keyring client would take for a step-up to do.
	b.DeleteJSON("/user/sessions").AssertStatus(500)
	if !signedIn(t, other) {
		t.Error("the other browser was signed out without the lock")
	}

	// Once it's free, signing out everywhere else goes ahead.
	release()
	other.DeleteJSON("/user/sessions").AssertOK()
	if open := carriedOn(t, client); len(open) != 1 {
		t.Errorf("the records %v carry on, want the second browser's new one alone", open)
	}
}
