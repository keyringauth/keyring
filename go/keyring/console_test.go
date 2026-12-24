package keyring_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	keyring "keyringauth.com/go"
)

// The console commands (keyring:prune, keyring:sweep and keyring:sign-out),
// and the registry's announcement of every session that ends, which the
// sweep keeps up, as the Rust crate's tests/it/console.rs has them.

const (
	consoleEmail = "taylor@example.test"
	consoleOther = "jess@example.test"
)

// recordOf is the user's one record: its end reason, when it was
// announced, its failed tries, and when it's next tried.
type announcedRecord struct {
	EndReason        *string `db:"end_reason"`
	AnnouncedAt      *int64  `db:"announced_at"`
	AnnounceAttempts int64   `db:"announce_attempts"`
	AnnounceAfter    *int64  `db:"announce_after"`
}

func usersRecord(t testing.TB, client *laraveltest.Client, id int64) announcedRecord {
	t.Helper()

	record, err := db.SelectOne[announcedRecord](client.Context(), `select end_reason, announced_at, announce_attempts,
		announce_after from keyring_sessions where user_id = ?`, itoa(id))
	if err != nil {
		t.Fatal(err)
	}

	return record
}

func orNil(value *string) string {
	if value == nil {
		return "<nil>"
	}

	return *value
}

func number(value *int64) string {
	if value == nil {
		return "<nil>"
	}

	return fmt.Sprint(*value)
}

// everyoneSignedOut collects the EveryoneSignedOut events the application
// dispatches.
func everyoneSignedOut(said *[]keyring.EveryoneSignedOut) laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, e keyring.EveryoneSignedOut) error {
			*said = append(*said, e)

			return nil
		}))
	})
}

// failingAnnouncements fails every announcement, as a listener that
// throws would.
func failingAnnouncements() laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(context.Context, keyring.RegisteredSessionEnded) error {
			return errors.New("the listener is broken")
		}))
	})
}

// Announcements.

func TestAListenerThatFailsLeavesTheSessionForTheSweep(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), failingAnnouncements())
	client.FreezeSecond()
	id := createUser(t, client, consoleEmail)
	b := signedInBrowser(t, client, "Browser 1")

	// Signing out still works.
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()
	if signedIn(t, b) {
		t.Fatal("the browser is still signed in")
	}

	now := client.Now().Unix()
	record := usersRecord(t, client, id)
	if orNil(record.EndReason) != "logged_out" || record.AnnouncedAt != nil || record.AnnounceAttempts != 1 || number(record.AnnounceAfter) != fmt.Sprint(now+300) {
		t.Fatalf("the record is %s, announced at %s, tried %d times and next at %s", orNil(record.EndReason), number(record.AnnouncedAt), record.AnnounceAttempts, number(record.AnnounceAfter))
	}

	// Tried again once it's due, and put off for longer.
	client.Travel(301 * time.Second)
	client.Command("keyring:sweep").AssertSuccessful().
		AssertErrorOutputContains("Ended 0 timed-out sessions, and announced 1 ended sessions again.")

	now = client.Now().Unix()
	record = usersRecord(t, client, id)
	if record.AnnouncedAt != nil || record.AnnounceAttempts != 2 || number(record.AnnounceAfter) != fmt.Sprint(now+600) {
		t.Errorf("after the sweep the record is announced at %s, tried %d times and next at %s", number(record.AnnouncedAt), record.AnnounceAttempts, number(record.AnnounceAfter))
	}
}

func TestTheSweepAnnouncesAgainWhatWasLost(t *testing.T) {
	parallel(t)

	var announced []keyring.RegisteredSessionEnded
	client := newApp(t, quick(), announcements(&announced))
	client.FreezeSecond()
	lost := createUser(t, client, consoleEmail)
	recent := createUser(t, client, consoleOther)
	givenUp := createUser(t, client, "sam@example.test")
	for _, email := range []string{consoleEmail, consoleOther, "sam@example.test"} {
		b := browser(client, "Browser "+email)
		signIn(b, email, password).AssertOK()
	}

	// Ended without its announcement going out: ten minutes ago, a moment
	// ago (perhaps still being announced) and two days ago.
	now := client.Now().Unix()
	for user, ago := range map[int64]int64{lost: 600, recent: 60, givenUp: 2 * 86_400} {
		if _, err := db.Exec(client.Context(), "update keyring_sessions set revoked_at = ?, end_reason = 'password_changed' where user_id = ?", now-ago, itoa(user)); err != nil {
			t.Fatal(err)
		}
	}

	client.Command("keyring:sweep").AssertSuccessful().
		AssertErrorOutputContains("Ended 0 timed-out sessions, and announced 1 ended sessions again.")

	if len(announced) != 1 || announced[0].UserID != itoa(lost) || announced[0].Reason != "password_changed" || announced[0].EndedAt != now-600 {
		t.Fatalf("the sweep announced %+v, want the lost one alone, as it ended", announced)
	}
	if record := usersRecord(t, client, lost); number(record.AnnouncedAt) != fmt.Sprint(now) {
		t.Errorf("the lost one is announced at %s, want now", number(record.AnnouncedAt))
	}
	for _, user := range []int64{recent, givenUp} {
		if record := usersRecord(t, client, user); record.AnnouncedAt != nil {
			t.Errorf("user %d's record is announced at %s, want it left alone", user, number(record.AnnouncedAt))
		}
	}
}

func TestTheSweepEndsSessionsThatTimedOut(t *testing.T) {
	parallel(t)

	var announced []keyring.RegisteredSessionEnded
	client := newApp(t, quick(), announcements(&announced))
	client.FreezeSecond()
	idle := createUser(t, client, consoleEmail)
	used := createUser(t, client, consoleOther)
	idling := browser(client, "Browser 1")
	signIn(idling, consoleEmail, password).AssertOK()
	using := browser(client, "Browser 2")
	signIn(using, consoleOther, password).AssertOK()

	client.Travel(time.Hour)
	if !signedIn(t, using) {
		t.Fatal("the session in use was signed out")
	}
	client.Travel(time.Hour + time.Second)

	client.Command("keyring:sweep").AssertSuccessful().
		AssertErrorOutputContains("Ended 1 timed-out sessions, and announced 0 ended sessions again.")

	now := client.Now().Unix()
	if record := usersRecord(t, client, idle); orNil(record.EndReason) != "idle" || number(record.AnnouncedAt) != fmt.Sprint(now) {
		t.Errorf("the idle session's record is %s, announced at %s, want idle and announced now", orNil(record.EndReason), number(record.AnnouncedAt))
	}
	if record := usersRecord(t, client, used); record.EndReason != nil {
		t.Errorf("the session in use ended as %s", orNil(record.EndReason))
	}
	if len(announced) != 1 || announced[0].Reason != "idle" || announced[0].UserID != itoa(idle) {
		t.Errorf("the sweep announced %+v, want the idle session alone", announced)
	}

	// The browser finds out on its next request.
	if signedIn(t, idling) {
		t.Error("the idle browser is still signed in")
	}

	// Past its absolute limit, a session has expired, whatever its use.
	client.Travel(30 * 24 * time.Hour)
	client.Command("keyring:sweep").AssertSuccessful()
	if record := usersRecord(t, client, used); orNil(record.EndReason) != "expired" {
		t.Errorf("the session past its absolute limit ended as %s, want expired", orNil(record.EndReason))
	}
}

func TestTheSweepLeavesWhatOneRunCantTakeForTheNext(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Sessions.SweepLimit = 2 }))
	client.FreezeSecond()
	for _, email := range []string{consoleEmail, consoleOther, "sam@example.test"} {
		createUser(t, client, email)
		signIn(browser(client, "Browser "+email), email, password).AssertOK()
	}

	client.Travel(3 * time.Hour)

	client.Command("keyring:sweep").AssertSuccessful().
		AssertErrorOutputContains("Ended 2 timed-out sessions").
		AssertErrorOutputContains("More are left than one run may take (2 of each). The next run carries on.")

	client.Command("keyring:sweep").AssertSuccessful().
		AssertErrorOutputContains("Ended 1 timed-out sessions").
		AssertErrorOutputMissing("More are left")
}

// A reason the PHP package doesn't know is announced as revoked, as its
// SessionEndReason::tryFrom() ?? Revoked.
func TestTheSweepAnnouncesAnUnknownReasonAsRevoked(t *testing.T) {
	parallel(t)

	var announced []keyring.RegisteredSessionEnded
	client := newApp(t, quick(), announcements(&announced))
	client.FreezeSecond()
	ctx := client.Context()
	now := client.Now().Unix()
	for id, reason := range map[string]any{"unknown": "made_up", "known": "account_deleted", "empty": "", "none": nil} {
		if err := db.Table("keyring_sessions").Insert(ctx, db.Values{
			"id": id, "user_id": id, "user_type": keyring.From[user](ctx).Config().SessionUserType, "guard": "web",
			"authenticated_at": now - 3600, "last_activity_at": now - 3600, "expires_at": now + 3600,
			"revoked_at": now - 600, "end_reason": reason,
		}); err != nil {
			t.Fatal(err)
		}
	}

	client.Command("keyring:sweep").AssertSuccessful().
		AssertErrorOutputContains("announced 4 ended sessions again")

	reasons := map[string]string{}
	for _, e := range announced {
		reasons[e.UserID] = e.Reason
	}
	if want := map[string]string{"unknown": "revoked", "known": "account_deleted", "empty": "revoked", "none": "revoked"}; !maps.Equal(reasons, want) {
		t.Errorf("the sweep announced %v, want %v", reasons, want)
	}
}

// The sweep logs a SweepEvery it can't use as it is once a day, from the
// command, which App.Run has given slog the application's logger by then:
// not as the application starts, before it has.
func TestASweepEveryTooLongIsLoggedByTheSweepOnceADay(t *testing.T) {
	capture := captureLog(t)
	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Sessions.SweepEvery = 24 * time.Hour }))
	const problem = "Keyring's Sessions.SweepEvery is longer than 12 hours, so the sweep runs every 12 hours: a revocation it misses for a day is given up on."
	logged := func() int {
		capture.mu.Lock()
		defer capture.mu.Unlock()

		count := 0
		for _, record := range capture.records {
			if record.Message == problem {
				count++
			}
		}

		return count
	}

	if count := logged(); count != 0 {
		t.Fatalf("the problem was logged %d times as the application started", count)
	}

	client.Command("keyring:sweep").AssertSuccessful().AssertErrorOutputContains(problem)
	client.Command("keyring:sweep").AssertSuccessful().AssertErrorOutputContains(problem)
	if count := logged(); count != 1 {
		t.Errorf("two sweeps logged the problem %d times, want once", count)
	}

	client.Travel(24*time.Hour + time.Second)
	client.Command("keyring:sweep").AssertSuccessful()
	if count := logged(); count != 2 {
		t.Errorf("a sweep a day on logged the problem %d times in all, want twice", count)
	}
}

// Rust's audit (fb54b008): what the sweep ended before a failure is still
// announced, rather than left for the next run to find ended and
// unannounced.
func TestWhatTheSweepEndedBeforeAFailureIsStillAnnounced(t *testing.T) {
	var announced []keyring.RegisteredSessionEnded
	client := newApp(t, quick(), announcements(&announced))
	client.FreezeSecond()
	for _, email := range []string{consoleEmail, consoleOther, "sam@example.test"} {
		createUser(t, client, email)
		signIn(browser(client, "Browser "+email), email, password).AssertOK()
	}
	client.Travel(3 * time.Hour)

	left := 2
	keyring.OnSweepingRecordForTest(t.Cleanup, func(context.Context) error {
		if left == 0 {
			return errors.New("the database went away")
		}
		left--

		return nil
	})

	client.Command("keyring:sweep").AssertExitCode(1).AssertErrorOutputContains("the database went away")

	if len(announced) != 2 {
		t.Fatalf("the sweep announced %d sessions, want the two it ended", len(announced))
	}
	unannounced := 0
	for _, row := range sessionRows(t, client) {
		if row.RevokedAt != nil && row.AnnouncedAt == nil {
			unannounced++
		}
	}
	if unannounced != 0 {
		t.Errorf("%d ended sessions are left unannounced", unannounced)
	}
}

// ownerLockFree records whether the lock on each announced session's owner
// was free when its announcement went out, in the order they went: a
// listener that ends one of the owner's sessions would need it.
func ownerLockFree(free *[]bool) laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(ctx context.Context, e keyring.RegisteredSessionEnded) error {
			sum := sha256.Sum256([]byte(e.UserType + "|" + e.UserID))
			got, err := cache.Lock("keyring:sessions:"+hex.EncodeToString(sum[:]), time.Second).Run(ctx, func(context.Context) error { return nil })
			*free = append(*free, err == nil && got)

			return err
		}))
	})
}

func TestAListenerRunsOnceTheOwnersLockIsLetGo(t *testing.T) {
	parallel(t)

	var free []bool
	client := newApp(t, quick(), ownerLockFree(&free))
	createUser(t, client, consoleEmail)
	first := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")
	signedInBrowser(t, client, "Browser 3")

	// Signing out everywhere else ends both under the owner's lock.
	first.DeleteJSON("/user/sessions").AssertOK()

	if !slices.Equal(free, []bool{true, true}) {
		t.Errorf("the owner's lock was free %v, want free for both announcements", free)
	}
}

// Signing out.

func TestSigningEveryoneOutEndsEverySessionAndSaysSoOnce(t *testing.T) {
	parallel(t)

	var announced []keyring.RegisteredSessionEnded
	var said []keyring.EveryoneSignedOut
	client := newApp(t, quick(), announcements(&announced), everyoneSignedOut(&said))
	client.FreezeSecond()
	first := createUser(t, client, consoleEmail)
	second := createUser(t, client, consoleOther)
	b := signedInBrowser(t, client, "Browser 1")
	signIn(browser(client, "Browser 2"), consoleOther, password).AssertOK()

	client.Command("keyring:sign-out --all --force").AssertSuccessful().
		AssertErrorOutputContains("Signed everyone out. Each browser finds out on its next request.")

	now := client.Now().Unix()
	for _, id := range []int64{first, second} {
		if record := usersRecord(t, client, id); orNil(record.EndReason) != "everyone_signed_out" || number(record.AnnouncedAt) != fmt.Sprint(now) {
			t.Errorf("user %d's record is %s, announced at %s", id, orNil(record.EndReason), number(record.AnnouncedAt))
		}
	}
	if len(said) != 1 || said[0].At != now {
		t.Errorf("EveryoneSignedOut was %+v, want it once, now", said)
	}
	if len(announced) != 0 {
		t.Errorf("each session was announced as well: %+v", announced)
	}
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
}

func TestSigningEveryoneOutAsksFirst(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, consoleEmail)
	b := signedInBrowser(t, client, "Browser 1")

	client.Command("keyring:sign-out --all", laraveltest.Answer("Sign every user out of every session?", "no")).
		AssertExitCode(1).
		AssertErrorOutputContains("Nobody was signed out.")
	if record := usersRecord(t, client, id); record.EndReason != nil || !signedIn(t, b) {
		t.Fatal("the browser was signed out without a yes")
	}

	// Run unattended, the answer is no.
	client.Command("keyring:sign-out --all").AssertExitCode(1)
	if !signedIn(t, b) {
		t.Fatal("the browser was signed out without a yes")
	}

	client.Command("keyring:sign-out --all", laraveltest.Answer("Sign every user out of every session?", "yes")).
		AssertSuccessful()
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
}

func TestALostSignOutOfEveryoneIsSaidAgainByTheSweep(t *testing.T) {
	parallel(t)

	var announced []keyring.RegisteredSessionEnded
	var said []keyring.EveryoneSignedOut
	client := newApp(t, quick(), announcements(&announced), everyoneSignedOut(&said))
	client.FreezeSecond()
	id := createUser(t, client, consoleEmail)
	signedInBrowser(t, client, "Browser 1")

	client.Command("keyring:sign-out --all --force").AssertSuccessful()
	at := client.Now().Unix()

	// As if the event never went out.
	if _, err := db.Exec(client.Context(), "update keyring_sessions set announced_at = null"); err != nil {
		t.Fatal(err)
	}
	said = nil

	client.Travel(301 * time.Second)
	client.Command("keyring:sweep").AssertSuccessful()

	if len(said) != 1 || said[0].At != at {
		t.Errorf("the sweep said %+v, want the lost sign out of everyone, at its moment", said)
	}
	if len(announced) != 0 {
		t.Errorf("each session was announced as well: %+v", announced)
	}
	if record := usersRecord(t, client, id); number(record.AnnouncedAt) != fmt.Sprint(client.Now().Unix()) {
		t.Errorf("the record is announced at %s, want now", number(record.AnnouncedAt))
	}
}

// revocations collects the SessionsRevoked events the application
// dispatches.
func revocations(revoked *[]keyring.SessionsRevoked[user]) laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, e keyring.SessionsRevoked[user]) error {
			*revoked = append(*revoked, e)

			return nil
		}))
	})
}

func TestSigningOneUserOutEndsTheirSessionsAndNoOneElses(t *testing.T) {
	parallel(t)

	var announced []keyring.RegisteredSessionEnded
	var revoked []keyring.SessionsRevoked[user]
	client := newApp(t, quick(), announcements(&announced), revocations(&revoked))
	id := createUser(t, client, consoleEmail)
	other := createUser(t, client, consoleOther)
	theirs := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")
	others := browser(client, "Browser 3")
	signIn(others, consoleOther, password).AssertOK()

	client.Command("keyring:sign-out Taylor@Example.test").AssertSuccessful().
		AssertErrorOutputContains(fmt.Sprintf("Signed out %s (ID %d): 2 sessions ended.", consoleEmail, id)).
		// The tests' cache is the memory store, which another process
		// doesn't share (Rust's audit).
		AssertErrorOutputContains("The default cache store is this process's alone")

	if signedIn(t, theirs) {
		t.Error("the user is still signed in")
	}
	if !signedIn(t, others) {
		t.Error("someone else was signed out")
	}
	if len(announced) != 2 || announced[0].Reason != "signed_out_everywhere" || announced[0].UserID != itoa(id) {
		t.Errorf("the sign out announced %+v", announced)
	}
	if len(revoked) != 1 || revoked[0].User.ID != id || revoked[0].Count != 2 {
		t.Errorf("SessionsRevoked was %+v", revoked)
	}
	// Logged as the PHP package's listener logs it.
	if count, err := db.Table("keyring_events").Where("type", "=", "sessions_revoked").Where("authenticatable_id", "=", id).Count(client.Context()); err != nil || count != 1 {
		t.Errorf("the security log has %d sessions_revoked entries (%v), want one", count, err)
	}

	// By ID too.
	signIn(browser(client, "Browser 4"), consoleOther, password).AssertOK()
	client.Command(fmt.Sprintf("keyring:sign-out %d", other)).AssertSuccessful().
		AssertErrorOutputContains(fmt.Sprintf("Signed out %s (ID %d): 2 sessions ended.", consoleOther, other))
}

func TestANameThatCouldBeTwoPeopleSignsOutNeither(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	first := createUser(t, client, consoleEmail)
	named := createUser(t, client, itoa(first))
	b := signedInBrowser(t, client, "Browser 1")

	client.Command(fmt.Sprintf("keyring:sign-out %d", first)).AssertExitCode(1).
		AssertErrorOutputContains(fmt.Sprintf("[%d] could be %s (ID %d) or %d (ID %d). Pass --id with the ID of the one you mean.", first, consoleEmail, first, first, named))
	if !signedIn(t, b) {
		t.Fatal("someone was signed out")
	}

	client.Command(fmt.Sprintf("keyring:sign-out %d --id", first)).AssertSuccessful().
		AssertErrorOutputContains(fmt.Sprintf("Signed out %s (ID %d): 1 session ended.", consoleEmail, first))
	if signedIn(t, b) {
		t.Error("the user is still signed in")
	}
}

func TestSigningOutNeedsOneUserOrEveryone(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, consoleEmail)

	for _, line := range []string{"keyring:sign-out", "keyring:sign-out --all taylor@example.test"} {
		client.Command(line).AssertExitCode(2).
			AssertErrorOutputContains("Name one user to sign out, or pass --all to sign out everyone.")
	}

	client.Command("keyring:sign-out nobody@example.test").AssertExitCode(1).
		AssertErrorOutputContains("No user has the ID or username [nobody@example.test].")
}

// Pruning.

func TestPruningForgetsWhatIsPastItsTime(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, consoleEmail)
	ctx := client.Context()
	stored := func(ago time.Duration) time.Time { return client.Now().UTC().Truncate(time.Second).Add(-ago) }
	day := 24 * time.Hour
	old, recent := stored(400*day), stored(day)

	for _, row := range []struct {
		id    string
		owner int64
		at    time.Time
	}{{"old", 1000, old}, {"recent", 2000, recent}} {
		key := fmt.Sprintf("%026s", row.id)
		for table, values := range map[string]db.Values{
			"keyring_devices": {"id": key, "authenticatable_type": `App\Models\User`, "authenticatable_id": id, "token_hash": key,
				"revoked_at": row.at, "last_seen_at": recent, "created_at": row.at, "updated_at": row.at},
			"keyring_events": {"id": key, "authenticatable_type": `App\Models\User`, "authenticatable_id": id, "type": "signed_in", "created_at": row.at},
			"keyring_password_holds": {"id": key, "authenticatable_type": `App\Models\User`, "authenticatable_id": row.owner,
				"lifted_at": row.at, "created_at": row.at, "updated_at": row.at},
			// An email change that expired unconfirmed long ago, and one
			// that only just did.
			"keyring_pending_changes": {"id": key, "authenticatable_type": `App\Models\User`, "authenticatable_id": id, "attribute": "email",
				"value": "encrypted", "confirm_token": key, "revert_token": key, "expires_at": row.at, "created_at": row.at, "updated_at": row.at},
		} {
			if err := db.Table(table).Insert(ctx, values); err != nil {
				t.Fatal(table, err)
			}
		}
	}
	if err := db.Table("keyring_sign_in_changes").Insert(ctx, db.Values{
		"id": fmt.Sprintf("%026s", "old"), "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"changed_at": old, "password_set_at": nil, "created_at": old, "updated_at": old,
	}); err != nil {
		t.Fatal(err)
	}

	// Two records that ended and were announced, and one that ended a
	// moment ago whose announcement is still to go out.
	signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")
	now := client.Now().Unix()
	if _, err := db.Exec(ctx, "update keyring_sessions set revoked_at = ?, announced_at = ?", now, now); err != nil {
		t.Fatal(err)
	}
	signedInBrowser(t, client, "Browser 3")
	if _, err := db.Exec(ctx, "update keyring_sessions set revoked_at = ? where revoked_at is null", now); err != nil {
		t.Fatal(err)
	}
	// The security log's own entries of these sign ins are new, and stay.
	before, err := db.Table("keyring_events").Count(ctx)
	if err != nil {
		t.Fatal(err)
	}

	client.Command("keyring:prune").AssertSuccessful().
		AssertErrorOutputContains("Pruned 1 [keyring_devices] records.").
		AssertErrorOutputContains("Pruned 1 [keyring_pending_changes] records.").
		AssertErrorOutputContains("Pruned 1 [keyring_events] records.").
		AssertErrorOutputContains("Pruned 1 [keyring_sign_in_changes] records.").
		AssertErrorOutputContains("Pruned 2 ended sessions.").
		AssertErrorOutputContains("Pruned 1 [keyring_password_holds] records.")

	for table, want := range map[string]int{
		"keyring_devices": 1, "keyring_pending_changes": 1, "keyring_events": before - 1,
		"keyring_sign_in_changes": 0, "keyring_password_holds": 1,
	} {
		if count, err := db.Table(table).Count(ctx); err != nil || count != want {
			t.Errorf("%s has %d rows (%v), want %d", table, count, err, want)
		}
	}
	if exists, err := db.Table("keyring_devices").Where("id", "=", fmt.Sprintf("%026s", "old")).Exists(ctx); err != nil || exists {
		t.Errorf("the old device is still there (%v)", err)
	}
	// The one still to be announced is kept.
	if count, err := db.Table("keyring_sessions").WhereNotNull("revoked_at").WhereNull("replaced_by").Count(ctx); err != nil || count != 1 {
		t.Errorf("%d ended sessions are left (%v), want the one still to be announced", count, err)
	}

	client.Command("keyring:prune").AssertSuccessful().
		AssertErrorOutputContains("No prunable [keyring_devices] records found.").
		AssertErrorOutputContains("Pruned 0 ended sessions.")
}

func TestPruningKeepsAnEndedSessionUntilItIsAnnounced(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, consoleEmail)
	signedInBrowser(t, client, "Browser 1")
	if _, err := db.Exec(client.Context(), "update keyring_sessions set revoked_at = ?", client.Now().Unix()); err != nil {
		t.Fatal(err)
	}

	client.Command("keyring:prune").AssertErrorOutputContains("Pruned 0 ended sessions.")
	usersRecord(t, client, id)

	// A day on, the sweep has given up on it.
	client.Travel(24 * time.Hour)
	client.Command("keyring:prune").AssertErrorOutputContains("Pruned 1 ended sessions.")
}

func TestPruningKeepsEachRecordAsLongAsThePHPPackageDoes(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	ctx := client.Context()
	now := client.Now().Unix()
	const day = 86_400
	userType := keyring.From[user](ctx).Config().SessionUserType

	// A session record: ending expiresIn seconds from now (negative for the
	// past), revoked a minute ago for reason and announced when reason is
	// given, moved on to another when replaced, and carried on from
	// another when carriedOn.
	record := func(id string, expiresIn int64, reason string, replaced, carriedOn bool) {
		t.Helper()
		values := db.Values{
			"id": id, "user_id": "1", "user_type": userType, "guard": "web", "authenticated_at": now - 40*day,
			"last_activity_at": now - 40*day, "expires_at": now + expiresIn,
		}
		if reason != "" || replaced {
			values["revoked_at"] = now - 60
		}
		if reason != "" {
			values["end_reason"], values["announced_at"] = reason, now-60
		}
		if replaced {
			values["replaced_by"] = "successor"
		}
		if carriedOn {
			values["origin"] = "first"
		}
		if err := db.Table("keyring_sessions").Insert(ctx, values); err != nil {
			t.Fatal(err)
		}
	}

	// Kept: one "remember me" carried on to, until it expires; one that
	// timed out, until a day past its expiry; one never ended, until a day
	// past its expiry; and one that moved on, until it expires.
	record("carried-on-open", 100, "logged_out", false, true)
	record("idle-recent", -100, "idle", false, false)
	record("expired-recent", -100, "expired", false, false)
	record("open-recent", -100, "", false, false)
	record("replaced-open", 100, "", true, false)
	// Pruned: each of those once its time is up.
	record("carried-on-expired", -1, "logged_out", false, true)
	record("idle-old", -day-1, "idle", false, false)
	record("open-old", -day-1, "", false, false)
	record("replaced-expired", -1, "", true, false)

	// A sign-in change still inside EstablishedAfter, and an email change
	// that ended inside EmailChanges.KeepEndedFor.
	id := createUser(t, client, consoleEmail)
	recent := client.Now().UTC().Truncate(time.Second).Add(-24 * time.Hour)
	if err := db.Table("keyring_sign_in_changes").Insert(ctx, db.Values{
		"id": "01recent000000000000000000", "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"changed_at": recent, "password_set_at": recent, "created_at": recent, "updated_at": recent,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Table("keyring_pending_changes").Insert(ctx, db.Values{
		"id": "01recent000000000000000000", "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"attribute": "email", "value": "encrypted", "confirm_token": "c", "revert_token": "r", "expires_at": recent,
		"cancelled_at": recent, "created_at": recent, "updated_at": recent,
	}); err != nil {
		t.Fatal(err)
	}

	client.Command("keyring:prune").AssertSuccessful().
		AssertErrorOutputContains("Pruned 4 ended sessions.").
		AssertErrorOutputContains("No prunable [keyring_sign_in_changes] records found.").
		AssertErrorOutputContains("No prunable [keyring_pending_changes] records found.")

	left, err := db.Table("keyring_sessions").OrderBy("id").Pluck[string](ctx, "id")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"carried-on-open", "expired-recent", "idle-recent", "open-recent", "replaced-open"}; !slices.Equal(left, want) {
		t.Errorf("pruning left %v, want %v", left, want)
	}
}

// prunable are rows of the tables keyring:prune goes through, each named
// and inserted with when its time started, for a test to see which go.
type prunable struct {
	t      testing.TB
	client *laraveltest.Client
	owner  int64
}

// stored is the time ago before now, as a timestamp column keeps it.
func (p prunable) stored(ago time.Duration) time.Time {
	return p.client.Now().UTC().Truncate(time.Second).Add(-ago)
}

func (p prunable) insert(table, name string, values db.Values) {
	p.t.Helper()

	id := fmt.Sprintf("%026s", name)
	values["id"], values["authenticatable_type"] = id, `App\Models\User`
	if _, set := values["authenticatable_id"]; !set {
		values["authenticatable_id"] = p.owner
	}
	if _, set := values["created_at"]; !set {
		values["created_at"] = p.stored(1000 * 24 * time.Hour)
	}
	if table != "keyring_events" {
		values["updated_at"] = values["created_at"]
	}
	if err := db.Table(table).Insert(p.client.Context(), values); err != nil {
		p.t.Fatal(table, err)
	}
}

// device is a device last seen seenAgo, signed out revokedAgo when it's
// not zero.
func (p prunable) device(name string, seenAgo, revokedAgo time.Duration) {
	p.t.Helper()

	values := db.Values{"token_hash": name, "last_seen_at": p.stored(seenAgo)}
	if revokedAgo > 0 {
		values["revoked_at"] = p.stored(revokedAgo)
	}
	p.insert("keyring_devices", name, values)
}

// change is an email change that ended at column, endedAgo, and expires
// tomorrow unless the column is its expiry.
func (p prunable) change(name, column string, endedAgo time.Duration) {
	p.t.Helper()

	values := db.Values{
		"attribute": "email", "value": "encrypted", "confirm_token": name, "revert_token": name,
		"expires_at": p.stored(-24 * time.Hour), column: p.stored(endedAgo),
	}
	if column == "revertable_until" {
		values["applied_at"] = p.stored(endedAgo + time.Hour)
	}
	p.insert("keyring_pending_changes", name, values)
}

func (p prunable) event(name string, ago time.Duration) {
	p.t.Helper()

	p.insert("keyring_events", name, db.Values{"type": "signed_in", "created_at": p.stored(ago)})
}

// left are the names of the rows table has left.
func (p prunable) left(table string) []string {
	p.t.Helper()

	ids, err := db.Table(table).Pluck[string](p.client.Context(), "id")
	if err != nil {
		p.t.Fatal(err)
	}
	for n, id := range ids {
		ids[n] = strings.TrimLeft(id, "0")
	}
	slices.Sort(ids)

	return ids
}

// Each keep-for setting goes by its own time, with each way an email change
// ends, as the PHP package's prunable() scopes have them.
func TestPruningGoesByEachKeepFor(t *testing.T) {
	parallel(t)

	day := 24 * time.Hour
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.SecurityLog.KeepFor = 10 * day
		cfg.Devices.KeepRevokedFor = 5 * day
		cfg.Devices.KeepUnseenFor = 20 * day
		cfg.EmailChanges.KeepEndedFor = 3 * day
	}))
	client.FreezeSecond()
	rows := prunable{t, client, createUser(t, client, consoleEmail)}

	rows.event("event-old", 11*day)
	rows.event("event-kept", 9*day)
	rows.device("unseen-old", 21*day, 0)
	rows.device("unseen-kept", 19*day, 0)
	rows.device("revoked-old", day, 6*day)
	rows.device("revoked-kept", day, 4*day)
	for _, column := range []string{"revertable_until", "cancelled_at", "reverted_at"} {
		rows.change(column+"-old", column, 4*day)
		rows.change(column+"-kept", column, 2*day)
	}
	rows.change("expired-old", "expires_at", 4*day)
	rows.change("expired-kept", "expires_at", 2*day)

	client.Command("keyring:prune").AssertSuccessful().
		AssertErrorOutputContains("Pruned 1 [keyring_events] records.").
		AssertErrorOutputContains("Pruned 2 [keyring_devices] records.").
		AssertErrorOutputContains("Pruned 4 [keyring_pending_changes] records.")

	if left := rows.left("keyring_events"); !slices.Equal(left, []string{"event-kept"}) {
		t.Errorf("the security log has %v left", left)
	}
	if left := rows.left("keyring_devices"); !slices.Equal(left, []string{"revoked-kept", "unseen-kept"}) {
		t.Errorf("the devices left are %v", left)
	}
	if left := rows.left("keyring_pending_changes"); !slices.Equal(left, []string{"cancelled_at-kept", "expired-kept", "revertable_until-kept", "reverted_at-kept"}) {
		t.Errorf("the email changes left are %v", left)
	}
}

// A Config that sets a struct whole leaves its keep-for at zero, which
// keeps the PHP package's default rather than deleting the whole table.
func TestAZeroKeepForKeepsThePHPPackagesDefault(t *testing.T) {
	parallel(t)

	day := 24 * time.Hour
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.SecurityLog = keyring.SecurityLog{}
		cfg.Devices = keyring.Devices{CookieLifetime: cfg.Devices.CookieLifetime}
		cfg.EmailChanges = keyring.EmailChanges{}
	}))
	client.FreezeSecond()
	rows := prunable{t, client, createUser(t, client, consoleEmail)}

	// Inside each default (180, 30, 365 and 30 days), and past it.
	rows.event("event-kept", 179*day)
	rows.event("event-old", 181*day)
	rows.device("revoked-kept", day, 29*day)
	rows.device("revoked-old", day, 31*day)
	rows.device("unseen-kept", 364*day, 0)
	rows.device("unseen-old", 366*day, 0)
	rows.change("cancelled-kept", "cancelled_at", 29*day)
	rows.change("cancelled-old", "cancelled_at", 31*day)

	client.Command("keyring:prune").AssertSuccessful()

	if left := rows.left("keyring_events"); !slices.Equal(left, []string{"event-kept"}) {
		t.Errorf("the security log has %v left", left)
	}
	if left := rows.left("keyring_devices"); !slices.Equal(left, []string{"revoked-kept", "unseen-kept"}) {
		t.Errorf("the devices left are %v", left)
	}
	if left := rows.left("keyring_pending_changes"); !slices.Equal(left, []string{"cancelled-kept"}) {
		t.Errorf("the email changes left are %v", left)
	}
}

// A sign-in change goes only once neither of its times holds anything
// back.
func TestPruningKeepsASignInChangeWhileEitherOfItsTimesCounts(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	rows := prunable{t, client, createUser(t, client, consoleEmail)}
	old, recent := rows.stored(400*24*time.Hour), rows.stored(time.Hour)

	// One row an account.
	owner := int64(1000)
	for name, times := range map[string][2]any{
		"method-recent":   {recent, old},
		"password-recent": {old, recent},
		"password-only":   {nil, recent},
		"both-old":        {old, old},
		"method-old-only": {old, nil},
	} {
		owner++
		rows.insert("keyring_sign_in_changes", name, db.Values{"changed_at": times[0], "password_set_at": times[1], "authenticatable_id": owner})
	}

	client.Command("keyring:prune").AssertSuccessful().
		AssertErrorOutputContains("Pruned 2 [keyring_sign_in_changes] records.")

	if left := rows.left("keyring_sign_in_changes"); !slices.Equal(left, []string{"method-recent", "password-only", "password-recent"}) {
		t.Errorf("the sign-in changes left are %v", left)
	}
}

// Scheduling.

// scheduled is the task whose command line ends with command, as
// schedule:list --json lists it.
func scheduled(t testing.TB, client *laraveltest.Client, command string) map[string]any {
	t.Helper()

	listed := client.Command("schedule:list --json").AssertSuccessful()
	var tasks []map[string]any
	if err := json.Unmarshal([]byte(listed.Stdout), &tasks); err != nil {
		t.Fatalf("schedule:list --json printed %q: %v", listed.Stdout, err)
	}
	for _, task := range tasks {
		if line, _ := task["command"].(string); strings.HasSuffix(line, command) {
			return task
		}
	}

	return nil
}

func TestPruneAndSweepAreScheduledAsThePHPPackageSchedulesThem(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Sessions.SweepEvery = 5 * time.Minute }))

	sweep := scheduled(t, client, "keyring:sweep")
	if sweep == nil || sweep["expression"] != "*/5 * * * *" || sweep["on_one_server"] != true {
		t.Errorf("keyring:sweep is scheduled as %v, want every five minutes, on one server", sweep)
	}
	if prune := scheduled(t, client, "keyring:prune"); prune == nil || prune["expression"] != "0 3 * * *" {
		t.Errorf("keyring:prune is scheduled as %v, want every day at 03:00", prune)
	}
}

func TestTheSweepIsntScheduledUntilItIsSet(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.PruneAt = "" }))

	if sweep := scheduled(t, client, "keyring:sweep"); sweep != nil {
		t.Errorf("keyring:sweep is scheduled as %v without Sessions.SweepEvery", sweep)
	}
	if prune := scheduled(t, client, "keyring:prune"); prune != nil {
		t.Errorf("keyring:prune is scheduled as %v without Config.PruneAt", prune)
	}
}

func TestRegisterRefusesPruningAndSweepSettingsThatCantWork(t *testing.T) {
	parallel(t)

	for name, change := range map[string]func(cfg *keyring.Config){
		"PruneAt":                   func(cfg *keyring.Config) { cfg.PruneAt = "3am" },
		"Sessions.SweepEvery":       func(cfg *keyring.Config) { cfg.Sessions.SweepEvery = -time.Minute },
		"Sessions.SweepLimit":       func(cfg *keyring.Config) { cfg.Sessions.SweepLimit = -1 },
		"SecurityLog.KeepFor":       func(cfg *keyring.Config) { cfg.SecurityLog.KeepFor = -time.Hour },
		"Devices.KeepRevokedFor":    func(cfg *keyring.Config) { cfg.Devices.KeepRevokedFor = -time.Hour },
		"Devices.KeepUnseenFor":     func(cfg *keyring.Config) { cfg.Devices.KeepUnseenFor = -time.Hour },
		"EmailChanges.KeepEndedFor": func(cfg *keyring.Config) { cfg.EmailChanges.KeepEndedFor = -time.Hour },
	} {
		t.Run(name, func(t *testing.T) {
			_, err := laravel.New(laravel.Options{Packages: []laravel.Package{quick(change)}})
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("Register answered %v, want it to refuse %s", err, name)
			}
		})
	}

	// Zero is the default, not no limit.
	_, err := laravel.New(laravel.Options{Packages: []laravel.Package{quick(func(cfg *keyring.Config) { cfg.Sessions.SweepLimit = -1 })}})
	if err == nil || !strings.Contains(err.Error(), "Sessions.SweepLimit is -1: set how many sessions one sweep takes, such as 1000, or zero for 1000") {
		t.Errorf("Register answered %v for a negative SweepLimit", err)
	}
}
