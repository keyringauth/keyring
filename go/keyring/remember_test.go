package keyring_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/cookie"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// rememberedSession is Keyring's remember cookie over plain HTTP, as the
// tests' application is served.
const rememberedSession = "remembered_session"

// rememberMe signs taylor@example.test in on b with "remember me" ticked.
func rememberMe(t testing.TB, b *laraveltest.Client) *webtest.Response {
	t.Helper()

	return b.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password, "remember": true}).AssertOK()
}

// remembering is what a browser holds for "remember me": the guard's
// cookie and Keyring's, and the device cookie when there is one.
type remembering struct {
	cookies map[string]*http.Cookie
}

// heldAfter is what the browser holds once these answers set their
// cookies, in order.
func heldAfter(answers ...*webtest.Response) remembering {
	held := remembering{cookies: map[string]*http.Cookie{}}
	held.update(answers...)

	return held
}

func (h remembering) update(answers ...*webtest.Response) {
	for _, res := range answers {
		for _, name := range []string{"remember_web", rememberedSession, "known_device"} {
			if set := res.Cookie(name); set != nil {
				if set.MaxAge < 0 || set.Value == "" {
					delete(h.cookies, name)
				} else {
					h.cookies[name] = set
				}
			}
		}
	}
}

// resumedRecord is the record "remember me" carried the session on to:
// the one that has moved on from another, of the session that started on
// origin.
func resumedRecord(t testing.TB, client *laraveltest.Client, origin string) sessionRow {
	t.Helper()

	for _, row := range sessionRows(t, client) {
		if row.Origin != nil && *row.Origin == origin {
			return row
		}
	}
	t.Fatalf("the session that started on %s wasn't carried on", origin)

	return sessionRow{}
}

// lostSession is a browser holding those cookies and no session, as one
// whose session ran out or was cleared would be.
func lostSession(t testing.TB, client *laraveltest.Client, held remembering, agent string) *laraveltest.Client {
	t.Helper()

	b := browser(client, agent)
	encrypter := encrypterOf(t, client)
	for name, set := range held.cookies {
		b.SetCookie(name, cookie.Encrypt(encrypter, name, set.Value))
	}

	return b
}

// listening keeps every event of type E dispatched.
func listening[E any](got *[]E) laraveltest.Option {
	var mu sync.Mutex

	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, e E) error {
			mu.Lock()
			defer mu.Unlock()
			*got = append(*got, e)

			return nil
		}))
	})
}

func TestTickingRememberMeTiesACookieToTheRememberedRecord(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	res := rememberMe(t, b)

	rows := sessionRows(t, client)
	if len(rows) != 1 || !rows[0].Remembered {
		t.Fatalf("the records are %+v, want one remembered", rows)
	}
	set := res.Cookie(rememberedSession)
	if set == nil || set.Value != rows[0].ID {
		t.Fatalf("the cookie is %+v, want one naming the record %s", set, rows[0].ID)
	}
	if !set.HttpOnly || set.SameSite != http.SameSiteLaxMode || set.Secure {
		t.Errorf("the cookie is %+v, want HttpOnly, SameSite=Lax, and not Secure over plain HTTP", set)
	}
	// As long as the record lasts, in whole minutes.
	if want := int(30 * 24 * time.Hour / time.Second); set.MaxAge < want-60 || set.MaxAge > want {
		t.Errorf("the cookie lasts %d seconds, want the record's %d", set.MaxAge, want)
	}
	if res.Cookie("remember_web") == nil {
		t.Error("the guard's remember cookie wasn't set")
	}
	b.GetJSON("/user/sessions").AssertOK().AssertJSONPath("sessions.0.remembered", true)
}

func TestWithoutRememberMeThereIsNoCookieAndALostSessionStaysLost(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	res := signIn(b, "taylor@example.test", password).AssertOK()

	if res.Cookie(rememberedSession) != nil || res.Cookie("remember_web") != nil {
		t.Error("a sign in without remember me set a remember cookie")
	}
	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].Remembered {
		t.Errorf("the records are %+v, want one that isn't remembered", rows)
	}
	if signedIn(t, lostSession(t, client, heldAfter(res), "Browser 1")) {
		t.Error("the browser came back without remember me")
	}
}

func TestRememberMeIsKeptThroughTheChallenge(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	b.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password, "remember": true}).AssertStatus(202)
	res := answer(b, "totp", code(client, 0)).AssertOK()

	rows := sessionRows(t, client)
	if len(rows) != 1 || !rows[0].Remembered {
		t.Fatalf("the records are %+v, want one remembered", rows)
	}
	if set := res.Cookie(rememberedSession); set == nil || set.Value != rows[0].ID {
		t.Errorf("the challenge's answer set %+v, want a cookie naming the record", set)
	}
}

func TestALostSessionComesBackAsTheSameSessionOnANewRecordWithANewCookie(t *testing.T) {
	var resumed []keyring.SessionResumed[user]
	client := newApp(t, quick(), listening(&resumed))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	held := heldAfter(rememberMe(t, b))
	handle := ownHandle(t, b)
	first := sessionRows(t, client)[0]

	client.Travel(time.Hour)
	back := lostSession(t, client, held, "Browser 2")
	res := back.GetJSON("/user/sessions").AssertOK()

	// The same session, by its handle, on a new record: the old one names
	// it, and isn't ended, as the PHP package's resume() leaves it.
	res.AssertJSONPath("sessions.0.id", handle).AssertJSONPath("sessions.0.remembered", true).AssertJSONPath("sessions.0.current", true)
	rows := sessionRows(t, client)
	if len(rows) != 2 {
		t.Fatalf("there are %d records, want the one it was and the one it is", len(rows))
	}
	old, current := rows[0], resumedRecord(t, client, first.ID)
	if old.ID == current.ID {
		old = rows[1]
	}
	if old.RevokedAt != nil || old.ID != first.ID {
		t.Errorf("the record it was on is %+v, want it left open", old)
	}
	replacedBy, err := db.Table("keyring_sessions").Where("id", "=", old.ID).Value[*string](client.Context(), "replaced_by")
	if err != nil {
		t.Fatal(err)
	}
	if replacedBy == nil || *replacedBy != current.ID {
		t.Errorf("the record it was on names %v, want %s", replacedBy, current.ID)
	}
	now := client.Now().Unix()
	if current.Origin == nil || *current.Origin != old.ID || !current.Remembered || current.Assurance != 0 ||
		text(current.UserAgent) != "Browser 2" || current.LastActivityAt != now ||
		current.AuthenticatedAt != old.AuthenticatedAt || current.ExpiresAt != old.ExpiresAt {
		t.Errorf("the new record is %+v, want a copy of %+v proving nothing, on this request's browser", current, old)
	}

	// The cookie names the new record now, for as long as it had left.
	if set := res.Cookie(rememberedSession); set == nil || set.Value != current.ID {
		t.Errorf("the cookie set is %+v, want one naming %s", set, current.ID)
	}

	assertTypes(t, loggedOf(t, client, "session_resumed"), "session_resumed")
	if len(resumed) != 1 || resumed[0].Handle != handle || text(resumed[0].UserAgent) != "Browser 2" {
		t.Errorf("SessionResumed was %+v, want it once, with the session's handle", resumed)
	}
}

func TestTheCookiesUsedAgainFromAnotherBrowserEndTheSessionForBoth(t *testing.T) {
	var reusedEvents []keyring.RememberMeReused[user]
	client := newApp(t, quick(withDevices), listening(&reusedEvents))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	held := heldAfter(rememberMe(t, b))
	handle := ownHandle(t, b)
	original := sessionRows(t, client)[0].ID
	stolen := lostSession(t, client, held, "Somewhere else")

	owner := lostSession(t, client, held, "Browser 1")
	if !signedIn(t, owner) {
		t.Fatal("the owner's browser didn't come back")
	}
	carried := carriedOn(t, client)

	assertSignedOut(t, stolen.GetJSON("/user/sessions"))
	if signedIn(t, owner) {
		t.Error("the owner's browser is still signed in on the session whose cookies were used twice")
	}
	if len(carried) != 1 || endReasonOf(t, client, carried[0]) != "reused" {
		t.Errorf("the session carried on to %v ended for %q, want reused", carried, endReasonOf(t, client, carried[0]))
	}
	if reason := endReasonOf(t, client, original); reason != "revoked" {
		t.Errorf("the used record ended for %q, want revoked", reason)
	}

	// Said once, on the session's device, before the session's end.
	logged := events(t, client)
	reuse := slices.IndexFunc(logged, func(row eventRow) bool { return row.Type == "remember_me_reused" })
	ended := slices.IndexFunc(logged, func(row eventRow) bool { return row.Type == "session_ended" })
	if reuse < 0 || ended < reuse || logged[reuse].DeviceID == nil || text(logged[reuse].UserAgent) != "Somewhere else" ||
		text(logged[reuse].Meta) != `{"device":null}` || text(logged[ended].Meta) != `{"reason":"reused"}` {
		t.Errorf("the log is %+v, want remember_me_reused on the device, then session_ended for reused", logged)
	}
	if len(reusedEvents) != 1 || reusedEvents[0].Handle != handle {
		t.Errorf("RememberMeReused was %+v, want it once, with the session's handle", reusedEvents)
	}

	// Sent again, the cookies are refused as revoked, and nothing more is
	// said.
	assertSignedOut(t, lostSession(t, client, held, "Somewhere else").GetJSON("/user/sessions"))
	if len(loggedOf(t, client, "remember_me_reused")) != 1 {
		t.Error("the reuse was said again")
	}
}

func TestABrowserStillOnTheRecordRememberMeCarriedOnFromEndsItToo(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	held := heldAfter(rememberMe(t, b))
	copied := copyOf(t, client, b.GetJSON("/user/sessions").Cookie(sessionCookie(client)), "Browser 1")

	// Someone with the remember cookies comes back on them, while a copy
	// of the session cookie is still on the record they left.
	thief := lostSession(t, client, held, "Somewhere else")
	if !signedIn(t, thief) {
		t.Fatal("the cookies didn't bring the session back")
	}

	assertSignedOut(t, copied.GetJSON("/user/sessions"))
	if signedIn(t, thief) {
		t.Error("the browser that carried the session on is still signed in")
	}
	if len(loggedOf(t, client, "remember_me_reused")) != 1 {
		t.Error("the reuse wasn't logged")
	}
}

func TestTheBrowsersOtherRequestsSentAlongsideJoinTheSessionItResumed(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	held := heldAfter(rememberMe(t, b))

	first := lostSession(t, client, held, "Browser 1")
	if !signedIn(t, first) {
		t.Fatal("the session didn't come back")
	}

	// Sent with the same cookies a few seconds later, before the answer
	// with the new cookie arrived.
	client.Travel(9 * time.Second)
	alongside := lostSession(t, client, held, "Browser 1")
	res := alongside.GetJSON("/user/sessions").AssertOK()

	open := carriedOn(t, client)
	if len(open) != 1 {
		t.Fatalf("the records in use are %v, want the one the session was resumed on", open)
	}
	if set := res.Cookie(rememberedSession); set == nil || set.Value != open[0] {
		t.Errorf("the request alongside was given %+v, want the cookie for %s", set, open[0])
	}
	if !signedIn(t, first) || !signedIn(t, alongside) {
		t.Error("a request on the resumed session was signed out")
	}
	if len(loggedOf(t, client, "session_resumed")) != 1 || len(loggedOf(t, client, "remember_me_reused")) != 0 {
		t.Errorf("the log is %v, want one session_resumed", typesOf(events(t, client)))
	}
}

func TestTheSameBrowserPastTheGraceIsAReuse(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	held := heldAfter(rememberMe(t, b))

	first := lostSession(t, client, held, "Browser 1")
	if !signedIn(t, first) {
		t.Fatal("the session didn't come back")
	}

	client.Travel(10 * time.Second)
	assertSignedOut(t, lostSession(t, client, held, "Browser 1").GetJSON("/user/sessions"))
	if signedIn(t, first) {
		t.Error("the resumed session carried on after its cookies were used again")
	}
	if len(loggedOf(t, client, "remember_me_reused")) != 1 {
		t.Error("the reuse wasn't logged")
	}
}

func TestBrowsersComingBackAtOnceGetOneSession(t *testing.T) {
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerAccount = 1000
	}))
	createUser(t, client, "taylor@example.test")

	// Each round, two requests with the same lost session at once: one
	// carries it on, and the other joins it, finding it moved when it went
	// to move it itself and looking again. On PostgreSQL the second often
	// gets that far, and without looking again it's signed out; SQLite
	// runs the two one after the other, so the second finds it moved
	// from the start.
	for round := range 6 {
		b := browser(client, "Browser "+itoa(int64(round)))
		held := heldAfter(rememberMe(t, b))

		var wg sync.WaitGroup
		statuses := make([]int, 2)
		for i := range statuses {
			back := lostSession(t, client, held, "Browser "+itoa(int64(round)))
			wg.Go(func() { statuses[i] = back.GetJSON("/user/sessions").Status })
		}
		wg.Wait()

		if statuses[0] != 200 || statuses[1] != 200 {
			t.Fatalf("round %d answered %v, want both signed in", round, statuses)
		}
	}
	if resumed, open := len(loggedOf(t, client, "session_resumed")), len(carriedOn(t, client)); resumed != 6 || open != 6 {
		t.Errorf("%d sessions resumed and %d records are open, want one each a round", resumed, open)
	}
	if reused := loggedOf(t, client, "remember_me_reused"); len(reused) != 0 {
		t.Errorf("requests at once were taken for a reuse: %+v", reused)
	}
}

func TestASessionEndedElsewhereIsntBroughtBack(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	held := heldAfter(rememberMe(t, b))
	theirs := ownHandle(t, b)
	other := signedInBrowser(t, client, "Browser 2")

	other.DeleteJSON("/user/sessions/" + theirs).AssertOK()

	assertSignedOut(t, lostSession(t, client, held, "Browser 1").GetJSON("/user/sessions"))
	if resumed := loggedOf(t, client, "session_resumed"); len(resumed) != 0 {
		t.Error("an ended session was resumed")
	}
}

func TestARememberedSessionIsHeldToRememberIdle(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Idle = time.Hour
		cfg.Sessions.RememberIdle = 3 * time.Hour
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	held := heldAfter(rememberMe(t, b))

	// Past Idle, within RememberIdle: it comes back.
	client.Travel(2 * time.Hour)
	back := lostSession(t, client, held, "Browser 1")
	res := back.GetJSON("/user/sessions").AssertOK()
	held.update(res)

	// Past RememberIdle: it ends for good.
	client.Travel(3*time.Hour + time.Second)
	current := carriedOn(t, client)
	assertSignedOut(t, lostSession(t, client, held, "Browser 1").GetJSON("/user/sessions"))
	if len(current) != 1 || endReasonOf(t, client, current[0]) != "idle" {
		t.Errorf("the session ended for %q, want idle", endReasonOf(t, client, current[0]))
	}
	assertTypes(t, loggedOf(t, client, "session_ended"), "session_ended")
	if meta := text(loggedOf(t, client, "session_ended")[0].Meta); meta != `{"reason":"idle"}` {
		t.Errorf("the session ended with %s, want idle", meta)
	}
}

func TestEndOnLapseBringsNothingBack(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.EndOnLapse = true
	}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	held := heldAfter(rememberMe(t, b))
	record := sessionRows(t, client)[0].ID

	assertSignedOut(t, lostSession(t, client, held, "Browser 1").GetJSON("/user/sessions"))
	if reason := endReasonOf(t, client, record); reason != "expired" {
		t.Errorf("the record ended for %q, want expired", reason)
	}
}

func TestTheGuardsCookieAloneSignsThisBrowserOutAlone(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	held := heldAfter(rememberMe(t, b))
	token := rememberToken(t, client, id)
	delete(held.cookies, rememberedSession)

	res := lostSession(t, client, held, "Browser 1").GetJSON("/user/sessions")

	// Nothing names the session it was ticked for, so nothing comes back,
	// and the guard's cookie is taken back. The user's other remembered
	// browsers keep theirs: the remember token stays.
	assertSignedOut(t, res)
	if set := res.Cookie("remember_web"); set == nil || set.MaxAge >= 0 {
		t.Errorf("the guard's cookie was answered with %+v, want it taken back", set)
	}
	if rememberToken(t, client, id) != token {
		t.Error("the user's remember token changed")
	}
	if open := carriedOn(t, client); len(open) != 1 {
		t.Errorf("the records in use are %v, want the remembered one left as it is", open)
	}
	if meta := text(loggedOf(t, client, "session_ended")[0].Meta); meta != `{"reason":"expired"}` {
		t.Errorf("the session ended with %s, want expired", meta)
	}
}

func TestASessionThatEndsSignsOutThatBrowserAndLeavesTheOthersRemembered(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Idle = time.Hour
	}))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	idle := browser(client, "Browser 1")
	signIn(idle, "taylor@example.test", password).AssertOK()
	other := browser(client, "Browser 2")
	held := heldAfter(rememberMe(t, other))
	token := rememberToken(t, client, id)

	client.Travel(2 * time.Hour)
	assertSignedOut(t, idle.GetJSON("/user/sessions"))

	if rememberToken(t, client, id) != token {
		t.Error("a session that idled out gave the user a new remember token")
	}
	if !signedIn(t, lostSession(t, client, held, "Browser 2")) {
		t.Error("the other remembered browser didn't come back")
	}
}

func TestARecordThatCantBeEndedChangesTheRememberTokenInstead(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), withDDL)
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	rememberMe(t, b)
	token := rememberToken(t, client, id)
	record := sessionRows(t, client)[0].ID
	other := createUser(t, client, "other@example.test")
	if _, err := db.Table("keyring_sessions").Where("id", "=", record).Update(client.Context(), db.Values{"user_id": strconv.FormatInt(other, 10)}); err != nil {
		t.Fatal(err)
	}
	refuseEnding(t, client, "new.revoked_at is not null")

	b.GetJSON("/user/sessions").AssertStatus(500)

	if after := rememberToken(t, client, id); after == token || len(after) != 60 {
		t.Errorf("the remember token is %q, want a new one in place of the record that stayed open", after)
	}
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
}

func TestSigningOutTakesBothCookiesBack(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	held := heldAfter(rememberMe(t, b))

	res := b.PostJSON("/logout", map[string]any{}).AssertNoContent()

	for _, name := range []string{rememberedSession, "remember_web"} {
		if set := res.Cookie(name); set == nil || set.MaxAge >= 0 {
			t.Errorf("signing out answered the %s cookie with %+v, want it taken back", name, set)
		}
	}
	if signedIn(t, lostSession(t, client, held, "Browser 1")) {
		t.Error("the cookies brought the session back after signing out")
	}
}

func TestAnotherUsersRememberedSessionIsntBroughtBack(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	createUser(t, client, "stranger@example.test")
	taylors := heldAfter(rememberMe(t, browser(client, "Browser 1")))
	stranger := browser(client, "Browser 2")
	strangers := heldAfter(stranger.PostJSON("/login", map[string]any{"email": "stranger@example.test", "password": password, "remember": true}).AssertOK())
	before := carriedOn(t, client)

	// Taylor's guard cookie with the stranger's Keyring cookie, as someone
	// holding both might try.
	mixed := heldAfter()
	mixed.cookies["remember_web"] = taylors.cookies["remember_web"]
	mixed.cookies[rememberedSession] = strangers.cookies[rememberedSession]

	assertSignedOut(t, lostSession(t, client, mixed, "Browser 1").GetJSON("/user/sessions"))
	if meta := text(loggedOf(t, client, "session_ended")[0].Meta); meta != `{"reason":"other_user"}` {
		t.Errorf("the session ended with %s, want other_user", meta)
	}
	if after := carriedOn(t, client); !slices.Equal(after, before) {
		t.Errorf("the records in use are %v, want them as they were, %v", after, before)
	}
	if !signedIn(t, stranger) {
		t.Error("the stranger was signed out")
	}
}

func TestAConfirmTakesTheCookieToTheNewRecord(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	rememberMe(t, b)

	b.GetJSON("/confirm").AssertOK()
	res := b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()

	open := carriedOn(t, client)
	if set := res.Cookie(rememberedSession); len(open) != 1 || set == nil || set.Value != open[0] {
		t.Errorf("the confirm set %+v, want the cookie for the record it moved to, %v", set, open)
	}
	if rows := sessionRows(t, client); !rows[len(rows)-1].Remembered {
		t.Error("the record it moved to isn't remembered")
	}
}

func TestAConfirmLeavesABrowserThatDidntTickItWithoutACookie(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	b.GetJSON("/confirm").AssertOK()
	res := b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()

	if set := res.Cookie(rememberedSession); set != nil {
		t.Errorf("the confirm set %+v for a session that isn't remembered", set)
	}
}

func TestResumingRecordsTheDeviceItCameFrom(t *testing.T) {
	var fresh []keyring.NewDeviceSignedIn[user]
	client := newApp(t, quick(withDevices), listening(&fresh))
	createUser(t, client, "taylor@example.test")
	held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
	delete(held.cookies, "known_device")
	original := sessionRows(t, client)[0].ID

	res := lostSession(t, client, held, "Browser 2").GetJSON("/user/sessions").AssertOK()

	devices := deviceRows(t, client)
	open := carriedOn(t, client)
	if len(devices) != 2 || len(open) != 1 {
		t.Fatalf("there are %d devices and records %v, want a new device for the browser that came back", len(devices), open)
	}
	// By its browser: two devices made in one millisecond needn't sort by
	// ID in the order they were made.
	came := deviceOn(t, client, "Browser 2")
	if device := resumedRecord(t, client, original).DeviceID; device == nil || *device != came {
		t.Errorf("the resumed record is on %v, want the new device %s", device, came)
	}
	if res.Cookie("known_device") == nil {
		t.Error("the browser wasn't given its device cookie")
	}
	if len(fresh) != 2 {
		t.Errorf("NewDeviceSignedIn was dispatched %d times, want for the sign in and the resume", len(fresh))
	}
	if resumed := loggedOf(t, client, "session_resumed"); len(resumed) != 1 || text(resumed[0].DeviceID) != came {
		t.Errorf("session_resumed is %+v, want it on the new device", resumed)
	}
}

func TestAtTheDeviceLimitResumingRecordsNoDeviceAndSaysSo(t *testing.T) {
	var unrecorded []keyring.UnrecordedDeviceSignedIn[user]
	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.Devices.Limit = 1
	}), listening(&unrecorded))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	held := heldAfter(rememberMe(t, b))
	handle := ownHandle(t, b)
	delete(held.cookies, "known_device")
	original := sessionRows(t, client)[0].ID

	lostSession(t, client, held, "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0").GetJSON("/user/sessions").AssertOK()

	if devices := deviceRows(t, client); len(devices) != 1 {
		t.Errorf("there are %d devices, want the one the account had", len(devices))
	}
	if device := resumedRecord(t, client, original).DeviceID; device != nil {
		t.Errorf("the resumed record is on %s, want none", *device)
	}
	if len(unrecorded) != 1 || unrecorded[0].Handle != handle || unrecorded[0].DeviceName != "Firefox on Linux" {
		t.Errorf("UnrecordedDeviceSignedIn was %+v, want it once for the session", unrecorded)
	}
	entries := loggedOf(t, client, "new_device")
	if len(entries) != 2 || entries[1].DeviceID != nil || text(entries[1].Meta) != `{"device":"Firefox on Linux"}` {
		t.Errorf("the new_device entries are %+v, want the second on no device", entries)
	}
}

func TestRevokingOrReportingTheDeviceASessionWasTakenFromSignsItOut(t *testing.T) {
	parallel(t)

	for _, limit := range []struct {
		name  string
		limit int
	}{{"under the device limit", 0}, {"at the device limit", 2}} {
		for _, reported := range []bool{false, true} {
			name := limit.name + ", revoked"
			if reported {
				name = limit.name + ", reported"
			}
			t.Run(name, func(t *testing.T) {
				client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
					cfg.Devices.Limit = limit.limit
				}))
				id := createUser(t, client, "taylor@example.test")
				held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
				original := sessionRows(t, client)[0].ID
				device := deviceOn(t, client, "Browser 1")
				// Another browser of the owner's, signed in on its own:
				// the first device going leaves it be.
				own := signedInBrowser(t, client, "Browser 2")

				// A copy of the cookies comes back twice from browsers that
				// keep nothing, so its session moves off the device it
				// signed in on, and then again.
				delete(held.cookies, "known_device")
				first := lostSession(t, client, held, "Browser 3")
				held.update(first.GetJSON("/user/sessions").AssertOK())
				delete(held.cookies, "known_device")
				copied := lostSession(t, client, held, "Browser 4")
				res := copied.GetJSON("/user/sessions").AssertOK()

				resumed := carriedOn(t, client)
				if len(resumed) != 2 {
					t.Fatalf("the records in use are %v, want the owner's and the copy's", resumed)
				}
				var moved sessionRow
				for _, row := range sessionRows(t, client) {
					if row.Origin != nil && *row.Origin == original && slices.Contains(resumed, row.ID) {
						moved = row
					}
				}
				if moved.ID == "" {
					t.Fatalf("the copy's session wasn't carried on")
				}
				switch {
				case limit.limit == 0 && (moved.DeviceID == nil || *moved.DeviceID == device):
					t.Fatalf("the copy's record is on %v, want a device of its own", moved.DeviceID)
				case limit.limit != 0 && moved.DeviceID != nil:
					t.Fatalf("the copy's record is on %s, want none", *moved.DeviceID)
				}
				if res.Cookie("known_device") != nil && limit.limit != 0 {
					t.Fatal("at the limit the copy was given a device cookie")
				}

				token := "the old token"
				if err := keyring.RevokeDeviceForTest(client.Context(), &user{ID: id, RememberToken: &token}, id, device, reported); err != nil {
					t.Fatal(err)
				}

				want := "device_revoked"
				if reported {
					want = "device_reported"
				}
				if reason := endReasonOf(t, client, moved.ID); reason != want {
					t.Errorf("the copy's session ended for %q, want %s", reason, want)
				}
				if signedIn(t, copied) {
					t.Error("the browser holding the copy is still signed in")
				}
				if !signedIn(t, own) {
					t.Error("the owner's other browser was signed out")
				}
			})
		}
	}
}

// movedTwice signs taylor@example.test in on "Browser 1" with "remember
// me" ticked, and brings a copy of its cookies back from "Browser 3", then
// from "Browser 4", each keeping nothing, so the session moves to a device
// of its own and then to another. It returns the browser holding the copy,
// the record the session started on, and the three devices in order.
func movedTwice(t *testing.T, client *laraveltest.Client) (*laraveltest.Client, string, []string) {
	t.Helper()

	held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
	original := sessionRows(t, client)[0].ID
	devices := []string{deviceOn(t, client, "Browser 1")}

	var copied *laraveltest.Client
	for _, agent := range []string{"Browser 3", "Browser 4"} {
		delete(held.cookies, "known_device")
		copied = lostSession(t, client, held, agent)
		held.update(copied.GetJSON("/user/sessions").AssertOK())
		devices = append(devices, deviceOn(t, client, agent))
	}
	if len(slices.Compact(slices.Sorted(slices.Values(devices)))) != 3 {
		t.Fatalf("the session was on devices %v, want three", devices)
	}

	return copied, original, devices
}

// latestOf is the record the session that started on origin is on now,
// the one of its records that hasn't moved on.
func latestOf(t testing.TB, client *laraveltest.Client, origin string) sessionRow {
	t.Helper()

	id, err := db.Table("keyring_sessions").Where("origin", "=", origin).WhereNull("replaced_by").Value[string](client.Context(), "id")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range sessionRows(t, client) {
		if row.ID == id {
			return row
		}
	}
	t.Fatalf("the session that started on %s has no latest record", origin)

	return sessionRow{}
}

func TestRevokingADeviceASessionMovedThroughSignsItOut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	id := createUser(t, client, "taylor@example.test")
	copied, original, devices := movedTwice(t, client)
	own := signedInBrowser(t, client, "Browser 2")
	moved := latestOf(t, client, original)
	if moved.DeviceID == nil || *moved.DeviceID != devices[2] {
		t.Fatalf("the session is on %v, want %s", moved.DeviceID, devices[2])
	}

	// The device it passed through: neither the one it signed in on nor
	// the one it's on now.
	token := "the old token"
	if err := keyring.RevokeDeviceForTest(client.Context(), &user{ID: id, RememberToken: &token}, id, devices[1], false); err != nil {
		t.Fatal(err)
	}

	if reason := endReasonOf(t, client, moved.ID); reason != "device_revoked" {
		t.Errorf("the copy's session ended for %q, want device_revoked", reason)
	}
	if signedIn(t, copied) {
		t.Error("the browser holding the copy is still signed in")
	}
	if !signedIn(t, own) {
		t.Error("the owner's other browser was signed out")
	}
}

func TestRevokingADeviceEndsMoreMovedSessionsThanOneStatementNames(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	id := createUser(t, client, "taylor@example.test")
	signedInBrowser(t, client, "Browser 1")
	own := signedInBrowser(t, client, "Browser 2")
	device := deviceOn(t, client, "Browser 1")
	signedInThere := recordOn(t, client, "Browser 1")

	// More sessions that signed in on the device and moved off it than
	// one statement names, so they're looked for a chunk at a time.
	ctx := client.Context()
	const moved = 260
	for i := range moved {
		started, now := fmt.Sprintf("started-%03d", i), fmt.Sprintf("moved-%03d", i)
		if _, err := db.Exec(ctx, `insert into keyring_sessions (id, origin, user_id, user_type, guard, device_id, assurance,
				ip, user_agent, authenticated_at, last_activity_at, expires_at, remembered, replaced_by, replaced_at)
			select ?, null, user_id, user_type, guard, device_id, assurance, ip, user_agent, authenticated_at,
				last_activity_at, expires_at, true, ?, last_activity_at from keyring_sessions where id = ?`, started, now, signedInThere); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, `insert into keyring_sessions (id, origin, user_id, user_type, guard, device_id, assurance,
				ip, user_agent, authenticated_at, last_activity_at, expires_at, remembered)
			select ?, ?, user_id, user_type, guard, null, 0, ip, user_agent, authenticated_at,
				last_activity_at, expires_at, true from keyring_sessions where id = ?`, now, started, signedInThere); err != nil {
			t.Fatal(err)
		}
	}

	token := "the old token"
	if err := keyring.RevokeDeviceForTest(ctx, &user{ID: id, RememberToken: &token}, id, device, false); err != nil {
		t.Fatal(err)
	}

	if open := carriedOn(t, client); len(open) != 1 || open[0] != recordOn(t, client, "Browser 2") {
		t.Errorf("%d records are open, want the owner's other browser's alone", len(open))
	}
	for _, i := range []int{0, 249, 250, moved - 1} {
		if reason := endReasonOf(t, client, fmt.Sprintf("moved-%03d", i)); reason != "device_revoked" {
			t.Errorf("moved session %d ended for %q, want device_revoked", i, reason)
		}
	}
	if !signedIn(t, own) {
		t.Error("the owner's other browser was signed out")
	}
}

func TestRevokingADeviceAsASessionMovesOffItSignsItOut(t *testing.T) {
	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")
	held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
	original := sessionRows(t, client)[0].ID
	device := deviceOn(t, client, "Browser 1")
	own := signedInBrowser(t, client, "Browser 2")
	delete(held.cookies, "known_device")
	first := lostSession(t, client, held, "Browser 3")
	held.update(first.GetJSON("/user/sessions").AssertOK())

	// The owner signs out the device the session signed in on while a copy
	// coming back again moves it once more: the record it's on names the
	// next, which isn't stored yet.
	revoked := make(chan *webtest.Response, 1)
	var waited atomic.Bool
	keyring.OnResumingRecordForTest(t.Cleanup, func(context.Context) {
		if waited.Load() {
			return
		}
		go func() { revoked <- own.DeleteJSON("/user/devices/" + device) }()
		select {
		case res := <-revoked:
			revoked <- res
			t.Error("the device was signed out while the session was moving")
		case <-time.After(300 * time.Millisecond):
		}
		waited.Store(true)
	})
	delete(held.cookies, "known_device")
	copied := lostSession(t, client, held, "Browser 4")
	copied.GetJSON("/user/sessions")
	select {
	case res := <-revoked:
		res.AssertOK()
	case <-time.After(10 * time.Second):
		t.Fatal("signing the device out never finished")
	}

	if !waited.Load() {
		t.Fatal("the session didn't move")
	}
	// It waited for the move, then found the record the session moved to
	// by the one it started on, and ended it.
	if reason := endReasonOf(t, client, latestOf(t, client, original).ID); reason != "device_revoked" {
		t.Errorf("the session's latest record ended for %q, want device_revoked", reason)
	}
	if signedIn(t, copied) {
		t.Error("the browser holding the copy is still signed in")
	}
	if !signedIn(t, own) {
		t.Error("the owner's other browser was signed out")
	}
}

func TestRevokingTheDeviceThisSessionWasTakenFromSignsThisBrowserOut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")
	held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
	original := deviceOn(t, client, "Browser 1")
	own := signedInBrowser(t, client, "Browser 2")

	// A copy of the cookies carried on in a browser of its own signs out
	// the device the session was taken from, and with it this session.
	delete(held.cookies, "known_device")
	copied := lostSession(t, client, held, "Browser 3")
	copied.GetJSON("/user/sessions").AssertOK()
	copied.GetJSON("/confirm").AssertOK()
	copied.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()

	copied.DeleteJSON("/user/devices/" + original).AssertOK().AssertExactJSON(map[string]any{
		"status":   "device-revoked",
		"message":  "That device has been signed out.",
		"page":     "login",
		"redirect": site("/login"),
	})

	if signedIn(t, copied) {
		t.Error("the browser whose session was taken from the device is still signed in")
	}
	if !signedIn(t, own) {
		t.Error("the owner's other browser was signed out")
	}
}

func TestRevokingTheDeviceThisSessionWasTakenFromSendsABrowserToLogIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")
	held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
	original := deviceOn(t, client, "Browser 1")
	delete(held.cookies, "known_device")
	copied := lostSession(t, client, held, "Browser 3")
	copied.GetJSON("/user/sessions").AssertOK()
	copied.GetJSON("/confirm").AssertOK()
	copied.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()

	copied.WithHeader("Accept", "text/html").WithoutRedirects().Delete("/user/devices/"+original).
		AssertFound().
		AssertHeader("Location", site("/login")).
		AssertSessionHas("status", "device-revoked")
}

func TestTheApplicationsOwnRememberedSignInGetsKeyringsCookieAndComesBack(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(ownRememberedSignIn))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	res := b.PostJSON("/own-remembered-sign-in", map[string]any{}).AssertNoContent()

	rows := sessionRows(t, client)
	if len(rows) != 1 || !rows[0].Remembered {
		t.Fatalf("the records are %+v, want one remembered", rows)
	}
	if set := res.Cookie(rememberedSession); set == nil || set.Value != rows[0].ID {
		t.Fatalf("the sign in set %+v, want Keyring's cookie naming the record", set)
	}
	if !signedIn(t, lostSession(t, client, heldAfter(res), "Browser 1")) {
		t.Error("the session didn't come back")
	}
}

func TestARememberCookieNameOfTheApplicationsOwnIsUsed(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.RememberCookie = "stay_signed_in"
	}))
	createUser(t, client, "taylor@example.test")

	res := rememberMe(t, browser(client, "Browser 1"))

	if res.Cookie(rememberedSession) != nil || res.Cookie("stay_signed_in") == nil {
		t.Error("the cookie wasn't given the application's name")
	}
}

func TestOverHTTPSTheCookieIsHeldToTheHost(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), laraveltest.Env(map[string]string{"APP_URL": "https://example.com"}))
	createUser(t, client, "taylor@example.test")

	res := rememberMe(t, browser(client, "Browser 1"))

	if set := res.Cookie("__Host-" + rememberedSession); set == nil || !set.Secure {
		t.Errorf("the cookie is %+v, want __Host-remembered_session, Secure", set)
	}
}

// panickingOnce has the first RegisteredSessionEnded an application
// listener hears panic, as a listener of the application's that breaks
// would.
func panickingOnce() laraveltest.Option {
	var once sync.Once

	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(context.Context, keyring.RegisteredSessionEnded) error {
			once.Do(func() { panic("a listener of the application's broke") })

			return nil
		}))
	})
}

func TestARecallThatPanicsBeforeItsSignedOutIsntRecordedAfresh(t *testing.T) {
	parallel(t)

	t.Run("past RememberIdle", func(t *testing.T) {
		client := newApp(t, quick(func(cfg *keyring.Config) {
			cfg.Sessions.Idle = time.Hour
			cfg.Sessions.RememberIdle = 3 * time.Hour
		}), panickingOnce())
		client.FreezeSecond()
		createUser(t, client, "taylor@example.test")
		held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
		client.Travel(3*time.Hour + time.Second)
		back := lostSession(t, client, held, "Browser 1")

		// The session's end is announced, and a listener panics with the
		// browser signed in on no record.
		back.GetJSON("/user/sessions").AssertStatus(500)

		// The session StartSession saved is the recall it was, not a sign
		// in to record with a whole new window.
		assertSignedOut(t, back.GetJSON("/user/sessions"))
		if open := carriedOn(t, client); len(open) != 0 {
			t.Errorf("the records in use are %v, want none", open)
		}
	})

	t.Run("a reuse", func(t *testing.T) {
		client := newApp(t, quick(), panickingOnce())
		createUser(t, client, "taylor@example.test")
		held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
		if !signedIn(t, lostSession(t, client, held, "Browser 1")) {
			t.Fatal("the owner's browser didn't come back")
		}
		stolen := lostSession(t, client, held, "Somewhere else")

		stolen.GetJSON("/user/sessions").AssertStatus(500)

		assertSignedOut(t, stolen.GetJSON("/user/sessions"))
		if open := carriedOn(t, client); len(open) != 0 {
			t.Errorf("the records in use are %v, want none", open)
		}
	})
}

func TestARecallThatFailsSignsTheBrowserOut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Idle = time.Hour
		cfg.Sessions.RememberIdle = 3 * time.Hour
	}), withDDL)
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
	client.Travel(3*time.Hour + time.Second)
	back := lostSession(t, client, held, "Browser 1")
	refuseEnding(t, client, "new.revoked_at is not null")

	res := back.GetJSON("/user/sessions").AssertStatus(500)

	// Both remember cookies are taken back, and the session is a guest's.
	for _, name := range []string{"remember_web", rememberedSession} {
		if set := res.Cookie(name); set == nil || set.MaxAge >= 0 {
			t.Errorf("the failure answered the %s cookie with %+v, want it taken back", name, set)
		}
	}
	drop := "drop trigger keyring_refuse_ending on keyring_sessions"
	if onSQLite() || isMySQL(client.Context()) {
		drop = "drop trigger keyring_refuse_ending"
	}
	if _, err := db.Exec(client.Context(), drop); err != nil {
		t.Fatal(err)
	}
	back.GetJSON("/user/sessions").AssertUnauthorized().AssertExactJSON(map[string]any{"message": "Unauthenticated."})
}

func TestTheGuardsCookieIsTakenBackAsTheGuardSetIt(t *testing.T) {
	parallel(t)

	// Served as HTTPS, reached over plain HTTP, with a session domain: the
	// guard's cookie isn't Secure, so taking it back mustn't be either.
	client := newApp(t, quick(), laraveltest.Env(map[string]string{"APP_URL": "https://example.com", "SESSION_DOMAIN": "example.test"}))
	createUser(t, client, "taylor@example.test")
	set := rememberMe(t, browser(client, "Browser 1")).Cookie("remember_web")
	if set == nil {
		t.Fatal("the guard's remember cookie wasn't set")
	}

	res := lostSession(t, client, remembering{cookies: map[string]*http.Cookie{"remember_web": set}}, "Browser 1").GetJSON("/user/sessions")

	assertSignedOut(t, res)
	forgot := res.Cookie("remember_web")
	if forgot == nil || forgot.MaxAge >= 0 || forgot.Path != set.Path || forgot.Domain != set.Domain || forgot.Secure != set.Secure {
		t.Errorf("the guard's cookie was set as %+v and taken back as %+v, want the same path, domain and Secure", set, forgot)
	}
}

// refuseRecording has the database refuse every new keyring_sessions
// record from now on.
func refuseRecording(t testing.TB, client *laraveltest.Client) {
	t.Helper()

	statements := []string{`create function keyring_refuse_recording() returns trigger as $$
			begin raise exception 'no recording'; end
		$$ language plpgsql`,
		`create trigger keyring_refuse_recording before insert on keyring_sessions
			for each row execute function keyring_refuse_recording()`,
	}
	if onSQLite() {
		statements = []string{`create trigger keyring_refuse_recording before insert on keyring_sessions
			begin select raise(abort, 'no recording'); end`}
	} else if isMySQL(client.Context()) {
		statements = []string{`create trigger keyring_refuse_recording before insert on keyring_sessions
			for each row begin signal sqlstate '45000' set message_text = 'no recording'; end`}
	}
	for _, statement := range statements {
		if _, err := db.Exec(client.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
}

// allowRecording takes refuseRecording's refusal off, if there is one.
func allowRecording(t testing.TB, client *laraveltest.Client) {
	t.Helper()

	drop := "drop trigger if exists keyring_refuse_recording on keyring_sessions"
	if onSQLite() || isMySQL(client.Context()) {
		drop = "drop trigger if exists keyring_refuse_recording"
	}
	if _, err := db.Exec(client.Context(), drop); err != nil {
		t.Fatal(err)
	}
}

func TestARememberedSignInThatFailsSignsOutThisBrowserAlone(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		fail   func(t *testing.T, client *laraveltest.Client, id int64)
	}{
		{"recording it fails", 500, func(t *testing.T, client *laraveltest.Client, _ int64) {
			refuseRecording(t, client)
		}},
		{"the address changed meanwhile", 422, func(t *testing.T, client *laraveltest.Client, id int64) {
			keyring.OnSignInRecordedForTest(t.Cleanup, func(ctx context.Context) {
				if _, err := db.Table("users").Where("id", "=", id).Update(ctx, db.Values{"email": "changed@example.test"}); err != nil {
					t.Error(err)
				}
			})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			client := newApp(t, quick(), withDDL)
			id := createUser(t, client, "taylor@example.test")
			other := heldAfter(rememberMe(t, browser(client, "Browser 1")))
			token := rememberToken(t, client, id)
			c.fail(t, client, id)

			res := browser(client, "Browser 2").PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password, "remember": true}).
				AssertStatus(c.status)

			// The guard's cookie auth.Login queued is taken back, and the
			// user's remember token, and so their other remembered
			// browser, stays.
			if set := res.Cookie("remember_web"); set != nil && set.MaxAge >= 0 {
				t.Errorf("the failed sign in gave the browser the guard's cookie %+v", set)
			}
			// As is Keyring's, queued once the sign in was recorded.
			if set := res.Cookie(rememberedSession); set != nil && set.MaxAge >= 0 {
				t.Errorf("the failed sign in gave the browser Keyring's cookie %+v", set)
			}
			if rememberToken(t, client, id) != token {
				t.Error("the user's remember token changed")
			}
			allowRecording(t, client)
			if !signedIn(t, lostSession(t, client, other, "Browser 1")) {
				t.Error("the user's other remembered browser was signed out")
			}
		})
	}
}

func TestTheGuardsCookieLastsAsLongAsASession(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Absolute = 2*time.Hour + 90*time.Second
	}))
	createUser(t, client, "taylor@example.test")

	res := rememberMe(t, browser(client, "Browser 1"))

	// In whole minutes, as the PHP package sets the guard's remember
	// duration.
	if set := res.Cookie("remember_web"); set == nil || set.MaxAge != 121*60 {
		t.Errorf("the guard's cookie is %+v, want it kept for 121 minutes", set)
	}
}

func TestAnotherGuardsRecordIsntBroughtBack(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
	// Another guard's users can have the same IDs, so its record is no
	// session of this guard's user, whatever the cookie names.
	record := sessionRows(t, client)[0].ID
	if _, err := db.Table("keyring_sessions").Where("id", "=", record).Update(client.Context(), db.Values{"guard": "admin"}); err != nil {
		t.Fatal(err)
	}

	assertSignedOut(t, lostSession(t, client, held, "Browser 1").GetJSON("/user/sessions"))
	if resumed := loggedOf(t, client, "session_resumed"); len(resumed) != 0 {
		t.Error("another guard's record was resumed")
	}
	if meta := text(loggedOf(t, client, "session_ended")[0].Meta); meta != `{"reason":"expired"}` {
		t.Errorf("the session ended with %s, want expired", meta)
	}
}

func TestResumingForgetsWhatTheSessionHeld(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		route.Post("/confirmed", func(r *web.Request) *web.Response {
			r.Session().Put("auth.password_confirmed_at", int64(1700000000))

			return web.NoContent()
		})
	}))
	createUser(t, client, "taylor@example.test")
	held := heldAfter(rememberMe(t, browser(client, "Browser 1")))

	// A guest session saying the password was just confirmed, then the
	// remember cookies: the guard signs the session in as it is.
	back := browser(client, "Browser 1")
	back.PostJSON("/confirmed", map[string]any{}).AssertNoContent()
	encrypter := encrypterOf(t, client)
	for name, set := range held.cookies {
		back.SetCookie(name, cookie.Encrypt(encrypter, name, set.Value))
	}

	res := back.GetJSON("/user/sessions").AssertOK()
	if res.Request.Session().Has("auth.password_confirmed_at") {
		t.Error("the resumed session still says the password was confirmed, which the cookie never proved")
	}
}

func TestASessionThatEndsTakesKeyringsCookieBack(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	rememberMe(t, b)
	handle := ownHandle(t, b)
	signedInBrowser(t, client, "Browser 2").DeleteJSON("/user/sessions/" + handle).AssertOK()

	res := b.GetJSON("/user/sessions")

	assertSignedOut(t, res)
	if set := res.Cookie(rememberedSession); set == nil || set.MaxAge >= 0 {
		t.Errorf("the ended session's answer set Keyring's cookie as %+v, want it taken back", set)
	}
}

func TestASessionTheGuardLetsGoOfTakesKeyringsCookieBack(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	rememberMe(t, b)
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": "$2y$04$someoneelsesnewpasswordhashxxxxxxxxxxxxxxxxxxxxxxxxxx"}); err != nil {
		t.Fatal(err)
	}

	res := b.GetJSON("/user/sessions")

	assertSignedOut(t, res)
	if set := res.Cookie(rememberedSession); set == nil || set.MaxAge >= 0 {
		t.Errorf("the answer set Keyring's cookie as %+v, want it taken back", set)
	}
}

func TestTheCookieUnderItsNameFromBeforeHTTPSStillBringsTheSessionBack(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), laraveltest.Env(map[string]string{"APP_URL": "https://example.com"}))
	createUser(t, client, "taylor@example.test")
	res := rememberMe(t, browser(client, "Browser 1"))
	set := res.Cookie("__Host-" + rememberedSession)
	if set == nil {
		t.Fatal("the sign in set no __Host-remembered_session cookie")
	}
	// Held under the name it had while the application was served over
	// plain HTTP.
	held := heldAfter(res)
	held.cookies[rememberedSession] = set

	back := lostSession(t, client, held, "Browser 1").GetJSON("/user/sessions").AssertOK()

	// It moves to today's name.
	open := carriedOn(t, client)
	if moved := back.Cookie("__Host-" + rememberedSession); len(open) != 1 || moved == nil || moved.Value != open[0] {
		t.Errorf("the answer set %+v, want __Host-remembered_session naming the record it's on, %v", moved, open)
	}
	if earlier := back.Cookie(rememberedSession); earlier == nil || earlier.MaxAge >= 0 {
		t.Errorf("the answer set %+v under the earlier name, want it taken back", earlier)
	}
}

func TestARecordCarriedOnFromThatEndedLongAfterSaysRevokedNotIdle(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Idle = time.Hour
		cfg.Sessions.RememberIdle = 3 * time.Hour
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
	client.Travel(2 * time.Hour)
	if !signedIn(t, lostSession(t, client, held, "Browser 1")) {
		t.Fatal("the owner's browser didn't come back")
	}

	// Used again past RememberIdle since the record it names was last
	// used: a reuse, which revokes that record.
	client.Travel(2 * time.Hour)
	assertSignedOut(t, lostSession(t, client, held, "Somewhere else").GetJSON("/user/sessions"))

	// The record was revoked long after it was last used, but for the
	// reuse, not for idling: sent again, it says revoked.
	assertSignedOut(t, lostSession(t, client, held, "Somewhere else").GetJSON("/user/sessions"))
	ended := loggedOf(t, client, "session_ended")
	if meta := text(ended[len(ended)-1].Meta); meta != `{"reason":"revoked"}` {
		t.Errorf("sending the cookies again ended with %s, want revoked", meta)
	}
}

func TestAReuseIsSaidWhenTheSessionItMovedToHadTimedOut(t *testing.T) {
	var reusedEvents []keyring.RememberMeReused[user]
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Idle = time.Hour
		cfg.Sessions.RememberIdle = 3 * time.Hour
	}), listening(&reusedEvents))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	held := heldAfter(rememberMe(t, b))
	handle := ownHandle(t, b)
	original := sessionRows(t, client)[0].ID
	client.Travel(time.Hour)
	owner := lostSession(t, client, held, "Browser 1")
	if !signedIn(t, owner) {
		t.Fatal("the owner's browser didn't come back")
	}

	// The session it was carried on to idles out, and ends.
	client.Travel(3*time.Hour + time.Second)
	assertSignedOut(t, owner.GetJSON("/user/sessions"))

	// The cookies it was carried on from are still used twice.
	assertSignedOut(t, lostSession(t, client, held, "Somewhere else").GetJSON("/user/sessions"))
	if len(reusedEvents) != 1 || reusedEvents[0].Handle != handle {
		t.Errorf("RememberMeReused was %+v, want it once, with the session's handle", reusedEvents)
	}
	if reason := endReasonOf(t, client, original); reason != "revoked" {
		t.Errorf("the used record ended for %q, want revoked", reason)
	}
}

func TestTheGuardsEmptiedCookieDoesntMarkAnOwnSignInRemembered(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		// Remembered, signed out, then signed in again without "remember
		// me": the guard's answer empties its cookie.
		route.Post("/sign-in-again", func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			if err != nil {
				return web.Fail(err)
			}
			if err := auth.Login(r, found, true); err != nil {
				return web.Fail(err)
			}
			if err := auth.Logout(r); err != nil {
				return web.Fail(err)
			}
			if err := auth.Login(r, found, false); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
	}))
	createUser(t, client, "taylor@example.test")

	res := browser(client, "Browser 1").PostJSON("/sign-in-again", map[string]any{}).AssertNoContent()

	if set := res.Cookie("remember_web"); set == nil || set.MaxAge >= 0 {
		t.Fatalf("the guard's cookie is %+v, want it emptied", set)
	}
	rows := sessionRows(t, client)
	var open []sessionRow
	for _, row := range rows {
		if row.RevokedAt == nil {
			open = append(open, row)
		}
	}
	if len(rows) != 2 || len(open) != 1 || open[0].Remembered {
		t.Errorf("the records are %+v, want the first ended and the second open without remember me", rows)
	}
	if set := res.Cookie(rememberedSession); set != nil {
		t.Errorf("the sign in set Keyring's cookie %+v without remember me", set)
	}
}

func TestAReuseIsCaughtHoweverOftenTheStolenCookiesWereUsed(t *testing.T) {
	var reusedEvents []keyring.RememberMeReused[user]
	client := newApp(t, quick(), listening(&reusedEvents))
	createUser(t, client, "taylor@example.test")
	signedIn := rememberMe(t, browser(client, "Browser 1"))
	owner, stolen := heldAfter(signedIn), heldAfter(signedIn)

	// Someone with the cookies comes back on them, again and again, each
	// time with the cookies the last time gave them.
	for range 70 {
		stolen.update(lostSession(t, client, stolen, "Somewhere else").GetJSON("/user/sessions").AssertOK())
	}
	carried := carriedOn(t, client)

	assertSignedOut(t, lostSession(t, client, owner, "Browser 1").GetJSON("/user/sessions"))
	if len(carried) != 1 || endReasonOf(t, client, carried[0]) != "reused" {
		t.Errorf("the session carried on to %v isn't ended as reused", carried)
	}
	assertSignedOut(t, lostSession(t, client, stolen, "Somewhere else").GetJSON("/user/sessions"))
	if len(reusedEvents) != 1 || len(loggedOf(t, client, "remember_me_reused")) != 1 {
		t.Errorf("RememberMeReused was %+v, want it said once", reusedEvents)
	}
}

func TestAUsedCookieEndsItsRecordEvenWhenWhereItLedCantBeFound(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	signedIn := rememberMe(t, browser(client, "Browser 1"))
	owner, stolen := heldAfter(signedIn), heldAfter(signedIn)
	original := sessionRows(t, client)[0].ID
	lostSession(t, client, stolen, "Somewhere else").GetJSON("/user/sessions").AssertOK()

	// A table someone wrote a loop into: the record it moved to leads back.
	carried := carriedOn(t, client)
	if _, err := db.Table("keyring_sessions").Where("id", "=", carried[0]).Update(client.Context(), db.Values{"replaced_by": original, "origin": nil}); err != nil {
		t.Fatal(err)
	}

	lostSession(t, client, owner, "Browser 1").GetJSON("/user/sessions").AssertStatus(http.StatusInternalServerError)
	if reason := endReasonOf(t, client, original); reason != "revoked" {
		t.Errorf("the used record ended for %q, want revoked", reason)
	}
}

func TestAUsedCookieWhoseReuseCouldntBeEndedInTimeIsCaughtTheNextTimeItComesBack(t *testing.T) {
	keyring.WaitForOwnerForTest(t.Cleanup, 100*time.Millisecond)
	var reusedEvents []keyring.RememberMeReused[user]
	client := newApp(t, quick(), listening(&reusedEvents))
	id := createUser(t, client, "taylor@example.test")
	signedIn := rememberMe(t, browser(client, "Browser 1"))
	owner, stolen := heldAfter(signedIn), heldAfter(signedIn)
	original := sessionRows(t, client)[0].ID
	lostSession(t, client, stolen, "Somewhere else").GetJSON("/user/sessions").AssertOK()
	carried := carriedOn(t, client)

	// Another change to Taylor's sessions holds their lock, so the session
	// the cookies were carried on to can't be ended in time.
	release, err := keyring.HoldOwnerForTest(client.Context(), &user{ID: id})
	if err != nil {
		t.Fatal(err)
	}
	lostSession(t, client, owner, "Browser 1").GetJSON("/user/sessions").AssertStatus(http.StatusInternalServerError)
	release()
	if reason := endReasonOf(t, client, original); reason != "" {
		t.Fatalf("the used record ended for %q, want it left for the next try", reason)
	}
	if open := carriedOn(t, client); len(open) != 1 || open[0] != carried[0] {
		t.Fatalf("the records open are %v, want %v", open, carried)
	}

	assertSignedOut(t, lostSession(t, client, owner, "Browser 1").GetJSON("/user/sessions"))
	if reason := endReasonOf(t, client, carried[0]); reason != "reused" {
		t.Errorf("the session carried on ended for %q, want reused", reason)
	}
	if reason := endReasonOf(t, client, original); reason != "revoked" {
		t.Errorf("the used record ended for %q, want revoked", reason)
	}
	if len(reusedEvents) != 1 || len(loggedOf(t, client, "remember_me_reused")) != 1 {
		t.Errorf("RememberMeReused was %+v, want it said once", reusedEvents)
	}
}

func TestNothingIsSaidOfAUsedCookieWhoseSessionEndedAnotherWay(t *testing.T) {
	var reusedEvents []keyring.RememberMeReused[user]
	client := newApp(t, quick(), listening(&reusedEvents))
	createUser(t, client, "taylor@example.test")
	signedIn := rememberMe(t, browser(client, "Browser 1"))
	owner, stolen := heldAfter(signedIn), heldAfter(signedIn)

	// Whoever carried the session on with the cookies has it ended from
	// the sessions list.
	thief := lostSession(t, client, stolen, "Somewhere else")
	handle := ownHandle(t, thief)
	signedInBrowser(t, client, "Browser 2").DeleteJSON("/user/sessions/" + handle).AssertOK()

	// The owner's cookies were still used twice, but there's no session
	// left to end, so it isn't said.
	assertSignedOut(t, lostSession(t, client, owner, "Browser 1").GetJSON("/user/sessions"))
	if len(reusedEvents) != 0 || len(loggedOf(t, client, "remember_me_reused")) != 0 {
		t.Errorf("RememberMeReused was %+v, want nothing said", reusedEvents)
	}
}

func TestTheApplicationsOwnSignOutTakesKeyringsRememberCookieBack(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(ownLogout()))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	rememberMe(t, b)

	res := b.PostJSON("/own-logout", map[string]any{}).AssertNoContent()
	if set := res.Cookie(rememberedSession); set == nil || set.MaxAge >= 0 {
		t.Errorf("Keyring's remember cookie is %+v, want it taken back", set)
	}
}

// What outdates every remember cookie of the account keeps "remember me" on
// the browser it was asked from, as the PHP package's does, and on no other.
func TestABrowserThatChangesThePasswordOrSignsOthersOutStaysRemembered(t *testing.T) {
	parallel(t)

	changingIt := func(others bool) func(testing.TB, *laraveltest.Client) *webtest.Response {
		return func(_ testing.TB, b *laraveltest.Client) *webtest.Response {
			input := changing(password, fresh)
			input["sign_out_others"] = others

			return b.PutJSON("/user/password", input)
		}
	}
	for name, change := range map[string]func(t testing.TB, b *laraveltest.Client) *webtest.Response{
		"changing the password":                          changingIt(true),
		"changing the password with sign_out_others off": changingIt(false),
		"signing out the others": func(_ testing.TB, b *laraveltest.Client) *webtest.Response {
			return b.DeleteJSON("/user/sessions")
		},
		"signing out another device": func(t testing.TB, b *laraveltest.Client) *webtest.Response {
			for _, device := range b.GetJSON("/user/devices").AssertOK().JSON[struct {
				Devices []struct {
					ID      string `json:"id"`
					Current bool   `json:"current"`
				} `json:"devices"`
			}]().Devices {
				if !device.Current {
					return b.DeleteJSON("/user/devices/" + device.ID)
				}
			}
			t.Fatal("there's no other device")

			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			parallel(t)

			client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) { cfg.Features.Devices = true }))
			createUser(t, client, "taylor@example.test")
			others := heldAfter(rememberMe(t, browser(client, "Browser 2")))
			b := browser(client, "Browser 1")
			answer := rememberMe(t, b)
			held, before := heldAfter(answer), heldAfter(answer)

			res := change(t, b).AssertOK()
			held.update(res)
			before.cookies[rememberedSession] = held.cookies[rememberedSession]

			for _, kept := range []struct {
				what  string
				held  remembering
				agent string
				want  bool
			}{
				{"the other browser", others, "Browser 2", false},
				{"the guard's cookie from before", before, "Browser 1", false},
				{"this browser", held, "Browser 1", true},
			} {
				if got := signedIn(t, lostSession(t, client, kept.held, kept.agent)); got != kept.want {
					t.Errorf("%s came back: %v, want %v", kept.what, got, kept.want)
				}
			}
		})
	}
}

func TestAPasswordChangeDoesNotRenewASessionEndedDuringTheSave(t *testing.T) {
	parallel(t)

	var record string
	client := newApp(t, passwords(passwordAction{after: func(ctx context.Context) {
		if _, err := db.Table("keyring_sessions").Where("id", "=", record).Update(ctx, db.Values{"revoked_at": 1, "end_reason": "password_reset"}); err != nil {
			t.Error(err)
		}
	}}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	rememberMe(t, b)
	record = recordOn(t, client, "Browser 1")

	res := b.PutJSON("/user/password", changing(password, fresh)).AssertOK()
	if set := res.Cookie("remember_web"); set != nil && set.MaxAge >= 0 {
		t.Error("renewed the cookie of a session that ended during the save")
	}
	if signedIn(t, b) {
		t.Error("the ended session is still signed in")
	}
}

func TestAnExpiredOrOutdatedGuardCookieCannotBeRenewed(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	for _, field := range []string{"expires", "fingerprint"} {
		b := browser(client, "Browser 1")
		login := rememberMe(t, b)
		var sent map[string]any
		if err := json.Unmarshal([]byte(login.Cookie("remember_web").Value), &sent); err != nil {
			t.Fatal(err)
		}
		if field == "expires" {
			sent[field] = nowOf(client)
		} else {
			sent[field] = "old"
		}
		data, err := json.Marshal(sent)
		if err != nil {
			t.Fatal(err)
		}
		b.SetCookie("remember_web", cookie.Encrypt(encrypterOf(t, client), "remember_web", string(data)))
		if set := b.DeleteJSON("/user/sessions").AssertOK().Cookie("remember_web"); set != nil && set.MaxAge >= 0 {
			t.Errorf("renewed a cookie with an invalid %s", field)
		}
	}
}

func TestOnlyABrowserThatSentItsRememberCookieIsGivenAnother(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}))
	id := createUser(t, client, "taylor@example.test")
	encrypter := encrypterOf(t, client)

	refused := func(what string, b *laraveltest.Client) {
		t.Helper()

		if set := b.DeleteJSON("/user/sessions").AssertOK().Cookie("remember_web"); set != nil {
			t.Errorf("%s was given %+v", what, set)
		}
	}

	session := func() *laraveltest.Client {
		return copyOf(t, client, rememberMe(t, browser(client, "Browser 1")).Cookie(sessionCookie(client)), "Browser 1")
	}
	refused("a copy of a remembered session alone", session())
	for what, value := range map[string]string{
		"one with a cookie that isn't the guard's": "nonsense",
		"one with someone else's cookie":           `{"id":"999","token":"token"}`,
	} {
		b := session()
		b.SetCookie("remember_web", cookie.Encrypt(encrypter, "remember_web", value))
		refused(what, b)
	}

	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.test", password).AssertOK()
	b.SetCookie("remember_web", cookie.Encrypt(encrypter, "remember_web", `{"id":"`+itoa(id)+`","token":"token"}`))
	refused("a session that isn't remembered", b)
}

func TestRenewingTheRememberCookieIsALoginToTheApplicationButNotToKeyring(t *testing.T) {
	var logins []auth.LoggedIn[user]
	var signIns []keyring.Authenticated[user]
	client := newApp(t, quick(), listening(&logins), listening(&signIns))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	rememberMe(t, b)
	logins, signIns = nil, nil

	b.DeleteJSON("/user/sessions").AssertOK()

	if len(logins) != 1 || !logins[0].Remember {
		t.Errorf("the application heard %+v, want one remembered login", logins)
	}
	if len(signIns) != 0 {
		t.Errorf("Keyring announced %d sign ins", len(signIns))
	}
}
