package keyring

import (
	"context"
	"fmt"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/keyringphp/keyring/go/keyring/geo"
)

// The built-in signals, as the PHP package's Keyring\Risk\Signals, with
// its scores, thresholds and findings. Each is a struct whose fields are
// its options, a zero field taking the PHP package's default:
//
//	keyring.NewDevice{Score: 20}
//	keyring.RepeatedFactorFailures{Threshold: 3, Within: time.Hour}

// What the findings Keyring's own answer looks for are called, in
// [Risk.Has] and a password hold's reason.
const (
	FindingSuccessAfterFailures = "success_after_failures"
	FindingInactiveAccount      = "inactive_account"
	FindingCredentialStuffing   = "credential_stuffing"
	FindingBreachedPassword     = "breached_password"
)

// or is value, or fallback when value is zero.
func or[T comparable](value, fallback T) T {
	var zero T
	if value == zero {
		return fallback
	}

	return value
}

// written is a duration as the PHP package's config writes one, such as
// 15m or 90d, for a finding's reason: in the largest unit it's a whole
// number of.
func written(d time.Duration) string {
	seconds := int64(d / time.Second)
	for _, unit := range []struct {
		suffix string
		size   int64
	}{{"d", 24 * 60 * 60}, {"h", 60 * 60}, {"m", 60}} {
		if seconds != 0 && seconds%unit.size == 0 {
			return fmt.Sprint(seconds/unit.size, unit.suffix)
		}
	}

	return fmt.Sprint(seconds, "s")
}

// NewDevice finds a sign in from a browser the account hasn't signed in
// from, as the PHP package's NewDevice: 15. Without Features.Devices every
// browser looks new, so it says nothing.
type NewDevice struct {
	Score int
}

// Assess finds a new device.
func (s NewDevice) Assess(a *Assessment) (*Finding, error) {
	if !a.config().Features.Devices || !a.IsNewDevice() {
		return nil, nil
	}

	return &Finding{Signal: "new_device", Score: or(s.Score, 15), Reason: "Signing in from a new device."}, nil
}

// NewCountry finds a sign in from a country none of the user's devices
// that haven't been signed out were seen in, as the PHP package's
// NewCountry: 30. Needs a locator ([Devices.Locator]), and a device seen
// somewhere already.
type NewCountry struct {
	Score int
}

// Assess finds a new country.
func (s NewCountry) Assess(a *Assessment) (*Finding, error) {
	here, found := a.Location().Get("country")
	if !found || here == nil {
		return nil, nil
	}

	rows, err := db.Select[*string](a.Request, `select location from keyring_devices
		where authenticatable_type = ? and authenticatable_id = ? and revoked_at is null`, a.owner.kind, a.owner.id)
	if err != nil {
		return nil, err
	}

	country := scalarText(here)
	known := false
	seen := false
	for _, raw := range rows {
		if raw == nil {
			continue
		}
		// Kept as PHP's filter() keeps them: nothing empty, "0" or false.
		value, _ := locationOf(*raw).Get("country")
		if !phpTruthy(value) {
			continue
		}
		seen = true
		if scalarText(value) == country {
			known = true
		}
	}
	if !seen || known {
		return nil, nil
	}

	return &Finding{Signal: "new_country", Score: or(s.Score, 30), Reason: "Signing in from a new country (" + country + ")."}, nil
}

// phpTruthy reports whether PHP's filter() keeps a value: anything but
// null, false, 0, "" and "0", and an empty array.
func phpTruthy(value any) bool {
	switch value := value.(type) {
	case nil:
		return false
	case bool:
		return value
	case string:
		return value != "" && value != "0"
	case int64:
		return value != 0
	case float64:
		return value != 0
	case []any:
		return len(value) > 0
	case Meta:
		return len(value) > 0
	}

	return true
}

// ImpossibleTravel finds two sign ins further apart than anyone could
// travel in the time between, as the PHP package's ImpossibleTravel: 60,
// for the device last seen with coordinates at least MinKM (500) away,
// getting here from there since going faster than MaxKPH (900). Needs a
// locator that gives coordinates.
type ImpossibleTravel struct {
	Score  int
	MaxKPH int
	MinKM  int
}

// Assess finds impossible travel.
func (s ImpossibleTravel) Assess(a *Assessment) (*Finding, error) {
	hereLat, hereLon, ok := a.Location().Coordinates()
	if !ok {
		return nil, nil
	}

	// The device seen last whose location has both, signed out or not, as
	// the PHP package's whereNotNull('location->latitude') finds it, in the
	// database's own order.
	type seenDevice struct {
		Location   *string    `db:"location"`
		LastSeenAt *time.Time `db:"last_seen_at"`
	}
	rows, err := db.Select[seenDevice](a.Request, `select location, last_seen_at from keyring_devices
		where authenticatable_type = ? and authenticatable_id = ? and location is not null
		order by last_seen_at desc`, a.owner.kind, a.owner.id)
	if err != nil {
		return nil, err
	}

	for _, row := range rows {
		there := locationOf(*row.Location)
		latitude, hasLat := there.Get("latitude")
		longitude, hasLon := there.Get("longitude")
		if !hasLat || !hasLon || latitude == nil || longitude == nil {
			continue
		}

		thereLat, thereLon, ok := there.Coordinates()
		if row.LastSeenAt == nil || !ok {
			return nil, nil
		}

		km := geo.Distance(thereLat, thereLon, hereLat, hereLon)
		hours := max(1.0/60, date.Now(a.Request).Sub(*row.LastSeenAt).Seconds()/3600)
		// Asked as the PHP package asks it, so a distance that isn't a
		// number (points a rounding error past antipodal, or junk
		// coordinates) finds nothing.
		if !(km >= float64(or(s.MinKM, 500)) && km/hours > float64(or(s.MaxKPH, 900))) {
			return nil, nil
		}

		// Whole numbers, as the PHP package's %d truncates them.
		return &Finding{
			Signal: "impossible_travel",
			Score:  or(s.Score, 60),
			Reason: fmt.Sprintf("%d km from the last sign in, %d minutes later.", int64(km), int64(hours*60)),
		}, nil
	}

	return nil, nil
}

// RepeatedFactorFailures finds Threshold (5) or more failed second factors
// in the last Within (15 minutes), as the PHP package's
// RepeatedFactorFailures: 25, twice that for twice the threshold. Only
// failures after a right first factor count: anyone can type a wrong
// password for a known address, and counting those would let a stranger
// raise the owner's risk. Reads the security log.
type RepeatedFactorFailures struct {
	Threshold int
	Score     int
	Within    time.Duration
}

// Assess counts failed second factors.
func (s RepeatedFactorFailures) Assess(a *Assessment) (*Finding, error) {
	threshold, within, score := or(s.Threshold, 5), or(s.Within, 15*time.Minute), or(s.Score, 25)
	failures := countEntries(a.Request, a.owner, "second_factor_failed", within, "")
	if failures < threshold {
		return nil, nil
	}
	if failures >= threshold*2 {
		score *= 2
	}

	return &Finding{Signal: "repeated_failures", Score: score, Reason: fmt.Sprintf("%d failed second factors in the last %s.", failures, written(within))}, nil
}

// SuccessAfterFailures finds a first factor that's right after Threshold
// (5) or more failed attempts on the account in the last Within (an hour),
// counted since it last signed in, as the PHP package's
// SuccessAfterFailures: 30. What a password that was finally guessed looks
// like, and also one its owner half remembered, so Keyring's own answer
// tells the owner whatever it scored. Reads the security log.
type SuccessAfterFailures struct {
	Threshold int
	Score     int
	Within    time.Duration
}

// Assess counts failures since the last sign in.
func (s SuccessAfterFailures) Assess(a *Assessment) (*Finding, error) {
	within := or(s.Within, time.Hour)
	failures := countEntries(a.Request, a.owner, "factor_failed", within, "signed_in")
	if failures < or(s.Threshold, 5) {
		return nil, nil
	}

	return &Finding{Signal: FindingSuccessAfterFailures, Score: or(s.Score, 30), Reason: fmt.Sprintf("Signed in after %d failed attempts in the last %s.", failures, written(within))}, nil
}

// CredentialStuffing finds a first factor that's right, from an address
// where Threshold (5) or more other accounts failed a factor in the last
// Within (an hour), as the PHP package's CredentialStuffing: 40. What
// working through a list of leaked passwords looks like when one of them
// fits. It counts accounts, not attempts, and the user's own failures
// don't count; failures for names nobody has count as one account
// together. A shared address (an office, a mobile network) can fire it for
// its other users, so it's only on when added. Reads the security log, by
// the address Keyring records.
type CredentialStuffing struct {
	Threshold int
	Score     int
	Within    time.Duration
}

// Assess counts other accounts that failed from the address.
func (s CredentialStuffing) Assess(a *Assessment) (*Finding, error) {
	within := or(s.Within, time.Hour)
	owner := a.owner
	accounts := accountsFrom(a.Request, recordedIP(a.Request), "factor_failed", within, &owner)
	if accounts < or(s.Threshold, 5) {
		return nil, nil
	}

	return &Finding{Signal: FindingCredentialStuffing, Score: or(s.Score, 40), Reason: fmt.Sprintf("Failed attempts on %d other accounts from this IP address in the last %s.", accounts, written(within))}, nil
}

// InactiveAccount finds the account's first sign in for After (90 days)
// or more, as the PHP package's InactiveAccount: 30. An account nobody is
// using is where a leaked password gets tried without anyone noticing. It
// goes by when the account's devices last signed in, so it needs
// Features.Devices, and says nothing about an account with no sign in on
// record. One with a session used since isn't quiet, unless that session
// is impersonated: that's someone else in the account.
type InactiveAccount struct {
	Score int
	After time.Duration
}

// Assess finds a long quiet spell.
func (s InactiveAccount) Assess(a *Assessment) (*Finding, error) {
	if !a.config().Features.Devices {
		return nil, nil
	}

	last, err := db.Select[time.Time](a.Request, `select last_seen_at from keyring_devices
		where authenticatable_type = ? and authenticatable_id = ? and last_seen_at is not null
		order by last_seen_at desc limit 1`, a.owner.kind, a.owner.id)
	if err != nil || len(last) == 0 {
		return nil, err
	}

	now := date.Now(a.Request)
	quietSince := now.Unix() - int64(or(s.After, 90*24*time.Hour)/time.Second)
	if last[0].Unix() > quietSince {
		return nil, nil
	}

	// One of the user's own sessions used since: an impersonated one is
	// someone else using the account.
	inUse, err := db.SelectOne[int64](a.Request, `select count(*) from keyring_sessions
		where user_type = ? and user_id = ? and revoked_at is null and replaced_by is null and expires_at > ?
			and impersonator_id is null and last_activity_at > ?`,
		a.owner.sessionKind, a.owner.sessionUserID(), now.Unix(), quietSince)
	if err != nil || inUse > 0 {
		return nil, err
	}

	days := int64(now.Sub(last[0]).Hours() / 24)

	return &Finding{Signal: FindingInactiveAccount, Score: or(s.Score, 30), Reason: fmt.Sprintf("The first sign in for %d days.", days)}, nil
}

// RecentlyChangedRecovery finds an email address that changed, or was
// changed back, within Risk.RecentChange (seven days), as the PHP
// package's RecentlyChangedRecovery: 25. Recovery details that just
// changed shouldn't be trusted on their own. It reads the email changes
// keyring_pending_changes records.
type RecentlyChangedRecovery struct {
	Score int
}

// Assess finds a recent change of address.
func (s RecentlyChangedRecovery) Assess(a *Assessment) (*Finding, error) {
	changed, err := lastEmailChange(a.Request, a.owner, a.config().Email)
	if err != nil || changed == nil {
		return nil, err
	}
	if changed.Unix() < date.Now(a.Request).Unix()-int64(a.config().Risk.RecentChange/time.Second) {
		return nil, nil
	}

	return &Finding{Signal: "recent_recovery_change", Score: or(s.Score, 25), Reason: "The email address changed recently."}, nil
}

// lastEmailChange is when the user's address last changed, or was changed
// back, as the PHP package's EmailChanges::lastChangedAt(), or nil.
func lastEmailChange(ctx context.Context, owner account, attribute string) (*time.Time, error) {
	type change struct {
		AppliedAt  *time.Time `db:"applied_at"`
		RevertedAt *time.Time `db:"reverted_at"`
	}
	changes, err := db.Select[change](ctx, `select applied_at, reverted_at from keyring_pending_changes
		where authenticatable_type = ? and authenticatable_id = ? and attribute = ? and applied_at is not null`,
		owner.kind, owner.id, attribute)
	if err != nil {
		return nil, err
	}

	var last *time.Time
	for _, c := range changes {
		for _, at := range []*time.Time{c.AppliedAt, c.RevertedAt} {
			if at != nil && (last == nil || at.After(*last)) {
				last = at
			}
		}
	}

	return last, nil
}

// SessionFingerprintChanged finds a session that suddenly comes from a
// different browser or platform, as the PHP package's
// SessionFingerprintChanged: 60, a strong sign its cookie was stolen. A
// new address alone is normal (mobile networks) and doesn't count. It runs
// on every signed-in request, and only there.
type SessionFingerprintChanged struct {
	Score int
}

// Checkpoints is where it runs: on signed-in requests.
func (SessionFingerprintChanged) Checkpoints() []Checkpoint {
	return []Checkpoint{CheckpointRequest}
}

// Assess compares the session's browser with the request's.
func (s SessionFingerprintChanged) Assess(a *Assessment) (*Finding, error) {
	if a.Session == nil || a.Session.UserAgent == nil || a.keyring == nil {
		return nil, nil
	}

	// Like with like: the session keeps its user agent trimmed, so the
	// request's is trimmed the same way. Otherwise a long one whose end
	// names another browser would count as a change while being stored as
	// the same browser.
	before := a.keyring.describeDevice(a.Request, *a.Session.UserAgent)
	agent := ""
	if stored := storedUserAgent(a.Request.Header.Get("User-Agent")); stored != nil {
		agent = *stored
	}
	now := a.keyring.describeDevice(a.Request, agent)
	if before == "" || before == now {
		return nil, nil
	}
	if now == "" {
		now = "an unknown browser"
	}

	return &Finding{Signal: "session_fingerprint_changed", Score: or(s.Score, 60), Reason: "The session moved from " + before + " to " + now + "."}, nil
}

// BreachedPassword finds a password just used that Have I Been Pwned
// lists in a known breach, as the PHP package's BreachedPassword: 40,
// asked by k-anonymity, so only the first five characters of its SHA-1
// leave the server. It makes a network call at sign in, so it's only on
// when added, and Keyring's own answer holds the user until they choose
// another password. An answer that doesn't come, or isn't a 2xx, is taken
// as not breached, as Laravel's uncompromised() takes it.
type BreachedPassword struct {
	Score int
}

// Assess asks Have I Been Pwned about the password just used.
func (s BreachedPassword) Assess(a *Assessment) (*Finding, error) {
	if a.Attempt == nil {
		return nil, nil
	}
	used := false
	for _, v := range a.Attempt.Verifications {
		used = used || v.Factor == "password"
	}
	if !used {
		return nil, nil
	}

	input, err := a.Request.Bind[map[string]any]()
	if err != nil {
		return nil, nil
	}
	password, ok := input["password"].(string)
	if !ok {
		return nil, nil
	}

	// As it was hashed, which is the form a breach list has it in.
	if !pwned(a.Request, normalizePassword(password)) {
		return nil, nil
	}

	return &Finding{Signal: FindingBreachedPassword, Score: or(s.Score, 40), Reason: "The password appears in a known data breach."}, nil
}
