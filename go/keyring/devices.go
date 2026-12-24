package keyring

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/str"
	"go.laravel.com/web"

	"keyringauth.com/go/useragent"
)

// The browsers each account signs in from, as the PHP package's
// DeviceManager keeps them with Features.Devices on: recognised by a
// long-lived, HttpOnly cookie holding a random token, which keyring_devices
// keeps as its SHA-256. A device is a risk signal, never a factor: it names
// the session's device in the sessions list, and gives the browsers an
// account has signed in from rate limits of their own.
//
// The cookie is shared by everyone who signs in on the browser, so one
// token can find several accounts' devices. Each account's device is made
// with a token of Keyring's own making, never one the browser sent, and the
// accounts already on the browser move to the new token with it.

// deviceCookie is the device cookie's name without a prefix, as the PHP
// package names it: for what it does, so it doesn't tell anyone what the
// application runs.
const deviceCookie = "known_device"

// browserCookie is the name of the cookie that, with devices off, says the
// browser finished a sign in to an account.
const browserCookie = "known_browser"

// deviceCookieName is the device cookie's name: the application's own
// when it set one, or known_device with the prefix the application's setup
// allows.
func (k *Keyring[U]) deviceCookieName(ctx context.Context) string {
	return cookieName(config.From(ctx), k.config.Devices.Cookie, deviceCookie)
}

// presentedToken is a device token the browser sent: under today's name,
// or, when it holds nothing there, under the name from before the
// application was served over HTTPS. The earlier one finds the devices that
// have it, and is never the token of a new one.
type presentedToken struct {
	token   string
	earlier bool
}

// presented returns the token the browser holds, if it holds one that could
// be a token: 40 characters, as the PHP package makes them. With devices
// off there's none, so no device is ever found.
func (k *Keyring[U]) presented(r *web.Request) *presentedToken {
	if !k.config.Features.Devices {
		return nil
	}

	name := k.deviceCookieName(r)
	if token := r.CookieValue(name); len(token) == 40 {
		return &presentedToken{token: token}
	}
	if token := earlierCookie(r, name); len(token) == 40 {
		return &presentedToken{token: token, earlier: true}
	}

	return nil
}

// deviceToken is the browser's device token, or "".
func (k *Keyring[U]) deviceToken(r *web.Request) string {
	if presented := k.presented(r); presented != nil {
		return presented.token
	}

	return ""
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))

	return hex.EncodeToString(sum[:])
}

// foundDevice is a device found for a browser: its ID, and when the account
// first used it.
type foundDevice struct {
	ID        string     `db:"id"`
	CreatedAt *time.Time `db:"created_at"`
}

// findDevice returns the owner's device for this browser's token, if the
// token is one of theirs and the device hasn't been signed out. With since
// (Unix seconds) above 0, only one seen after it.
func findDevice(ctx context.Context, token string, owner account, since int64) (*foundDevice, error) {
	if token == "" {
		return nil, nil
	}

	query := db.Table("keyring_devices").
		Select("id", "created_at").
		Where("token_hash", "=", hashToken(token)).
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		WhereNull("revoked_at")
	if since > 0 {
		query = query.Where("last_seen_at", ">", time.Unix(since, 0).UTC())
	}

	device, err := query.First[foundDevice](ctx)
	if _, missing := errors.AsType[*db.NotFoundError](err); missing {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &device, nil
}

// knownBrowser reports whether the browser is one the account has signed in
// from since its browsers were last forgotten, as the PHP package's
// Throttle::knownBrowser() asks. Its mark is read whether or not there's an
// account, so a name nobody has costs what a real one does.
func (k *Keyring[U]) knownBrowser(r *web.Request, owner *account) (bool, error) {
	name := ""
	if owner != nil {
		name = owner.key()
	}
	since, err := knownSince(r, name)
	if err != nil || owner == nil {
		return false, err
	}

	device, err := findDevice(r, k.deviceToken(r), *owner, since)

	return device != nil, err
}

// signedInDevice is the device a sign in was recorded on.
type signedInDevice struct {
	id string
	// isNew is whether the account hadn't used the browser before.
	isNew bool
	// name is the browser's name for people, or "".
	name      string
	createdAt *time.Time
	// location is where the locator placed this sign in, or nil.
	location Location
}

// deviceProof is what a sign in proved, for recordDevice.
type deviceProof struct {
	// secondFactor is whether it proved a second factor: the browser gets
	// a new token.
	secondFactor bool
	// trust is whether the user asked to trust the device, and the sign in
	// earned it.
	trust bool
	// anything is whether it proved anything at all. "Remember me" coming
	// back proves nothing, so it never makes room under Devices.Limit.
	anything bool
}

// recordDevice records a sign in from this browser and returns its device,
// as the PHP package's DeviceManager::signIn() does, or nil when devices
// are off. A browser the account hasn't signed in from gets a device and a
// new token, and so does one whose sign in proved a second factor: neither a
// new device, nor trust, nor a proved factor may rest on a token the
// browser could have been handed. One found by the cookie from before the
// application was served over HTTPS gets its token back under today's
// name.
//
// A new device past Devices.Limit takes the place of the one seen longest
// ago, which is signed out everywhere and forgotten. A sign in that proved
// nothing never does: on an account at the limit, a browser it hasn't used
// gets no device.
func (k *Keyring[U]) recordDevice(r *web.Request, owner account, proved deviceProof) (*signedInDevice, error) {
	if !k.config.Features.Devices {
		if proved.anything {
			return nil, k.rememberBrowser(r, owner)
		}

		return nil, nil
	}

	presented := k.presented(r)
	token := ""
	if presented != nil {
		token = presented.token
	}
	found, err := findDevice(r, token, owner, 0)
	if err != nil {
		return nil, err
	}

	if found == nil && !proved.anything {
		full, err := k.atDeviceLimit(r, owner)
		if err != nil || full {
			return nil, err
		}
	}

	now := storedNow(r)
	agent := r.Header.Get("User-Agent")
	name := k.describeDevice(r, agent)
	stored := storedUserAgent(agent)
	ip := recordedIP(r)
	// Where it is now, as the locator says, or where it was last seen when
	// that's unknown, as the PHP package's Location::of($request) ??
	// $device->location.
	var location *string
	here := k.locationOfRequest(r)
	if here != nil {
		encoded, err := here.json()
		if err != nil {
			return nil, err
		}
		location = &encoded
	}

	device := &signedInDevice{name: name, location: here}
	if found != nil {
		device.id, device.createdAt = found.ID, found.CreatedAt
	} else {
		device.id, device.isNew, device.createdAt = strings.ToLower(str.ULID()), true, &now
	}

	// A new device always gets a token of its own making, and a proved
	// second factor a fresh one.
	fresh := ""
	if device.isNew || proved.secondFactor {
		fresh = str.Random(40)
	}

	var trustedUntil *time.Time
	if proved.secondFactor && proved.trust && k.config.Devices.TrustFor > 0 {
		until := now.Add(k.config.Devices.TrustFor)
		trustedUntil = &until
	}

	if fresh != "" {
		// Everyone signed in on this browser moves to the new token with
		// it, or the cookie would stop matching their devices.
		if presented != nil {
			if _, err := db.Table("keyring_devices").
				Where("token_hash", "=", hashToken(presented.token)).
				WhereNull("revoked_at").
				Update(r, db.Values{"token_hash": hashToken(fresh), "updated_at": now}); err != nil {
				return nil, err
			}
		}

		if device.isNew {
			if err := db.Table("keyring_devices").Insert(r, db.Values{
				"id":                   device.id,
				"authenticatable_type": owner.kind,
				"authenticatable_id":   owner.id,
				"token_hash":           hashToken(fresh),
				"name":                 nullable(name),
				"user_agent":           stored,
				"ip":                   ip,
				"location":             location,
				"first_seen_at":        now,
				"last_seen_at":         now,
				"trusted_until":        trustedUntil,
				"created_at":           now,
				"updated_at":           now,
			}); err != nil {
				return nil, err
			}
		}
	}

	if !device.isNew {
		// The device's own token, by its ID as well as by the old token
		// above, so it's on the new one however it was found.
		values := db.Values{
			"name":         nullable(name),
			"user_agent":   stored,
			"ip":           ip,
			"last_seen_at": now,
			"updated_at":   now,
		}
		if fresh != "" {
			values["token_hash"] = hashToken(fresh)
		}
		if trustedUntil != nil {
			values["trusted_until"] = trustedUntil
		}
		if location != nil {
			values["location"] = *location
		}
		if _, err := db.Table("keyring_devices").Where("id", "=", device.id).Update(r, values); err != nil {
			return nil, err
		}
	}

	switch {
	case fresh != "":
		err = queueCookie(r, k.deviceCookieName(r), fresh, k.config.Devices.CookieLifetime)
	case presented != nil && presented.earlier:
		// Found by the cookie from before the application was served over
		// HTTPS: the browser gets its token back under today's name.
		err = queueCookie(r, k.deviceCookieName(r), presented.token, k.config.Devices.CookieLifetime)
	}
	if err != nil {
		return nil, err
	}

	if device.isNew && proved.anything {
		if err := k.forgetOldestDevices(r, owner, device.id); err != nil {
			return nil, err
		}
	}

	return device, nil
}

// atDeviceLimit reports whether the account already has Devices.Limit
// devices, or more.
func (k *Keyring[U]) atDeviceLimit(ctx context.Context, owner account) (bool, error) {
	if k.config.Devices.Limit <= 0 {
		return false, nil
	}

	count, err := db.Table("keyring_devices").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		WhereNull("revoked_at").
		Count(ctx)

	return count >= k.config.Devices.Limit, err
}

// forgetOldestDevices keeps an account to Devices.Limit devices: every one
// past it but the new one, seen longest ago first, is signed out everywhere
// and forgotten. Every sign in from a browser without the cookie makes a
// device, so without a limit one account could fill the table just by
// signing in.
func (k *Keyring[U]) forgetOldestDevices(ctx context.Context, owner account, kept string) error {
	if k.config.Devices.Limit <= 0 {
		return nil
	}

	devices, err := db.Table("keyring_devices").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		WhereNull("revoked_at").
		Where("id", "!=", kept).
		OrderByDesc("last_seen_at").
		OrderByDesc("id").
		Pluck[string](ctx, "id")
	if err != nil || len(devices) < k.config.Devices.Limit {
		return err
	}
	oldest := devices[k.config.Devices.Limit-1:]

	if _, err := endOnDevices(ctx, owner, oldest, reasonDeviceLimit, unixNow(ctx), false); err != nil {
		return err
	}

	_, err = db.Table("keyring_devices").WhereIn("id", oldest).Delete(ctx)

	return err
}

// browserProof is what the browser is given as a sign in to an account
// finishes, with devices off: the account and when, encrypted with the
// application's key, as the PHP package's DeviceManager::rememberBrowser()
// makes it.
type browserProof struct {
	Account string `json:"account"`
	At      int64  `json:"at"`
}

// rememberBrowser gives the browser proof that it finished a sign in to the
// account, now, where there's no device to say so. It lasts as long as a
// device cookie does.
func (k *Keyring[U]) rememberBrowser(r *web.Request, owner account) error {
	proof, err := json.Marshal(browserProof{Account: owner.key(), At: unixNow(r)})
	if err != nil {
		return err
	}
	encrypted, err := crypt.EncryptString(r, string(proof))
	if err != nil {
		return err
	}

	return queueCookie(r, cookieName(config.From(r), "", browserCookie), encrypted, k.config.Devices.CookieLifetime)
}

// describeDevice names a user agent for people, such as "Firefox on
// Windows", with Devices.Describe when the application set one, or "" for
// one it can't name. A describer of the application's own that panics gives
// no name, and the panic is reported, as the PHP package's rescue() reports
// it; a name longer than a device's column holds is cut to fit. So neither
// fails the sign in it was only naming a browser for.
func (k *Keyring[U]) describeDevice(ctx context.Context, agent string) (name string) {
	if agent == "" {
		return ""
	}
	if k.config.Devices.Describe == nil {
		return useragent.Describe(agent)
	}

	defer func() {
		if recovered := recover(); recovered != nil {
			laravel.Report(ctx, fmt.Errorf("%w naming %q: %v", errDescribePanicked, agent, recovered))
			name = ""
		}
	}()

	return cut(k.config.Devices.Describe(agent), 255)
}

// errDescribePanicked is reported when Devices.Describe panics.
var errDescribePanicked = errors.New("keyring: Devices.Describe panicked")

// storedUserAgent is the request's user agent as the tables keep it, or
// nil for none, as the PHP package's UserAgent::from() makes it: valid
// UTF-8 as mb_scrub() makes it, then cut to 500 columns as Str::limit()
// cuts it. "0" is none too, as PHP's ?: null has it.
func storedUserAgent(agent string) *string {
	agent = limited(scrubbed(agent), 500)
	if agent == "" || agent == "0" {
		return nil
	}

	return &agent
}

// recordedIP is the request's IP address as Keyring keeps it, or nil.
func recordedIP(r *web.Request) *string {
	if noted, ok := r.Value(visitorKey{}).(visitor); ok {
		return noted.ip
	}

	return cleanRecordedIP(clientIP(r))
}

// cut is text cut to at most n characters, as PHP's mb_substr($text, 0,
// n) cuts it: made valid UTF-8 first, as mb_substr() reads a byte that's no
// character as one and writes it as "?".
func cut(text string, n int) string {
	text = scrubbed(text)
	if utf8.RuneCountInString(text) <= n {
		return text
	}

	return string([]rune(text)[:n])
}

// nullable is text, or nil for none.
func nullable(text string) *string {
	if text == "" {
		return nil
	}

	return &text
}

// distrustDevices stops trusting the account's devices but except (a
// device ID, or nil for none), and stops any of its browsers counting as
// known for the rate limits until each signs in again, as the PHP
// package's Sessions::distrustDevices().
//
// With devices off the trust is still ended, in case it was given while
// they were on and they're turned on again: a browser trusted before would
// otherwise skip the second factor after. That update runs in a savepoint
// of its own and its failure is ignored, so a security change doesn't fail
// on it, nor leave the caller's transaction unusable.
//
// The trust ends even when the mark can't be written, where the PHP
// package throws before reaching the update: the browsers would still
// count as known, but none of them is trusted past the second factor. The
// mark's failure is returned with the update's.
func (k *Keyring[U]) distrustDevices(ctx context.Context, owner account, except *string) error {
	// Before the update, as the PHP package does it outside its
	// transaction: a database cache store on the same connection would
	// otherwise be rolled back with it.
	marked := cache.Put(ctx, markKey("known-since", owner.key()), unixNow(ctx), marksLast)

	distrust := func(ctx context.Context) error {
		query := db.Table("keyring_devices").
			Where("authenticatable_type", "=", owner.kind).
			Where("authenticatable_id", "=", owner.id).
			WhereNotNull("trusted_until")
		if except != nil {
			query = query.Where("id", "!=", *except)
		}
		_, err := query.Update(ctx, db.Values{"trusted_until": nil, "updated_at": storedNow(ctx)})

		return err
	}

	if k.config.Features.Devices {
		return errors.Join(marked, distrust(ctx))
	}
	_ = db.Transaction(ctx, distrust)

	return marked
}
