package keyring

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// Where the user is signed in by device, and signing devices out, as the
// PHP package's DeviceController, with Features.Devices on: the devices
// list, signing one device out, and signing out every other session.

// Device is one of an account's devices, as an event and a policy name
// it: its ID, its browser's name for people (nil for one Keyring couldn't
// name), where it was, as the PHP package keeps it in
// keyring_devices.location (nil for nowhere known), and until when the
// user trusts it (nil for not at all).
type Device struct {
	ID           string
	Name         *string
	Location     map[string]any
	TrustedUntil *time.Time
}

// Description is the device as people read it, such as "Firefox on
// Windows near Manchester", as the PHP package's Device::description():
// its name, or "Unknown device", and "near" its city, region or country,
// whichever the location has first.
func (d Device) Description() string {
	name := "Unknown device"
	if d.Name != nil {
		name = *d.Name
	}

	if place := placeOf(d.Location); place != "" {
		name += " near " + place
	}

	return strings.Trim(name, " \t\n\r\x00\x0B")
}

// placeOf is the place a location names, as the PHP package's
// $location['city'] ?? $location['region'] ?? $location['country'] finds
// it: the first of them that's there and not null, or "" when that one is
// empty, "0" or anything but text or a number, which PHP leaves out.
func placeOf(location map[string]any) string {
	for _, key := range []string{"city", "region", "country"} {
		value, ok := location[key]
		if !ok || value == nil {
			continue
		}

		place := ""
		switch value := value.(type) {
		case string:
			place = value
		case float64:
			place = strconv.FormatFloat(value, 'f', -1, 64)
		}
		if place == "0" {
			return ""
		}

		return place
	}

	return ""
}

// storedDevice is a keyring_devices row as the devices list and its routes
// read it.
type storedDevice struct {
	ID           string     `db:"id"`
	Name         *string    `db:"name"`
	IP           *string    `db:"ip"`
	Location     *string    `db:"location"`
	LastSeenAt   *time.Time `db:"last_seen_at"`
	TrustedUntil *time.Time `db:"trusted_until"`
	RevokedAt    *time.Time `db:"revoked_at"`
}

// storedDeviceColumns are the columns storedDevice reads.
var storedDeviceColumns = []string{"id", "name", "ip", "location", "last_seen_at", "trusted_until", "revoked_at"}

// location is the device's location as JSON, or nil for none, or for
// something stored there that isn't JSON.
func (d storedDevice) location() json.RawMessage {
	if d.Location == nil || !json.Valid([]byte(*d.Location)) || strings.TrimSpace(*d.Location) == "null" {
		return nil
	}

	return json.RawMessage(*d.Location)
}

// event is the device as an event names it.
func (d storedDevice) event() Device {
	device := Device{ID: d.ID, Name: d.Name, TrustedUntil: d.TrustedUntil}
	if raw := d.location(); raw != nil {
		var location map[string]any
		if json.Unmarshal(raw, &location) == nil {
			device.Location = location
		}
	}

	return device
}

// trusted reports whether the device is trusted at now, as the PHP
// package's Device::isTrusted(): not signed out, and trusted until a time
// still to come.
func (d storedDevice) trusted(now time.Time) bool {
	return d.RevokedAt == nil && d.TrustedUntil != nil && d.TrustedUntil.After(now)
}

// ownedDevice returns the owner's device with this ID, if it hasn't been
// signed out, or nil.
func ownedDevice(ctx context.Context, owner account, id string) (*storedDevice, error) {
	device, err := db.Table("keyring_devices").
		Select(storedDeviceColumns...).
		Where("id", "=", id).
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		WhereNull("revoked_at").
		First[storedDevice](ctx)
	if _, missing := errors.AsType[*db.NotFoundError](err); missing {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &device, nil
}

// listedDevice is a device as GET /user/devices lists it, in the PHP
// package's order.
type listedDevice struct {
	ID           string          `json:"id"`
	Name         *string         `json:"name"`
	Description  string          `json:"description"`
	IP           *string         `json:"ip"`
	Location     json.RawMessage `json:"location"`
	LastActiveAt *string         `json:"lastActiveAt"`
	Trusted      bool            `json:"trusted"`
	Current      bool            `json:"current"`
	Sessions     int             `json:"sessions"`
}

// listDevices answers GET /user/devices with the user's devices that
// haven't been signed out, most recently seen first, as the PHP package's
// DeviceManager::list(): each with whether it's this browser's and how
// many of the user's active sessions are on it.
func (k *Keyring[U]) listDevices(r *web.Request) *web.Response {
	owner := accountOf(k.config, auth.User[U](r))

	current, err := findDevice(r, k.deviceToken(r), owner, 0)
	if err != nil {
		return web.Fail(err)
	}
	records, err := activeSessions(r, owner, unixNow(r), idleOf(k.config))
	if err != nil {
		return web.Fail(err)
	}
	sessions := map[string]int{}
	for _, record := range records {
		if record.DeviceID != nil {
			sessions[*record.DeviceID]++
		}
	}

	rows, err := db.Table("keyring_devices").
		Select(storedDeviceColumns...).
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		WhereNull("revoked_at").
		OrderByDesc("last_seen_at").
		Get[storedDevice](r)
	if err != nil {
		return web.Fail(err)
	}

	now := date.Now(r)
	devices := make([]listedDevice, 0, len(rows))
	for _, row := range rows {
		listed := listedDevice{
			ID:          row.ID,
			Name:        row.Name,
			Description: row.event().Description(),
			IP:          row.IP,
			Location:    row.location(),
			Trusted:     row.trusted(now),
			Current:     current != nil && current.ID == row.ID,
			Sessions:    sessions[row.ID],
		}
		if row.LastSeenAt != nil {
			seen := iso8601(row.LastSeenAt.Unix())
			listed.LastActiveAt = &seen
		}
		devices = append(devices, listed)
	}

	return web.JSON(map[string]any{"devices": devices})
}

// signOutDevice answers DELETE /user/devices/{device}: it signs one of the
// user's devices out, as the PHP package's DeviceController::destroy().
// Its sessions end, it stops being trusted, and the user's remember token
// changes (revokeDevice). Signing out this browser's device signs this
// session out too, and the answer sends it to log in, as does signing out
// a device this session was on before "remember me" moved it to
// this browser, which ends it as well. Someone else's
// device, one already signed out and one that never existed are all the
// 404 a missing one gets, and the attempt goes on record (AccessRefused).
func (k *Keyring[U]) signOutDevice(r *web.Request) *web.Response {
	user := auth.User[U](r)
	owner := accountOf(k.config, user)
	id := r.PathValue("device")

	device, err := ownedDevice(r, owner, id)
	if err != nil {
		return web.Fail(err)
	}
	if device == nil {
		if err := event.Dispatch(r, AccessRefused[U]{User: user, Resource: "device", ID: id}); err != nil {
			return web.Fail(err)
		}

		return web.Abort(http.StatusNotFound)
	}

	// Looked for before the device is signed out, which would leave this
	// browser's token finding nothing.
	current, err := findDevice(r, k.deviceToken(r), owner, 0)
	if err != nil {
		return web.Fail(err)
	}

	if err := k.revokeDevice(r, user, owner, *device, false); err != nil {
		return web.Fail(err)
	}

	// This session ended too when it was on the device before "remember
	// me" moved it to this browser. Not while impersonating, though the
	// route refuses that: signing out would empty the session holding the
	// impersonator's parked one, where the session middleware sends them
	// back instead.
	ended := current != nil && current.ID == device.ID
	if id := recordOf(r); !ended && id != "" && !k.Impersonating(r) {
		latest, err := latestRecord(r, id)
		if err != nil {
			return web.Fail(err)
		}
		ended = latest != nil && latest.RevokedAt != nil && latest.ReplacedBy == nil
	}

	if ended {
		// This session's record ended with the device's, so signing out
		// ends nothing more: it empties the session for the guest that's
		// left.
		if err := k.signOut(r, reasonDeviceRevoked); err != nil {
			return web.Fail(err)
		}

		return statusAnswerTo(r, "device-revoked", k.loginURL(r))
	}

	k.renewRecaller(r, user)

	return statusAnswer(r, "device-revoked")
}

// revokeDevice signs the device out everywhere and stops trusting it, as
// the PHP package's DeviceManager::revoke(): its sessions end, with any
// that signed in on it and "remember me" has moved off it since, for
// device_reported when the user said it wasn't them and device_revoked
// otherwise, the user gets a new remember token, so no "remember me"
// cookie brings a session on it back, and DeviceRevoked says so.
//
// The remember token changes even when ending the sessions fails part way,
// and that failure is the one returned, with the token's reported. user is
// the device's owner, when they can still be loaded: without one, the
// device's sessions still end, as the Rust crate's audit has it, and
// there's no token to change or anyone to tell.
func (k *Keyring[U]) revokeDevice(ctx context.Context, user *U, owner account, device storedDevice, reported bool) error {
	now := storedNow(ctx)
	if _, err := db.Table("keyring_devices").Where("id", "=", device.ID).Update(ctx, db.Values{
		"revoked_at": now, "trusted_until": nil, "updated_at": now,
	}); err != nil {
		return err
	}

	reason := reasonDeviceRevoked
	if reported {
		reason = reasonDeviceReported
	}
	_, ended := endOnDevices(ctx, owner, []string{device.ID}, reason, unixNow(ctx), true)
	if user == nil {
		return ended
	}

	cycled := k.cycleRememberToken(ctx, user)
	if ended != nil {
		if cycled != nil {
			laravel.Report(ctx, cycled)
		}

		return ended
	}
	if cycled != nil {
		return cycled
	}

	return event.Dispatch(ctx, DeviceRevoked[U]{User: user, Device: device.event(), Reported: reported})
}

// The signed "this wasn't me" link a new device's email carries, as the
// PHP package's DeviceController::page() and report(). Its GET changes
// nothing, so a mail scanner that opens it signs nobody out: the page's
// button posts the link's expires and signature back in the body, to the
// same path without them, so the request that acts doesn't put the
// signature in a URL, and access logs, a second time.

// validSignature is the PHP package's "keyring.signed:relative" on the
// page the link opens: the link's signature, relative to the site, checked
// in constant time against every application key. One turned away is put
// on record (LinkRefused) and answered with Laravel's 403 "Invalid
// signature.".
type validSignature[U any] struct{}

func (validSignature[U]) Handle(r *web.Request, next web.Next) *web.Response {
	reason, err := linkRefusal(r, r.URL)
	if err != nil {
		return web.Fail(err)
	}
	if reason != "" {
		return linkRefused[U](r, reason)
	}

	return next(r)
}

// validPostedSignature is the PHP package's ValidatePostedSignature on the
// page's button: the expires and signature the body sent, never the URL's,
// checked as validSignature checks the link, over the same path. A
// signature left in the URL is refused.
type validPostedSignature[U any] struct{}

func (validPostedSignature[U]) Handle(r *web.Request, next web.Next) *web.Response {
	// A body that can't be read sent nothing, and is refused for its
	// signature like any other.
	input, _ := r.Bind[map[string]any]()
	reason, err := postedLinkRefusal(r, r.URL, stringField(input, "expires"), stringField(input, "signature"))
	if err != nil {
		return web.Fail(err)
	}
	if reason != "" {
		return linkRefused[U](r, reason)
	}

	return next(r)
}

// linkRefused puts a refused link on record, by its route's name, and
// answers Laravel's 403 for an invalid signature. Whoever is signed in
// isn't named: a signed link says nothing of whose it was, as in the PHP
// package.
func linkRefused[U any](r *web.Request, reason string) *web.Response {
	if err := event.Dispatch(r, LinkRefused[U]{Link: r.Route().Name, Reason: reason}); err != nil {
		return web.Fail(err)
	}

	return web.Fail(&web.Error{Status: http.StatusForbidden, Message: "Invalid signature."})
}

// reportedDevice is a keyring_devices row with its owner, as the report
// link finds it.
type reportedDevice struct {
	storedDevice
	AuthenticatableType string `db:"authenticatable_type"`
	AuthenticatableID   int64  `db:"authenticatable_id"`
}

// deviceByID returns the device with this ID, whoever's it is and whether
// or not it was signed out, or nil.
func deviceByID(ctx context.Context, id string) (*reportedDevice, error) {
	device, err := db.Table("keyring_devices").
		Select(append(slices.Clone(storedDeviceColumns), "authenticatable_type", "authenticatable_id")...).
		Where("id", "=", id).
		First[reportedDevice](ctx)
	if _, missing := errors.AsType[*db.NotFoundError](err); missing {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &device, nil
}

// showDeviceReport answers GET /devices/{device}/report, the page the
// signed link opens, for whoever opens it: the device as people read it,
// and the path, expires and signature its button posts. It changes
// nothing. A device that isn't there is a 404.
func (k *Keyring[U]) showDeviceReport(r *web.Request) *web.Response {
	device, err := deviceByID(r, r.PathValue("device"))
	if err != nil {
		return web.Fail(err)
	}
	if device == nil {
		return web.Abort(http.StatusNotFound)
	}

	return k.render(r, "device-report", map[string]any{
		"device":    device.event().Description(),
		"url":       r.URL.EscapedPath(),
		"expires":   r.URL.Query().Get("expires"),
		"signature": r.URL.Query().Get("signature"),
	})
}

// reportDevice answers POST /devices/{device}/report, the page's button:
// it signs the device out, for device_reported, without anyone signing in
// (revokeDevice: its sessions end, it stops being trusted, its owner's
// remember token changes, and DeviceRevoked says so, Reported), then
// sends whoever pressed it on to log in with the device-reported status.
// Pressing it again, once the device is signed out, ends any of its
// sessions still open (a press that failed part way), says DeviceRevoked
// then when it ended any, changes nothing more, and answers the same. This browser isn't signed out here: the link is
// about the device, not this browser, though a session of this browser's
// on that device ends with the rest of its sessions.
func (k *Keyring[U]) reportDevice(r *web.Request) *web.Response {
	device, err := deviceByID(r, r.PathValue("device"))
	if err != nil {
		return web.Fail(err)
	}
	if device == nil {
		return web.Abort(http.StatusNotFound)
	}

	owner := account{id: device.AuthenticatableID, kind: device.AuthenticatableType, sessionKind: k.config.SessionUserType}

	// Its owner, when they're still there to load and of Keyring's user
	// type. Without them the device's sessions still end, and there's no
	// remember token to change or anyone to tell.
	owned := func() (*U, error) {
		if device.AuthenticatableType != k.config.AuthenticatableType {
			return nil, nil
		}

		return k.users.Find(r, strconv.FormatInt(device.AuthenticatableID, 10))
	}

	if device.RevokedAt != nil {
		// Signed out already, its sessions end again: the device is marked
		// before they end, so a press whose ending failed part way is
		// retried by pressing again. When that ends any, the report the
		// failed press never got to is said now (DeviceRevoked, Reported);
		// the remember token it changed already. With none left open
		// nothing more is said.
		ended, err := endOnDevices(r, owner, []string{device.ID}, reasonDeviceReported, unixNow(r), true)
		if err != nil {
			return web.Fail(err)
		}
		if ended {
			user, err := owned()
			if err != nil {
				return web.Fail(err)
			}
			if user != nil {
				if err := event.Dispatch(r, DeviceRevoked[U]{User: user, Device: device.event(), Reported: true}); err != nil {
					return web.Fail(err)
				}
			}
		}
	} else {
		user, err := owned()
		if err != nil {
			return web.Fail(err)
		}
		if err := k.revokeDevice(r, user, owner, device.storedDevice, true); err != nil {
			return web.Fail(err)
		}
	}

	return statusAnswerTo(r, "device-reported", k.loginURL(r))
}
