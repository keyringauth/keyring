package keyring

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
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

// Device is one of an account's devices, as an event names it: its ID, its
// browser's name for people (nil for one Keyring couldn't name) and where
// it was, as the PHP package keeps it in keyring_devices.location (nil
// for nowhere known).
type Device struct {
	ID       string
	Name     *string
	Location map[string]any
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
	device := Device{ID: d.ID, Name: d.Name}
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
// session out too, and the answer sends it to log in. Someone else's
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

	if current != nil && current.ID == device.ID {
		// This session's record ended with the device's, so signing out
		// ends nothing more: it empties the session for the guest that's
		// left.
		if err := k.signOut(r, reasonDeviceRevoked); err != nil {
			return web.Fail(err)
		}

		return statusRedirect(r, "device-revoked", "login", k.loginURL(r))
	}

	return statusAnswer(r, "device-revoked")
}

// revokeDevice signs the device out everywhere and stops trusting it, as
// the PHP package's DeviceManager::revoke(): its sessions end, for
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
	ended := endOnDevices(ctx, owner, []string{device.ID}, reason, unixNow(ctx))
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

// statusRedirect answers an action that's done with its status, sending
// the browser on to one of Keyring's pages, as the PHP package's
// StatusResponse with a redirect: the status, its message, the page's name
// and its URL for JSON, or a redirect there with the status flashed.
func statusRedirect(r *web.Request, status, page, redirect string) *web.Response {
	if wantsJSON(r) {
		return web.JSON(struct {
			Status   string `json:"status"`
			Message  string `json:"message"`
			Page     string `json:"page"`
			Redirect string `json:"redirect"`
		}{status, statusMessages[status], page, redirect})
	}

	return web.Redirect(redirect).With("status", status)
}
