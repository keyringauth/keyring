package keyring

import (
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// listSessions answers GET /user/sessions with the user's sessions, as the
// PHP package's SessionController::index() lists them: most recently
// active first, each under its handle, the one asking marked current. A
// record's own ID never leaves the server.
func (k *Keyring[U]) listSessions(r *web.Request) *web.Response {
	user := auth.User[U](r)
	current := recordOf(r)

	records, err := activeSessions(r, accountOf(k.config, user), unixNow(r), idleOf(k.config))
	if err != nil {
		return web.Fail(err)
	}

	sessions := make([]listedSession, 0, len(records))
	for _, record := range records {
		handles, err := sessionHandles(r, record.origin())
		if err != nil {
			return web.Fail(err)
		}

		// Someone else signed in as the user, with impersonation (step 13
		// of the port): what the record holds is theirs, not the user's.
		listed := listedSession{
			ID:           handles[0],
			Remembered:   record.Remembered,
			SignedInAt:   iso8601(record.AuthenticatedAt),
			LastActiveAt: iso8601(record.LastActivityAt),
			ExpiresAt:    iso8601(record.ExpiresAt),
			Current:      record.ID == current,
			Impersonated: record.ImpersonatorID != nil,
		}
		if !listed.Impersonated {
			if record.UserAgent != nil {
				listed.Name = nullable(k.describeDevice(r, *record.UserAgent))
			}
			listed.IP, listed.Device = record.IP, record.DeviceID
		}
		sessions = append(sessions, listed)
	}

	return web.JSON(map[string]any{"sessions": sessions})
}

// listedSession is a session as GET /user/sessions lists it, in the PHP
// package's order.
type listedSession struct {
	ID           string  `json:"id"`
	Name         *string `json:"name"`
	IP           *string `json:"ip"`
	Device       *string `json:"device"`
	Remembered   bool    `json:"remembered"`
	SignedInAt   string  `json:"signedInAt"`
	LastActiveAt string  `json:"lastActiveAt"`
	ExpiresAt    string  `json:"expiresAt"`
	Current      bool    `json:"current"`
	Impersonated bool    `json:"impersonated"`
	// Impersonator is who is signed in as the user, which comes with
	// impersonation.
	Impersonator any `json:"impersonator"`
}

// iso8601 is a Unix time as the PHP package's toIso8601String() writes it,
// such as 2026-01-02T03:04:05+00:00.
func iso8601(unix int64) string {
	return time.Unix(unix, 0).UTC().Format("2006-01-02T15:04:05-07:00")
}

// changeRoutes adds the routes that change how someone signs in, which
// Routes places behind Config.ChangesMiddleware. Ending sessions (DELETE
// /user/sessions and /user/sessions/{session}) comes with the rest of
// step 4 of the port.
func (k *Keyring[U]) changeRoutes(_ *routing.Router) {}
