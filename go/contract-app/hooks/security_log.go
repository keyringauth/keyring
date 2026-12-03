package hooks

import (
	"encoding/json"

	"go.laravel.com/db"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/keyringphp/keyring/go/keyring"

	"app/models"
)

// Named is the body of a hook that reads something of a user's: the user,
// by their address.
type Named struct {
	Email *string `json:"email"`
}

// Rules checks the fields a test sends.
func (f *Named) Rules() validation.Rules {
	return validation.For(f, rule.Field(&f.Email, rule.Required))
}

// loggedRow is a keyring_events row, with its times as the table stores
// them.
type loggedRow struct {
	Type      string  `db:"type"`
	Severity  string  `db:"severity"`
	Factor    *string `db:"factor"`
	DeviceID  *string `db:"device_id"`
	IP        *string `db:"ip"`
	UserAgent *string `db:"user_agent"`
	RequestID *string `db:"request_id"`
	Meta      *string `db:"meta"`
	SeenAt    *string `db:"seen_at"`
	CreatedAt string  `db:"created_at"`
}

// LoggedEvent is one row of the security log, as contract/src/hooks.ts's
// LoggedEvent reads it, in the PHP app's order.
type LoggedEvent struct {
	Type      string          `json:"type"`
	Severity  string          `json:"severity"`
	Factor    *string         `json:"factor"`
	DeviceID  *string         `json:"device_id"`
	IP        *string         `json:"ip"`
	UserAgent *string         `json:"user_agent"`
	RequestID *string         `json:"request_id"`
	Meta      json.RawMessage `json:"meta"`
	SeenAt    *string         `json:"seen_at"`
	CreatedAt string          `json:"created_at"`
}

// SecurityLog answers POST /_keyring-test/security-log: the user's rows in
// keyring_events, oldest first, as the table holds them, the times as
// they're stored, so a test sees the format the other implementation
// reads. A read, so a 200.
func SecurityLog(r *web.Request) *web.Response {
	input, err := r.Validate[Named]()
	if err != nil {
		return web.Fail(err)
	}

	user, res := owner(r, *input.Email)
	if res != nil {
		return res
	}

	rows, err := db.Select[loggedRow](r, `select type, severity, factor, device_id, ip, user_agent, request_id, meta,
			cast(seen_at as text) as seen_at, cast(created_at as text) as created_at
		from keyring_events where authenticatable_type = ? and authenticatable_id = ? order by id`,
		keyring.From[models.User](r).Config().AuthenticatableType, user.ID)
	if err != nil {
		return web.Fail(err)
	}

	events := make([]LoggedEvent, 0, len(rows))
	for _, row := range rows {
		// The JSON as it's stored, which the PHP hook decodes and encodes
		// again, or null.
		meta := json.RawMessage("null")
		if row.Meta != nil && json.Valid([]byte(*row.Meta)) {
			meta = json.RawMessage(*row.Meta)
		}

		events = append(events, LoggedEvent{
			Type: row.Type, Severity: row.Severity, Factor: row.Factor, DeviceID: row.DeviceID, IP: row.IP,
			UserAgent: row.UserAgent, RequestID: row.RequestID, Meta: meta, SeenAt: row.SeenAt, CreatedAt: row.CreatedAt,
		})
	}

	return web.JSON(struct {
		Events []LoggedEvent `json:"events"`
	}{events})
}
