package hooks

import (
	"strconv"

	"go.laravel.com/db"
	"go.laravel.com/web"
)

// sessionRow is a keyring_sessions row, with the notes the sweep reads.
type sessionRow struct {
	RevokedAt        *int64  `db:"revoked_at"`
	EndReason        *string `db:"end_reason"`
	AnnouncedAt      *int64  `db:"announced_at"`
	AnnounceAttempts int64   `db:"announce_attempts"`
}

// SessionRecord is one of the user's records, as contract/src/hooks.ts's
// SessionRecord reads it, in the PHP app's order.
type SessionRecord struct {
	Ended            bool    `json:"ended"`
	EndReason        *string `json:"end_reason"`
	Announced        bool    `json:"announced"`
	AnnounceAttempts int64   `json:"announce_attempts"`
}

// SessionRecords answers POST /_keyring-test/session-records: the user's
// records in keyring_sessions that weren't replaced, oldest first, with
// the notes the sweep reads: why each ended, and whether its end was
// announced, as the PHP app's hook answers them. A read, so a 200.
func SessionRecords(r *web.Request) *web.Response {
	input, err := r.Validate[Named]()
	if err != nil {
		return web.Fail(err)
	}

	user, res := owner(r, *input.Email)
	if res != nil {
		return res
	}

	rows, err := db.Select[sessionRow](r, `select revoked_at, end_reason, announced_at, announce_attempts
		from keyring_sessions where user_id = ? and replaced_by is null order by authenticated_at, id`,
		strconv.FormatInt(user.ID, 10))
	if err != nil {
		return web.Fail(err)
	}

	records := make([]SessionRecord, 0, len(rows))
	for _, row := range rows {
		records = append(records, SessionRecord{
			Ended:            row.RevokedAt != nil,
			EndReason:        row.EndReason,
			Announced:        row.AnnouncedAt != nil,
			AnnounceAttempts: row.AnnounceAttempts,
		})
	}

	return web.JSON(struct {
		Records []SessionRecord `json:"records"`
	}{records})
}
