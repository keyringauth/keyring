package keyring

import (
	"context"
	"errors"
	"fmt"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
)

// The security log's read side that a sign in needs: the "was this you?"
// alerts, as the PHP package's SecurityLog::pullAlerts().

// Alert is a "was this you?" alert, as a sign in answers it under alerts
// and flashes it to the session as keyring.alerts, in the PHP package's
// shape and key order.
type Alert struct {
	// Type is the entry's type, one of SecurityLog.Alerts.
	Type string `json:"type"`
	// Factor is the factor the entry is about, or nil for none.
	Factor *string `json:"factor"`
	// At is when it was logged, in RFC 3339 with the offset written out
	// (+00:00), as PHP's toIso8601String() writes it.
	At string `json:"at"`
	// IP is the address it came from, as Keyring keeps it, or nil.
	IP *string `json:"ip"`
}

// alertOf is the alert an entry is shown as.
func alertOf(event SecurityEvent) Alert {
	return Alert{
		Type:   event.Type,
		Factor: event.Factor,
		At:     event.CreatedAt.UTC().Format("2006-01-02T15:04:05-07:00"),
		IP:     event.IP,
	}
}

// PullAlerts returns the user's unseen entries worth asking "was this you?"
// about (SecurityLog.Alerts), newest first, and marks them seen, as the PHP
// package's SecurityLog::pullAlerts(). With since, only those logged after
// it: the rest stay unseen for whoever may see them. A failure is reported,
// and finds nothing.
//
// Each entry is marked seen only if it still wasn't, and only those this
// call marked are returned, so two sign ins at once never both show the
// same alert. (The PHP package marks what it read, and both would.)
func (k *Keyring[U]) PullAlerts(ctx context.Context, user *U, since *time.Time) (alerts []SecurityEvent) {
	// Nothing about reading the log stops the sign in it's read for.
	defer func() {
		if recovered := recover(); recovered != nil {
			laravel.Report(ctx, fmt.Errorf("%w: %v", errAlertsUnread, recovered))
			alerts = nil
		}
	}()

	alerts, err := k.pullAlerts(ctx, accountOf(k.config, user), since)
	if err != nil {
		laravel.Report(ctx, fmt.Errorf("%w: %w", errAlertsUnread, err))

		return nil
	}

	return alerts
}

// errAlertsUnread is reported when the alerts couldn't be read or marked.
var errAlertsUnread = errors.New("keyring: the security log's alerts couldn't be read")

// alertsRead runs between reading the alerts and marking them, for a test
// to mark them meanwhile, as a sign in alongside would.
var alertsRead = func(context.Context) {}

// pullAlerts reads and marks the account's alerts in a transaction of its
// own, a savepoint inside the caller's, as the PHP package's safely() has
// it: a failed query doesn't abort the caller's transaction on PostgreSQL,
// and one that fails partway marks nothing.
func (k *Keyring[U]) pullAlerts(ctx context.Context, owner account, since *time.Time) ([]SecurityEvent, error) {
	types := k.config.SecurityLog.Alerts
	if len(types) == 0 {
		return nil, nil
	}

	return db.TransactionValue(ctx, func(ctx context.Context) ([]SecurityEvent, error) {
		query := db.Table("keyring_events").
			Select("id", "authenticatable_type", "authenticatable_id", "type", "severity", "factor", "device_id", "ip",
				"user_agent", "request_id", "meta", "seen_at", "created_at").
			Where("authenticatable_type", "=", owner.kind).
			Where("authenticatable_id", "=", owner.id).
			WhereIn("type", types).
			WhereNull("seen_at")
		if since != nil {
			query = query.Where("created_at", ">", since.UTC().Truncate(time.Second))
		}

		// Newest first, as the PHP package's latest('created_at'). Entries
		// logged within the same second go by their IDs, which are ULIDs,
		// so they're newest first too, where PHP leaves them in whatever
		// order the database gives.
		found, err := query.OrderByDesc("created_at").OrderByDesc("id").Get[SecurityEvent](ctx)
		if err != nil || len(found) == 0 {
			return nil, err
		}
		alertsRead(ctx)

		// Whole seconds, as PHP's now() is written to a timestamp column.
		now := storedNow(ctx)
		alerts := make([]SecurityEvent, 0, len(found))
		for _, event := range found {
			// Marked only if no one else marked it since it was read: a sign
			// in alongside this one shows it, or this one does, never both.
			marked, err := db.Exec(ctx, "update keyring_events set seen_at = ? where id = ? and seen_at is null", now, event.ID)
			if err != nil {
				return nil, err
			}
			rows, err := marked.RowsAffected()
			if err != nil {
				return nil, err
			}
			if rows == 1 {
				event.SeenAt = &now
				alerts = append(alerts, event)
			}
		}

		return alerts, nil
	})
}

// signInAlerts are the "was this you?" alerts a sign in on the device
// answers, as the PHP package's SignIn::complete() asks for them. A browser
// the account hasn't used before could be whoever caused them, so they
// wait for one it has, and then only those logged after the account first
// used it: a browser first seen since could be whoever caused those, on its
// second visit. Without devices, every unseen alert is shown.
func (k *Keyring[U]) signInAlerts(ctx context.Context, user *U, device *signedInDevice) []Alert {
	alerts := []Alert{}
	if device != nil && device.isNew {
		return alerts
	}

	var since *time.Time
	if device != nil {
		since = device.createdAt
	}
	for _, event := range k.PullAlerts(ctx, user, since) {
		alerts = append(alerts, alertOf(event))
	}

	return alerts
}
