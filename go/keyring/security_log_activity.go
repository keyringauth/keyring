package keyring

import (
	"context"
	"unicode/utf8"

	"go.laravel.com/db"
)

// The security log's activity feed, as the PHP package's Keyring::activity()
// and Keyring::unlistedActivityTypes().

// defaultActivityLimit is how many entries [Keyring.Activity] returns when
// asked for zero or fewer, matching the PHP package's default of 25.
const defaultActivityLimit = 25

// foldedSecurityLogTypes holds every entry type Keyring writes, folded as
// the loosest database collation would compare it, built once at startup so
// changing SecurityLogTypes later can't let one be unlisted.
var foldedSecurityLogTypes = func() map[string]struct{} {
	folded := make(map[string]struct{}, len(SecurityLogTypes))
	for _, entryType := range SecurityLogTypes {
		folded[fold(entryType)] = struct{}{}
	}

	return folded
}()

// Activity returns the user's recent security activity, newest first, for a
// settings page, as the PHP package's Keyring::activity(). It returns at
// most limit entries (25 when limit is zero or less), leaving out
// [Keyring.UnlistedActivityTypes]: entries about the user that aren't
// something they did.
func (k *Keyring[U]) Activity(ctx context.Context, user *U, limit int) ([]SecurityEvent, error) {
	if limit <= 0 {
		limit = defaultActivityLimit
	}

	owner := accountOf(k.config, user)
	query := db.Table("keyring_events").
		Select("id", "authenticatable_type", "authenticatable_id", "type", "severity", "factor", "device_id", "ip",
			"user_agent", "request_id", "meta", "seen_at", "created_at").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id)
	if unlisted := k.UnlistedActivityTypes(); len(unlisted) > 0 {
		query = query.WhereNotIn("type", unlisted)
	}

	events, err := query.OrderByDesc("created_at").OrderByDesc("id").Limit(limit).Get[SecurityEvent](ctx)
	if err != nil {
		return nil, err
	}
	if events == nil {
		events = []SecurityEvent{}
	}

	return events, nil
}

// UnlistedActivityTypes are the entry types [Keyring.Activity] leaves out,
// from SecurityLog.Unlisted, for an activity query of your own too, as the
// PHP package's Keyring::unlistedActivityTypes().
//
// Keyring's own types are passed over, in any spelling a database collation
// would take for them, and anything outside ASCII is passed over too, since a
// database collation such as MySQL's utf8mb4_0900_ai_ci can ignore or fold
// non-ASCII characters into one of Keyring's own: a package may add its types
// where the application doesn't see them, and one of Keyring's there would
// take the user's real sign ins or sign outs off their page. When
// Impersonation.ShowInActivity is false, impersonation_started and
// impersonation_ended are included: the one way to leave out any of Keyring's,
// and the application's alone to take.
func (k *Keyring[U]) UnlistedActivityTypes() []string {
	unlisted := make([]string, 0, len(k.config.SecurityLog.Unlisted)+2)
	for _, entryType := range k.config.SecurityLog.Unlisted {
		if !isASCII(entryType) {
			continue
		}
		if _, isKeyring := foldedSecurityLogTypes[fold(entryType)]; !isKeyring {
			unlisted = append(unlisted, entryType)
		}
	}
	if k.config.Impersonation.ShowInActivity != nil && !*k.config.Impersonation.ShowInActivity {
		unlisted = append(unlisted, "impersonation_started", "impersonation_ended")
	}

	return unlisted
}

// isASCII reports whether s contains only ASCII bytes.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}

	return true
}
