package keyring

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/log"
	"go.laravel.com/str"
	"go.laravel.com/web"
)

// The security log: what happens to each account, as rows in
// keyring_events, written as the PHP package's SecurityLog writes them, so
// a log either side wrote reads the same on the other. Keyring writes it
// from its own events (security_log_listeners.go). An application writes
// entries of its own with [Keyring.Record].
//
// The log never holds passwords, codes, tokens, signatures or session IDs,
// and it never stops a sign in: an entry the table won't take is reported
// and written to the application's log instead.

// SecurityLogTypes are the entry types Keyring writes, in the order the PHP
// package's docs list them. An application's or a package's own types are
// any others.
var SecurityLogTypes = []string{
	"signed_in", "confirmed", "factor_failed", "second_factor_failed", "locked_out", "rate_limited",
	"account_locked", "signed_out", "authenticator_added", "authenticator_removed", "recovery_codes_generated",
	"recovery_code_used", "new_device", "device_revoked", "device_reported", "sessions_revoked", "session_ended",
	"session_resumed", "remember_me_reused", "session_contested", "email_change_requested", "email_changed", "email_change_reverted",
	"password_changed", "password_reset", "password_removed", "password_outcome_unknown", "protection_bypassed", "clone_suspected", "risk_step_up",
	"risk_reauthenticate", "risk_notified", "risk_password_change", "risk_denied", "risk_locked",
	"risk_revoked_sessions", "access_refused", "enrollment_refused", "authenticator_removal_refused", "password_removal_refused",
	"link_refused", "verification_refused", "refusals_limited", "impersonation_started", "impersonation_ended",
	"impersonation_refused", "provider_unlinked",
}

// Severity is how much attention an entry wants, as the PHP package's
// Severity. The values are PSR-3 log levels, as the severity column keeps
// them.
type Severity string

const (
	// SeverityInfo is someone doing what they were allowed to: signing in,
	// signing out.
	SeverityInfo Severity = "info"
	// SeverityNotice is worth a look when it wasn't expected: a new
	// device, a changed password.
	SeverityNotice Severity = "notice"
	// SeverityWarning is something refused, or what looks like someone
	// else at work.
	SeverityWarning Severity = "warning"
	// SeverityCritical is a sign-in method or a safeguard that can no
	// longer be relied on.
	SeverityCritical Severity = "critical"
)

// known reports whether s is one of the four severities, the values the
// PHP package's Severity enum has.
func (s Severity) known() bool {
	switch s {
	case SeverityInfo, SeverityNotice, SeverityWarning, SeverityCritical:
		return true
	}

	return false
}

// SeverityOf is the severity of one of Keyring's entry types, as the PHP
// package's Severity::of() gives it. A type of the application's own is
// info.
func SeverityOf(entryType string) Severity {
	switch entryType {
	case "new_device", "authenticator_added", "authenticator_removed", "recovery_code_used", "email_changed",
		"password_changed", "password_reset", "password_removed", "password_outcome_unknown", "risk_step_up", "risk_reauthenticate", "risk_notified",
		"risk_password_change", "impersonation_started", "provider_unlinked":
		return SeverityNotice
	case "factor_failed", "second_factor_failed", "locked_out", "rate_limited", "account_locked", "device_reported",
		"remember_me_reused", "session_contested", "email_change_reverted", "protection_bypassed", "access_refused",
		"enrollment_refused", "authenticator_removal_refused", "password_removal_refused", "link_refused", "refusals_limited",
		"risk_denied", "risk_locked", "risk_revoked_sessions", "impersonation_refused":
		return SeverityWarning
	case "clone_suspected", "verification_refused":
		return SeverityCritical
	}

	return SeverityInfo
}

// Entry is a security log entry to write, about a user of type U.
type Entry[U any] struct {
	// Type is what happened, such as signed_in, or a type of the
	// application's own.
	Type string
	// User is whose account it's about, or nil for nobody: a name nobody
	// has, say.
	User *U
	// Factor is the factor it's about, by its key, or "" for none. It's
	// made valid UTF-8 and cut to the column's 64 characters, as PHP's
	// mb_substr() has it.
	Factor string
	// DeviceID is the device it's about, or "" for none.
	DeviceID string
	// Meta is its details, or nil for none.
	Meta Meta
	// Severity is how much attention it wants, or "" for SeverityOf its
	// type. Anything but one of the four Severity values is SeverityOf its
	// type too, as the PHP package's Severity enum can't hold it.
	Severity Severity
}

// SecurityEvent is one row of keyring_events, as the PHP package's
// SecurityEvent model has it.
type SecurityEvent struct {
	// ID is a lowercase ULID, so a later entry has a greater one.
	ID string `db:"id"`
	// AuthenticatableType and AuthenticatableID are whose account it's
	// about, or nil for nobody.
	AuthenticatableType *string  `db:"authenticatable_type"`
	AuthenticatableID   *int64   `db:"authenticatable_id"`
	Type                string   `db:"type"`
	Severity            Severity `db:"severity"`
	Factor              *string  `db:"factor"`
	DeviceID            *string  `db:"device_id"`
	IP                  *string  `db:"ip"`
	UserAgent           *string  `db:"user_agent"`
	// RequestID ties one request's entries together: the application's
	// own ID for the request (SecurityLog.ContextKey), or else the one
	// Keyring gave it, the same for every entry the request wrote, on any
	// route, as Keyring notes every request in the global middleware.
	// Outside a request each entry gets one of its own. Nil without a
	// ContextKey.
	RequestID *string `db:"request_id"`
	// Meta is the details as keyring_events keeps them: PHP's JSON, or nil
	// for none.
	Meta      *string    `db:"meta"`
	SeenAt    *time.Time `db:"seen_at"`
	CreatedAt time.Time  `db:"created_at"`
}

// Record logs an entry: in keyring_events with Features.SecurityLog on, and
// in the application's log with it off, so it's always recorded somewhere.
// An entry the table won't take is reported and goes to the application's
// log instead, and one whose details can't be kept as JSON is reported and
// written without them, as the PHP package's SecurityLog::record() has it.
// It returns the row the table kept, or nil.
func (k *Keyring[U]) Record(ctx context.Context, entry Entry[U]) (event *SecurityEvent) {
	// Nothing about writing the log stops what it's written about.
	defer func() {
		if recovered := recover(); recovered != nil {
			laravel.Report(ctx, fmt.Errorf("%w: %v", errLogPanicked, recovered))
			event = nil
		}
	}()

	prepared, err := k.prepare(ctx, entry)
	if err != nil {
		laravel.Report(ctx, err)
	}

	if k.config.Features.SecurityLog {
		err := prepared.insert(ctx)
		if err == nil {
			return prepared
		}
		laravel.Report(ctx, err)
	}

	writeToLog(ctx, prepared)

	return nil
}

// errLogPanicked is reported when writing the security log panicked.
var errLogPanicked = errors.New("keyring: writing the security log panicked")

// RecordOrFail logs an entry that mustn't go unlogged: a failed write is
// returned, so whatever was about to happen doesn't. A failed write inside
// the caller's transaction leaves it usable on PostgreSQL. With
// Features.SecurityLog off it's written to the application's log, and nil
// is returned.
func (k *Keyring[U]) RecordOrFail(ctx context.Context, entry Entry[U]) (*SecurityEvent, error) {
	prepared, err := k.prepare(ctx, entry)
	if err != nil {
		return nil, err
	}

	if !k.config.Features.SecurityLog {
		writeToLog(ctx, prepared)

		return nil, nil
	}

	if err := prepared.insert(ctx); err != nil {
		return nil, err
	}

	return prepared, nil
}

// RecordRefusal logs something that was refused, as the PHP package's
// SecurityLog::recordRefusal(). Whoever was refused can ask again as often
// as they like, and the log is kept for months, so only
// SecurityLog.Refusals entries of one type are written about one account,
// or from one IP address when the entry names nobody, every
// SecurityLog.RefusalsPer. The first one left out is a refusals_limited
// entry, so the log says where it stopped counting.
//
// With once, a refusal that repeats is written once every wait (at least a
// second), whatever it's counted against: a lock is logged when it starts,
// not each time it turns someone away. "" for once writes every one.
//
// The counts are kept in the cache, as the PHP package keeps them in its
// rate limiter's, against the request's own IP address. A count that can't
// be read or written is reported, and nothing is logged.
func (k *Keyring[U]) RecordRefusal(ctx context.Context, entry Entry[U], once string, wait time.Duration) (event *SecurityEvent) {
	defer func() {
		if recovered := recover(); recovered != nil {
			laravel.Report(ctx, fmt.Errorf("%w: %v", errLogPanicked, recovered))
			event = nil
		}
	}()

	event, err := k.refusal(ctx, entry, once, wait)
	if err != nil {
		laravel.Report(ctx, err)

		return nil
	}

	return event
}

func (k *Keyring[U]) refusal(ctx context.Context, entry Entry[U], once string, wait time.Duration) (*SecurityEvent, error) {
	about := entry.Type + "|"
	if entry.User != nil {
		owner := accountOf(k.config, entry.User)
		about += owner.kind + ":" + strconv.FormatInt(owner.id, 10)
	} else {
		about += "ip:" + k.visitorOf(ctx).realIP
	}

	if once != "" {
		// Taken in one step, so two requests refused at once don't both
		// write it.
		first, err := cache.Add(ctx, refusalKey(about+"|"+once), int64(1), max(wait, time.Second))
		if err != nil || !first {
			return nil, err
		}
	}

	limit := int64(k.config.SecurityLog.Refusals)
	if limit <= 0 {
		return k.Record(ctx, entry), nil
	}

	written, err := hit(ctx, refusalKey(about), k.config.SecurityLog.RefusalsPer)
	if err != nil {
		return nil, err
	}

	switch {
	case written <= limit:
		return k.Record(ctx, entry), nil
	case written == limit+1:
		return k.Record(ctx, Entry[U]{Type: "refusals_limited", User: entry.User, Meta: Meta{{"type", entry.Type}}}), nil
	}

	return nil, nil
}

// refusalKey is the cache key a refusal is counted under, as the PHP
// package keys it.
func refusalKey(about string) string {
	sum := sha1.Sum([]byte(about))

	return "keyring-log:" + hex.EncodeToString(sum[:])
}

// impersonatedKey is the context key of the request's impersonatedNote.
type impersonatedKey struct{}

// impersonatedNote is the account the request is impersonating, or was
// until the request ended it, as the PHP package's
// Impersonation::impersonates() reads the session and what the request
// noted.
//
// It also notes what Keyring did with the impersonation the request
// started with: ended it (settled), or announced its end without managing
// to end the impersonator's parked session (announced), as the PHP package
// notes them on the request's attributes, so an application's own sign out
// after doesn't end it again, or announce it twice.
type impersonatedNote struct {
	mu        sync.Mutex
	owner     *account
	settled   bool
	announced bool
	// left is whether another request ended the impersonation first, and
	// hands the browser the session it goes on with.
	left bool
}

// noteImpersonated notes that the request is the impersonator's, signed in
// as owner, for the security log's entries on owner's account.
func noteImpersonated(ctx context.Context, owner account) {
	if note, ok := ctx.Value(impersonatedKey{}).(*impersonatedNote); ok {
		note.mu.Lock()
		note.owner = &owner
		note.mu.Unlock()
	}
}

// noteImpersonationSettled notes that Keyring ended the impersonation the
// request started with, going back or signing out.
func noteImpersonationSettled(ctx context.Context) {
	if note, ok := ctx.Value(impersonatedKey{}).(*impersonatedNote); ok {
		note.mu.Lock()
		note.settled = true
		note.mu.Unlock()
	}
}

// noteImpersonationAnnounced notes that the end of the impersonation the
// request started with was announced, though what it parked couldn't be
// ended.
func noteImpersonationAnnounced(ctx context.Context) {
	if note, ok := ctx.Value(impersonatedKey{}).(*impersonatedNote); ok {
		note.mu.Lock()
		note.announced = true
		note.mu.Unlock()
	}
}

// noteImpersonationLeft notes that another request ended the
// impersonation first, and hands the browser the session it goes on with,
// as the PHP package's ReplacedSessions::LEFT: this request's session is
// neither saved nor sent back (shouldSave), and its signed-out answer
// doesn't clear the cache (signedOutHeaders).
func noteImpersonationLeft(ctx context.Context) {
	if note, ok := ctx.Value(impersonatedKey{}).(*impersonatedNote); ok {
		note.mu.Lock()
		note.left = true
		note.mu.Unlock()
	}
}

// impersonationLeft reports whether another request ended the
// impersonation first (noteImpersonationLeft).
func impersonationLeft(ctx context.Context) bool {
	note, ok := ctx.Value(impersonatedKey{}).(*impersonatedNote)
	if !ok {
		return false
	}
	note.mu.Lock()
	defer note.mu.Unlock()

	return note.left
}

// impersonationNoted reports what Keyring noted of the impersonation the
// request started with: whether it ended it, and whether it announced its
// end.
func impersonationNoted(ctx context.Context) (settled, announced bool) {
	note, ok := ctx.Value(impersonatedKey{}).(*impersonatedNote)
	if !ok {
		return false, false
	}
	note.mu.Lock()
	defer note.mu.Unlock()

	return note.settled, note.announced
}

// impersonatedIn reports whether the request ctx belongs to is
// impersonating owner.
func impersonatedIn(ctx context.Context, owner account) bool {
	note, ok := ctx.Value(impersonatedKey{}).(*impersonatedNote)
	if !ok {
		return false
	}
	note.mu.Lock()
	defer note.mu.Unlock()

	return note.owner != nil && note.owner.id == owner.id && note.owner.kind == owner.kind
}

// aboutImpersonated reports whether an entry on the user's account is
// written while someone is impersonating them, or is the start or end of
// that, as the PHP package's aboutImpersonated(): the request is then the
// impersonator's, so its address and browser are theirs, and are left
// off, as off the user's sessions list. The start and end say so with
// their role.
func (k *Keyring[U]) aboutImpersonated(ctx context.Context, entry Entry[U], owner account) bool {
	if entry.Type == "impersonation_started" || entry.Type == "impersonation_ended" {
		for _, field := range entry.Meta {
			if field.Key == "role" {
				return field.Value == "impersonated"
			}
		}

		return false
	}

	return k.config.Features.Impersonation && impersonatedIn(ctx, owner)
}

// prepare makes the row an entry is kept as, as the PHP package's
// SecurityLog::entry(). Details that can't be kept as JSON are left off,
// and returned as the error. Entries on an impersonated user's account
// leave off the address and browser, which are the impersonator's
// (aboutImpersonated).
func (k *Keyring[U]) prepare(ctx context.Context, entry Entry[U]) (*SecurityEvent, error) {
	visitor := k.visitorOf(ctx)
	severity := entry.Severity
	if !severity.known() {
		severity = SeverityOf(entry.Type)
	}

	event := &SecurityEvent{
		ID:        nextEventID(),
		Type:      entry.Type,
		Severity:  severity,
		Factor:    nullable(cut(entry.Factor, 64)),
		DeviceID:  nullable(entry.DeviceID),
		IP:        visitor.ip,
		UserAgent: visitor.userAgent,
		RequestID: k.requestID(ctx),
		CreatedAt: date.Now(ctx).UTC().Truncate(time.Second),
	}
	if entry.User != nil {
		owner := accountOf(k.config, entry.User)
		event.AuthenticatableType, event.AuthenticatableID = &owner.kind, &owner.id
		if k.aboutImpersonated(ctx, entry, owner) {
			event.IP, event.UserAgent = nil, nil
		}
	}

	var err error
	if len(entry.Meta) > 0 {
		var meta string
		if meta, err = phpJSON(entry.Meta); err == nil {
			event.Meta = &meta
		} else {
			err = fmt.Errorf("keyring: the %s entry's details can't be kept, so it's written without them: %w", entry.Type, err)
		}
	}

	return event, err
}

// insert keeps the row in keyring_events, in a transaction of its own: a
// savepoint inside the caller's, as the PHP package's keep() has it, so an
// insert that fails doesn't abort the caller's transaction on PostgreSQL.
func (e *SecurityEvent) insert(ctx context.Context) error {
	return db.Transaction(ctx, func(ctx context.Context) error {
		return db.Table("keyring_events").Insert(ctx, db.Values{
			"id":                   e.ID,
			"authenticatable_type": e.AuthenticatableType,
			"authenticatable_id":   e.AuthenticatableID,
			"type":                 e.Type,
			"severity":             string(e.Severity),
			"factor":               e.Factor,
			"device_id":            e.DeviceID,
			"ip":                   e.IP,
			"user_agent":           e.UserAgent,
			"request_id":           e.RequestID,
			"meta":                 e.Meta,
			"created_at":           e.CreatedAt,
		})
	})
}

// writeToLog writes the entry to the application's log, as the PHP package
// writes one to its log channel: "Keyring: " and its type, with what the
// table would hold as its context, and the time with its offset. The
// context is one group, keyring, so its keys (request_id, user, ip, ...)
// don't clash with the attributes the framework's handler or the
// application's log.With add to the line, as PHP's and the Rust crate's sit
// in a context of their own. slog has no level for notice or critical, so a
// notice is info and a critical an error, and the group says its own
// severity.
func writeToLog(ctx context.Context, e *SecurityEvent) {
	attrs := []any{slog.String("severity", string(e.Severity)), slog.String("at", e.CreatedAt.Format("2006-01-02T15:04:05-07:00"))}
	if e.AuthenticatableID != nil {
		attrs = append(attrs, slog.String("user", *e.AuthenticatableType+":"+strconv.FormatInt(*e.AuthenticatableID, 10)))
	}
	for _, field := range []struct {
		key   string
		value *string
	}{{"factor", e.Factor}, {"device_id", e.DeviceID}, {"ip", e.IP}, {"user_agent", e.UserAgent}, {"request_id", e.RequestID}, {"meta", e.Meta}} {
		if field.value != nil {
			attrs = append(attrs, slog.String(field.key, *field.value))
		}
	}

	level := slog.LevelInfo
	switch e.Severity {
	case SeverityWarning:
		level = slog.LevelWarn
	case SeverityCritical:
		level = slog.LevelError
	}

	slog.Default().LogAttrs(ctx, level, "Keyring: "+e.Type, slog.Group(logGroup, attrs...))
}

// logGroup is the group writeToLog puts an entry's context in.
const logGroup = "keyring"

// requestIDKey is where Keyring keeps the ID it gives a request, hidden in
// its log context, when the application hasn't given it one, as the PHP
// package's SecurityLog::REQUEST_ID.
const requestIDKey = "keyring_request_id"

// requestID is what ties one request's entries together, as the PHP
// package's SecurityLog::requestId(): the application's own ID for the
// request, from its log context under SecurityLog.ContextKey, or the one
// Keyring gave it. At most 64 characters, and nil with no ContextKey.
func (k *Keyring[U]) requestID(ctx context.Context) *string {
	key := k.config.SecurityLog.ContextKey
	if key == "" {
		return nil
	}

	id := ""
	if value, ok := log.Value(ctx, key); ok {
		id = scalarText(value.Any())
	}
	if id == "" {
		if value, ok := log.Hidden[any](ctx, key); ok {
			id = scalarText(value)
		}
	}
	if id == "" {
		id, _ = log.Hidden[string](ctx, requestIDKey)
	}
	// Outside a request Keyring noted: one of its own, for this entry.
	if id == "" {
		id = str.UUID()
	}

	id = limited(scrubbed(id), 64)

	return &id
}

// scalarText is a value as PHP's (string) has it, if it's a scalar: a
// string, a number, or a bool (true is "1", false ""). Anything else is "".
func scalarText(value any) string {
	switch value := value.(type) {
	case string:
		return value
	case bool:
		if value {
			return "1"
		}
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return fmt.Sprint(value)
	case float32:
		number, _ := phpFloat(float64(value))

		return number
	case float64:
		number, _ := phpFloat(value)

		return number
	}

	return ""
}

// visitor is the request entries are written in: its address and browser,
// noted as it starts.
type visitor struct {
	// ip is the address as Keyring keeps it.
	ip *string
	// realIP is the address itself, which the refusal limits count by.
	realIP    string
	userAgent *string
}

type visitorKey struct{}

// errIPRecorderPanicked is reported when RecordIPsUsing's function panics.
var errIPRecorderPanicked = errors.New("keyring: the RecordIPsUsing function panicked, so no IP address is kept")

// recordedIPLimit is the width of the ip column (VARCHAR(45)).
const recordedIPLimit = 45

// RecordIPsUsing sets what Keyring keeps as a request's IP address, in the
// security log, on devices and sessions, and in security emails, as the PHP
// package's Keyring::recordIpsUsing(): return a shortened address, or "" to
// keep none. Rate limits always use the real one (r.IP(), or Config.ClientIP).
// Nil keeps the address as it is. Values are sanitised to one line without
// control characters and capped to 45 characters; a callback that panics is
// reported and keeps no address.
func (k *Keyring[U]) RecordIPsUsing(record func(r *web.Request) string) *Keyring[U] {
	k.ipRecorder = record

	return k
}

// RecordedIP is the IP address Keyring keeps for r, as the PHP package's
// Keyring::recordedIp(): what [Keyring.RecordIPsUsing] gives, or else r's
// client address (Config.ClientIP, or r.IP()). "" keeps none.
func (k *Keyring[U]) RecordedIP(r *web.Request) string {
	if ip := k.recordedIP(r); ip != nil {
		return *ip
	}

	return ""
}

func (k *Keyring[U]) recordedIP(r *web.Request) *string {
	if noted, ok := r.Value(visitorKey{}).(visitor); ok {
		return noted.ip
	}
	if k.ipRecorder != nil {
		return resolveRecordedIP(r, "", k.ipRecorder)
	}

	return cleanRecordedIP(resolveClientIP(r, k.config.ClientIP))
}

func (k *Keyring[U]) visitorOf(ctx context.Context) visitor {
	if noted, ok := ctx.Value(visitorKey{}).(visitor); ok {
		return noted
	}
	if r, ok := ctx.(*web.Request); ok {
		realIP := resolveClientIP(r, k.config.ClientIP)

		return visitor{
			ip:        resolveRecordedIP(r, realIP, k.ipRecorder),
			realIP:    realIP,
			userAgent: storedUserAgent(r.Header.Get("User-Agent")),
		}
	}

	return visitor{}
}

// resolveRecordedIP works out the IP address Keyring keeps for r: what
// record gives when set (sanitised to one line without control characters
// and capped to recordedIPLimit, failing closed to nil on a panic), or
// else realIP.
func resolveRecordedIP(r *web.Request, realIP string, record func(r *web.Request) string) (ip *string) {
	if record == nil {
		return cleanRecordedIP(realIP)
	}

	defer func() {
		if recovered := recover(); recovered != nil {
			laravel.Report(r, fmt.Errorf("%w: %v", errIPRecorderPanicked, recovered))
			ip = nil
		}
	}()

	return cleanRecordedIP(record(r))
}

// cleanRecordedIP makes a recorded IP address one line without control or
// format characters, capped to recordedIPLimit, or nil when empty.
func cleanRecordedIP(value string) *string {
	cleaned := cleanLine(strings.Map(func(r rune) rune {
		switch {
		case unicode.In(r, unicode.Zl, unicode.Zp):
			return ' '
		case unicode.Is(unicode.Cc, r) && !strings.ContainsRune("\t\n\v\f\r", r):
			return -1
		case unicode.Is(unicode.Cf, r):
			return -1
		}

		return r
	}, scrubbed(value)))

	return nullable(limited(cleaned, recordedIPLimit))
}

// visitorOf is the request ctx is about, or none (no address or browser)
// outside one.
func visitorOf(ctx context.Context) visitor {
	if noted, ok := ctx.Value(visitorKey{}).(visitor); ok {
		return noted
	}
	if r, ok := ctx.(*web.Request); ok {
		return visitorFrom(r)
	}

	return visitor{}
}

func visitorFrom(r *web.Request) visitor {
	ip := clientIP(r)

	return visitor{ip: cleanRecordedIP(ip), realIP: ip, userAgent: storedUserAgent(r.Header.Get("User-Agent"))}
}

// clientIP is the visitor's IP address as Keyring goes by it: what
// Config.ClientIP gave when the request was noted, or r.IP().
func clientIP(r *web.Request) string {
	if noted, ok := r.Value(visitorKey{}).(visitor); ok {
		return noted.realIP
	}

	return r.IP()
}

// resolveClientIP works out the visitor's IP address from Config.ClientIP
// when set, falling back to r.IP().
func resolveClientIP(r *web.Request, client func(r *web.Request) string) string {
	if client != nil {
		// Only an address, and one without a zone: whatever else the
		// function gives, such as a header a client filled with junk or an
		// IPv6 address with a zone of its choosing, would key the limits
		// and fill the log with what that client chose.
		if ip, err := netip.ParseAddr(client(r)); err == nil && ip.Zone() == "" {
			return ip.Unmap().String()
		}
	}

	return r.IP()
}

// noteRequest notes the request the security log is written in, for every
// entry written while it runs, listeners included: its address and
// browser, and the ID Keyring gives it, as the PHP package reads request()
// and keeps its ID in Laravel's hidden Context. It also runs the request as
// a db.Concurrent branch of its own. Keyring puts it first in the global
// middleware, so every request has it, on the web group's routes, the API
// group's and any other: two entries one request writes share its ID, an
// entry written in a db.Transaction the request opened keeps its address
// and browser, and refusals that name nobody are counted per address.
type noteRequest struct {
	// clientIP is Config.ClientIP, or nil.
	clientIP func(r *web.Request) string
	// recordIP points to Keyring.ipRecorder, or nil.
	recordIP *func(r *web.Request) string
}

// Handle notes the request and runs the rest of it.
func (n noteRequest) Handle(r *web.Request, next web.Next) *web.Response {
	realIP := resolveClientIP(r, n.clientIP)
	var record func(r *web.Request) string
	if n.recordIP != nil {
		record = *n.recordIP
	}
	noted := visitor{
		ip:        resolveRecordedIP(r, realIP, record),
		realIP:    realIP,
		userAgent: storedUserAgent(r.Header.Get("User-Agent")),
	}
	ctx := context.WithValue(r.Context(), visitorKey{}, noted)
	ctx = log.WithHidden(ctx, requestIDKey, str.UUID())
	// Somewhere to keep where the request comes from, so the locator is
	// asked once whoever asks first.
	ctx = withLocation(ctx)
	// Somewhere to note an account the request is impersonating, whose
	// entries leave the request's address and browser off.
	ctx = context.WithValue(ctx, impersonatedKey{}, &impersonatedNote{})
	// A request is work of its own, on a db.Concurrent branch. Outside a
	// transaction that changes nothing. It's for a test's
	// laraveltest.RefreshDatabase, which runs every request in the one
	// transaction the test holds: the security log writes each entry in a
	// savepoint, and without a branch of its own, when the test makes
	// requests at once, a request's query that came while another
	// request's savepoint was open would fail with db.ErrSavepointOpen
	// rather than wait for it. The cost is in such a test too: a request
	// made while the test's own code holds a savepoint or a cursor on the
	// client's context (inside db.Transaction, or a db.Cursor loop, on
	// client.Context()) waits for it to end, which it can't until the
	// request returns, so the request hangs until its context is done,
	// where without the branch it would fail at once with ErrSavepointOpen
	// or ErrCursorOpen.
	ctx = db.Concurrent(ctx)
	warnOfPerProcessCache(ctx)

	r = r.WithContext(ctx)
	if memo, _ := ctx.Value(locatedKey{}).(*located); memo != nil {
		memo.request = r
	}

	return next(r)
}

// lastEventID is the last entry ID this process made: its millisecond, and
// its 80 random bits.
var lastEventID struct {
	sync.Mutex
	ms   uint64
	high uint16
	low  uint64
}

// nextEventID is a new entry's ID: a lowercase ULID, as the PHP package's
// HasUlids makes them with Symfony's Ulid, which goes up within a
// millisecond too. Laravel for Go's str.ULID is random within one, so two
// entries one request writes could sort either way: this process's last
// one is kept, and one made in the same millisecond (or before it, should
// the clock step back) is that one plus one. The time is the machine's, as
// Symfony's is, not the application's clock.
func nextEventID() string {
	var random [10]byte
	_, _ = rand.Read(random[:])
	now := uint64(time.Now().UnixMilli())

	lastEventID.Lock()
	defer lastEventID.Unlock()

	if now > lastEventID.ms {
		lastEventID.ms = now
		lastEventID.high = binary.BigEndian.Uint16(random[:2])
		lastEventID.low = binary.BigEndian.Uint64(random[2:])
	} else {
		lastEventID.low++
		if lastEventID.low == 0 {
			lastEventID.high++
		}
	}

	return ulidOf(lastEventID.ms, lastEventID.high, lastEventID.low)
}

// ulidOf writes a ULID's 48-bit millisecond and 80 random bits in lowercase
// Crockford base32.
func ulidOf(ms uint64, high uint16, low uint64) string {
	const crockford = "0123456789abcdefghjkmnpqrstvwxyz"

	// 128 bits: the time's 48, then the random 80.
	hi := ms<<16 | uint64(high)
	lo := low

	var id [26]byte
	for i := 25; i >= 0; i-- {
		id[i] = crockford[lo&31]
		lo = lo>>5 | hi<<59
		hi >>= 5
	}

	return string(id[:])
}
