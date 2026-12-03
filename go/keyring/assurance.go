package keyring

import (
	"cmp"
	"context"
	"slices"
	"strconv"

	"go.laravel.com/db"
	"go.laravel.com/web"
)

// What the session has proved, as the PHP package's SessionAssurance keeps
// it in the session: each verification under its authenticator (or its
// factor, for one with no row), the latest of each, when the session was
// last active, when inactivity last lapsed each level, and the level it
// signed in at.
//
// Each level lapses on its own clock ([Sessions.Levels]): it only counts
// what was proved within its Absolute, and going unused past its Idle
// lapses it until the user proves every factor for it again. The session
// stays signed in at whatever level is left, unless [Sessions.EndOnLapse]
// says it ends with the level it signed in at.

const (
	// verifiedKey holds the verifications, the PHP package's
	// SessionAssurance::KEY.
	verifiedKey = "keyring.verified"
	// activeKey holds when the session was last active, in Unix seconds.
	activeKey = "keyring.active_at"
	// lapsedKey holds when inactivity last lapsed each level, by the
	// level's number.
	lapsedKey = "keyring.lapsed_at"
	// signedInLevelKey holds the level the session signed in at.
	signedInLevelKey = "keyring.signed_in_level"
	// pendingConfirmKey is where a confirm in progress is kept.
	pendingConfirmKey = "keyring.attempt.confirm"
	// passwordConfirmedKey is Laravel's own note of a confirmed password.
	passwordConfirmedKey = "auth.password_confirmed_at"
)

// provedAt is when the user really proved it, which is what freshness goes
// by, as the PHP package's Verification::provedAt(): AuthenticatedAt,
// unless that's later than when it was checked. unknownProvedAt when
// that's unknown.
func (v verification) provedAt() int64 {
	if v.AuthenticatedAt != nil && *v.AuthenticatedAt < v.At {
		return *v.AuthenticatedAt
	}

	return v.At
}

// keyOf is what the session keeps a verification under: its
// authenticator's ID, or its factor for one with no row of its own.
func (v verification) keyOf() string {
	if v.Authenticator != nil {
		return *v.Authenticator
	}

	return v.Factor
}

// resetAssurance replaces what the session has proved, for a brand new
// sign in, as SessionAssurance::reset() does.
func resetAssurance(r *web.Request, verifications []verification) {
	flushAssurance(r)
	recordAssurance(r, verifications)
	r.Session().Put(signedInLevelKey, assuranceOf(verifications))
}

// flushAssurance forgets everything the session proved, a confirm in
// progress included, and the note that keeps Laravel's own password
// confirmation satisfied, as SessionAssurance::flush() does.
func flushAssurance(r *web.Request) {
	r.Session().Forget(verifiedKey, lapsedKey, signedInLevelKey, pendingConfirmKey, passwordConfirmedKey)
}

// recordAssurance adds verifications, keeping the latest for each
// authenticator, and notes the session active, as
// SessionAssurance::record() does.
func recordAssurance(r *web.Request, verifications []verification) {
	stored := storedVerifications(r)
	for _, v := range verifications {
		stored[v.keyOf()] = v
	}

	r.Session().Put(verifiedKey, stored)
	r.Session().Put(activeKey, unixNow(r))
}

// confirmAssurance records a confirm, as SessionAssurance::confirm() does.
// Laravel's auth.password_confirmed_at moves on to when the user last
// proved what the confirm added: what it built on was proved before, and
// confirms nothing. One that proved nothing later than the note leaves it.
func confirmAssurance(r *web.Request, verifications, added []verification) {
	recordAssurance(r, verifications)

	var provedAt int64
	for _, v := range added {
		provedAt = max(provedAt, v.provedAt())
	}

	if confirmedAt, _ := r.Session().Value[int64](passwordConfirmedKey); provedAt > confirmedAt {
		r.Session().Put(passwordConfirmedKey, provedAt)
	}
}

// storedVerifications is what the session keeps, by key.
func storedVerifications(r *web.Request) map[string]verification {
	stored, _ := r.Session().Value[map[string]verification](verifiedKey)
	if stored == nil {
		stored = map[string]verification{}
	}

	return stored
}

// recordedVerifications is everything the session recorded, whether or not
// its authenticator is still there, oldest first.
func recordedVerifications(r *web.Request) []verification {
	stored := storedVerifications(r)
	recorded := make([]verification, 0, len(stored))
	for _, v := range stored {
		recorded = append(recorded, v)
	}
	slices.SortFunc(recorded, func(a, b verification) int {
		return cmp.Or(cmp.Compare(a.At, b.At), cmp.Compare(a.keyOf(), b.keyOf()))
	})

	return recorded
}

// touchAssurance notes a request, lapsing every level whose idle limit
// passed since the last one, as SessionAssurance::touch() does. A lapsed
// level takes the ones above it along: what was proved before now stops
// counting toward them, so one factor proved afterwards can't bring back a
// level that needs two. Call it before anything checks the level.
func touchAssurance(r *web.Request, cfg Config) {
	now := unixNow(r)

	if active, ok := r.Session().Value[int64](activeKey); ok {
		for level := 1; level <= 3; level++ {
			idle := levelIdle(cfg, level)
			if idle <= 0 || now-active <= idle {
				continue
			}

			lapsed := lapsedLevels(r)
			for above := level; above <= 3; above++ {
				lapsed[strconv.Itoa(above)] = now
			}
			r.Session().Put(lapsedKey, lapsed)

			break
		}
	}

	r.Session().Put(activeKey, now)
}

// lapsedLevels is when inactivity last lapsed each level, by the level's
// number.
func lapsedLevels(r *web.Request) map[string]int64 {
	lapsed, _ := r.Session().Value[map[string]int64](lapsedKey)
	if lapsed == nil {
		lapsed = map[string]int64{}
	}

	return lapsed
}

// signedInLevel is the level the session signed in at, or 0 for one
// Keyring didn't sign in itself, such as the application's own auth.Login.
func signedInLevel(r *web.Request) int {
	level, _ := r.Session().Value[int](signedInLevelKey)

	return level
}

// lapseOf is why the level the session signed in at no longer holds, when
// it doesn't and [Sessions.EndOnLapse] is on, as SessionAssurance::lapse()
// says: idle past its idle limit, expired past its overall one (NIST SP
// 800-63B-4 Sec. 5.2 ends a session when either passes). Proving every
// factor for the level again in time starts both over. A level a confirm
// reached later lapses on its own and takes nothing with it, and an
// authenticator taken off the account since doesn't end the sessions it
// signed in: only time does. It's "" otherwise.
func lapseOf(r *web.Request, cfg Config) endReason {
	level := signedInLevel(r)
	if !cfg.Sessions.EndOnLapse || level <= 0 {
		return ""
	}

	now := unixNow(r)
	from := countsFrom(cfg, lapsedLevels(r), level, now)
	counting := slices.DeleteFunc(recordedVerifications(r), func(v verification) bool { return v.At < from })
	if forLevel(level).isMetBy(counting) {
		return ""
	}

	if from > now-levelAbsolute(cfg, level) {
		return reasonIdle
	}

	return reasonExpired
}

// levelIdle is how long a level may go unused, in seconds, or 0 for no
// limit: its own (Sessions.Levels), else the session's.
func levelIdle(cfg Config, level int) int64 {
	if limits := cfg.Sessions.Levels.of(level); limits.Idle > 0 {
		return seconds(limits.Idle)
	}

	return seconds(cfg.Sessions.Idle)
}

// levelAbsolute is how long what's proved counts toward a level, in
// seconds: its own (Sessions.Levels), else the session's.
func levelAbsolute(cfg Config, level int) int64 {
	if limits := cfg.Sessions.Levels.of(level); limits.Absolute > 0 {
		return seconds(limits.Absolute)
	}

	return seconds(cfg.Sessions.Absolute)
}

// countsFrom is the moment a verification must be no older than to count
// toward a level: its overall limit ago, or when inactivity last lapsed it.
func countsFrom(cfg Config, lapsed map[string]int64, level int, now int64) int64 {
	return max(now-levelAbsolute(cfg, level), lapsed[strconv.Itoa(level)])
}

// proved is what a session proved that still counts, read once, for the
// questions a step-up asks of it: the level it holds, what counts toward
// one, and what was proved since a moment.
type proved struct {
	all    []verification
	lapsed map[string]int64
	now    int64
	cfg    Config
}

// provedBy is what the session proved, counted for user alone, as the Rust
// crate's step_up::proved() counts it: the session's record has to be
// theirs, or the session counts as having proved nothing, and only the
// user's own authenticators count. A route whose user came from somewhere
// else than the session (auth.Via, or ActingAs) can be on a browser session
// someone else signed in to, and what they proved isn't the user's. An
// authenticator taken off the account since, a stolen key the owner
// removed say, stops counting in every session it was used in.
func (k *Keyring[U]) provedBy(r *web.Request, user *U) (proved, error) {
	owner := accountOf(k.config, user)
	counted := proved{lapsed: lapsedLevels(r), now: unixNow(r), cfg: k.config}

	id := recordOf(r)
	if id == "" {
		return counted, nil
	}
	record, err := findSession(r, id)
	if err != nil || record == nil || !record.belongsTo(owner) {
		return counted, err
	}

	counted.all, err = stillOnAccount(r, owner, recordedVerifications(r))

	return counted, err
}

// stillOnAccount is the verifications whose authenticator is still one of
// the owner's, and those of factors with none, like the password.
func stillOnAccount(ctx context.Context, owner account, verifications []verification) ([]verification, error) {
	var ids []string
	for _, v := range verifications {
		if v.Authenticator != nil {
			ids = append(ids, *v.Authenticator)
		}
	}
	if len(ids) == 0 {
		return verifications, nil
	}

	kept, err := db.Table("keyring_authenticators").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		WhereIn("id", ids).
		Pluck[string](ctx, "id")
	if err != nil {
		return nil, err
	}

	return slices.DeleteFunc(slices.Clone(verifications), func(v verification) bool {
		return v.Authenticator != nil && !slices.Contains(kept, *v.Authenticator)
	}), nil
}

// countingToward is what still counts toward a level, as
// SessionAssurance::countingToward(): what was proved within the level's
// overall limit and since inactivity last lapsed it, and since the moment
// given too.
func (p proved) countingToward(level int, since int64) []verification {
	from := max(countsFrom(p.cfg, p.lapsed, level, p.now), since)

	return slices.DeleteFunc(slices.Clone(p.all), func(v verification) bool { return v.At < from })
}

// level is the highest level the session holds from what was proved since
// the moment given (0 for all of it), each level on its own clock, as
// SessionAssurance::level(): a level that lapsed isn't rebuilt from what
// counts toward a lower one.
func (p proved) level(since int64) int {
	for level := 3; level >= 1; level-- {
		if forLevel(level).isMetBy(p.countingToward(level, since)) {
			return level
		}
	}

	return 0
}

// provedSince is what the user proved at or after the moment, by when they
// really proved each one, as SessionAssurance::provedSince(): what
// freshness asks.
func (p proved) provedSince(since int64) []verification {
	return slices.DeleteFunc(slices.Clone(p.all), func(v verification) bool { return v.provedAt() < since })
}
