package keyring

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strconv"
	"time"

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
		if lapsed, changed := lapsedSince(cfg, active, lapsedLevels(r), now); changed {
			r.Session().Put(lapsedKey, lapsed)
		}
	}

	r.Session().Put(activeKey, now)
}

// lapsedSince is when each level lapsed, with the first whose idle limit
// passed since the session was last active (and the ones above it) lapsed
// now, and whether any did.
func lapsedSince(cfg Config, active int64, lapsed map[string]int64, now int64) (map[string]int64, bool) {
	for level := 1; level <= 3; level++ {
		idle := levelIdle(cfg, level)
		if idle <= 0 || now-active <= idle {
			continue
		}

		for above := level; above <= 3; above++ {
			lapsed[strconv.Itoa(above)] = now
		}

		return lapsed, true
	}

	return lapsed, false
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

	return lapseFor(cfg, level, lapsedLevels(r), recordedVerifications(r), unixNow(r))
}

// lapseFor is lapseOf for a session that signed in at level, with these
// lapses and verifications.
func lapseFor(cfg Config, level int, lapsed map[string]int64, verifications []verification, now int64) endReason {
	from := countsFrom(cfg, lapsed, level, now)
	counting := slices.DeleteFunc(slices.Clone(verifications), func(v verification) bool { return v.At < from })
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

	recorded := withoutExpiredReplaced(recordedVerifications(r), counted.now)
	counted.all, err = stillOnAccount(r, owner, recorded)

	return counted, err
}

// withoutExpiredReplaced drops verifications of replaced recovery code sets
// older than replacedCodesFor, as the PHP package's SessionAssurance::all().
func withoutExpiredReplaced(verifications []verification, now int64) []verification {
	since := now - replacedCodesFor

	return slices.DeleteFunc(slices.Clone(verifications), func(v verification) bool {
		return v.OfReplacedCodes && v.At < since
	})
}

// recoveryCodesUsed returns the recovery codes used in this session that
// would go on counting if their set were replaced now: one of an
// established set, or of one this session has replaced already, as the PHP
// package's SessionAssurance::recoveryCodesUsed().
func (k *Keyring[U]) recoveryCodesUsed(r *web.Request, user *U) ([]verification, error) {
	recorded := recordedVerifications(r)
	if !slices.ContainsFunc(recorded, func(v verification) bool { return v.Factor == "recovery" }) {
		return nil, nil
	}

	u, err := k.keyringOf(r, user)
	if err != nil {
		return nil, err
	}
	p, err := k.provedBy(r, user)
	if err != nil {
		return nil, err
	}

	established := u.withoutNewRecoveryCodes().of("recovery")
	var used []verification
	for _, v := range p.all {
		if v.Factor == "recovery" && (v.OfReplacedCodes || slices.ContainsFunc(established, v.isOf)) {
			used = append(used, v)
		}
	}

	return used, nil
}

// recoveryCodesReplaced moves used recovery code verifications in this
// session onto the account's new recovery code set, marked as of replaced
// codes, as the PHP package's SessionAssurance::recoveryCodesReplaced().
func (k *Keyring[U]) recoveryCodesReplaced(r *web.Request, user *U, used []verification) error {
	if len(used) == 0 {
		return nil
	}

	u, err := k.keyringOf(r, user)
	if err != nil {
		return err
	}
	codes := u.of("recovery")
	if len(codes) == 0 {
		return nil
	}
	nowID := codes[0].ID

	stored := storedVerifications(r)
	for _, v := range used {
		if v.Authenticator != nil && *v.Authenticator == nowID {
			continue
		}
		if v.Authenticator != nil {
			delete(stored, *v.Authenticator)
		}
		moved := v
		id := nowID
		moved.Authenticator = &id
		moved.OfReplacedCodes = true
		stored[nowID] = moved
	}
	r.Session().Put(verifiedKey, stored)

	return nil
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
		WhereNotNull("confirmed_at").
		Pluck[string](ctx, "id")
	if err != nil {
		return nil, err
	}

	return slices.DeleteFunc(slices.Clone(verifications), func(v verification) bool {
		return v.Authenticator != nil && !slices.Contains(kept, *v.Authenticator)
	}), nil
}

// stillConfirmed is the verifications whose authenticator is still
// confirmed in keyring_authenticators (when no user is loaded on the
// guard), and those of factors with none, like the password.
func stillConfirmed(ctx context.Context, verifications []verification) ([]verification, error) {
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
		WhereIn("id", ids).
		WhereNotNull("confirmed_at").
		Pluck[string](ctx, "id")
	if err != nil {
		return nil, err
	}

	return slices.DeleteFunc(slices.Clone(verifications), func(v verification) bool {
		return v.Authenticator != nil && !slices.Contains(kept, *v.Authenticator)
	}), nil
}

// SessionAssurance reads what the signed-in user proved during this
// session, and when, as the PHP package's SessionAssurance: one
// [Verification] per authenticator (or factor, for one with no row of its
// own, like the password), the latest proof of each. An authenticator taken
// off the account since stops counting.
//
// Each level lapses on its own clock (Sessions.Levels), so a session can
// hold AAL1 after AAL2 has lapsed. Report from [SessionAssurance.Level]
// and [SessionAssurance.CountingToward], never from [SessionAssurance.All],
// which overstates the session.
//
// Get one from [Keyring.SessionAssurance].
type SessionAssurance struct {
	r    *web.Request
	load func() (proved, error)
}

// SessionAssurance returns a view of what r's session has proved, as the
// PHP package's SessionAssurance: for an integration that says how the
// user authenticated, such as an ID token's amr, acr and auth_time.
func (k *Keyring[U]) SessionAssurance(r *web.Request) *SessionAssurance {
	return &SessionAssurance{
		r: r,
		load: func() (proved, error) {
			if r == nil || !r.HasSession() {
				return proved{lapsed: map[string]int64{}, cfg: k.config}, nil
			}
			counted := proved{lapsed: lapsedLevels(r), now: unixNow(r), cfg: k.config}
			recorded := withoutExpiredReplaced(recordedVerifications(r), counted.now)

			if user := signedInAs[U](r); user != nil {
				owner := accountOf(k.config, user)
				if id := recordOf(r); id != "" {
					record, err := findSession(r, id)
					if err != nil || record == nil || !record.belongsTo(owner) {
						return counted, err
					}
				}
				var err error
				counted.all, err = stillOnAccount(r, owner, recorded)

				return counted, err
			}

			var err error
			counted.all, err = stillConfirmed(r, recorded)

			return counted, err
		},
	}
}

// Level returns the highest assurance level the session holds now, as the
// PHP package's SessionAssurance::level(). Given a non-nil since (with a
// non-zero time), it returns the highest level held from what was proved
// at or after that moment alone, each level still on its own clock: a
// level that lapsed isn't rebuilt from what counts toward a lower one.
func (a *SessionAssurance) Level(since *time.Time) (Level, error) {
	counted, err := a.load()
	if err != nil {
		return LevelNone, err
	}

	return levelFromInt(int64(counted.level(sinceUnix(since)))), nil
}

// CountingToward returns what the session proved that still counts toward
// level, as the PHP package's SessionAssurance::countingToward(): within
// the level's overall limit, and since inactivity last lapsed it. Given a
// non-nil since (with a non-zero time), only what was proved at or after
// that moment too.
func (a *SessionAssurance) CountingToward(level Level, since *time.Time) ([]Verification, error) {
	counted, err := a.load()
	if err != nil {
		return nil, err
	}

	return publicVerifications(counted.countingToward(int(level), sinceUnix(since))), nil
}

// All returns every verification in the session whose authenticator is
// still on the account, including those that no longer count toward any
// level, as the PHP package's SessionAssurance::all(). Report from Level
// and CountingToward instead, or All overstates the session.
func (a *SessionAssurance) All() ([]Verification, error) {
	counted, err := a.load()
	if err != nil {
		return nil, err
	}

	return publicVerifications(counted.all), nil
}

// Since returns the verifications made at or after since (by At), as the
// PHP package's SessionAssurance::since().
func (a *SessionAssurance) Since(since time.Time) ([]Verification, error) {
	counted, err := a.load()
	if err != nil {
		return nil, err
	}
	at := since.Unix()

	return publicVerifications(slices.DeleteFunc(slices.Clone(counted.all), func(v verification) bool { return v.At < at })), nil
}

// ProvedSince returns the verifications the user really proved at or after
// since (by ProvedAt), as the PHP package's
// SessionAssurance::provedSince(): what freshness asks.
func (a *SessionAssurance) ProvedSince(since time.Time) ([]Verification, error) {
	counted, err := a.load()
	if err != nil {
		return nil, err
	}

	return publicVerifications(counted.provedSince(since.Unix())), nil
}

// ProvedOrCameBackSince returns the verifications proved at or after since,
// and those whose proof time is unknown (such as an identity provider whose
// sign ins are never fresh) that were checked at or after since, as the PHP
// package's SessionAssurance::provedOrCameBackSince().
func (a *SessionAssurance) ProvedOrCameBackSince(since time.Time) ([]Verification, error) {
	counted, err := a.load()
	if err != nil {
		return nil, err
	}

	return publicVerifications(counted.provedOrCameBackSince(since.Unix())), nil
}

// SignedInLevel returns the level this session signed in at, as the PHP
// package's SessionAssurance::signedInLevel(): LevelNone for one Keyring
// didn't sign in itself, such as an application's own auth.Login.
func (a *SessionAssurance) SignedInLevel() Level {
	if a.r == nil || !a.r.HasSession() {
		return LevelNone
	}

	return levelFromInt(int64(signedInLevel(a.r)))
}

func sinceUnix(since *time.Time) int64 {
	if since == nil || since.IsZero() {
		return 0
	}

	return since.Unix()
}

func publicVerifications(verifications []verification) []Verification {
	out := make([]Verification, 0, len(verifications))
	for _, v := range verifications {
		out = append(out, verificationOf(v))
	}

	return out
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

// provedOrCameBackSince is provedSince plus verifications whose proof time
// is unknown that came back at or after since, as
// SessionAssurance::provedOrCameBackSince().
func (p proved) provedOrCameBackSince(since int64) []verification {
	return slices.DeleteFunc(slices.Clone(p.all), func(v verification) bool {
		at := v.At
		if known := v.provedAtIfKnown(); known != nil {
			at = *known
		}

		return at < since
	})
}

// parkedProofs is what a session proved, kept aside while the browser
// impersonates someone, as the PHP package's Impersonation parks
// SessionAssurance's keys, under the same keys, until the impersonator
// comes back.
type parkedProofs struct {
	Verified      map[string]verification `json:"keyring.verified,omitempty"`
	ActiveAt      *int64                  `json:"keyring.active_at,omitempty"`
	Lapsed        map[string]int64        `json:"keyring.lapsed_at,omitempty"`
	SignedInLevel int                     `json:"keyring.signed_in_level,omitempty"`
}

// pickProofs is what the session proved, to keep aside.
func pickProofs(r *web.Request) parkedProofs {
	picked := parkedProofs{Lapsed: lapsedLevels(r), SignedInLevel: signedInLevel(r)}
	if stored, ok := r.Session().Value[map[string]verification](verifiedKey); ok {
		picked.Verified = stored
	}
	if active, ok := r.Session().Value[int64](activeKey); ok {
		picked.ActiveAt = &active
	}

	return picked
}

// putInto puts what was kept aside back in the session.
func (p parkedProofs) putInto(r *web.Request) {
	if p.Verified != nil {
		r.Session().Put(verifiedKey, p.Verified)
	}
	if p.ActiveAt != nil {
		r.Session().Put(activeKey, *p.ActiveAt)
	}
	if len(p.Lapsed) > 0 {
		r.Session().Put(lapsedKey, p.Lapsed)
	}
	if p.SignedInLevel > 0 {
		r.Session().Put(signedInLevelKey, p.SignedInLevel)
	}
}

// verifications are what was proved, oldest first, as
// recordedVerifications orders them.
func (p parkedProofs) verifications() []verification {
	all := make([]verification, 0, len(p.Verified))
	for _, v := range p.Verified {
		all = append(all, v)
	}
	slices.SortFunc(all, func(a, b verification) int {
		return cmp.Or(cmp.Compare(a.At, b.At), cmp.Compare(a.keyOf(), b.keyOf()))
	})

	return all
}

// touched is what was kept aside noted for a request now, by the rules the
// session it's from goes by (touchAssurance): a level whose idle limit
// passed since the last request has lapsed.
func (p parkedProofs) touched(cfg Config, now int64) parkedProofs {
	if p.Lapsed == nil {
		p.Lapsed = map[string]int64{}
	} else {
		p.Lapsed = maps.Clone(p.Lapsed)
	}
	if p.ActiveAt != nil {
		p.Lapsed, _ = lapsedSince(cfg, *p.ActiveAt, p.Lapsed, now)
	}
	p.ActiveAt = &now

	return p
}

// lapse is why the level the session it's from signed in at no longer
// holds, under Sessions.EndOnLapse (lapseOf), or "".
func (p parkedProofs) lapse(cfg Config, now int64) endReason {
	if !cfg.Sessions.EndOnLapse || p.SignedInLevel <= 0 {
		return ""
	}

	return lapseFor(cfg, p.SignedInLevel, p.Lapsed, p.verifications(), now)
}

// loweredToAAL1 is what was kept aside brought down to AAL1 at most, as
// the PHP package's SessionAssurance::lowerToAal1(), so anything that asks
// for more asks for the second factor again: of what it proved, only as
// much as stays short of AAL2, what isn't something the user has first. A
// password beside an authenticator app keeps the password, while an app's
// code on its own is kept as it is; a passkey that verified the user,
// both factors at once, keeps nothing. The level it signed in at isn't
// touched.
func (p parkedProofs) loweredToAAL1() parkedProofs {
	ordered := p.verifications()
	slices.SortStableFunc(ordered, func(a, b verification) int {
		return cmp.Compare(boolRank(slices.Contains(a.Categories, possession)), boolRank(slices.Contains(b.Categories, possession)))
	})

	kept := map[string]verification{}
	var proofs []verification
	for _, v := range ordered {
		if assuranceOf(append(slices.Clone(proofs), v)) < 2 {
			kept[v.keyOf()] = v
			proofs = append(proofs, v)
		}
	}
	p.Verified = kept

	return p
}

// neverRecent is what was kept aside with none of it counting as fresh:
// each verification's AuthenticatedAt unknown, as the PHP package's
// restore() marks them.
func (p parkedProofs) neverRecent() parkedProofs {
	marked := make(map[string]verification, len(p.Verified))
	for key, v := range p.Verified {
		unknown := unknownProvedAt
		v.AuthenticatedAt = &unknown
		marked[key] = v
	}
	p.Verified = marked

	return p
}

// boolRank orders false before true.
func boolRank(b bool) int {
	if b {
		return 1
	}

	return 0
}
