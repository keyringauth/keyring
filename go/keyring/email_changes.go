package keyring

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/mail"
	"go.laravel.com/model"
	"go.laravel.com/str"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// Changing the email address, as the PHP package's EmailChanges:
//
//  1. The user proves who they are again (Config.ChangesMiddleware) and
//     asks for a new address.
//  2. The new address gets a link to confirm it. The current address gets
//     a notice with a "this wasn't me" link, and has to confirm too unless
//     this session proved a second factor the account has had a while.
//  3. Once confirmed, the change applies, and the old address can still
//     undo it for a while, during which nobody else can take the old
//     address (reserved_addresses.go). Undoing signs everything out, closes
//     any later changes, and removes sign-in methods too new to be the
//     owner's for certain.
//
// Nothing gives away whether the new address belongs to another account.
//
// Changes are kept in keyring_pending_changes as the PHP package keeps
// them: both addresses encrypted with the application key, the tokens as
// SHA-256 hashes, and the replaced address's keyed hash beside it, so a
// change either side asked for confirms and undoes on the other. Each step
// runs under the lock on the owner's sessions (holding), in a transaction
// that locks the change's row and then the user's (holdingUserRow), the
// order the PHP package's row locks take them in.

// ValidatesEmailChanges is the application's check of a request to change
// the address, as the PHP package's ValidatesEmailChanges, given to Keyring
// with [Keyring.ValidateEmailChangesWith] for [Features.EmailChanges].
type ValidatesEmailChanges[U any] interface {
	// Validate checks the request's input and returns the new address, or
	// the validation error r.Validate gives for a form that isn't right.
	// Keyring confirms it with both addresses before it applies, so don't
	// check here whether the address is taken: that would tell anyone who
	// asks. Keyring checks it, as registration does, by the user model's
	// table in the [Config.Email] column, or with the action's own Taken
	// when it's a [TakenAddresses] too.
	Validate(r *web.Request, user *U) (string, error)
}

// SavesEmails is what a [ValidatesEmailChanges] implements to save an
// address itself, for users that aren't Laravel for Go models, say. Without
// it Keyring saves it with model.Update, writing [Config.Email] and, when
// verified is true and the user type has an EmailVerifiedAt field,
// email_verified_at, in the same write, as the PHP package saves the
// model.
type SavesEmails[U any] interface {
	// SaveEmail saves email as the user's address. verified is true for a
	// new address that has just confirmed, which a user type that verifies
	// its address marks as verified in the same write, and false when an
	// undo puts the old address back, which leaves verification as it is.
	// Keyring calls it holding the user's row, inside its transaction:
	// write with ctx, so a confirmation that fails after it takes the
	// address back with it. ctx lets the write through
	// [Keyring.GuardChanges].
	SaveEmail(ctx context.Context, user *U, email string, verified bool) error
}

// ValidateEmailChangesWith has Keyring check requests to change the
// address with validator, which [Features.EmailChanges] needs.
func (k *Keyring[U]) ValidateEmailChangesWith(validator ValidatesEmailChanges[U]) *Keyring[U] {
	k.emailValidator = validator

	return k
}

// verifyEmailToChangeMessage is the PHP package's
// keyring.verify_email_to_change.
const verifyEmailToChangeMessage = "Please verify your email address before changing it."

// confirmation is what a press of a change's confirm link did, as the PHP
// package's EmailConfirmation.
type confirmation int

const (
	// confirmationInvalid is a link that was wrong, used up, or for a
	// change that can no longer apply.
	confirmationInvalid confirmation = iota
	// confirmationNeedsOtherAddress is this address confirmed, and the
	// other one still has to.
	confirmationNeedsOtherAddress
	// confirmationApplied is every address that had to having confirmed,
	// and the change applied.
	confirmationApplied
)

// pendingChange is a keyring_pending_changes row, both addresses
// decrypted once it's read.
type pendingChange struct {
	ID                 string     `db:"id"`
	Owner              int64      `db:"authenticatable_id"`
	Value              string     `db:"value"`
	PreviousValue      *string    `db:"previous_value"`
	ConfirmToken       string     `db:"confirm_token"`
	CurrentToken       *string    `db:"current_token"`
	RevertToken        string     `db:"revert_token"`
	ConfirmedAt        *time.Time `db:"confirmed_at"`
	CurrentConfirmedAt *time.Time `db:"current_confirmed_at"`
	AppliedAt          *time.Time `db:"applied_at"`
	RevertedAt         *time.Time `db:"reverted_at"`
	CancelledAt        *time.Time `db:"cancelled_at"`
	SignedInAt         *time.Time `db:"signed_in_at"`
	ExpiresAt          time.Time  `db:"expires_at"`
	RevertableUntil    *time.Time `db:"revertable_until"`
	CreatedAt          *time.Time `db:"created_at"`
}

// pendingChangeColumns are the columns a pendingChange reads.
var pendingChangeColumns = []string{
	"id", "authenticatable_id", "value", "previous_value", "confirm_token", "current_token", "revert_token",
	"confirmed_at", "current_confirmed_at", "applied_at", "reverted_at", "cancelled_at", "signed_in_at",
	"expires_at", "revertable_until", "created_at",
}

// isPending reports whether it waits for confirmation: not applied,
// cancelled or undone, and not expired.
func (c pendingChange) isPending(now time.Time) bool {
	return c.AppliedAt == nil && c.CancelledAt == nil && c.RevertedAt == nil && c.ExpiresAt.After(now)
}

// needsCurrentConfirmation reports whether the current address still has
// to confirm.
func (c pendingChange) needsCurrentConfirmation() bool {
	return c.CurrentToken != nil && c.CurrentConfirmedAt == nil
}

// isReady reports whether every address that has to has confirmed.
func (c pendingChange) isReady() bool {
	return c.ConfirmedAt != nil && !c.needsCurrentConfirmation()
}

// canRevert reports whether the old address can still undo it: while it's
// pending, and until revertable_until once it applied or was cancelled.
func (c pendingChange) canRevert(now time.Time) bool {
	return c.RevertedAt == nil && (c.isPending(now) || c.RevertableUntil != nil && c.RevertableUntil.After(now))
}

// changeToken is which of a change's tokens a link carries.
type changeToken int

const (
	confirmToken changeToken = iota
	currentToken
	revertToken
)

// matches reports whether the token is the one kept for the link,
// compared as hashes in constant time, as PendingChange::matches().
func (c pendingChange) matches(which changeToken, token string) bool {
	var stored *string
	switch which {
	case confirmToken:
		stored = &c.ConfirmToken
	case currentToken:
		stored = c.CurrentToken
	case revertToken:
		stored = &c.RevertToken
	}

	return stored != nil && subtle.ConstantTimeCompare([]byte(*stored), []byte(hashChangeToken(token))) == 1
}

// previous is the address it replaces, or "".
func (c pendingChange) previous() string {
	if c.PreviousValue == nil {
		return ""
	}

	return *c.PreviousValue
}

// event is the change as its events carry it.
func (c pendingChange) event() EmailChange {
	return EmailChange{
		ID: c.ID, Email: c.Value, Previous: c.previous(),
		ConfirmedAt: c.ConfirmedAt, CurrentConfirmedAt: c.CurrentConfirmedAt,
		NeedsCurrentConfirmation: c.needsCurrentConfirmation(),
		AppliedAt:                c.AppliedAt, RevertedAt: c.RevertedAt, CancelledAt: c.CancelledAt,
		ExpiresAt: c.ExpiresAt, RevertableUntil: c.RevertableUntil, CreatedAt: c.CreatedAt,
	}
}

// hashChangeToken is a token as it's kept, its SHA-256 in hex, as the PHP
// package's HashesTokens::hashToken(): they're long and random, so a plain
// hash stops a copy of the table being used to forge one.
func hashChangeToken(token string) string {
	sum := sha256.Sum256([]byte(token))

	return hex.EncodeToString(sum[:])
}

// emailChangesOf is every email change of the owner's, whatever became of
// it, as PendingEmailChanges::of().
func emailChangesOf(cfg Config, owner account) *db.Query {
	return db.Table("keyring_pending_changes").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		Where("attribute", "=", cfg.Email)
}

// decrypted is the change with both addresses decrypted.
func decryptedChange(ctx context.Context, change pendingChange) (*pendingChange, error) {
	value, err := crypt.DecryptString(ctx, change.Value)
	if err != nil {
		return nil, err
	}
	change.Value = value
	if change.PreviousValue != nil {
		previous, err := crypt.DecryptString(ctx, *change.PreviousValue)
		if err != nil {
			return nil, err
		}
		change.PreviousValue = &previous
	}

	return &change, nil
}

// firstChange is the first change the query finds, decrypted, or nil.
func firstChange(ctx context.Context, query *db.Query) (*pendingChange, error) {
	changes, err := query.Select(pendingChangeColumns...).Limit(1).Get[pendingChange](ctx)
	if err != nil || len(changes) == 0 {
		return nil, err
	}

	return decryptedChange(ctx, changes[0])
}

// findChange is the change with this ID, if it's one of the users Keyring
// keeps, as the Rust crate finds it: a change of another user type, or to
// another attribute, isn't this application's to confirm.
func findChange(ctx context.Context, cfg Config, id string) (*pendingChange, error) {
	return firstChange(ctx, db.Table("keyring_pending_changes").
		Where("id", "=", id).
		Where("authenticatable_type", "=", cfg.AuthenticatableType).
		Where("attribute", "=", cfg.Email))
}

// lockChange is the change with this ID, read once its row is locked for
// the rest of the transaction ctx is in, as the PHP package's
// RowLock::hold() on the change: a write that changes nothing takes the
// row's lock on every database (the whole database's, on SQLite), so the
// read after it sees whatever another request, on this side or the PHP
// side, wrote first.
func lockChange(ctx context.Context, cfg Config, id string) (*pendingChange, error) {
	if _, err := db.Exec(ctx, "update keyring_pending_changes set updated_at = updated_at where id = ?", id); err != nil {
		return nil, err
	}

	return findChange(ctx, cfg, id)
}

// pendingChangeOf is the owner's change still waiting for confirmation,
// the latest, as PendingEmailChanges::current().
func pendingChangeOf(ctx context.Context, cfg Config, owner account) (*pendingChange, error) {
	now := storedNow(ctx)

	return firstChange(ctx, emailChangesOf(cfg, owner).
		WhereNull("applied_at").WhereNull("cancelled_at").WhereNull("reverted_at").
		Where("expires_at", ">", now).
		OrderByDesc("created_at").OrderByDesc("id"))
}

// cancelEmailChanges cancels every change of the owner's still waiting for
// confirmation, as PendingEmailChanges::cancel(): after a password reset or
// change, signing out everywhere, a new change, or the user asking. Its
// "this wasn't me" link keeps working until the change would have
// expired: whoever asked for it can cancel it too, and that mustn't take
// the owner's way to undo what they did. A confirmation applies a change
// only by claiming it while it's still waiting (applyChange), so one this
// cancels first never applies.
func cancelEmailChanges(ctx context.Context, cfg Config, owner account) error {
	now := storedNow(ctx)
	_, err := emailChangesOf(cfg, owner).
		WhereNull("applied_at").WhereNull("cancelled_at").WhereNull("reverted_at").
		Where("expires_at", ">", now).
		Update(ctx, db.Values{"cancelled_at": now, "revertable_until": db.Raw("expires_at"), "updated_at": now})

	return err
}

// PendingEmailChange is the user's email change still waiting for
// confirmation, or nil, as the PHP package's EmailChanges::pending().
func (k *Keyring[U]) PendingEmailChange(ctx context.Context, user *U) (*EmailChange, error) {
	change, err := pendingChangeOf(ctx, k.config, accountOf(k.config, user))
	if err != nil || change == nil {
		return nil, err
	}
	shown := change.event()

	return &shown, nil
}

// CancelEmailChanges cancels the user's email changes still waiting for
// confirmation, as the PHP package's EmailChanges::cancel(). Their "this
// wasn't me" links keep working until the changes would have expired. A
// password reset, a password change and signing out everywhere cancel them
// already.
func (k *Keyring[U]) CancelEmailChanges(ctx context.Context, user *U) error {
	return cancelEmailChanges(ctx, k.config, accountOf(k.config, user))
}

// emailTakenFor reports whether another account has the address, or it's
// held for someone else during their own change, as the PHP package's
// EmailChanges::taken(): looked for in the user model's table, whoever the
// application keeps from signing in (a hidden account still holds its
// address), or by the action's own Taken.
func (k *Keyring[U]) emailTakenFor(ctx context.Context, user *U, email string) (bool, error) {
	owner := accountOf(k.config, user)

	var others bool
	var err error
	if own, ok := k.emailValidator.(TakenAddresses); ok {
		others, err = own.Taken(ctx, email)
	} else {
		others, err = model.Query[U]().Where(k.config.Email, "=", email).Where("id", "!=", owner.id).Exists(ctx)
	}
	if err != nil || others {
		return others, err
	}

	return addressReserved(ctx, k.config, email, &owner)
}

// showEmailChange answers GET /user/email, as the PHP package's
// EmailChangeController::show(): the change waiting for confirmation, or
// null.
func (k *Keyring[U]) showEmailChange(r *web.Request) *web.Response {
	type shown struct {
		Email                    string `json:"email"`
		Confirmed                bool   `json:"confirmed"`
		NeedsCurrentConfirmation bool   `json:"needsCurrentConfirmation"`
		ExpiresAt                string `json:"expiresAt"`
	}

	change, err := pendingChangeOf(r, k.config, accountOf(k.config, auth.User[U](r)))
	if err != nil {
		return web.Fail(err)
	}

	answer := struct {
		Pending *shown `json:"pending"`
	}{}
	if change != nil {
		answer.Pending = &shown{change.Value, change.ConfirmedAt != nil, change.needsCurrentConfirmation(), iso8601(change.ExpiresAt.Unix())}
	}

	return web.JSON(answer)
}

// requestEmailChange answers POST /user/email, as the PHP package's
// EmailChangeController::store(): the same answer whether or not the
// address belongs to someone else. An address nobody verified can't be
// changed: the change waits for the current address to confirm, and
// asking would only send mail, to whoever was typed at registration and
// whoever is typed now. Every request mails two addresses, so they're
// counted as the notices they are (Limits.Notices an account), not just by
// the form's limit.
func (k *Keyring[U]) requestEmailChange(r *web.Request) *web.Response {
	user := auth.User[U](r)
	if !k.addressVerified(user) {
		return web.Fail(invalidOn(k.config.Email, verifyEmailToChangeMessage))
	}

	email, err := k.emailValidator.Validate(r, user)
	if err != nil {
		return web.Fail(err)
	}

	owner := accountOf(k.config, user)
	wait, err := k.notifying(r, "email_change", owner.kind+":"+strconv.FormatInt(owner.id, 10))
	if err != nil {
		return web.Fail(err)
	}
	if wait != nil {
		return web.Fail(throttledOn(r, k.config.Email, ReasonThrottled, countdownMessage(*wait)))
	}

	if _, err := k.requestChange(r, user, email); err != nil {
		return web.Fail(err)
	}

	return statusAnswer(r, "email-change-requested")
}

// requestChange asks to change the user's address to email, as the PHP
// package's EmailChanges::request(). A taken address is asked for like
// any other, so nothing the account can see (the pending change, the
// notice to its current address) gives away that it's taken: only the
// email to the new address differs, and with no link to confirm it the
// change can never apply. Nil when it's the address the user has.
//
// The change is saved under the lock on the user's sessions and their row,
// only while this session is still signed in, over the address the user
// has now (an undo may have moved it since the request loaded them), after
// the user's other changes waiting for confirmation are cancelled. The
// emails go from r.Background, so how long they take doesn't give away
// which case it was.
func (k *Keyring[U]) requestChange(r *web.Request, user *U, email string) (*pendingChange, error) {
	owner := accountOf(k.config, user)
	email = normalizeUsername(email)
	if email == normalizeUsername(emailOf(user)) {
		return nil, nil
	}

	taken, err := k.emailTakenFor(r, user, email)
	if err != nil {
		return nil, err
	}
	tokens := [3]string{str.Random(48), str.Random(48), str.Random(48)}

	var signedInAt *time.Time
	if id := recordOf(r); id != "" {
		record, err := findSession(r, id)
		if err != nil {
			return nil, err
		}
		if record != nil {
			at := time.Unix(record.AuthenticatedAt, 0).UTC()
			signedInAt = &at
		}
	}
	proved, err := k.provedEstablishedSecondFactor(r, owner, signedInAt)
	if err != nil {
		return nil, err
	}
	needsCurrent := !proved

	var id, current string
	err = holding(r, owner, func(ctx context.Context, ended *[]endedRecord) error {
		return db.Transaction(ctx, func(ctx context.Context) error {
			if err := cancelEmailChanges(ctx, k.config, owner); err != nil {
				return err
			}

			// After the change rows and before the user's, the order a
			// confirmation and an undo take them in.
			return holdingUserRow(ctx, owner, ended, func(ctx context.Context) error {
				// A session that has ended since this request began, as an
				// undo signs every session out, asks for nothing.
				if err := k.ensureStillSignedIn(ctx, r, owner); err != nil {
					return err
				}
				stored, err := k.findUser(ctx, owner.id)
				if err != nil {
					return err
				}
				if stored == nil {
					return auth.ErrUnauthenticated
				}
				current = emailOf(stored)
				if email == normalizeUsername(current) {
					return nil
				}

				id, err = k.insertChange(ctx, owner, email, current, tokens, needsCurrent, signedInAt)

				return err
			})
		})
	})
	if err != nil || id == "" {
		return nil, err
	}

	change, err := findChange(r, k.config, id)
	if err != nil {
		return nil, err
	}
	if change == nil {
		return nil, errors.New("keyring: the email change wasn't saved")
	}

	asked := changeMail{id: id, email: email, current: current, confirm: tokens[0], revert: tokens[2], expiresAt: change.ExpiresAt, taken: taken}
	if needsCurrent {
		asked.currentToken = tokens[1]
	}
	r.Background(func(ctx context.Context) error { return k.mailChange(ctx, asked) })

	return change, event.Dispatch(r, EmailChangeRequested[U]{User: user, Change: change.event()})
}

// ensureStillSignedIn refuses a change once this request's session has
// ended, or isn't the owner's: a reset or an undo that finished since the
// request began signed every session out.
func (k *Keyring[U]) ensureStillSignedIn(ctx context.Context, r *web.Request, owner account) error {
	id := recordOf(r)
	if id == "" {
		return nil
	}

	record, err := findSession(ctx, id)
	if err != nil {
		return err
	}
	now := unixNow(ctx)
	if record == nil || record.RevokedAt != nil || record.ReplacedBy != nil || record.ExpiresAt <= now || record.idledOut(now, idleOf(k.config)) || !record.belongsTo(owner) {
		return auth.ErrUnauthenticated
	}

	return nil
}

// insertChange saves a new change and returns its ID: a lowercase ULID
// that goes up within a millisecond, as the PHP package's HasUlids makes
// them, so a later change has the greater ID, which an undo relies on to
// find the changes after it.
func (k *Keyring[U]) insertChange(ctx context.Context, owner account, email, current string, tokens [3]string, needsCurrent bool, signedInAt *time.Time) (string, error) {
	value, err := crypt.EncryptString(ctx, email)
	if err != nil {
		return "", err
	}
	previous, err := crypt.EncryptString(ctx, current)
	if err != nil {
		return "", err
	}
	hashes, err := reservedHashes(ctx, current)
	if err != nil {
		return "", err
	}

	var currentHash any
	if needsCurrent {
		currentHash = hashChangeToken(tokens[1])
	}
	var signedIn any
	if signedInAt != nil {
		signedIn = *signedInAt
	}
	now := storedNow(ctx)
	id := nextEventID()

	return id, db.Table("keyring_pending_changes").Insert(ctx, db.Values{
		"id":                   id,
		"authenticatable_type": owner.kind,
		"authenticatable_id":   owner.id,
		"attribute":            k.config.Email,
		"value":                value,
		"previous_value":       previous,
		"previous_value_hash":  hashes[0],
		"confirm_token":        hashChangeToken(tokens[0]),
		"current_token":        currentHash,
		"revert_token":         hashChangeToken(tokens[2]),
		"signed_in_at":         signedIn,
		"expires_at":           now.Add(k.config.EmailChanges.ConfirmableFor).Truncate(time.Second),
		"created_at":           now,
		"updated_at":           now,
	})
}

// provedEstablishedSecondFactor reports whether the current address's
// confirmation can be skipped, as the PHP package's
// sessionProvedEstablishedSecondFactor(): this session proved something
// the user has (not a recovery code) that the account has had for
// EmailChanges.EstablishedAfter, and since before the session signed in.
// A newer one doesn't count, or whoever got in could add one, prove it and
// skip the check, in this session or by signing in again with it. Only the
// account's own count: a switched or impersonated session may hold someone
// else's verifications.
func (k *Keyring[U]) provedEstablishedSecondFactor(r *web.Request, owner account, signedInAt *time.Time) (bool, error) {
	if signedInAt == nil {
		return false, nil
	}

	var ids []string
	for _, proved := range recordedVerifications(r) {
		if proved.Authenticator != nil && proved.Factor != "recovery" && slices.Contains(proved.Categories, "possession") {
			ids = append(ids, *proved.Authenticator)
		}
	}
	if len(ids) == 0 {
		return false, nil
	}

	before := date.Now(r).Add(-k.config.EmailChanges.EstablishedAfter)
	if signedInAt.Before(before) {
		before = *signedInAt
	}

	// Compared here rather than in SQL, so a time in any format the column
	// holds reads as the time it is.
	added, err := db.Table("keyring_authenticators").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		WhereIn("id", ids).
		WhereNotNull("confirmed_at").
		Pluck[*time.Time](r, "created_at")
	if err != nil {
		return false, err
	}
	for _, at := range added {
		if at != nil && at.Before(before) {
			return true, nil
		}
	}

	return false, nil
}

// changeMail is what a change mails, after the answer.
type changeMail struct {
	id, email, current, confirm, currentToken, revert string
	expiresAt                                         time.Time
	taken                                             bool
}

// mailChange sends a change's emails, from r.Background: to the new
// address the link to confirm it, or, when it has an account, that
// someone tried to use it; and to the current address the notice with the
// link to undo it, and the one to confirm from there too when it has to.
// The typed address is anyone's until it confirms, so it's mailed
// Limits.Notices an hour at most, whichever accounts ask, and skipped out
// of sight like the rest of what happens to it. The owner hears about it
// whatever became of the other email: the notice carries their way to
// undo it. Sent with the mailer, not queued, as the PHP package sends
// them, so the links never sit in the jobs table.
func (k *Keyring[U]) mailChange(ctx context.Context, asked changeMail) error {
	link := func(action, token string) string { return k.emailChangeLink(ctx, action, asked.id, token) }

	var toNew error
	wait, err := k.notifying(ctx, "email_change", "mail:"+normalizeUsername(asked.email))
	switch {
	case err != nil:
		toNew = err
	case wait != nil:
	case asked.taken:
		toNew = k.sendAccountMail(ctx, nil, mail.Address{Email: asked.email}, AccountEmail{Type: "email_address_in_use"})
	default:
		toNew = k.sendAccountMail(ctx, nil, mail.Address{Email: asked.email}, AccountEmail{
			Type:      "confirm_email_change",
			URL:       link("confirm", asked.confirm),
			ExpiresAt: asked.expiresAt,
			ExpiresIn: fromNow(asked.expiresAt.Sub(date.Now(ctx))),
		})
	}

	notice := AccountEmail{
		Type:      "email_change_notice",
		Email:     maskAddress(asked.email),
		RevertURL: link("revert", asked.revert),
		Contact:   k.config.SupportContact,
	}
	if asked.currentToken != "" {
		notice.URL = link("confirm", asked.currentToken)
	}
	toCurrent := k.sendAccountMail(ctx, nil, mail.Address{Email: asked.current}, notice)

	return errors.Join(toNew, toCurrent)
}

// emailChangeLink is a change's emailed link, by its route's name wherever
// the application placed Keyring's routes, after the link root.
func (k *Keyring[U]) emailChangeLink(ctx context.Context, action, id, token string) string {
	path := k.config.Prefix + "/email-changes/" + url.PathEscape(id) + "/" + action + "/" + url.PathEscape(token)
	if routed, err := urls.Route(ctx, "keyring.email."+action, "change", id, "token", token); err == nil {
		if parsed, err := url.Parse(routed); err == nil {
			path = parsed.EscapedPath()
		}
	}

	return k.linkRoot(ctx) + path
}

// fromNow is how long until something, as Carbon's diffForHumans() says it
// of a time to come: the largest whole unit, such as "23 hours from now".
func fromNow(left time.Duration) string {
	seconds := max(int64(left/time.Second), 1)
	units := []struct {
		length int64
		name   string
	}{
		{365 * 24 * 60 * 60, "year"}, {30 * 24 * 60 * 60, "month"}, {7 * 24 * 60 * 60, "week"},
		{24 * 60 * 60, "day"}, {60 * 60, "hour"}, {60, "minute"}, {1, "second"},
	}
	for _, unit := range units {
		if seconds >= unit.length {
			count := seconds / unit.length
			plural := "s"
			if count == 1 {
				plural = ""
			}

			return strconv.FormatInt(count, 10) + " " + unit.name + plural + " from now"
		}
	}

	return "1 second from now"
}

// cancelEmailChange answers DELETE /user/email, as the PHP package's
// EmailChangeController::destroy().
func (k *Keyring[U]) cancelEmailChange(r *web.Request) *web.Response {
	if err := cancelEmailChanges(r, k.config, accountOf(k.config, auth.User[U](r))); err != nil {
		return web.Fail(err)
	}

	return statusAnswer(r, "email-change-cancelled")
}

// showEmailChangePage answers the page an emailed link opens, as the PHP
// package's EmailChangeController::page(). It changes nothing: mail
// scanners fetch links on their own, so the change only happens when the
// person presses the button. That posts the link's token in the body, to
// a path without it, so the request that acts doesn't put it in a URL a
// second time. A change nobody has is a 404.
func (k *Keyring[U]) showEmailChangePage(r *web.Request) *web.Response {
	id := r.PathValue("change")
	change, err := findChange(r, k.config, id)
	if err != nil {
		return web.Fail(err)
	}
	if change == nil {
		return web.Abort(404)
	}

	action := "confirm"
	if r.RouteIs("keyring.email.revert") {
		action = "revert"
	}
	// A path, like the other pages: the form posts back to wherever the
	// page was opened, not to another host the link root names.
	path := k.config.Prefix + "/email-changes/" + url.PathEscape(id) + "/" + action
	if routed, err := urls.Route(r, "keyring.email."+action+".store", "change", id); err == nil {
		if parsed, err := url.Parse(routed); err == nil {
			path = parsed.EscapedPath()
		}
	}

	return k.render(r, "email-change", map[string]any{"action": action, "url": path, "token": r.PathValue("token")})
}

// changeFromLink is the change an emailed link names, as the PHP package's
// fromLink(). A link for one nobody has is a 404, and goes on record
// (LinkRefused, unknown): it was made up, or its change was pruned long
// ago.
func (k *Keyring[U]) changeFromLink(r *web.Request, link string) (*pendingChange, *web.Response) {
	change, err := findChange(r, k.config, r.PathValue("change"))
	if err != nil {
		return nil, web.Fail(err)
	}
	if change != nil {
		return change, nil
	}
	if err := event.Dispatch(r, LinkRefused[U]{Link: link, Reason: "unknown"}); err != nil {
		return nil, web.Fail(err)
	}

	return nil, web.Abort(404)
}

// tokenOf is the posted token, as the PHP package's Input::text(): text, or
// "".
func tokenOf(r *web.Request) string {
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return ""
	}
	token, _ := input["token"].(string)

	return token
}

// confirmEmailChange answers POST /email-changes/{change}/confirm, as the
// PHP package's EmailChangeController::confirm(): from either address,
// signed out too, since the link may open in another browser. On to Home
// for a signed-in browser, else the login page.
func (k *Keyring[U]) confirmEmailChange(r *web.Request) *web.Response {
	change, refused := k.changeFromLink(r, "email_change_confirm")
	if refused != nil {
		return refused
	}

	result, err := k.confirmChange(r, change, tokenOf(r))
	if err != nil {
		return web.Fail(err)
	}

	status := "email-change-invalid"
	switch result {
	case confirmationApplied:
		status = "email-changed"
	case confirmationNeedsOtherAddress:
		status = "email-change-confirmed"
	}

	redirect := k.loginURL(r)
	if hasGuard(r) && auth.Check(r) {
		redirect = k.config.Home
	}

	return statusResponse(r, status, nil, redirect)
}

// revertEmailChange answers POST /email-changes/{change}/revert, as the
// PHP package's EmailChangeController::revert(): on to reset the password
// where the application has that, else the login page.
func (k *Keyring[U]) revertEmailChange(r *web.Request) *web.Response {
	change, refused := k.changeFromLink(r, "email_change_revert")
	if refused != nil {
		return refused
	}

	reverted, err := k.revertChange(r, change, tokenOf(r))
	if err != nil {
		return web.Fail(err)
	}
	if !reverted {
		return statusResponse(r, "email-change-invalid", nil, k.loginURL(r))
	}

	redirect := k.loginURL(r)
	if routed, err := urls.Route(r, "password.request"); err == nil {
		redirect = routed
	}

	return statusResponse(r, "email-change-reverted", nil, redirect)
}

// changeOwner is the account a change is for.
func (k *Keyring[U]) changeOwner(change *pendingChange) account {
	return account{id: change.Owner, kind: k.config.AuthenticatableType, sessionKind: k.config.SessionUserType}
}

// confirmChange confirms from either address, as the PHP package's
// EmailChanges::confirm(). Once every address that has to has confirmed,
// the change applies, only if the address is still the one it was asked
// from and the new one is still free: otherwise it's cancelled. Applying
// it marks the new address verified in the same write, stops trusting the
// user's devices, and signs out the account's other sessions unless
// EmailChanges.SignOutOthers is off. The browser that confirmed keeps its
// own, on a new ID and record, only if it's signed in as the account.
//
// The press, the new address and the change marked applied are one
// transaction, under the lock on the user's sessions, the change's row and
// the user's, as the PHP package's row locks hold them: a failure part way
// leaves nothing changed, and the link working. An account that can't be
// loaded can't have the change applied, so the press isn't recorded either.
func (k *Keyring[U]) confirmChange(r *web.Request, change *pendingChange, token string) (confirmation, error) {
	owner := k.changeOwner(change)
	result := confirmationInvalid

	err := holding(r, owner, func(ctx context.Context, ended *[]endedRecord) error {
		return db.Transaction(ctx, func(ctx context.Context) error {
			locked, err := lockChange(ctx, k.config, change.ID)
			if err != nil || locked == nil {
				return err
			}
			user, err := k.findUser(ctx, owner.id)
			if err != nil || user == nil {
				return err
			}
			now := storedNow(ctx)
			if !locked.isPending(now) {
				return nil
			}

			// Either address may confirm first, so each branch keeps its
			// own time: the other may still be unset.
			var column string
			var at time.Time
			switch {
			case locked.matches(confirmToken, token):
				if locked.ConfirmedAt == nil {
					locked.ConfirmedAt = &now
				}
				column, at = "confirmed_at", *locked.ConfirmedAt
			case locked.matches(currentToken, token):
				if locked.CurrentConfirmedAt == nil {
					locked.CurrentConfirmedAt = &now
				}
				column, at = "current_confirmed_at", *locked.CurrentConfirmedAt
			default:
				return nil
			}
			if _, err := db.Table("keyring_pending_changes").Where("id", "=", locked.ID).Update(ctx, db.Values{column: at, "updated_at": now}); err != nil {
				return err
			}

			if !locked.isReady() {
				result = confirmationNeedsOtherAddress

				return nil
			}

			return holdingUserRow(ctx, owner, ended, func(ctx context.Context) error {
				applied, err := k.applyChange(ctx, owner, locked)
				if err == nil && applied {
					result = confirmationApplied
				}

				return err
			})
		})
	})
	if err != nil {
		return confirmationInvalid, err
	}

	fresh, err := findChange(r, k.config, change.ID)
	if err != nil {
		return result, err
	}

	switch result {
	case confirmationApplied:
		user, err := k.findUser(r, owner.id)
		if err != nil || user == nil || fresh == nil {
			return result, err
		}
		if err := k.afterChangeApplied(r, user, owner); err != nil {
			return result, err
		}

		return result, event.Dispatch(r, EmailChanged[U]{User: user, Change: fresh.event()})
	case confirmationInvalid:
		return result, k.refusedLink(r, "email_change_confirm", fresh, token, confirmToken, currentToken)
	}

	return result, nil
}

// applyChange applies a change that every address confirmed, as the PHP
// package's apply(), holding the user's row: only while the address is
// still the one the change was asked from, and the new one is still free.
// Otherwise it's cancelled, and its undo link stops working at once.
//
// The change is claimed (marked applied while it's still waiting) before
// the address is saved, so a cancellation that got in first leaves the
// address alone, and one that comes after finds it applied, reserving the
// old address and keeping its undo. An account that has the new address
// already, as an action of the application's that saved it outside the
// transaction before failing would leave it, has the change finished
// rather than cancelled, as the Rust crate does.
func (k *Keyring[U]) applyChange(ctx context.Context, owner account, change *pendingChange) (bool, error) {
	user, err := k.findUser(ctx, owner.id)
	if err != nil || user == nil {
		return false, err
	}

	now := storedNow(ctx)
	saved := emailOf(user)
	claim := func() (bool, error) {
		claimed, err := db.Table("keyring_pending_changes").
			Where("id", "=", change.ID).
			WhereNull("applied_at").WhereNull("cancelled_at").WhereNull("reverted_at").
			Update(ctx, db.Values{"applied_at": now, "revertable_until": now.Add(k.config.EmailChanges.RevertableFor).Truncate(time.Second), "updated_at": now})

		return claimed == 1, err
	}

	if normalizeUsername(saved) == normalizeUsername(change.Value) {
		claimed, err := claim()
		if err != nil || !claimed {
			return false, err
		}

		return true, k.distrustDevices(ctx, owner, nil)
	}

	taken := false
	if normalizeUsername(saved) == normalizeUsername(change.previous()) {
		if taken, err = k.emailTakenFor(ctx, user, change.Value); err != nil {
			return false, err
		}
	}
	if normalizeUsername(saved) != normalizeUsername(change.previous()) || taken {
		_, err := db.Table("keyring_pending_changes").
			Where("id", "=", change.ID).
			WhereNull("applied_at").WhereNull("cancelled_at").WhereNull("reverted_at").
			Update(ctx, db.Values{"cancelled_at": now, "updated_at": now})

		return false, err
	}

	claimed, err := claim()
	if err != nil || !claimed {
		return false, err
	}
	if err := k.saveAddress(ctx, user, change.Value, true); err != nil {
		return false, err
	}
	if err := k.forgetResetLinksOf(ctx, saved); err != nil {
		return false, err
	}

	return true, k.distrustDevices(ctx, owner, nil)
}

// saveAddress saves the user's address: through the action, when it saves
// addresses itself (SavesEmails), and otherwise with model.Update, the
// address and, for a new one that has just confirmed (verified), the
// time it was verified in one write, as the PHP package's forceFill()
// saves them, so no moment has the new address with the old one's
// verification. ctx lets the write through [Keyring.GuardChanges].
func (k *Keyring[U]) saveAddress(ctx context.Context, user *U, address string, verified bool) error {
	ctx = changingProtected(ctx)
	if saver, ok := k.emailValidator.(SavesEmails[U]); ok {
		return saver.SaveEmail(ctx, user, address, verified)
	}

	values := db.Values{k.config.Email: address}
	if verified {
		if _, has := reflect.TypeFor[U]().FieldByName("EmailVerifiedAt"); has {
			values["email_verified_at"] = storedNow(ctx)
		} else if field, has := reflect.TypeFor[U]().FieldByName("EmailVerified"); has && field.Type.Kind() == reflect.Bool {
			values["email_verified"] = true
		}
	}

	return model.Update(ctx, user, values)
}

// forgetResetLinksOf forgets the reset link an address was sent, once the
// account no longer has it, as the PHP package's HasKeyring forgets it
// when the user is saved with another address: a link sent before the
// address changed must not work again if it comes back, or for whoever
// gets it next. Only with resets on, as without them there may be no
// token table.
func (k *Keyring[U]) forgetResetLinksOf(ctx context.Context, address string) error {
	if !k.config.Features.ResetPasswords || address == "" {
		return nil
	}

	return forgetResetToken(ctx, address)
}

// afterChangeApplied signs out whoever else was signed in, as the PHP
// package's endOtherSessions(): they shouldn't keep the account once the
// address has moved. Other sessions end, unless EmailChanges.SignOutOthers
// is off. The browser that confirmed keeps its own, under a new ID and
// record, only if it's signed in as the account, and moves on even when
// the sign-out fails part way, whose failure is the one returned.
func (k *Keyring[U]) afterChangeApplied(r *web.Request, user *U, owner account) error {
	here := r.HasSession() && hasGuard(r)
	if here {
		signedIn := auth.User[U](r)
		here = signedIn != nil && idOf(signedIn) == owner.id
	}

	var signedOut error
	if k.config.EmailChanges.SignOutOthers {
		except := ""
		if here {
			except = recordOf(r)
		}
		_, signedOut = k.signOutEverywhere(r, user, except, reasonEmailChanged)
	}
	if !here {
		return signedOut
	}

	rotated := k.rotateSession(r, user)
	if signedOut != nil {
		if rotated != nil {
			laravel.Report(r, rotated)
		}

		return signedOut
	}

	return rotated
}

// refusedLink puts a link that did nothing on record against the account
// it was for, as the PHP package's refused(): token for a wrong token,
// ended for the right one to a change that's over (expired, cancelled,
// already used or undone). Said once the locks are let go, so the entry
// isn't rolled back with anything.
func (k *Keyring[U]) refusedLink(r *web.Request, link string, change *pendingChange, token string, tokens ...changeToken) error {
	reason := "token"
	var user *U
	if change != nil {
		for _, which := range tokens {
			if change.matches(which, token) {
				reason = "ended"
			}
		}
		found, err := k.findUser(r, change.Owner)
		if err != nil {
			return err
		}
		user = found
	}

	return event.Dispatch(r, LinkRefused[U]{User: user, Link: link, Reason: reason})
}

// revertChange is "this wasn't me", as the PHP package's
// EmailChanges::revert(): put the address back, close every later change,
// remove sign-in methods that weren't established when the change was
// asked for, and sign out everywhere. The address goes back even when it
// was a later change that moved it, since the link of an earlier,
// cancelled one still works. It reports whether the link was good.
//
// What it changes in the tables (the later changes, the address, the
// removed methods and the change marked undone, last) is one transaction
// under the lock on the user's sessions, the change's row and the user's,
// so a failure part way leaves the link working. With no account left
// there's nothing to undo, and the link isn't spent on saying there was.
// Once everyone is signed out, later changes are closed and new methods
// removed once more: a request that was under way while the undo ran
// either waited for the sign-out and was refused, or saved what it was
// saving before it, which the first look was too early to find. What was
// removed is announced once all of that is done.
func (k *Keyring[U]) revertChange(r *web.Request, change *pendingChange, token string) (bool, error) {
	owner := k.changeOwner(change)
	var removed []authenticator
	reverted := false

	err := holding(r, owner, func(ctx context.Context, ended *[]endedRecord) error {
		return db.Transaction(ctx, func(ctx context.Context) error {
			locked, err := lockChange(ctx, k.config, change.ID)
			if err != nil || locked == nil {
				return err
			}
			now := storedNow(ctx)
			if !locked.canRevert(now) || !locked.matches(revertToken, token) {
				return nil
			}
			if user, err := k.findUser(ctx, owner.id); err != nil || user == nil {
				return err
			}

			// Later changes are closed first, so none can move the address
			// once this has looked.
			if err := closeLaterChanges(ctx, k.config, owner, locked.ID); err != nil {
				return err
			}

			return holdingUserRow(ctx, owner, ended, func(ctx context.Context) error {
				user, err := k.findUser(ctx, owner.id)
				if err != nil || user == nil {
					return err
				}

				// Back to the old address when this change, or a later one,
				// moved it, and when the account has the new one anyway, as
				// a change that only got part of the way would leave it.
				replaced := emailOf(user)
				hasNew := normalizeUsername(replaced) == normalizeUsername(locked.Value)
				moved, err := movedAddress(ctx, k.config, owner, locked.ID)
				if err != nil {
					return err
				}
				if (hasNew || moved) && locked.PreviousValue != nil {
					if err := k.saveAddress(ctx, user, locked.previous(), false); err != nil {
						return err
					}
					if replaced != locked.previous() {
						if err := k.forgetResetLinksOf(ctx, replaced); err != nil {
							return err
						}
					}
				}

				gone, err := k.removeAuthenticatorsAddedSince(ctx, owner, k.unestablishedSince(ctx, locked))
				if err != nil {
					return err
				}
				removed = gone

				if _, err := db.Table("keyring_pending_changes").Where("id", "=", locked.ID).Update(ctx, db.Values{"reverted_at": now, "updated_at": now}); err != nil {
					return err
				}
				reverted = true

				return nil
			})
		})
	})
	if err != nil {
		return false, err
	}

	fresh, err := findChange(r, k.config, change.ID)
	if err != nil {
		return reverted, err
	}
	if !reverted {
		return false, k.refusedLink(r, "email_change_revert", fresh, token, revertToken)
	}

	user, err := k.findUser(r, owner.id)
	if err != nil || user == nil || fresh == nil {
		return true, err
	}

	if _, err := k.signOutEverywhere(r, user, "", reasonEmailChangeUndone); err != nil {
		return true, err
	}

	err = holding(r, owner, func(ctx context.Context, ended *[]endedRecord) error {
		return holdingUserRow(ctx, owner, ended, func(ctx context.Context) error {
			if err := closeLaterChanges(ctx, k.config, owner, fresh.ID); err != nil {
				return err
			}
			more, err := k.removeAuthenticatorsAddedSince(ctx, owner, k.unestablishedSince(ctx, fresh))
			removed = append(removed, more...)

			return err
		})
	})
	if err != nil {
		return true, err
	}

	// Each announced whatever happened to the one before, the first
	// failure returned.
	var failures firstFailure
	for _, gone := range removed {
		failures.note(r, event.Dispatch(r, AuthenticatorRemoved[U]{User: user, ID: gone.ID, Factor: gone.Factor, Name: gone.Name}))
	}
	failures.note(r, event.Dispatch(r, EmailChangeReverted[U]{User: user, Change: fresh.event()}))

	return true, failures.err
}

// closeLaterChanges closes the owner's changes asked for after this one,
// which whoever had the account made: their links mustn't move the
// address away again. ULIDs sort by when they were made.
func closeLaterChanges(ctx context.Context, cfg Config, owner account, id string) error {
	now := storedNow(ctx)
	_, err := emailChangesOf(cfg, owner).
		Where("id", ">", id).
		WhereNull("reverted_at").
		Update(ctx, db.Values{"cancelled_at": now, "revertable_until": now, "updated_at": now})

	return err
}

// movedAddress reports whether this change, or one asked for after it,
// moved the address and hasn't been undone.
func movedAddress(ctx context.Context, cfg Config, owner account, id string) (bool, error) {
	return emailChangesOf(cfg, owner).
		Where("id", ">=", id).
		WhereNotNull("applied_at").
		WhereNull("reverted_at").
		Exists(ctx)
}

// unestablishedSince is since when a sign-in method could be the work of
// whoever asked for the change, as the PHP package's unestablishedSince():
// it wasn't established yet when they asked, or it was added after their
// session signed in.
func (k *Keyring[U]) unestablishedSince(ctx context.Context, change *pendingChange) time.Time {
	asked := storedNow(ctx)
	if change.CreatedAt != nil {
		asked = *change.CreatedAt
	}
	since := asked.Add(-k.config.EmailChanges.EstablishedAfter)
	if change.SignedInAt != nil && change.SignedInAt.Before(since) {
		since = *change.SignedInAt
	}

	return since
}

// removeAuthenticatorsAddedSince removes the owner's authenticators added
// at since or later, confirmed or not, as the PHP package's query finds
// them, with the failures in a row counted against each. Recovery codes go
// too when what went was the last factor they recover, as they do when the
// user removes it: left behind, a code would stand where that factor
// stood. Neither the freeze holds these back, nor do they start one. It
// returns what went, for the caller to announce once its locks are let go.
func (k *Keyring[U]) removeAuthenticatorsAddedSince(ctx context.Context, owner account, since time.Time) ([]authenticator, error) {
	type row struct {
		ID        string     `db:"id"`
		Factor    string     `db:"factor"`
		Name      string     `db:"name"`
		CreatedAt *time.Time `db:"created_at"`
	}
	rows, err := db.Table("keyring_authenticators").
		Select("id", "factor", "name", "created_at").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		OrderBy("id").
		Get[row](ctx)
	if err != nil {
		return nil, err
	}

	var removed []authenticator
	for _, found := range rows {
		// One with no date is passed over, as the PHP package's query
		// passes it over.
		if found.CreatedAt == nil || found.CreatedAt.Before(since) {
			continue
		}
		removed = append(removed, authenticator{ID: found.ID, Factor: found.Factor, Name: found.Name})
	}
	if len(removed) == 0 {
		return nil, nil
	}
	if err := deleteAuthenticators(ctx, owner, removed); err != nil {
		return nil, err
	}

	left, err := loadAuthenticators(ctx, k.config, owner, false)
	if err != nil {
		return nil, err
	}
	if hasFactorToRecover(left) {
		return removed, nil
	}

	var codes []authenticator
	for _, a := range left {
		if a.Factor == "recovery" {
			codes = append(codes, a)
		}
	}
	if err := deleteAuthenticators(ctx, owner, codes); err != nil {
		return nil, err
	}

	return append(removed, codes...), nil
}
