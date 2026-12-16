package keyring

import (
	"cmp"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// Adding, renaming and removing a user's sign-in methods, and the rules
// that keep what's left usable, as the PHP package's AuthenticatorChanges.
// One change to a user's sign-in methods runs at a time: under the owner's
// lock and the user's row (the PHP package's RowLock::hold($user), which
// changes to their sessions and their password take too), so two can't
// each find the account unfrozen, or each count on the other's
// authenticator still being there.
//
// The freeze: for EstablishedAfter after a sign-in method is added (or a
// first password set from a session), and after one the account counted
// on is removed or replaced, its established sign-in methods and recovery
// codes can't be removed, replaced or renamed, so whoever got into a
// session can't add a factor of their own and then take away the owner's.
// A proof of an established method lets one change through (freeze_skips.go).

// The messages a change is refused with, as the PHP package's
// lang/en/keyring.php has them.
const (
	passwordToAddMessage    = "Enter your password to add this sign-in method."
	passwordToRemoveMessage = "Enter your password to remove your last second factor."
	lastFactorMessage       = "You need to keep at least one way to sign in that meets your account's security requirements."
	tooShortAloneMessage    = "Without a second factor your password needs at least :min characters. Change it first, then remove this."
)

// addedWithoutPassword is the meta key a factor saved without the password
// typed for it keeps, as the PHP package's ADDED_WITHOUT_PASSWORD: a copy
// of a session could have added it, so the policy never asks for it until
// it's established (reachable).
const addedWithoutPassword = "added_without_password"

// freeze is why the account's established sign-in methods and recovery
// codes can't be removed, replaced or renamed just now, and until when, as
// the PHP package's Freeze.
type freeze struct {
	// Reason is new-authenticator or recent-change, as FreezeReason names
	// them.
	Reason string
	// Until is when it lifts, in Unix seconds.
	Until int64
}

// message is what the user is told, with how long is left, rounded up, so
// it never says the wait is shorter than it is.
func (f freeze) message(now int64) string {
	left := humanSpan(f.Until - now)
	if f.Reason == "new-authenticator" {
		return "A sign-in method was added recently. To keep your account safe, your other sign-in methods and your recovery codes can't be removed, replaced or renamed for another " + left + ". The new one can still be removed."
	}

	return "A sign-in method or your recovery codes were removed or replaced recently. To keep your account safe, your other sign-in methods and recovery codes can't be removed, replaced or renamed for another " + left + "."
}

// humanSpan is a span as Carbon's diffForHumans() gives it with one part,
// rounded up, as the PHP package's Freeze asks: "1 week", "6 days", "23
// hours". Rounding up can make a whole one of the unit above (7 days is a
// week), which is then rounded up from the span itself.
func humanSpan(span int64) string {
	units := []struct {
		size int64
		name string
	}{
		{365 * 24 * 60 * 60, "year"}, {30 * 24 * 60 * 60, "month"}, {7 * 24 * 60 * 60, "week"},
		{24 * 60 * 60, "day"}, {60 * 60, "hour"}, {60, "minute"}, {1, "second"},
	}

	span = max(span, 1)
	at := len(units) - 1
	for i, unit := range units {
		if span >= unit.size {
			at = i

			break
		}
	}
	count := (span + units[at].size - 1) / units[at].size
	for at > 0 && count*units[at].size >= units[at-1].size {
		at--
		count = (span + units[at].size - 1) / units[at].size
	}

	if count == 1 {
		return "1 " + units[at].name
	}

	return strconv.FormatInt(count, 10) + " " + units[at].name + "s"
}

// frozenError is a change refused for the freeze, as the PHP package's
// SignInChangesFrozen: a validation error on authenticator, which JSON
// gets with the freeze and which factors could prove the change now.
type frozenError struct {
	freeze freeze
	// now is when it was refused, for the message.
	now int64
}

func (e *frozenError) Error() string {
	return e.freeze.message(e.now)
}

// passwordRequiredError is a factor added without the password typed for
// it, where it needs one, as the PHP package's PasswordRequired: a
// validation error on password.
type passwordRequiredError struct{}

func (passwordRequiredError) Error() string {
	return passwordToAddMessage
}

// managedOf is the authenticators of the factors the application has, as
// the PHP package's UserKeyring::all() has them: one of a factor Keyring
// for Go can't check, or that's turned off, isn't among them.
// ownedAmong is the user's authenticator with this ID among all, their
// confirmed ones, or else among their unconfirmed ones of the factors the
// application has, which are theirs to rename or remove too, as the PHP
// package's owned() finds any they own.
func (k *Keyring[U]) ownedAmong(ctx context.Context, owner account, all []authenticator, id string) (authenticator, bool, error) {
	if found, ok := find(all, id); ok {
		return found, true, nil
	}
	unconfirmed, err := loadUnconfirmed(ctx, k.config, owner)
	if err != nil {
		return authenticator{}, false, err
	}
	found, ok := find(managedOf(unconfirmed), id)

	return found, ok, nil
}

func managedOf(authenticators []authenticator) []authenticator {
	return slices.DeleteFunc(slices.Clone(authenticators), func(a authenticator) bool { return a.unknown })
}

// answersChallenges reports whether a factor is asked for at the challenge:
// every one but a link to an identity provider and a primary factor of the
// application's own (isPrimaryKey), which only start a sign in.
func answersChallenges(factor string) bool {
	return factor != "sso" && !isPrimaryKey(factor)
}

// isFactorKey reports whether adding the factor adds a factor of its own,
// rather than recovery codes or a step like an emailed code: what adding
// one takes the password for, and what comes with recovery codes.
func isFactorKey(cfg Config, factor string) bool {
	categories, _ := cfg.categoriesOf(factor)

	return factor != "recovery" && len(authenticating(categories)) > 0
}

// addsLikeAFactor reports whether adding the factor is guarded as adding a
// factor is, as the PHP package's addsLikeAFactor(): it's a factor, or a
// step to an address of its own, which whoever adds it chooses
// (authenticator.bringsItsOwnAddress).
func addsLikeAFactor(cfg Config, factor string) bool {
	categories, _ := cfg.categoriesOf(factor)

	return isFactorKey(cfg, factor) || authenticator{Factor: factor, proves: categories}.bringsItsOwnAddress()
}

// proofsOf is what the authenticators would prove now.
func proofsOf(ctx context.Context, authenticators []authenticator) []verification {
	now := unixNow(ctx)
	proofs := []verification{}
	for _, a := range authenticators {
		proofs = append(proofs, a.wouldProve(now))
	}

	return proofs
}

// hasSecondFactorIn reports whether the authenticators, recovery codes
// aside, could prove two kinds of factor, as the PHP package's
// UserKeyring::hasSecondFactor().
func hasSecondFactorIn(ctx context.Context, authenticators []authenticator) bool {
	return aal2().isMetBy(proofsOf(ctx, withoutFallbacks(authenticators)))
}

// hasFactorToRecover reports whether there's a factor of its own, asked
// for at the challenge, for recovery codes to stand in for, as the PHP
// package's UserKeyring::hasFactorToRecover(). One of a factor Keyring for
// Go can't check (uncheckedFactors) counts, as the PHP package would most
// likely count it.
func hasFactorToRecover(authenticators []authenticator) bool {
	return slices.ContainsFunc(authenticators, func(a authenticator) bool {
		return (a.isFactor() || mayBeFactor(a)) && answersChallenges(a.Factor)
	})
}

// mayBeFactor reports whether it's of a factor Keyring for Go can't check,
// or that's turned off, which the PHP package may count as a factor: a
// security key, say, or passkeys turned off here. What it can't tell
// apart, it takes to be one, so the freeze and the recovery codes that go
// with the last factor fail closed. Never an emailed code, which goes to
// the account's own address, nor a link to an identity provider, which
// only starts a sign in.
func mayBeFactor(a authenticator) bool {
	return a.unknown && !a.virtual && a.Factor != "recovery" && a.Factor != "email-code" && answersChallenges(a.Factor)
}

// uncheckedFactors are the user's authenticators of factors Keyring for Go
// can't check, or that are turned off, that the PHP package may count as
// factors (mayBeFactor): left out of what can be listed, renamed or
// removed here (managedOf), but not out of the freeze, nor out of what
// recovery codes back up.
func uncheckedFactors(ctx context.Context, cfg Config, owner account) ([]authenticator, error) {
	all, err := loadAuthenticators(ctx, cfg, owner, false)

	return slices.DeleteFunc(all, func(a authenticator) bool { return !mayBeFactor(a) }), err
}

// hasRecoveryCodes reports whether there's a set of recovery codes with
// codes left.
func hasRecoveryCodes(authenticators []authenticator) bool {
	return slices.ContainsFunc(authenticators, func(a authenticator) bool { return a.Factor == "recovery" && a.remaining > 0 })
}

// canSignIn reports whether one of them can start a sign in on its own, as
// the PHP package's UserKeyring::canSignIn(): the password, a passkey, a
// link to an identity provider, a row of a primary factor of the
// application's own, or the emailed code every user has while emailed
// codes sign in.
func canSignIn(authenticators []authenticator) bool {
	return slices.ContainsFunc(authenticators, func(a authenticator) bool {
		return startsSignIn(a.Factor) || a.virtual && a.Factor == "email-code"
	})
}

// ofFactor is the authenticators of one factor.
func ofFactor(authenticators []authenticator, factor string) []authenticator {
	var of []authenticator
	for _, a := range authenticators {
		if a.Factor == factor {
			of = append(of, a)
		}
	}

	return of
}

// without is the authenticators but those given.
func without(authenticators []authenticator, gone ...authenticator) []authenticator {
	return slices.DeleteFunc(slices.Clone(authenticators), func(a authenticator) bool {
		return slices.ContainsFunc(gone, func(g authenticator) bool { return g.ID == a.ID })
	})
}

// established is the authenticators the account has had long enough to
// count on.
func established(ctx context.Context, cfg Config, authenticators []authenticator) []authenticator {
	return slices.DeleteFunc(slices.Clone(authenticators), func(a authenticator) bool { return !a.isEstablished(ctx, cfg.EstablishedAfter) })
}

// needsPasswordFor reports whether adding a factor to an account with
// these takes the password, as the PHP package's needsPasswordFor(): it
// has an established password and no established second factor. A
// recent verification doesn't count, since whoever copied the session has
// that too.
func needsPasswordFor(ctx context.Context, cfg Config, authenticators []authenticator) bool {
	kept := established(ctx, cfg, authenticators)

	return len(ofFactor(kept, "password")) > 0 && !hasSecondFactorIn(ctx, kept)
}

// countedOn reports whether the account counts on the authenticator, as
// the PHP package's countedOn(): a factor, or recovery codes with some
// left, that it has had for EstablishedAfter, or a step to an address of
// its own it has had that long, which the owner's sign ins go through as
// they would a factor. Not an emailed code, which isn't a factor and goes
// to the account's own address.
func countedOn(ctx context.Context, cfg Config, a authenticator) bool {
	return a.isEstablished(ctx, cfg.EstablishedAfter) && (len(authenticating(a.categories())) > 0 || a.bringsItsOwnAddress())
}

// leftAfter is what's left once the authenticator is removed, and the
// recovery codes that go with it, as the PHP package's leftAfter(): they're
// only useful while there's a second factor to recover.
func leftAfter(authenticators []authenticator, removed authenticator) ([]authenticator, []authenticator) {
	remaining := without(authenticators, removed)
	var cascade []authenticator
	if !hasFactorToRecover(remaining) {
		cascade = ofFactor(remaining, "recovery")
	}

	return without(remaining, cascade...), cascade
}

// leavesNoSecondFactor reports whether removing it leaves the account with
// no second factor.
func leavesNoSecondFactor(ctx context.Context, authenticators []authenticator, removed authenticator) bool {
	left, _ := leftAfter(authenticators, removed)

	return hasSecondFactorIn(ctx, authenticators) && !hasSecondFactorIn(ctx, left)
}

// find is the authenticator with the ID, among those given.
func find(authenticators []authenticator, id string) (authenticator, bool) {
	at := slices.IndexFunc(authenticators, func(a authenticator) bool { return !a.virtual && a.ID == id })
	if at < 0 {
		return authenticator{}, false
	}

	return authenticators[at], true
}

// managedAuthenticators are the user's authenticators of the factors the
// application has.
func (k *Keyring[U]) managedAuthenticators(ctx context.Context, user *U) ([]authenticator, error) {
	all, err := loadAuthenticators(ctx, k.config, accountOf(k.config, user), k.hasPassword(ctx, user))

	return k.hinted(user, managedOf(all)), err
}

// frozen is why the account is frozen, and until when, or nil when it
// isn't, as the PHP package's frozen(): for EstablishedAfter after a
// sign-in method that isn't established yet was added (a first password
// set from a session among them), and after one it counted on was removed
// or replaced. The later of the two stands.
func (k *Keyring[U]) frozen(ctx context.Context, owner account, authenticators []authenticator) (*freeze, error) {
	after := seconds(k.config.EstablishedAfter)
	now := unixNow(ctx)

	var found *freeze
	consider := func(reason string, at int64) {
		if until := at + after; until > now && (found == nil || until >= found.Until) {
			found = &freeze{Reason: reason, Until: until}
		}
	}

	// A factor Keyring for Go can't check, added by the PHP side, freezes
	// the account as it would there.
	unchecked, err := uncheckedFactors(ctx, k.config, owner)
	if err != nil {
		return nil, err
	}
	newer := func(a authenticator) bool {
		if mayBeFactor(a) {
			return a.CreatedAt != nil && a.CreatedAt.After(date.Now(ctx).Add(-k.config.EstablishedAfter))
		}

		return !a.isEstablished(ctx, k.config.EstablishedAfter)
	}

	var added *int64
	for _, a := range append(slices.Clone(authenticators), unchecked...) {
		if a.Factor == "recovery" || !newer(a) || a.CreatedAt == nil {
			continue
		}
		at := a.CreatedAt.Unix()
		if added == nil || at > *added {
			added = &at
		}
	}
	if added != nil {
		consider("new-authenticator", *added)
	}

	changed, err := signInChangesOf(owner).Value[*time.Time](ctx, "changed_at")
	if _, none := errors.AsType[*db.NotFoundError](err); !none && err != nil {
		return nil, err
	}
	if changed != nil {
		consider("recent-change", changed.Unix())
	}

	return found, nil
}

// ensureMayLose reports whether losing these takes something the account
// counts on, and refuses it while the account is frozen, unless
// ignoreFreeze, as the PHP package's ensureMayLose().
func (k *Keyring[U]) ensureMayLose(ctx context.Context, owner account, authenticators, lost []authenticator, ignoreFreeze bool) (bool, error) {
	destructive := slices.ContainsFunc(lost, func(a authenticator) bool { return countedOn(ctx, k.config, a) })
	if !destructive || ignoreFreeze {
		return destructive, nil
	}

	found, err := k.frozen(ctx, owner, authenticators)
	if err != nil {
		return false, err
	}
	if found != nil {
		return false, &frozenError{freeze: *found, now: unixNow(ctx)}
	}

	return true, nil
}

// recordChange starts the freeze over, as the PHP package's
// recordChange(): the account just lost something it counted on.
func recordChange(ctx context.Context, owner account) error {
	now := storedNow(ctx)
	exists, err := signInChangesOf(owner).Exists(ctx)
	if err != nil {
		return err
	}
	if exists {
		_, err := signInChangesOf(owner).Update(ctx, db.Values{"changed_at": now, "updated_at": now})

		return err
	}

	return db.Table("keyring_sign_in_changes").Insert(ctx, db.Values{
		"id":                   newULID(),
		"authenticatable_type": owner.kind,
		"authenticatable_id":   owner.id,
		"changed_at":           now,
		"created_at":           now,
		"updated_at":           now,
	})
}

// deleteAuthenticators takes authenticators off the account, with the
// failures in a row counted against them, as the PHP package's model
// forgets them when one is deleted.
func deleteAuthenticators(ctx context.Context, owner account, gone []authenticator) error {
	var ids []string
	for _, a := range gone {
		if !a.virtual {
			ids = append(ids, a.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}

	_, err := db.Table("keyring_authenticators").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		WhereIn("id", ids).
		Delete(ctx)
	if err != nil {
		return err
	}
	_, err = db.Table("keyring_failure_counts").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		WhereIn("authenticator", ids).
		Delete(ctx)

	return err
}

// insertAuthenticator stores a new authenticator, confirmed now, as the
// PHP package's save() does, and returns it as it's loaded. The secret is
// encrypted as the PHP package's encrypted cast keeps it, and the name
// scrubbed of what isn't valid text and of NULs, as its mutator does.
func (k *Keyring[U]) insertAuthenticator(ctx context.Context, owner account, new adding, isDefault bool) (authenticator, error) {
	now := storedNow(ctx)
	row := storedAuthenticator{
		authenticator: authenticator{
			ID: newULID(), Factor: new.Factor, Name: scrubbedName(new.Name), CreatedAt: &now, IsDefault: isDefault,
			CredentialID: new.CredentialID, Transports: new.Transports, Attestation: new.Attestation,
		},
		Type: owner.kind, ConfirmedAt: &now,
	}

	values := db.Values{
		"id":                   row.ID,
		"authenticatable_type": owner.kind,
		"authenticatable_id":   owner.id,
		"factor":               row.Factor,
		"name":                 row.Name,
		"is_default":           isDefault,
		"confirmed_at":         now,
		"created_at":           now,
		"updated_at":           now,
	}
	if new.Secret != nil {
		encrypted, err := crypt.EncryptString(ctx, *new.Secret)
		if err != nil {
			return authenticator{}, err
		}
		values["secret"], row.Secret = encrypted, &encrypted
	}
	if len(new.Meta) > 0 {
		meta, err := phpJSON(new.Meta)
		if err != nil {
			return authenticator{}, err
		}
		values["meta"], row.Meta = meta, &meta
	}
	if new.CredentialID != nil {
		values["credential_id"] = *new.CredentialID
		values["public_key"] = new.PublicKey
		values["sign_count"] = new.SignCount
		values["aaguid"] = new.AAGUID
		values["attestation"] = new.Attestation
		values["transports"] = new.Transports
	}

	if err := db.Table("keyring_authenticators").Insert(ctx, values); err != nil {
		return authenticator{}, err
	}

	return row.read(ctx, k.config), nil
}

// scrubbedName is a name as the PHP package's model keeps one: valid
// UTF-8, without NUL characters.
func scrubbedName(name string) string {
	if !utf8.ValidString(name) {
		name = scrubbed(name)
	}

	return string(slices.DeleteFunc([]rune(name), func(r rune) bool { return r == 0 }))
}

// stillSignedIn refuses a change for a session that has ended, or a user
// who's gone, since the request began, as the PHP package's
// Sessions::whileSignedIn() checks once the user's row is held: one ended
// while the request ran (signed out everywhere from another browser, say)
// changes nothing. A record that's still on counts, as in the Rust crate:
// idling out is AuthenticateSession's to decide, before the request gets
// here.
func (k *Keyring[U]) stillSignedIn(ctx context.Context, r *web.Request, owner account) error {
	user, err := k.findUser(ctx, owner.id)
	if err != nil {
		return err
	}
	if user == nil {
		return auth.ErrUnauthenticated
	}

	id := recordOf(r)
	if id == "" {
		return nil
	}
	record, err := findSession(ctx, id)
	if err != nil {
		return err
	}
	if record == nil || record.RevokedAt != nil || record.ReplacedBy != nil || record.ExpiresAt <= unixNow(ctx) || !record.belongsTo(owner) {
		return auth.ErrUnauthenticated
	}

	return nil
}

// changing runs a change to the owner's sign-in methods under the owner's
// lock and the user's row, as the Rust crate's changes::holding().
func changing(ctx context.Context, owner account, change func(ctx context.Context) error) error {
	return holding(ctx, owner, func(ctx context.Context, ended *[]endedRecord) error {
		return holdingUserRow(ctx, owner, ended, change)
	})
}

// added is what addAuthenticator saved: the new authenticator, and the
// recovery codes made with it, to show once.
type added struct {
	authenticator authenticator
	codes         []string
}

// addAuthenticator saves a newly confirmed authenticator, as the PHP
// package's AuthenticatorChanges::add(). A factor the user may have one of
// (recovery codes) replaces the old one, the first sign-in method becomes
// the default, and the first factor of its own comes with recovery codes
// (as does one added once they've run out), whose codes are returned to
// show once. A link to an identity provider is never the default.
//
// Replacing recovery codes or a factor the account counts on is refused
// while the account is frozen, unless ignoreFreeze (a request that proved
// an established method for this change), and freezes it in turn. A
// factor added to an account with no established second factor needs the
// password typed for it (passwordConfirmed); one saved without it is
// marked added_without_password. The session that asked has to still be
// signed in when it's saved.
//
// Once it's saved, a listener that fails (AuthenticatorAdded's, say) is
// returned with what was saved, so the caller still sees to what follows a
// new sign-in method.
func (k *Keyring[U]) addAuthenticator(r *web.Request, user *U, new adding, ignoreFreeze, passwordConfirmed bool) (*added, error) {
	owner := accountOf(k.config, user)
	isRecovery := new.Factor == "recovery"

	var set *RecoveryCodes
	var saved, savedSet *authenticator
	var replaced []authenticator
	var refused error
	err := changing(r, owner, func(ctx context.Context) error {
		addingAuthenticator(ctx)
		if err := k.stillSignedIn(ctx, r, owner); err != nil {
			return err
		}
		all, err := k.managedAuthenticators(ctx, user)
		if err != nil {
			return err
		}

		// Checked again here, where no other change can come between: a
		// factor that was established when the enrollment began may have
		// gone since.
		if !passwordConfirmed && addsLikeAFactor(k.config, new.Factor) && needsPasswordFor(ctx, k.config, all) {
			refused = passwordRequiredError{}

			return nil
		}

		// Decided here, where no other change can come between, rather than
		// before the lock as the PHP package does: a set made meanwhile, in
		// another request, is kept rather than replaced by one the user
		// never sees again.
		set = nil
		if !isRecovery && answersChallenges(new.Factor) && isFactorKey(k.config, new.Factor) && !hasRecoveryCodes(all) {
			made, err := k.GenerateRecoveryCodes(ctx)
			if err != nil {
				return err
			}
			set = &made
		}

		// A factor a user has one of (recovery codes, an emailed code)
		// replaces the old one.
		if !k.config.multiple(new.Factor) {
			replaced = ofFactor(all, new.Factor)
		}
		lost := slices.Clone(replaced)
		if set != nil {
			lost = append(lost, ofFactor(all, "recovery")...)
		}
		destructive, err := k.ensureMayLose(ctx, owner, all, lost, ignoreFreeze)
		if frozen, ok := errors.AsType[*frozenError](err); ok {
			refused = frozen

			return nil
		}
		if err != nil {
			return err
		}

		if !passwordConfirmed && addsLikeAFactor(k.config, new.Factor) {
			new.Meta = append(new.Meta, MetaField{Key: addedWithoutPassword, Value: true})
		}
		hasDefault := slices.ContainsFunc(all, func(a authenticator) bool {
			return !slices.ContainsFunc(replaced, func(old authenticator) bool { return old.ID == a.ID }) &&
				(a.IsDefault || !a.virtual && answersChallenges(a.Factor))
		})
		if !hasDefault && !isRecovery && answersChallenges(new.Factor) {
			type defaultRow struct {
				ID string `db:"id"`
			}
			storedDefaults, err := db.Table("keyring_authenticators").
				Select("id").
				Where("authenticatable_type", "=", owner.kind).
				Where("authenticatable_id", "=", owner.id).
				Where("is_default", "=", true).
				Get[defaultRow](ctx)
			if err != nil {
				return err
			}
			hasDefault = slices.ContainsFunc(storedDefaults, func(row defaultRow) bool {
				return !slices.ContainsFunc(replaced, func(old authenticator) bool { return old.ID == row.ID })
			})
		}

		return db.Transaction(ctx, func(ctx context.Context) error {
			if err := deleteAuthenticators(ctx, owner, replaced); err != nil {
				return err
			}
			// In the transaction, as the PHP package's add() has it, so a
			// method is never saved without it. New recovery codes are
			// upkeep, not a change of sign-in method. Any other new one may
			// be asked for at sign in, so browsers that signed in without it
			// stop counting as known for the rate limits until they sign in
			// again. Devices stay trusted unless something was replaced.
			if !isRecovery && len(replaced) > 0 {
				if err := k.distrustDevices(ctx, owner, nil); err != nil {
					return err
				}
			} else if !isRecovery {
				if err := forgetBrowsers(ctx, owner); err != nil {
					return err
				}
			}
			stored, err := k.insertAuthenticator(ctx, owner, new, !isRecovery && answersChallenges(new.Factor) && !hasDefault)
			if err != nil {
				return err
			}
			saved = &stored

			if set != nil {
				if err := deleteAuthenticators(ctx, owner, ofFactor(all, "recovery")); err != nil {
					return err
				}
				secret := set.Secret
				codes, err := k.insertAuthenticator(ctx, owner, adding{Factor: "recovery", Name: "Recovery codes", Secret: &secret}, false)
				if err != nil {
					return err
				}
				savedSet = &codes
			}

			if destructive {
				return recordChange(ctx, owner)
			}

			return nil
		})
	})
	if err != nil {
		if saved != nil && savedStill(r, saved.ID) {
			return &added{authenticator: *saved}, err
		}

		return nil, err
	}

	// Out here, once the lock's transaction is over: a log entry written
	// inside it would be rolled back with it.
	switch refused.(type) {
	case passwordRequiredError:
		return nil, errors.Join(event.Dispatch(r, EnrollmentRefused[U]{User: user, Factor: new.Factor, Reason: "password"}), invalidOn("password", passwordToAddMessage))
	case *frozenError:
		return nil, errors.Join(event.Dispatch(r, EnrollmentRefused[U]{User: user, Factor: new.Factor, Reason: "frozen"}), refused)
	}

	result := &added{authenticator: *saved}
	if isRecovery {
		err = event.Dispatch(r, RecoveryCodesGenerated[U]{User: user, ID: saved.ID})
	} else {
		err = event.Dispatch(r, AuthenticatorAdded[U]{User: user, ID: saved.ID, Factor: saved.Factor, Name: saved.Name})
	}
	if err == nil && savedSet != nil {
		err = event.Dispatch(r, RecoveryCodesGenerated[U]{User: user, ID: savedSet.ID})
	}
	if savedSet != nil {
		result.codes = set.Codes
	}

	return result, err
}

// addingAuthenticator runs in addAuthenticator once the owner's lock and
// the user's row are held, before anything is looked at, for a test to
// change something meanwhile.
var addingAuthenticator = func(context.Context) {}

// savedStill reports whether the authenticator is in the database, as the
// PHP package's stored() asks after a failure: a row inserted in a
// transaction that was then rolled back isn't.
func savedStill(ctx context.Context, id string) bool {
	exists, err := db.Table("keyring_authenticators").Where("id", "=", id).Exists(ctx)

	return err == nil && exists
}

// forgetBrowsers has the account's browsers stop counting as known for the
// rate limits until they sign in again, as the PHP package's
// Throttle::forgetBrowsers().
func forgetBrowsers(ctx context.Context, owner account) error {
	return markKnownSince(ctx, owner)
}

// updateAuthenticator renames an authenticator, or makes it (or stops it
// being) the default, as the PHP package's AuthenticatorChanges::update().
// Renaming one the account counts on is refused while the account is
// frozen, unless ignoreFreeze: a session could give the owner's key a name
// that makes it look like the one to remove, or its own the name of the
// owner's. Renaming a newer one, or choosing the default, always works.
// One removed since the request found it is a 404.
func (k *Keyring[U]) updateAuthenticator(r *web.Request, user *U, chosen authenticator, name *string, isDefault *bool, ignoreFreeze bool) (authenticator, error) {
	owner := accountOf(k.config, user)
	updated := chosen

	err := changing(r, owner, func(ctx context.Context) error {
		updatingAuthenticator(ctx)
		all, err := k.managedAuthenticators(ctx, user)
		if err != nil {
			return err
		}
		// Removed since the request found it: there's nothing to change,
		// where the PHP package would save its stale copy to no row and
		// answer that it did.
		current, ok, err := k.ownedAmong(ctx, owner, all, chosen.ID)
		if err != nil {
			return err
		}
		if !ok {
			return &web.Error{Status: http.StatusNotFound}
		}
		updated = current

		if name != nil && *name != updated.Name {
			if _, err := k.ensureMayLose(ctx, owner, all, []authenticator{updated}, ignoreFreeze); err != nil {
				return err
			}
		}

		return db.Transaction(ctx, func(ctx context.Context) error {
			now := storedNow(ctx)
			if isDefault != nil && *isDefault {
				_, err := db.Table("keyring_authenticators").
					Where("authenticatable_type", "=", owner.kind).
					Where("authenticatable_id", "=", owner.id).
					Where("is_default", "=", true).
					Where("id", "!=", updated.ID).
					Update(ctx, db.Values{"is_default": false, "updated_at": now})
				if err != nil {
					return err
				}
			}

			values := db.Values{"updated_at": now}
			if name != nil {
				updated.Name = scrubbedName(*name)
				values["name"] = updated.Name
			}
			if isDefault != nil {
				updated.IsDefault = *isDefault
				values["is_default"] = *isDefault
			}
			_, err := db.Table("keyring_authenticators").Where("id", "=", updated.ID).Update(ctx, values)

			return err
		})
	})

	return updated, err
}

// updatingAuthenticator runs in updateAuthenticator once the owner's lock
// and the user's row are held, before anything is looked at, for a test to
// change something meanwhile.
var updatingAuthenticator = func(context.Context) {}

// removal is how a removal went under the lock.
type removal int

const (
	// undecided is a removal that failed before it was decided.
	undecided removal = iota
	removed
	notOwned
	keptFrozen
	keptLast
)

// removeAuthenticator removes one of the user's authenticators, unless that
// would leave them unable to sign in the way their policy asks, as the PHP
// package's AuthenticatorChanges::remove(). Removing the last second
// factor takes the password, which on its own has to be long enough
// (Passwords.MinWithoutMFA), and its recovery codes go with it. Removing
// one the account counts on is refused while it's frozen, unless
// ignoreFreeze, and freezes it in turn; one that isn't established can
// always go, so the owner can remove one someone else added. Every device
// stops being trusted.
//
// Someone else's, or one that never was, is the 404 a missing one gets,
// and goes on record (AccessRefused).
func (k *Keyring[U]) removeAuthenticator(r *web.Request, user *U, id, password string, ignoreFreeze bool) error {
	owner := accountOf(k.config, user)

	// A password given is checked before the lock, so a wrong one stays
	// counted whatever happens to the removal: the lock's transaction
	// would roll the count back with it. One that's missing is asked for
	// once the removal is otherwise allowed.
	passwordChecked := false
	checkedHash := ""
	if password != "" {
		all, err := k.managedAuthenticators(r, user)
		if err != nil {
			return err
		}
		if owned, ok := find(all, id); ok && leavesNoSecondFactor(r, all, owned) {
			if passwordChecked, err = k.passwordStandsAlone(r, user, password); err != nil {
				return err
			}
			if passwordChecked {
				checkedHash = k.passwordOf(r, user)
			}
		}
	}

	var outcome removal
	var gone authenticator
	var refusal error
	err := changing(r, owner, func(ctx context.Context) error {
		removingAuthenticator(ctx)
		// The user as they are now, under the lock: a password set or
		// removed since the request loaded them is the one that counts.
		locked, err := k.findUser(ctx, owner.id)
		if err != nil {
			return err
		}
		if locked == nil {
			return auth.ErrUnauthenticated
		}
		all, err := k.managedAuthenticators(ctx, locked)
		if err != nil {
			return err
		}
		// An unconfirmed one is the user's to remove too, gauged against
		// the confirmed ones.
		found, ok, err := k.ownedAmong(ctx, owner, all, id)
		if err != nil {
			return err
		}
		if !ok {
			outcome = notOwned

			return nil
		}
		gone = found

		destructive, err := k.ensureMayLose(ctx, owner, all, []authenticator{found}, ignoreFreeze)
		if frozen, ok := errors.AsType[*frozenError](err); ok {
			outcome, refusal = keptFrozen, frozen

			return nil
		}
		if err != nil {
			return err
		}

		// The recovery codes stay while a factor Keyring for Go can't
		// check is left for them to back up, as the PHP package would see
		// it. What's left is then asked about as Keyring for Go knows it.
		unchecked, err := uncheckedFactors(ctx, k.config, owner)
		if err != nil {
			return err
		}
		left, cascade := leftAfter(append(slices.Clone(all), unchecked...), found)
		left = managedOf(left)

		// As the PHP package asks it, about a sign in Keyring knows
		// nothing of: what's left has to start a sign in, and meet a
		// policy that isn't only for those who have what it asks. The
		// policy is asked about the user as the lock found them.
		asked := k.ask(ctx, locked, unknownAttempt())
		if !canSignIn(left) || !asked.IfEnrolled && !asked.isMetBy(proofsOf(ctx, left)) {
			outcome = keptLast

			return nil
		}

		// Without a password checked above against the current password hash,
		// removing what's now the last second factor asks for one. Decided
		// here, where no other change can come between.
		lockedHash := k.passwordOf(ctx, locked)
		samePassword := passwordChecked && checkedHash != "" && subtle.ConstantTimeCompare([]byte(checkedHash), []byte(lockedHash)) == 1
		if !samePassword && leavesNoSecondFactor(ctx, all, found) && lockedHash != "" {
			return invalidOn("password", passwordToRemoveMessage)
		}

		if err := k.take(ctx, owner, append([]authenticator{found}, cascade...), destructive); err != nil {
			return err
		}
		outcome = removed

		return nil
	})
	if err != nil {
		return err
	}

	// Refused out here, once the lock's transaction is over: a log entry
	// written inside it would be rolled back with it.
	switch outcome {
	case notOwned:
		if err := event.Dispatch(r, AccessRefused[U]{User: user, Resource: "authenticator", ID: id}); err != nil {
			return err
		}

		return &web.Error{Status: 404}
	case keptFrozen:
		return errors.Join(event.Dispatch(r, AuthenticatorRemovalRefused[U]{User: user, ID: gone.ID, Factor: gone.Factor, Name: gone.Name, Reason: "frozen"}), refusal)
	case keptLast:
		return errors.Join(event.Dispatch(r, AuthenticatorRemovalRefused[U]{User: user, ID: gone.ID, Factor: gone.Factor, Name: gone.Name, Reason: "last_factor"}), invalidOn("authenticator", lastFactorMessage))
	}

	return event.Dispatch(r, AuthenticatorRemoved[U]{User: user, ID: gone.ID, Factor: gone.Factor, Name: gone.Name})
}

// removingAuthenticator runs in removeAuthenticator once the owner's lock
// and the user's row are held, before anything is looked at, for a test to
// change something meanwhile.
var removingAuthenticator = func(context.Context) {}

// take deletes what a removal loses, with the failures in a row counted
// against it, stops trusting the user's devices, and starts the freeze over
// when the account counted on any of it. Distrusting the devices is part of
// the removal, as in the PHP package's transaction: when it fails, nothing
// is removed, and nothing is said to have been.
func (k *Keyring[U]) take(ctx context.Context, owner account, gone []authenticator, destructive bool) error {
	return db.Transaction(ctx, func(ctx context.Context) error {
		if err := deleteAuthenticators(ctx, owner, gone); err != nil {
			return err
		}
		if err := k.distrustDevices(ctx, owner, nil); err != nil {
			return err
		}
		if destructive {
			return recordChange(ctx, owner)
		}

		return nil
	})
}

// ForceRemoveAuthenticator removes one of the user's authenticators
// whatever the policy, the freeze and the password would say, as the PHP
// package's AuthenticatorChanges::forceRemove(), doing everything else
// Keyring's own removal does: its failures in a row and the recovery codes
// that only backed it up go with it, the user's devices stop being
// trusted, the freeze starts over when it was established, and
// AuthenticatorRemoved is dispatched for it, once, which writes the
// security log and emails the user. One of a factor Keyring for Go can't check goes
// too.
//
// It's for your own code once it knows who it's dealing with, such as
// after a password reset that should take away every other sign-in method:
// from a PasswordReset listener, or from your ResetsUserPasswords action
// itself, with the context it was given. Keyring runs that action under the
// lock on the user, and a removal inside it runs under that lock rather than
// waiting for it. Call it from the action itself, one call after another:
// removals run at once from goroutines aren't kept apart from each other,
// and one still running once the action has returned takes the lock again.
// Inside the action, AuthenticatorRemoved is dispatched, and the user
// emailed, while the reset or change still holds the lock, before its
// transaction commits: if the action then fails, the removal rolls back
// with it on PostgreSQL and MySQL, but the email may already have gone. A
// PasswordReset listener emails only once the reset has gone through.
// Never for a user's say-so: DELETE /user/authenticators/{authenticator} is
// for that.
//
// It returns what was removed, recovery codes that went with it included,
// each as the AuthenticatorRemoved that names it, of which only the first
// is dispatched; none for an ID that isn't one of the user's.
func (k *Keyring[U]) ForceRemoveAuthenticator(ctx context.Context, user *U, id string) ([]AuthenticatorRemoved[U], error) {
	owner := accountOf(k.config, user)

	var gone []authenticator
	err := changing(ctx, owner, func(ctx context.Context) error {
		all, err := loadAuthenticators(ctx, k.config, owner, k.hasPassword(ctx, user))
		if err != nil {
			return err
		}
		// Any stored row goes too — unconfirmed ones and dormant email-code
		// rows alike — gauged against the confirmed ones.
		stored, err := loadAllStored(ctx, k.config, owner)
		if err != nil {
			return err
		}
		found, ok := find(stored, id)
		if !ok {
			return nil
		}

		// Ignoring the freeze, it only says whether this starts it over. One
		// of a factor Keyring for Go can't check can't say whether it was
		// counted on, so it's taken to be, as the freeze fails closed.
		destructive, err := k.ensureMayLose(ctx, owner, all, []authenticator{found}, true)
		if err != nil {
			return err
		}
		destructive = destructive || found.unknown
		_, cascade := leftAfter(all, found)
		gone = append([]authenticator{found}, cascade...)

		return k.take(ctx, owner, gone, destructive)
	})
	if err != nil {
		return nil, err
	}

	removed := []AuthenticatorRemoved[U]{}
	for _, a := range gone {
		removed = append(removed, AuthenticatorRemoved[U]{User: user, ID: a.ID, Factor: a.Factor, Name: a.Name})
	}
	// Announced once this removal's lock and transaction are over, or,
	// inside a password action that holds the lock, while the action's
	// change or reset still holds it, before its transaction commits; and
	// once, as any removal is: the recovery codes that went with it go
	// unannounced, as they do when the user removes it.
	if len(removed) > 0 {
		if err := event.Dispatch(ctx, removed[0]); err != nil {
			return removed, err
		}
	}

	return removed, nil
}

// ForceRemoveAllAuthenticators removes every one of the user's
// authenticators, as ForceRemoveAuthenticator removes each: one at a time,
// each under the lock on its own. It may be called from the same places,
// the same way.
func (k *Keyring[U]) ForceRemoveAllAuthenticators(ctx context.Context, user *U) ([]AuthenticatorRemoved[U], error) {
	return k.forceRemoveEach(ctx, user, func(authenticator) bool { return true })
}

// ForceRemoveAuthenticators removes every one of the user's authenticators
// of a factor, such as "sso" for the accounts linked at identity providers,
// as ForceRemoveAuthenticator removes each: one at a time, each under the
// lock on its own. An empty factor is refused, as a mistake rather than
// every one: ForceRemoveAllAuthenticators removes every one.
func (k *Keyring[U]) ForceRemoveAuthenticators(ctx context.Context, user *U, factor string) ([]AuthenticatorRemoved[U], error) {
	if factor == "" {
		return nil, errors.New("keyring: ForceRemoveAuthenticators needs a factor; use ForceRemoveAllAuthenticators to remove every one")
	}

	return k.forceRemoveEach(ctx, user, func(a authenticator) bool { return a.Factor == factor })
}

// forceRemoveEach removes each of the user's authenticators chosen picks,
// as ForceRemoveAuthenticator removes it.
func (k *Keyring[U]) forceRemoveEach(ctx context.Context, user *U, chosen func(authenticator) bool) ([]AuthenticatorRemoved[U], error) {
	owner := accountOf(k.config, user)
	all, err := loadAllStored(ctx, k.config, owner)
	if err != nil {
		return nil, err
	}

	// Recovery codes last, so they go with the last factor they back up,
	// as they would if the user removed it, rather than on their own.
	slices.SortStableFunc(all, func(a, b authenticator) int {
		return cmp.Compare(boolInt(a.Factor == "recovery"), boolInt(b.Factor == "recovery"))
	})

	removed := []AuthenticatorRemoved[U]{}
	for _, a := range all {
		if a.virtual || !chosen(a) {
			continue
		}
		gone, err := k.ForceRemoveAuthenticator(ctx, user, a.ID)
		removed = append(removed, gone...)
		if err != nil {
			return removed, err
		}
	}

	return removed, nil
}

// passwordStandsAlone checks the password typed to remove the last second
// factor, as the PHP package's ensurePasswordStandsAlone(): under the
// password's rate limits, as a step-up's would be, a wrong one counting as
// a failed password, and long enough to stand on its own
// (Passwords.MinWithoutMFA). It reports false for a user with no password
// to sign in with.
func (k *Keyring[U]) passwordStandsAlone(r *web.Request, user *U, password string) (bool, error) {
	if !k.hasPassword(r, user) {
		return false, nil
	}

	right, err := k.checkPassword(r, user, password, "password")
	if err != nil {
		return false, err
	}
	if !right {
		return false, refusedBecause(ReasonInvalidProof, "password", passwordToRemoveMessage)
	}

	if minimum := k.config.Passwords.MinWithoutMFA; utf8.RuneCountInString(normalizePassword(password)) < minimum {
		return false, invalidOn("password", fmt.Sprintf("Without a second factor your password needs at least %d characters. Change it first, then remove this.", minimum))
	}

	return true, nil
}

// confirmPasswordToAdd checks the password typed for adding the factor, as
// the PHP package's confirmPassword(): a missing one asks for it, and a
// wrong one is "The password is incorrect.", each written as
// enrollment_refused. A refusal by the password's limits is answered as
// it is.
func (k *Keyring[U]) confirmPasswordToAdd(r *web.Request, user *U, factor string, input map[string]any) error {
	password, _ := input["password"].(string)
	if password == "" {
		return errors.Join(event.Dispatch(r, EnrollmentRefused[U]{User: user, Factor: factor, Reason: "password"}), invalidOn("password", passwordToAddMessage))
	}

	right, err := k.checkPassword(r, user, password, "password")
	if err != nil {
		return err
	}
	if !right {
		return errors.Join(event.Dispatch(r, EnrollmentRefused[U]{User: user, Factor: factor, Reason: "password"}), refusedBecause(ReasonInvalidProof, "password", wrongCurrentMessage))
	}

	return nil
}

// checkPassword checks the password inside a request that does something
// else, as the PHP package's FactorCheck does for it: under the password's
// rate limits for a confirm, a wrong one counted and logged as a failed
// password would be at a step-up, and a lockout an error on field.
func (k *Keyring[U]) checkPassword(r *web.Request, user *U, password, field string) (bool, error) {
	shown := authenticator{ID: "password", Factor: "password", Name: "Password", virtual: true}
	checking := newAttempt(r, k.config, purposeConfirm, user, nil, aal1())
	proof, err := k.factorCheck(r, user, &checking, "password", []authenticator{shown}, map[string]any{"password": password}, field)

	return proof != nil, err
}

// factorCheck checks one factor inside a request that does something else,
// as the PHP package's FactorCheck::check(): the password that adds a first
// second factor, or the key that makes a change while the account is
// frozen. It runs under the factor's rate limits, for a confirm, the first
// of candidates shown, and a failure counts and goes on record as a
// step-up's would (FactorFailed, AccountLocked when it locks a factor that
// starts a sign in). A refusal by the limits is an error on field, logged
// as a Lockout. It returns what the answer proved, when it was one of
// candidates', or nil.
func (k *Keyring[U]) factorCheck(r *web.Request, user *U, checking *attempt, factor string, candidates []authenticator, input map[string]any, field string) (*verification, error) {
	verify, ok := challengeVerifiers[U](k.config)[factor]
	if !ok || len(candidates) == 0 {
		return nil, nil
	}
	shown := candidates[0]
	owner := accountOf(k.config, user)

	known, err := k.knownBrowser(r, &owner)
	if err != nil {
		return nil, err
	}
	cleared, err := clearedMark(r, owner.key())
	if err != nil {
		return nil, err
	}
	limits := challengeLimits(k.config.Limits, k.config.Features.Devices, k.config.emailSignsIn(), factor, clientIP(r), owner, &shown, known, cleared)

	var proof *verification
	check := func() (bool, error) {
		proved, err := verify(k, r, user, checking, shown, candidates, input)
		if err != nil || proved == nil {
			return false, err
		}
		// A key may answer for another of the user's: it only counts when
		// that's one of these.
		if !slices.ContainsFunc(candidates, func(a authenticator) bool { return a.ID == proved.keyOf() }) {
			return false, nil
		}
		proof = proved

		return true, nil
	}
	failure := FactorFailed[U]{User: user, Factor: factor, Purpose: purposeConfirm}
	if !shown.virtual {
		failure.AuthenticatorID = shown.ID
	}
	onFailed := func(bool, *int64) error {
		var said error
		if suspected := checking.suspected; suspected != nil {
			checking.suspected = nil
			said = event.Dispatch(r, CloneSuspected[U]{User: user, Factor: suspected.Factor, AuthenticatorID: suspected.ID, Name: suspected.Name})
		}

		return errors.Join(said, event.Dispatch(r, failure))
	}

	throttled, err := throttle(r, limits, k.config.Limits, check, onFailed)
	if throttled.accountLocked && k.startsSignIn(factor) {
		err = errors.Join(err, event.Dispatch(r, AccountLocked[U]{User: user, Factor: factor}))
	}
	if err != nil {
		return nil, err
	}

	switch throttled.result {
	case failed:
		return nil, nil
	case lockedOut:
		if err := event.Dispatch(r, Lockout{Factor: factor, RetryAfter: throttled.retryAfter}); err != nil {
			return nil, err
		}

		reason, message := k.lockedOut(factor, throttled.retryAfter)

		return nil, throttledOn(r, field, reason, message)
	}

	return proof, nil
}

// markKnownSince is the mark that has the account's browsers stop counting
// as known until they sign in again, as distrustDevices sets it.
func markKnownSince(ctx context.Context, owner account) error {
	return cache.Put(ctx, markKey("known-since", owner.key()), unixNow(ctx), marksLast)
}

// presentedAt is a time as a page that manages sign-in methods shows it,
// as Carbon's toIso8601String(), or nil for none.
func presentedAt(at *time.Time) any {
	if at == nil {
		return nil
	}

	return iso8601(at.Unix())
}

// boolInt is 1 for true, for sorting by a condition.
func boolInt(b bool) int {
	if b {
		return 1
	}

	return 0
}
