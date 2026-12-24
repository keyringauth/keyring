package keyring

import (
	"context"
	"fmt"
	"slices"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
)

// The user's keyring and what the account counts on, as the PHP package's
// UserKeyring: every confirmed authenticator across the registered factors
// (with the password and emailed sign-in code as virtual authenticators),
// every stored row (including factors this application doesn't have), and
// the keyring_sign_in_changes record that dates a password set without
// typing the one before it and when the account last lost something it
// counted on.

// signInChangeRow is the user's row in keyring_sign_in_changes.
type signInChangeRow struct {
	ChangedAt     *time.Time `db:"changed_at"`
	PasswordSetAt *time.Time `db:"password_set_at"`
}

// loadSignInChange reads the owner's keyring_sign_in_changes row, or nil
// when there isn't one.
func loadSignInChange(ctx context.Context, owner account) (*signInChangeRow, error) {
	rows, err := signInChangesOf(owner).
		Select("changed_at", "password_set_at").
		Limit(1).
		Get[signInChangeRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}

	return &rows[0], nil
}

// userKeyring is everything a user can sign in with and what the account
// counts on, loaded once for a decision, as the PHP package's UserKeyring.
type userKeyring struct {
	cfg    Config
	all    []authenticator // registered confirmed authenticators, in offerOrder (with virtual password & email-code)
	stored []authenticator // all confirmed rows from keyring_authenticators (including unknown factors, no virtuals)
	change *signInChangeRow
	now    time.Time
}

// loadKeyring loads the user's confirmed authenticators and sign-in change
// record, failing closed on an authenticatable_type mismatch as
// loadAuthenticators does.
func loadKeyring(ctx context.Context, cfg Config, owner account, hasPassword bool) (userKeyring, error) {
	rows, err := db.Table("keyring_authenticators").
		Select("id", "authenticatable_type", "factor", "name", "meta", "created_at", "last_used_at", "is_default", "confirmed_at", "secret", "credential_id", "transports", "attestation").
		Where("authenticatable_id", "=", owner.id).
		OrderBy("id").
		Get[storedAuthenticator](ctx)
	if err != nil {
		return userKeyring{}, err
	}

	change, err := loadSignInChange(ctx, owner)
	if err != nil {
		return userKeyring{}, err
	}

	var stored, all []authenticator
	if hasPassword {
		var setAt *time.Time
		if change != nil {
			setAt = change.PasswordSetAt
		}
		all = append(all, authenticator{ID: "password", Factor: "password", Name: "Password", CreatedAt: setAt, virtual: true})
	}
	signsIn := cfg.emailSignsIn()
	if signsIn {
		all = append(all, emailSignInAuthenticator())
	}
	for _, row := range rows {
		if row.Type != owner.kind {
			return userKeyring{}, fmt.Errorf("%w: user %d has them under %q, but it's set to %q. Set it to the morph class the PHP package writes for this user model, or the user's second factor would be skipped", errAuthenticatableType, owner.id, row.Type, owner.kind)
		}
		if row.ConfirmedAt == nil {
			continue
		}
		read := row.read(ctx, cfg)
		stored = append(stored, read)
		if read.unknown || (signsIn && read.Factor == "email-code") {
			continue
		}
		all = append(all, read)
	}

	return userKeyring{
		cfg:    cfg,
		all:    offerOrder(all),
		stored: stored,
		change: change,
		now:    date.Now(ctx),
	}, nil
}

// keyringOf loads the user's keyring with address hints on emailed codes.
func (k *Keyring[U]) keyringOf(ctx context.Context, user *U) (userKeyring, error) {
	u, err := loadKeyring(ctx, k.config, accountOf(k.config, user), k.hasPassword(ctx, user))
	if err != nil {
		return userKeyring{}, err
	}
	u.all = k.hinted(user, u.all)

	return u, nil
}

// isSame reports whether two authenticators are the same: virtuals compare
// by factor, stored rows by ID, as the PHP package's UserKeyring::isSame().
func isSame(one, other authenticator) bool {
	if one.virtual || other.virtual {
		return one.virtual && other.virtual && one.Factor == other.Factor
	}

	return one.ID == other.ID
}

// unregistered returns the keys of factors the user has confirmed rows for
// that this application doesn't have.
func (u userKeyring) unregistered() []string {
	var factors []string
	for _, a := range u.stored {
		if a.unknown && !slices.Contains(factors, a.Factor) {
			factors = append(factors, a.Factor)
		}
	}

	return factors
}

// only returns a copy keeping only the authenticators in all that satisfy keep.
func (u userKeyring) only(keep func(authenticator) bool) userKeyring {
	next := u
	next.all = slices.DeleteFunc(slices.Clone(u.all), func(a authenticator) bool { return !keep(a) })

	return next
}

// without returns the keyring without the given authenticators.
func (u userKeyring) without(gone ...authenticator) userKeyring {
	if len(gone) == 0 {
		return u
	}
	next := u
	next.all = slices.DeleteFunc(slices.Clone(u.all), func(other authenticator) bool {
		return slices.ContainsFunc(gone, func(g authenticator) bool { return isSame(other, g) })
	})
	next.stored = slices.DeleteFunc(slices.Clone(u.stored), func(other authenticator) bool {
		return slices.ContainsFunc(gone, func(g authenticator) bool { return !g.virtual && other.ID == g.ID })
	})

	return next
}

// withoutPassword returns the keyring without the virtual password.
func (u userKeyring) withoutPassword() userKeyring {
	return u.only(func(a authenticator) bool { return a.Factor != "password" })
}

// withoutFallbacks returns the keyring without recovery codes.
func (u userKeyring) withoutFallbacks() userKeyring {
	return u.only(func(a authenticator) bool { return a.Factor != "recovery" })
}

// withoutNewRecoveryCodes returns the keyring without recovery codes that
// aren't established yet.
func (u userKeyring) withoutNewRecoveryCodes() userKeyring {
	return u.only(func(a authenticator) bool { return a.Factor != "recovery" || u.isEstablished(a) })
}

// of returns the authenticators in all of the given factor.
func (u userKeyring) of(factor string) []authenticator {
	return ofFactor(u.all, factor)
}

// find returns the non-virtual authenticator with id in all, if any.
func (u userKeyring) find(id string) (authenticator, bool) {
	return find(u.all, id)
}

// isEstablished reports whether the account has had a long enough to count
// on it, relative to u.now, as the PHP package's UserKeyring::isEstablished().
func (u userKeyring) isEstablished(a authenticator) bool {
	if !a.isFactor() && a.Factor != "recovery" && a.Factor != "password" && !a.bringsItsOwnAddress() {
		return true
	}

	return a.CreatedAt == nil || !a.CreatedAt.After(u.now.Add(-u.cfg.EstablishedAfter))
}

// established returns the keyring with only established authenticators.
func (u userKeyring) established() userKeyring {
	return u.only(u.isEstablished)
}

// lostAt returns when the account last lost something it counted on, or nil.
func (u userKeyring) lostAt() *time.Time {
	if u.change == nil {
		return nil
	}

	return u.change.ChangedAt
}

// provable returns what verifying each authenticator in all would prove at u.now.
func (u userKeyring) provable() []verification {
	now := u.now.Unix()
	proofs := make([]verification, 0, len(u.all))
	for _, a := range u.all {
		proofs = append(proofs, a.wouldProve(now))
	}

	return proofs
}

// canMeet reports whether u.all could together meet required.
func (u userKeyring) canMeet(required requirement) bool {
	return required.isMetBy(u.provable())
}

// hasSecondFactor reports whether u has a real second factor (recovery codes aside).
func (u userKeyring) hasSecondFactor() bool {
	return u.withoutFallbacks().canMeet(aal2())
}

// hasFactorToRecover reports whether u has a stored factor that answers challenges.
func (u userKeyring) hasFactorToRecover() bool {
	return slices.ContainsFunc(u.all, func(a authenticator) bool {
		return a.isFactor() && answersChallenges(a.Factor)
	})
}

// hasRecoveryCodes reports whether u has a recovery code set with codes left.
func (u userKeyring) hasRecoveryCodes() bool {
	return hasRecoveryCodes(u.all)
}

// canSignIn reports whether any authenticator in all can start a sign in on its own.
func (u userKeyring) canSignIn() bool {
	return slices.ContainsFunc(u.all, func(a authenticator) bool { return a.startsSignIn() })
}

// hasWayIn reports whether u has any way in, including an SSO link whose
// provider can't be built just now or might still be configured.
func (u userKeyring) hasWayIn() bool {
	return slices.ContainsFunc(u.all, func(a authenticator) bool { return a.isWayIn() })
}

// possessions returns everything in all (without recovery codes) that proves
// something the user has, in offerOrder.
func (u userKeyring) possessions() []authenticator {
	now := u.now.Unix()
	var list []authenticator
	for _, a := range u.withoutFallbacks().all {
		if slices.Contains(a.wouldProve(now).Categories, possession) {
			list = append(list, a)
		}
	}

	return list
}

// withPossessionsToAnswer drops possession authenticators that the page for
// purpose can't ask for, as the PHP package's UserKeyring::withPossessionsToAnswer().
func (u userKeyring) withPossessionsToAnswer(purpose string) userKeyring {
	now := u.now.Unix()

	return u.only(func(a authenticator) bool {
		return a.answers(purpose) || !slices.Contains(a.wouldProve(now).Categories, possession)
	})
}

// freshlyProvable drops authenticators that can never count toward a fresh
// verification (whose provedAt is unknownProvedAt).
func (u userKeyring) freshlyProvable() userKeyring {
	now := u.now.Unix()

	return u.only(func(a authenticator) bool {
		return a.wouldProve(now).provedAtIfKnown() != nil
	})
}

// addsFactorsWithPassword reports whether adding a factor takes the
// password typed for it: an established password and no established second factor.
func (u userKeyring) addsFactorsWithPassword() bool {
	est := u.established()

	return len(est.of("password")) > 0 && !est.hasSecondFactor()
}

// countsByItself reports whether a counts whatever else is on the account.
func (u userKeyring) countsByItself(a authenticator) bool {
	return a.Factor == "recovery" ||
		u.isEstablished(a) ||
		(!a.addedWithoutPassword() && u.addsFactorsWithPassword())
}

// counted returns the keyring with only what the account counts on, as the
// PHP package's UserKeyring::counted().
func (u userKeyring) counted() userKeyring {
	c := u.only(u.countsByItself)
	if c.hasWayIn() {
		return c
	}

	lostAt := u.lostAt()
	isFirst := func(a authenticator) bool {
		return a.CreatedAt != nil && (lostAt == nil || a.CreatedAt.Unix() >= lostAt.Unix())
	}

	var began *int64
	isPassword := false
	for _, a := range u.all {
		if !isFirst(a) || !a.isWayIn() {
			continue
		}
		ts := a.CreatedAt.Unix()
		if began == nil || ts < *began {
			began = &ts
			isPassword = a.Factor == "password"
		} else if ts == *began && a.Factor == "password" {
			isPassword = true
		}
	}

	return u.only(func(a authenticator) bool {
		if u.countsByItself(a) || a.CreatedAt == nil {
			return true
		}
		if began == nil || !isFirst(a) {
			return false
		}
		ts := a.CreatedAt.Unix()

		return ts < *began || (ts == *began && (!isPassword || a.Factor == "password"))
	})
}

// counts reports whether the account counts on a (one of counted()).
func (u userKeyring) counts(a authenticator) bool {
	return slices.ContainsFunc(u.counted().all, func(c authenticator) bool { return isSame(c, a) })
}

// countsOn reports whether losing a is a change to be careful after,
// refused while the account is frozen, as the PHP package's UserKeyring::countsOn().
func (u userKeyring) countsOn(a authenticator) bool {
	var isGuarded bool
	switch {
	case a.Factor == "sso":
		isGuarded = a.isWayIn()
	case a.bringsItsOwnAddress():
		isGuarded = true
	default:
		isGuarded = len(authenticating(a.wouldProve(u.now.Unix()).Categories)) > 0
	}

	return isGuarded && (u.isEstablished(a) || (!u.established().hasWayIn() && u.counts(a)))
}

// restsOnWhatItBeganWith reports whether the account's only way in is what
// it began with, and that stays when without go, as the PHP package's
// UserKeyring::restsOnWhatItBeganWith().
func (u userKeyring) restsOnWhatItBeganWith(without ...authenticator) bool {
	if u.only(u.countsByItself).hasWayIn() {
		return false
	}

	return slices.ContainsFunc(u.counted().all, func(c authenticator) bool {
		return c.isWayIn() && !slices.ContainsFunc(without, func(g authenticator) bool { return isSame(g, c) })
	})
}

// takesCurrentPassword reports whether choosing another password, or
// removing it, takes the one there is, as the PHP package's
// UserKeyring::takesCurrentPassword().
func (u userKeyring) takesCurrentPassword() bool {
	return len(u.counted().of("password")) > 0
}

// wouldRestOnNew reports whether something new would have to take the place
// of what's lost, as the only way in or the only second factor, when left is
// what's left, as the PHP package's UserKeyring::wouldRestOnNew().
func (u userKeyring) wouldRestOnNew(left userKeyring, replaced bool) bool {
	c := u.counted()
	stays := left.only(left.countsByItself)

	return (c.canSignIn() && !stays.canSignIn() && (replaced || left.canSignIn())) ||
		(len(c.possessions()) > 0 && len(stays.possessions()) == 0 && (replaced || len(left.possessions()) > 0))
}

// goesWithReset returns what a password reset takes off the account besides
// its identity providers, as the PHP package's UserKeyring::goesWithReset().
func (u userKeyring) goesWithReset(ago time.Duration) []authenticator {
	if seconds(u.cfg.EstablishedAfter) == 0 {
		return nil
	}

	var known, unknown []authenticator
	for _, a := range u.stored {
		if a.unknown {
			unknown = append(unknown, a)
		} else {
			known = append(known, a)
		}
	}

	stored := u
	stored.all = known
	then := stored
	then.now = u.now.Add(-ago)

	hasOlder := len(then.established().possessions()) > 0
	stays := func(a authenticator) bool {
		return a.Factor == "sso" || then.isEstablished(a) || (hasOlder && !a.isWayIn())
	}
	left := stored.only(stays)

	var goes []authenticator
	for _, a := range stored.all {
		if !stays(a) || (a.Factor == "recovery" && !left.hasFactorToRecover()) {
			goes = append(goes, a)
		}
	}
	cutoff := u.now.Add(-u.cfg.EstablishedAfter - ago)
	for _, a := range unknown {
		if a.CreatedAt != nil && a.CreatedAt.After(cutoff) {
			goes = append(goes, a)
		}
	}

	return goes
}

// beganWith returns what a younger account began with as it was at the given
// moment, as the PHP package's UserKeyring::beganWith().
func (u userKeyring) beganWith(at time.Time) []authenticator {
	lostAt := u.lostAt()
	then := u.only(func(a authenticator) bool {
		return a.virtual || (a.CreatedAt != nil && !a.CreatedAt.After(at))
	})
	then.now = at

	if then.established().hasWayIn() || (lostAt != nil && lostAt.Unix() >= at.Unix()) {
		return nil
	}

	var kept []authenticator
	for _, a := range then.counted().all {
		if !a.virtual {
			kept = append(kept, a)
		}
	}

	return kept
}

// verificationsOf filters verifications to those of something in this
// keyring, as the PHP package's UserKeyring::verificationsOf(). A code of a
// replaced set is checked against stored.
func (u userKeyring) verificationsOf(verifications []verification) []verification {
	var kept []verification
	for _, v := range verifications {
		pool := u.all
		if v.OfReplacedCodes {
			pool = u.stored
		}
		if slices.ContainsFunc(pool, v.isOf) {
			kept = append(kept, v)
		}
	}

	return kept
}

// provableNow returns what verifying a would prove as far as the account
// can count on it yet, as the PHP package's UserKeyring::provableNow().
func (u userKeyring) provableNow(a authenticator) verification {
	v := a.wouldProve(u.now.Unix())
	if !u.isEstablished(a) {
		v.PhishingResistant, v.DeviceBound, v.Attested = false, false, false
	}

	return v
}

// reachable brings required down to what the user's authenticators can meet,
// as the PHP package's UserKeyring::reachable().
func (u userKeyring) reachable(required requirement) requirement {
	kr := u.withoutFallbacks()
	counted := kr.only(kr.countsByItself)
	provable := make([]verification, 0, len(counted.all))
	for _, a := range counted.all {
		provable = append(provable, kr.provableNow(a))
	}

	steps := slices.DeleteFunc(slices.Clone(provable), func(v verification) bool { return v.SignsIn })
	if required.isMetBy(steps) {
		return required
	}

	return required.limitedTo(provable)
}

// askable returns what each authenticator the page for purpose can ask for
// would prove at u.now.
func (u userKeyring) askable(purpose string) []verification {
	now := u.now.Unix()
	var verifications []verification
	for _, a := range u.all {
		if a.answers(purpose) {
			verifications = append(verifications, a.wouldProve(now))
		}
	}

	return verifications
}

// canConfirm reports whether a confirm could meet required, building on
// proved with everything the confirm page can ask for.
func (u userKeyring) canConfirm(required requirement, proved []verification) bool {
	return required.isMetBy(append(slices.Clone(proved), u.askable(purposeConfirm)...))
}

// codeCouldFinish reports whether spending a recovery code could finish the
// attempt, as the PHP package's UserKeyring::codeCouldFinish().
func (u userKeyring) codeCouldFinish(required requirement, verifications []verification, set authenticator, purpose string) bool {
	if !required.AcceptsRecoveryCodes {
		return false
	}
	rest := slices.DeleteFunc(u.askable(purpose), func(v verification) bool { return slices.Contains(v.Categories, possession) })

	return required.isMetBy(append(append(slices.Clone(verifications), set.wouldProve(u.now.Unix())), rest...))
}

// usefulFor returns the authenticators that would bring verifications closer
// to required, in offerOrder, as the PHP package's UserKeyring::usefulFor().
func (u userKeyring) usefulFor(required requirement, verifications []verification, purpose string) []authenticator {
	now := u.now.Unix()
	var useful []authenticator
	for _, a := range offerOrder(u.all) {
		used := slices.ContainsFunc(verifications, func(v verification) bool { return v.isOf(a) })
		if used || !a.answers(purpose) || !required.wouldProgress(verifications, a.wouldProve(now)) {
			continue
		}
		if a.Factor == "recovery" && !u.codeCouldFinish(required, verifications, a, purpose) {
			continue
		}
		useful = append(useful, a)
	}

	return useful
}
