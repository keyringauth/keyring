package keyring

import "slices"

// Whether a user confirmed that it's their account, and what would, as the
// PHP package's Confirms enum and Login\Confirming.

// confirmsKind is what a confirm that it's the owner is for, as the PHP
// package's Confirms enum. Empty ("") is a plain step-up to a level or a
// sign in.
type confirmsKind string

const (
	confirmsNone     confirmsKind = ""
	confirmsChange   confirmsKind = "change"
	confirmsTakeAway confirmsKind = "take-away"
	confirmsLevel    confirmsKind = "level"
	confirmsVisit    confirmsKind = "visit"
)

// knownConfirms reports whether k is empty or one of the four confirm kinds.
func (k confirmsKind) known() bool {
	return k == confirmsNone || k == confirmsChange || k == confirmsTakeAway || k == confirmsLevel || k == confirmsVisit
}

// confirming decides what confirming it's the owner requires, whether proofs
// meet it, and what options the confirm page offers, as the PHP package's
// Login\Confirming.
type confirming struct {
	keyring userKeyring
}

// requirement returns what confirming takes of what the account counts on,
// as the PHP package's Confirming::requirement().
func (c confirming) requirement(policy requirement, recently bool, also *requirement) requirement {
	counted := c.keyring.counted()
	owners := counted
	if recently {
		owners = counted.freshlyProvable()
	}
	owners = owners.withPossessionsToAnswer(purposeConfirm)

	// Together they must still be something the account can prove, or it
	// could never add anything again.
	required := owners.reachable(policy.atLeast(owners.reachable(aal2())))

	if len(owners.possessions()) > 0 {
		required = required.atLeast(aal1().including(possession))
	}
	if also != nil {
		required = required.atLeast(*also)
	}
	if recently {
		required = required.freshlyProved()
	}
	if required.Factors < 2 {
		return required.withoutRecoveryCodes()
	}

	return required
}

// isMet reports whether proved is enough of what the account counts on, as
// the PHP package's Confirming::isMet().
func (c confirming) isMet(required requirement, proved []verification, forKind confirmsKind) bool {
	return required.isMetBy(c.usable(required, forKind).verificationsOf(proved)) &&
		(forKind != confirmsChange || c.hasShownPossession(proved))
}

// options returns what would bring proved closer to meeting required, in
// offerOrder, as the PHP package's Confirming::options().
func (c confirming) options(required requirement, proved []verification, forKind confirmsKind) []authenticator {
	usable := c.usable(required, forKind)
	counting := usable.verificationsOf(proved)

	if !c.isPossible(required, forKind, proved) || c.isMet(required, proved, forKind) {
		return nil
	}
	if !required.isMetBy(counting) {
		source := c.keyring.counted()
		if forKind == confirmsLevel {
			source = usable
		}

		return source.usefulFor(required, counting, purposeConfirm)
	}

	var list []authenticator
	for _, a := range offerOrder(c.keyring.possessions()) {
		if a.answers(purposeConfirm) {
			list = append(list, a)
		}
	}

	return list
}

// isPossible reports whether the confirm page could get the user there, as
// the PHP package's Confirming::isPossible().
func (c confirming) isPossible(required requirement, forKind confirmsKind, proved []verification) bool {
	counted := c.keyring.counted()
	if forKind == confirmsLevel {
		usable := c.usable(required, forKind)

		return usable.canConfirm(required, usable.verificationsOf(proved))
	}
	if !required.AcceptsRecoveryCodes {
		counted = counted.withoutFallbacks()
	}

	return counted.canConfirm(required, nil)
}

// usable returns what can answer the confirm, as the PHP package's
// Confirming::usable(): a code of a new set of recovery codes doesn't reach
// a level for someone else's account, also beside another factor.
func (c confirming) usable(required requirement, forKind confirmsKind) userKeyring {
	counted := c.keyring.counted()
	if required.AcceptsRecoveryCodes && forKind != confirmsLevel {
		return counted
	}

	return counted.withoutNewRecoveryCodes()
}

// hasShownPossession reports whether proved includes something the user has
// when the account has any possession authenticator the confirm page can ask
// for, as the PHP package's Confirming::hasShownPossession().
func (c confirming) hasShownPossession(proved []verification) bool {
	var possessions []authenticator
	for _, a := range c.keyring.possessions() {
		if a.answers(purposeConfirm) {
			possessions = append(possessions, a)
		}
	}
	if len(possessions) == 0 {
		return true
	}
	if slices.ContainsFunc(c.keyring.counted().possessions(), func(a authenticator) bool { return a.answers(purposeConfirm) }) {
		return true
	}

	return slices.ContainsFunc(proved, func(v verification) bool {
		return slices.ContainsFunc(possessions, v.isOf)
	})
}
