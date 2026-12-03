package keyring

import (
	"context"
	"sort"
	"strings"
	"unicode"

	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"golang.org/x/text/unicode/norm"
)

// Reserved addresses, as the PHP package's ReservedAddresses: while an
// email change can still be undone, the address it replaced stays with its
// owner. If someone else could take it meanwhile, the owner's "this wasn't
// me" link would have nowhere to put it back. Registration and email
// changes refuse a reserved address as they refuse a taken one, and an
// application's own code that creates users or changes addresses asks
// [Keyring.AddressReserved] (or [Keyring.GuardChanges], in the user
// model's Updating hook), as the PHP package's HasKeyring guards every
// save.
//
// The address is kept encrypted, with a keyed hash of it beside it to find
// it by (previous_value_hash), made as the PHP package's
// PendingChange::lookupHash() makes it: the address normalised as a
// username, then folded as the loosest database collation would compare it
// (without accents, case, width, spaces or characters that don't show, and
// a run of "s" as one), then HMAC-SHA256 with a key derived from the
// application key for reserved-addresses. So a lookalike a unique index
// would refuse, such as "tàylor@example.com" for "taylor@example.com", is
// held too, and a reservation either side made is found by the other.
//
// The PHP package folds with Laravel's Str::transliterate(). That's ported
// as the Rust crate ports it: a table of what it does to Latin (IPA and the
// combining marks among them), Greek and Cyrillic letters, general
// punctuation and the characters that don't show (fold_table.go), which
// covers what NFKD doesn't take apart. Any other character, such as
// Chinese or Japanese, is kept, lowercased, where the PHP package
// transliterates it or drops it, so an address with one only matches the
// same address, and a reservation made on one side isn't found on the
// other.

// reservedPurpose is the keyed hash's purpose, the PHP package's
// KeyedHash::RESERVED_ADDRESSES.
const reservedPurpose = "reserved-addresses"

// foldRange is a run of code points the fold replaces with the same text.
type foldRange struct {
	first, last rune
	replacement string
}

// fold is a value as the loosest database would compare it, as the PHP
// package's Collation::fold().
func fold(value string) string {
	var folded strings.Builder

	for _, character := range norm.NFKD.String(value) {
		if character < unicode.MaxASCII+1 {
			if !unicode.IsSpace(character) && !unicode.IsControl(character) {
				folded.WriteRune(unicode.ToLower(character))
			}

			continue
		}

		if replaced, ok := foldReplacement(character); ok {
			folded.WriteString(replaced)

			continue
		}
		if unicode.Is(unicode.M, character) || unicode.IsSpace(character) || unicode.Is(unicode.C, character) || hiddenCharacter(character) {
			continue
		}
		folded.WriteString(strings.ToLower(string(character)))
	}

	// A collation may take "ss" for "ß", so a run of "s" counts as one.
	var squeezed strings.Builder
	last := rune(0)
	for _, character := range folded.String() {
		if character == 's' && last == 's' {
			continue
		}
		squeezed.WriteRune(character)
		last = character
	}

	return squeezed.String()
}

// foldReplacement is what the table folds a character to, when it's one
// the table lists.
func foldReplacement(character rune) (string, bool) {
	at := sort.Search(len(foldTable), func(i int) bool { return foldTable[i].last >= character })
	if at < len(foldTable) && foldTable[at].first <= character {
		return foldTable[at].replacement, true
	}

	return "", false
}

// hiddenCharacter reports the characters outside the table that PCRE's
// \p{C} takes out and Go's unicode.C doesn't list as such: private use
// and the tags.
func hiddenCharacter(character rune) bool {
	return character >= 0xE000 && character <= 0xF8FF ||
		character >= 0xE0000 && character <= 0xE007F ||
		character >= 0xF0000
}

// foldedAddress is an address as reservations are kept and found by:
// normalised as a username, then folded, as the PHP package's
// PendingChange::fold().
func foldedAddress(address string) string {
	return fold(normalizeUsername(address))
}

// reservedHashes are the address's keyed hash with the current key and
// every previous one, the current one's first, so a reservation made
// before the key was rotated is still found.
func reservedHashes(ctx context.Context, address string) ([]string, error) {
	encrypter, err := crypt.From(ctx)
	if err != nil {
		return nil, err
	}

	folded := foldedAddress(address)
	var hashes []string
	for _, key := range encrypter.Keys() {
		hashed, err := keyedHash(key, reservedPurpose, folded)
		if err != nil {
			return nil, err
		}
		hashes = append(hashes, hashed)
	}

	return hashes, nil
}

// reservingChanges is the applied email changes that can still be undone
// and replaced the address, which hold it for their owner, as the PHP
// package's PendingChange::reserving() scope finds them: the SQL twin of
// canRevert() for applied changes. Without except's own.
func reservingChanges(ctx context.Context, cfg Config, address string, except *account) (*db.Query, error) {
	hashes, err := reservedHashes(ctx, address)
	if err != nil {
		return nil, err
	}

	query := db.Table("keyring_pending_changes").
		Where("attribute", "=", cfg.Email).
		WhereIn("previous_value_hash", hashes).
		WhereNotNull("applied_at").
		WhereNull("cancelled_at").
		WhereNull("reverted_at").
		Where("revertable_until", ">", storedNow(ctx))
	if except != nil {
		owner := *except
		// PHP's whereNot(ownedBy): neither column is ever null.
		query = query.WhereGroup(func(q *db.Query) *db.Query {
			return q.Where("authenticatable_type", "!=", owner.kind).OrWhere("authenticatable_id", "!=", owner.id)
		})
	}

	return query, nil
}

// addressReserved reports whether the address is held for someone other
// than except (nil for anyone), as the PHP package's
// ReservedAddresses::has().
func addressReserved(ctx context.Context, cfg Config, address string, except *account) (bool, error) {
	query, err := reservingChanges(ctx, cfg, address, except)
	if err != nil {
		return false, err
	}

	return query.Exists(ctx)
}

// reservedFor is the address a reservation keeps for its owner, as they
// had it, when the address is reserved and that's what it holds once both
// are normalised: the address registration mails in place of an account's
// that has it, as an account that has it is mailed only at its own (see
// tellTaken). "" otherwise, a lookalike reserved for someone else
// included.
func reservedFor(ctx context.Context, cfg Config, address string) (string, error) {
	query, err := reservingChanges(ctx, cfg, address, nil)
	if err != nil {
		return "", err
	}
	previous, err := query.OrderByDesc("id").Pluck[*string](ctx, "previous_value")
	if err != nil {
		return "", err
	}

	for _, encrypted := range previous {
		if encrypted == nil {
			continue
		}
		held, err := crypt.DecryptString(ctx, *encrypted)
		if err != nil {
			return "", err
		}
		if normalizeUsername(held) == normalizeUsername(address) {
			return held, nil
		}
	}

	return "", nil
}

// AddressReserved reports whether the address is held for someone other
// than except (nil for anyone) while an email change that replaced it can
// still be undone, as the PHP package's ReservedAddresses::has() and its
// UnreservedAddress rule. Lookalikes a database collation would take for
// it are held too. Registration and email changes check it already; the
// application's own code that creates users or changes addresses, such as
// an admin screen or an import, checks it beside its own uniqueness check,
// or saves through a model whose Updating hook calls [Keyring.GuardChanges].
func (k *Keyring[U]) AddressReserved(ctx context.Context, address string, except *U) (bool, error) {
	var owner *account
	if except != nil {
		of := accountOf(k.config, except)
		owner = &of
	}

	return addressReserved(ctx, k.config, address, owner)
}
