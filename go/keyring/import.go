package keyring

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/console"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/schema"

	"keyringauth.com/go/webauthn"
)

// importCommand is keyring:import, the PHP package's ImportCommand: it
// copies Fortify's two-factor columns and laravel/passkeys' passkeys table
// into Keyring's authenticators. The authenticator app's secret, the
// recovery codes as keyed hashes of the codes exactly as Fortify showed
// them, case included, which keeps them above the 112 random bits OWASP
// ASVS 5.0.0 (6.5.2) asks of a code stored that way, and each passkey's
// webauthn-lib CredentialRecord, which Keyring stores as laravel/passkeys
// does. The secrets stay encrypted with the application key, as Fortify
// kept them and Keyring keeps its own.
//
// Safe to run more than once: it only fills in users with no sign-in
// methods in Keyring yet, so a later run can't bring back one a user
// removed, and a passkey whose credential ID Keyring has already is left
// alone. It never deletes Fortify's columns or the passkeys table: drop
// them once you're happy.
//
// It reads the users table SessionUserType names (the PHP package reads
// its Eloquent provider's model), unless --table names another, as the
// Rust crate's audit added, and files each authenticator under
// AuthenticatableType and the row's ID. A passkey's user_id is looked for
// in the same table. Fortify's confirm option can't be read from a PHP
// config here, so a secret never confirmed needs --fortify-confirm.
type importCommand[U auth.Authenticatable] struct {
	k                     *Keyring[U]
	dryRun, unconfirmed   bool
	fortifyConfirm, table string
}

func (*importCommand[U]) Name() string { return "keyring:import" }

func (*importCommand[U]) Description() string {
	return "Import authenticators from Fortify (TOTP, recovery codes and passkeys)"
}

func (i *importCommand[U]) Flags(flags *flag.FlagSet) {
	flags.BoolVar(&i.dryRun, "dry-run", false, "Show what would be imported without writing anything")
	flags.BoolVar(&i.unconfirmed, "unconfirmed", false, "Also import two factor secrets that were never confirmed, even with the \"confirm\" option on")
	flags.StringVar(&i.fortifyConfirm, "fortify-confirm", "", "Whether Fortify has its \"confirm\" option \"on\" or \"off\", which Keyring for Go can't read from Fortify's config")
	flags.StringVar(&i.table, "table", "", "The table the users and Fortify's columns are in: by default the one SessionUserType names. Its rows are filed under AuthenticatableType")
}

func (*importCommand[U]) Arguments() []laravel.Argument {
	return []laravel.Argument{{Name: "source", Description: "Where to import from (only \"fortify\" for now)", Required: true}}
}

// importRun is what a run did, and what it couldn't.
type importRun struct {
	totp, recovery, passkey, alreadyImported int
	skipped, failed                          []string
	// refused are the passkeys that came across but the application
	// refuses at sign in: the user each belongs to, by the algorithm it
	// signs with (or refusedU2F), in the order they were met.
	refused []refusedPasskeys
	// inKeyring is whether each user already had sign-in methods in
	// Keyring when this run first came to them.
	inKeyring map[int64]bool
}

type refusedPasskeys struct {
	algorithm string
	users     []int64
}

// fortifyUser is a user with Fortify's columns.
type fortifyUser struct {
	ID          int64      `db:"id"`
	Secret      *string    `db:"two_factor_secret"`
	Codes       *string    `db:"two_factor_recovery_codes"`
	ConfirmedAt *time.Time `db:"two_factor_confirmed_at"`
}

func (i *importCommand[U]) Run(ctx context.Context, c *console.Console) error {
	// What users have is read where it's written, as the PHP package's
	// useWritePdo(): a replica a moment behind would have a run import
	// what it already had.
	ctx = db.ReadFromWriter(ctx)

	if c.Args[0] != "fortify" {
		c.Error("Only \"fortify\" can be imported for now.")

		return failure
	}
	if !slices.Contains([]string{"", "on", "off"}, i.fortifyConfirm) {
		c.Error("--fortify-confirm must be \"on\" or \"off\".")

		return failure
	}

	cfg := i.k.config
	run := &importRun{inKeyring: map[int64]bool{}}
	provider := tableOf(cfg.SessionUserType)
	table := i.table
	if table == "" {
		table = provider
	}

	// Every row is filed under the one type the provider's users have:
	// another table's users would be given someone else's ID.
	filed := fmt.Sprintf("Importing from [%s]: each authenticator is filed under [%s] and the row's ID, as the application's users are.", table, cfg.AuthenticatableType)
	if table == provider {
		c.Info(filed)
	} else {
		c.Warnf("%s [%s] isn't the provider's table ([%s]), so make sure its IDs are the provider's users'.", filed, table, provider)
	}

	hasTwoFactor, err := schema.HasColumn(ctx, table, "two_factor_secret")
	if err != nil {
		return err
	}
	if hasTwoFactor {
		if hasTwoFactor, err = db.Table(table).WhereNotNull("two_factor_secret").Exists(ctx); err != nil {
			return err
		}
	}
	hasPasskeys, err := schema.HasTable(ctx, "passkeys")
	if err != nil {
		return err
	}
	if hasPasskeys {
		if hasPasskeys, err = db.Table("passkeys").Exists(ctx); err != nil {
			return err
		}
	}

	// Users with authenticators of a factor the application doesn't have
	// can't sign in, as the PHP package's command refuses. Authenticator
	// apps and recovery codes are always Keyring for Go's.
	if hasPasskeys && !cfg.Factors.Passkeys {
		c.Error("Turn Factors.Passkeys on first. Users with authenticators for a factor Keyring doesn't have can't sign in.")

		return failure
	}

	if hasTwoFactor {
		// Fortify's other columns are read as null where the table hasn't
		// got them, as the PHP package's getAttribute() reads them: an
		// application that never turned confirming on may not have
		// two_factor_confirmed_at.
		columns := []string{"id", "two_factor_secret"}
		for _, column := range []string{"two_factor_recovery_codes", "two_factor_confirmed_at"} {
			has, err := schema.HasColumn(ctx, table, column)
			if err != nil {
				return err
			}
			if has {
				columns = append(columns, column)
			}
		}

		for after := int64(0); ; {
			users, err := db.Table(table).
				Select(columns...).
				WhereNotNull("two_factor_secret").Where("id", ">", after).OrderBy("id").Limit(200).
				Get[fortifyUser](ctx)
			if err != nil {
				return err
			}
			if len(users) == 0 {
				break
			}
			for _, user := range users {
				if err := i.importTwoFactor(ctx, run, user); err != nil {
					return err
				}
			}
			after = users[len(users)-1].ID
		}
	}

	if hasPasskeys {
		if err := i.importPasskeys(ctx, run, table); err != nil {
			return err
		}
	}

	refused := 0
	for _, one := range run.refused {
		refused += len(one.users)
	}
	detail(c, "Authenticator apps", run.totp)
	detail(c, "Recovery code sets", run.recovery)
	detail(c, "Passkeys", run.passkey)
	detail(c, "Passkeys refused at sign in", refused)
	detail(c, "Already imported", run.alreadyImported)
	detail(c, "Skipped", len(run.skipped))
	detail(c, "Failed", len(run.failed))

	for _, issue := range run.skipped {
		c.Warn("Skipped " + issue)
	}
	for _, issue := range run.failed {
		c.Error("Failed " + issue)
	}
	for _, one := range run.refused {
		c.Warn(passkeyRefusal(cfg, one.algorithm, one.users))
	}
	if i.dryRun {
		c.Warn("Dry run: nothing was written.")
	}
	if len(run.failed) > 0 {
		c.Error("Some factors could not be imported. Sort them out before removing Fortify.")

		return failure
	}

	return nil
}

// detail is a line of the summary: what, and how many.
func detail(c *console.Console, label string, count int) {
	number := strconv.Itoa(count)

	c.Linef("  %s %s %s", label, strings.Repeat(".", max(3, 60-len(label)-len(number)-2)), number)
}

func (i *importCommand[U]) importTwoFactor(ctx context.Context, run *importRun, user fortifyUser) error {
	id := user.ID
	owned, err := ownedAuthenticators(ctx, i.k.config, id)
	if err != nil {
		return err
	}

	// A stand-in is an import that failed before, still to be finished.
	if len(owned.unusable) == 0 && owned.alreadyInKeyring(run, id, "fortify", "") {
		return nil
	}

	if user.ConfirmedAt == nil && !i.unconfirmed {
		switch i.fortifyConfirm {
		case "":
			run.failed = append(run.failed, fmt.Sprintf("user %d: its secret was never confirmed and Fortify's confirm option can't be read. Pass --fortify-confirm=on or --fortify-confirm=off.", id))

			return nil
		case "on":
			run.skipped = append(run.skipped, fmt.Sprintf("user %d: its secret was never confirmed, so Fortify wasn't enforcing it. Pass --unconfirmed to import it anyway.", id))

			return nil
		}
	}

	secret, codes, reason := fortifySecrets(ctx, user)
	if reason != "" {
		return i.failTwoFactor(ctx, run, owned, id, reason)
	}

	// Fortify's codes are long enough to keep as keyed hashes (20 letters
	// and digits, 119 random bits). Anything else in that column would be
	// too easy to guess stored that way, so the set stays behind and the
	// user makes a new one.
	if slices.ContainsFunc(codes, func(code string) bool { _, ok := canonicalRecoveryCode(code); return !ok }) {
		run.skipped = append(run.skipped, fmt.Sprintf("the recovery codes of user %d: they aren't the 20 letters and digits Fortify makes, and shorter codes are too easy to guess to store as Keyring does. Their authenticator app is imported, and they can make new codes", id))
		codes = nil
	}

	run.totp++
	if len(codes) > 0 {
		run.recovery++
	}
	if i.dryRun {
		return nil
	}

	var recovery *string
	if len(codes) > 0 {
		set, err := recoverySecretFor(ctx, codes)
		if err != nil {
			return err
		}
		recovery = &set
	}

	// Added when it was first confirmed, so a factor the user has had for
	// a while is established from the start. Fortify keeps no date for its
	// recovery codes, which came with it or since: they go by the same.
	// Without a confirmation (Fortify's confirm off) both are added now.
	now := storedNow(ctx)
	since := now
	if user.ConfirmedAt != nil {
		since = user.ConfirmedAt.UTC().Truncate(time.Second)
	}
	kind := i.k.config.AuthenticatableType

	// Together or not at all: a half import would be skipped next time.
	return db.Transaction(ctx, func(ctx context.Context) error {
		if len(owned.unusable) > 0 {
			if _, err := db.Table("keyring_authenticators").WhereIn("id", owned.unusable).Delete(ctx); err != nil {
				return err
			}
		}
		if err := createImported(ctx, kind, id, importedAuthenticator{
			factor: "totp", name: "Authenticator app", secret: &secret, isDefault: true,
			confirmedAt: since, createdAt: since, meta: Meta{{Key: "imported_from", Value: "fortify"}},
		}); err != nil {
			return err
		}
		if recovery == nil {
			return nil
		}

		return createImported(ctx, kind, id, importedAuthenticator{
			factor: "recovery", name: "Recovery codes", secret: recovery,
			confirmedAt: now, createdAt: since, meta: Meta{{Key: "imported_from", Value: "fortify"}},
		})
	})
}

// failTwoFactor notes why the user's Fortify factors couldn't come across,
// and leaves a stand-in in their place: a confirmed authenticator app
// without a secret, which can never be verified, so the user stays
// challenged rather than falling back to a password alone. A later import
// that can read the secret replaces it.
func (i *importCommand[U]) failTwoFactor(ctx context.Context, run *importRun, owned owned, id int64, reason string) error {
	run.failed = append(run.failed, fmt.Sprintf("user %d: %s", id, reason))

	if i.dryRun || len(owned.unusable) > 0 {
		return nil
	}

	now := storedNow(ctx)

	return createImported(ctx, i.k.config.AuthenticatableType, id, importedAuthenticator{
		factor: "totp", name: "Authenticator app", confirmedAt: now, createdAt: now,
		meta: Meta{{Key: "import_failed_from", Value: "fortify"}},
	})
}

// fortifySecrets are Fortify's secret and recovery codes, as Fortify
// encrypted them: with the application key, PHP-serialized. The reason
// it fails, if it does.
func fortifySecrets(ctx context.Context, user fortifyUser) (string, []string, string) {
	const unreadable = "its two factor secret or recovery codes can't be decrypted"
	const unexpected = "its two factor secret or recovery codes are in an unexpected format"

	decrypt := func(payload string) (string, bool) {
		serialized, err := crypt.DecryptString(ctx, payload)
		if err != nil {
			return "", false
		}

		return unserializeString(serialized)
	}

	if user.Secret == nil {
		return "", nil, unreadable
	}
	secret, ok := decrypt(*user.Secret)
	if !ok {
		return "", nil, unreadable
	}

	var codes []string
	if user.Codes != nil {
		listed, ok := decrypt(*user.Codes)
		if !ok {
			return "", nil, unreadable
		}
		// A list, as the PHP package's is_array() and array_is_list() of
		// json_decode(): JSON null, an object or a lone string isn't one.
		var decoded any
		if json.Unmarshal([]byte(listed), &decoded) != nil {
			return "", nil, unexpected
		}
		list, isList := decoded.([]any)
		if !isList {
			return "", nil, unexpected
		}
		for _, code := range list {
			text, isText := code.(string)
			if !isText {
				return "", nil, unexpected
			}
			codes = append(codes, text)
		}
	}
	if secret == "" {
		return "", nil, unexpected
	}

	return secret, codes, ""
}

// unserializeString reads back a string as PHP's serialize() writes one,
// s:5:"hello";, or false for anything else, as PHP's unserialize() fails
// on it.
func unserializeString(serialized string) (string, bool) {
	rest, ok := strings.CutPrefix(serialized, "s:")
	if !ok {
		return "", false
	}
	digits, rest, ok := strings.Cut(rest, ":")
	if !ok {
		return "", false
	}
	length, err := strconv.Atoi(digits)
	if err != nil || length < 0 || strings.HasPrefix(digits, "+") {
		return "", false
	}
	rest, ok = strings.CutPrefix(rest, `"`)
	if !ok || len(rest) < length || rest[length:] != `";` {
		return "", false
	}

	return rest[:length], true
}

// recoverySecretFor is a set's secret for the codes, as the PHP package's
// RecoveryCodes::secretFor(): the JSON list of each code's keyed hash with
// the current application key, as Fortify showed it (canonicalRecoveryCode).
func recoverySecretFor(ctx context.Context, codes []string) (string, error) {
	hashes := make([]string, 0, len(codes))
	for _, code := range codes {
		canonical, _ := canonicalRecoveryCode(code)
		candidates, err := recoveryCandidates(ctx, canonical)
		if err != nil {
			return "", err
		}
		if len(candidates) == 0 {
			return "", fmt.Errorf("keyring: the application has no key to hash recovery codes with")
		}
		hashes = append(hashes, candidates[0])
	}

	return phpJSON(hashes)
}

// owned is the user's sign-in methods in Keyring, as the import reads
// them.
type owned struct {
	// unusable are those an import that failed left in the way, to be
	// replaced.
	unusable []string
	// importedFrom is where each of the rest was imported from, or "" for
	// one that wasn't.
	importedFrom []string
}

func ownedAuthenticators(ctx context.Context, cfg Config, id int64) (owned, error) {
	type row struct {
		ID   string  `db:"id"`
		Meta *string `db:"meta"`
	}
	rows, err := db.Table("keyring_authenticators").Select("id", "meta").
		Where("authenticatable_type", "=", cfg.AuthenticatableType).Where("authenticatable_id", "=", id).
		Get[row](ctx)
	if err != nil {
		return owned{}, err
	}

	var found owned
	for _, one := range rows {
		switch failed := metaValue(one.Meta, "import_failed_from"); {
		case failed == "fortify":
			found.unusable = append(found.unusable, one.ID)
		case failed == nil:
			from, _ := metaValue(one.Meta, "imported_from").(string)
			found.importedFrom = append(found.importedFrom, from)
		}
	}

	return found, nil
}

// alreadyInKeyring reports whether the user had sign-in methods in Keyring
// before this run, other than a failed import's stand-in, as the PHP
// package's alreadyInKeyring(). Once they have, what they have is theirs:
// importing again would bring back a factor they removed, or a second set
// of recovery codes, including ones already spent. What this run itself
// added doesn't count: the first time it comes to a user decides, so a
// user's passkeys come across along with the authenticator app imported a
// moment before.
//
// Something left out is said so, prefixed with what. A source imported
// before is counted as already imported, while one a past run brought
// nothing from is listed as skipped: it failed then, or the user removed
// it since, and nothing here can tell which.
func (o owned) alreadyInKeyring(run *importRun, id int64, source, what string) bool {
	had, seen := run.inKeyring[id]
	if !seen {
		had = len(o.importedFrom) > 0
		run.inKeyring[id] = had
	}
	if !had {
		return false
	}

	if slices.Contains(o.importedFrom, source) {
		run.alreadyImported++

		return true
	}

	reason := "they already have sign-in methods in Keyring, so Fortify's are left out"
	if slices.ContainsFunc(o.importedFrom, func(from string) bool { return from != "" }) {
		reason = "an earlier import left this out, or they removed it since, so it stays out. Add it again in the app if it should be there"
	}
	if issue := fmt.Sprintf("%suser %d: %s", what, id, reason); !slices.Contains(run.skipped, issue) {
		run.skipped = append(run.skipped, issue)
	}

	return true
}

// importedAuthenticator is an authenticator the import stores.
type importedAuthenticator struct {
	factor, name string
	// secret is in plain text: it's encrypted as it's stored.
	secret                 *string
	isDefault              bool
	confirmedAt, createdAt time.Time
	lastUsedAt             *time.Time
	meta                   Meta
	// A passkey's.
	credentialID, publicKey, aaguid, transports *string
	signCount                                   int64
}

func createImported(ctx context.Context, kind string, user int64, created importedAuthenticator) error {
	values := db.Values{
		"id": newULID(), "authenticatable_type": kind, "authenticatable_id": user, "factor": created.factor,
		"name": scrubbedName(created.name), "is_default": created.isDefault, "confirmed_at": created.confirmedAt,
		"created_at": created.createdAt, "updated_at": storedNow(ctx),
	}
	if created.secret != nil {
		encrypted, err := crypt.EncryptString(ctx, *created.secret)
		if err != nil {
			return err
		}
		values["secret"] = encrypted
	}
	meta, err := phpJSON(created.meta)
	if err != nil {
		return err
	}
	values["meta"] = meta
	if created.credentialID != nil {
		values["credential_id"] = *created.credentialID
		values["public_key"] = created.publicKey
		values["sign_count"] = created.signCount
		values["aaguid"] = created.aaguid
		values["transports"] = created.transports
		values["last_used_at"] = created.lastUsedAt
	}

	return db.Table("keyring_authenticators").Insert(ctx, values)
}

// laravelPasskey is a row of laravel/passkeys' passkeys table.
type laravelPasskey struct {
	ID           int64      `db:"id"`
	UserID       int64      `db:"user_id"`
	Name         []byte     `db:"name"`
	CredentialID *string    `db:"credential_id"`
	Credential   *string    `db:"credential"`
	CreatedAt    *time.Time `db:"created_at"`
	LastUsedAt   *time.Time `db:"last_used_at"`
}

// importPasskeys brings laravel/passkeys' passkeys across, 200 at a time.
func (i *importCommand[U]) importPasskeys(ctx context.Context, run *importRun, table string) error {
	for after := int64(0); ; {
		passkeys, err := db.Table("passkeys").
			Select("id", "user_id", "name", "credential_id", "credential", "created_at", "last_used_at").
			Where("id", ">", after).OrderBy("id").Limit(200).Get[laravelPasskey](ctx)
		if err != nil || len(passkeys) == 0 {
			return err
		}
		for _, passkey := range passkeys {
			if err := i.importPasskey(ctx, run, table, passkey); err != nil {
				return err
			}
		}
		after = passkeys[len(passkeys)-1].ID
	}
}

func (i *importCommand[U]) importPasskey(ctx context.Context, run *importRun, table string, passkey laravelPasskey) error {
	cfg := i.k.config
	user := passkey.UserID
	unexpected := func() error {
		run.failed = append(run.failed, fmt.Sprintf("passkey %d of user %d: its credential is in an unexpected format", passkey.ID, user))

		return nil
	}

	// Already in Keyring, whoever it's filed under.
	if passkey.CredentialID != nil {
		taken, err := db.Table("keyring_authenticators").Where("credential_id", "=", *passkey.CredentialID).Exists(ctx)
		if err != nil {
			return err
		}
		if taken {
			run.alreadyImported++

			return nil
		}
	}

	// Users the application hides are in the table all the same, so a
	// restored user keeps their passkeys.
	exists, err := db.Table(table).Where("id", "=", user).Exists(ctx)
	if err != nil {
		return err
	}
	if !exists {
		run.failed = append(run.failed, fmt.Sprintf("passkey %d of user %d: that user doesn't exist", passkey.ID, user))

		return nil
	}

	owned, err := ownedAuthenticators(ctx, cfg, user)
	if err != nil {
		return err
	}
	if owned.alreadyInKeyring(run, user, "laravel/passkeys", fmt.Sprintf("passkey %d of ", passkey.ID)) {
		return nil
	}

	// Anything else would be stored, then fail every time it's read.
	if passkey.CredentialID == nil || passkey.Credential == nil || !isCredentialID(*passkey.CredentialID) {
		return unexpected()
	}
	decoded, err := decodePHPJSON(*passkey.Credential)
	fields, isObject := decoded.(Meta)
	if err != nil || !isObject {
		return unexpected()
	}
	record, ok := parsePasskeyRecord(*passkey.Credential)
	if !ok {
		return unexpected()
	}

	run.passkey++

	// Imported all the same. It may be all the user has, it works again
	// the moment the application takes its algorithm, and left behind it
	// would be gone for good once the passkeys table is dropped.
	if key, err := webauthn.ParsePublicKey(record.publicKey); err != nil || key.U2F() || !i.k.relying.Takes(key) {
		algorithm := "a key that can't be read"
		if err == nil && key.U2F() {
			algorithm = refusedU2F
		} else if err == nil {
			algorithm = webauthn.AlgorithmName(key.Algorithm)
		}
		at := slices.IndexFunc(run.refused, func(one refusedPasskeys) bool { return one.algorithm == algorithm })
		if at < 0 {
			run.refused = append(run.refused, refusedPasskeys{algorithm: algorithm})
			at = len(run.refused) - 1
		}
		run.refused[at].users = append(run.refused[at].users, user)
	}

	if i.dryRun {
		return nil
	}

	field := func(key string) any {
		at := slices.IndexFunc(fields, func(field MetaField) bool { return field.Key == key })
		if at < 0 {
			return nil
		}

		return fields[at].Value
	}
	publicKey, err := phpJSON(fields)
	if err != nil {
		return unexpected()
	}
	transports := field("transports")
	if transports == nil {
		transports = []any{}
	}
	listed, err := phpJSON(transports)
	if err != nil {
		return unexpected()
	}
	verified, isBool := field("uvInitialized").(bool)
	if !isBool {
		verified = true
	}
	now := storedNow(ctx)
	added := now
	if passkey.CreatedAt != nil {
		added = passkey.CreatedAt.UTC().Truncate(time.Second)
	}
	var lastUsed *time.Time
	if passkey.LastUsedAt != nil {
		used := passkey.LastUsedAt.UTC().Truncate(time.Second)
		lastUsed = &used
	}

	return createImported(ctx, cfg.AuthenticatableType, user, importedAuthenticator{
		factor: "passkey", name: string(passkey.Name), credentialID: passkey.CredentialID, publicKey: &publicKey,
		signCount: record.counter, aaguid: &record.aaguid, transports: &listed,
		confirmedAt: added, createdAt: added, lastUsedAt: lastUsed,
		meta: Meta{{Key: "imported_from", Value: "laravel/passkeys"}, {Key: "user_verified", Value: verified}},
	})
}

// isCredentialID reports whether the ID is unpadded base64url, as Keyring
// keeps and looks up credential IDs.
func isCredentialID(id string) bool {
	decoded, ok := webauthn.DecodeNoPadding(id)

	return id != "" && ok && webauthn.Encode(decoded) == id
}

// refusedU2F is where run.refused files a passkey stored as a bare FIDO U2F
// key, which no algorithm in the list would let sign in.
const refusedU2F = "FIDO U2F"

// passkeyRefusal is what to tell whoever runs the application about
// passkeys that were imported but won't be taken, and whose they are, in
// the PHP package's words, naming the settings where it names
// config/keyring.php: laravel/passkeys offers RS256, which Keyring only
// takes when the application lists it. Nothing in the list would help a
// FIDO U2F key, which needs the appid extension.
func passkeyRefusal(cfg Config, algorithm string, users []int64) string {
	noun := "passkeys"
	if len(users) == 1 {
		noun = "passkey"
	}
	passkeys := fmt.Sprintf("%d imported %s signing with %s will be refused at sign in", len(users), noun, algorithm)
	if algorithm == refusedU2F {
		passkeys = fmt.Sprintf("%d imported %s stored as a FIDO U2F key will be refused at sign in", len(users), noun)
	}
	listed := slices.Contains(cfg.WebAuthn.Algorithms, algorithm)
	// Known, and one this build can check: listing ML-DSA does nothing in a
	// build against the FIPS 140-3 Go Cryptographic Module v1.0.0.
	number, known := webauthn.AlgorithmNamed(algorithm)
	known = known && (!webauthn.IsMLDSA(number) || mlDSAAvailable())

	var why string
	switch {
	case algorithm == refusedU2F:
		why = "a FIDO U2F key only signs in through the appid extension, which Keyring doesn't send, so their users will need to add a new passkey"
	case listed && algorithm == "RS256":
		why = "the RSA key is shorter than WebAuthn.MinimumRSABits allows. Lower that (2048 is the least Keyring takes) to keep them working, or their users will need to add a new passkey"
	case !listed && known:
		why = fmt.Sprintf("%s isn't in WebAuthn.Algorithms. Add %q to that list to keep them working, or their users will need to add a new passkey", algorithm, algorithm)
	default:
		why = "this server can't check those signatures, so their users will need to add a new passkey"
	}

	var unique []string
	for _, user := range users {
		if id := strconv.FormatInt(user, 10); !slices.Contains(unique, id) {
			unique = append(unique, id)
		}
	}
	who := "Users"
	if len(unique) == 1 {
		who = "User"
	}

	return fmt.Sprintf("%s: %s. %s %s.", passkeys, why, who, strings.Join(unique, ", "))
}
