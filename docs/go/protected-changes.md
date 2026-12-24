# Protected Changes

- [Introduction](#introduction)
- [Protected Attributes](#protected-attributes)
- [Bypassing Protection](#bypassing-protection)
- [Deleting a User](#deleting-a-user)
- [Changing the Email Address](#changing-the-email-address)
    - [Requesting a Change](#requesting-a-change)
    - [Confirming](#confirming)
    - [The Emailed Links](#the-emailed-links)
    - [Reverting](#reverting)
    - [The Old Address Is Reserved](#the-old-address-is-reserved)
    - [Checking and Cancelling](#checking-and-cancelling)
- [Changing the Password](#changing-the-password)
- [Removing the Password](#removing-the-password)
    - [Removing a Password From Your Own Code](#removing-a-password-from-your-own-code)
- [Requiring a Password Change](#requiring-a-password-change)
    - [Carrying On Afterwards](#carrying-on-afterwards)
- [Password Rules](#password-rules)
    - [Context-Specific Words](#context-specific-words)
- [Resetting the Password](#resetting-the-password)
- [Email Verification](#email-verification)
- [Routes](#routes)
- [Events](#events)

## Introduction

Whoever controls the email address and password controls the account, so Keyring's flows for changing them check who's asking, tell the owner, and can be undone, as in the PHP package. Each runs code of yours, so each starts off. Turn it on and give Keyring its action:

```go
k := keyring.New[models.User](func(cfg *keyring.Config) {
	cfg.Features.ResetPasswords = true
	cfg.Features.UpdatePasswords = true
	cfg.Features.EmailChanges = true
	cfg.Features.EmailVerification = true
}).
	ResetPasswordsWith(actions.ResetUserPassword{}).
	UpdatePasswordsWith(actions.UpdateUserPassword{}).
	ValidateEmailChangesWith(actions.ValidateEmailChange{})
```

A feature that's on without its action stops `Register`. With `UpdatePasswords` or `EmailChanges` on, that attribute is [protected](#protected-attributes).

## Protected Attributes

`Features.UpdatePasswords` protects `password`, and `Features.EmailChanges` protects the address (the `Email` column). List others in `Protected`:

```go
cfg.Protected = []string{"phone"}
```

The PHP package checks every save of the user model, on Eloquent's `updating` event. Laravel for Go's models have an `Updating` hook instead, so your user model calls `GuardChanges` from it, with the columns the save writes:

```go
func (u *User) Updating(ctx context.Context, values db.Values) error {
	return keyring.From[User](ctx).GuardChanges(ctx, u, values)
}
```

Outside a Keyring flow, that refuses a protected attribute the save changes with a `*keyring.ProtectedAttributeError` naming them. In any flow, `WithoutProtection` included, it refuses an address held for someone else with a `*keyring.ReservedAddressError` (see [The Old Address Is Reserved](#the-old-address-is-reserved)), as the PHP package does. A save that doesn't go through the model, such as `db.Table("users").Update(...)`, calls it the same way first.

What counts as changed is decided against the user's stored row, read inside the save's transaction, as Eloquent's `isDirty()` decides it: `model.Save` hands the hook every column, so a `Save` that only changes the name goes through, and one that changes the address doesn't. A change of address that goes through also forgets the reset link the old address was sent, as the PHP package does on any save that changes the address.

`Register` refuses a user type without an `Updating` hook while anything is protected, the closest Laravel for Go has to the PHP package's trait guarding every save on its own. If your users aren't Laravel for Go models, set `Config.GuardChangesManually` and call `GuardChanges` yourself before every write of a user.

Keyring runs your password actions and its own address change with a context that lets their writes through, so write with the `ctx` they're given. `k.ProtectedAttributes()` lists what's protected, as `Keyring::protectedAttributes()`.

## Bypassing Protection

For trusted admin tooling, such as a support agent fixing an address, wrap the change in `WithoutProtection`, with a reason:

```go
err := keyring.From[models.User](r).WithoutProtection(r, "Support ticket 42", func(ctx context.Context) error {
	return model.Update(ctx, user, db.Values{"email": "new@example.com"})
})
```

The change gets a context `GuardChanges` lets through. Each use dispatches `ProtectionBypassed` with the reason, about whoever is signed in on the request (or a context made from it), and logs a `protection_bypassed` entry before the change runs. A bypass that can't be logged doesn't happen, and its error is returned.

## Deleting a User

When you delete a user with `model.Delete(ctx, user)`, Keyring listens to `model.Deleted[U]` and tidies up once the delete commits. It ends every session with `account_deleted`, forgets their password reset links, and deletes their rows from Keyring's tables.

If you delete users directly with `db.Table` or `model.Destroy`, call `UserDeleted` after the row is gone. If you soft-delete users, call `UserSoftDeleted` instead:

```go
k := keyring.From[models.User](ctx)

// After a permanent delete (not needed after model.Delete):
err := k.UserDeleted(ctx, user)

// After setting deleted_at on a soft delete:
err = k.UserSoftDeleted(ctx, user)
```

`UserSoftDeleted` signs the user out everywhere with `account_deleted`, cycles their remember token, distrusts their devices, cancels pending email changes, and forgets their reset links. It keeps their sign-in methods, devices, and log entries in case they're restored.

Both methods attempt every step whatever fails first, and join all errors. Calling either again finishes what was left. Don't call either from inside a lock Keyring holds, such as a password action or `SavesEmails`.

## Changing the Email Address

Whoever controls an address can reset the password, so the new address always has to confirm, as in the PHP package. The old address can revert the change while it's pending, and for a while after, and it stays reserved meanwhile.

Your `ValidatesEmailChanges` action checks the request and returns the new address. The contract app's is the PHP package's stub:

```go
type ValidateEmailChange struct{}

type emailChange struct {
	Email string `json:"email"`
}

func (f *emailChange) Rules(*web.Request) (validation.Rules, error) {
	return validation.For(f, rule.Field(&f.Email, rule.Required, rule.Email, rule.Max(255))), nil
}

func (ValidateEmailChange) Validate(r *web.Request, _ *models.User) (string, error) {
	form, err := r.Validate[emailChange]()
	if err != nil {
		return "", err
	}

	return strings.ToLower(strings.TrimSpace(form.Email)), nil
}
```

Don't check whether the address is taken: Keyring does, without telling anyone. It looks in the user model's table, in the `Email` column, whoever you keep from signing in, as the PHP package looks without global scopes. An action that's also a `keyring.TakenAddresses` answers that itself, with `Taken(ctx, email) (bool, error)`, for users that aren't Laravel for Go models.

Keyring saves the new address itself with `model.Update`, writing the `Email` column and, for a new address that has just confirmed and a user type with an `EmailVerifiedAt` field, `email_verified_at` in the same write, as the PHP package saves the model. An action that's also a `keyring.SavesEmails` saves it instead:

```go
func (ValidateEmailChange) SaveEmail(ctx context.Context, user *models.User, email string, verified bool) error {
	values := db.Values{"email": email}
	if verified {
		values["email_verified_at"] = date.Now(ctx).UTC().Truncate(time.Second)
	}

	_, err := db.Table("users").Where("id", "=", user.ID).Update(ctx, values)

	return err
}
```

`verified` is true when a new address has just confirmed, and false when an undo puts the old address back, which leaves verification as it is. Write with `ctx`: see [Confirming](#confirming).

Changes are kept in the PHP package's `keyring_pending_changes` rows, so a change either side asked for confirms and undoes on the other.

### Requesting a Change

`POST /user/email` `{ "email" }`, behind `ChangesMiddleware` and `Limits.Forms`, answers `email-change-requested` whether or not the address is taken. With `Features.EmailVerification` on, a user with an unverified address gets a `422` on `email`, and an account is mailed for `Limits.Notices` changes every `Limits.NoticesPer` (a `429` on `email` after). The change is saved under the lock on the user, only while the session is still signed in, over the address the user has now, after cancelling any other that's waiting. The emails go off the request's goroutine, so how long they take doesn't give away which case it was.

### Confirming

As in the PHP package, both addresses must confirm, whatever the session proved. To skip the current address, send a `proof` signed in the same request by an established passkey or security key for `{ "action": "email", "target": "<new address>" }`. An authenticator app never skips it, even with `SkipFreezeWithTotp` on. An account with no current address needs such a proof. A change applies only while the address is still the one it was asked from and the new one is free. Applying it saves the address as verified, stops trusting the user's devices, signs out every other session (`email_changed`) unless `EmailChanges.SignOutOthers` is off, and moves a browser signed in as the account to a new ID and record.

Set the `EmailChanges` fields one at a time: assigning the whole struct leaves `SignOutOthers` off.

A confirmation runs in one database transaction, which locks the change's row and then the user's, under Keyring's lock on the user. A `SaveEmail` that writes with its `ctx` joins that transaction, so a confirmation that fails after it takes the address back.

Don't call `CancelEmailChanges` from `SaveEmail` or from a password action: it takes the lock on the user those run under.

### The Emailed Links

The links are `/email-changes/{change}/confirm/{token}` and `/email-changes/{change}/revert/{token}`, from `LinkRoot` (`APP_URL` unless you set it). The confirm link lasts `EmailChanges.ConfirmableFor` (a day). Their `GET` answers the `email-change` page (`{ "action", "url", "token" }`) and changes nothing, under `Limits.Pages`. Their `POST` `{ "token" }`, signed in or not, under `Limits.Forms`, confirms, from either address in either order (`email-change-confirmed` while the other address has to, then `email-changed`) or undoes (`email-change-reverted`, on to `forgot-password` while resets are on). A wrong or spent token is `email-change-invalid` with `LinkRefused`, and a change that doesn't exist a `404`.

When another account has the new address, or it's reserved, the new address is sent "Someone tried to use your email address" with no link, so the change can never apply. The three emails are Keyring's own, `confirm_email_change`, `email_change_notice` and `email_address_in_use`, replaceable with `Notifications.AccountMail` (see [Emails a Flow Needs](security-log-and-emails.md#emails-a-flow-needs)).

### Reverting

Undoing puts the old address back (even when a later change moved it) and closes every later change. It removes each authenticator added since the session signed in, or within `EstablishedAfter` (or `EmailChanges.EstablishedAfter` if longer) before the change, keeping what a younger account began with. Recovery codes go once nothing they recover is left. Every session is signed out (`email_change_undone`), as in the PHP package.

What it changes in the tables is one transaction, so a failure part way leaves the link working. Once everyone is signed out, later changes are closed and new methods removed once more, for a request that was saving one while the undo ran. What was removed is announced once all of that is done, so a listener that fails can't take the undo back, as it would in PHP. With no account left, there's nothing to undo, and the link isn't spent.

### The Old Address Is Reserved

While an applied change can be undone (`EmailChanges.RevertableFor`, 7 days), the address it replaced stays with its owner, as the PHP package's `ReservedAddresses`. It's found by the PHP package's keyed hash of the address lowercased and folded, so a lookalike a database collation would take for it is held too. Registration and email changes count it as taken. Check it yourself where you create users or change addresses, such as an admin screen or an import, as the PHP package's `UnreservedAddress` rule:

```go
reserved, err := keyring.From[models.User](r).AddressReserved(r, address, user) // nil for anyone
```

A save through a model whose `Updating` hook calls [`GuardChanges`](#protected-attributes) is checked already. Creating a user isn't a change, so check a new user's address with `AddressReserved`.

> [!WARNING]
> The fold covers Latin, Greek and Cyrillic letters, general punctuation and format characters. A character of another script, such as Chinese, Japanese or Korean, is kept as it is, where the PHP package transliterates it, so such an address only matches itself, and a reservation either side makes for it isn't found by the other. If your users have such addresses and both sides take registrations, check reservations on one side only.

### Checking and Cancelling

`GET /user/email` answers `{ "pending": { "email", "confirmed", "needsCurrentConfirmation", "expiresAt" } }` or `null`. `DELETE /user/email` cancels it (`email-change-cancelled`) behind `RequireOwner`, answering `423` or `403` without a recent verification. A password reset, a password change and signing out everywhere else also cancel it, with the undo link working on until the change would have expired. Both `POST` and `DELETE /user/email` are refused while [impersonating](impersonation.md#whats-refused-while-impersonating).

From your own code, `k.PendingEmailChange(ctx, user)` returns the waiting `*keyring.EmailChange` or `nil`, and `k.CancelEmailChanges(ctx, user)` cancels it, as the PHP package's `EmailChanges` methods.

## Changing the Password

`PUT /user/password` `{ "current_password", "password", "password_confirmation", "sign_out_others" }`, with `Features.UpdatePasswords`, behind `ChangesMiddleware`, the session lock and the `keyring-session-changes` limit. Your `UpdatesUserPasswords` action checks the rules and saves the new hash. The contract app's:

```go
type UpdateUserPassword struct{}

func (UpdateUserPassword) Update(ctx context.Context, user *models.User, input map[string]any) error {
	rules, err := keyring.From[models.User](ctx).PasswordRules(ctx, user)
	if err != nil {
		return err
	}
	password, err := rules.Check(ctx, input)
	if err != nil {
		return err
	}

	hashed, err := hash.Make(ctx, password)
	if err != nil {
		return err
	}

	now := date.Now(ctx).UTC().Truncate(time.Second)
	_, err = db.Table("users").Where("id", "=", user.ID).Update(ctx, db.Values{"password": hashed, "updated_at": now})

	return err
}
```

Keyring checks `current_password` itself when the account counts on its password, and refuses the current password again, one bcrypt can't take, and one a hold was placed over, before your action runs. It runs your action holding the user's row, with a deadline a little before its lock lapses, and does everything around the save as the PHP package does: cancels an email change, lifts a hold, stops trusting the user's devices, clears the account's sign-in limits, ends every other session (`password_changed`), and moves this one to a new ID and record, signed in again with `auth.Login` so the guard knows the new password. Outstanding reset links keep working until used or expired. It answers `password-updated`. The action must save a new password or fail.

An action still running at the deadline sees `ctx` end, and so does one whose client goes away, and the change fails with a `500`. Keyring treats the outcome as unknown, whatever the database: a driver gives up on a statement when `ctx` ends without waiting for the server, which can still commit it, and a write your action made outside the transaction holding the user's row can land after that transaction rolls back. So Keyring does what a saved password needs: it forgets the reset links, cancels an email change, stops trusting the user's devices and ends every other session. The hold and the sign-in limits stay as they were, and so does this session, which the guard signs out if the new password does land. What follows your action runs even once the client has gone. Use the `ctx` you're given for your writes, and keep the action well under the deadline. Keyring dispatches `PasswordOutcomeUnknown`, logged as `password_outcome_unknown`, which emails the user that their password may have been changed. Until a late write lands, someone who still knew the old password can sign in with it again, so Keyring also marks the account, in the cache for as long as a session can last (`Sessions.Absolute`, an hour at least). The first time it loads the user after the password has changed (any of their requests, a sign in, a reset, or a reset link asked for), it takes everything away once more: every session ends, this one included, and the reset links, an email change and the devices' trust go. Then it dispatches `PasswordChanged`, or `PasswordReset` for a reset, so the usual email, log entry and listeners run once. A reset proves the address its link went to only while the account still has it: otherwise nothing is verified, and its email goes only to an address that already was. A reset or change that goes through after one was stopped takes everything away itself, so only a late write of the stopped one counts after it, and it's said as a change: no address is proven by it, and identity providers linked since stay. Another stop adds to a mark without making it last longer, and a change stopped after a reset means the reset's link no longer proves the address. The mark, like the lock on the user, trusts the cache: don't share one store between applications without a prefix of each one's own.

On PostgreSQL and MySQL, a change whose action fails rolls back with the user's row lock. On SQLite the action's write stands, and what follows it is done before the failure is returned.

> [!WARNING]
> A new password signs out every other session, whatever `sign_out_others` says. Laravel for Go's `auth.Session` keeps a fingerprint of the password hash in each session and signs out every session made before it changed, so Keyring ends their records as `password_changed` straight away. `sign_out_others` only decides the rest of signing out everywhere, such as a new remember token. The browser that changed it carries on, but isn't brought back by "remember me" afterwards. See [Differences From PHP](differences.md#passwords).

A password set without typing the one before it (such as a first password, or via `ForceSetPassword`) isn't established for `EstablishedAfter`, as in the PHP package.

`PUT /user/password` is a `404` before any confirm while `Factors.Password` is off, and for a user [`AllowPasswordsWhen`](authenticators.md#passwords-for-some-users) refuses one.

## Removing the Password

A user who signs in another way, with a passkey, an identity provider or an [emailed code](factors.md#signing-in-with-an-emailed-code), can remove their password with `DELETE /user/password` `{ "current_password", "proof", "sign_out_others" }`, as in the PHP package. It's there with `Features.UpdatePasswords`, behind `ChangesMiddleware` (using `RequireOwner` for a new password), the session lock and the `keyring-session-changes` limit, and refused while impersonating.

It's a `404` before any confirm for a user `AllowPasswordsWhen` refuses, and a `404` for a user with no password. `current_password` is required when the account counts on the password, and a wrong one is the `422` `invalid_proof` a change gets. Then, under the user's row lock:

- A counted password can't go while the account is [frozen](authenticators.md#frozen-sign-in-methods), unless `proof` proves an established method for `{ "action": "remove", "target": "password" }` and what's left wouldn't rest on something new. Otherwise the `422` carries `frozen` on `password`.
- What's left has to start a sign in, and meet a policy that isn't only for those who have what it asks. Otherwise it's the `422` `last_factor` on `password`. While [emailed codes sign in](factors.md#signing-in-with-an-emailed-code), every user can still sign in, so only the policy can refuse it.

Either refusal dispatches `PasswordRemovalRefused`, with `Reason` `frozen` or `last_factor`, logged as `password_removal_refused`.

Otherwise the column is saved empty through your users' `UpdatePassword`, the date of a new password is forgotten, and the user's devices stop being trusted. The freeze starts over when the password was counted on. Then, as after a change, an email change is cancelled and a hold is lifted, while outstanding reset links keep working. Every other session ends (`password_removed`), and this one moves to a new ID and record. `PasswordRemoved` is dispatched, logged as `password_removed`, and the user is emailed "Your password was removed". It answers `password-removed`.

> [!WARNING]
> Removing the password signs out every other session, whatever `sign_out_others` says, as a change does, since Laravel for Go's guard keeps a fingerprint of the password hash in every session. See [Differences From PHP](differences.md#passwords).

The user can set a new one afterwards with `PUT /user/password`, as a first password.

### Removing a Password From Your Own Code

To remove a user's password whatever the policy, the freeze and `last_factor` say, such as from a support tool or when moving a group to signing in without one, call `ForceRemovePassword`:

```go
removed, err := keyring.From[models.User](ctx).ForceRemovePassword(ctx, user)
```

It reports whether there was a password to remove. Everything else goes as when the user removes it, and every session of the user is signed out, not only those that signed in with the password: Keyring doesn't record which proofs a session signed in with, and a password taken away because it can't be trusted shouldn't leave a session it got anyone, as after a reset. To keep a user from setting a new one, refuse them with [`AllowPasswordsWhen`](authenticators.md#passwords-for-some-users).

## Requiring a Password Change

Keyring never expires passwords. When there's evidence that a password is known to someone else, it can hold the user until they choose another, as in the PHP package. It places the hold itself when the [`BreachedPassword`](risk.md#requiring-a-new-password) signal finds a breached password. For anything else, place it from your own code:

```go
k := keyring.From[models.User](r)

held, err := k.RequirePasswordChange(r, user, "Reported phished on 12 November.")

k.RequiresPasswordChange(r, user) // true until the password changes
k.PasswordChangeReason(r, user)
k.CancelPasswordChange(r, user) // the evidence was wrong
```

`RequirePasswordChange` reports `false` and does nothing for a user without a password, or one who may not have one (`Factors.Password` off, or `AllowPasswordsWhen`). The reason is `""` for none. Then set `PasswordChangeURL`, such as `/settings/password`. While a user is held, `RequirePasswordChange[U]`, at the end of the `web` group, answers their every JSON request with the `403` `{ "status": "change-password", "message", "redirect" }`, and sends a page visit to `PasswordChangeURL`, but for changing the password (`user-password.update`), the confirm routes (`keyring.confirm.*`), signing out (`logout`), email verification (`verification.*`), the `PasswordChangeURL` page and the routes `PasswordChangeExcept` names, by route name with `*` as a wildcard. An application route with one of those names is let through too. The rest of the rules are the [PHP package's](../protected-changes.md#requiring-a-password-change), and holds are kept in `keyring_password_holds`, so either side's holds apply on the other.

"No hold" is kept in the session for a minute, as in the PHP package, so other sessions find a new hold within a minute. Given the request as its context, `RequirePasswordChange` makes that session find it at once. Keyring dispatches `PasswordChangeRequired` when a hold is placed, and doesn't email the user.

A held user is let through to `PasswordChangeURL`'s page past [`RequireEnrollment`](policies.md#requiring-a-second-factor) too: the hold comes first. In the PHP package a held user with no second factor can be sent back and forth between the two.

### Carrying On Afterwards

Keyring remembers the page a held user was heading for, and after they change their password, `password-updated` redirects there, as in the PHP package. The page is kept only for a page the browser navigated to.

## Password Rules

`keyring.PasswordRules` is the PHP package's `PasswordRules::for()`, with the same rules, order and messages, all on `password`: confirmed, `Passwords.MinWithMFA` or `MinWithoutMFA` characters (8 once the user has a second factor, 15 otherwise and at registration) up to `Passwords.Max` (128), not breached when `Passwords.Uncompromised` asks (in production by default, letting a password through when Have I Been Pwned can't be asked, unless `Passwords.RefuseUnchecked`), not one of the most common passwords, not made up of `APP_NAME`, `Passwords.Context` or the user's own words, and within bcrypt's 72 bytes. See the [PHP docs](../protected-changes.md#password-rules) for why.

Get them from `k.PasswordRules(ctx, user)`, with `nil` for a user registering. They're a Laravel for Go `validation.Rule` for a form, and `Check` reads a map, for an action:

```go
k := keyring.From[models.User](r)

// Registration: no user yet, so the name and address given count as theirs.
passwords, err := k.PasswordRules(r, nil)
rule.Field(&f.Password, passwords.Context(f.Name, f.Email))

// A change or a reset: the user's second factor and words.
rules, err := k.PasswordRules(ctx, user)
password, err := rules.Check(ctx, input)

// Administrators need 20 characters, second factor or not.
password, err = rules.AtLeast(20).Check(ctx, input)
```

As a rule, it reads the field's `_confirmation` beside it, and refuses with every rule the password breaks, one message each. `Check` returns the password, or a validation error on `password`. `AtLeast` only ever raises the minimum, and `AtMost` sets the maximum instead, none for zero. `MinLength()` is the fewest characters they ask for.

Keyring converts each password to Unicode's NFC form before your action sees it, and before it measures, hashes or checks one. If your own code sets a password, such as a seeder, normalise it first, with `golang.org/x/text/unicode/norm`'s `norm.NFC.String`.

Laravel for Go checks bcrypt hashes only, so a PHP application's Argon2 passwords can't be checked here. See [Differences From PHP](differences.md#passwords).

### Context-Specific Words

As in the PHP package: a password is refused when, with its digits, spaces and punctuation removed, it's one of the context words, or several run together, with lookalike characters read as letters. The words are `APP_NAME`, `Passwords.Context`, and the user's name and address, and the organisation it's at, unless anyone can have an address there.

```go
cfg.Passwords.Context = []string{"Acme", "Acme Rockets", "Roadrunner"}
```

## Resetting the Password

`POST /forgot-password` `{ "email" }` answers `reset-link-sent` for every address, and sends the link off the request's goroutine: nothing for an address nobody has or one sent a link in the last `Passwords.ResetThrottle` (a minute), otherwise a 64-character token kept as its bcrypt hash in Laravel's `password_reset_tokens` table, by address, so a link either side made works on the other. Keyring's migrations create that table where it's missing, in Laravel's schema, since a Laravel for Go application doesn't have it. The link is `/reset-password/{token}?email=...` from `LinkRoot` (`APP_URL` unless you set it), never the request's host, in Keyring's own email with the wording of Laravel's `ResetPassword` and the subject "Reset your password". `Notifications.AccountMail` replaces it (see [Emails a Flow Needs](security-log-and-emails.md#emails-a-flow-needs)), and the email's `Token` lets you link to a page of your own.

`POST /reset-password` takes `token`, `email`, `password` and `password_confirmation`. Your `ResetsUserPasswords` action checks the rules and saves the password, as the change action does:

```go
type ResetUserPassword struct{}

func (ResetUserPassword) Reset(ctx context.Context, user *models.User, input map[string]any) error {
	return savePassword(ctx, user, input) // as Update above
}
```

The reset routes are a `404` while `Factors.Password` is off, whatever `Features.ResetPasswords` says: a reset would save a password nobody signs in with, and unlink every identity provider, which may be the user's only way in. For a user `AllowPasswordsWhen` refuses a password, `POST /forgot-password` answers as always but sends nothing, and a reset with a valid token is refused as a bad one.

Everything around it is the PHP package's: a bad token gets the same `422` on `email` as an address with no account, in at least `Timebox`, with `LinkRefused`. A right one uses the link up, unlinks identity providers, and removes newly added methods that sign in by themselves (and new second factors plus their recovery codes when no older second factor stays). If removing new factors leaves no second factor, the new password must meet `MinWithoutMFA`. It signs every session out (`password_reset`), cancels an email change, clears sign-in limits, lifts risk locks and holds, verifies the address where registration hides who has an account, and answers `password-reset` naming the `login` page. Nobody is signed in.

A reset runs under the owner's lock, so of two resets with one link only one goes through, and it's refused once the account's address has changed since it was looked up. Your action has the same deadline as a change's. One still running then, or whose client goes away, fails the reset with a `500`, and since its outcome is unknown, the link is used up, identity providers are unlinked and every session is signed out as after a reset that saved. The hold stays. The account is marked as after a change, and once the password turns out to have changed, identity providers linked since are unlinked too. `Passwords.ResetLinkFor` (an hour) and `Passwords.ResetThrottle` stand in for Laravel's broker settings in `config/auth.php`. Keyring dispatches `auth.PasswordResetLinkSent[U]` when a link is sent and both `keyring.PasswordReset[U]` and `auth.PasswordReset[U]` when a reset succeeds.

## Email Verification

With `Features.EmailVerification` on, Keyring answers `GET /email/verify` (`verify-email`, or `email-verified` for a verified user), `POST /email/verification-notification` (`verification-link-sent`), the emailed link's page, `GET /email/verify/{id}/{hash}`, and its button, `POST /email/verify/{id}/{hash}` `{ "expires", "signature" }`, as in the PHP package. Opening the link verifies nothing: only the button does.

`Features.EmailVerification` stands in for PHP's `MustVerifyEmail`, since a Laravel for Go user type may implement `auth.MustVerifyEmail` for auth's own checks alone. With it on, the user type must implement `auth.MustVerifyEmail`, whose `HasVerifiedEmail` says whether the address is verified, and have an `EmailVerifiedAt` field (a `*time.Time`, `time.Time` or `sql.NullTime`) or an `EmailVerified` bool for Keyring to set, and the users Keyring finds them with must be an `auth.EmailVerifier`, as `auth.ModelUsers` is. `Register` checks all three. With it off, no user is held back for an address they haven't verified. A Go application sharing users with a PHP application that verifies should turn it on.

The link is signed relative to the site, as Laravel's `temporarySignedRoute(..., absolute: false)` signs it, with `APP_KEY` and every key in `APP_PREVIOUS_KEYS`, so a link either side sends opens on the other. It lasts `VerificationLinkFor` (an hour). A refused link is a `403` with `LinkRefused`, and one opened by someone else's account a `403` with `AccessRefused`. The email is Keyring's own, with the wording of Laravel's `VerifyEmail` and the subject "Verify your email address"; `Notifications.AccountMail` replaces it. Keyring dispatches both `keyring.Verified[U]` and `auth.EmailVerified[U]`.

## Routes

| Method | URI | Does |
|---|---|---|
| `GET`, `POST`, `DELETE` | `/user/email` | The pending change, requesting one, and cancelling it. |
| `GET` | `/email-changes/{change}/confirm/{token}`, `/email-changes/{change}/revert/{token}` | The emailed links' page. |
| `POST` | `/email-changes/{change}/confirm`, `/email-changes/{change}/revert` | Confirms or undoes. |
| `PUT` | `/user/password` | Changes the password. |
| `DELETE` | `/user/password` | Removes the password. |
| `GET`, `POST` | `/forgot-password` | The page, and asking for a link. |
| `GET` | `/reset-password/{token}` | The reset page. |
| `POST` | `/reset-password` | Resets the password. |
| `GET` | `/email/verify` | The verify-email page. |
| `GET`, `POST` | `/email/verify/{id}/{hash}` | The verification link's page, and its button. |
| `POST` | `/email/verification-notification` | Sends another link. |

Each is there while its feature is on. The password routes, `PUT` and `DELETE /user/password` and the resets, are a `404` while `Factors.Password` is off.

## Events

These are Keyring's own, each generic over the user type, as in the PHP package: `EmailChangeRequested`, `EmailChanged` and `EmailChangeReverted` (with a `keyring.EmailChange`, the PHP package's `PendingChange` without its tokens), `PasswordChanged`, `PasswordReset`, `PasswordRemoved`, `PasswordRemovalRefused`, `PasswordChangeRequired`, `ProtectionBypassed`, `Registered`, `Verified` and `LinkRefused`. Laravel for Go dispatches no auth events of its own. See [Events](events.md).
