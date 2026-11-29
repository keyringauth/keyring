# Security

- [Introduction](#introduction)
- [Guarantees](#guarantees)
    - [Signing In](#signing-in)
    - [Rate Limiting](#rate-limiting)
    - [Single-Use Codes](#single-use-codes)
    - [Second Factors and Step-Up](#second-factors-and-step-up)
    - [Sessions and Devices](#sessions-and-devices)
    - [Account Changes](#account-changes)
    - [Links and Headers](#links-and-headers)
    - [Request Input](#request-input)
    - [Storage](#storage)
    - [Logging](#logging)
- [What Keyring Keeps](#what-keyring-keeps)
- [What Your App Must Provide](#what-your-app-must-provide)
    - [HTTPS and HSTS](#https-and-hsts)
    - [Trusted Proxies](#trusted-proxies)
    - [Secure Cookies](#secure-cookies)
    - [A Content Security Policy](#a-content-security-policy)
    - [Headers on Your Other Responses](#headers-on-your-other-responses)
    - [Bot Checks](#bot-checks)
    - [A Shared Lock Store](#a-shared-lock-store)
- [Cryptography](#cryptography)
    - [Keys](#keys)
    - [Algorithms](#algorithms)
    - [Random Values](#random-values)
    - [Changing an Algorithm](#changing-an-algorithm)
    - [Peppering Passwords](#peppering-passwords)
- [What a Request Costs](#what-a-request-costs)
- [Standards](#standards)
- [Known Limitations](#known-limitations)
    - [Where Keyring Departs From a Standard](#where-keyring-departs-from-a-standard)
    - [Other Limits](#other-limits)

## Introduction

Keyring is built on OWASP ASVS 5.0.0, OWASP's authentication cheat sheets and NIST SP 800-63B-4. This page lists what Keyring guarantees, where each guarantee stops and why. Read the limits before you rely on a guarantee. [Standards](#standards) says where each choice comes from, and [Known Limitations](#known-limitations) covers what Keyring does differently from a standard.

The [conformance suite](testing.md#the-conformance-suite) tests several guarantees against your own configuration. The [OWASP ASVS and NIST SP 800-63B](owasp-asvs.md) page goes through each requirement.

A guarantee about a [feature](quick-start.md#adding-features), such as devices or email changes, applies once you turn that feature on.

## Guarantees

### Signing In

- A wrong password and an unknown account get the same error, on the same field, with the same status code.
- A sign in succeeds only for a user whom the guard can load back through its provider. A passkey that belongs to another model fails like an unknown one, even when the IDs match.
- Every refused verification takes at least `timebox` (500ms by default). Unknown accounts still run a password hash, and a name with no account is hashed at today's cost, so timing doesn't reveal which accounts exist. The wait covers the difference in cost only while `timebox` is [longer than a hash takes](configuration.md#pending-logins-timebox-and-rate-limits). The timebox wraps the whole pipeline, so a `429` waits too. So does a correct password that a risk lock or response turns down, which answers like a wrong one.
- A password longer than its stored hash can check (72 bytes for bcrypt) fails like a wrong one, wherever Keyring checks a password. The over-long value never reaches the hasher.
- Passwords are put into Unicode's NFC form before they're measured, hashed or checked, so a password typed on one device still works on another that composes characters differently.
- A pending login is encrypted JSON in the session, never `serialize()`d. It expires after `pending_logins.keep_for`, and it ends when the password or email address changes, when a sign-in method the user already proved is removed, or when `keyring.guard` changes. An email change and its undo both end a sign in waiting for a code, since the code could have gone to an address the account no longer has.
- Keyring regenerates the session ID, and destroys the old one, when a user proves a factor by signing in or stepping up. It does the same when a user changes their password, signs out everywhere else, has an email change applied or adds a sign-in method. A copied session cookie stops working, and someone who planted a session ID before the password step doesn't share the pending login.
- A signed-in session also moves to a new registry record each time, on every session driver. That signs out a copy through its record, which matters on Laravel's `cookie` driver, where nothing on the server can be destroyed, and on the others, where a request sent with the old ID can save the old session again.
- A password reset never signs anyone in, so your policy still applies at the next sign in.
- Registration doesn't reveal whether an address has an account, unless you set `registration.reveal_taken`. A free address, a taken one, a reserved one and one you keep out get the same response, status, cookies, session, validation and timing, and cost one password hash each. Emails go after the response, and nobody is signed in by registering. Keyring decides whether an address is taken, so the guarantee holds however your action is written, as long as the action doesn't check for itself. See [Registration](sign-in-flow.md#without-revealing-who-has-an-account).
- An account can't sign in until its address is verified. Until then, a correct password gets the same answer as a wrong one. Verifying takes the emailed link and the password together, so neither someone who registered an address they can't read mail for, nor the address's owner who never chose that password, gets a verified account. A followed link is kept under a new session ID, so it only lets in the browser that followed it. A finished password reset also verifies the address.
- A rehash after a check is saved only over the hash that was checked, under a row lock, so a sign in that overlaps a reset can't write the old password back. Device trust granted by that overlapping sign in is withdrawn when its session ends.
- A sign in with an [identity provider](sso.md) finds the user by the provider's issuer and subject, never by email address. An account nobody linked gets the same error as a wrong password. The callback finishes only a request this browser started, once, with PKCE and, for OpenID Connect, a nonce, and checks every ID token's signature, issuer, audience and times. See [Security Notes](sso.md#security-notes).
- A login attempt can't sign the owner out. Risk responses at login never revoke sessions, change the "remember me" token or stop trusting devices, even for a custom responder.

### Rate Limiting

Every factor has its own limits. Keyring checks them in the pipeline, before it looks at the proof:

- **Per account**: `limits.per_account` attempts a minute (5). Keyring finds out whose account a typed username belongs to before it counts, so every way of typing it shares one limit. Guesses at login and when confirming count together, and two accounts never share a count.
- **Per typed username**: a sign in that names its account is also counted under the name as typed, with the same numbers, whether or not anyone has that name. Only this count answers with a `429`. The account's own limit refuses quietly, like a wrong password, in the same time, without looking at the password. So a name is answered from its own history, and locking an account under one name doesn't reveal its other names or which names have accounts.

  A sign in under the name doesn't clear its counts, because only a name with an account can sign in and clearing would show which names have one. After a password reset, a new password or `Keyring::unlock()`, a refused name stays refused to anyone without the password. The owner still gets in with the right password, and a wrong one is answered as the name was. A factor that finds its user by the username counts under the name. A passkey goes by its credential, so a username sent with one counts against nobody.
- **Per IP address**: `limits.per_ip` attempts a minute (20), shared by every account on that address. A browser carrying the account's device cookie counts per IP address for that account alone, so people sharing an address can't hold it up. Behind a load balancer, configure [trusted proxies](#trusted-proxies), or every user shares the balancer's address.
- **In a row**: `limits.consecutive` failures (100, the most NIST SP 800-63B-4 allows, Sec. 3.2.2) on one of an account's authenticators, however slowly they come. Each authenticator app, security key and set of recovery codes has its own count, and so does the password. The counts are in the database, so clearing the cache doesn't reset them. At the cap, the authenticator is refused until it's dealt with ([At the Cap](#at-the-cap)). Setting `null` removes the cap, and without one, guessing just under the per-minute limit would never stop.

  With `Features::devices()` on, browsers the account hasn't signed in from may make only `limits.consecutive_elsewhere` (80) of those failures, and the owner's own browsers keep the rest.

How they count:

- Keyring counts each attempt before it verifies it, so overlapping requests can't all slip under the limit.
- Routes that spend session state take Laravel's session lock (`->block()`): sign in, the passkey options, the challenge pages and verifications, enrollment, renaming and removing an authenticator (including a [frozen change's](authenticators.md#making-a-change-with-an-established-key) challenge), the single sign-on routes, and the routes that sign other sessions out or confirm an email change. This stops parallel requests in one session reusing a WebAuthn challenge, and stops a stolen session cookie and its owner running a change at once. The one that waits finds the session the other replaced already gone (see [Sessions and Devices](#sessions-and-devices)). The lock is only as good as its store, which has to be [shared by every server](#a-shared-lock-store). Sent codes don't depend on it. They're [used up in the cache](#single-use-codes).
- When an account's failures reach its limit, that key is locked. Each lock lasts twice as long as the last: one minute, two, four, and so on, up to a day (`limits.longest_lock`). The lockout count resets a day after the first.
- The per-IP limit locks the same way, but never for longer than 15 minutes (`limits.longest_ip_lock`). A person failing behind carrier-grade NAT or an office network can hold up the others only that long. A browser carrying the account's device cookie isn't held up, and an attempt the address refuses doesn't count against the account. With `Features::devices()` off, everyone on the address waits.
- A success clears the account's per-minute count and the failures in a row that its own kind of browser made. It doesn't clear the typed-name counts, so the owner signing in from a known browser doesn't give a guesser their guesses back. It takes back only its own attempt from the per-IP count, so people on one office address don't use up its limit. An attacker can't reset either limit by signing in to an account of their own, even one whose username differs from the victim's by an accent.
- A completed password reset clears the account's failures in a row, per-minute counts, locks and lockout count, for the factors that can start a sign in, and for each known device, so the owner can sign in straight away. It doesn't clear a name someone typed, which stays refused to anyone without the password. A new password chosen while signed in does the same, since guesses at the old password say nothing about the new one. Second factors keep their counts and locks, because a reset only proves the mailbox and could otherwise be repeated to keep guessing a code. The reset is logged as `password_reset`. Per-IP limits stay in place.
- Requests that don't name an account, such as usernameless passkey sign ins, only get the per-IP limit, so junk requests can't fill a bucket every user shares.
- A factor checked inside another request counts the same way: the password typed to add a first second factor or remove the last one, and a key or code that [proves a change while sign-in methods are frozen](authenticators.md#making-a-change-with-an-established-key). A wrong one is a failure in a row and dispatches `FactorFailed`. One the limits refuse gets the same answer and `Lockout` event as a sign in would, and a password that reaches the cap dispatches `AccountLocked`. The count is kept before any change is made, so a refused change doesn't take it back.

Keyring keeps the per-minute counts, their locks and each typed name's failures in `cache.limiter`, a key you set in `config/cache.php` (`null` uses your default store). Sent codes, answered WebAuthn challenges and which request ended an [impersonation](impersonation.md#going-back) are kept there too. Its [risk locks](risk.md#actions) are in `risk.store`. A count that's gone reads as no attempts, so when the store loses its keys, those limits start over and those locks lift. `cache:clear` and `optimize:clear` empty the default store, and a store that evicts under memory pressure can drop keys one at a time. The failures in a row, and the locks that are held, are in the `keyring_failure_counts` table, so the cap on guessing holds whatever the cache does.

Point `cache.limiter` and `risk.store` at a persistent store of their own. It should not evict, and your deploys shouldn't clear it. A database or Redis store is right. Octane's in-memory store isn't ([Octane's Cache Store](#octanes-cache-store)).

#### At the Cap

An authenticator that has failed `limits.consecutive` times in a row is disabled for that account, as NIST SP 800-63B-4 asks (Sec. 3.2.2). It stays disabled until it's set up again, and what that takes depends on the factor:

- **One that can start a sign in** (the password or a passkey). A completed password reset, a new password chosen while signed in, or `Keyring::unlock($user)` clears it. The sign-in form tells the user to reset the password (`keyring::keyring.locked`). Keyring dispatches `AccountLocked`, logs `account_locked`, and by default emails the owner, who may not be the one guessing (see [the `account_locked` notice](security-log-and-emails.md#email-types)).
- **A second factor.** The user signs in another way, with another factor or a recovery code, then removes the factor and adds it again. The challenge page says so (`keyring::keyring.factor_locked`, with a `429`), and each refused attempt dispatches `Lockout` with a `retryAfter` of `null`. A password reset doesn't bring the factor back, since a reset only proves the mailbox.

A support tool of your own can clear one factor's failures and locks, whichever kind it is:

```php
use Keyring\Facades\Keyring;

Keyring::unlock($user);            // the password and passkeys, and the risk lock
Keyring::unlock($user, 'totp');    // every authenticator app the user has
```

NIST says a disabled authenticator is bound again, not switched back on, so `unlock()` goes further than the standard. Use it only once you've checked who you're unlocking it for. For a second factor, nothing else stands between whoever has the password and another round of guesses.

Before the cap, a success clears the count for its own kind of browser. A reset, a new password and `Keyring::unlock()` clear it for the factors that can start a sign in, and nothing else does. The rows are never pruned, because a row is what keeps an authenticator refused. They go with the authenticator or the user.

> [!WARNING]
> Someone who knows a username can guess its password from elsewhere until their share is used up: 80 wrong passwords, about 20 minutes at four a minute, which never meets a lock. Someone who runs into every lock needs a day and a half instead. Then the password is refused from every browser the account hasn't signed in from, until its owner resets it. The owner's own browsers keep working, because the last 20 failures can only come from them. With `Features::devices()` off, no browser is known, so all 100 belong to anyone: 25 minutes, and then the password is refused everywhere until it's reset.

A typed username nobody has can't be counted in the database, so each name's failures are also counted in the cache, for `limits.remember_names_for` (30 days) from the first one. A sign in doesn't clear them, and this is the only count the sign-in form answers from. A name with an account, a second name for an account at the cap, and a name with no account each get a `429` after the same number of their own failures. The account's count still refuses quietly. A guess costs the database the same either way. If the cache loses a name's count, the name goes back to "wrong password", while the account stays refused.

#### Locking Until a Reset

By default, every lock lifts by itself. The longest lasts a day, and only the cap stops a steady guesser. To stop a fast guesser sooner, set `limits.lock_after`:

```php
'limits' => [
    'lock_after' => 5,
],
```

Once an account has been locked that many times within a day, on a factor that can start a sign in, it's refused as it would be at the cap, however few failures that took. With the default one-minute window, the fifth lock comes after about a quarter of an hour of steady guessing. At most eleven locks start within a day, so a `lock_after` above 11 never holds anything.

The form tells the user to reset the password (`keyring::keyring.locked`) rather than counting down. Keyring dispatches `AccountLocked` and logs `account_locked`. The [`account_locked` notice](security-log-and-emails.md#email-types) tells the owner that resetting the password unlocks it, and it's sent unless `account_locked` is `null`.

The lock ends with a completed password reset, a new password chosen while signed in, or `Keyring::unlock($user)`. It sits in the database beside the failures in a row, so neither time nor a cleared cache lifts it.

It follows the same rules as the other limits. Browsers the account has signed in from are locked apart from everyone else, so the owner isn't locked out of a browser they use. A name nobody has is held from the cache for `limits.remember_names_for`, and then answers like a wrong password while the account stays locked. Second factors are never held, because a reset wouldn't clear them, so they keep the cap. That includes security keys, which only ever come second.

A name is only told it's held for lockouts made under that name. A hold reached under another name of the same account, or placed by wrong passwords on a confirm page in a signed-in session, lands on the account's own limit. The sign-in form refuses those quietly, and answers the right password as wrong, with no hint that a reset would help. So tell the user through the `account_locked` notice, or from `AccountLocked` yourself.

It's off by default. This setting only gets a fast guesser to the cap sooner: in a quarter of an hour instead of a day and a half.

You can set limits for a factor by overriding its `limits()` method. A factor that leaves out what the default returns also leaves out the cap on failures in a row, so add to that list rather than replacing it. A reset clears only the keys the default `limits()` builds, so a factor with its own per-account keys should clear them in a `PasswordReset` listener.

Routes outside the factors use the named `keyring` limiter, through `keyring.throttle`: registration, password reset requests, resets, email change requests, enrollment confirmations, removing an authenticator, verification emails, and the buttons on the pages that emailed links open. All share 6 requests a minute per user, or per IP address for guests. `keyring.throttle` counts a request only after Keyring's session middleware has accepted its session. Laravel's own `throttle` runs before that check, so a "remember me" cookie of a session the owner ended could use up the owner's six before they're signed out.

Password changes and signing out everywhere else have their own limiter, `keyring-session-changes`: 6 requests a minute for each session, and 30 a minute for all the user's sessions together. That stops a session someone else holds from spending the owner's six, and stops signing in on many sessions from giving more guesses at the current password. A request on an ended session is signed out before it's counted. With the session middleware off, ended sessions have a count of their own.

Two more limiters are for the pages: `keyring-pages`, at 60 a minute per IP address, so a mail scanner following a link doesn't use up the six, and `keyring-login-options`, at 60 a minute per IP address, for usernameless passkey options, which the login page fetches on every load. A request any of them refuses is logged as `rate_limited`, once for each wait. You may redefine each limiter. See [Rate Limits](configuration.md#pending-logins-timebox-and-rate-limits).

An account can be sent three codes per factor every 10 minutes (`limits.codes` and `limits.codes_per`), however many sign ins, step-ups or enrollments ask.

Mail that isn't a guess has a count of its own. A successful sign in is never counted, and the form limiter counts only the sender. An account gets each kind of [security notice](security-log-and-emails.md#security-emails) five times an hour at most (`limits.notices` and `limits.notices_per`), and can ask to change its email that often. A typed address is mailed about a change that often too, whichever accounts ask, and so is an address registration is sent to. Every event still goes into the security log.

No security notice goes to a `MustVerifyEmail` user whose address isn't verified, since whoever registered typed it and it may belong to anyone. The notice of a finished password reset is the exception, because the reset link went to that address.

#### Octane's Cache Store

Under Octane on Swoole, Laravel's `octane` cache store is a Swoole table in the server's memory. It's fast, but it's the wrong place for Keyring's limits, so keep `cache.limiter` and `risk.store` on a database or Redis store. A test run on the `octane` store found:

- **Keys hold 63 bytes.** Everything Keyring keeps there sits under a short prefix and a hash, whatever the factor is called and however long a username or ID is.
- **Rows aren't freed when they expire.** A table made for the default 1,000 rows filled after a couple of hundred failed sign ins for made-up names, and every sign in that needed a new row then answered `500`. If you use the store, size `octane.cache.rows` for everything your app caches there.
- **Counts aren't atomic across workers.** With 48 wrong passwords sent at once against a limit of 5, 8 got through. The database store never let more than 5 through. Anything that must happen once, such as a sent code, an answered challenge or an enrollment's confirmation, relies on the store taking one of two writes.
- **"Forever" is one year, and a restart loses everything.** Marks Keyring keeps for good run out after a year, and every count, lock, sent code and mark is gone when the server restarts.
- **The session lock needs another store.** If `CACHE_STORE=octane` is your default, set `session.block_store` to a store with locks. The session-lock routes wait up to 10 seconds for it (see [A Shared Lock Store](#a-shared-lock-store)), and this table has none to give.

The failures in a row and the locks held until a reset are in your database, so the cap holds whatever the cache does. The per-minute limits, sent codes and risk locks are only as good as their store.

### Single-Use Codes

- TOTP codes can't be reused. Each authenticator stores the last time step it accepted and updates it under a row lock, so two requests with the same code can't both pass.
- A TOTP code is accepted for one 30 second step either side of now at most. With a [window of zero](factors.md#authenticator-apps-totp), only its own step counts. No wider window can be set.
- Each recovery code works once, under the same row lock. If two different codes are used at once, both stay valid until used.
- A set that has had a code used says so until it's replaced. Check with `shouldReplaceRecoveryCodes()`, then send the user to make a new set. Keyring doesn't issue one itself (see [Known Limitations](#where-keyring-departs-from-a-standard)).
- Email codes are random and, by default, eight digits, shown as two groups of four (`1234 5678`), with spaces ignored. Each expires after 10 minutes and allows five wrong guesses per pending attempt. `EmailCode::asExtraStep()` takes `length`, `expireAfter` and `maxGuesses`. A newer code replaces the one before it but doesn't reset the count. At the limit, the user starts signing in again. A sent code verifies only the authenticator it was sent to.
- A factor that sends codes can't be registered with codes shorter than six digits, or lasting longer than ten minutes. Keyring throws a `LogicException` if you try. This covers the built-in email codes and [your own](factors.md#writing-a-code-factor).
- A sent code works once on every session driver, because its state isn't in the session. The code waiting to be typed (as a keyed hash), the wrong guesses at it and whether it was used are in `cache.limiter`, filed under the sign in, step-up or enrollment it was sent for. A right code is used up the moment it's checked, even if a later step refuses the sign in. Two requests sending it together lose one. A newer code ends the one before it, and the guesses stay counted. If that cache is cleared, pending codes go with it, and the user asks for another.
- An enrollment adds its sign-in method only once. The confirmation is remembered in the same cache until it would have expired, so an earlier copy of the session can't confirm it again and bring back recovery codes that were since replaced or used.
- WebAuthn challenges are random 32 byte values, kept in the session with the ceremony they belong to. The first answer uses a challenge up, right or wrong: it's taken out of the session, and the answer is remembered in `cache.limiter` until it would have expired. So a signed answer can't be sent again on any session driver, including through an earlier copy of the session that still holds the challenge, which a browser can send back on Laravel's `cookie` driver. Two requests answering one challenge together lose one. This matters most for a synced passkey, whose signature counter stays at zero.

  The rule covers every ceremony: a usernameless sign in, a second factor, a step-up, adding a key, and proving a key to [make a change while sign-in methods are frozen](authenticators.md#making-a-change-with-an-established-key). A passkey that verifies on the second-factor step has used its challenge up, even if a later check such as a risk lock refuses the login.

  A challenge completes only the ceremony it was issued for. One from the usernameless options can't finish a second factor or a step-up. A challenge issued to prove a frozen change is bound to that change (removing one authenticator, renaming one to a given name, or replacing one factor's) and to its account, and it can't finish anything else. Answering it for another change, or renaming to another name, uses it up. Keyring claims it in `cache.limiter` with the first answer, so this holds for your own factor too, whatever its `verify()` remembers.

  Each challenge also runs out on the server, whatever the browser's timeout: a usernameless one after `webauthn.login_options_for` (5 minutes), a second factor's or step-up's with its pending login (10 minutes), a new key's with its enrollment (15 minutes), and a frozen change's like a usernameless one.
- A passkey's signature counter is checked and saved under a row lock, so two assertions can't both pass against one stored count, and a slower request can't lower it.

### Second Factors and Step-Up

- Policies count distinct categories, so two factors of the same kind never count as multi-factor. AAL2 also needs one factor the user has (NIST SP 800-63B-4, Sec. 2.2.1). A password beside a biometric-only factor makes an AAL1 session.
- Assurance levels follow NIST SP 800-63B-4 as far as a library can check. A syncing passkey reaches AAL2. AAL3 needs a phishing-resistant key that reports on every sign in that it can't leave its device, that was added with a verified attestation, and that either verified the user itself or was used with a password. Another built-in authenticator's user verification never counts beside it. A factor of your own that reports only inherence does count beside an attested key (Sec. 2.3.1). A key nothing vouches for stays at AAL2, though a policy can still ask for one with `deviceBound()`.
- NIST's AAL3 also needs authenticators and verifier cryptography validated to FIPS 140. Keyring can't supply or check that. So an AAL3 session by Keyring's reckoning has met NIST's rules for the authentication, and nothing more.
- Email codes are opt-in, through `EmailCode::asExtraStep()`. NIST doesn't accept email as an authenticator, and the inbox can reset the password anyway. So a code is a step at sign in, never a factor. A password and a code make an AAL1 session, which doesn't pass `keyring:aal2` or `keyring.enrolled`, doesn't earn a trusted device and can't stand in for a possession factor.
- A passkey or security key counts as inherence only when it verified the user that time.
- The first recovery codes are shown only to a session that has proved two factors. Confirming a new sign-in method counts the proof from the same response (NIST SP 800-63B-4, Sec. 3.1.2.1). Later sets need a fresh verification of both factors.
- With `noDowngrade()`, users with a passkey or security key can't be offered a weaker way in. Recovery codes stay on offer unless you pass `except: []`. Only a key the account has had for 7 days counts (`authenticator_changes.established_after`), so a key added from a stolen session doesn't stop the owner's other factors working.
- With `ifEnrolled()`, a policy the user can't fully meet still asks for the strongest version they can give, so a user with a second factor never signs in with one. Only authenticators the account has had for 7 days decide how much that is. A newer one counts when it's used, but it doesn't add a kind of factor to the ask and doesn't count as phishing resistant, device bound or attested. So a key from a stolen session can't make a `factors(3)`, `phishingResistant()`, `deviceBound()` or `aal3()` policy ask the owner for a factor they lack.

  The exception is an account with an established password and no established second factor. Adding one takes the password, so its new factors are asked for at once. A factor added without the password being checked for it, before the account had one or while its only one was new, is never asked for, whatever password the account has since. A requirement stated outright, without `ifEnrolled()` or through middleware such as `keyring:aal3`, takes any key that meets it.
- Adding, removing or changing sign-in methods, revoking devices, changing the password and starting an email change all need a fresh verification, at the strongest combination the account can give and at least what signing in asks (NIST SP 800-63B-4, Sec. 4.1.2.1). Users with a possession factor use one, and users with a key that can't leave its device use that key. So a stolen session plus a phished password and code isn't enough, once the session is no longer fresh from signing in.

  A recovery code with the password stands in for a lost key, as NIST's account recovery allows. At a step-up, a recovery code never counts alone. An account with only recovery codes beside its password confirms with the password. Only keys the account has had for 7 days are asked for, so the owner can remove a key someone else added using what they had before.
- Adding a second factor to an account with no established one takes the current password in that request. A recent sign in doesn't count, so a copied session can't give a password-only account a factor its owner doesn't have. A wrong password counts against the password's limits. A first password set from a session, with no current one to type, isn't established for 7 days, so it isn't asked for here or at sign in until then.
- An account's sign-in methods are [frozen](authenticators.md#frozen-sign-in-methods) for 7 days after one is added, including a first password set from a session, and after an established one or an established set of recovery codes is removed or replaced. While frozen, an established authenticator can't be removed, renamed or replaced, and established recovery codes with codes left can't be replaced. A newer authenticator can always be removed. `AuthenticatorChanges` checks this, so JSON clients and your own code get it too, under the same row lock as the other removal checks.

  The owner can still make one change by proving, in that change's own request, a passkey or security key (or a phishing-resistant factor of yours) the account has had for 7 days and since before the session signed in. A sign in or step-up never counts for it, so a copied cookie can't. An authenticator app counts only with `authenticator_changes.skip_with_totp`. Recovery codes, emailed codes and the password never do.
- The fresh window is fixed from the moment of verification and doesn't slide with activity.
- Users can't add a sign-in method until their email is verified (`MustVerifyEmail`), so someone who registers an address first can't plant a factor that survives the real owner's password reset. With registration on, a user model that can't verify its email can't add sign-in methods at all.
- Users can't remove authenticators below what they need to sign in, even several at once.

### Sessions and Devices

- Every signed-in Keyring route checks Keyring's guard (`auth:{guard}`). The step-up middleware reads the user from that guard too, so a user of another guard can't stand in.
- Every signed-in session is in Keyring's registry, which is checked on every `web` request unless `sessions.middleware` is `false`, and on any group you add `keyring.session` to. A revocation takes effect on the next request, whichever session driver you use. Timeouts and revocations reach only routes that run that middleware, and the [conformance suite](testing.md#the-conformance-suite) fails for a signed-in route that doesn't.
- An account can have 100 sessions at once (`sessions.max`). A sign in beyond that ends the session unused longest. It's never refused, so holding an account's sessions can't keep its owner out. See [How Many Sessions](devices-and-sessions.md#how-many-sessions).
- A session ends after two hours unused (`sessions.idle`) and 30 days after sign in (`sessions.absolute`). Both are counted on the registry record, not on your session driver or `session.lifetime`.

  Each assurance level lapses on NIST's clock: AAL2 after one hour idle or 24 hours, AAL3 after 15 minutes idle or 12 hours. The lapse holds until the user verifies again. A session past its level's limits is treated as the lower level and stays signed in. That's Keyring's reading of Sec. 5.1, and it departs from Sec. 5.2. With `sessions.end_on_lapse`, the session ends when the level it signed in at runs out, as Sec. 5.2 words it, and "remember me" brings nothing back.
- A browser that ticked "remember me" may stay away for 14 days (`sessions.remember_idle`) and be signed back in, all within the 30 days. After two hours unused, the session holds no level, so anything behind `keyring:aal2` or `keyring.fresh` asks again. See [Inactivity and "Remember Me"](devices-and-sessions.md#inactivity-and-remember-me).
- "Remember me" can't outlast the session it was ticked for. Laravel's cookie signs nobody in alone. The browser also holds a Keyring cookie naming that session's registry record. Coming back carries the session on with the limits it started with and nothing proved. Once the record has timed out, been revoked or been ended by a risk response, both cookies are refused, even by a client that kept them after being told to delete them.
- A "remember me" cookie works once. Coming back moves the session to a new record and issues a new cookie, so a copy of the pair brings back nothing the original browser hadn't already had. If a used cookie is sent again, or a browser is still on the record it named, two browsers held the pair. The session then ends for both, with `RememberMeReused` and a `remember_me_reused` log entry. The same browser's other requests in the next `sessions.remember_grace` (10 seconds by default) join the session the first one resumed instead. They can't start another session, and resending the cookie doesn't extend those seconds.
- A resumed session's device, IP address and browser are those of the request that resumed it, kept on its own record. The record from before is never compared with them.
- Users can always see their sessions at `/user/sessions`, whatever features are on, and can end any one or all the others. Ending needs a fresh verification, looking doesn't, and users only find their own sessions.
- A session's registry ID, which the "remember me" cookie carries, is never sent to a page. The sessions list names each session by a keyed hash, which can't be turned back into the ID or used as a cookie.
- If a session's registry record has gone missing, the session is signed out rather than started over.
- An administrator can end one user's sessions, or everyone's, with `php artisan keyring:sign-out`. "Remember me" brings none back. See [For Administrators](devices-and-sessions.md#for-administrators).
- [Impersonation](impersonation.md) is off, and refused for everyone until your app says who may. Starting is a `POST` behind two factors proved in the last 15 minutes. The impersonated session is a registered session of its own, on a new ID. It proved nothing, can't step up, and ends by itself after an hour. Keyring's own security changes are refused while it runs. Who may impersonate whom is asked on every request, so taking the right away ends one that's running. Going back needs the impersonator's own session still good, not just their ID, and the browser still holding the impersonation it started. Both accounts' security logs record the start and the end.

  The impersonator's session is kept from lapsing while they're busy, but a gap between requests past a level's idle limit still lapses it. They come back at AAL1 at most, or are signed out under `sessions.end_on_lapse` if they signed in higher, and nothing counts as fresh. So a page that sends the stop can't then act as an administrator who proved a second factor. Put admin routes behind `keyring:aal2` rather than `auth` alone, since `keyring:aal2`, `keyring.fresh` and other step-ups ask again. Their session moves to a new record as they come back, so a copy from while they impersonated leads nowhere.
- An account your app stops letting sign in is refused wherever a session starts or carries on. That's [`allowSignInWhen()`](sign-in-flow.md#who-may-sign-in). The first refused request ends every session the account has, with its "remember me" cookies and trusted devices. Until a session makes a request, it stays on record, so call `app(Sessions::class)->signOutEverywhere($user)` as you set the flag.
- Signing a user out everywhere and a session moving to a new record take turns, so a "remember me" cookie that comes back at that moment can't carry a session past the sign-out.
- A request that saves a stale copy of its session can't undo a revocation.
- A request sent with a session ID that a sign in, step-up or sign-out has since replaced almost never saves that session or sends its cookies. That holds on any route that starts the session through Keyring's `StartSession`, including an identity provider's callback. Keyring remembers the ID before it destroys the session, and looks it up as the session starts and again just before it's saved. So the passkey options, a second press of a button, a page still loading, or the login page still running as the browser returns from a provider can't put the browser back in the old session. A "remember me" cookie can't sign such a request in under an ID of its own. A request sent with the ID later, while Keyring remembers it, gets a fresh, empty session.

  The gap left is between that last look and the save. Only the session lock closes it, so a request on a locking route waits for a sign in that takes it too. Another look would only shorten the gap, so Keyring doesn't add one. While the rate limiter's store is down, sessions are saved as Laravel saves them. See [Requests That Overlap a Sign In](devices-and-sessions.md#requests-that-overlap-a-sign-in).
- After a password change, an email change or a new sign-in method that signs out the other sessions, no copy of the cookie made before it stays signed in, whatever order the requests ran in and whatever ID the copy ended up with. Each such change, like every step-up and "sign out other sessions", moves the session to a new record that only the browser making the change knows.

  A copy that changed the session first, by signing out the others or stepping up, moved it to a record of its own. So the owner's change is refused and the owner's browser is signed out, and signing in again and making the change signs the copy out. A copy that changes the session while the owner's change runs is ended by that change's sign-out, or the change finds its record moved on and revokes it wherever it went. That signs out both browsers, and it's announced as a [contested session](devices-and-sessions.md#a-contested-session).

  Keyring's own routes for those changes take the session lock, so two sent with one session ID run one after the other. Your own call to `signOutEverywhere($user, except: ...)` keeps that record for whoever holds it, so call `signOutOthers()` instead, or `rotate()` after it. See [Requests That Overlap a Sign In](devices-and-sessions.md#requests-that-overlap-a-sign-in).
- Laravel's session ID is never stored by Keyring or written to the security log.
- Devices are recognised by a random, httpOnly cookie stored as a hash. A device is never a factor. It's an input to your policy and risk signals only.
- Keyring's device and "remember me" cookies are httpOnly and `SameSite=Lax`. Once the app is served over HTTPS (`APP_URL` is `https`, or `session.secure` is on) they're always `Secure`, with the `__Host-` prefix, or `__Secure-` when your cookies are shared with subdomains or kept to a path. See [Keyring's Cookies](devices-and-sessions.md#keyrings-cookies).
- Signing out everywhere also stops trusting other devices and cancels pending email changes, so whoever had the account can't skip the second factor on a trusted device or finish a change they started.
- A device is trusted only after a login that reached AAL2, never after the password alone or an emailed code. A device never takes a cookie value the browser sent. The first sign in from a browser, a login that reaches AAL2, and any grant of trust each give the device a new value, so a cookie placed in the browser before sign in can't make it recognised.
- Every device stops being trusted when the password changes, an authenticator is removed, an email change is applied, or a signed-in request places a risk lock. A lock from a login attempt doesn't do this (see [Signing In](#signing-in)).

### Account Changes

- With `Features::updatePasswords()` and `Features::emailChanges()` on, `password` and `email` change only through Keyring's flows. `Keyring::withoutProtection()` gets around that, and is announced and logged. Without those features, your app changes those attributes itself.
- An email change needs a fresh verification, confirmation from the new address, and confirmation from the current address. The last can be skipped only when the session proved a second factor the account has had for at least a week (`email_changes.established_after`) and already had when the session signed in. A recovery code doesn't count.
- An email change never reveals whether the new address has an account, in its answer, its timing or the pending change it shows. Its emails, like the reset email, are sent after the response. It applies only if the address is still the one it was requested from.
- Emailed links (verification, email change confirmation and revert, "this wasn't me") act only on a button press, a POST. So mail scanners that open them change nothing. No `GET` route changes state, except the three [single sign-on](sso.md) needs: the sign in redirect, the confirm redirect (`GET /confirm/sso/redirect`) and the callback. The callback finishes only a request this browser's session started, which its state has to name.

  The two redirects only start a request in the browser's own session. A confirm redirect opened from another site, while a confirm is in progress, sends the user to their provider. With `freshness` set to `reauthenticate`, they sign in there again. With `round_trip`, they're let straight through and the session comes back fresh without them doing anything, which is the [known limitation](#other-limits) of `round_trip`. A `never` provider isn't offered for a fresh verification, so its confirm redirect answers `404` there. Toward a level, it's a round trip that counts no more than signing in again would, and never as fresh.

  The page posts the link's token or signature in the body, to a URL without it, as the password reset does, so the acting request doesn't leave the token in access logs a second time.
- A password reset with a bad token gets the same answer for every address. Password rules, whose minimum is lower for accounts with MFA, run only once the token checks out.
- Reverting an email change signs out every session, ends any sign in waiting for its second factor, closes later changes, and removes sign-in methods that weren't established when the change was asked for. It also removes the recovery codes when none of what's left is a factor they could recover. Cancelling a change doesn't stop its revert link working.
- While an email change can be reverted, nobody else can take the address it replaced, so the revert always has somewhere to put it back.
- A password reset gives the same answer for every address. It signs out every session, cancels pending email changes, unlinks every identity provider, and lifts risk locks and sign in lockouts.
- A password change takes the current password as well as a fresh verification. Keyring checks both itself rather than leaving it to your action. A user with no password sets one with the fresh verification alone. The new hash is saved only over the one that was checked, under a row lock, and only while the session is still signed in, so a change that overlaps a reset can't replace the password the reset set.
- Password changes cancel pending email changes, so someone who knew the old password can't finish one.
- Every change to how someone signs in can end their other sessions. A reset and a reverted email change end every session. A password change and an applied email change end the others, unless you say otherwise with `sign_out_others` on the request or `email_changes.sign_out_others` in the config. Adding or removing an authenticator, or making new recovery codes, ends the others when the request sends `sign_out_others`. `DELETE /user/sessions` is always registered, whatever features are on.
- New passwords need at least 8 characters with a second factor and 15 without. Neither minimum can go below 8. Any characters are accepted, with no composition rules.
- New passwords are checked, in every environment, against the 10,000 most common passwords of 8 characters or more and the 3,000 most common of 15 or more, and against your app's name, the words in `passwords.context`, and the user's own name and email address. Look-alike characters are read as letters. The whole password is compared (NIST SP 800-63B-4, Sec. 3.1.1.2), so a password made up of those words is refused, while a passphrase with only one of them in it isn't.
- In production, new passwords are also checked against Have I Been Pwned. If that service can't be reached, the check lets the password through, unless you set `passwords.refuse_unchecked`.
- bcrypt silently cuts passwords at 72 bytes, so Keyring refuses longer ones instead of truncating. To accept every password up to `passwords.max`, hash with argon2id. A password bcrypt can't hash at all, one with a NUL byte, is refused with the other rules, so registration, change and reset all answer with a validation error.
- Passwords never expire. A user is held until they choose a new one when there's evidence the password is compromised (NIST SP 800-63B-4, Sec. 3.1.1.2). That evidence can come from your app, from your own risk response, or from Keyring's response when the `BreachedPassword` signal finds the password used at sign in in a breach. That signal is off until you turn it on. The hold outlasts sign out and a cleared cache, ends with a password change or reset, and is never placed on an account without a password.

### Links and Headers

- Every Keyring response is sent with `Cache-Control: no-store, private` and `X-Content-Type-Options: nosniff`. Signing out also sends `Clear-Site-Data`.
- Emailed links (password reset, email change, verification and "this wasn't me") and the callback URL Keyring sends to identity providers are built from `APP_URL`, never from the request that caused the email. So neither the `Host` header nor an `X-Forwarded-Prefix` from your proxy is used.
- Signed links are signed over the path and query only, and are checked with `keyring.signed:relative`, which is Laravel's `signed` middleware with refused links logged. So a forged `Host` can't redirect them.
- Pages opened from emailed links have the token or signature in their URL, so they're sent with `Referrer-Policy: no-referrer`. Nothing they load is told that URL, including your assets and analytics. A failed form still finds its way back, because Keyring notes the page in the session.
- After signing in, confirming or verifying an address, Keyring goes on to an intended URL only if it's on one of the app's own origins (the request's, `APP_URL`'s, or the `keyring.domain` host's, scheme, host and port included), or a path. When Laravel stops a guest's form post or `HEAD`, it keeps the request's `Referer` as the intended URL, whatever site that is. Keyring drops one on another site, including `//host`, backslash and userinfo tricks, and goes to `home` instead, in the redirect and the JSON `redirect` alike. See [Where They Go Next](sign-in-flow.md#where-they-go-next).
- The page a user was going to when Keyring sent them to enroll or change a password is kept in the session, with its user and time. It's saved only for a top-level navigation or an Inertia visit, never an image, `fetch()` or prefetch. It's handed back only on the app's own origin, to the same user, within an hour, and signing in forgets it.
- Every other Keyring response sends `Referrer-Policy: same-origin`, so other sites never see its URL.
- A site that opens a Keyring page in a new window keeps no handle on it. Each response is sent with `Cross-Origin-Opener-Policy: same-origin-allow-popups`, unless it already has that header. A window the page opens itself, such as a social login's, still answers to the page.
- No Keyring response may be shown in a frame. Each is sent with `X-Frame-Options: DENY`, which covers the one-press pages (confirming or undoing an email change, reporting a device, verifying an address) and the sign in, challenge and confirm pages. Otherwise a page on another site could load them invisibly and line its own button up over them. A response that already says who may frame it, with its own `X-Frame-Options` or a `frame-ancestors` directive, is left alone. See [A Content Security Policy](#a-content-security-policy).
- An Inertia app keeps the policy of the page it first loaded. So when a form on an emailed link's page succeeds, Keyring answers with a full page visit (a `409` with `X-Inertia-Location`), and the next page gets its own policy. Otherwise every page after it would send no `Referer`.

#### Emailed Links

An app on several domains may need its links to start somewhere other than `APP_URL`, such as the user's tenant:

```php
Keyring::linkRootUsing(fn () => tenant()->url);
```

Work the root out from something the server knows. The request's `Host` header is whatever the sender says, and a link built from it would send a real reset token to the sender's site. The signature covers the path and query, so links keep working under any root.

A frontend that Laravel doesn't serve sets the root to its own URL and serves a page at each of Keyring's paths. Those pages need `Referrer-Policy: no-referrer` and `Cache-Control: no-store` of their own, since Keyring's headers reach only Laravel's responses. See [Headless Frontends](headless.md#emailed-links).

#### Tokens in Emailed Links

An emailed link has to carry what makes it work, so its token or signature is in the URL of the page it opens. OWASP ASVS 5.0.0 (14.2.1) asks for nothing sensitive in a URL, and these links can't meet that. Keyring does what it can: the page changes nothing and posts the token in the body of the acting request, and the page is sent with `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. Every link expires:

- a reset link stops once it's used, or after `auth.passwords.*.expire` (60 minutes in a new app),
- an email change's confirming links last 24 hours (`email_changes.confirmable_for`), and its undo link a week (`revertable_for`), each working once,
- a verification link lasts `auth.verification.expire` (60 minutes),
- a "this wasn't me" link lasts a week (`devices.report_link_for`).

The reset link also carries the account's email address, as Laravel's own does. Laravel's broker finds a reset by address, and its table holds the token as a password hash that can't be looked up. So the form has to post the address. Most reset pages, Laravel's starter kits included, show it filled in and read-only. The address is less of a secret than the token, since it's only who the email went to.

To keep the address out of the URL, build the link yourself and have your page ask for the address. Keyring leaves a callback of yours alone:

```php
use Illuminate\Auth\Notifications\ResetPassword;
use Keyring\Support\Url;

ResetPassword::createUrlUsing(fn (User $user, string $token) => Url::route('password.reset', ['token' => $token]));
```

`Url::route()` builds the link from `APP_URL`, as Keyring's own does. The `reset-password` page then receives an empty `email`.

### Request Input

A URL ends up in access logs, proxies and browser history, which a request body doesn't. Laravel's `$request->input()` reads the query string as well as the body, so a password sent as `POST /login?password=...` would work and be logged. Keyring avoids that.

- Keyring reads anything that proves something from the body alone, as a form or JSON. That covers passwords (signing in, confirming, changing, resetting, registering, removing the last second factor), codes, WebAuthn credentials, the reset token, and the tokens and signatures that [emailed-link](#links-and-headers) pages post.
- Sign in, challenges, step-up, enrollment and resets validate against the body. A required field that only appears in the query string fails as missing, including a factor's `rules()`.
- Your `CreatesNewUsers`, `ResetsUserPasswords` and `UpdatesUserPasswords` actions receive the body, not the query string.
- A `GET` has no body. So a sign in started from a `GET` route with `Keyring::attempt()`, such as an identity provider's callback, reads the query string. The callback's code and state are in its URL, as OAuth needs. The code is no use without the PKCE verifier, which never leaves the session.
- Fields that prove nothing may come from either: `remember`, `trust`, which authenticator to show, `sign_out_others`, and the new address of an email change.

### Storage

- TOTP secrets are encrypted with `APP_KEY`. The [Cryptography](#cryptography) section lists every algorithm and key.
- Recovery codes and email codes are stored as keyed hashes (HMAC-SHA-256). A recovery code is stored only if it has 112 random bits or more: Keyring's own have 128, and codes imported from Fortify have 119. Nothing else is stored or accepted. A sent code is short, so its hash is kept in your cache for ten minutes at most, with five guesses allowed.
- Keyed hashes never use `APP_KEY` directly. Recovery codes, one-time codes, reserved addresses, WebAuthn user handles and session handles each have a key derived from `APP_KEY` with HKDF. A hash made for one kind can't pass as another, and none is made with the key that Laravel encrypts and signs with.
- Email change tokens and device tokens are stored as SHA-256 hashes. The addresses in a pending change are encrypted.
- A session's registry ID is stored as it is. See [Algorithms](#algorithms) for why an ID read from the database signs nobody in.
- WebAuthn credential IDs longer than 512 characters are refused, not cut short.
- WebAuthn user handles are an HMAC of the user's model and ID, never the ID or email itself, so two user models with the same ID don't share one.

### Logging

- Out of the box, Keyring records sign ins, failed factors, lockouts, session starts and ends, sessions that "remember me" carried on, and every change to how an account signs in. Sessions your own code starts with `Auth::login()` aren't recorded. Entries go to the [security log](security-log-and-emails.md) table, which is on by default, or to your app's log if you turn it off. Nothing records nothing.
- Invalid UTF-8 in an entry's details is cleaned up so the entry is still written. For example, an authenticator's name may predate Keyring's refusal of bad names. If details can't be kept at all, the entry is written without them and the reason is reported. Authenticator names are kept as valid UTF-8 when saved through the model.
- Refused requests are recorded too: someone else's authenticator, device or verification link; a sign-in method that wasn't added; a removal that would leave the account unable to sign in; an emailed link with a wrong, ended or expired token or signature; a form the rate limiter turned away; and a verification the pipeline's final gate refused. None of this changes the answer the requester gets.
- No entry holds a password, code, token, signature, session ID or request body. Form validation errors aren't logged.
- Every entry has a severity, the time, and, when `security_log.context_key` is set (`trace_id` by default), the ID of the request that wrote it. In the table the time is in `app.timezone`, which is UTC unless you change it. In your app's log it carries its offset. See [Times](security-log-and-emails.md#times).
- A refused request can't fill the log. A lock is logged once when it starts, not for each request it refuses. Refusals are also capped per account or IP address, and at the cap a single entry says where the log stopped. See [Refusals That Repeat](security-log-and-emails.md#refusals-that-repeat).
- A failed log write never fails the sign in, so a refused attempt stays refused. The one exception is `Keyring::withoutProtection()`, which doesn't run unless its entry was written.
- Old entries, devices, ended email changes, ended sessions and old sign-in changes are deleted daily by a task Keyring schedules itself. A force deleted user's records go with them.

## What Keyring Keeps

This section covers what Keyring stores about a person: how it's protected, how long it stays and who can read it. The list comes from the migrations, so any columns you add hold whatever you put in them too.

| Where | Personal Data | Protected By | Kept For |
|---|---|---|---|
| `keyring_authenticators` | The name the user gave it. TOTP secrets and recovery codes in `secret`. A passkey's credential ID, public key, AAGUID and transports, and the address an email code goes to, when a factor keeps one. | `secret` is encrypted with `APP_KEY`, and its recovery codes are keyed hashes. Credential IDs and public keys are plain: public by design and useless without the key. `secret`, `public_key` and `credential_id` are hidden when serialised. | Until removed, an email change is undone, or the user is force deleted. |
| `keyring_devices` (with `Features::devices()`) | IP address, user agent, a name, and the [location](devices-and-sessions.md#locations) your locator returned. | The device cookie's token is a SHA-256 hash, hidden when serialised. The rest is plain. | 30 days after signing out (`devices.keep_revoked_for`), a year after last seen (`devices.keep_unseen_for`), or until it's the oldest past `devices.limit`. |
| `keyring_sessions`, or your cache with the `cache` driver | User ID, IP address, user agent, whether "remember me" was ticked, and when they signed in and were last active. | Keyring's own random ID, never Laravel's session ID. The rest is plain. | Until it expires or is revoked, then the next daily prune. A replaced "remember me" record stays until it would have expired. |
| `keyring_pending_changes` (with `Features::emailChanges()`) | The new and old email address. | Both addresses are encrypted with `APP_KEY`. A keyed hash of the old address finds the change. The three tokens are SHA-256 hashes, hidden when serialised. | 30 days after the change ended (`email_changes.keep_ended_for`). |
| `keyring_events` (with `Features::securityLog()`) | IP address, user agent, device ID, and in `meta` an authenticator's name or a device's description. | Plain. Never a password, code, token, signature, session ID or request body. | 180 days (`security_log.keep_for`). |
| `keyring_failure_counts` | The user, the factor, the authenticator, and two counts of failures in a row. | Plain. | Until a success, a reset or `Keyring::unlock()` clears it, or the authenticator is removed. Never pruned, since it keeps an authenticator [refused at the cap](#at-the-cap). |
| `keyring_password_holds` | That a new password is due, the reason your app or a risk response gave, and the hash of the password the hold was placed over. Write nothing personal there. | The password hash is hidden when serialised. The rest is plain. | In force until the password changes. Then kept lifted for a year (`PasswordHold::KEEP_LIFTED_FOR`) and pruned. Deleted at once if the hold is called off. |
| `keyring_sign_in_changes` | The user, when an established sign-in method or its recovery codes were last removed or replaced, and when a first password was set from a session. | Plain. | Until it no longer [freezes](authenticators.md#frozen-sign-in-methods) anything (`authenticator_changes.established_after`), then pruned. |
| Your app's log (without `Features::securityLog()`) | The same as `keyring_events`, one line per event. | Whatever protects that channel. | Whatever that channel keeps (`days` on a `daily` channel). |
| The session | A sign in waiting for its second factor, an enrollment in progress (including the secret being set up), what a form or Inertia response hands the next page (such as that secret or new recovery codes), and what the session has verified. | Encrypted with `APP_KEY` in the session, whichever driver holds it. | 10 minutes for a pending login (`pending_logins.keep_for`), 15 for an enrollment (`enrollments.keep_for`), otherwise the session's life. |
| The rate limiter's cache store | Attempt counts, keyed by a SHA-1 of the factor with the account, the typed username or the IP address. Hashes of sent codes, marks for answered WebAuthn challenges, marks for ended impersonations (keyed by a SHA-1 of the session handle), and enrollments under way. Risk locks in `risk.store`, keyed by a SHA-1 of the user's model and ID. | Hashed keys, so no names or addresses to read back. A risk lock's key is unkeyed, so anyone who knows an ID can work it out. | A minute for counts, up to 24 hours for locks, 30 days for typed-name failures (`limits.remember_names_for`). |
| Laravel's own tables | The reset token and address in `password_reset_tokens`, and `remember_token` on your users table. | Laravel hashes the reset token. | `auth.passwords.*.expire`. Keyring deletes a user's reset tokens when they're deleted or their address changes. |

To store less of an address, or none, see [What's Stored](security-log-and-emails.md#whats-stored). `Keyring::recordIpsUsing()` applies to devices, sessions and the log alike. Security emails carry the IP address and a browser description of the user they're about.

**Who can read it.** Keyring has no admin screens, and no route returns another person's records. A signed-in user can read their own: [`GET /user/devices`](devices-and-sessions.md#listing-and-revoking-devices) lists devices with IP address and location, and ["was this you?" alerts](security-log-and-emails.md#was-this-you-alerts) show the type, time and IP of entries about their account. [`Keyring::activity($user)`](security-log-and-emails.md#showing-recent-activity) returns their entries, minus the types in `security_log.unlisted`, if you build a page for them. Everything else is reached only through your own code, or by whoever can read your database, cache and logs. Restrict those, and treat `keyring_events` and the log channel as an audit log.

**Deleting someone.** Force deleting a user deletes their authenticators, devices, pending changes, security log entries, failure counts, password holds and reset tokens, and revokes their sessions for the next prune. A soft deleted user is signed out everywhere and loses their reset tokens, but keeps the rest until each record's own time is up, in case they're restored.

## What Your App Must Provide

Keyring sets headers and cookies on its own responses. The rest belongs to your app and server, because it covers every response, not only Keyring's.

| Your App Provides | Keyring Does | Keyring Doesn't |
|---|---|---|
| HTTPS on every request, and HSTS | Builds emailed links from `APP_URL`, and keeps its cookies to HTTPS once `APP_URL` is `https` | Redirect HTTP to HTTPS, or send `Strict-Transport-Security` |
| Trusted proxies, behind a load balancer | Reads the client's address and scheme from the request Laravel gives it | Work out which proxies to trust |
| `SESSION_SECURE_COOKIE=true` | Makes its own two cookies `Secure`, with the `__Host-` prefix | Change the flags or names of Laravel's session, CSRF or "remember me" cookies |
| A `Content-Security-Policy` with `frame-ancestors` | Sends `X-Frame-Options: DENY` on its responses, unless yours already say who may frame them | Send a policy. Your layout decides what one must allow, and it doesn't stop your other pages being framed |
| `X-Content-Type-Options: nosniff` on your own responses | Sends it, with `no-store`, `X-Frame-Options: DENY`, a referrer policy and an opener policy, on every Keyring response | Add headers to routes that aren't Keyring's |
| A bot check, if your forms need one | Limits how often anything can be tried, and makes every refusal take as long as the next | Tell people from scripts. There's no CAPTCHA, challenge or minimum form time |
| A lock store every server shares | Takes Laravel's session lock on the routes that need one | Check that the lock store works. A store that doesn't fails silently |

### HTTPS and HSTS

Serve the whole app over HTTPS, redirect plain HTTP to it, and send `Strict-Transport-Security`, so a browser that has visited once never tries HTTP again. That's your web server's or load balancer's job, for every response.

Set `APP_URL` to your `https://` address. Keyring takes that as a sign the app is served over HTTPS. It's where emailed links start and the origin passkeys are bound to, and it decides whether [Keyring's cookies](devices-and-sessions.md#keyrings-cookies) are `Secure` and prefixed. Unset, it defaults to `http://localhost`, which is then trusted as one of the app's own origins (see [Where They Go Next](sign-in-flow.md#where-they-go-next)). So set it in production.

Without HTTPS, passwords, codes and session cookies cross the network in the clear, and browsers refuse passkeys and security keys except on `localhost`.

> [!NOTE]
> Keyring still works over plain HTTP for local development. It uses unprefixed cookies that aren't forced `Secure`.

### Trusted Proxies

Behind a load balancer or CDN that ends TLS, tell Laravel which proxies to trust with `trustProxies()` in `bootstrap/app.php`. Until you do, every request looks like plain HTTP from the proxy, which means:

- every user shares one address for the [per-IP limit](#rate-limiting), so one person's failures hold everyone up,
- the IPs in the security log and on the devices page are the proxy's,
- Laravel marks its cookies `Secure` only on requests it knows came over HTTPS, so without `SESSION_SECURE_COOKIE` they go out without it,
- the pages Keyring returns to after signing in are `http://` URLs. Only your HTTP-to-HTTPS redirect or HSTS brings the browser back to HTTPS. A form's `https://` `Referer` doesn't match the origin either, so a guest stopped on a form post goes to `home` unless the page is on `APP_URL`'s origin (see [Where They Go Next](sign-in-flow.md#where-they-go-next)).

Keyring's cookies don't depend on this, since they go by `APP_URL`. Trust only proxies you run. A trusted proxy's `X-Forwarded-For` is believed, so a client that can reach the app directly could choose its own address. `X-Forwarded-Prefix` and `Host` never reach an [emailed link](#links-and-headers), trusted proxies or not.

### Secure Cookies

Set `SESSION_SECURE_COOKIE=true` in production. Laravel then marks its session, CSRF and "remember me" cookies `Secure` on every response. Keyring reads the same setting, with `APP_URL`, for its own.

Keyring's two cookies need nothing from you. Over HTTPS they're `Secure`, httpOnly and `SameSite=Lax`, named `__Host-known_device` and `__Host-remembered_session`. If `SESSION_DOMAIN` is set, or `SESSION_PATH` isn't `/`, the prefix is `__Secure-` instead. See [Keyring's Cookies](devices-and-sessions.md#keyrings-cookies). If you set your own names, with `devices.cookie` or `sessions.remember_cookie`, they're used as written, so the prefix is yours to add.

Laravel's session cookie is yours to name, so give it the prefix too:

```ini
SESSION_SECURE_COOKIE=true
SESSION_COOKIE=__Host-session
```

A `__Host-` cookie needs `SESSION_PATH=/` and no `SESSION_DOMAIN`, which are Laravel's defaults. Laravel's "remember me" cookie (`remember_web_...`) can't be prefixed, and it signs nobody in without Keyring's cookie beside it. See ["Remember Me"](devices-and-sessions.md#remember-me).

Keep `SESSION_SAME_SITE` at `lax` or `strict`, and `SESSION_HTTP_ONLY` on. With [Single Sign-On](sso.md), use `lax`: under `strict` the browser drops the session cookie on the user's return from the provider, and every sign in, link and confirm through one fails. Keyring's routes use the `web` group, so Laravel's CSRF check covers every route that changes state. Don't exempt Keyring's paths, and if you replace `keyring.middleware`, keep the CSRF check in the list.

### A Content Security Policy

Keyring renders pages through your layout, so which scripts, styles and fonts a policy must allow depends on your app. Keyring sends no `Content-Security-Policy`, and yours must send one. Include `frame-ancestors`:

```
Content-Security-Policy: frame-ancestors 'none'
```

Use `'self'` if your app frames its own pages. Without it, another site can load a page in an invisible frame and line a button up over one of yours. The CSRF token doesn't help, because the press really comes from your page. `SameSite=Lax` cookies aren't sent to framed pages on other sites, which stops the signed-in case in current browsers. A page that works signed out is still exposed.

Keyring's own pages are covered without it. Every Keyring response has `X-Frame-Options: DENY`, which matters most for the login, challenge and confirm pages, where someone types a password or code, and for the pages emailed links open (`reset-password`, `email-verification`, `email-change`, `device-report`), three of which act on one press and work signed out.

Your policy can take `DENY`'s place. When a Keyring response already has a `Content-Security-Policy` with `frame-ancestors`, or an `X-Frame-Options` of its own, Keyring adds nothing. Keyring's middleware sees only the headers set by what runs inside it: the route and any middleware after it in `keyring.middleware`. A policy added further out, in your `web` group, global middleware or your web server, arrives after `DENY`. Browsers then go by `frame-ancestors` and ignore `X-Frame-Options`. Two different `X-Frame-Options` headers on one response are read as `DENY`, so if your server sends `SAMEORIGIN` everywhere and you want to frame Keyring's pages, send it from inside too, or use `frame-ancestors`.

Send the policy on every HTML response, with `X-Frame-Options: DENY` (or `SAMEORIGIN`) beside it for older browsers. Keyring adds nothing to your other pages.

### Headers on Your Other Responses

`Keyring\Http\Middleware\AddSecurityHeaders` runs only on Keyring's routes. Send `X-Content-Type-Options: nosniff` on the rest of your app too, so a browser never treats a response as a type it isn't. Decide your own `Referrer-Policy` and `Cache-Control` for pages that show account details. A small middleware on your `web` and `api` groups, or your web server's config, covers all of it.

If you remove Keyring's middleware from `keyring.middleware`, its responses lose `no-store`, `nosniff`, `X-Frame-Options`, the opener policy and the referrer policy, unless your own setup sends them. Pages that emailed links open need `Referrer-Policy: no-referrer` either way.

### Bot Checks

Keyring slows guessing with [rate limits](#rate-limiting). It doesn't tell a person from a script: no CAPTCHA, no challenge, no minimum time between showing a form and answering it. OWASP ASVS 5.0.0 asks for realistic human timing at Level 3 (2.4.2), and OWASP's Authentication Cheat Sheet suggests a CAPTCHA after failed attempts. The service, when to show it and what to do about people it gets wrong are your decisions.

For signing in, add the check as a [pipeline step](sign-in-flow.md#writing-a-step) before the limits, so a request that fails it is never counted as an attempt on anyone's account:

```php
namespace App\Keyring;

use Closure;
use Illuminate\Validation\ValidationException;
use Keyring\Pipeline\Context;

class CheckForBots
{
    public function __construct(
        protected BotCheck $bots,
    ) {}

    public function handle(Context $context, Closure $next): Context
    {
        // Where a sign in starts. A challenge page only comes after a right password.
        if ($context->identifying && ! $this->bots->passes($context->request)) {
            throw ValidationException::withMessages(['captcha' => __('Please confirm you are not a robot.')]);
        }

        return $next($context);
    }
}
```

```php
// app/Providers/KeyringServiceProvider.php
use Keyring\Pipeline\Steps;
use Keyring\Pipeline\Steps\EnsureNotThrottled;

Keyring::pipeline(fn (Steps $steps) => $steps->before(EnsureNotThrottled::class, CheckForBots::class));
```

`BotCheck` stands in for whatever you use: a CAPTCHA's server-side check, or a signed timestamp from your form saying how long ago it was shown. The step runs inside the timebox, so a refusal takes as long as any other.

Registration, password reset requests and the other forms don't go through the pipeline. Add a middleware of your own to [`keyring.middleware`](configuration.md#routes) for those, covering the routes you name, such as `register.store` and `password.email`.

### A Shared Lock Store

Laravel's session lock (`->block()`) is kept in `session.block_store`, or your default cache store when that's `null`. Keyring takes it on sign in, the passkey options, challenges and verifications, enrollment, renaming and removing an authenticator, the single sign-on routes, and the routes that change the password, sign out other sessions or devices, or confirm an email change. It keeps two requests in one session from spending the same state, and a stolen cookie from running a change alongside its owner.

A lock only keeps a request out if that request looks in the same place. So the store must be shared by every server and PHP process, and give real locks: Redis, Memcached, the database or DynamoDB. These give no exclusion at all, and nothing says so:

- `array` is kept per process. Under PHP-FPM, every request gets the lock at once. It's only right for tests.
- `null` hands out every lock it's asked for.
- `file` is on each server's own disk, so it works only on one server, or on a filesystem every server mounts.

A lock is held for 10 seconds at most, and a request waits up to 10 seconds for one. One that waits the full 10 fails with `Illuminate\Contracts\Cache\LockTimeoutException`, which your exception handler answers with a `500` unless you render it yourself. A request that runs longer than 10 seconds loses its lock, and the next request in that session can start alongside it. If both move the session to a new record, Keyring can't tell the second from a stolen copy, so it ends the session for both, as a [contested session](devices-and-sessions.md#a-contested-session).

A step-up, password change, sign-out of others, applied email change or new sign-in method that another request beat to it is caught by the [registry record](devices-and-sessions.md#requests-that-overlap-a-sign-in), not the session ID. Whichever comes second finds its record revoked or moved on, and is refused or ends the session for both. A stolen copy can't keep the record a change kept, whatever its ID. That still holds while `cache.limiter`, where Keyring remembers the IDs it replaced, is down.

## Cryptography

Keyring adds no cipher or hash of its own. Each one below belongs to PHP, Laravel or a library.

### Keys

| Key | Where It Lives | Used For |
|---|---|---|
| `APP_KEY`, and `APP_PREVIOUS_KEYS` for what was made before a rotation | Your environment | Laravel's encrypter and signed URLs. Keyring never uses it as a key of its own. |
| Five purpose keys: recovery codes, one-time codes, reserved addresses, WebAuthn user handles, and the handles a page knows sessions by | Nowhere stored. Derived on each use from `APP_KEY` (and each previous key) with HKDF-SHA-256, labelled by purpose | Keyring's keyed hashes. A hash for one purpose can't pass as another. |
| Each authenticator app's TOTP secret, 160 random bits | `keyring_authenticators.secret`, encrypted | Making and checking that app's codes. |
| Each passkey's or security key's public key | `keyring_authenticators.public_key`, as sent | Checking that key's signatures. The private key never leaves the authenticator. |
| Attestation root certificates | `webauthn.attestation_roots`, or your `TrustsAuthenticators` | Deciding which makers' keys a `requireAttestation()` factor takes. |
| The password hash | Your `users` table | Laravel's hasher (see below). |

If you rotate `APP_KEY` and keep the old one in `APP_PREVIOUS_KEYS`, encrypted values, signed links, recovery codes and reserved addresses keep working. [Known Limitations](#known-limitations) lists the short-lived values rotation ends.

### Algorithms

| Algorithm | Where | What It Protects |
|---|---|---|
| Laravel's encrypter, with your `app.cipher`: AES-256-CBC with an HMAC-SHA-256 tag by default, or AES-256-GCM | An authenticator's `secret` (TOTP secrets, recovery code hashes, and whatever your code factor keeps). A pending change's `value` and `previous_value` (both addresses). Pending logins, enrollments and flashed page results in the session, whatever the driver | Secrets and addresses at rest. |
| Laravel's cookie encryption, the same cipher | The device cookie and the "remember me" pairing cookie, when your `web` group encrypts cookies, as it does by default | Tokens in the browser. |
| HMAC-SHA-256 under a purpose key | Recovery codes; emailed codes, including your own code factors', while they wait to be typed; the lookup hash of an address an email change holds; the WebAuthn user handle; the handle a page knows a session by | Values only compared or looked up, never read back. |
| SHA-256, unkeyed | Device tokens and email change tokens (confirm, current address, revert) | Long random tokens (well over 128 bits), so a copy of the table isn't a usable token. |
| SHA-256, unkeyed | The mark a pending login keeps of the password hash and address, inside the encrypted session | Noticing that either changed. Not a secret. |
| None: stored as it is | A session's registry ID, in `keyring_sessions` or the cache | Nothing, on purpose. The ID does nothing outside a Laravel session, which is kept on the server or, with the `cookie` driver, in a cookie encrypted with `APP_KEY`. It works inside the "remember me" cookie, which is encrypted the same way. Laravel keeps its own session IDs and `remember_token` the same way. |
| HMAC-SHA-1, or HMAC-SHA-256 or HMAC-SHA-512 where [set up with one](factors.md#authenticator-apps-totp) | TOTP codes (RFC 6238), six digits every 30 seconds | A legacy algorithm in OWASP ASVS 5.0.0's Appendix C (11.4.1). It's the default because every authenticator app makes it. |
| Laravel's hash manager, with `hashing.driver`: bcrypt by default, or Argon2id | Passwords, the hash an unknown account spends, and the reset tokens Laravel's broker stores | Keyring calls `Hash` and never picks the algorithm or cost. |
| ECDSA P-256 with SHA-256 (ES256), Ed25519 (EdDSA), and RSASSA-PKCS1-v1_5 with SHA-256 (RS256, off by default, 2048 bits at least) | Passkey and security key signatures, limited to [`webauthn.algorithms`](passkeys.md#signature-algorithms) | Proof of holding the key. SHA-256 also hashes the client data and relying party ID, as WebAuthn defines. |
| X.509 path validation: ECDSA, Ed25519, Ed448 or RSASSA-PKCS1-v1_5 over SHA-224 or longer, RSA keys of 2048 bits at least, never SHA-1 | Attestation chains, only for a [`requireAttestation()`](passkeys.md#requiring-attestation) factor | Which maker's key this is. The algorithms are the maker's own, so RSA with PKCS #1 v1.5 padding is accepted, which ASVS doesn't approve. Several makers' roots use it (11.6.1). |
| HMAC-SHA-256 with `APP_KEY`, by Laravel's URL signing | The email verification and "this wasn't me" links | That your app made the link for that route, and it hasn't expired. |
| SHA-1, unkeyed | The address in Laravel's verification link; shortened cache keys for limits, sent codes and enrollments; the breached-password lookup, which sends the first five characters of a SHA-1 | Nothing rests on it. The link is signed, a cache key isn't secret, and the lookup is the API's own format. |

### Random Values

Every random value comes from the operating system's generator, through PHP's `random_bytes()` and `random_int()`. `Str::random()` is built on `random_bytes()`. The code that issues secrets never uses `rand()`, `mt_rand()` or `uniqid()`. The conformance suite uses `uniqid()` only for throwaway test addresses.

| Value | Made With | Size |
|---|---|---|
| Recovery codes | `random_bytes(16)` | 128 bits each |
| WebAuthn challenges | `random_bytes(32)` | 256 bits |
| TOTP secrets | `random_int()`, 32 base32 characters | 160 bits |
| Device tokens | `Str::random(40)` | About 238 bits |
| Session registry IDs (one of which is the "remember me" pairing) | `Str::random(40)` | About 238 bits |
| Pending login IDs, enrollment IDs and the reference a sent code is kept under | `Str::random(40)` | About 238 bits |
| Email change tokens | `Str::random(48)` | About 285 bits |
| Laravel's "remember me" token, when Keyring replaces it | `Str::random(60)` | About 357 bits |
| WebAuthn user handles | HMAC-SHA-256 of the user's model and ID under a purpose key, not random | 256 bits, not guessable without `APP_KEY` |
| Emailed codes | `random_int()` | Eight digits, about 27 bits. Short on purpose: they last 10 minutes and allow five guesses. |
| The password an unknown account's hash is spent on | `Str::random(32)` | Thrown away. |

### Changing an Algorithm

| To Change | How | What Happens to Stored Values |
|---|---|---|
| The password hash or its cost | `hashing.driver` and its options | Nothing to re-make. Each password is rehashed at its owner's next sign in. |
| `APP_KEY` | Set the new key, with the old in `APP_PREVIOUS_KEYS` | Encrypted values are read with the old key and written with the new as they're next saved. Recovery codes and reserved addresses are found under either. A sent code waiting to be typed stops working. |
| The cipher | `app.cipher` | Laravel reads only what the current cipher wrote. So every authenticator secret and pending change must be decrypted and saved again, in a migration of yours, before the old cipher goes. Pending logins and enrollments end. |
| The WebAuthn algorithms | `webauthn.algorithms` and `webauthn.minimum_rsa_bits` | Adding one changes nothing stored. Removing one refuses keys that sign with it, so their owners must add a new key. A key's algorithm can't change. |
| The TOTP digest | The factor's `algorithm` | Only apps added afterwards use it. An authenticator keeps the digest it was set up with, so each user adds their app again to move. |
| The keyed hash (HMAC-SHA-256) or how its keys are derived | Fixed in code | A new release would re-make them. Reserved address hashes can be recomputed from the encrypted address. Recovery codes can't, since only the hash is kept, so they'd be issued again. A WebAuthn user handle stays while the user has a key that knows it. |
| The token hash (SHA-256) | Fixed in code | Tokens can't be rehashed, so device cookies and pending email change links would be issued again. |

The last two rows are where Keyring falls short of OWASP ASVS 5.0.0's 11.2.2, which asks that any algorithm can be swapped. Stored hashes carry no tag saying which scheme made them, so a release that changed one couldn't keep old and new side by side. It would re-make what it can and issue the rest again. A tag is worth having only on the day of such a change. Neither algorithm has a weakness to move away from, so Keyring doesn't carry one yet.

### Peppering Passwords

NIST SP 800-63B-4 recommends (Sec. 3.1.1.2) that, beyond the salted hash, you add a keyed hash or encryption of the password with the secret kept apart from the database: a pepper. OWASP's Password Storage Cheat Sheet says the same. Keyring doesn't build one in, for three reasons. The password hash is your `users.password` column and Laravel's hasher, shared with everything else that checks a password, so a pepper only Keyring knew would break those checks. A pepper protects only if its key lives where the database's attacker can't reach, such as an HSM, a secrets manager or a separate environment, and that's your infrastructure's decision. And losing or rotating a pepper locks out every user at once, so it needs a plan that belongs to whoever runs the app.

Keyring checks and sets passwords through Laravel's `Hash`, so a pepper added there covers every flow: signing in, confirming, changes, resets and the rehash at sign in. Register a driver that wraps the one you use:

```php
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Support\Facades\Hash;

class PepperedHasher implements Hasher
{
    public function __construct(
        protected Hasher $hasher,
        #[\SensitiveParameter] protected string $pepper,
    ) {}

    public function make(#[\SensitiveParameter] $value, array $options = []): string
    {
        return $this->hasher->make($this->pepper($value), $options);
    }

    public function check(#[\SensitiveParameter] $value, $hashedValue, array $options = []): bool
    {
        return $this->hasher->check($this->pepper($value), $hashedValue, $options);
    }

    public function info($hashedValue): array
    {
        return $this->hasher->info($hashedValue);
    }

    public function needsRehash($hashedValue, array $options = []): bool
    {
        return $this->hasher->needsRehash($hashedValue, $options);
    }

    // Base64, because a raw HMAC can hold a NUL byte, where bcrypt stops reading.
    protected function pepper(#[\SensitiveParameter] string $value): string
    {
        return base64_encode(hash_hmac('sha256', $value, $this->pepper, true));
    }
}

// In a service provider's boot().
Hash::extend('peppered', fn () => new PepperedHasher(
    Hash::driver('argon2id'),
    config('services.password_pepper'),
));
```

Then set `hashing.driver` to `peppered`, after settling three things:

- **Existing passwords.** A hash made without the pepper won't match. Either have `check()` fall back to the bare hasher and report `needsRehash()` for those, so each moves over at its owner's next sign in, or add the pepper before there are users.
- **Rotation.** Changing the pepper changes every hash. Keep the old pepper to check against, and rehash on sign in.
- **Length.** The HMAC is 44 characters whatever was typed, so bcrypt's 72-byte limit no longer truncates. But Keyring's [password rules](protected-changes.md#password-rules) follow `hashing.driver`, so with a driver other than `bcrypt` they stop refusing passwords over 72 bytes. A password over 72 bytes is still refused at sign in while its stored hash is bcrypt, because Keyring can't tell a peppered bcrypt hash from a plain one. So wrap Argon2id, or keep new passwords to 72 bytes with a rule of your own.

## What a Request Costs

The operations below are the expensive ones, and what stops a stranger running them without limit. All of it happens inside the request. Keyring starts no background work, apart from the emails noted.

| Operation | When | What Bounds It |
|---|---|---|
| One password hash (bcrypt or Argon2id, at your cost setting) | Every password attempt the limits let through, including for a name with no account, which spends a hash on a random password so both take the same time | The [rate limits](#rate-limiting) come first: 5 a minute per account and per typed name, 20 a minute per IP address, with doubling locks. An attempt the IP limit refuses hashes nothing. One the account's own limit refuses quietly still spends a hash, as does one a typed name's limit refuses with a `429`, so every refusal costs the same. New passwords on registration, change or reset are behind the `keyring` limiter, at 6 a minute. |
| A worker held for `timebox` (500ms) | Every refused verification, a `429` included | It's a sleep, not CPU work, but it holds a PHP worker, and Keyring doesn't bound how many. Your web server's or load balancer's connection and request limits, and the worker pool's size, bound it. Lowering `timebox` frees workers sooner but makes timing less even. |
| The breached-password lookup, an HTTPS request to Have I Been Pwned | Setting a password, in production by default (`passwords.uncompromised`). And each password sign in, if you add the `BreachedPassword` signal, which is off by default | Behind the `keyring` limiter for new passwords, and the sign in limits for the signal. Laravel's verifier gives up after 30 seconds and lets the password through. With `passwords.refuse_unchecked`, Keyring makes the request itself, gives up after 10 seconds and refuses the password. To hold a worker less long, turn the check off or bind your own `UncompromisedVerifier` with a shorter timeout. |
| WebAuthn verification: decoding and checking one signature | Adding a key, and every sign in or step-up with one | At sign in, the factor's rate limits, checked before the response is read. Adding a key is behind the `keyring` limiter and a fresh verification. Usernameless options are limited to 60 a minute per IP address. The library bounds an RSA key to 16,384 bits, since the work grows with size. |
| Attestation: a certificate chain of at most six, checked against each root listed for the model | Adding a key to a `requireAttestation()` factor | The `keyring` limiter on enrollment, the chain-length cap, and nothing fetched: no revocation lookups, no metadata download. |
| Mail | A reset link, email change, verification link, emailed code, or security notice | Reset and email change mail goes after the response. A verification link and an emailed code are sent during the request unless you queue them. A code is limited to three per factor every 10 minutes per account (`limits.codes`), but the routes that send one (a challenge, a confirmation, enrolling a code factor) aren't behind the `keyring` limiter. The other routes that send mail are. Security notices are queued after the commit, five of a kind an hour per account (`limits.notices`). |
| The risk signals' lookups: a few indexed queries on the security log, devices and sessions | A sign in whose first factor is right, for the signals the published provider turns on, and a browser-name comparison on each signed-in request | They run after a correct first factor, so the rate limits bound them. Each signal is a line in your provider you can remove. |
| Identity provider calls: discovery and keys, the token endpoint, and GitHub's API, each with a 5 second connect and 10 second timeout | Sending a user to a provider, and the callback | The redirect is behind `keyring-login-options`, 60 a minute per IP address, and starting a link is behind a fresh verification. The callback calls nothing until it has found a request its own session started, which it uses up. A browser keeps five at most. Discovery and keys are cached for `sso.cache_for`, and a key Keyring hasn't seen is re-read at most once a minute per provider. No redirect is followed. Before calling a token endpoint or key set on another host, Keyring looks its name up (`HostResolver`, once per host per request) to check it isn't inside your network. That lookup has no timeout of its own, and a failed one counts as resolving to nothing. |
| A registry write, with the old record kept until the session would have expired | Each step-up, password change, sign-out of others, applied email change and new sign-in method, which moves the session to a new record on every driver | Only a signed-in session can make one, and each takes a proof or fresh verification. The old record stays, revoked, until `keyring:prune` removes it. |
| A session lock | Sign in, passkey options, challenges, enrollment, authenticator rename and removal, single sign-on routes, and the routes that change the password, sign out others or confirm an email change | Requests in one session wait for each other, for up to 10 seconds. One that waits that long fails with a `LockTimeoutException`, a `500`. One session can't hold up another. See [A Shared Lock Store](#a-shared-lock-store). |

## Standards

This section says where Keyring's choices come from. Keyring's code and config show what each thing does. A row that says Keyring departs from a requirement gives the reason under [Known Limitations](#known-limitations). The [OWASP ASVS and NIST SP 800-63B](owasp-asvs.md) page works the other way round, listing every requirement and what Keyring does about it.

| What Keyring Does | From |
|---|---|
| **Assurance levels and sessions** | |
| Assurance levels, and what reaches AAL2 and AAL3, as far as a library can check. AAL2 takes two kinds of factor, one of them something the user has. AAL3 takes an attested, non-exportable key with its own user verification or a password. Validated authenticators and verifier cryptography are yours to supply | NIST SP 800-63B-4, Sec. 2.2.1, 2.3.1, 2.3.2 and Appendix B |
| Each level lapsing after idle and overall limits (AAL2: 1 hour, 24 hours; AAL3: 15 minutes, 12 hours). The session carries on at the level left, or ends with `sessions.end_on_lapse` | NIST SP 800-63B-4, Sec. 2.2.3, 2.3.3, 5.1 and 5.2. Carrying on departs from Sec. 5.2 |
| An idle and absolute timeout on every session, kept on the server, with a longer idle limit for "remember me" as a stated decision | OWASP ASVS 5.0.0, 7.3.1 and 7.3.2; OWASP's Session Management Cheat Sheet. "Remember me" departs from NIST Sec. 5.1 |
| A new session ID, and the old session ended, on every sign in and step-up | OWASP ASVS 5.0.0, 7.2.4 |
| A signed-out, revoked or timed-out session can't be used again | OWASP ASVS 5.0.0, 7.4.1 |
| A deleted user's sessions end with them, and an account the app keeps out loses its sessions at its first request | OWASP ASVS 5.0.0, 7.4.2 (ending them sooner: [Who May Sign In](sign-in-flow.md#who-may-sign-in)) |
| A stated session limit per account, and what happens at it | OWASP ASVS 5.0.0, 7.1.2 |
| An option to end other sessions after any sign-in method change | OWASP ASVS 5.0.0, 7.4.3 |
| A command for administrators to end one user's sessions, or everyone's | OWASP ASVS 5.0.0, 7.4.5 |
| Users see their sessions, and can end any or all after verifying again | OWASP ASVS 5.0.0, 7.5.2 |
| A "remember me" cookie that works once, with reuse ending the session | Refresh token rotation with reuse detection (RFC 9700, Sec. 4.14.2), applied to a cookie; OWASP's Session Management Cheat Sheet on revoking every rotated ID together |
| **Rate limits** | |
| A cap of 100 failures in a row per authenticator, kept in the database, refused until set up again. A lower number for browsers the account hasn't signed in from is one of NIST's allowed risk-based techniques. `Keyring::unlock()` switches an authenticator back on without rebinding it, which NIST doesn't provide | NIST SP 800-63B-4, Sec. 3.2.2 |
| Locks that double, and a separate count for browsers the account has signed in from | OWASP's Authentication Cheat Sheet (exponential lockout) and the OWASP Community page "Slow Down Online Guessing Attacks with Device Cookies", adapted: known browsers share a bucket, and the cookie is a random token stored hashed |
| Limits per account, per typed username and per IP address on every factor, and a limiter on the other forms | OWASP ASVS 5.0.0, 2.4.1 and 6.3.1; OWASP's Credential Stuffing Prevention Cheat Sheet |
| **Passwords** | |
| Minimum lengths of 8 with a second factor and 15 without, and no setting below 8 | OWASP ASVS 5.0.0, 6.2.1; NIST SP 800-63B-4, Sec. 3.1.1.2 |
| A change takes the current password as well as the new one | OWASP ASVS 5.0.0, 6.2.3 |
| Refusing the most common passwords: the top 10,000 of 8 characters or more, and the top 3,000 of 15 or more | OWASP ASVS 5.0.0, 6.2.4 (at least the top 3,000 that fit the policy) |
| No composition rules, and any characters accepted | OWASP ASVS 5.0.0, 6.2.5; NIST SP 800-63B-4, Sec. 3.1.1.2 |
| Passwords of at least 64 characters allowed and never silently cut short: up to `passwords.max` with argon2id, 72 bytes with bcrypt | OWASP ASVS 5.0.0, 6.2.9; NIST Sec. 3.1.1.2. Met with `HASH_DRIVER=argon2id`, not bcrypt |
| Refusing passwords made of the app's name, `passwords.context`, or the user's name and address, comparing the whole password | OWASP ASVS 5.0.0, 6.2.11, with 6.1.2 for the list, which is yours; NIST Sec. 3.1.1.2 for the whole-password comparison |
| Refusing breached passwords, in production by default | OWASP ASVS 5.0.0, 6.2.12; NIST Sec. 3.1.1.2 |
| Any Unicode characters, normalised to NFC before hashing | NIST Sec. 3.1.1.2. Departs from the letter of OWASP ASVS 5.0.0, 6.2.8 (verified exactly as received): nothing is truncated or case-changed, but the bytes are normalised |
| No password expiry, and a user held until they choose a new one on evidence of compromise | NIST Sec. 3.1.1.2 |
| **Factors and codes** | |
| Passkeys and security keys as the phishing-resistant option | NIST SP 800-63B-4, Sec. 2.2.2 and 3.2.5 |
| Email codes opt-in, counting toward no level: a password and an emailed code is AAL1 | NIST Sec. 3.1.3.1 (email isn't an accepted authenticator); OWASP ASVS 5.0.0, 6.3.6 |
| Two factors of one kind not counting as two, and no weaker fallback for a user with a phishing-resistant factor | OWASP's Multifactor Authentication Cheat Sheet |
| Requiring everyone to add a second factor with `keyring.enrolled`, which the installer sets up once a second factor is picked | OWASP ASVS 5.0.0, 6.3.3 |
| Proving the strongest combination the account can give before adding a sign-in method, whatever the policy asks | NIST Sec. 4.1.2.1 |
| A recent verification before changing how someone signs in | OWASP's Authentication Cheat Sheet; OWASP ASVS 5.0.0, 7.5.1 |
| Single-use codes: random, short-lived, limited guesses, stored hashed, a resend replacing the last, and bound to the sign in they were sent for | OWASP's Multifactor Authentication Cheat Sheet (OTP handling and storage); OWASP ASVS 5.0.0, 6.6.2 and 6.6.3 |
| TOTP, recovery and sent codes that work once, whatever the session driver | OWASP ASVS 5.0.0, 6.5.1 |
| Recovery codes with at least 112 random bits, so they can be keyed hashes rather than salted password hashes | OWASP ASVS 5.0.0, 6.5.2 |
| Sent codes of at least six digits, living ten minutes at most | OWASP ASVS 5.0.0, 6.5.4 and 6.5.5 |
| TOTP codes accepted one step either side of now, and no further | RFC 6238, Sec. 5.2 (one step back for delay) and Sec. 6 (a drift limit either way). Departs from OWASP ASVS 5.0.0, 6.5.5 (a 30 second maximum), which a window of zero meets |
| A passkey challenge of 32 random bytes, which runs out on the server and is answered once | OWASP's Passkey Security Cheat Sheet; OWASP ASVS 5.0.0, 6.7.2 |
| A sign-in method presented with when it was added and last used | OWASP's Passkey Security Cheat Sheet |
| ES256 and EdDSA by default, RS256 only when asked for, keys of 2048 bits at least | OWASP ASVS 5.0.0, 11.2.3 and 11.6.1; RFC 8812, Sec. 2 |
| **Notices and risk** | |
| Emails about changes: password changed, sign-in method added or removed, recovery code used, new recovery codes, and with `Features::emailChanges()`, email changed and an email change undone | NIST Sec. 4.1.2.1, 4.2.1.1, 4.2.3, 4.5 and 4.6; OWASP's Forgot Password, Multifactor Authentication and Passkey Security Cheat Sheets; OWASP ASVS 5.0.0, 6.3.7 |
| Emails about suspicious attempts: a failed second factor, a sign in after failures or a long quiet period, a sign in from an address where other accounts failed (the `CredentialStuffing` signal), an account locked, the risk signals' level, and with `Features::devices()` a new device | OWASP ASVS 5.0.0, 6.3.5; OWASP's Multifactor Authentication and Credential Stuffing Prevention Cheat Sheets |
| A line saying who to contact in each security notice, the emailed code and the email change notice, once `support_contact` is set | NIST Sec. 4.6 |
| Risk signals in the published provider, at sign in and on every request: failure history and a session changing browser, and with `Features::devices()` the device signals | OWASP ASVS 5.0.0, 8.2.4; OWASP's Authentication and Session Management Cheat Sheets |
| A second factor asked for when a correct password comes from an address where several accounts just failed, with the `CredentialStuffing` signal (off until you turn it on) | OWASP's Credential Stuffing Prevention Cheat Sheet |
| **Account changes and registration** | |
| Registration answering the same for every address | OWASP ASVS 5.0.0, 6.3.8 |
| Password resets: the same answer for every address, links from `APP_URL`, no automatic sign in, every session signed out, second factors left as they are | OWASP's Forgot Password Cheat Sheet; OWASP ASVS 5.0.0, 6.4.3 |
| The conformance suite failing an app whose password broker has no `throttle` | OWASP's Forgot Password Cheat Sheet (per-account rate limiting) |
| Email changes confirmed from both addresses, and not trusting an address that recently changed | OWASP's Authentication and Forgot Password Cheat Sheets |
| **Headers, cookies and links** | |
| Auth pages and responses never cached | OWASP's Session Management Cheat Sheet |
| `nosniff` and a referrer policy on every Keyring response | OWASP ASVS 5.0.0, 3.4.4 and 3.4.5 |
| `X-Frame-Options: DENY` on every Keyring response, unless the app's own policy says who may frame it | OWASP's Clickjacking Defense Cheat Sheet. ASVS 3.4.6 asks for `frame-ancestors`, which is your policy to send |
| `Secure` cookies with the `__Host-` prefix | OWASP ASVS 5.0.0, 3.3.1 and 3.3.3; OWASP's Session Management Cheat Sheet |
| Cookie names saying what the cookie is for, not what set it (`known_device`, `remembered_session`) | OWASP's Session Management Cheat Sheet, on fingerprinting by session ID names |
| No referrer from pages whose URL holds a token | OWASP's Forgot Password Cheat Sheet |
| Emailed links acting only on a `POST`, with the token or signature in its body | OWASP ASVS 5.0.0, 3.5.3 and 14.2.1 (the emailed link still carries its token in the URL once); OWASP's CSRF Prevention Cheat Sheet |
| Passwords, codes, credentials and tokens read from a `POST` body, never its query string | OWASP ASVS 5.0.0, 14.2.1 and 15.3.7 |
| The browser package encoding what it puts in a URL path | OWASP ASVS 5.0.0, 1.2.2 |
| Keyring's own breached-password lookup following no redirect (Laravel's default lookup follows them) | OWASP ASVS 5.0.0, 15.3.2 |
| A `Cross-Origin-Opener-Policy` on every Keyring response | OWASP ASVS 5.0.0, 3.4.8 |
| **Logging and storage** | |
| Sign ins, failures, lockouts, "remember me" sessions carried on, session ends and refusals logged by default, including someone else's record, a link's token, a rate-limited form and a skipped pipeline step | OWASP ASVS 5.0.0, 16.3.1 to 16.3.3 |
| A severity and request ID on every entry, no secrets in any, and a cap on entries a refused request can cause | OWASP's Logging Cheat Sheet |
| A list of what's stored and how it's protected, and a schedule that deletes it | OWASP ASVS 5.0.0, 14.1 and 14.2.7 |

## Known Limitations

### Where Keyring Departs From a Standard

Each of these is a choice, and the reason is given once, here. The [requirement-by-requirement page](owasp-asvs.md) says what each means for an app that must meet the requirement.

- **A default install doesn't require a second factor.** Keyring starts with the password. With the installer's default answers there's nothing to require, so OWASP ASVS 5.0.0's 6.3.3 (Level 2) isn't met until you choose one. If you do, the installer requires it of everyone unless you say otherwise. The published provider has each one commented out, for adding one later.
- **Not every suspicious sign in is announced by default.** ASVS 6.3.5 lists sign ins from an unusual client or place. Keyring knows about a new device and a long quiet period only with `Features::devices()`, and about a place only with a locator you supply. So a default install announces neither. A sign in after several failures is announced from the start, and a failed second factor once there is one.
- **Passwords are normalised before hashing.** ASVS 6.2.8 has passwords verified exactly as received. Keyring cuts nothing and changes no case, but it puts every password in Unicode's NFC form first, as NIST Sec. 3.1.1.2 recommends. The same "é" is one code point on some keyboards and two on others, and without this a password set on one device could fail on another.
- **Bcrypt stops passwords at 72 bytes.** Bcrypt ignores everything after the first 72 bytes, which is Laravel's default hasher. So with bcrypt, Keyring refuses a longer password, which is 72 plain characters but as few as 18 emoji, whatever `passwords.max` says. ASVS 6.2.9 and NIST Sec. 3.1.1.2 both ask for at least 64 characters of any kind. Set `HASH_DRIVER=argon2id` to meet that. Keyring doesn't pre-hash to make passwords fit, because Laravel's own hasher couldn't check the result. See [Passwords](configuration.md#passwords).
- **By default a TOTP code works for longer than ASVS allows.** ASVS 6.5.5 gives a TOTP a maximum life of 30 seconds. Keyring accepts one step either side of now, so a code can work for about 90 seconds. The default follows RFC 6238: one earlier step for the time a code takes to arrive (Sec. 5.2), and a limit on drift either way (Sec. 6). With no window, a code typed near the end of its 30 seconds fails, and so does every code from a phone half a minute out. A code still works once. To meet 6.5.5 exactly, register the factor with [a window of zero](factors.md#authenticator-apps-totp). A window wider than one step is refused.
- **TOTP codes are made with HMAC-SHA-1.** ASVS lists it as legacy (Appendix C, 11.4.1). It's the default because it's the only digest every authenticator app makes. Several apps ignore a request for another digest without saying so, leaving users with codes that never work. Where you know your users' apps, [set SHA-256 or SHA-512](factors.md#authenticator-apps-totp).
- **Windows Hello keys that only sign RS256 aren't taken by default.** ASVS doesn't approve RS256, so `webauthn.algorithms` leaves it out. On a machine whose Windows Hello makes nothing else, a passkey can't be created. See [RS256 and Windows Hello](passkeys.md#rs256-and-windows-hello) for who this affects and how to turn it on. Turning it on, like requiring attestation whose makers sign their certificates the same way, takes Keyring outside ASVS 11.2.3 and 11.6.1.
- **ID tokens signed with RS256 are accepted from identity providers.** Google and Microsoft sign with nothing else, so [single sign-on](sso.md#security-notes) takes RS256 as well as PS256, ES256 and EdDSA, though ASVS 11.6.1 doesn't approve its padding. This applies only once you register the `SingleSignOn` factor.
- **Attestation is off unless asked for, covers only hardware keys, and checks no revocation list.** By default any WebAuthn authenticator is accepted and AAGUIDs aren't verified, so no session reaches AAL3. `requireAttestation()` checks `packed` and `fido-u2f` attestation against the roots you list, and can be limited to models. Platform formats (`tpm`, `android-key`, `apple`) aren't read. OWASP's Passkey Security Cheat Sheet expects a chain's status to be checked too, but Keyring fetches nothing while a key is added. A revoked maker's certificate is still accepted until you remove its root. See [Attestation and AAGUIDs](passkeys.md#attestation-and-aaguids).
- **A used recovery code isn't replaced automatically.** NIST Sec. 4.2.1.1 calls for a new code after each use. Keyring uses the code up and stops. A new code is worth something only once its owner has seen and saved it, and a sign in isn't the place to show it. The set reports use through `shouldReplaceRecoveryCodes()`, and the rule is met once your app sends the user to [make a new set](authenticators.md#recovery-codes).
- **"Remember me" signs a browser back in without a factor.** NIST Sec. 5.1 doesn't accept a cookie in place of authentication. A browser that ticked the box comes back signed in for up to 14 days (`sessions.remember_idle`). That's the checkbox's purpose. Keyring binds the cookie to its session and lets it work once. The resumed session gets no assurance level, so routes behind `keyring:aal1`, `keyring:aal2` or `keyring.fresh` ask again, while routes behind `auth` alone are reached on the cookie. To follow that section of NIST, leave the checkbox off, or set `sessions.end_on_lapse`. See [Inactivity and "Remember Me"](devices-and-sessions.md#inactivity-and-remember-me).
- **A session outlives its assurance level.** NIST Sec. 5.2 ends a session when its timeout passes. By default Keyring lowers the level instead. A session that signed in with two factors stops being AAL2 after an hour idle or 24 hours, and carries on as AAL1 within the usual limits, which Sec. 5.1 allows. Ending it would sign out people who set up a second factor after an hour away, while leaving everyone else signed in for 30 days. Set `sessions.end_on_lapse` to end it instead. See [Ending a Session With Its Level](devices-and-sessions.md#ending-a-session-with-its-level).
- **An account has one email address.** NIST asks for two addresses for notices (Sec. 4.6) and two for recovery (Sec. 4.2.1.2). Keyring knows the `email` attribute on your user model, which takes reset links, emailed codes and notices. To send notices to more than one, return more from `routeNotificationForMail()`, as [A Support Contact](security-log-and-emails.md#a-support-contact) shows. A second recovery address, verified before use, is yours to build.
- **A notice doesn't say who to contact until you say where.** NIST Sec. 4.6 expects contact information. Keyring includes it, but leaves it out while [`support_contact`](security-log-and-emails.md#a-support-contact) is `null`. Only you know where support is.
- **No pepper.** NIST Sec. 3.1.1.2 and OWASP's Password Storage Cheat Sheet recommend one. See [Peppering Passwords](#peppering-passwords) for why it isn't built in and how to add it.
- **The breach check fails open by default.** Laravel's check lets a password through when Have I Been Pwned can't be reached, so an outage elsewhere doesn't stop registrations. ASVS 16.5.3 counts that as failing open. To refuse instead, set `passwords.refuse_unchecked`, at the cost that no new passwords can be set while the service is down. Outside production the check doesn't run unless `passwords.uncompromised` is `true`.
- **The per-minute limits live in the cache.** Clearing the limiter's store restarts the per-minute counts and lifts their locks and risk locks. ASVS 16.5.3 counts that as failing open. A count on every attempt belongs somewhere fast. What ends guessing doesn't depend on that cache: the failures in a row and the locks held until a reset are in your database. See [Rate Limiting](#rate-limiting).
- **An emailed link carries its token in its URL.** It has to, and ASVS 14.2.1 doesn't allow for it. See [Tokens in Emailed Links](#tokens-in-emailed-links), including why the reset link carries the address too.
- **Stored hashes don't say which scheme made them, and registry IDs aren't hashed.** See [Changing an Algorithm](#changing-an-algorithm) and [Algorithms](#algorithms).
- **Form validation failures aren't logged.** ASVS 16.3.3 and the Logging Cheat Sheet list them, but a missing field or malformed address is an ordinary mistake that says nothing about an attempt on an account. Logging each would bury the entries that matter. Everything Keyring refuses for a reason is logged.
- **The log table's times have no offset.** ASVS 16.2.2 wants UTC or an explicit offset. `keyring_events.created_at` is a plain timestamp in `app.timezone`, as all Laravel timestamps are. So leave `app.timezone` at its default, UTC. See [Times](security-log-and-emails.md#times).
- **A disabled account's sessions end at their next request.** ASVS 7.4.2 asks for them to end when the account is disabled. Keyring can't see that moment, because the flag is yours. So call `Sessions::signOutEverywhere()` when you set it. See [Who May Sign In](sign-in-flow.md#who-may-sign-in).
- **No bot check.** See [Bot Checks](#bot-checks).

### Other Limits

- **A fresh session can still add a sign-in method and make one change.** Signing in counts as a fresh verification for 15 minutes. Whoever holds a copy of the session cookie in that time can add a passkey or app of their own without proving anything, to an account with an established second factor. A password-only account, or one whose second factors are all new, needs [the password](authenticators.md#the-password-for-a-first-second-factor) for it. Before the owner notices, that factor signs in like any other, though it doesn't make `noDowngrade()` ask for a passkey for 7 days. The owner can remove it while it's new, whatever else is frozen, as long as they can sign in and verify with what they had. Once established, it's removed like any other.

  Nothing established can be removed or replaced while it's there, unless the request proves an established key, which the copy lacks. If nothing on the account is new, the copy can make one change first: remove one established authenticator that isn't the last second factor, or replace established recovery codes. That freezes everything else for 7 days. While nothing is frozen it can also rename sign-in methods, so a settings page should show when each was added. An owner with an established passkey or security key can put things right by proving it for each change, and one without waits. A new authenticator the owner doesn't remove becomes established after 7 days, so the [security emails](security-log-and-emails.md) for new sign-in methods and recovery codes matter. Set [`authenticators_url`](configuration.md#account-changes-and-enrollment) so they link to where the owner can remove it. Keyring can't tell a copied cookie from the real one. Binding a session to its device, as Device Bound Session Credentials do, is up to the browser or your app.
- **A proof for new recovery codes is kept with their enrollment.** The codes are shown when begun, so the proof, and the password for a first second factor, is kept there, and the confirm that saves them needs nothing more. A copy of the session taken in between could confirm that one enrollment before the owner did, saving codes the copy can't see and can't use the proof for anything else.
- **`skip_with_totp` lets a phished code make a change.** With it on, a code from an established authenticator app can make one change while the account is frozen. Whoever phishes a code as it's typed and holds the session could use it that way, which is why it's off.
- **A new account has nothing established.** Every authenticator set up in the last 7 days is new, so any of them can be removed while the account is frozen, the owner's included. The freeze protects only what has been held for a while. Adding a second factor to such an account takes the password, so a copied session can't add one unless the account has no password.
- **An account without a password can't be asked for one.** An account that signs in with a passkey alone, an identity provider or an app without the `Password` factor adds a second factor on the fresh verification. While its own passkey is new, a copy of a session that just signed in could add one too, and Keyring can't tell them apart. Once the owner's key is established, a new key can't freeze it out. Under an `ifEnrolled()` policy, a factor added without the password isn't asked for at sign in until established, even after a reset gives the account a password. The copy can also set the first password, since there's none to type. That password isn't established for 7 days: it freezes the account, isn't asked for at sign in, and a factor added with it is asked for no more than one added without it. A reset, which unlinks every provider, makes the owner's new password established. After 7 days unnoticed, the copy's password and additions count like the owner's, so the [security emails](security-log-and-emails.md) for new sign-in methods and password changes matter here too.
- **The owner's new key isn't asked for at first.** For 7 days after a passkey or security key is added, `noDowngrade()`, an `ifEnrolled()` policy and a fresh verification don't ask for it, so the owner's password and authenticator app keep working. An `ifEnrolled()` policy doesn't ask for another new factor beside an established second factor either. This is the rule that stops a key added from a copied session shutting the owner out.
- **The undo link for an email change trusts the old mailbox.** It has to, since it's there for an owner with nothing else left. So whoever can read the old mailbox can undo a change the owner made. That undo also removes sign-in methods that weren't established when the change was asked for, and the attacker can then reset the password by email. A second factor older than that survives. See [Reverting](protected-changes.md#reverting) for where the line sits and how to move it.
- **The `cache` session registry is only as good as its store.** A session's record says whether it was revoked or replaced, and a key beside it says so too, so losing either leaves the session ended. The list of a user's sessions is one key, though. A store that drops it leaves those sessions out of the sessions list and out of sign-out everywhere until they expire. Redis or Memcached evicting under memory pressure, or a replica promoted without its latest writes, can do this. Use a store that doesn't evict, or the `database` driver, the default.
- **Lockouts still reach new browsers.** Someone who knows a user's email can keep the account locked by guessing faster than the per-minute limit. After 80 wrong passwords in a row, about 20 minutes at the quickest, the password is refused from every browser the account hasn't signed in from, until its owner resets it. See [At the Cap](#at-the-cap). If the attacker guesses under one name and the owner types another, the owner is told the password is wrong, not to wait, since saying more would show that the two names belong to one account. With `Features::devices()` on, browsers the owner has used keep their own limit and keep working. Without devices, the lock reaches every browser while the guessing goes on, and so does the cap. A reset clears the password's counts and locks, but not a second factor's.
- **Which browsers are known is kept in the cache.** A browser stops counting as known when the account is taken back. That fact is recorded in the limiter's cache store, along with the mark a reset replaces. If the store loses its keys, a browser from before the reset counts as known again. It still can't get past the cap, because known browsers and everyone else share it.
- **A run of failures can start with a few at once.** Once a kind of browser has failures on record, each of its attempts is counted before its proof is checked. The first attempts aren't counted in advance, so an ordinary sign in writes nothing. Up to the per-minute limit (`limits.per_account`, 5) can be checked together, each counted when it fails. With the defaults that can't pass the cap. It could if `limits.consecutive_elsewhere`, or what's left of `limits.consecutive` above it, were set below `limits.per_account`.
- **No clone detection for synced passkeys.** Their counters usually stay at zero, so there's nothing to compare.
- **Protection covers only Eloquent saves.** Query builder updates and `saveQuietly()` skip the protected attribute check.
- **Changing `APP_KEY` invalidates short-lived data.** Pending email codes stop working. A user's first passkey after the change gets a different user handle, though later passkeys reuse the handle their keys already have. Recovery codes, reserved addresses and encrypted values such as TOTP secrets keep working when the old key is in `APP_PREVIOUS_KEYS`.
- **Signing out ends "remember me" in every browser.** Laravel keeps one remember token per user. So signing out, revoking any device or signing out other sessions ends every remembered browser. A session that times out, one the user ends from their [sessions list](devices-and-sessions.md#listing-and-ending-sessions), or one Keyring ends for another reason, ends only itself.
- **A copied "remember me" pair is caught only when both holders use it.** Whoever comes back first gets the session. The session ends when the other holder turns up, with the used cookie or while still signed in on the old record. A copy from a browser that never comes back goes unnoticed until the `absolute` limit. Inside `sessions.remember_grace`, a copy from what looks like the same browser joins the session, and is caught the next time either comes back. A browser that never received its new cookie looks like a copy next time, and has to sign in again.
- **"Remember me" expects one session store per browser.** Two apps sharing the cookies and registry, but with separate Laravel sessions, would each see the other's return as a used cookie.
- **Laravel's `cookie` session driver can't destroy an old session.** Nothing on the server can delete a copy of a cookie session, so Keyring ends copies through the registry. A sign in, step-up, password change, sign out everywhere else, applied email change and new sign-in method each move the session to a new record and revoke the old one. If moving fails, the old record is still revoked wherever the registry can be reached, which signs that browser out too. Signing out revokes it as well. So a copy made before any of those is signed out on its next request. Three things remain. A copy keeps working until the next of those events, or until the session is revoked or times out, and until then it's the same cookie as the original. The copy is turned away only where the [session middleware](devices-and-sessions.md#the-session-middleware) runs. And a sign in that isn't finished has no record to swap, so ID changes between its steps leave an earlier copy holding the pending login as it was, as the next entry covers. A server-side driver has none of the three.
- **The `cookie` session driver lets a browser send back what its session held.** The session lives in the browser, so it can send an earlier copy of its own cookie, which can hold a pending login or enrollment. Nothing that must happen once depends on the session: TOTP steps and recovery codes are used up in your database, and sent codes, their wrong guesses, the code that replaced one, each enrollment's confirmation and each WebAuthn challenge's answer are in your cache, with the per-account and per-IP limits and code limits there too. Failures in a row are in your database. Two things remain. An earlier copy returns a pending sign in or step-up to an earlier point, which only means proving a factor again. A WebAuthn challenge it still holds was either never answered, and is as good as it was, or was answered, and is refused. And what the cache remembers lasts only as long as the cache does. If the store is cleared or drops keys, an answered challenge that hasn't expired (5 to 15 minutes from issue) is forgotten, and whoever holds both an earlier copy and the signed answer could send that answer again. A key that counts signatures still refuses it, but a synced passkey, whose count stays at zero, would be accepted. The same goes for a used code and a confirmed enrollment. So keep that store [where your deploys don't clear it](#rate-limiting). A server-side driver has neither problem, because the challenge is gone from the one session there is.
- **A request overlapping a session ID change can lose its own changes, and a few can undo it.** Laravel saves the session when each request ends and sends its cookie again. Keyring's [`StartSession`](devices-and-sessions.md#requests-that-overlap-a-sign-in) stops a request sent with the old ID from doing that. But one sent with it within 10 seconds of the change saves nothing it put in the session unless it signed in, so a form's errors and the login page's CSRF token are lost. One sent after that gets a fresh, empty session, and the browser has to sign in again. A request the server only starts more than 10 seconds after the browser sent it counts as one of those and takes the browser out of its new session.

  An ID your own code changes is remembered only as that request ends, so a request that reads the session in between isn't covered, nor one that ends more than five minutes after the change. Neither is a sign-out that leaves the ID as it was, an app whose own `StartSession` Keyring leaves alone, `sessions.overlapping_requests` set to off, or a tenancy package that switches the cache prefix after the session starts. Nor is a sign in that runs past a minute after a request started more than 10 seconds into it, since a replacement's record is open only that long. A store that evicts keys early forgets replaced IDs. A request that looks an ID up just before the request replacing it does, and saves just after that request destroys the old session, can write the old session back on the `file`, `redis` and other cache-backed drivers. That gap is very short, needs the attacker to already hold the session, and is as old as Laravel's saving. Only the session lock closes it, and another look would only shorten it, so Keyring doesn't add one.

  When Keyring replaced the ID first, a signed-in request sent with the old ID isn't saved even if it changes the ID itself. So your own sign-out sent with the ID from before a step-up leaves the browser signed in on the step-up's session. Nothing the old session held comes back for the five minutes Keyring remembers its ID. After that, a copy of a `cookie` driver session is carried on as Laravel would, until the registry signs it out.
- **Location signals need trustworthy data.** `HeaderLocator` trusts request headers, so use it only behind a proxy that sets them and can't be bypassed.
- **A provider set to `round_trip` counts as fresh when the user comes back.** By default no identity provider sign in counts toward `keyring.fresh` on the strength of an old session there. A provider with [`freshness`](sso.md#freshness) set to `reauthenticate` (any OpenID Connect provider, and Microsoft) counts a sign in from its `auth_time`, so one let straight through on an old session isn't fresh, and one without `auth_time` never is. Keyring asks for `auth_time` where the provider takes the `claims` parameter. A confirm through it asks for a new sign in (`max_age=0`, and `prompt=login` where taken) and needs an `auth_time` from after the user was sent there.

  Google and GitHub can't be relied on for that, so they're `never`: their sign ins don't count, nor do their confirms, which the confirm page offers only toward a level. A user whose only way in is such a link can't make protected changes until they [reset their password](sso.md#users-whose-only-way-in-is-never-fresh). A provider set to `round_trip` counts a sign in from when the user came back, and so does its confirm, which the page offers as a plain round trip. Someone at a browser still signed in there gets a fresh verification without typing anything, and a link from another site can start that confirm too, so the session can become fresh without the user doing anything. See [Step-Up](sso.md#step-up).
- **No single logout.** Signing out of Keyring doesn't sign the user out at their identity provider, and the provider ending its session doesn't end Keyring's. Keyring reads nothing from the provider after sign in.
- **Session guards only.** Pending logins and step-up live in the session, so stateless API clients and mobile apps can't use the sign in flow directly.
- **Not production-tested yet.** Keyring is new, and until 1.0 a minor release may change the public API (see [What's Stable](../README.md#whats-stable)).
