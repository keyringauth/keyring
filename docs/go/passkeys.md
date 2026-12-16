# Passkeys & Security Keys

- [Introduction](#introduction)
- [The Two Profiles](#the-two-profiles)
- [What a Key Proves](#what-a-key-proves)
- [Relying Party and Origins](#relying-party-and-origins)
- [Signature Algorithms](#signature-algorithms)
    - [RS256 and Windows Hello](#rs256-and-windows-hello)
    - [ML-DSA (Post-Quantum)](#ml-dsa-post-quantum)
- [Attestation and AAGUIDs](#attestation-and-aaguids)
    - [Requiring Attestation](#requiring-attestation)
    - [Attestation and AAL3](#attestation-and-aal3)
    - [Allowing Only Certain Models](#allowing-only-certain-models)
    - [Trusting Each Model Separately](#trusting-each-model-separately)
    - [What Is Kept](#what-is-kept)
- [Counters and Cloned Keys](#counters-and-cloned-keys)
- [Signing In Without a Username](#signing-in-without-a-username)
- [Laravel's Passkeys Client](#laravels-passkeys-client)
    - [Signing In With It](#signing-in-with-it)
    - [Adding a Passkey and Step-Up](#adding-a-passkey-and-step-up)
- [Customising a Profile](#customising-a-profile)
- [Stored Data](#stored-data)
- [How It Works](#how-it-works)

## Introduction

Keyring supports WebAuthn, the standard behind passkeys and security keys. Passkeys are on by default, and hardware security keys turn on with `WebAuthn.SecurityKeys`:

```go
k := keyring.New[models.User](func(cfg *keyring.Config) {
    cfg.Factors.Passkeys = true
    cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys()
    cfg.WebAuthn.RelyingPartyID = "example.com"
    cfg.WebAuthn.Origins = []string{"https://example.com"}
})
```

The ceremonies are checked by Keyring's own `webauthn` package on the standard library alone. A key's stored record matches the PHP package's format, so a key added on either side works on the other.

Set the `WebAuthn` fields one at a time. Assigning the whole struct leaves `Algorithms` empty, which `Register` refuses while any WebAuthn factor is on.

## The Two Profiles

Keyring has two built-in WebAuthn profiles:

| | Passkeys (`Factors.Passkeys`) | Security keys (`WebAuthn.SecurityKeys`) |
|---|---|---|
| Key | `passkey` | `security-key` |
| Attachment | any | `cross-platform` |
| Resident key | `required` | `discouraged` |
| User verification | `required`, unless `WebAuthn.RequireUserVerification` is off | `preferred`, unless `WithUserVerification(true)` is set |
| Can start a sign in | yes, without a username | no (second factor only) |
| Priority | 100 | 90 |

Security keys stay off until you set `WebAuthn.SecurityKeys = keyring.SecurityKeys()`. You can enable them with `Factors.Passkeys = false` if you want hardware keys without passkeys. A user with a security key added while `WebAuthn.SecurityKeys` is `nil` is refused at sign in with `unavailable` (`422`), rather than let in on less.

Users add passkeys and security keys through the [authenticator routes](authenticators.md). Keyring excludes credentials the user already has and refuses any credential registered to any account. A posted credential whose `id` or `rawId` differs from the attested credential ID is refused. An empty credential ID and payloads over 64 KiB are refused too.

## What a Key Proves

Every WebAuthn verification proves possession, and also inherence when the key reports that it verified the user. A key that verified the user is two factors, enough alone for [AAL2](policies.md#assurance-levels). Passkeys and security keys are always phishing resistant.

Whether a key can sync comes from its backup-eligible flag, read on every sign in. A key that can't sync is device bound. A device-bound key enrolled with [verified attestation](#requiring-attestation) counts as attested and can reach AAL3.

With `WebAuthn.RequireUserVerification` off (or on a security key with default preferred verification), a key that didn't verify the user proves possession alone. Signing in with a passkey alone always requires user verification.

## Relying Party and Origins

| Setting | Default | Notes |
|---|---|---|
| `WebAuthn.RelyingPartyID` (`KEYRING_WEBAUTHN_RP_ID`) | `APP_URL`'s host, or `localhost` | The domain keys are bound to. Changing it later stops existing keys working. |
| `WebAuthn.Origins` | `APP_URL`'s origin | The exact origins allowed to complete a ceremony, as full URLs. |
| `WebAuthn.Timeout` | 60 seconds | How long the browser waits. |
| `WebAuthn.LoginOptionsFor` | 5 minutes | How long an answer to a usernameless challenge is accepted, never less than `Timeout`. |

An origin that isn't a full URL, or a relying party ID that isn't each origin's host or a parent domain of it, stops `Register`, where the PHP package refuses every response. A host with international characters is taken in its ASCII form, by the URL Standard's rules as browsers apply them, so a few hosts the PHP package takes stop `Register` here. WebAuthn only works on `https` and `localhost`, so in development `APP_URL` must match the address in your browser, such as `http://localhost:8000`.

## Signature Algorithms

`WebAuthn.Algorithms` lists the signature algorithms keys may use, in order of preference. It's `ES256` and `EdDSA` by default, as in the PHP package:

| Name | Algorithm | |
|---|---|---|
| `ES256` | ECDSA with P-256 and SHA-256 | Nearly every authenticator supports it. |
| `EdDSA` | Ed25519 | Supported. |
| `RS256` | RSASSA-PKCS1-v1_5 with SHA-256 | Off by default. See below. |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | ML-DSA (FIPS 204), post-quantum | Off by default. Not in a `GOFIPS140=v1.0.0` build (or `certified`, which selects v1.0.0 as of Go 1.27). See below. |

An unknown name, or an empty list, stops `Register`, where the PHP package throws at the first ceremony.

### RS256 and Windows Hello

RS256 is off for the reasons the [PHP docs](../passkeys.md#rs256-and-windows-hello) give: OWASP ASVS 5.0.0 doesn't approve it, but some Windows Hello passkeys only sign with it. To offer it, add it last:

```go
cfg.WebAuthn.Algorithms = []string{"ES256", "EdDSA", "RS256"}
```

With RS256 on, Keyring refuses RSA keys under `WebAuthn.MinimumRSABits` (2048) when a key is added and at every sign in, and never accepts under 2048 bits. Go's `crypto/rsa` refuses an RSA exponent over 2³¹−1, which OpenSSL takes. No authenticator is known to use one.

### ML-DSA (Post-Quantum)

As in the [PHP docs](../passkeys.md#ml-dsa-post-quantum), ML-DSA-44, ML-DSA-65 and ML-DSA-87 passkeys (COSE algorithms -48, -49 and -50) are checked, but off by default, since few authenticators make these keys yet. Keyring for Go checks them with Go's own `crypto/mldsa`, so nothing else is needed, where the PHP package needs OpenSSL 3.5. The one exception is a build against the FIPS 140-3 Go Cryptographic Module v1.0.0, as `GOFIPS140=v1.0.0` selects (and `certified`, as of Go 1.27), which has no ML-DSA: there Keyring leaves ML-DSA out of the list, as the PHP package does on an older OpenSSL, so it's neither offered nor taken, and a list with nothing else stops the application booting. To take them, list them, first if you want authenticators that can make them to prefer them:

```go
cfg.WebAuthn.Algorithms = []string{"ML-DSA-65", "ML-DSA-44", "ML-DSA-87", "ES256", "EdDSA"}
```

An authenticator picks the first algorithm in the list it supports, so keep `ES256` and `EdDSA` for everything else. Keyring refuses an ML-DSA key whose public key isn't the length its algorithm's are (1312, 1952 or 2592 bytes), and checks pure ML-DSA signatures with an empty context, not HashML-DSA. See [Post-Quantum](security.md#post-quantum) for what else post-quantum protection needs.

Keyring checks ML-DSA keys with `none` attestation only. ML-DSA isn't offered on a profile that [requires attestation](#requiring-attestation), and an ML-DSA key sent anyway is refused. A profile that requires attestation while `WebAuthn.Algorithms` lists only ML-DSA stops `Register`.

## Attestation and AAGUIDs

By default, Keyring asks for `none` attestation and accepts any authenticator, including synced passkeys. Each key's AAGUID is stored, though without attestation that's only what the key claims.

### Requiring Attestation

Turn on attestation to verify that a hardware key chains to a root certificate you trust:

```go
k := keyring.New[models.User](func(cfg *keyring.Config) {
    cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
    cfg.WebAuthn.AttestationRoots = []string{
        "/etc/keyring/yubico-u2f-root.pem",
    }
})
```

Each entry in `WebAuthn.AttestationRoots` is either inline PEM certificate text or a path to a PEM file. A file or entry may contain multiple `CERTIFICATE` blocks. You can require attestation on passkeys too by setting `cfg.WebAuthn.RequireAttestation = true`.

Keyring verifies `packed` (with `x5c`) and `fido-u2f` attestation statements. Self-attestation, `none`, and unknown formats are refused when attestation is required.

Certificate chain verification enforces these checks at the application's clock:

- Every certificate in the chain and the matched root must be valid at the current time.
- Issuer certificates must be CAs with `keyCertSign` (when key usage is present) and obey `pathlen`.
- Issuer signatures must use SHA-2 (RSA PKCS#1 v1.5 or ECDSA) or Ed25519 — never SHA-1, MD5, or RSA-PSS. Ed448 isn't available in Go's standard library.
- Issuer RSA keys must be at least 2048 bits.
- `packed` leaf certificates must be X.509 v3, non-CA, have `OU=Authenticator Attestation` with non-empty `C`, `O`, and `CN`, and match the AAGUID extension (`1.3.6.1.4.1.45724.1.1.4`) when present.
- `fido-u2f` statements must carry a single P-256 certificate, an ES256 credential key, an all-zero AAGUID, and clear UV/BE/BS flags.

When attestation fails, enrollment answers `422` on `credential` with a message explaining that only accepted security keys can be added. Unreadable or missing roots are reported through Laravel's error handler.

### Attestation and AAL3

A device-bound key enrolled under a factor with `RequireAttestation` enabled is recorded as attested. Verifying it beside another factor (or with its own user verification) reaches [AAL3](policies.md#assurance-levels) and satisfies `RequireAssurance[models.User]{Level: keyring.AAL3}` and `Requirement.AttestedKey()`.

Turning `RequireAttestation` off later, or clearing a row's `attestation` column, stops that key from counting toward AAL3. Narrowing `AAGUIDs` later only affects new enrollments and keeps already-enrolled attested keys working.

### Allowing Only Certain Models

Limit enrollment to specific hardware models by their RFC 4122 UUID AAGUID:

```go
cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().
    WithAttestation().
    AllowOnly("2fc0579f-8113-47ea-b116-bb5a8db9202a")
```

For passkeys, set `cfg.WebAuthn.AAGUIDs`. Setting an allowlist without `RequireAttestation` stops `Register`, because an unattested AAGUID isn't verified. Passing no arguments to `AllowOnly()` (or an empty non-nil slice) refuses all models.

### Trusting Each Model Separately

If you trust roots from several manufacturers, a flat `AttestationRoots` list lets any root vouch for any AAGUID. Implement `keyring.TrustsAuthenticators` (or use `keyring.TrustsAuthenticatorsFunc`) on `WebAuthn.Trusts` to return roots per model:

```go
cfg.WebAuthn.Trusts = keyring.TrustsAuthenticatorsFunc(func(ctx context.Context, aaguid string) ([]string, error) {
    return mds.RootCertificatesFor(ctx, aaguid)
})
```

Each returned string may be PEM certificate text or bare base64 DER, as FIDO Metadata Service lists in `attestationRootCertificates`. Returning an empty slice refuses that model. When `WebAuthn.Trusts` is set, `WebAuthn.AttestationRoots` isn't consulted.

### What Is Kept

An unattested key is kept with `attestation` as `NULL`, `attestationType` `"none"`, an empty trust path, and its lowercased AAGUID. An attested key is kept with `attestation` `"basic"`, `attestationType` `"basic"`, its verified `x5c` chain as PEM in `trustPath`, and its lowercased AAGUID.

## Counters and Cloned Keys

As in the PHP package: a counter that didn't go up suggests a clone, so Keyring refuses that sign in and dispatches `CloneSuspected`, logged as a critical `clone_suspected` entry, before `FactorFailed`. Synced passkeys usually report zero, so this check doesn't apply to them. To also email the user, add `"clone_suspected"` to [`Notifications.On`](security-log-and-emails.md#security-emails).

## Signing In Without a Username

The routes and steps are the PHP package's: `GET /login/passkey/options`, then `POST /login/passkey` with `credential`. See [Signing In With a Passkey](sign-in-flow.md#signing-in-with-a-passkey). Options are used once, right or wrong, in the session and in the cache, before anyone is looked up, so an answer sent again, or one to options another browser was given, is refused. So is one that isn't a `public-key` credential whose `id` is its `rawId`, a key nobody added, or a user handle that isn't the key's.

An answer from inside another page's frame is refused too: `crossOrigin` set, or any `topOrigin`, which webauthn-lib lets through. That's stricter than the PHP package.

These requests name no account, so only the per-address rate limit applies. Fetching options has its own limit of 60 a minute per address (`Limits.LoginOptions`). A passkey's failures on an account are logged as capped refusals, with `FactorFailed.Identifying` set, where the PHP package logs every one.

## Laravel's Passkeys Client

`@laravel/passkeys`' sign-in calls work against Keyring for Go's login routes, as they do against the PHP package's, since the routes answer the same JSON. Its add-a-passkey calls don't match Keyring's enrollment routes.

### Signing In With It

Pass Keyring's login routes to the client, as the [PHP docs](../passkeys.md#signing-in-with-it) show. If you set `Config.Prefix`, add it to both paths.

### Adding a Passkey and Step-Up

Use `@keyringjs/keyring`'s [`enroll`](frontend.md#managing-authenticators) and [`useChallenge`](frontend.md#the-challenge-page). Passkeys made with `laravel/passkeys` keep working once you [import them](upgrading-from-fortify.md#importing-two-factor-data) with `keyring:import fortify`.

## Customising a Profile

Add extra hardware security-key factors under their own keys with `WebAuthn.Keys`:

```go
cfg.WebAuthn.Keys = []keyring.KeyFactor{
    {
        Key: "staff-key",
        Profile: *keyring.SecurityKeys().
            WithUserVerification(true).
            WithAttestation().
            AllowOnly("2fc0579f-8113-47ea-b116-bb5a8db9202a"),
    },
}
```

Each custom key factor enrolls at `POST /user/authenticators/{key}` and answers challenges at `/login/challenge/{key}` and `/confirm/{key}` with priority 90. Keys must use lowercase letters, digits, and hyphens, and cannot collide with Keyring's own factor keys or other custom factors.

Custom key factors are second factors only and never start a sign-in. See [Passkeys and Attestation](differences.md#passkeys-and-attestation).

## Stored Data

Each key is a row in `keyring_authenticators`, in the PHP package's form: web-auth/webauthn-lib's `CredentialRecord` JSON in `public_key`, its count in `sign_count`, its backup flags in `meta`, and the PHP package's columns for the rest, as its [docs](../passkeys.md#stored-data) list. Updates take a row lock.

The record is written back as webauthn-lib writes it on every sign in: its keys in its order, nulls left out, fields it doesn't know dropped, IDs as unpadded base64url and the AAGUID lowercased. A user handle's oldest key is found by `created_at`, then `id`.

The user handle is the PHP package's keyed hash of the user's type and ID, or the one the user's oldest key has. `k.UserHandle(ctx, user)` gives it. `keyring.PasskeyRecord` writes a record without an enrollment, for tests and test hooks, with `JSON()`; `webauthn.ES256Key(x, y)` makes its COSE public key. The contract app's [passkeys hook](../../go/contract-app/hooks/passkeys.go) uses both. To test passkeys without a browser, see [Virtual Authenticators](testing.md#virtual-authenticators).

## How It Works

Spending a challenge removes it from the session, and Keyring records in the default cache store that the answer was used, until a second after the challenge would have expired, as the PHP package's `SpentChallenges` does. An answer arriving more than `WebAuthn.LoginOptionsFor` after its challenge is refused. A second factor's or step-up's challenge ends with the pending login (`Config.PendingLogins`, 10 minutes), and a new key's with the enrollment (`Config.EnrollmentsFor`, 15 minutes).
