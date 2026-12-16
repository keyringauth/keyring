# AGENTS.md

Instructions for AI coding agents and contributors working in `keyringauth/keyring`.

## What This Repo Is

Keyring is **one authentication library implemented in four languages**, sharing one version number and releasing together:

| Port | Location | Package / Artifact | Role |
|---|---|---|---|
| **PHP** | `src/`, `database/`, `config/`, `routes/`, `lang/`, `stubs/`, `tests/` | `keyring/keyring` (Packagist) | Canonical reference implementation |
| **JavaScript** | `js/src/`, `js/tests/` | `@keyringjs/keyring` (npm) | Browser, headless, Vue, and React client |
| **Rust** | `rust/laravel-keyring/`, `rust/contract-app/`, `rust/starter-kit/` | `laravel-keyring` (crates.io) | Laravel for Rust port |
| **Go** | `go/keyring/`, `go/contract-app/`, `go/starter-kit/` | `keyringauth.com/go` (Go module) | Laravel for Go port |

Two shared black-box test suites hold the ports together:
- **`contract/`** — HTTP contract suite (`contract/bin/run-{php,rust,go}`) run over both **cookie** and **bearer** transports.
- **`e2e/`** — Playwright browser and starter-kit UI suites (`e2e/bin/run-e2e`, `e2e/bin/run-e2e-ui`).

See [CONTRIBUTING.md](CONTRIBUTING.md) and [contract/README.md](contract/README.md) for full developer setup and style details.

---

## Versioning & Release Policy

- **Stay on `v0.8.x`** (patch bumps: `0.8.1`, `0.8.2`, …) for as long as possible until explicitly instructed otherwise. Never bump the minor or major version on your own.
- **All four packages share one version and release together.**
- Every release bumps versions consistently across:
  - `CHANGELOG.md` and `UPGRADE.md`
  - `README.md`
  - `js/package.json`
  - `rust/laravel-keyring/Cargo.toml`, `rust/Cargo.lock`, `rust/laravel-keyring/README.md`
  - `docs/rust/installation.md` (and `docs/go/installation.md` if framework floors change)
- `tests/Unit/PortsTest.php` enforces that `js/package.json` and `rust/laravel-keyring/Cargo.toml` share the same version.
- Every release pushes **three signed tags** on the release merge commit:
  - `vX.Y.Z` (PHP / Packagist, plus triggers `.github/workflows/js-release.yml` for npm and `.github/workflows/release.yml` for GitHub Releases)
  - `rust/laravel-keyring/vX.Y.Z` (triggers `.github/workflows/rust-release.yml` to publish to crates.io)
  - `go/keyring/vX.Y.Z` (Go module proxy)

---

## Cross-Port Parity Rules

These rules are non-negotiable for every PR:

1. **Every port changes together.**
   Any behavioral change — features, bug fixes, security hardening, HTTP status codes, JSON response shapes, validation/error keys, cookies, headers, emails, events, migrations, config defaults, or docs — **must land in every applicable port in the same PR**. Use the same semantics, refusals, and naming (adapted only to each language's idioms).

2. **The HTTP contract suite is the spec.**
   Any change observable over HTTP must add or update tests in `contract/tests/` (and `contract/README.md`), and pass `contract/bin/run-php`, `contract/bin/run-rust`, and `contract/bin/run-go` over both cookie and bearer transports.

3. **Non-HTTP parity is tested in every port.**
   Anything `contract/` cannot observe — email subjects/wording/delivery, programmatic APIs, events, console commands, test helpers, concurrency/row locking — must have corresponding unit or integration tests in PHP, Rust, and Go (and JS where applicable).

4. **Keep mirrored and generated files in lockstep:**
   - **Migrations:** Every PHP migration in `database/migrations/` must have a twin with the **exact same filename** in `rust/laravel-keyring/database/migrations/` and `go/keyring/migrations/`. Enforced by `tests/Unit/PortsTest.php`.
   - **Common passwords:** Edit `resources/passwords/common.txt` and copy it verbatim to `rust/laravel-keyring/resources/passwords/common.txt` and `go/keyring/resources/passwords/common.txt`. Enforced by `tests/Unit/PortsTest.php`.
   - **Country names:** Never edit the PHP, Rust, or Go country tables by hand. Run `bin/country-names` to regenerate all three from ICU.
   - **Reserved-address lookalike fold table:** Regenerate via `rust/laravel-keyring/tools/fold-table/generate.php` and keep `go/keyring/fold_table.go` in sync.

5. **No silent drift — document every real exception.**
   If a behavior genuinely cannot match PHP due to language or framework limits (Laravel for Rust / Laravel for Go):
   - Document it in `docs/rust/differences.md` or `docs/go/differences.md` (and add a row to its *"What Laravel for Rust/Go Would Need"* table when blocked upstream).
   - State why in the PR description and `CHANGELOG.md`.
   - **When closing a parity gap, delete or update its entry in `docs/rust/differences.md` or `docs/go/differences.md` in the same PR.**

6. **Update changelog, upgrade guide, and docs together.**
   - Add user-visible changes under `## Unreleased` in `CHANGELOG.md`, and migration/upgrade impact in `UPGRADE.md`.
   - Follow the prose rules in `CONTRIBUTING.md#writing-docs` and check edited docs with `bin/docs-prose`.
   - If you rename a heading in `docs/`, update all anchor links across the repo (`grep -rn "page.md#anchor" --include=*.md .`).

---

## Active Parity Backlog (Unblocked Work)

These are the known gaps not blocked by upstream frameworks. Keep this list and `docs/{go,rust}/differences.md` updated as items are closed.

### Go Port (`go/keyring`, see `docs/go/differences.md#not-available-yet`)
- [ ] **WebAuthn attestation & security keys (AAL3):** `packed` and `fido-u2f` attestation verification, attestation roots, AAGUID lists, `requireAttestation()`, `allowOnly()`, second key factors (`WebAuthn::securityKeys()->as(...)`), plus `keyringtest` helpers (`securityKey`, `attested`, `VirtualManufacturer`).
- [ ] **Four missing security emails:** `second_factor_failed`, `recovery_code_used`, `account_locked`, `clone_suspected`.
- [ ] **Programmatic session & step-up APIs:** `Sessions` (`signOutEverywhere`, `stillSignedIn`, `revoke`, `list`), `SessionRegistry`, `StepUp`, and `SessionAssurance`.
- [ ] **Activity feed & IP recording:** `activity()`, `unlistedActivityTypes()`, `recordIpsUsing()`, and wiring `Impersonation.ShowInActivity`.
- [ ] **Deleted-user cleanup:** helper/hook parity with `HasKeyring`'s `deleted` listener (signing out with `account_deleted`, clearing reset links, removing authenticators, devices, and log entries).
- [ ] **Extensibility & factor parity:** per-factor `Keyring.Unlock(user, factor)`, code factor own rate limits / categories / `credential_id`, reusable OAuth 2.0 / OIDC driver bases, custom non-code second factors, and `fixIncorrectEdDSAKey`.
- [ ] **Unrecorded-device sign-in email & recalled sessions:** email for app-initiated `auth.Login` on an unrecorded device, and marking recalled sessions on routes outside `AuthenticateSession`.
- [ ] **MySQL support & CI coverage:** verify schema compatibility (`timestamp` vs `datetime`) and add MySQL to `go-databases` in CI.

### Rust Port (`rust/laravel-keyring`, see `docs/rust/differences.md#not-available-yet`)
- [ ] **Ed25519 (`EdDSA`) passkeys:** registration and assertion verification (via the custom verification path used for ML-DSA if `webauthn-rs-core` still lacks Ed25519 verification).
- [ ] **Pipeline lockout & second standalone passkey factor:** `$context->lockout()` equivalent in pipeline steps, and a second passkey factor that signs in alone (`WebAuthn::passkeys()->as(...)`).
- [ ] **Passkey sign-in stack headroom:** audit and box heavy futures on the passkey sign-in path so debug builds have comfortable stack margin.

### Cross-Port
- [ ] **Transaction observers for session revocation announcements (Rust & Go):** defer revoked-session announcements until transaction commit and drop on rollback (matching PHP's `whenDurable()`), using Laravel for Rust/Go 0.4+ transaction observers.
- [ ] **Reserved-address lookalike folding beyond Latin, Greek, and Cyrillic** (Rust & Go).

---

## Verification Commands

Run the checks for every port you touch before pushing:

### PHP
```bash
composer check                              # Rector (dry-run), Pint, PHPStan (main + stubs), Pest
bin/ci tests                                # Same as CI, including 100% coverage & zend.assertions=1
composer contract                           # PHP HTTP contract suite (cookie + bearer)
bin/ci pgsql mysql                          # Real DB + Concurrency suites
```

### JavaScript (`js/`)
```bash
cd js
bun run typecheck
bun test --coverage                         # 100% line and function coverage required
bun run build
```

### Rust (`rust/`)
```bash
cd rust
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test
```
```bash
contract/bin/run-rust                       # Rust HTTP contract suite (cookie + bearer)
# PostgreSQL / MySQL race tests:
# KEYRING_TEST_DATABASE_URL=postgres://postgres@127.0.0.1/keyring_rust_test cargo test
```

### Go (`go/`)
```bash
gofmt -l go/
(cd go/keyring && go vet ./... && go test -race -gcflags='modernc.org/...=-d=checkptr=0' ./...)
(cd go/contract-app && go vet ./... && go test ./...)
(cd go/starter-kit && go vet ./... && go test ./...)
(cd go/keyring && go mod tidy -diff)
contract/bin/run-go                         # Go HTTP contract suite (cookie + bearer)
# PostgreSQL row-lock tests:
# KEYRING_TEST_DATABASE_URL='postgres://postgres@127.0.0.1/keyring_go_test?sslmode=disable' go test ./...
```

### Browser E2E & Docs
```bash
e2e/bin/run-e2e php                         # Also: rust, go
e2e/bin/run-e2e-ui rust                     # Also: go
bin/docs-prose                              # Flags sentences over 35 words in docs/
```

---

## Important Gotchas

- **100% test coverage** is enforced on PHP `src/` (with `zend.assertions=1`) and JS `js/src/`. Only use `@codeCoverageIgnore` for genuinely unreachable race branches, with a comment explaining why.
- **Never run two `bin/ci` runs simultaneously.** The installer tests publish into a shared test app and will collide.
- **Go parallel test rule:** In `go/keyring`, tests using `...ForTest(t.Cleanup, ...)` hooks, `slog.SetDefault()`, or real wall-clock waits must stay serial (do not call `parallel(t)`).
- **ML-DSA tests:** CI sets `KEYRING_REQUIRE_MLDSA=1` (needs PHP built with OpenSSL >= 3.5) and also verifies Go's FIPS fallback (`GOFIPS140=v1.0.0 KEYRING_EXPECT_NO_MLDSA=1`).
- **CI path filters & draft PRs:** `.github/workflows/tests.yml` skips draft PRs completely, and only runs Rust/Go jobs on PRs touching their directories (or `contract/`, `.github/workflows/tests.yml`). Add the `ci: full` label to force every job on a PR.
