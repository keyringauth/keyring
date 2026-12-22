# Contributing

Thank you for considering a contribution to Keyring. Every fix, test, and suggestion helps, and we're glad you're here.

Keyring's checks are Composer scripts, listed below:

```bash
composer test      # tests
composer lint      # fix code style with Pint
composer analyse   # static analysis
composer refactor  # apply Rector's rules
composer contract  # the HTTP contract suite, against the package served over HTTP
composer check     # the PHP checks CI runs: Rector (dry run), Pint, PHPStan, and Pest
```

Run `composer check` before opening a pull request. It doesn't cover the contract suite or the JavaScript package, which `composer contract` and `bin/ci` run.

## Every Port Changes Together

Keyring is one library in four languages: the PHP package, the JavaScript package in `js/`, the Rust crate in `rust/` and the Go module in `go/`. They share one version and release together, so a change to how Keyring behaves lands in every port it applies to in the same pull request: the same feature, the same refusals and the same emails, under the same names where each language allows. That covers fixes and security hardening too, not only features. The contract suite checks what each port answers over HTTP; anything it can't see, such as an email's wording or an API for your own code, gets a test in each port instead. If a change truly only makes sense in one language, the pull request and the CHANGELOG entry say so and why.

The ML-DSA (post-quantum passkey) tests need PHP built with OpenSSL 3.5 or newer, and are skipped on an older one. CI sets `KEYRING_REQUIRE_MLDSA=1`, which makes them fail there instead.

CI also requires every line of `src/` and `js/src/` to be covered by a test. That needs a coverage driver, pcov or Xdebug, and PHP runs with assertions on so the `assert()` calls count too. `bin/ci tests js` checks coverage the same way CI does. If a line really can't be reached by a test, such as one that only runs when two requests race each other, give it a `@codeCoverageIgnore` comment that says why.

The `bin/ci` script runs every CI job on your own machine. That covers the checks above, the oldest dependencies Keyring allows, PostgreSQL, MySQL and MariaDB (both in Docker), the browser package, and the HTTP contract suite. To run only some of the jobs, name them, as in `bin/ci tests js`. Only run one `bin/ci` at a time. The installer's tests publish into a test application that every run shares, so two runs at once fail each other.

The race tests run operations in separate processes against a real database. That means they need PostgreSQL, MySQL or MariaDB, and they run as their own suite. CI runs them on all three:

```bash
DB_CONNECTION=pgsql DB_DATABASE=keyring_test vendor/bin/pest --testsuite=Concurrency
```

The single sign-on tests use a fake identity provider. The Integration suite signs in with a real one instead: Keycloak, run in Docker on port 8180 and bound to this machine only. It's skipped unless `KEYRING_KEYCLOAK_URL` is set, so `composer check` and CI don't run it. `bin/keycloak test` starts Keycloak, sets up a realm, runs the suite against it, and removes the container. To keep Keycloak running between runs, use `bin/keycloak start`, then `KEYRING_KEYCLOAK_URL=http://127.0.0.1:8180 vendor/bin/pest --testsuite=Integration`, and `bin/keycloak stop` when you're done.

The security emails name a country from a table of English names that the PHP package, the Rust crate and the Go module each keep a copy of, so every port says the same. Don't edit the copies: `bin/country-names` writes all three from ICU through PHP's `intl` extension, and each says which ICU it came from. Run it again to pick up countries ICU has renamed.

The HTTP contract suite in `contract/` checks Keyring from outside, as a frontend sees it: routes, JSON, status codes, cookies and sessions. `composer contract` (or `contract/bin/run-php`) serves the package with the contract app in `workbench/` on a free port of 127.0.0.1 and runs the suite against it. It needs Bun 1.4 or newer, whose WebCrypto makes the ML-DSA keys its virtual passkey signs with, and PHP's OpenSSL 3.5 or newer to keep ML-DSA in the PHP app. Run `bun install` in `contract/` first. `contract/bin/run-rust` does the same for the Rust crate in `rust/`, built with cargo, and `contract/bin/run-go` for the Go port in `go/`. It's the spec a second implementation of Keyring is held to, so a change to what Keyring's routes answer needs the suite, and its README, changed with it. See [contract/README.md](contract/README.md).

The Rust crate's tests (`cargo test` in `rust/`) run on SQLite in memory. Its integration tests are one binary, `rust/laravel-keyring/tests/it`, with a module for each area, so `cargo test -p laravel-keyring --test it sessions::` runs one of them. Set `KEYRING_TEST_DATABASE_URL` to run them on PostgreSQL or MySQL instead, which is where the race tests mean something: there, requests race on connections of their own, and SQLite runs one writer at a time, so the locks Keyring takes for those races never show on it. The database in the URL has to exist. Each test borrows a numbered copy of it (`keyring_rust_test_unit_1` and so on), which the tests create and migrate themselves, and the race tests run on the database itself, one run at a time (they take a lock on the server), deleting the rows they add. That database only gets `migrate --force`, so drop and recreate `keyring_rust_test` after editing a migration. CI runs the tests on both servers, and `bin/ci rust-databases` does the same here.

```bash
createdb keyring_rust_test
cd rust && KEYRING_TEST_DATABASE_URL=postgres://postgres@127.0.0.1/keyring_rust_test cargo test
```

The Go port's tests (`go test ./...` in `go/keyring`, `go/contract-app` and `go/starter-kit`) run on SQLite in memory too. Set `KEYRING_TEST_DATABASE_URL` to run `go/keyring`'s on PostgreSQL, MySQL or MariaDB, where its row-lock tests make schemas or temporary databases of their own and drop them after. `contract/bin/run-go` runs the contract files the port passes. CI runs all of it, `go/keyring`'s SQLite run under the race detector (`go test -race ./...`, with `-gcflags='modernc.org/...=-d=checkptr=0'`, which leaves the race detector's pointer checks out of the SQLite driver, SQLite's C translated to Go, where they took a third of the run), checks each module with `go mod tidy -diff`, and runs `TestMLDSAOnThisBuild` in `go/keyring/webauthn` again with `GOFIPS140=v1.0.0`, whose FIPS module has no ML-DSA, and `KEYRING_EXPECT_NO_MLDSA=1`, which makes it fail if the build has ML-DSA after all (the rest of the suite makes ML-DSA keys, so it fails there); `bin/ci go-checks go go-contract go-databases` does the same here, without MariaDB, which only CI runs.

On SQLite, `go/keyring`'s tests run in parallel (`parallel(t)` in `helpers_test.go`, which leaves them serial on PostgreSQL and MySQL, where they share one database), and each one's SQLite database loads a schema dump of what the migrations leave, made once per run, rather than running them again (`newMigratedApp` runs them, for the tests of the migrations). A test that sets one of the package's hooks (the `...ForTest(t.Cleanup, ...)` functions in `export_test.go`), changes `slog.Default()`, or times real waits, such as two requests racing for a lock, stays serial: Go runs the serial tests first, so none of them overlaps a parallel one. The race detector fails a parallel test that writes a hook the others read, but not one that calls `slog.SetDefault`, which is an atomic store: that test would only take the others' log lines, so keep it serial by hand.

```bash
createdb keyring_go_test
cd go/keyring && KEYRING_TEST_DATABASE_URL='postgres://postgres@127.0.0.1/keyring_go_test?sslmode=disable' go test ./...
```

The browser suites in `e2e/` drive a real Chromium through Playwright, with a virtual authenticator standing in for a passkey or security key. There are two:

- `e2e/bin/run-e2e go`, `rust` or `php` serves that port's contract app on a free port and runs `e2e/tests/webauthn.e2e.test.ts` against it. It bundles `@keyringjs/keyring` from `js/src` into a test page and checks passkey enrollment and sign in, second factors, autofill, and password managers' quirks. A WebKit test runs too when Playwright's WebKit is installed, and passes without checking anything otherwise.
- `e2e/bin/run-e2e-ui go` or `rust` builds that starter kit and serves it, then runs `e2e/tests/starter-kit.e2e.test.ts` through its pages. It registers, verifies the address from the logged email, adds passkeys and an authenticator app, and signs in every way the kit offers. `go` is the default for both scripts.

You need Bun, Go for `go`, cargo for `rust` and PHP for `php`. Install the packages and Chromium once. The starter kits copy `js/` when they install, so build it first:

```bash
(cd js && bun install && bun run build)
(cd go/starter-kit && bun install)
(cd rust/starter-kit && bun install)
cd e2e && bun install && bunx playwright-core install chromium
```

`run-e2e-ui` builds `js/` and the kit's frontend itself on every run. Anything after the port goes to `bun test`, and `-t` runs only the tests whose names match. For `run-e2e`, name the test file too, since the arguments replace it:

```bash
e2e/bin/run-e2e rust tests/webauthn.e2e.test.ts -t 'stale passkey'
e2e/bin/run-e2e-ui rust -t 'Remember me'
```

On a pull request, CI runs the Rust jobs only when it changes `rust/`, `contract/`, `.github/actions/` or `.github/workflows/tests.yml`, and the Go jobs only when it changes `go/`, `contract/` or the workflow. The PHP, JavaScript, contract and `e2e` jobs run on every pull request, and everything runs on pushes to `main`. `e2e` runs the browser suites against PHP and Go. `e2e-rust` runs them against Rust, on a pull request that changes `rust/`, `contract/`, `js/`, `e2e/`, `.github/actions/` or the workflow. To run all of it on a pull request that wouldn't, add the `ci: full` label, then push or re-run all jobs (re-running only the failed ones doesn't see the label). `rust-ok` and `go-ok` pass when none of their port's jobs failed, skipped ones included. The ports keep copies of the package's migrations and common passwords, which `tests/Unit/PortsTest.php` checks from the PHP suite, so a new migration or a rebuilt password list fails there until it's ported or copied.

## Writing Docs

The guides in `docs/` are for someone building an app with Keyring. Write them to be scanned and followed:

- **Page shape.** An `#` title, a contents list of every `##` and `###` heading, then `## Introduction`: a few sentences on what the feature does and when you'd use it. Task sections follow in the order someone would need them. Reference tables (options, events, statuses) go after the tasks. Inner workings, if a page needs them at all, go in a short `## How It Works` at the end.
- **Code first.** Open a section with a sentence or two on what you can do, show the code, then add a sentence or two on options. Don't explain a sample line by line.
- **Short and plain.** Talk to the reader as "you", and call their app "your app". One idea per paragraph, said once. Use everyday words and say what actually happens. Leave out detail a developer can't act on. If a qualifier matters, keep it rather than overstate.
- **One thing per sentence.** Aim for under 25 words, and split anything over 35. Don't hang extra clauses off the end (", its error saying why", ", as the PHP package does", ", which..."). Start a new sentence instead.
- **Conditions as a list.** When what happens depends on two or more settings, list them rather than chaining them with commas and "and".
- **What, then why.** Say what happens first and the reason second, in its own sentence. Lead a section with what the reader is trying to do, not with how Keyring works inside.
- **Name things before using them.** The first time a page uses a Keyring term (a pending attempt, a timebox, an assurance level), say what it is in plain words or link to where it's explained.
- **Port pages stand on their own.** A Go or Rust page says what that port does. Don't narrate the PHP package in passing. Real differences go in the port's `differences.md`, or in one `> [!NOTE]` where they matter.
- **Read it aloud.** If a sentence runs out of breath, or needs reading twice, rewrite it.

For example, this is too much for one sentence:

> Registration then needs email sign-in, or a new account would have no way in: with `Factors.Password` off, `Features.Registration` on and emailed codes not signing in, every `POST /register` fails with a `500` before anything is saved, its error saying why, as the PHP package throws its `EmailSignInRequired`.

Say it like this instead:

> A new account has no password, so it signs in with an emailed code. Registration needs email sign-in turned on:
>
> ```go
> cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn()
> ```
>
> Without it, every `POST /register` answers `500` and nothing is saved. The error says what to turn on.

`bin/docs-prose` lists the sentences in `docs/` that run over 35 words, so you can check a page before opening a pull request.
- **Callouts** are `> [!NOTE]` and `> [!WARNING]`, and only for the few things that will bite someone. Keep the lead-in and any code outside the callout.
- **Words.** "Sign in" and "sign out" as verbs, "sign-in" as a noun or before one ("a sign-in", "a sign-in method"). "Second factor" for the factor, "two-factor" before a noun. Headings in Title Case.
- **Code blocks** are tagged `php`, `bash`, `blade`, `ts`, `tsx`, `vue`, `json`, `rust`, `toml` or `go`, and run as written against the current API and default config. Rust samples assume the reader's own provider and handlers (`Users`, `delete_account` and so on), and Go samples the reader's own `models.User` and handlers. Some pages' examples run in tests (`DocsExamplesTest`, `SsoProviderDocsTest` and others), so update the test with the sample.
- **Links.** Other pages, the changelog and the upgrade guide link to headings by their anchor. Renaming a heading means fixing every link to it: `grep -rn "page.md#anchor" --include=*.md .`.

Each change that affects what a page describes updates the page in the same pull request.

Please don't open a public issue for a security problem. The [security policy](SECURITY.md) explains how to report one.
