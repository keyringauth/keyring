//! The Rust contract app: laravel-keyring served over HTTP for the suite in
//! contract/, set up as contract/README.md says, plus the test hooks under
//! /_keyring-test. contract/bin/run-rust builds and starts it.
//!
//! It reads, besides Laravel for Rust's own variables such as `APP_KEY` and
//! `SERVER_PORT`:
//!
//! - `KEYRING_CONTRACT_DATABASE`: the SQLite file it keeps everything in.
//!   `keyring-contract-app migrate --force` creates its tables.
//! - `KEYRING_CONTRACT_URL`: its `APP_URL`, the base of the URLs in its
//!   answers.
//! - `KEYRING_CONTRACT_IDP`: the issuer of the fake identity provider the
//!   suite serves, configured as the provider named `contract`.
//! - `KEYRING_CONTRACT_PASSWORDLESS=1`: passwordless mode, for the suite's
//!   tests/passwordless: no password factor, emailed codes that sign in
//!   (`EmailCodes::as_sign_in()`), registration without a password, and users
//!   from the users hook without one.
//! - `KEYRING_CONTRACT_EMAIL_SIGN_IN=1`: email sign-in mode, for the suite's
//!   tests/email-sign-in: the usual app, but with emailed codes that sign in
//!   beside the password (`EmailCodes::as_sign_in()`), in place of the step
//!   after it.

mod actions;
mod clock;
mod hooks;
mod mail;
mod pages;
mod partner;
mod policies;
mod provider;
mod risk;
mod sign_out;
mod sign_up;
mod texts;
mod users;

use std::process::ExitCode;

use laravel::Application;
use laravel::cookie::EncryptCookies;
use laravel_keyring::http::RequireEnrollment;
use laravel_keyring::sso::{AppleKey, Oidc, SsoProvider};
use laravel_keyring::{KeyringConfig, KeyringServiceProvider, Requirement};

use crate::actions::{
    ChangeEmail, CreateNewUser, CreateUserWithoutPassword, ResetUserPassword, UpdateUserPassword,
};
use crate::clock::{APP, MoveClock};
use crate::users::{User, Users};
use laravel::config::mail::MailerConfig;

/// Inertia's middleware with nothing shared: the page objects carry only
/// what Keyring gives them, and the errors a form flashed.
struct HandleInertiaRequests;

impl laravel::inertia::Middleware for HandleInertiaRequests {}

/// `GET /enrolled`, a page of the app's own that needs a second factor.
async fn enrolled() -> laravel::http::Json<serde_json::Value> {
    laravel::http::Json(serde_json::json!({ "page": "enrolled" }))
}

/// `GET /enrolled/keys`, one that needs a phishing-resistant one.
async fn keys() -> laravel::http::Json<serde_json::Value> {
    laravel::http::Json(serde_json::json!({ "page": "keys" }))
}

/// `GET /settings/password`, the page `password_change_url` names.
async fn settings_password() -> laravel::http::Json<serde_json::Value> {
    laravel::http::Json(serde_json::json!({ "page": "settings.password" }))
}

/// `GET /settings/security`, the page `enrollment_url` names.
async fn settings_security() -> laravel::http::Json<serde_json::Value> {
    laravel::http::Json(serde_json::json!({ "page": "settings.security" }))
}

laravel::db::migrations!(fn migrations = "database/migrations");

/// Whether the app runs in passwordless mode (`KEYRING_CONTRACT_PASSWORDLESS`),
/// as the PHP contract app's `ContractServiceProvider::passwordless()`.
pub(crate) fn passwordless() -> bool {
    std::env::var("KEYRING_CONTRACT_PASSWORDLESS").as_deref() == Ok("1")
}

/// Whether the app runs in email sign-in mode (`KEYRING_CONTRACT_EMAIL_SIGN_IN`),
/// as the PHP contract app's `ContractServiceProvider::emailSignIn()`.
pub(crate) fn email_sign_in() -> bool {
    std::env::var("KEYRING_CONTRACT_EMAIL_SIGN_IN").as_deref() == Ok("1")
}

fn main() -> ExitCode {
    let mut env = vec![
        // Bound to this machine alone, whatever the environment says.
        ("SERVER_HOST", "127.0.0.1".to_owned()),
        ("APP_ENV", "local".to_owned()),
        // Database sessions and a database cache, as the PHP app has, so
        // sessions and rate limits outlive a request in the one SQLite file.
        ("DB_CONNECTION", "sqlite".to_owned()),
        ("SESSION_DRIVER", "database".to_owned()),
        ("CACHE_STORE", "database".to_owned()),
        // Nothing is ever emailed: the app's own mailer keeps it in a file
        // for the mail hook (see `mail.rs`).
        ("MAIL_MAILER", "capture".to_owned()),
        // Keyring queues its security emails, so they go out as the request
        // runs, as the PHP app's sync queue sends them.
        ("QUEUE_CONNECTION", "sync".to_owned()),
    ];

    if let Ok(database) = std::env::var("KEYRING_CONTRACT_DATABASE") {
        env.push(("DATABASE_URL", format!("sqlite://{database}?mode=rwc")));
    }
    if let Ok(url) = std::env::var("KEYRING_CONTRACT_URL") {
        env.push(("APP_URL", url));
    }

    let idp = std::env::var("KEYRING_CONTRACT_IDP")
        .ok()
        .filter(|idp| !idp.is_empty());

    let app = Application::configure()
        .with_envs(env)
        .with_providers(|providers| {
            // Every feature, with the actions the PHP app's stubs are, and
            // in passwordless mode, registration without a password.
            let keyring = KeyringServiceProvider::<Users>::new();
            let keyring = if passwordless() {
                keyring.create_users_using(CreateUserWithoutPassword)
            } else {
                keyring.create_users_using(CreateNewUser)
            };
            providers.add(
                keyring
                    .reset_user_passwords_using(ResetUserPassword)
                    .update_user_passwords_using(UpdateUserPassword)
                    .change_emails_using(ChangeEmail)
                    .verify_emails()
                    // A step sent to an address of its own, `text`, as the
                    // PHP app registers `TextMessage`.
                    .code_factor(texts::factor())
                    // A primary factor of the app's own, `partner`, as the
                    // PHP app registers `Partner`.
                    .primary_factor(partner::factor())
                    // As the PHP app: someone whose name starts with "Admin"
                    // may sign in as anyone whose name doesn't.
                    .allow_impersonation_when(|impersonator: &User, user: &User| {
                        impersonator.name.starts_with("Admin") && !user.name.starts_with("Admin")
                    })
                    // As the PHP app: anyone whose name starts with
                    // "Banished" may never sign in.
                    .allow_sign_in_when(|user: &User| !user.name.starts_with("Banished"))
                    // As the PHP app: anyone whose name starts with
                    // "Keyless" may not have a password. The name hook
                    // renames a user, so a test turns it off and on again.
                    .allow_passwords_when(|user: &User| !user.name.starts_with("Keyless"))
                    // As the PHP app: nobody whose name starts with
                    // "Private" has their sign in remembered.
                    .remember_last_login_method_when(
                        |_: &laravel::http::Request, user: &User, _: &str| {
                            !user.name.starts_with("Private")
                        },
                    )
                    // As the PHP app: a policy closure and a pipeline step
                    // only users with certain names notice.
                    .policy(policies::policy)
                    .pipeline(|steps| {
                        steps.after(
                            laravel_keyring::pipeline::RESOLVE_DEVICE,
                            policies::RefuseBlocked,
                        )
                    }),
            );
        })
        .with_config(move |config, _| {
            // Every request comes from 127.0.0.1, so the limits on one address
            // would otherwise be reached by the suite as a whole. Off rather
            // than raised: Laravel for Rust's limiter is a token bucket, which
            // a request on a browser whose clock was moved on
            // (X-Keyring-Test-Clock) would leave empty for every request after
            // it on the real clock. The limits on one account still apply.
            let keyring = config.section_mut::<KeyringConfig>();
            keyring.limits.per_ip = None;
            keyring.limits.pages = None;
            keyring.limits.provider_notifications = None;
            // The PHP contract app's user model, so the two write the same
            // rows.
            keyring.authenticatable_type = "Workbench\\App\\Models\\User".to_owned();
            // Every feature on, as in the PHP app.
            keyring.features.registration = true;
            keyring.features.reset_passwords = true;
            keyring.features.email_verification = true;
            keyring.features.update_passwords = true;
            keyring.features.manage_authenticators = true;
            keyring.features.email_changes = true;
            keyring.features.devices = true;
            keyring.features.impersonation = true;
            keyring.features.bearer_tokens = true;
            keyring.features.last_login_method = true;
            // The forms' limit on one address, off for the same reason as
            // per_ip above. The limit on one signed-in user still applies.
            keyring.limits.guest_forms = None;
            // Where a held user changes their password, as in the PHP app.
            keyring.password_change_url = Some("/settings/password".to_owned());
            // A page that also serves guests, as the PHP app lists its
            // `contract.welcome` and `contract.docs.*` routes.
            keyring.sessions.continue_as_guest = vec!["/welcome".to_owned(), "/docs/*".to_owned()];
            // Where `RequireEnrollment` sends a user who still has to add a
            // second factor, as in the PHP app.
            keyring.enrollment_url = Some("/settings/security".to_owned());
            // Emailed codes as a step at sign in, with the sign-in link, as
            // the PHP app registers `EmailCode::asExtraStep()->withLink()`.
            // In passwordless mode, there's no password factor and the codes
            // sign in (`EmailCodes::as_sign_in()`), as the PHP app has it. In
            // email sign-in mode, they sign in beside the password.
            keyring.email_codes =
                Some(laravel_keyring::config::EmailCodes::as_extra_step().with_link());
            if passwordless() {
                keyring.factors.password = false;
            }
            if passwordless() || email_sign_in() {
                keyring.email_codes =
                    Some(laravel_keyring::config::EmailCodes::as_sign_in().with_link());
            }
            // Locations from Cloudflare's headers, which only the risk tests
            // send, as the PHP app's locator.
            keyring.devices.locator = Some(std::sync::Arc::new(
                laravel_keyring::location::HeaderLocator::cloudflare(),
            ));
            // The app's own name for its own user agent, KeyringContractApp,
            // and Keyring's reading of every other, as the PHP app has it.
            keyring.devices.describe_using(|agent| {
                if agent.contains("KeyringContractApp/") {
                    Some("Contract App".to_owned())
                } else {
                    laravel_keyring::describe_user_agent(agent)
                }
            });
            // Each risk signal only for a request that names it in
            // X-Keyring-Test-Signals, as in the PHP app.
            keyring.risk.signals = risk::signals();
            // Passkey options and every trip to the identity provider and
            // back count against one address, so the suite as a whole would
            // reach the sixty a minute too. Off rather than raised:
            // Laravel for Rust's limiter is a token bucket, which a request on a
            // browser whose clock was moved on (X-Keyring-Test-Clock) would
            // leave empty for every request after it on the real clock.
            keyring.limits.login_options = None;
            // Every signature a passkey may use, the post-quantum ML-DSA
            // levels after ES256 and EdDSA, as the PHP and Go apps list them.
            keyring.webauthn.algorithms = ["ES256", "EdDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
                .map(str::to_owned)
                .to_vec();
            // The partner's callback takes the session lock, as the PHP
            // app's route calls `block()`.
            keyring.sessions.block.push((
                laravel::http::Method::POST,
                "/contract/partner/callback".to_owned(),
            ));

            // The fake identity provider the suite serves
            // (contract/src/idp.ts), as an OpenID Connect provider named
            // "contract", again as "contract-post", which posts the user back
            // as Apple does, and its stand-in for Apple as "contract-apple",
            // as the PHP app has them.
            keyring.features.sso = true;
            if let Some(idp) = idp.clone() {
                keyring.sso.providers.push(SsoProvider {
                    label: Some("Contract".to_owned()),
                    ..SsoProvider::oidc(
                        "contract",
                        idp.clone(),
                        "keyring-contract",
                        Some("contract-secret".to_owned()),
                    )
                });
                keyring.sso.extend("contract-form-post", |provider| {
                    Ok(Oidc::new(provider)?.form_post())
                });
                keyring.sso.providers.push(SsoProvider {
                    label: Some("Contract (post)".to_owned()),
                    issuer: Some(idp.clone()),
                    ..SsoProvider::custom(
                        "contract-post",
                        "contract-form-post",
                        "keyring-contract",
                        Some("contract-secret".to_owned()),
                    )
                });

                // Its stand-in for Apple, with Keyring's own driver,
                // signing its client secrets with the key bin/run-rust made.
                if let Some(key) = std::env::var("KEYRING_CONTRACT_APPLE_KEY")
                    .ok()
                    .filter(|key| !key.is_empty())
                {
                    let mut apple = SsoProvider::apple(
                        "contract-apple",
                        "com.keyring.contract.web",
                        AppleKey {
                            team_id: "CONTRACT01".to_owned(),
                            key_id: "CONTRACTK1".to_owned(),
                            private_key: key,
                        },
                    );
                    apple.issuer = Some(format!("{idp}/apple"));
                    apple.options.insert(
                        "notification_audiences".to_owned(),
                        serde_json::json!(["com.keyring.contract"]),
                    );
                    keyring.sso.providers.push(apple);
                }
            }

            config
                .mail
                .add_mailer("capture", MailerConfig::custom("capture"));
        })
        .with_services(|app| {
            app.singleton(|_| async { Ok(Users) });
            app.mail()
                .extend("capture", async |_app, _definition| Ok(mail::Capture));
        })
        .with_auth(|auth, _| {
            auth.session::<Users>();
            // The verification link's page, which Laravel for Rust needs marked
            // for a user type that derives `MustVerifyEmail`.
            laravel_keyring::http::verification_page::<User>(auth);
        })
        .with_migrations(migrations())
        .with_middleware(|middleware, config| {
            // The suite is the app's trusted proxy: it sends Cloudflare's
            // location headers with X-Forwarded-For, as Cloudflare would,
            // and the locator only believes them from a trusted proxy.
            middleware.trust_proxies(["127.0.0.1", "::1"]);
            middleware.prepend(MoveClock::default());
            middleware.prepend(provider::OtherProvider);
            // The last login method's cookie, left unencrypted, as the PHP
            // package leaves it.
            middleware.replace(EncryptCookies::except(
                laravel_keyring::last_login_method::unencrypted_cookies(
                    config.section::<KeyringConfig>(),
                ),
            ));
            // Inertia, as the PHP app has it, so an Inertia visit gets
            // Keyring's pages as page objects.
            middleware.web(|web| {
                web.append(laravel::inertia::middleware(HandleInertiaRequests));
            });
        })
        .with_routing(|routing, _| {
            routing.routes(hooks::routes);
            // The app's own routes behind the assurance middleware, as the
            // PHP app has them.
            routing.web(policies::routes);
            routing.web(pages::routes);
            // Signing up with the contract provider from routes of the app's
            // own, as the PHP app has them.
            routing.web(sign_up::routes);
            // A partner's callback of the app's own, as the PHP app has it.
            routing.web(partner::routes);
            // Signing out from a route of the app's own, past Keyring, as
            // the PHP app has it.
            routing.web(sign_out::routes);
            // Pages of the app's own behind `RequireEnrollment`, as the PHP
            // app has them behind keyring.enrolled: one that needs a second
            // factor, and one that needs a phishing-resistant one. And the
            // pages `password_change_url` and `enrollment_url` name, behind it
            // as a frontend's settings pages would be.
            routing.web(|route| {
                route
                    .middleware(RequireEnrollment::<Users>::new())
                    .group(|route| {
                        route.get("/enrolled", enrolled);
                        route.get("/settings/password", settings_password);
                        route.get("/settings/security", settings_security);
                    });
                route
                    .middleware(RequireEnrollment::<Users>::requiring(
                        Requirement::aal2().phishing_resistant(),
                    ))
                    .group(|route| {
                        route.get("/enrolled/keys", keys);
                    });
            });
        })
        .create();

    let _ = APP.set(app.clone());

    app.run()
}
