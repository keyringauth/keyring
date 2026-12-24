//! Email verification for a user type that derives `MustVerifyEmail`, for
//! what the contract suite can't reach: a signed-in user whose address
//! isn't verified, which the contract apps' hidden registration never lets
//! sign in, and a link signed the way Laravel signs one.

use crate::support;

use hmac::{Hmac, KeyInit, Mac};
use laravel::Application;
use laravel::auth::{Auth, Authenticatable, MustVerifyEmail, UserProvider};
use laravel::db;
use laravel::hash::PasswordHash;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::session::Session;
use laravel::testing::prelude::*;
use laravel_keyring::sign_in::{self, Verified};
use laravel_keyring::{KeyringConfig, KeyringServiceProvider};
use sha1::{Digest, Sha1};
use sha2::Sha256;

use self::support::{Browser, PASSWORD, database, user};

const EMAIL: &str = "taylor@example.test";

#[derive(Clone, db::FromRow, MustVerifyEmail)]
struct Member {
    id: i64,
    email: String,
    #[auth(email_verified_at)]
    verified: bool,
    password: Option<PasswordHash>,
    remember_token: Option<String>,
}

impl laravel::notification::ReceivesMail for Member {
    fn mail_address(&self) -> Option<laravel::mail::Address> {
        Some(laravel::mail::Address::new(&self.email))
    }
}

impl Authenticatable for Member {
    type Id = i64;

    fn auth_id(&self) -> i64 {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        self.password.as_ref()
    }

    fn remember_token(&self) -> Option<&str> {
        self.remember_token.as_deref()
    }
}

struct Members;

impl UserProvider for Members {
    type User = Member;

    async fn find(&self, id: &i64) -> laravel::Result<Option<Member>> {
        db::query!(
            "SELECT id, email, email_verified_at IS NOT NULL AS verified, password, remember_token
            FROM users WHERE id = {id}"
        )
        .select_one_as()
        .await
    }

    async fn find_for_login(&self, email: &str) -> laravel::Result<Option<Member>> {
        db::query!(
            "SELECT id, email, email_verified_at IS NOT NULL AS verified, password, remember_token
            FROM users WHERE email = {email}"
        )
        .select_one_as()
        .await
    }

    async fn update_password(&self, user: &Member, password: &PasswordHash) -> laravel::Result<()> {
        let (id, password) = (user.id, password.as_str());
        db::query!("UPDATE users SET password = {password} WHERE id = {id}")
            .update()
            .await?;

        Ok(())
    }

    async fn update_remember_token(&self, user: &Member, token: &str) -> laravel::Result<()> {
        let id = user.id;
        db::query!("UPDATE users SET remember_token = {token} WHERE id = {id}")
            .update()
            .await?;

        Ok(())
    }

    async fn mark_email_as_verified(&self, user: &Member) -> laravel::Result<()> {
        let (id, now) = (
            user.id,
            laravel::time::tz::Offset::UTC.to_datetime(laravel::now().timestamp()),
        );
        db::query!("UPDATE users SET email_verified_at = {now} WHERE id = {id}")
            .update()
            .await?;

        Ok(())
    }
}

/// Unverified users may sign in here: the gate that keeps them out where
/// registration hides who has an account is off.
fn members() -> Application {
    members_with(false, false)
}

/// Unverified users are kept out, as the PHP package keeps them out while
/// its registration hides who has an account.
fn gated_members() -> Application {
    members_with(true, false)
}

/// Members whose password resets save late ([`ResetsLate`]).
fn members_resetting_late() -> Application {
    members_with(false, true)
}

fn members_with(verified_before_sign_in: bool, resetting_late: bool) -> Application {
    members_configured(resetting_late, move |keyring| {
        keyring.registration.verified_before_sign_in = verified_before_sign_in;
    })
}

/// Members who sign in with emailed codes (`EmailCodes::as_sign_in()`),
/// unverified ones among them.
fn emailing_members() -> Application {
    members_configured(false, |keyring| {
        keyring.registration.verified_before_sign_in = false;
        keyring.email_codes = Some(laravel_keyring::config::EmailCodes::as_sign_in());
    })
}

fn members_configured(
    resetting_late: bool,
    more: impl FnOnce(&mut KeyringConfig) + 'static,
) -> Application {
    members_provided(
        move |provider| {
            if resetting_late {
                provider.reset_user_passwords_using(ResetsLate)
            } else {
                provider
            }
        },
        resetting_late,
        more,
    )
}

/// The members' application, with Keyring's provider as `provide` leaves it.
fn members_provided(
    provide: impl FnOnce(KeyringServiceProvider<Members>) -> KeyringServiceProvider<Members> + 'static,
    resetting_late: bool,
    more: impl FnOnce(&mut KeyringConfig) + 'static,
) -> Application {
    let app = members_builder(provide, resetting_late, more).create();
    app.freeze_second();
    app
}

/// [`members_provided`], before it's created, for a test to add to.
fn members_builder(
    provide: impl FnOnce(KeyringServiceProvider<Members>) -> KeyringServiceProvider<Members> + 'static,
    resetting_late: bool,
    more: impl FnOnce(&mut KeyringConfig) + 'static,
) -> laravel::foundation::ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(database::refreshed())
        .with_providers(|providers| {
            providers.add(provide(
                KeyringServiceProvider::<Members>::new().verify_emails(),
            ));
        })
        .with_config(move |config, _| {
            let keyring = config.section_mut::<KeyringConfig>();
            keyring.timebox = std::time::Duration::ZERO;
            keyring.features.email_verification = true;
            keyring.features.reset_passwords = resetting_late;
            more(keyring);
        })
        .with_services(|app| {
            app.singleton(|_| async { Ok(Members) });
        })
        .with_auth(|auth, _| {
            auth.session::<Members>();
            laravel_keyring::http::verification_page::<Member>(auth);
        })
        .with_migrations(support::migrations())
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/members/sign-in-as", sign_in_as);
                route.post(
                    "/members/sign-in-as-in-a-transaction",
                    sign_in_as_in_a_transaction,
                );
            });
        })
        .refresh_database()
}

/// A sign in of the application's own, as `sign_in::as_user()` makes one:
/// the member `email` names, with their password.
async fn sign_in_as(
    auth: Auth<Member>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let input: serde_json::Map<String, serde_json::Value> = request.parse()?;
    let email = input["email"].as_str().unwrap_or_default();
    let member = Members.find_for_login(email).await?.expect("the member");

    sign_in::as_user(
        &auth,
        &session,
        &request,
        &member,
        &[Verified::password()],
        false,
    )
    .await?;

    Ok(Json(json!({ "signedIn": true })).into_response())
}

/// The same, in a transaction of the application's own, which holds back
/// the listeners of what's dispatched in it until it commits.
async fn sign_in_as_in_a_transaction(
    auth: Auth<Member>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let input: serde_json::Map<String, serde_json::Value> = request.parse()?;
    let email = input["email"].as_str().unwrap_or_default().to_owned();
    let member = Members.find_for_login(&email).await?.expect("the member");

    db::transaction(async |_| {
        sign_in::as_user(
            &auth,
            &session,
            &request,
            &member,
            &[Verified::password()],
            false,
        )
        .await
    })
    .await?;

    Ok(Json(json!({ "signedIn": true })).into_response())
}

/// The user's link, signed here as Laravel's `temporarySignedRoute(...,
/// absolute: false)` signs it, with `APP_KEY` as the text it is.
fn laravel_link(id: i64) -> (String, String, String) {
    laravel_link_for(id, EMAIL)
}

/// The link for another address, as [`laravel_link`] signs it.
fn laravel_link_for(id: i64, email: &str) -> (String, String, String) {
    let path = format!(
        "/email/verify/{id}/{}",
        hex::encode(Sha1::digest(email.as_bytes()))
    );
    let expires = (laravel::now().timestamp().as_second() + 3600).to_string();
    let key = laravel::config().app.key.clone().expect("an APP_KEY");
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(format!("{path}?expires={expires}").as_bytes());

    (path, expires, hex::encode(mac.finalize().into_bytes()))
}

async fn verified() -> laravel::Result<bool> {
    Ok(Members
        .find_for_login(EMAIL)
        .await?
        .expect("the user")
        .has_verified_email())
}

#[laravel::test(app = members)]
async fn an_unverified_user_verifies_with_the_pages_button(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let (path, expires, signature) = laravel_link(id);
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    browser
        .get("/email/verify")
        .await
        .assert_ok()
        .assert_json_path("page", "verify-email");

    // The page the link opens changes nothing.
    browser
        .get(&format!("{path}?expires={expires}&signature={signature}"))
        .await
        .assert_ok()
        .assert_json_path("page", "email-verification")
        .assert_json_path("props.url", path.as_str())
        .assert_json_path("props.signature", signature.as_str());
    assert!(!verified().await?);

    // Its button with another signature is refused, and changes nothing.
    browser
        .post(
            &path,
            json!({ "expires": expires, "signature": "0".repeat(64) }),
        )
        .await
        .assert_forbidden();
    assert!(!verified().await?);

    let verified_events =
        laravel::event::fake().only::<laravel::auth::events::EmailVerified<Member>>();
    browser
        .post(&path, json!({ "expires": expires, "signature": signature }))
        .await
        .assert_ok()
        .assert_json_path("status", "email-verified")
        .assert_json_path("justNow", true);
    assert!(verified().await?);
    let dispatched = verified_events.dispatched::<laravel::auth::events::EmailVerified<Member>>();
    assert_eq!(dispatched.len(), 1);
    assert_eq!(dispatched[0].user.id, id);

    Ok(())
}

#[laravel::test(app = members)]
async fn someone_elses_link_followed_by_an_inertia_visit_loads_in_full(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let other = user("other@example.test").await?;
    let (path, expires, signature) = laravel_link_for(other, "other@example.test");
    let link = format!("{path}?expires={expires}&signature={signature}");
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let inertia = |request: laravel::testing::TestRequest| {
        request
            .header("x-inertia", "true")
            // As Inertia's client asks.
            .header("accept", "text/html, application/xhtml+xml")
    };

    // Sent on to it once signed in, inside Inertia's request: the link
    // loads in full, rather than its 403 in Inertia's modal.
    browser
        .send_for_page(inertia(app.get(&link)))
        .await
        .assert_status(409)
        .assert_header("x-inertia-location", &laravel::url::to(&link));
    // Which shows the 403, as it always has.
    browser
        .send_for_page(app.get(&link))
        .await
        .assert_forbidden();
    browser.get(&link).await.assert_forbidden();

    // Its button, the same, back to the page it's on.
    let request = inertia(app.post(&path))
        .header("referer", laravel::url::to(&link))
        .json(json!({ "expires": expires, "signature": signature }));
    browser
        .send_for_page(request)
        .await
        .assert_status(409)
        .assert_header("x-inertia-location", &laravel::url::to(&link));
    browser
        .post(&path, json!({ "expires": expires, "signature": signature }))
        .await
        .assert_forbidden();

    Ok(())
}

#[laravel::test(app = gated_members)]
async fn the_applications_own_sign_in_keeps_an_unverified_member_out(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // As `SignIn::as()` refuses someone `allowsSignIn()` keeps out.
    let answer = browser
        .post("/members/sign-in-as", json!({ "email": EMAIL }))
        .await;
    answer.assert_unprocessable();
    let refused = answer.text();
    // Byte for byte what a wrong password gets, its reason included.
    let wrong = Browser::new(&app, "Browser 2")
        .sign_in(EMAIL, "not the password")
        .await
        .text();
    assert_eq!(refused, wrong);
    assert!(refused.contains(r#""reason":"invalid_credentials""#));
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = members)]
async fn the_applications_own_sign_in_lets_a_member_in_where_the_gate_is_off(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post("/members/sign-in-as", json!({ "email": EMAIL }))
        .await
        .assert_ok();
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = gated_members)]
async fn an_address_no_longer_verified_ends_the_session_remember_me_would_carry_on(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    Members
        .mark_email_as_verified(&Members.find(&id).await?.expect("the user"))
        .await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post(
            "/login",
            json!({ "email": EMAIL, "password": PASSWORD, "remember": true }),
        )
        .await
        .assert_ok();
    let record = browser
        .cookie("remembered_session")
        .expect("Keyring's remember cookie")
        .to_owned();

    db::query!("UPDATE users SET email_verified_at = NULL WHERE id = {id}")
        .update()
        .await?;
    // Back on "remember me" alone, the session's own cookie gone: the
    // record its cookie names ends too.
    browser.drop_cookie(&laravel::config().session.cookie);

    assert!(!browser.signed_in().await);
    let reason = db::query!("SELECT end_reason FROM keyring_sessions WHERE id = {record}")
        .scalar::<String>()
        .await?;
    assert_eq!(reason.as_deref(), Some("not_allowed"));
    assert!(browser.cookie("remembered_session").is_none());

    Ok(())
}

struct MemberEmails;

impl laravel_keyring::ChangesEmails<Member> for MemberEmails {
    async fn validate(
        &self,
        _user: &Member,
        input: laravel_keyring::Input,
    ) -> laravel::Result<String> {
        Ok(input["email"].as_str().unwrap_or_default().to_owned())
    }

    fn email(&self, user: &Member) -> String {
        user.email.clone()
    }

    async fn update(&self, _user: &Member, _email: &str, _verified: bool) -> laravel::Result<()> {
        Ok(())
    }
}

/// The application's own verification page, as Keyring's isn't on.
async fn own_verification_page() -> laravel::http::StatusCode {
    laravel::http::StatusCode::NO_CONTENT
}

/// Email changes for a user type that derives `MustVerifyEmail`, without
/// `verify_emails()`.
fn members_changing_emails() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(database::refreshed())
        .with_providers(|providers| {
            providers
                .add(KeyringServiceProvider::<Members>::new().change_emails_using(MemberEmails));
        })
        .with_config(|config, _| {
            let keyring = config.section_mut::<KeyringConfig>();
            keyring.timebox = std::time::Duration::ZERO;
            keyring.features.email_changes = true;
        })
        .with_services(|app| {
            app.singleton(|_| async { Ok(Members) });
        })
        .with_auth(|auth, _| {
            auth.session::<Members>();
            auth.__page(
                laravel::auth::__PageKind::VerifyEmail,
                own_verification_page,
                concat!(file!(), ":", line!()),
            );
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/verify-email/{id}/{hash}", own_verification_page);
            });
        })
        .with_migrations(support::migrations())
        .refresh_database()
        .create()
}

#[laravel::test(app = members_changing_emails)]
async fn an_unverified_address_cant_be_changed_whether_or_not_keyring_verifies_it(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    browser
        .post("/user/email", json!({ "email": "taylor@new.test" }))
        .await
        .assert_unprocessable()
        .assert_json_path(
            "errors.email.0",
            "Please verify your email address before changing it.",
        );

    Ok(())
}

/// Registration for members, which never gets as far as making one here.
struct MemberAccounts;

impl laravel_keyring::CreatesNewUsers<Member> for MemberAccounts {
    async fn validate(
        &self,
        input: laravel_keyring::Input,
    ) -> laravel::Result<laravel_keyring::Input> {
        Ok(input)
    }

    async fn create(&self, _input: laravel_keyring::Input) -> laravel::Result<Member> {
        Err(laravel::Error::msg("no new members in these tests"))
    }
}

/// Members, with registration hiding who has an account, and the
/// application's own verification link and "already registered" emails.
fn own_member_emails() -> Application {
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(database::refreshed())
        .with_providers(|providers| {
            providers.add(
                KeyringServiceProvider::<Members>::new()
                    .verify_emails()
                    .create_users_using(MemberAccounts),
            );
        })
        .with_config(|config, _| {
            let keyring = config.section_mut::<KeyringConfig>();
            keyring.timebox = std::time::Duration::ZERO;
            keyring.features.email_verification = true;
            keyring.features.registration = true;
            keyring.features.reset_passwords = false;
            keyring.registration.verified_before_sign_in = false;
            keyring
                .notifications
                .verification_link(|link| {
                    let member = link.user::<Member>().expect("the member");

                    laravel::mail::Message::new()
                        .subject("Verify at Acme")
                        .text(format!(
                            "{} {} {} {}",
                            member.id, link.address, link.minutes, link.url
                        ))
                })
                .already_registered(|registered| {
                    laravel::mail::Message::new()
                        .subject("Already at Acme")
                        .text(format!(
                            "{} {:?}",
                            registered.login_url, registered.reset_url
                        ))
                });
        })
        .with_services(|app| {
            app.singleton(|_| async { Ok(Members) });
        })
        .with_auth(|auth, _| {
            auth.session::<Members>();
            laravel_keyring::http::verification_page::<Member>(auth);
        })
        .with_migrations(support::migrations())
        .refresh_database()
        .create();
    app.freeze_second();
    app
}

/// Every email sent or queued so far, waiting a little for those that go
/// out after the answer.
async fn emails(mail: &laravel::mail::MailFake) -> Vec<laravel::mail::Email> {
    let mut emails = Vec::new();

    for _ in 0..100 {
        emails = mail
            .sent::<laravel::mail::Message>()
            .iter()
            .map(|email| (**email).clone())
            .chain(
                mail.queued::<laravel::mail::Message>()
                    .iter()
                    .map(|email| (**email).clone()),
            )
            .collect();
        if !emails.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    emails
}

#[laravel::test(app = own_member_emails)]
async fn a_verification_links_own_email_is_given_the_signed_link_and_the_member(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let (path, expires, signature) = laravel_link(id);
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let mail = laravel::mail::fake();

    browser
        .post("/email/verification-notification", json!({}))
        .await
        .assert_successful();

    let emails = emails(&mail).await;
    assert_eq!(emails.len(), 1);
    assert!(emails[0].has_to(EMAIL));
    assert_eq!(emails[0].subject(), "Verify at Acme");
    // Keyring's link, as Laravel signs it.
    let expected =
        format!("{id} {EMAIL} 60 http://localhost{path}?expires={expires}&signature={signature}");
    assert_eq!(emails[0].text(), Some(expected.as_str()));

    Ok(())
}

#[laravel::test(app = own_member_emails)]
async fn an_address_registered_again_gets_the_applications_own_email(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    Members
        .mark_email_as_verified(&Members.find(&id).await?.expect("the member"))
        .await?;
    let mail = laravel::mail::fake();

    Browser::new(&app, "Browser 1")
        .post(
            "/register",
            json!({ "email": EMAIL, "password": PASSWORD, "password_confirmation": PASSWORD }),
        )
        .await
        .assert_successful();

    let emails = emails(&mail).await;
    assert_eq!(emails.len(), 1);
    assert!(emails[0].has_to(EMAIL));
    assert_eq!(emails[0].subject(), "Already at Acme");
    assert_eq!(emails[0].text(), Some("http://localhost/login None"));

    Ok(())
}

/// Members, with registration hiding who has an account, and every email
/// greeted: a member as "Taylor", a bare address with the address.
fn greeting_members() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(database::refreshed())
        .with_providers(|providers| {
            providers.add(
                KeyringServiceProvider::<Members>::new()
                    .verify_emails()
                    .create_users_using(MemberAccounts),
            );
        })
        .with_config(|config, _| {
            let keyring = config.section_mut::<KeyringConfig>();
            keyring.timebox = std::time::Duration::ZERO;
            keyring.features.email_verification = true;
            keyring.features.registration = true;
            keyring.features.reset_passwords = false;
            keyring.registration.verified_before_sign_in = false;
            keyring
                .notifications
                .greet_using(|notifiable| match notifiable.address() {
                    Some(address) => Some(format!("there ({address})")),
                    None => notifiable.user::<Member>().map(|_| "Taylor".to_owned()),
                });
        })
        .with_services(|app| {
            app.singleton(|_| async { Ok(Members) });
        })
        .with_auth(|auth, _| {
            auth.session::<Members>();
            laravel_keyring::http::verification_page::<Member>(auth);
        })
        .with_migrations(support::migrations())
        .refresh_database()
        .create()
}

#[laravel::test(app = greeting_members)]
async fn an_address_registered_again_is_greeted_as_a_bare_address(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    Members
        .mark_email_as_verified(&Members.find(&id).await?.expect("the member"))
        .await?;
    let mail = laravel::mail::fake();

    Browser::new(&app, "Browser 1")
        .post(
            "/register",
            json!({ "email": EMAIL, "password": PASSWORD, "password_confirmation": PASSWORD }),
        )
        .await
        .assert_successful();

    let emails = emails(&mail).await;
    assert_eq!(emails.len(), 1);
    let text = emails[0].text().unwrap_or_default();
    assert!(
        text.starts_with(&format!(
            "Hello there ({EMAIL}),\n\nSomeone tried to create"
        )),
        "{text}"
    );

    Ok(())
}

/// Members, where `admin@` may impersonate anyone with a password alone.
fn impersonating_members() -> Application {
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(database::refreshed())
        .with_providers(|providers| {
            providers.add(
                KeyringServiceProvider::<Members>::new()
                    .verify_emails()
                    .allow_impersonation_when(|admin: &Member, _: &Member| {
                        admin.email.starts_with("admin@")
                    }),
            );
        })
        .with_config(move |config, _| {
            let keyring = config.section_mut::<KeyringConfig>();
            keyring.timebox = std::time::Duration::ZERO;
            keyring.features.email_verification = true;
            keyring.features.impersonation = true;
            keyring.impersonation.requires_aal2 = false;
            keyring.impersonation.fresh_for = None;
            keyring.registration.verified_before_sign_in = false;
        })
        .with_services(|app| {
            app.singleton(|_| async { Ok(Members) });
        })
        .with_auth(|auth, _| {
            auth.session::<Members>();
            laravel_keyring::http::verification_page::<Member>(auth);
        })
        .with_migrations(support::migrations())
        .refresh_database()
        .create();
    app.freeze_second();
    app
}

// The button is refused while impersonating, and the link's page isn't, as
// in the PHP package, so loading the page again would show nothing wrong.
#[laravel::test(app = impersonating_members)]
async fn the_button_refused_while_impersonating_keeps_its_403_for_inertia(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    user("admin@example.test").await?;
    let (path, expires, signature) = laravel_link(id);
    let link = format!("{path}?expires={expires}&signature={signature}");
    let mut browser = Browser::new(&app, "Admin's browser");
    browser
        .sign_in("admin@example.test", PASSWORD)
        .await
        .assert_ok();
    browser
        .post(&format!("/impersonate/{id}"), json!({}))
        .await
        .assert_ok();

    let request = app
        .post(&path)
        .header("x-inertia", "true")
        .header("accept", "text/html, application/xhtml+xml")
        .header("referer", laravel::url::to(&link))
        .json(json!({ "expires": expires, "signature": signature }));
    let answer = browser.send_for_page(request).await;

    answer.assert_forbidden();
    assert!(answer.headers().get("x-inertia-location").is_none());
    assert!(!verified().await?);

    Ok(())
}

/// An unverified member with no password.
async fn unverified_without_password() -> laravel::Result<i64> {
    support::user_without_password(EMAIL).await
}

async fn sign_in_by_email(
    browser: &mut Browser<'_>,
    mail: &laravel::mail::MailFake,
    count: usize,
) -> laravel::Result<()> {
    browser
        .post("/login/email-code/send", json!({ "email": EMAIL }))
        .await
        .assert_ok();
    let code = crate::email_sign_in::codes_to(mail, EMAIL, count)
        .await
        .pop()
        .expect("a code");
    browser
        .post("/login/email-code", json!({ "code": code }))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = emailing_members)]
async fn an_unverified_member_with_a_password_is_never_sent_a_sign_in_code(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    user(EMAIL).await?;

    Browser::new(&app, "Browser 1")
        .post("/login/email-code/send", json!({ "email": EMAIL }))
        .await
        .assert_ok();

    assert!(
        crate::email_sign_in::codes_to(&mail, EMAIL, 1)
            .await
            .is_empty()
    );

    Ok(())
}

#[laravel::test(app = emailing_members)]
async fn an_email_sign_in_verifies_an_unverified_member_without_a_password(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    unverified_without_password().await?;

    sign_in_by_email(&mut Browser::new(&app, "Browser 1"), &mail, 1).await?;

    assert!(verified().await?);

    Ok(())
}

#[laravel::test(app = emailing_members)]
async fn verifying_by_email_signs_out_whoever_was_signed_in(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    unverified_without_password().await?;
    let mut earlier = Browser::new(&app, "Browser 1");
    sign_in_by_email(&mut earlier, &mail, 1).await?;
    db::query!("UPDATE users SET email_verified_at = NULL")
        .update()
        .await?;

    let mut browser = Browser::new(&app, "Browser 2");
    sign_in_by_email(&mut browser, &mail, 2).await?;

    assert!(!earlier.signed_in().await);
    assert!(browser.signed_in().await);
    let reasons =
        db::query!("SELECT end_reason FROM keyring_sessions WHERE revoked_at IS NOT NULL")
            .select()
            .await?
            .iter()
            .map(|row| row.try_get::<String>("end_reason"))
            .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(reasons, ["revoked"]);

    Ok(())
}

/// The ways in an account can have stored besides a password: a linked
/// identity provider, a passkey and an authenticator app.
const WAYS_IN: [&str; 3] = ["sso", "passkey", "totp"];

/// Store a confirmed authenticator of `factor` for the member.
async fn store_way_in(id: i64, factor: &str) -> laravel::Result<()> {
    match factor {
        "sso" => {
            support::idp::link(id, &format!("subject-{id}")).await?;
        }
        "passkey" => {
            support::passkey::VirtualPasskey::new().add_to(id).await?;
        }
        "totp" => {
            support::totp(id, support::MORPH_CLASS).await?;
        }
        "email-code" => {
            let (row, kind, now) = (
                laravel::str::ulid().to_string().to_lowercase(),
                support::MORPH_CLASS,
                laravel::now(),
            );
            db::query!(
                "INSERT INTO keyring_authenticators
                    (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at,
                        created_at, updated_at)
                VALUES ({row}, {kind}, {id}, 'email-code', 'Email', {now}, {now}, {now})"
            )
            .insert()
            .await?;
        }
        _ => unreachable!("no such way in"),
    }

    Ok(())
}

async fn verified_member(email: &str) -> laravel::Result<bool> {
    Ok(Members
        .find_for_login(email)
        .await?
        .expect("the member")
        .has_verified_email())
}

// Whoever registered the address set that way in up, and would keep it once
// the address's owner signed in by email.
#[laravel::test(app = emailing_members)]
async fn an_unverified_member_with_any_other_way_in_is_never_sent_a_sign_in_code(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();

    for factor in WAYS_IN {
        let email = format!("{factor}@example.test");
        let id = support::user_without_password(&email).await?;
        store_way_in(id, factor).await?;

        Browser::new(&app, factor)
            .post("/login/email-code/send", json!({ "email": email }))
            .await
            .assert_ok()
            .assert_json_path("status", "code-sent");

        assert!(
            crate::email_sign_in::codes_to(&mail, &email, 1)
                .await
                .is_empty(),
            "{factor}"
        );
    }

    Ok(())
}

#[laravel::test(app = emailing_members)]
async fn a_way_in_stored_after_the_code_was_sent_keeps_an_unverified_member_out(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();

    for factor in WAYS_IN {
        let email = format!("{factor}@example.test");
        let id = support::user_without_password(&email).await?;
        let mut browser = Browser::new(&app, factor);
        browser
            .post("/login/email-code/send", json!({ "email": email }))
            .await
            .assert_ok();
        let code = crate::email_sign_in::codes_to(&mail, &email, 1)
            .await
            .pop()
            .expect("a code");
        store_way_in(id, factor).await?;

        browser
            .post("/login/email-code", json!({ "code": code }))
            .await
            .assert_unprocessable()
            .assert_json_path("reason", "invalid_credentials");

        assert!(!browser.signed_in().await, "{factor}");
        assert!(!verified_member(&email).await?, "{factor}");
    }

    Ok(())
}

/// Set to have the sign-in gate store a passkey for whoever it's asked
/// about next, as though whoever registered the address saved one from
/// their own session just after the account passed the check.
static RACING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set to have the sign-in gate verify the address of whoever it's asked
/// about next, as though they followed the verification link meanwhile.
static VERIFYING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set to have the sign-in gate move whoever it's asked about next to
/// another address, as though they confirmed an email change meanwhile.
static MOVING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A gate that lets everyone in, storing a passkey while [`RACING`],
/// verifying the address while [`VERIFYING`], and moving it while
/// [`MOVING`].
struct StoresAPasskey;

impl laravel_keyring::AuthorizesSignIn<Member> for StoresAPasskey {
    async fn allows(&self, member: &Member) -> laravel::Result<bool> {
        if RACING.swap(false, std::sync::atomic::Ordering::SeqCst) {
            store_way_in(member.id, "passkey").await?;
        }
        if VERIFYING.swap(false, std::sync::atomic::Ordering::SeqCst) {
            let (id, now) = (member.id, laravel::now());
            db::query!("UPDATE users SET email_verified_at = {now} WHERE id = {id}")
                .update()
                .await?;
        }
        if MOVING.swap(false, std::sync::atomic::Ordering::SeqCst) {
            let id = member.id;
            let moved = format!("moved-{id}@example.test");
            db::query!("UPDATE users SET email = {moved} WHERE id = {id}")
                .update()
                .await?;
        }

        Ok(true)
    }
}

fn emailing_members_racing() -> Application {
    members_provided(
        |provider| provider.allow_sign_in_when(StoresAPasskey),
        false,
        |keyring| {
            keyring.registration.verified_before_sign_in = false;
            keyring.email_codes =
                Some(laravel_keyring::config::EmailCodes::as_sign_in().with_link());
        },
    )
}

/// The sign-in link's button, which finishes an email sign-in as typing its
/// code would.
const BUTTON: &str = "/login/challenge/email-code/link";

/// Five wrong guesses at a browser's email sign-in end it: `left` more
/// are answered as wrong codes, then it's out of them.
async fn guesses_left(browser: &mut Browser<'_>, left: usize) {
    for _ in 0..left {
        browser
            .post("/login/email-code", json!({ "code": "00000001" }))
            .await
            .assert_unprocessable()
            .assert_json_path("reason", "invalid_credentials");
    }
    browser
        .post("/login/email-code", json!({ "code": "00000001" }))
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "too_many_codes");
}

/// A new browser that asked for a code for `email`, and the code.
async fn asked_for_code<'a>(
    app: &'a Application,
    mail: &laravel::mail::MailFake,
    email: &str,
) -> (Browser<'a>, String) {
    let mut browser = Browser::new(app, email);
    browser
        .post("/login/email-code/send", json!({ "email": email }))
        .await
        .assert_ok();
    let code = crate::email_sign_in::codes_to(mail, email, 1)
        .await
        .pop()
        .expect("a code");

    (browser, code)
}

// Between the check as the code is typed and the verification: the
// verification checks the account again under the lock that storing a way
// in takes. One test, as the gate's flags are the process's.
#[laravel::test(app = emailing_members_racing)]
async fn the_verification_checks_the_account_again_under_its_lock(
    app: Application,
) -> laravel::Result<()> {
    use std::sync::atomic::Ordering::SeqCst;
    let mail = laravel::mail::fake();

    // A passkey stored meanwhile: refused, and left unverified.
    let email = "stored@example.test";
    support::user_without_password(email).await?;
    let (mut browser, code) = asked_for_code(&app, &mail, email).await;
    RACING.store(true, SeqCst);
    browser
        .post("/login/email-code", json!({ "code": code }))
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "invalid_credentials");
    assert!(!RACING.load(SeqCst));
    assert!(!browser.signed_in().await);
    assert!(!verified_member(email).await?);
    // The guess counted, and the sign in carries on as after a wrong code.
    guesses_left(&mut browser, 4).await;

    // Verified meanwhile: signed in as it's stored.
    let email = "verified@example.test";
    support::user_without_password(email).await?;
    let (mut browser, code) = asked_for_code(&app, &mail, email).await;
    VERIFYING.store(true, SeqCst);
    browser
        .post("/login/email-code", json!({ "code": code }))
        .await
        .assert_ok();
    assert!(!VERIFYING.load(SeqCst));
    assert!(browser.signed_in().await);
    assert!(verified_member(email).await?);

    // Moved to another address meanwhile, as a confirmed email change does:
    // the code went to the old one, so it's refused, verified or not, typed
    // or from the link, and counts as a guess, the sign in carrying on as
    // after a wrong code. An email change waiting for confirmation is left
    // alone.
    for (verified, link) in [(false, false), (false, true), (true, false), (true, true)] {
        // Past the IP address's limit on guesses, which every case shares.
        app.travel(std::time::Duration::from_secs(61));
        let email = format!("moving-{verified}-{link}@example.test");
        let id = support::user_without_password(&email).await?;
        if verified {
            let now = laravel::now();
            db::query!("UPDATE users SET email_verified_at = {now} WHERE id = {id}")
                .update()
                .await?;
        }
        let (kind, now) = (support::MORPH_CLASS, laravel::now());
        let expires = now.clone() + std::time::Duration::from_secs(3600);
        let change = format!("01pending{id:0>17}");
        db::query!(
            "INSERT INTO keyring_pending_changes
                (id, authenticatable_type, authenticatable_id, attribute, value, confirm_token,
                    revert_token, expires_at, created_at, updated_at)
            VALUES ({change}, {kind}, {id}, 'email', 'encrypted', 'c', 'r',
                {expires}, {now}, {now})"
        )
        .insert()
        .await?;
        let (mut browser, code) = asked_for_code(&app, &mail, &email).await;
        MOVING.store(true, SeqCst);
        browser
            .post(
                if link { BUTTON } else { "/login/email-code" },
                json!({ "code": code }),
            )
            .await
            .assert_unprocessable()
            .assert_json_path("reason", "invalid_credentials");
        assert!(!MOVING.load(SeqCst));
        assert!(!browser.signed_in().await);
        let user_id = id.to_string();
        let sessions =
            db::query!("SELECT COUNT(*) FROM keyring_sessions WHERE user_id = {user_id}")
                .scalar::<i64>()
                .await?;
        assert_eq!(sessions, Some(0));
        let cancelled = db::query!(
            "SELECT COUNT(*) FROM keyring_pending_changes
            WHERE id = {change} AND cancelled_at IS NOT NULL"
        )
        .scalar::<i64>()
        .await?;
        assert_eq!(cancelled, Some(0), "verified: {verified}, link: {link}");

        guesses_left(&mut browser, 4).await;
    }

    Ok(())
}

#[laravel::test(app = emailing_members)]
async fn verifying_by_email_cancels_an_email_change_whoever_registered_the_address_asked_for(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let id = unverified_without_password().await?;
    let (kind, now) = (support::MORPH_CLASS, laravel::now());
    let expires = now.clone() + std::time::Duration::from_secs(3600);
    db::query!(
        "INSERT INTO keyring_pending_changes
            (id, authenticatable_type, authenticatable_id, attribute, value, confirm_token,
                revert_token, expires_at, created_at, updated_at)
        VALUES ('01pending00000000000000000', {kind}, {id}, 'email', 'encrypted', 'c', 'r',
            {expires}, {now}, {now})"
    )
    .insert()
    .await?;

    sign_in_by_email(&mut Browser::new(&app, "Browser 1"), &mail, 1).await?;

    let cancelled =
        db::query!("SELECT COUNT(*) FROM keyring_pending_changes WHERE cancelled_at IS NOT NULL")
            .scalar::<i64>()
            .await?;
    assert_eq!(cancelled, Some(1));
    assert!(verified().await?);

    Ok(())
}

#[laravel::test(app = emailing_members)]
async fn guesses_at_a_sign_in_whose_account_cant_use_it_any_more_run_out_as_with_no_account(
    app: Application,
) -> laravel::Result<()> {
    let _mail = laravel::mail::fake();
    let id = unverified_without_password().await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post("/login/email-code/send", json!({ "email": EMAIL }))
        .await
        .assert_ok();
    store_way_in(id, "passkey").await?;

    for _ in 0..5 {
        browser
            .post("/login/email-code", json!({ "code": "12345678" }))
            .await
            .assert_unprocessable()
            .assert_json_path("reason", "invalid_credentials");
    }
    browser
        .post("/login/email-code", json!({ "code": "12345678" }))
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "too_many_codes");

    Ok(())
}

// Left from when emailed codes were a step: nothing signs in with it while
// the codes sign in on their own.
#[laravel::test(app = emailing_members)]
async fn an_unverified_member_whose_only_row_is_an_emailed_code_signs_in_by_email(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let id = unverified_without_password().await?;
    store_way_in(id, "email-code").await?;

    let mut browser = Browser::new(&app, "Browser 1");
    sign_in_by_email(&mut browser, &mail, 1).await?;

    assert!(browser.signed_in().await);
    assert!(verified().await?);

    Ok(())
}

static RESET_LANDS: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// A reset action whose write lands only once the test lets it, after
/// Keyring has stopped it at its deadline.
struct ResetsLate;

impl laravel_keyring::ResetsUserPasswords<Member> for ResetsLate {
    async fn reset(&self, member: &Member, _input: laravel_keyring::Input) -> laravel::Result<()> {
        let (member, hash) = (member.clone(), laravel::hash::make(NEW).await?);
        laravel::task::background(async move {
            RESET_LANDS.notified().await;
            Members.update_password(&member, &hash).await
        })?;

        std::future::pending().await
    }
}

const NEW: &str = "saffron kettle orbit meadow";

// A reset stopped early proves the address its link went to only while the
// account still has it: one the account moved to since, unverified, isn't
// told as though the link went there once the late write lands, even where
// the application's own transaction holds the email back until it commits.
#[laravel::test(app = members_resetting_late)]
async fn a_reset_stopped_early_doesnt_prove_an_address_the_account_moved_to_since(
    app: Application,
) -> laravel::Result<()> {
    use laravel_keyring::notifications::{NoticeKind, SecurityNotice};

    let id = user(EMAIL).await?;
    let notifications = laravel::notification::fake();
    crate::accounts::php_reset_link(EMAIL, 0).await?;
    Browser::new(&app, "Browser 1")
        .post("/reset-password", crate::accounts::reset_form(NEW))
        .await
        .assert_server_error();

    db::query!(
        "UPDATE users SET email = 'victim@example.test', email_verified_at = NULL WHERE id = {id}"
    )
    .update()
    .await?;
    let before = db::query!("SELECT password FROM users WHERE id = {id}")
        .scalar::<String>()
        .await?;
    RESET_LANDS.notify_one();
    while db::query!("SELECT password FROM users WHERE id = {id}")
        .scalar::<String>()
        .await?
        == before
    {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // Signing in loads the user, in a transaction of the application's own,
    // whose listeners run once it commits.
    Browser::new(&app, "Browser 2")
        .post(
            "/members/sign-in-as-in-a-transaction",
            json!({ "email": "victim@example.test" }),
        )
        .await
        .assert_ok();

    let said = db::query!("SELECT COUNT(*) FROM keyring_events WHERE type = 'password_reset'")
        .scalar::<i64>()
        .await?;
    assert_eq!(said, Some(1));
    assert!(
        !notifications
            .sent::<SecurityNotice>()
            .iter()
            .any(|sent| sent.notification().kind == NoticeKind::PasswordChanged)
    );
    let verified = db::query!("SELECT email_verified_at IS NOT NULL FROM users WHERE id = {id}")
        .scalar::<bool>()
        .await?;
    assert_eq!(verified, Some(false));

    Ok(())
}

/// An app using `auth_pages` with Laravel for Rust's own `Authenticate`
/// and `RequireVerifiedEmail` middleware.
fn members_with_auth_pages() -> Application {
    use laravel::auth::{Authenticate, RequireVerifiedEmail};

    async fn secret() -> &'static str {
        "secret"
    }

    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(database::refreshed())
        .with_providers(|providers| {
            providers.add(KeyringServiceProvider::<Members>::new().verify_emails());
        })
        .with_config(|config, _| {
            let keyring = config.section_mut::<KeyringConfig>();
            keyring.timebox = std::time::Duration::ZERO;
            keyring.features.email_verification = true;
            keyring.registration.reveal_taken = true;
            keyring.registration.verified_before_sign_in = false;
        })
        .with_services(|app| {
            app.singleton(|_| async { Ok(Members) });
        })
        .with_auth(|auth, config| {
            auth.session::<Members>();
            laravel_keyring::http::auth_pages::<Member>(auth, config.section::<KeyringConfig>());
        })
        .with_migrations(support::migrations())
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .middleware(Authenticate)
                    .middleware(RequireVerifiedEmail)
                    .group(|route| {
                        route.get("/members/secret", secret);
                    });
            });
        })
        .refresh_database()
        .create()
}

#[laravel::test(app = members_with_auth_pages)]
async fn auth_pages_wires_login_and_verification_notice_for_laravels_middleware(
    app: Application,
) -> laravel::Result<()> {
    // Guest goes to Keyring's /login, or gets 401 for JSON.
    app.get("/members/secret")
        .await
        .assert_redirect_to("/login");
    app.get("/members/secret")
        .header("accept", "application/json")
        .await
        .assert_status(401);

    // Unverified user goes to Keyring's /email/verify, or gets 403 for JSON.
    let id = user(EMAIL).await?;
    let unverified = Members.find(&id).await?.expect("the member");
    app.get("/members/secret")
        .acting_as(&unverified)
        .await
        .assert_redirect_to("/email/verify");
    app.get("/members/secret")
        .acting_as(&unverified)
        .header("accept", "application/json")
        .await
        .assert_status(403);

    // Verified user reaches the route.
    Members.mark_email_as_verified(&unverified).await?;
    let verified = Members.find(&id).await?.expect("the verified member");
    app.get("/members/secret")
        .acting_as(&verified)
        .await
        .assert_ok()
        .assert_see("secret");

    Ok(())
}

/// Registration that makes the member.
struct NewMembers;

impl laravel_keyring::CreatesNewUsers<Member> for NewMembers {
    async fn validate(
        &self,
        input: laravel_keyring::Input,
    ) -> laravel::Result<laravel_keyring::Input> {
        Ok(input)
    }

    async fn create(&self, input: laravel_keyring::Input) -> laravel::Result<Member> {
        let email = input["email"].as_str().unwrap_or_default().to_owned();
        let hash = laravel::hash::make(input["password"].as_str().unwrap_or_default()).await?;
        let hash = hash.as_str();

        db::query!("INSERT INTO users (email, password) VALUES ({email}, {hash})")
            .insert()
            .await?;

        Ok(Members
            .find_for_login(&email)
            .await?
            .expect("the member just made"))
    }
}

async fn failing_registered(
    _: laravel::event::Event<laravel::auth::events::Registered<Member>>,
) -> laravel::Result<()> {
    Err(laravel::Error::msg("the application's listener is down"))
}

/// Members who register, in an application whose own listener on Laravel's
/// `Registered` fails.
fn registering_with_a_failing_listener(reveal_taken: bool) -> Application {
    members_builder(
        |provider| provider.create_users_using(NewMembers),
        false,
        move |keyring| {
            keyring.features.registration = true;
            keyring.registration.reveal_taken = reveal_taken;
            keyring.registration.verified_before_sign_in = false;
        },
    )
    .with_events(|events, _| {
        events.listen(failing_registered);
    })
    .create()
}

fn revealing_with_a_failing_listener() -> Application {
    registering_with_a_failing_listener(true)
}

fn hiding_with_a_failing_listener() -> Application {
    registering_with_a_failing_listener(false)
}

#[laravel::test(app = revealing_with_a_failing_listener)]
async fn a_failing_registered_listener_still_registers_mails_the_link_and_signs_the_user_in(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post(
            "/register",
            json!({ "email": EMAIL, "password": PASSWORD, "password_confirmation": PASSWORD }),
        )
        .await
        .assert_ok();

    // `Registered` is announced first, and its listener's failure is
    // reported: the verification link is still mailed, and the member
    // signed in.
    let emails = emails(&mail).await;
    assert_eq!(emails.len(), 1);
    assert!(emails[0].has_to(EMAIL));
    assert!(
        emails[0]
            .text()
            .is_some_and(|text| text.contains("/email/verify/"))
    );
    assert!(browser.signed_in().await);

    Ok(())
}

// Where registration hides who has an account, both happen in the
// background, after the answer.
#[laravel::test(app = hiding_with_a_failing_listener)]
async fn a_failing_registered_listener_in_the_background_still_mails_the_link(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();

    Browser::new(&app, "Browser 1")
        .post(
            "/register",
            json!({ "email": EMAIL, "password": PASSWORD, "password_confirmation": PASSWORD }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "registration-received");

    let emails = emails(&mail).await;
    assert_eq!(emails.len(), 1);
    assert!(emails[0].has_to(EMAIL));
    assert!(
        emails[0]
            .text()
            .is_some_and(|text| text.contains("/email/verify/"))
    );
    assert!(Members.find_for_login(EMAIL).await?.is_some());

    Ok(())
}
