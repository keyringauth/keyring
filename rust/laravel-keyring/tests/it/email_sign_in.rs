//! Signing in with an emailed code, as the PHP package's
//! `EmailCode::asSignIn()`: asked for by address, the same answer whether
//! or not the address has an account, then typed, or its link pressed, in
//! the browser that asked.

use crate::support;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel::mail::{MailFake, Message};
use laravel::testing::prelude::*;
use laravel_keyring::Requirement;
use laravel_keyring::config::EmailCodes;
use serde_json::Value;

use self::support::{Browser, MORPH_CLASS, PASSWORD, user};

const EMAIL: &str = "taylor@example.test";
const NOBODY: &str = "nobody@example.test";
const BUTTON: &str = "/login/challenge/email-code/link";

fn signing_in() -> Application {
    let app = support::configure(|keyring| {
        keyring.email_codes = Some(EmailCodes::as_sign_in().with_link());
    })
    .create();
    app.freeze_second();
    app
}

/// The codes emailed to the address, oldest first, waiting a little for
/// them: they go out after the answer.
pub(crate) async fn codes_to(mail: &MailFake, address: &str, count: usize) -> Vec<String> {
    let mut codes = Vec::new();

    for _ in 0..100 {
        codes = mail
            .sent::<Message>()
            .iter()
            .filter(|sent| sent.subject() == "Your verification code")
            .filter(|sent| {
                sent.to()
                    .iter()
                    .any(|to| to.email().eq_ignore_ascii_case(address))
            })
            .filter_map(|sent| {
                let text = sent.text()?;
                Some(
                    text["Your verification code is ".len()..]
                        .chars()
                        .take_while(char::is_ascii_digit)
                        .collect(),
                )
            })
            .collect();
        if codes.len() >= count {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    codes
}

async fn ask(browser: &mut Browser<'_>, address: &str) {
    browser
        .post("/login/email-code/send", json!({ "email": address }))
        .await
        .assert_ok()
        .assert_json_path("status", "code-sent");
}

/// The security log's entry types, oldest first.
async fn logged() -> laravel::Result<Vec<String>> {
    db::query!("SELECT type FROM keyring_events ORDER BY id")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<String>("type"))
        .collect()
}

#[laravel::test(app = support::app)]
async fn the_routes_are_only_there_while_codes_sign_in(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post("/login/email-code/send", json!({ "email": EMAIL }))
        .await
        .assert_not_found();
    browser
        .post("/login/email-code", json!({ "code": "12345678" }))
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = signing_in)]
async fn a_code_sent_to_the_address_signs_in(app: Application) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    ask(&mut browser, EMAIL).await;
    let code = codes_to(&mail, EMAIL, 1).await.pop().expect("a code");

    browser
        .post("/login/email-code", json!({ "code": code }))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(browser.signed_in().await);
    assert!(logged().await?.contains(&"signed_in".to_owned()));

    Ok(())
}

#[laravel::test(app = signing_in)]
async fn an_address_with_no_account_is_answered_the_same_and_sent_nothing(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = Browser::new(&app, "Browser 1");

    ask(&mut browser, NOBODY).await;

    assert!(codes_to(&mail, NOBODY, 1).await.is_empty());
    let page = browser.get("/login").await.json();
    assert_eq!(page["props"]["emailSignIn"]["sent"], true);
    assert!(page["props"]["emailSignIn"]["expiresAt"].is_string());

    Ok(())
}

#[laravel::test(app = signing_in)]
async fn a_wrong_code_is_refused_as_a_wrong_password_is(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    ask(&mut browser, EMAIL).await;

    browser
        .post("/login/email-code", json!({ "code": "00000000" }))
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "invalid_credentials")
        .assert_json_path(
            "errors.code.0",
            "These credentials do not match our records.",
        );

    Ok(())
}

#[laravel::test(app = signing_in)]
async fn guesses_for_an_address_with_no_account_run_out_as_any_do(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");
    ask(&mut browser, NOBODY).await;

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
        .assert_json_path("reason", "too_many_codes")
        .assert_json_path("page", "login");
    browser
        .post("/login/email-code", json!({ "code": "12345678" }))
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "expired");

    Ok(())
}

#[laravel::test(app = signing_in)]
async fn asking_again_after_the_last_wrong_guess_starts_a_sign_in_whose_code_works(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    ask(&mut browser, EMAIL).await;
    let first = codes_to(&mail, EMAIL, 1).await.pop().expect("a code");
    let wrong = if first == "00000000" {
        "11111111"
    } else {
        "00000000"
    };

    for _ in 0..5 {
        browser
            .post("/login/email-code", json!({ "code": wrong }))
            .await
            .assert_json_path("reason", "invalid_credentials");
    }

    // Within the same minute, under the default limits: only the client
    // IP's limit and the caps on guesses count an emailed code.
    ask(&mut browser, EMAIL).await;
    let code = codes_to(&mail, EMAIL, 2)
        .await
        .pop()
        .expect("a second code");

    browser
        .post("/login/email-code", json!({ "code": code }))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(!logged().await?.contains(&"account_locked".to_owned()));

    Ok(())
}

#[laravel::test(app = signing_in)]
async fn asking_again_after_the_last_wrong_guess_starts_over_for_nobody_too(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");
    ask(&mut browser, NOBODY).await;

    for _ in 0..5 {
        browser
            .post("/login/email-code", json!({ "code": "12345678" }))
            .await
            .assert_json_path("reason", "invalid_credentials");
    }

    ask(&mut browser, NOBODY).await;
    browser
        .post("/login/email-code", json!({ "code": "12345678" }))
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "invalid_credentials");

    Ok(())
}

#[laravel::test(app = signing_in)]
async fn an_address_is_sent_three_codes_in_ten_minutes(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    for _ in 0..3 {
        ask(&mut browser, NOBODY).await;
    }

    browser
        .post("/login/email-code/send", json!({ "email": NOBODY }))
        .await
        .assert_status(429)
        .assert_json_path("reason", "throttled");
    assert!(browser.last().json()["errors"]["email"][0].is_string());

    Ok(())
}

#[laravel::test(app = signing_in)]
async fn the_link_signs_in_from_the_browser_that_asked(app: Application) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    ask(&mut browser, EMAIL).await;
    codes_to(&mail, EMAIL, 1).await;
    let text = mail
        .sent::<Message>()
        .last()
        .and_then(|sent| sent.text().map(str::to_owned))
        .unwrap_or_default();
    let link = text
        .lines()
        .find_map(|line| line.strip_prefix("Sign in: "))
        .expect("the email has the link");
    let path = &link[link.find(BUTTON).expect("the link is to the page")..];

    let page = browser.get(path).await.json();
    assert_eq!(page["props"]["sameBrowser"], true);
    let code = page["props"]["code"].clone();

    browser
        .post(BUTTON, json!({ "code": code }))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    Ok(())
}

#[laravel::test(app = signing_in)]
async fn every_user_has_it_and_none_can_add_it(app: Application) -> laravel::Result<()> {
    let id = support::user_without_password(EMAIL).await?;
    let mail = laravel::mail::fake();
    let mut browser = Browser::new(&app, "Browser 1");
    ask(&mut browser, EMAIL).await;
    let code = codes_to(&mail, EMAIL, 1).await.pop().expect("a code");
    browser
        .post("/login/email-code", json!({ "code": code }))
        .await
        .assert_ok();

    browser
        .post("/user/authenticators/email-code", json!({}))
        .await
        .assert_not_found();

    let taylor = <support::Users as laravel::auth::UserProvider>::find(&support::Users, &id)
        .await?
        .expect("the user");
    let methods = laravel_keyring::sign_in_methods(&taylor).await?;
    assert!(methods.authenticators.is_empty());
    assert!(!methods.enrollable.contains(&"email-code".to_owned()));
    assert!(!methods.has_second_factor);

    Ok(())
}

#[laravel::test(app = signing_in)]
async fn stored_emailed_codes_are_ignored(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let (row, now) = (
        laravel::str::ulid().to_string().to_lowercase(),
        laravel::now(),
    );
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at, created_at,
                updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'email-code', 'Email', {now}, {now}, {now})"
    )
    .insert()
    .await?;

    // The password alone signs in: the stored row isn't a step after it.
    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = signing_in)]
async fn starting_a_password_sign_in_forgets_the_email_one(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    ask(&mut browser, NOBODY).await;

    browser
        .sign_in(EMAIL, "not it")
        .await
        .assert_unprocessable();

    let props: Value = browser.get("/login").await.json()["props"].clone();
    assert_eq!(props["emailSignIn"]["sent"], false);

    Ok(())
}

/// Codes that run out before their sign in does.
fn short_codes() -> Application {
    let app = support::configure(|keyring| {
        keyring.email_codes = Some(EmailCodes {
            expire_after: std::time::Duration::from_secs(5 * 60),
            ..EmailCodes::as_sign_in()
        });
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = short_codes)]
async fn a_guess_with_no_code_on_record_still_counts(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    ask(&mut browser, EMAIL).await;
    app.travel(std::time::Duration::from_secs(6 * 60));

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

/// A browser that signed in to taylor@example.test with its password, then
/// signed out: one the account knows.
async fn known_browser(app: &Application) -> Browser<'_> {
    let mut browser = Browser::new(app, "Owner");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();
    browser
}

/// Codes signing in, without the asks a minute an IP address gets, which
/// would refuse the stranger's and the owner's alike.
fn signing_in_from_one_address() -> Application {
    let app = support::configure(|keyring| {
        keyring.email_codes = Some(EmailCodes::as_sign_in());
        keyring.limits.guest_forms = None;
    })
    .create();
    app.freeze_second();
    app
}

// The known browsers' codes count under a key no typed address can spell:
// with `|known` on the end of everyone else's, an address typed as
// `taylor@example.test|known` shared it.
#[laravel::test(app = signing_in_from_one_address)]
async fn a_stranger_cant_use_up_the_known_browsers_codes_whatever_address_they_type(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    user(EMAIL).await?;
    let mut owner = known_browser(&app).await;

    for typed in ["taylor@example.test|known", EMAIL] {
        let mut stranger = Browser::new(&app, typed);
        for _ in 0..3 {
            ask(&mut stranger, typed).await;
        }
        stranger
            .post("/login/email-code/send", json!({ "email": typed }))
            .await
            .assert_status(429);

        ask(&mut owner, EMAIL).await;
    }

    assert_eq!(codes_to(&mail, EMAIL, 5).await.len(), 5);

    Ok(())
}

/// Two codes an address may be sent in ten minutes, so ten guesses at it.
fn two_codes() -> Application {
    let app = support::configure(|keyring| {
        keyring.email_codes = Some(EmailCodes::as_sign_in());
        keyring.limits.codes = 2;
    })
    .create();
    app.freeze_second();
    app
}

/// Ten guesses at the address, all its two codes could take, across two
/// sign ins, and a third sign in asked for once the codes' window is over
/// but the guesses' isn't: the browser that asked it, which has made no
/// guess yet.
async fn out_of_guesses<'a>(app: &'a Application, address: &str) -> Browser<'a> {
    let wrong = json!({ "code": "12345678" });
    let mut first = Browser::new(app, "Browser 1");
    ask(&mut first, address).await;
    // The guesses' window starts a while after the codes' did.
    app.travel(std::time::Duration::from_secs(6 * 60));
    for _ in 0..5 {
        first
            .post("/login/email-code", wrong.clone())
            .await
            .assert_json_path("reason", "invalid_credentials");
    }
    first
        .post("/login/email-code", wrong.clone())
        .await
        .assert_json_path("reason", "too_many_codes");

    let mut second = Browser::new(app, "Browser 2");
    ask(&mut second, address).await;
    for _ in 0..5 {
        second
            .post("/login/email-code", wrong.clone())
            .await
            .assert_json_path("reason", "invalid_credentials");
    }

    app.travel(std::time::Duration::from_secs(5 * 60));
    let mut third = Browser::new(app, "Browser 3");
    ask(&mut third, address).await;

    third
}

#[laravel::test(app = two_codes)]
async fn the_guesses_at_an_address_are_capped_across_sign_ins(
    app: Application,
) -> laravel::Result<()> {
    let mut third = out_of_guesses(&app, NOBODY).await;

    // Its own sign in has had no guess, but the address has had ten.
    third
        .post("/login/email-code", json!({ "code": "12345678" }))
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "too_many_codes");
    // And that sign in is over.
    third
        .post("/login/email-code", json!({ "code": "12345678" }))
        .await
        .assert_json_path("reason", "expired");

    Ok(())
}

#[laravel::test(app = two_codes)]
async fn a_stranger_cant_use_up_the_known_browsers_guesses_with_an_address_typed_to_look_like_theirs(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut owner = known_browser(&app).await;
    out_of_guesses(&app, "taylor@example.test|known").await;

    ask(&mut owner, EMAIL).await;
    owner
        .post("/login/email-code", json!({ "code": "12345678" }))
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "invalid_credentials");

    Ok(())
}

const TIMEBOX: std::time::Duration = std::time::Duration::from_millis(150);

/// Two codes in ten minutes, with refusals waiting out a timebox.
fn two_codes_in_a_timebox() -> Application {
    let app = support::configure(|keyring| {
        keyring.email_codes = Some(EmailCodes::as_sign_in());
        keyring.limits.codes = 2;
        keyring.timebox = TIMEBOX;
    })
    .create();
    app.freeze_second();
    app
}

// Counting the guess at the address's account means finding it, which
// takes longer when there is one, so running out takes the timebox like a
// wrong code does.
#[laravel::test(app = two_codes_in_a_timebox)]
async fn running_out_of_guesses_at_an_address_takes_the_timebox_with_an_account_or_without(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;

    for address in [EMAIL, NOBODY] {
        let mut third = out_of_guesses(&app, address).await;

        let started = std::time::Instant::now();
        third
            .post("/login/email-code", json!({ "code": "12345678" }))
            .await
            .assert_unprocessable()
            .assert_json_path("reason", "too_many_codes");
        assert!(started.elapsed() >= TIMEBOX, "{address}");
    }

    Ok(())
}

// Per IP address, so the `429` is the same whether the address has an
// account or not, and it comes before anything is looked up or sent.
#[laravel::test(app = signing_in)]
async fn asking_for_codes_is_limited_per_ip_address_with_an_account_or_without(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let addresses: Vec<String> = (0..8).map(|n| format!("{n}@example.test")).collect();
    for address in addresses.iter().step_by(2) {
        user(address).await?;
    }

    // Six a minute from one IP address (`limits.guest_forms`), whichever
    // addresses they're for.
    for address in &addresses[..6] {
        ask(&mut Browser::new(&app, address), address).await;
    }
    for address in &addresses[6..] {
        Browser::new(&app, address)
            .post("/login/email-code/send", json!({ "email": address }))
            .await
            .assert_status(429);
    }

    assert_eq!(codes_to(&mail, &addresses[4], 1).await.len(), 1);
    assert!(codes_to(&mail, &addresses[6], 1).await.is_empty());

    Ok(())
}

/// Two factors for whoever has them (`factors(2).if_enrolled()`).
fn two_factors_if_enrolled() -> Application {
    let app = support::configure_with(
        |keyring| {
            keyring.email_codes = Some(EmailCodes::as_sign_in());
        },
        |provider| provider.policy(|_, _| Requirement::factors(2).if_enrolled()),
    )
    .create();
    app.freeze_second();
    app
}

// The code stands in for a password, never for the authenticator app the
// user has instead of one.
#[laravel::test(app = two_factors_if_enrolled)]
async fn an_email_sign_in_doesnt_stand_in_for_an_authenticator_app(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let id = support::user_without_password(EMAIL).await?;
    support::totp(id, MORPH_CLASS).await?;
    // Established.
    app.travel(std::time::Duration::from_secs(30 * 24 * 60 * 60));
    let mut browser = Browser::new(&app, "Browser 1");

    ask(&mut browser, EMAIL).await;
    let code = codes_to(&mail, EMAIL, 1).await.pop().expect("a code");
    browser
        .post("/login/email-code", json!({ "code": code }))
        .await
        .assert_status(202)
        .assert_json_path("status", "challenge");
    assert!(!browser.signed_in().await);

    browser
        .get("/login/challenge")
        .await
        .assert_json_path("props.factor", "totp");
    browser
        .post("/login/challenge/totp", json!({ "code": support::code(0) }))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(browser.signed_in().await);

    Ok(())
}

/// Whether any session was registered for the user.
async fn sessions_of(id: i64) -> laravel::Result<i64> {
    let id = id.to_string();

    Ok(
        db::query!("SELECT COUNT(*) FROM keyring_sessions WHERE user_id = {id}")
            .scalar::<i64>()
            .await?
            .unwrap_or_default(),
    )
}

// The account's address changed after the code was sent, as a confirmed
// email change does: the code went to the old one, so it signs nobody in,
// typed or from the link.
#[laravel::test(app = signing_in)]
async fn a_code_for_an_address_the_account_moved_from_is_refused(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let id = user(EMAIL).await?;
    let mut typed = Browser::new(&app, "Browser 1");
    let mut pressed = Browser::new(&app, "Browser 2");
    ask(&mut typed, EMAIL).await;
    ask(&mut pressed, EMAIL).await;
    let codes = codes_to(&mail, EMAIL, 2).await;
    let (first, second) = (codes[0].clone(), codes[1].clone());

    db::query!("UPDATE users SET email = 'theirs@example.test' WHERE id = {id}")
        .update()
        .await?;

    typed
        .post("/login/email-code", json!({ "code": first }))
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "invalid_credentials");
    pressed
        .post(BUTTON, json!({ "code": second }))
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "invalid_credentials");

    assert!(!typed.signed_in().await);
    assert!(!pressed.signed_in().await);
    assert_eq!(sessions_of(id).await?, 0);

    Ok(())
}

/// Signing in by email with the provider `P`, which neither verifies
/// addresses nor changes them, so Keyring can't read a user's address
/// itself.
fn signing_in_with<P>(provider: fn() -> P) -> Application
where
    P: laravel::auth::UserProvider<User = support::User> + Send + Sync + 'static,
{
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(support::database::refreshed())
        .with_providers(|providers| {
            providers.add(laravel_keyring::KeyringServiceProvider::<P>::new());
        })
        .with_config(|config, _| {
            let keyring = config.section_mut::<laravel_keyring::KeyringConfig>();
            keyring.timebox = std::time::Duration::ZERO;
            keyring.email_codes = Some(EmailCodes::as_sign_in().with_link());
        })
        .with_services(move |app| {
            app.singleton(move |_| async move { Ok(provider()) });
        })
        .with_auth(|auth, _| {
            auth.session::<P>();
        })
        .with_migrations(support::migrations())
        .refresh_database()
        .create();
    app.freeze_second();
    app
}

fn signing_in_without_addresses() -> Application {
    signing_in_with(|| support::Users)
}

/// Users found by a handle of their own rather than by the address their
/// mail goes to.
struct Handles;

impl laravel::auth::UserProvider for Handles {
    type User = support::User;

    async fn find(&self, id: &i64) -> laravel::Result<Option<support::User>> {
        support::Users.find(id).await
    }

    async fn find_for_login(&self, handle: &str) -> laravel::Result<Option<support::User>> {
        db::query!("SELECT id, email, password, remember_token FROM users WHERE handle = {handle}")
            .select_one_as()
            .await
    }

    async fn update_password(
        &self,
        user: &support::User,
        password: &laravel::hash::PasswordHash,
    ) -> laravel::Result<()> {
        support::Users.update_password(user, password).await
    }

    async fn update_remember_token(
        &self,
        user: &support::User,
        token: &str,
    ) -> laravel::Result<()> {
        support::Users.update_remember_token(user, token).await
    }
}

fn signing_in_by_handle() -> Application {
    signing_in_with(|| Handles)
}

// The application changes the address itself, where Keyring can't read
// it: the code went to the old address, which no longer finds the
// account, so it signs nobody in.
#[laravel::test(app = signing_in_without_addresses)]
async fn a_code_is_refused_once_its_address_no_longer_finds_the_account(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let id = user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    ask(&mut browser, EMAIL).await;
    let code = codes_to(&mail, EMAIL, 1).await.pop().expect("a code");

    db::query!("UPDATE users SET email = 'theirs@example.test' WHERE id = {id}")
        .update()
        .await?;

    browser
        .post("/login/email-code", json!({ "code": code }))
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "invalid_credentials");
    assert!(!browser.signed_in().await);
    assert_eq!(sessions_of(id).await?, 0);

    Ok(())
}

// The handle typed still finds the account after its mail address changes,
// so it's the address the code was mailed to that refuses it.
#[laravel::test(app = signing_in_by_handle)]
async fn a_code_is_refused_once_the_mail_goes_elsewhere_whatever_finds_the_account(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let id = user(EMAIL).await?;
    db::query!("UPDATE users SET handle = 'taylor' WHERE id = {id}")
        .update()
        .await?;
    let mut browser = Browser::new(&app, "Browser 1");
    ask(&mut browser, "taylor").await;
    let code = codes_to(&mail, EMAIL, 1).await.pop().expect("a code");

    db::query!("UPDATE users SET email = 'theirs@example.test' WHERE id = {id}")
        .update()
        .await?;

    browser
        .post("/login/email-code", json!({ "code": code }))
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "invalid_credentials");
    assert!(!browser.signed_in().await);
    assert_eq!(sessions_of(id).await?, 0);

    Ok(())
}

#[laravel::test(app = signing_in)]
async fn clear_account_clears_email_code_failure_counts_when_codes_sign_in(
    _app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let now = laravel::now();
    db::query!(
        "INSERT INTO keyring_failure_counts
            (id, authenticatable_type, authenticatable_id, factor, authenticator, failures, known_failures, locked_at, created_at, updated_at)
        VALUES ('ec', {MORPH_CLASS}, {id}, 'email-code', 'email-code', 10, 0, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    let account = support::Users.find(&id).await?.expect("the user");
    laravel_keyring::clear_account(&account).await?;

    let remaining = db::query!(
        "SELECT COUNT(*) FROM keyring_failure_counts
        WHERE authenticatable_type = {MORPH_CLASS} AND authenticatable_id = {id} AND factor = 'email-code'"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);
    assert_eq!(remaining, 0);

    Ok(())
}
