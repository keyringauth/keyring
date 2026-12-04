//! `PasswordRules` in an application: the length a user's second factor
//! allows, their own words, and the breach check against Laravel for Rust's HTTP
//! fake.

use crate::support;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel::validation::InvalidInput;
use laravel_keyring::{Input, PasswordRules};
use sha1::Digest;

use self::support::{MORPH_CLASS, Users, totp, user};

const EMAIL: &str = "taylor@megacorp.example";
const PASSWORD: &str = "a long passphrase for me";

fn app() -> Application {
    support::app()
}

fn checking(refuse_unchecked: bool) -> Application {
    support::configure(move |config| {
        config.passwords.uncompromised = Some(true);
        config.passwords.refuse_unchecked = refuse_unchecked;
    })
    .create()
}

fn lenient() -> Application {
    checking(false)
}

fn strict() -> Application {
    checking(true)
}

fn form(password: &str) -> Input {
    let mut input = Input::new();
    input.insert("password".into(), json!(password));
    input.insert("password_confirmation".into(), json!(password));
    input
}

/// The messages on `password`, or none when it passed.
async fn errors(rules: &PasswordRules, password: &str) -> Vec<String> {
    match rules.check(&form(password)).await {
        Ok(passed) => {
            assert_eq!(passed, password);

            Vec::new()
        }
        Err(error) => error
            .downcast_ref::<InvalidInput>()
            .expect("a refused password is invalid input")
            .errors()["password"]
            .clone(),
    }
}

/// The range Have I Been Pwned gives for the password: other hashes, and
/// padding that counts zero, with the password's own suffix seen `count`
/// times when there's one.
fn range(password: &str, count: Option<u32>) -> String {
    let hash = hex::encode_upper(sha1::Sha1::digest(password.as_bytes()));
    let mut lines = vec![
        "0018A45C4D1DEF81644B54AB7F969B88D65:21".to_owned(),
        "011053FD0102E94D6AE2F8B83D76FAF94F6:0".to_owned(),
    ];

    if let Some(count) = count {
        lines.push(format!("{}:{count}", &hash[5..]));
    }

    lines.join("\r\n")
}

#[laravel::test(app = app)]
async fn a_user_with_a_second_factor_may_have_a_shorter_password(
    _app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let taylor = Users.find(&id).await?.expect("the user");

    let alone = PasswordRules::for_user(&taylor).await?;
    assert_eq!(alone.min_length(), 15);
    assert_eq!(
        errors(&alone, "qz7vbn3k9x").await,
        ["The password field must be at least 15 characters."]
    );

    totp(id, MORPH_CLASS).await?;

    let with_a_factor = PasswordRules::for_user(&taylor).await?;
    assert_eq!(with_a_factor.min_length(), 8);
    assert!(errors(&with_a_factor, "qz7vbn3k9x").await.is_empty());

    // Registration has no user, and so no second factor.
    assert_eq!(PasswordRules::new().min_length(), 15);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_users_address_and_its_organisation_count_as_their_words(
    _app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let taylor = Users.find(&id).await?.expect("the user");
    let rules = PasswordRules::for_user(&taylor).await?;

    assert_eq!(
        errors(&rules, "megacorp-taylor-2026").await,
        [
            "Your password can't be made up of your name, your email address or the name of this site. Add some words of your own."
        ]
    );
    assert!(
        errors(&rules, "taylor rides a blue bicycle")
            .await
            .is_empty()
    );

    Ok(())
}

#[laravel::test(app = lenient)]
async fn a_breached_password_is_refused_and_an_unchecked_one_passes(
    _app: Application,
) -> laravel::Result<()> {
    let rules = PasswordRules::new();

    let http = client::fake().with("api.pwnedpasswords.com/range/*", range(PASSWORD, Some(3)));
    assert_eq!(
        errors(&rules, PASSWORD).await,
        ["The given password has appeared in a data leak. Please choose a different password."]
    );
    http.assert_sent(|request| request.header("add-padding") == Some("true"));
    drop(http);

    let _clean = client::fake().with("api.pwnedpasswords.com/range/*", range(PASSWORD, Some(0)));
    assert!(errors(&rules, PASSWORD).await.is_empty());

    Ok(())
}

#[laravel::test(app = lenient)]
async fn laravels_check_lets_a_password_through_when_the_service_is_down(
    _app: Application,
) -> laravel::Result<()> {
    let _down = client::fake().with("api.pwnedpasswords.com/range/*", 503);

    assert!(errors(&PasswordRules::new(), PASSWORD).await.is_empty());

    Ok(())
}

#[laravel::test(app = strict)]
async fn refusing_unchecked_passwords_refuses_one_with_no_answer(
    _app: Application,
) -> laravel::Result<()> {
    let rules = PasswordRules::new();
    let unchecked = [
        "We couldn't check that password against known data breaches just now. Please try again in a moment.",
    ];

    let down = client::fake().with("api.pwnedpasswords.com/range/*", 503);
    assert_eq!(errors(&rules, PASSWORD).await, unchecked);
    drop(down);

    let wifi = client::fake().with(
        "api.pwnedpasswords.com/range/*",
        "<html>Sign in to the wifi</html>",
    );
    assert_eq!(errors(&rules, PASSWORD).await, unchecked);
    drop(wifi);

    let breached = client::fake().with("api.pwnedpasswords.com/range/*", range(PASSWORD, Some(1)));
    assert_eq!(
        errors(&rules, PASSWORD).await,
        ["The given password has appeared in a data leak. Please choose a different password."]
    );
    drop(breached);

    let _clean = client::fake().with("api.pwnedpasswords.com/range/*", range(PASSWORD, None));
    assert!(errors(&rules, PASSWORD).await.is_empty());

    Ok(())
}

#[laravel::test(app = strict)]
async fn a_password_too_short_to_take_is_never_sent(_app: Application) -> laravel::Result<()> {
    let http = client::fake().with("api.pwnedpasswords.com/range/*", 503);

    assert_eq!(
        errors(&PasswordRules::new(), "short").await,
        ["The password field must be at least 15 characters."]
    );
    http.assert_nothing_sent();

    Ok(())
}
