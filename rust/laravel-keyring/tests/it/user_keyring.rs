//! `UserKeyring`, the PHP package's `$user->keyring`: what the user's
//! sign-in methods are, and what they could prove.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel_keyring::config::EmailCodes;
use laravel_keyring::{Category, Requirement, UserKeyring, Verification};

use self::support::{MORPH_CLASS, Users, recovery_codes, totp, user};

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

async fn keyring_of(id: i64) -> laravel::Result<UserKeyring> {
    let user = Users.find(&id).await?.expect("the user");

    UserKeyring::of(&user).await
}

#[laravel::test(app = app)]
async fn a_password_alone_signs_in_and_proves_one_factor(_app: Application) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let keyring = keyring_of(id).await?;

    let all = keyring.all();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].factor, "password");
    assert_eq!(all[0].id, None);

    assert!(keyring.can_sign_in());
    assert!(keyring.has(Category::Knowledge));
    assert!(!keyring.has(Category::Possession));
    assert!(!keyring.has_second_factor());
    assert!(keyring.can_meet(&Requirement::aal1()));
    assert!(!keyring.can_meet(&Requirement::aal2()));
    // The password is virtual, and nothing a challenge asks for.
    assert_eq!(keyring.default_authenticator(), None);
    assert!(keyring.unregistered().is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn an_authenticator_app_is_a_second_factor_once_it_is_established(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    recovery_codes(id).await?;

    let keyring = keyring_of(id).await?;

    // The default first, then by the factor's priority.
    let factors: Vec<String> = keyring.all().into_iter().map(|one| one.factor).collect();
    assert_eq!(factors, ["totp", "password", "recovery"]);
    assert_eq!(keyring.of_factor("totp").len(), 1);
    assert_eq!(
        keyring.find(&app_id).map(|found| found.name),
        Some("Authenticator app".to_owned())
    );
    assert_eq!(
        keyring
            .default_authenticator()
            .map(|default| default.factor),
        Some("totp".to_owned())
    );

    assert!(keyring.has(Category::Possession));
    assert!(keyring.has_second_factor());
    assert!(keyring.has_factor_to_recover());
    assert!(keyring.has_recovery_codes());
    assert!(!keyring.should_replace_recovery_codes());
    assert!(keyring.can_meet(&Requirement::aal2()));
    assert!(keyring.can_confirm(&Requirement::aal2(), &[]));
    assert_eq!(keyring.freshly_provable().all().len(), 3);

    // Just added, it isn't established, so what the account can count on
    // is the password alone.
    assert!(!keyring.is_established(&app_id));
    assert!(keyring.is_established("password"));
    assert!(!keyring.established().has_second_factor());
    assert!(!keyring.without_fallbacks().has_recovery_codes());

    app.travel(Duration::from_secs(8 * 24 * 60 * 60));
    let keyring = keyring_of(id).await?;
    assert!(keyring.is_established(&app_id));
    assert!(keyring.established().has_second_factor());

    Ok(())
}

#[laravel::test(app = app)]
async fn a_factor_the_application_doesnt_have_is_unregistered(
    _app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let now = laravel::now();

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at, created_at,
                updated_at)
        VALUES ('a', {MORPH_CLASS}, {id}, 'carrier-pigeon', 'Pigeon', {now}, {now}, {now})"
    )
    .insert()
    .await?;

    assert_eq!(keyring_of(id).await?.unregistered(), ["carrier-pigeon"]);

    Ok(())
}

/// Emailed codes that sign in on their own (`EmailCodes::as_sign_in()`).
fn signing_in_by_email() -> Application {
    let app = support::configure(|keyring| {
        keyring.email_codes = Some(EmailCodes::as_sign_in());
    })
    .create();
    app.freeze_second();
    app
}

/// A verification of `factor`, in `category`, proved at 1000.
fn proved(factor: &str, category: &'static str) -> Verification {
    Verification {
        factor: factor.to_owned(),
        authenticator: None,
        user_verified: false,
        at: 1_000,
        categories: vec![category],
        authenticated_at: None,
        provider_amr: Vec::new(),
        provider_acr: None,
        phishing_resistant: false,
        device_bound: false,
        attested: false,
        signs_in: factor == "email-code",
    }
}

// The emailed code that signs in stands in for the one factor a user with a
// password alone has: never a step on top of it, whether the policy asks
// two steps or three.
#[laravel::test(app = signing_in_by_email)]
async fn an_email_sign_in_is_one_way_in_beside_a_password_for_any_number_of_steps(
    _app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let keyring = keyring_of(id).await?;
    let password = proved("password", "knowledge");
    let code = proved("email-code", "address");

    for steps in [2, 3] {
        let reachable = keyring.reachable(Requirement::steps(steps).if_enrolled());

        assert!(
            reachable.is_met_by(std::slice::from_ref(&password)),
            "{steps}"
        );
        assert!(reachable.is_met_by(std::slice::from_ref(&code)), "{steps}");
    }

    Ok(())
}

// Three steps the user has a password, an authenticator app and the code
// for: the code isn't counted on, so the two factors are what's asked.
#[laravel::test(app = signing_in_by_email)]
async fn an_email_sign_in_isnt_a_step_on_top_of_a_password_and_an_app(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    totp(id, MORPH_CLASS).await?;
    app.travel(Duration::from_secs(8 * 24 * 60 * 60));
    let keyring = keyring_of(id).await?;
    let password = proved("password", "knowledge");
    let app_code = proved("totp", "possession");
    let code = proved("email-code", "address");

    let reachable = keyring.reachable(Requirement::steps(3).if_enrolled());

    assert!(reachable.is_met_by(&[password.clone(), app_code.clone()]));
    assert!(!reachable.is_met_by(&[code, app_code]));
    assert!(!reachable.is_met_by(&[password]));

    Ok(())
}

#[laravel::test(app = app)]
async fn default_authenticator_skips_non_answering_default_rows(
    _app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let now = laravel::now();

    let meta = serde_json::json!({ "provider": "google" });
    // A non-answering SSO row marked as default must not shadow an answering TOTP row.
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id, meta,
                is_default, confirmed_at, created_at, updated_at)
        VALUES ('sso-default', {MORPH_CLASS}, {id}, 'sso', 'Google', 'google-sub', {meta},
                true, {now}, {now}, {now})"
    )
    .insert()
    .await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    db::query!("UPDATE keyring_authenticators SET is_default = false WHERE id = {app_id}")
        .update()
        .await?;

    let keyring = keyring_of(id).await?;
    assert_eq!(
        keyring.default_authenticator().map(|a| a.id),
        Some(Some(app_id))
    );

    Ok(())
}
