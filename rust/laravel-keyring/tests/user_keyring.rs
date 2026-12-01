//! `UserKeyring`, the PHP package's `$user->keyring`: what the user's
//! sign-in methods are, and what they could prove.

mod support;

use std::time::Duration;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel_keyring::{Category, Requirement, UserKeyring};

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
    assert!(
        keyring
            .default_authenticator()
            .is_none_or(|default| default.factor == "password")
    );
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
