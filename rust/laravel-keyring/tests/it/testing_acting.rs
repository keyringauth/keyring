//! `InteractsWithKeyring`, `Proofs`, `AuthenticatorFactory`, `totp_code`,
//! `SessionErrors` and `instant_timebox`: acting as a user who proved
//! something, as the PHP package's `InteractsWithKeyring`, and the rows its
//! factory makes.

use crate::support;

use std::time::{Duration, Instant};

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel::testing::prelude::*;
use laravel_keyring::Assurance;
use laravel_keyring::testing::{
    self, AuthenticatorFactory, InteractsWithKeyring, Proofs, RECOVERY_CODES, SessionErrors,
    TestAuthenticator,
};

use self::support::{Browser, PASSWORD, User, Users, user};

const EMAIL: &str = "taylor@example.test";

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

async fn taylor() -> laravel::Result<User> {
    let id = user(EMAIL).await?;

    Ok(Users.find(&id).await?.expect("the user"))
}

fn json_get(app: &Application, uri: &str, user: &User) -> laravel::testing::TestRequest {
    app.get(uri)
        .acting_as(user)
        .header("accept", "application/json")
}

#[laravel::test(app = app)]
async fn a_level_reaches_the_routes_that_ask_for_it(app: Application) -> laravel::Result<()> {
    let taylor = taylor().await?;

    json_get(&app, "/aal2", &taylor)
        .with_assurance(Assurance::Aal2)
        .await
        .assert_no_content();
    json_get(&app, "/aal1", &taylor)
        .with_assurance(Assurance::Aal1)
        .await
        .assert_no_content();
    // Short of it, and with nothing to reach it with: sent to enroll.
    json_get(&app, "/aal2", &taylor)
        .with_assurance(Assurance::Aal1)
        .await
        .assert_status(403);
    json_get(&app, "/aal1", &taylor)
        .with_assurance(Assurance::None)
        .await
        .assert_status(423);
    // A plain `acting_as` proves nothing.
    json_get(&app, "/danger", &taylor).await.assert_status(423);

    Ok(())
}

#[laravel::test(app = app)]
async fn aal3_is_an_attested_key_that_verified_the_user(app: Application) -> laravel::Result<()> {
    let taylor = taylor().await?;

    let answer = json_get(&app, "/aal3", &taylor)
        .with_assurance(Assurance::Aal3)
        .await;
    answer.assert_no_content();

    let verified = answer
        .session("keyring.verified")
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        verified["security-key"]["categories"],
        json!(["possession", "inherence"])
    );
    assert_eq!(verified["security-key"]["attested"], json!(true));
    assert_eq!(verified["security-key"]["device_bound"], json!(true));

    Ok(())
}

#[laravel::test(app = app)]
async fn fresh_at_sets_when_it_was_proved(app: Application) -> laravel::Result<()> {
    let taylor = taylor().await?;
    let an_hour_ago = laravel::now().timestamp().as_second() - 60 * 60;
    let at = laravel::time::Timestamp::from_second(an_hour_ago).unwrap();

    json_get(&app, "/danger", &taylor)
        .with_proofs(Proofs::level(Assurance::Aal2).fresh_at(at))
        .await
        .assert_status(423);
    json_get(&app, "/danger", &taylor)
        .with_proofs(Proofs::default())
        .await
        .assert_no_content();
    // Still AAL2 an hour on, but nothing recent.
    json_get(&app, "/aal2", &taylor)
        .with_proofs(Proofs::level(Assurance::Aal2).fresh_at(at))
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = app)]
async fn it_acts_as_a_session_verified_with_real_authenticators(
    app: Application,
) -> laravel::Result<()> {
    let taylor = taylor().await?;
    let totp = AuthenticatorFactory::totp().create_for(taylor.id).await?;
    let five_minutes_ago =
        laravel::time::Timestamp::from_second(laravel::now().timestamp().as_second() - 5 * 60)
            .unwrap();

    let answer = json_get(&app, "/aal2", &taylor)
        .with_proofs(Proofs::verified_with(&[&totp]).fresh_at(five_minutes_ago))
        .await;
    answer.assert_no_content();

    let verified = answer
        .session("keyring.verified")
        .cloned()
        .unwrap_or_default();
    let verified = verified.as_object().unwrap();
    assert_eq!(
        verified.keys().cloned().collect::<Vec<_>>(),
        ["password".to_owned(), totp.id.clone()]
    );
    assert_eq!(verified[&totp.id]["authenticator"], json!(totp.id));
    assert!(
        verified
            .values()
            .all(|proof| proof["at"] == json!(five_minutes_ago.as_second()))
    );

    // Proved now, it's fresh enough for the route that wants five minutes.
    json_get(&app, "/danger", &taylor)
        .verified_with(&[&totp])
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_it_verified_with_counts_as_one(app: Application) -> laravel::Result<()> {
    let taylor = taylor().await?;
    let passkey = AuthenticatorFactory::passkey(false)
        .established()
        .create_for(taylor.id)
        .await?;

    json_get(&app, "/aal2-device-bound", &taylor)
        .verified_with(&[&passkey])
        .await
        .assert_no_content();
    json_get(&app, "/aal2-device-bound", &taylor)
        .with_assurance(Assurance::Aal2)
        .await
        .assert_status(423);

    Ok(())
}

#[laravel::test(app = app)]
async fn totp_code_gives_the_code_an_app_would_show(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let totp = AuthenticatorFactory::totp().create_for(id).await?;

    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post(
            "/login/challenge/totp",
            json!({ "code": testing::totp_code(&totp, 0) }),
        )
        .await
        .assert_ok();

    let secret = totp.totp_secret().unwrap();
    assert_eq!(
        testing::totp_code_for_secret(secret, "sha1", 0),
        testing::totp_code(&totp, 0)
    );
    assert_ne!(testing::totp_code(&totp, 1), testing::totp_code(&totp, 0));

    Ok(())
}

#[laravel::test(app = app)]
async fn an_apps_digest_is_the_one_it_was_set_up_with(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let totp = AuthenticatorFactory::totp_with_secret(support::TOTP_SECRET)
        .algorithm("sha256")
        .create_for(id)
        .await?;

    assert_eq!(
        testing::totp_code(&totp, 0),
        testing::totp_code_for_secret(support::TOTP_SECRET, "sha256", 0)
    );
    assert_ne!(
        testing::totp_code(&totp, 0),
        testing::totp_code_for_secret(support::TOTP_SECRET, "sha1", 0)
    );

    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post(
            "/login/challenge/totp",
            json!({ "code": testing::totp_code(&totp, 0) }),
        )
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn recovery_codes_accept_the_codes_given(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    AuthenticatorFactory::totp().create_for(id).await?;
    AuthenticatorFactory::recovery_codes()
        .create_for(id)
        .await?;

    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post(
            "/login/challenge/recovery",
            json!({ "code": RECOVERY_CODES[1] }),
        )
        .await
        .assert_ok();

    let refused = AuthenticatorFactory::recovery_codes_with(&["password123"])
        .create_for(id)
        .await;
    assert!(refused.is_err());

    Ok(())
}

#[laravel::test(app = app)]
async fn the_factory_stores_each_state(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let _ = &app;

    let key = AuthenticatorFactory::security_key(true)
        .attested("2fc0579f-8113-47ea-b116-bb5a8db9202a", "basic")
        .default()
        .create_for(id)
        .await?;
    let email = AuthenticatorFactory::email_code()
        .unconfirmed()
        .create_for(id)
        .await?;
    let sso = AuthenticatorFactory::sso_default()
        .established()
        .create_for(id)
        .await?;
    let named = AuthenticatorFactory::passkey(true)
        .named("Work laptop")
        .create_for(id)
        .await?;

    let row = |id: String| async move {
        db::query!(
            "SELECT factor, name, is_default, aaguid, attestation, meta, credential_id,
                CASE WHEN confirmed_at IS NULL THEN 0 ELSE 1 END AS confirmed, created_at
            FROM keyring_authenticators WHERE id = {id}"
        )
        .select_one()
        .await
        .map(Option::unwrap)
    };

    let stored = row(key.id.clone()).await?;
    assert_eq!(key.factor, "security-key");
    assert!(stored.try_get::<bool>("is_default")?);
    assert_eq!(stored.try_get::<String>("attestation")?, "basic");
    assert_eq!(
        stored.try_get::<serde_json::Value>("meta")?,
        json!({ "user_verified": true, "backup_eligible": false, "backed_up": false })
    );

    let stored = row(email.id.clone()).await?;
    assert_eq!(stored.try_get::<String>("factor")?, "email-code");
    assert_eq!(stored.try_get::<i64>("confirmed")?, 0);

    let stored = row(sso.id.clone()).await?;
    assert_eq!(
        stored.try_get::<String>("credential_id")?,
        laravel_keyring::sso::credential_id("https://idp.test", "248289761001")
    );
    assert_eq!(
        stored.try_get::<String>("name")?,
        "Single sign-on (taylor@example.com)"
    );
    let created: laravel::time::Timestamp = stored.try_get("created_at")?;
    assert!(created.as_second() < laravel::now().timestamp().as_second() - 27 * 24 * 60 * 60);

    let stored = row(named.id.clone()).await?;
    assert_eq!(stored.try_get::<String>("name")?, "Work laptop");
    assert_eq!(
        stored.try_get::<serde_json::Value>("meta")?["backup_eligible"],
        json!(true)
    );

    assert_eq!(
        TestAuthenticator::find(&named.id)
            .await?
            .map(|found| found.user),
        Some(id)
    );
    assert!(TestAuthenticator::find("nothing").await?.is_none());

    Ok(())
}

#[laravel::test(app = app)]
async fn session_errors_reads_what_a_refusal_flashed(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;

    let page = app
        .post("/login")
        .form([("email", EMAIL), ("password", "wrong")])
        .await;
    let flashed = SessionErrors::of(&page);
    assert!(!flashed.is_empty());

    let json = app
        .post("/login")
        .header("accept", "application/json")
        .json(json!({ "email": "nobody@example.test", "password": "wrong" }))
        .await;
    let answered = SessionErrors::of(&json);

    assert_eq!(flashed.first("email"), answered.first("email"));
    assert_ne!(flashed.first("email"), "");
    assert_eq!(flashed.first("password"), "");
    assert_eq!(flashed.get("email").len(), 1);

    Ok(())
}

fn slow() -> Application {
    support::configure(|keyring| keyring.timebox = Duration::from_millis(400)).create()
}

#[laravel::test(app = slow)]
async fn an_instant_timebox_answers_a_refusal_at_once(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let refuse = async || {
        let started = Instant::now();
        app.post("/login")
            .header("accept", "application/json")
            .json(json!({ "email": EMAIL, "password": "wrong" }))
            .await
            .assert_status(422);
        started.elapsed()
    };

    assert!(refuse().await >= Duration::from_millis(400));

    testing::instant_timebox(&app);
    assert!(refuse().await < Duration::from_millis(400));

    Ok(())
}
