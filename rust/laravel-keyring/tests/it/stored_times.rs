//! Times in the tables, as the PHP package stores them: `Y-m-d H:i:s`, in
//! UTC with no fraction or offset, so either implementation reads and
//! compares what the other wrote. On SQLite, where times are text, that's
//! the text itself.

use crate::support;

use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;

use self::support::database::{self, Driver};
use self::support::idp::{self, Idp, Key};
use self::support::{Browser, MORPH_CLASS, PASSWORD, code, totp, user};

const EMAIL: &str = "taylor@example.test";

/// A cap of one failure in a row, so a wrong password marks the count.
fn capped() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.per_account = 100;
        keyring.limits.consecutive = Some(1);
    })
    .create();
    app.freeze_second();
    app
}

/// The times in each row, as text, as the table holds them: every column
/// the query names, `a` to `d`, that has one.
fn times(rows: &[db::AnyRow]) -> laravel::Result<Vec<String>> {
    let mut times = Vec::new();

    for row in rows {
        for column in ["a", "b", "c", "d"] {
            if let Ok(Some(time)) = row.try_get::<Option<String>>(column) {
                times.push(time);
            }
        }
    }

    assert!(!times.is_empty(), "the table has times");

    Ok(times)
}

fn assert_as_php_stores(times: &[String]) {
    for time in times {
        let bytes = time.as_bytes();
        let shaped = time.len() == 19
            && bytes.iter().enumerate().all(|(at, byte)| match at {
                4 | 7 => *byte == b'-',
                10 => *byte == b' ',
                13 | 16 => *byte == b':',
                _ => byte.is_ascii_digit(),
            });

        assert!(shaped, "{time} isn't stored as Y-m-d H:i:s");
    }
}

#[laravel::test(app = capped)]
async fn every_time_keyring_writes_is_stored_as_the_php_package_stores_it(
    app: Application,
) -> laravel::Result<()> {
    // MySQL has no TEXT to cast to, and stores its own type there anyway.
    if database::driver() == Driver::MySql {
        return Ok(());
    }

    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // A failure in a row, which the cap of one marks.
    browser.sign_in(EMAIL, "wrong").await.assert_unprocessable();
    let counts = db::query!(
        "SELECT CAST(locked_at AS TEXT) AS a, CAST(created_at AS TEXT) AS b,
            CAST(updated_at AS TEXT) AS c
        FROM keyring_failure_counts"
    )
    .select()
    .await?;
    let counted = times(&counts)?;
    assert_eq!(counted.len(), 3, "a locked count: {counted:?}");
    assert_as_php_stores(&counted);
    laravel_keyring::clear_account(&support::User {
        id,
        email: EMAIL.into(),
        password: None,
        remember_token: None,
    })
    .await?;

    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    let devices = db::query!(
        "SELECT CAST(first_seen_at AS TEXT) AS a, CAST(last_seen_at AS TEXT) AS b,
            CAST(created_at AS TEXT) AS c, CAST(updated_at AS TEXT) AS d
        FROM keyring_devices"
    )
    .select()
    .await?;
    assert_as_php_stores(&times(&devices)?);

    let used = db::query!(
        "SELECT CAST(last_used_at AS TEXT) AS a, CAST(updated_at AS TEXT) AS b
        FROM keyring_authenticators WHERE last_used_at IS NOT NULL"
    )
    .select()
    .await?;
    assert_as_php_stores(&times(&used)?);

    let logged = db::query!(
        "SELECT CAST(created_at AS TEXT) AS a, CAST(seen_at AS TEXT) AS b FROM keyring_events"
    )
    .select()
    .await?;
    assert_as_php_stores(&times(&logged)?);

    Ok(())
}

fn accounts() -> Application {
    let app = support::configure(|keyring| {
        keyring.features.reset_passwords = true;
        keyring.features.update_passwords = true;
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = accounts)]
async fn password_holds_and_reset_links_are_stored_as_the_php_package_stores_them(
    app: Application,
) -> laravel::Result<()> {
    use laravel::auth::UserProvider;

    if database::driver() == Driver::MySql {
        return Ok(());
    }

    user(EMAIL).await?;
    let held = support::Users
        .find_for_login(EMAIL)
        .await?
        .expect("the user");
    laravel_keyring::require_password_change(&held, None).await?;

    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
        .put(
            "/user/password",
            json!({
                "current_password": PASSWORD,
                "password": "saffron kettle orbit meadow",
                "password_confirmation": "saffron kettle orbit meadow",
            }),
        )
        .await
        .assert_ok();

    let holds = db::query!(
        "SELECT CAST(created_at AS TEXT) AS a, CAST(updated_at AS TEXT) AS b,
            CAST(lifted_at AS TEXT) AS c
        FROM keyring_password_holds"
    )
    .select()
    .await?;
    let lifted = times(&holds)?;
    assert_eq!(lifted.len(), 3, "a lifted hold: {lifted:?}");
    assert_as_php_stores(&lifted);

    Browser::new(&app, "Browser 2")
        .post("/forgot-password", json!({ "email": EMAIL }))
        .await
        .assert_ok();

    // The link is made after the answer.
    let mut links = Vec::new();
    for _ in 0..100 {
        links = db::query!("SELECT CAST(created_at AS TEXT) AS a FROM password_reset_tokens")
            .select()
            .await?;
        if !links.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_as_php_stores(&times(&links)?);

    Ok(())
}

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

#[laravel::test(app = app)]
async fn authenticators_added_and_changes_recorded_are_stored_as_the_php_package_stores_them(
    app: Application,
) -> laravel::Result<()> {
    if database::driver() == Driver::MySql {
        return Ok(());
    }

    // An app the account has had for a while.
    let id = user(EMAIL).await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    let old = laravel::time::tz::Offset::UTC.to_datetime(laravel::time::Timestamp::from_second(
        laravel::now().timestamp().as_second() - 8 * 24 * 60 * 60,
    )?);
    db::query!("UPDATE keyring_authenticators SET created_at = {old} WHERE id = {app_id}")
        .update()
        .await?;

    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post(
            "/login/challenge/totp",
            serde_json::json!({ "code": code(0) }),
        )
        .await
        .assert_ok();

    browser
        .post("/user/authenticators/recovery", serde_json::json!({}))
        .await
        .assert_ok();
    browser
        .post(
            "/user/authenticators/recovery/confirm",
            serde_json::json!({}),
        )
        .await
        .assert_ok();

    let added = db::query!(
        "SELECT CAST(confirmed_at AS TEXT) AS a, CAST(created_at AS TEXT) AS b,
            CAST(updated_at AS TEXT) AS c
        FROM keyring_authenticators WHERE factor = 'recovery'"
    )
    .select()
    .await?;
    assert_as_php_stores(&times(&added)?);

    // Removing the established app records the change.
    browser
        .send(
            app.delete(format!("/user/authenticators/{app_id}"))
                .json(serde_json::json!({ "password": PASSWORD })),
        )
        .await
        .assert_ok();

    let changes = db::query!(
        "SELECT CAST(changed_at AS TEXT) AS a, CAST(created_at AS TEXT) AS b,
            CAST(updated_at AS TEXT) AS c
        FROM keyring_sign_in_changes"
    )
    .select()
    .await?;
    assert_as_php_stores(&times(&changes)?);

    Ok(())
}

fn single_sign_on() -> Application {
    let app = support::configure(support::idp::configure).create();
    app.freeze_second();
    app
}

/// Send the browser to the provider and back with an ID token for
/// `taylor`, signed by `key`.
async fn through_provider(
    browser: &mut Browser<'_>,
    provider: &Idp,
    key: &Key,
    url: &str,
) -> laravel::Result<()> {
    let (state, nonce) = idp::sent_to(url);
    provider.give(idp::token(
        key,
        &json!({ "alg": "ES256", "kid": "k" }),
        &serde_json::Value::Object(idp::claims(&nonce, "taylor")),
    ));
    browser.get(&idp::callback(&state)).await.assert_ok();

    Ok(())
}

#[laravel::test(app = single_sign_on)]
async fn a_link_to_an_identity_provider_is_stored_as_the_php_package_stores_it(
    app: Application,
) -> laravel::Result<()> {
    if database::driver() == Driver::MySql {
        return Ok(());
    }

    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("k")]);
    user(EMAIL).await?;

    // Linked from a session that signed in with the password, which linking
    // takes.
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let url = browser
        .post(
            "/user/authenticators/sso",
            json!({ "provider": idp::NAME, "password": PASSWORD }),
        )
        .await
        .assert_ok()
        .json()["enrollment"]["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    through_provider(&mut browser, &provider, &key, &url).await?;
    browser
        .last()
        .assert_json_path("status", "authenticator-added");

    // Then used to sign in.
    let mut other = Browser::new(&app, "Browser 2");
    let url = other
        .get(&format!("/auth/{}/redirect", idp::NAME))
        .await
        .json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    through_provider(&mut other, &provider, &key, &url).await?;

    let linked = db::query!(
        "SELECT CAST(confirmed_at AS TEXT) AS a, CAST(created_at AS TEXT) AS b,
            CAST(updated_at AS TEXT) AS c, CAST(last_used_at AS TEXT) AS d
        FROM keyring_authenticators WHERE factor = 'sso'"
    )
    .select()
    .await?;
    let stored = times(&linked)?;
    assert_eq!(stored.len(), 4, "a link that was used: {stored:?}");
    assert_as_php_stores(&stored);

    Ok(())
}
