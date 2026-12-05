//! Second factors of the application's own that aren't code factors, as
//! the PHP package's `Factor` classes of the application's own: offered and
//! answered on the challenge and confirm pages, counted as their categories
//! say, and added by users through `Enrolls`, which a first factor of the
//! application's own takes too.

use crate::support;

use std::collections::BTreeMap;
use std::sync::Mutex;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel::http::Request;
use laravel_keyring::primary::{Identified, IdentifiesUsers, PrimaryFactor};
use laravel_keyring::second::{
    Authenticator, Category, ChecksProofs, Enrollment, Enrolls, Input, NewAuthenticator,
    SecondFactor,
};
use laravel_keyring::{has_factor, registered_factors};
use serde_json::{Map, Value, json};

use self::support::{Browser, PASSWORD, User, Users, user};

const EMAIL: &str = "taylor@example.test";

/// The codes the token server accepts, by serial: each test's tokens have
/// serials of their own.
static TOKENS: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

/// A token with a serial of its own, showing `code`.
fn token(code: &str) -> String {
    let serial = laravel::str::random(12);
    TOKENS
        .lock()
        .unwrap()
        .insert(serial.clone(), code.to_owned());
    serial
}

fn server_accepts(serial: &str, code: &str) -> bool {
    TOKENS.lock().unwrap().get(serial).map(String::as_str) == Some(code)
}

fn text(input: &Input, field: &str) -> String {
    input
        .get(field)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// A hardware token whose serial is the row's secret: the token server
/// checks its code, and each code is used once.
struct HardwareToken;

impl ChecksProofs<User> for HardwareToken {
    async fn verify(
        &self,
        _user: &User,
        token: &Authenticator,
        _request: &Request,
        input: &Input,
    ) -> laravel::Result<bool> {
        let code = text(input, "code");
        let accepted = server_accepts(token.secret.as_deref().unwrap_or_default(), &code);

        token
            .consume(|mut stored| {
                let last = stored.meta.get("last_code").and_then(Value::as_str);

                if !accepted || last == Some(code.as_str()) {
                    return None;
                }

                stored.meta.insert("last_code".into(), json!(code));

                Some(stored)
            })
            .await
    }

    async fn challenge(
        &self,
        _user: &User,
        token: &Authenticator,
        _request: &Request,
    ) -> laravel::Result<Option<Map<String, Value>>> {
        let serial = token.secret.clone().unwrap_or_default();
        let last_four = serial[serial.len().saturating_sub(4)..].to_owned();

        Ok(Some(Map::from_iter([(
            "serial".to_owned(),
            json!(last_four),
        )])))
    }
}

impl Enrolls<User> for HardwareToken {
    async fn begin(
        &self,
        _user: &User,
        _request: &Request,
        input: &Input,
    ) -> laravel::Result<Enrollment> {
        let serial = text(input, "serial");

        Ok(Enrollment::default()
            .prop("serial", serial.clone())
            .state("serial", serial))
    }

    async fn confirm(
        &self,
        _user: &User,
        state: &Map<String, Value>,
        _request: &Request,
        input: &Input,
    ) -> laravel::Result<Option<NewAuthenticator>> {
        let serial = state
            .get("serial")
            .and_then(Value::as_str)
            .unwrap_or_default();

        Ok(
            server_accepts(serial, &text(input, "code")).then(|| NewAuthenticator {
                secret: Some(serial.to_owned()),
                credential_id: Some(serial.to_owned()),
                ..NewAuthenticator::default()
            }),
        )
    }
}

/// A partner's sign in that finds the user by the serial of a token they
/// added, and checks its code, so it answers challenges too.
struct Partner;

impl IdentifiesUsers<User> for Partner {
    async fn identify(
        &self,
        _request: &Request,
        input: &Input,
    ) -> laravel::Result<Option<Identified<User>>> {
        let serial = text(input, "serial");
        let row = db::query!(
            "SELECT id, authenticatable_id FROM keyring_authenticators
            WHERE factor = 'partner-token' AND credential_id = {serial}"
        )
        .select()
        .await?;
        let Some(row) = row.first() else {
            return Ok(None);
        };

        Ok(Users
            .find(&row.try_get::<i64>("authenticatable_id")?)
            .await?
            .map(|user| Identified::by(user, row.try_get::<String>("id").unwrap_or_default())))
    }

    async fn verify(
        &self,
        user: &User,
        token: &Authenticator,
        request: &Request,
        input: &Input,
    ) -> laravel::Result<bool> {
        HardwareToken.verify(user, token, request, input).await
    }
}

// A factor's key is the process's, and the tests share one process: these
// keys are this module's own, as `primary_factors` registers `partner` and
// `hardware-token` differently.
fn app() -> Application {
    let app = support::configure_with(
        |_| {},
        |provider| {
            provider
                .second_factor(
                    SecondFactor::new("desk-token", "Hardware token", HardwareToken)
                        .categories([Category::Possession])
                        .priority(70)
                        .enrollable(HardwareToken),
                )
                .primary_factor(
                    PrimaryFactor::new("partner-token", "Partner token", Partner)
                        .answers_challenges()
                        .identified_by(["serial"])
                        .enrollable(HardwareToken)
                        .one_per_user(),
                )
        },
    )
    .create();
    app.freeze_second();
    app
}

/// A second factor that isn't added by users.
fn not_enrollable() -> Application {
    let app = support::configure_with(
        |_| {},
        |provider| {
            // A key of its own: a factor's key is the process's.
            provider.second_factor(SecondFactor::new(
                "plain-token",
                "Hardware token",
                HardwareToken,
            ))
        },
    )
    .create();
    app.freeze_second();
    app
}

async fn signed_in(app: &Application) -> Browser<'_> {
    let mut browser = Browser::new(app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
}

/// Add a hardware token showing `code` to the signed-in user, as they'd add
/// it. Returns its serial.
async fn add_token(browser: &mut Browser<'_>, code: &str) -> String {
    let serial = token(code);

    let begun = browser
        .post(
            "/user/authenticators/desk-token",
            json!({ "password": PASSWORD, "serial": serial, "name": "Desk token" }),
        )
        .await;
    begun
        .assert_ok()
        .assert_json_path("status", "enrollment-started")
        .assert_json_path("factor", "desk-token");
    assert_eq!(begun.json()["enrollment"], json!({ "serial": serial }));

    serial
}

async fn factors(id: i64) -> laravel::Result<Vec<String>> {
    db::query!(
        "SELECT factor FROM keyring_authenticators WHERE authenticatable_id = {id} ORDER BY factor"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<String>("factor"))
    .collect()
}

#[laravel::test(app = app)]
async fn a_token_is_added_by_its_owner_and_then_asked_for_at_sign_in(
    app: Application,
) -> laravel::Result<()> {
    assert!(has_factor("desk-token"));
    assert!(registered_factors().contains(&"desk-token".to_owned()));

    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let serial = add_token(&mut browser, "111111").await;

    browser
        .post(
            "/user/authenticators/desk-token/confirm",
            json!({ "code": "999999" }),
        )
        .await
        .assert_unprocessable()
        .assert_json_path("errors.code.0", "That didn't work. Check it and try again.");

    let added = browser
        .post(
            "/user/authenticators/desk-token/confirm",
            json!({ "code": "111111" }),
        )
        .await;
    added
        .assert_ok()
        .assert_json_path("authenticator.factor", "desk-token")
        .assert_json_path("authenticator.name", "Desk token");
    // The first second factor comes with recovery codes.
    assert_eq!(added.json()["recoveryCodes"].as_array().unwrap().len(), 8);
    assert_eq!(factors(id).await?, ["desk-token", "recovery"]);
    let (secret, credential_id) = {
        let row = db::query!(
            "SELECT secret, credential_id FROM keyring_authenticators WHERE factor = 'desk-token'"
        )
        .select_one()
        .await?
        .unwrap();
        (
            row.try_get::<String>("secret")?,
            row.try_get::<Option<String>>("credential_id")?,
        )
    };
    assert_eq!(laravel::crypt::decrypt_string(&secret)?, serial);
    assert_eq!(credential_id.as_deref(), Some(serial.as_str()));

    // Asked for after the password, ahead of the codes.
    let mut next = Browser::new(&app, "Browser 2");
    next.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    let page = next.get("/login/challenge").await;
    page.assert_ok()
        .assert_json_path("props.factor", "desk-token")
        .assert_json_path("props.authenticator.name", "Desk token");
    assert_eq!(
        page.json()["props"]["challenge"],
        json!({ "serial": serial[serial.len() - 4..] })
    );

    next.post("/login/challenge/desk-token", json!({ "code": "000000" }))
        .await
        .assert_unprocessable()
        .assert_json_path("errors.code.0", "That didn't work. Check it and try again.");
    next.post("/login/challenge/desk-token", json!({ "code": "111111" }))
        .await
        .assert_ok();
    assert!(next.signed_in().await);
    next.get("/aal2").await.assert_no_content();

    // The same code twice is refused: it was used.
    let mut again = Browser::new(&app, "Browser 3");
    again.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    again.get("/login/challenge").await.assert_ok();
    again
        .post("/login/challenge/desk-token", json!({ "code": "111111" }))
        .await
        .assert_unprocessable();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_token_confirms_a_step_up(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let serial = add_token(&mut browser, "222222").await;
    browser
        .post(
            "/user/authenticators/desk-token/confirm",
            json!({ "code": "222222" }),
        )
        .await
        .assert_ok();

    TOKENS.lock().unwrap().insert(serial, "333333".to_owned());

    browser.get("/confirm").await.assert_ok();
    browser
        .post("/confirm/desk-token", json!({ "code": "333333" }))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_first_factor_of_the_applications_own_is_added_as_a_second_is(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let serial = token("444444");

    browser
        .post(
            "/user/authenticators/partner-token",
            json!({ "password": PASSWORD, "serial": serial }),
        )
        .await
        .assert_ok()
        .assert_json_path("factor", "partner-token");
    browser
        .post(
            "/user/authenticators/partner-token/confirm",
            json!({ "code": "444444" }),
        )
        .await
        .assert_ok()
        .assert_json_path("authenticator.name", "Partner token");
    assert_eq!(factors(id).await?, ["partner-token", "recovery"]);

    // It starts a sign in by the serial it was added with. Something the
    // user has alone is short of AAL2, which the policy asks of a user with
    // a second factor, so it goes on to the challenge.
    TOKENS
        .lock()
        .unwrap()
        .insert(serial.clone(), "555555".to_owned());
    let mut next = Browser::new(&app, "Browser 2");
    next.post(
        "/login/partner-token",
        json!({ "serial": serial, "code": "555555" }),
    )
    .await
    .assert_status(202)
    .assert_json_path("status", "challenge");
    assert!(!next.signed_in().await);

    // A serial nobody added finds nobody.
    Browser::new(&app, "Browser 4")
        .post(
            "/login/partner-token",
            json!({ "serial": token("999999"), "code": "999999" }),
        )
        .await
        .assert_unprocessable();

    // One per user: adding another replaces it.
    let other = token("666666");
    browser
        .post(
            "/user/authenticators/partner-token",
            json!({ "password": PASSWORD, "serial": other }),
        )
        .await
        .assert_ok();
    browser
        .post(
            "/user/authenticators/partner-token/confirm",
            json!({ "code": "666666" }),
        )
        .await
        .assert_ok();
    let serials = db::query!(
        "SELECT credential_id FROM keyring_authenticators WHERE factor = 'partner-token'"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<String>("credential_id"))
    .collect::<laravel::Result<Vec<_>>>()?;
    assert_eq!(serials, std::slice::from_ref(&other));

    // The same token added again replaces itself, as the PHP package
    // removes the one it replaces before saving the new one.
    TOKENS
        .lock()
        .unwrap()
        .insert(other.clone(), "888888".to_owned());
    browser
        .post(
            "/user/authenticators/partner-token",
            json!({ "password": PASSWORD, "serial": other }),
        )
        .await
        .assert_ok();
    browser
        .post(
            "/user/authenticators/partner-token/confirm",
            json!({ "code": "888888" }),
        )
        .await
        .assert_ok();
    let serials = db::query!(
        "SELECT credential_id FROM keyring_authenticators WHERE factor = 'partner-token'"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<String>("credential_id"))
    .collect::<laravel::Result<Vec<_>>>()?;
    assert_eq!(serials, [other]);

    Ok(())
}

#[laravel::test(app = not_enrollable)]
async fn a_factor_without_enrolls_isnt_added_by_users(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    browser
        .post(
            "/user/authenticators/plain-token",
            json!({ "password": PASSWORD, "serial": token("777777") }),
        )
        .await
        .assert_not_found();

    Ok(())
}

#[tokio::test]
async fn a_second_factor_with_another_factors_key_stops_the_application_booting() {
    let app = support::configure_with(
        |_| {},
        |provider| provider.second_factor(SecondFactor::new("totp", "App", HardwareToken)),
    )
    .create();

    let error = app.boot().await.expect_err("a second totp can't boot");

    assert!(error.to_string().contains("[totp]"), "{error}");
}
