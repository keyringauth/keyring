//! First factors of the application's own, as the PHP package's
//! `PrimaryFactor` and `DiscoverableFactor` classes: signing in at `POST
//! /login/{key}` and with `sign_in::attempt()`, through the same limits,
//! pipeline, policy and events as the password, answering a challenge for a
//! factor that says it can, and the settings that stop the application
//! booting. The contract suite covers a partner's token over HTTP on both
//! implementations.

use crate::support;

use std::collections::BTreeMap;
use std::sync::Mutex;

use laravel::Application;
use laravel::auth::{Auth, UserProvider};
use laravel::db;
use laravel::http::{Request, Response};
use laravel::session::Session;
use laravel_keyring::pipeline::{self, Context, Flow, Handling, Step};
use laravel_keyring::primary::{
    Authenticator, Category, Identified, IdentifiesUsers, Input, PrimaryFactor,
};
use laravel_keyring::sign_in::{self, SignInWith};
use laravel_keyring::{KeyringConfig, KeyringServiceProvider};
use serde_json::{Value, json};

use self::support::{Browser, MORPH_CLASS, PASSWORD, User, Users, code, totp, user};

/// The tokens the partner has issued, by token: whose account each names.
/// Each test issues tokens of its own.
static TOKENS: Mutex<BTreeMap<String, i64>> = Mutex::new(BTreeMap::new());

/// Issue a one-time token naming the user.
fn issue(id: i64) -> String {
    let token = laravel::str::random(32);
    TOKENS.lock().unwrap().insert(token.clone(), id);
    token
}

/// Signs in whoever a partner's one-time token names: the proof is who it
/// found, so it can only start a sign in.
struct Partner;

impl IdentifiesUsers<User> for Partner {
    async fn identify(
        &self,
        _request: &Request,
        input: &Input,
    ) -> laravel::Result<Option<Identified<User>>> {
        let Some(token) = input.get("token").and_then(Value::as_str) else {
            return Err(laravel::validation::InvalidInput::new()
                .with("token", "The token field is required.")
                .into());
        };
        let Some(id) = TOKENS.lock().unwrap().remove(token) else {
            return Ok(None);
        };

        Ok(Users.find(&id).await?.map(Identified::new))
    }

    async fn verify(
        &self,
        _user: &User,
        _authenticator: &Authenticator,
        _request: &Request,
        _input: &Input,
    ) -> laravel::Result<bool> {
        Ok(true)
    }
}

/// A hardware token whose rows hold its code, found by the row's serial:
/// it checks a proof of its own, so it answers challenges too, and signs
/// in without a username, with options to start.
struct HardwareToken;

impl IdentifiesUsers<User> for HardwareToken {
    async fn identify(
        &self,
        _request: &Request,
        input: &Input,
    ) -> laravel::Result<Option<Identified<User>>> {
        let serial = input
            .get("serial")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let row = db::query!(
            "SELECT id, authenticatable_id FROM keyring_authenticators
            WHERE factor = 'hardware-token' AND credential_id = {serial}"
        )
        .select()
        .await?;
        let Some(row) = row.first() else {
            return Ok(None);
        };
        let owner = row.try_get::<i64>("authenticatable_id")?;

        Ok(Users
            .find(&owner)
            .await?
            .map(|user| Identified::by(user, row.try_get::<String>("id").unwrap_or_default())))
    }

    async fn verify(
        &self,
        _user: &User,
        authenticator: &Authenticator,
        _request: &Request,
        input: &Input,
    ) -> laravel::Result<bool> {
        let given = input.get("code").and_then(Value::as_str);

        Ok(given.is_some() && authenticator.secret.as_deref() == given)
    }

    async fn login_options(&self, _request: &Request) -> laravel::Result<Option<Value>> {
        Ok(Some(json!({ "challenge": "tap" })))
    }
}

/// A code that names its account by the address typed beside it, so it
/// counts under the name's and the account's limits, as the password does.
struct MagicCode;

impl IdentifiesUsers<User> for MagicCode {
    async fn validate(&self, _request: &Request, input: &Input) -> laravel::Result<()> {
        let mut errors = laravel::validation::InvalidInput::new();

        for field in ["email", "code"] {
            if input.get(field).and_then(Value::as_str).is_none() {
                errors.add(field, format!("The {field} field is required."));
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.into())
        }
    }

    async fn identify(
        &self,
        _request: &Request,
        input: &Input,
    ) -> laravel::Result<Option<Identified<User>>> {
        let email = input
            .get("email")
            .and_then(Value::as_str)
            .unwrap_or_default();

        Ok(Users.find_for_login(email).await?.map(Identified::new))
    }

    async fn verify(
        &self,
        _user: &User,
        _authenticator: &Authenticator,
        _request: &Request,
        input: &Input,
    ) -> laravel::Result<bool> {
        Ok(input.get("code").and_then(Value::as_str) == Some("magic"))
    }
}

fn partner() -> PrimaryFactor<User> {
    PrimaryFactor::new("partner", "Partner", Partner)
        .categories([Category::Knowledge])
        .identified_by(["token"])
}

fn hardware_token() -> PrimaryFactor<User> {
    PrimaryFactor::new("hardware-token", "Hardware token", HardwareToken)
        .categories([Category::Possession, Category::Inherence])
        .answers_challenges()
        .device_bound()
        .identified_by(["serial"])
        .priority(70)
}

/// Turns away anyone whose address starts with "blocked", as a step of the
/// application's own.
#[derive(Debug)]
struct RefuseBlocked;

impl Step for RefuseBlocked {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            let blocked = context
                .user::<User>()
                .is_some_and(|user| user.email.starts_with("blocked"));

            Ok(if blocked { Flow::Fail } else { Flow::Next })
        })
    }
}

/// A route of the application's own that signs in with the partner's
/// token, as the PHP package's `Keyring::attempt($request, 'partner')`.
async fn partner_callback(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    sign_in::attempt(
        &auth,
        &session,
        &request,
        SignInWith::Factor("partner".to_owned()),
    )
    .await
}

/// The same with a factor that can't start a sign in.
async fn totp_callback(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    sign_in::attempt(
        &auth,
        &session,
        &request,
        SignInWith::Factor("totp".to_owned()),
    )
    .await
}

fn app() -> Application {
    app_with(|_| {})
}

fn app_with(keyring: impl FnOnce(&mut KeyringConfig) + 'static) -> Application {
    let app = support::configure_with(keyring, |provider: KeyringServiceProvider<Users>| {
        provider
            .primary_factor(partner())
            .primary_factor(hardware_token())
            .primary_factor(
                PrimaryFactor::new("magic", "Magic code", MagicCode)
                    .identified_by(["email", "code"]),
            )
            .pipeline(|steps| steps.after(pipeline::RESOLVE_DEVICE, RefuseBlocked))
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.post("/partner/callback", partner_callback);
            route.post("/totp/callback", totp_callback);
        });
    })
    .create();
    app.freeze_second();
    app
}

/// Give the user a hardware token with this serial and code. Returns its
/// ID.
async fn hardware(id: i64, serial: &str, code: &str) -> laravel::Result<String> {
    let row = laravel::str::ulid().to_string().to_lowercase();
    let secret = laravel::crypt::encrypt_string(code)?;
    let now = laravel::now();

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, credential_id,
                confirmed_at, created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'hardware-token', 'Token', {secret}, {serial}, {now},
            {now}, {now})"
    )
    .insert()
    .await?;

    Ok(row)
}

/// The security log's entries, oldest first: each type with its meta.
async fn logged() -> laravel::Result<Vec<(String, Value)>> {
    db::query!("SELECT type, meta FROM keyring_events ORDER BY id")
        .select()
        .await?
        .iter()
        .map(|row| {
            Ok((
                row.try_get::<String>("type")?,
                row.try_get::<Option<Value>>("meta")?.unwrap_or(Value::Null),
            ))
        })
        .collect()
}

#[laravel::test(app = app)]
async fn a_partners_token_signs_its_account_in(app: Application) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post("/login/partner", json!({ "token": issue(id) }))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated")
        .assert_json_path("alerts", json!([]));
    assert!(browser.signed_in().await);

    let signed_in: Vec<Value> = logged()
        .await?
        .into_iter()
        .filter(|(kind, _)| kind == "signed_in")
        .map(|(_, meta)| meta)
        .collect();
    assert_eq!(signed_in, [json!({ "factors": ["partner"] })]);

    Ok(())
}

#[laravel::test(app = app)]
async fn it_is_listed_among_the_registered_factors(_app: Application) -> laravel::Result<()> {
    assert!(laravel_keyring::has_factor("partner"));
    assert!(laravel_keyring::registered_factors().contains(&"partner".to_owned()));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_wrong_token_is_refused_on_its_field(app: Application) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post("/login/partner", json!({ "token": "made-up" }))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors",
            json!({ "token": ["These credentials do not match our records."] }),
        );
    assert!(!browser.signed_in().await);

    // Used once, then refused as a wrong one is.
    let token = issue(id);
    browser
        .post("/login/partner", json!({ "token": token }))
        .await
        .assert_ok();
    let mut other = Browser::new(&app, "Browser 2");
    other
        .post("/login/partner", json!({ "token": token }))
        .await
        .assert_status(422);

    // Validated as the factor validates it.
    other
        .post("/login/partner", json!({}))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors",
            json!({ "token": ["The token field is required."] }),
        );

    let failed = logged()
        .await?
        .into_iter()
        .filter(|(kind, _)| kind == "factor_failed")
        .count();
    assert_eq!(failed, 2);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_with_a_second_factor_is_still_asked_for_it(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post("/login/partner", json!({ "token": issue(id) }))
        .await
        .assert_status(202)
        .assert_json_path("status", "challenge");
    assert!(!browser.signed_in().await);

    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn the_applications_own_steps_run_after_its_proof(app: Application) -> laravel::Result<()> {
    let id = user("blocked@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post("/login/partner", json!({ "token": issue(id) }))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors",
            json!({ "token": ["These credentials do not match our records."] }),
        );
    assert!(!browser.signed_in().await);

    // Right, then refused: no wrong answer.
    let types: Vec<String> = logged().await?.into_iter().map(|(kind, _)| kind).collect();
    assert!(!types.contains(&"factor_failed".to_owned()), "{types:?}");

    Ok(())
}

#[laravel::test(app = app)]
async fn a_route_of_the_applications_own_signs_in_with_it(app: Application) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post("/partner/callback", json!({ "token": "made-up" }))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors",
            json!({ "token": ["These credentials do not match our records."] }),
        );

    browser
        .post("/partner/callback", json!({ "token": issue(id) }))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(browser.signed_in().await);

    // A factor that can't start a sign in can't here either.
    Browser::new(&app, "Browser 2")
        .post("/totp/callback", json!({ "code": "123456" }))
        .await
        .assert_status(404);

    Ok(())
}

#[laravel::test(app = app)]
async fn only_a_factor_that_starts_a_sign_in_has_the_routes(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    for factor in ["unknown", "totp", "recovery", "security-key", "email-code"] {
        browser
            .post(&format!("/login/{factor}"), json!({ "code": "123456" }))
            .await
            .assert_status(404);
    }

    // Only a factor that names its own user has options.
    for factor in ["unknown", "password", "partner", "totp", "security-key"] {
        browser
            .get(&format!("/login/{factor}/options"))
            .await
            .assert_status(404);
    }
    browser
        .get("/login/hardware-token/options")
        .await
        .assert_ok()
        .assert_json_path("options", json!({ "challenge": "tap" }));

    // The password signs in here as at `POST /login`.
    browser
        .post(
            "/login/password",
            json!({ "email": "taylor@example.test", "password": "wrong" }),
        )
        .await
        .assert_status(422)
        .assert_json_path(
            "errors",
            json!({ "email": ["These credentials do not match our records."] }),
        );
    browser
        .post(
            "/login/password",
            json!({ "email": "taylor@example.test", "password": PASSWORD }),
        )
        .await
        .assert_ok();
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_factor_with_rows_of_its_own_signs_in_by_one_and_answers_challenges(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let row = hardware(id, "serial-1", "424242").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // Possession and inherence at once: enough on its own.
    browser
        .post(
            "/login/hardware-token",
            json!({ "serial": "serial-1", "code": "000000" }),
        )
        .await
        .assert_status(422)
        .assert_json_path(
            "errors",
            json!({ "serial": ["These credentials do not match our records."] }),
        );
    browser
        .post(
            "/login/hardware-token",
            json!({ "serial": "serial-1", "code": "424242" }),
        )
        .await
        .assert_ok();
    assert!(browser.signed_in().await);

    // Marked used, as the PHP package's `markAsUsed()`.
    assert!(
        db::query!("SELECT last_used_at FROM keyring_authenticators WHERE id = {row}")
            .scalar::<Option<laravel::time::Timestamp>>()
            .await?
            .flatten()
            .is_some()
    );

    // After a password, it's the second factor the challenge offers.
    let mut second = Browser::new(&app, "Browser 2");
    second
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_status(202);
    second
        .get("/login/challenge")
        .await
        .assert_ok()
        .assert_json_path("props.factor", "hardware-token")
        .assert_json_path(
            "props.authenticator",
            json!({ "factor": "hardware-token", "id": row, "name": "Token" }),
        );
    second
        .post(
            "/login/challenge/hardware-token",
            json!({ "code": "000000" }),
        )
        .await
        .assert_status(422);
    assert!(!second.signed_in().await);
    second
        .post(
            "/login/challenge/hardware-token",
            json!({ "code": "424242" }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(second.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_factor_named_by_the_username_has_the_names_limits(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let wrong = json!({ "email": "taylor@example.test", "code": "wrong" });

    for _ in 0..5 {
        browser
            .post("/login/magic", wrong.clone())
            .await
            .assert_status(422)
            .assert_json_path(
                "errors",
                json!({ "email": ["These credentials do not match our records."] }),
            );
    }

    browser
        .post(
            "/login/magic",
            json!({ "email": "taylor@example.test", "code": "magic" }),
        )
        .await
        .assert_status(429)
        .assert_json_path(
            "errors.email.0",
            "Too many login attempts. Please try again in 60 seconds.",
        );
    assert!(!browser.signed_in().await);

    // Each factor counts under its own key: the password is still fine.
    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_missing_field_is_answered_alike_whether_or_not_the_account_is_refused(
    app: Application,
) -> laravel::Result<()> {
    let refused = user("taylor@example.test").await?;
    user("abigail@example.test").await?;
    // Taylor's magic code is refused without saying so: failures in a row
    // past the cap, on record.
    let now = laravel::now();
    db::query!(
        "INSERT INTO keyring_failure_counts
            (id, authenticatable_type, authenticatable_id, factor, authenticator, failures,
                known_failures, locked_at, created_at, updated_at)
        VALUES ('a', {MORPH_CLASS}, {refused}, 'magic', 'magic', 100, 0, {now}, {now}, {now})"
    )
    .insert()
    .await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // The right code is refused as a wrong one.
    browser
        .post(
            "/login/magic",
            json!({ "email": "taylor@example.test", "code": "magic" }),
        )
        .await
        .assert_status(422)
        .assert_json_path(
            "errors",
            json!({ "email": ["These credentials do not match our records."] }),
        );

    // With the code left out, the factor's own validation answers first,
    // for the refused account as for anyone else.
    for email in ["taylor@example.test", "abigail@example.test"] {
        browser
            .post("/login/magic", json!({ "email": email }))
            .await
            .assert_status(422)
            .assert_json_path("errors", json!({ "code": ["The code field is required."] }));
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn it_confirms_a_step_up_too(app: Application) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    hardware(id, "serial-1", "424242").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post(
            "/login/hardware-token",
            json!({ "serial": "serial-1", "code": "424242" }),
        )
        .await
        .assert_ok();
    app.travel(std::time::Duration::from_secs(16 * 60));

    browser
        .delete("/user/sessions")
        .await
        .assert_status(423)
        .assert_json_path("page", "confirm");
    browser
        .get("/confirm/hardware-token")
        .await
        .assert_ok()
        .assert_json_path("props.factor", "hardware-token");
    browser
        .post("/confirm/hardware-token", json!({ "code": "000000" }))
        .await
        .assert_status(422);
    browser
        .post("/confirm/hardware-token", json!({ "code": "424242" }))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    browser.delete("/user/sessions").await.assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_partners_link_is_never_offered_on_the_challenge_page(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    totp(id, MORPH_CLASS).await?;
    // A row of the partner's, as an application might keep a link.
    let now = laravel::now();
    let row = laravel::str::ulid().to_string().to_lowercase();
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at,
                created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'partner', 'Partner', {now}, {now}, {now})"
    )
    .insert()
    .await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_status(202);
    let page = browser.get("/login/challenge").await.json();
    let offered: Vec<&str> = std::iter::once(&page["props"]["authenticator"])
        .chain(page["props"]["alternatives"].as_array().unwrap())
        .filter_map(|option| option["factor"].as_str())
        .collect();
    assert_eq!(offered, ["totp"]);

    browser
        .post("/login/challenge/partner", json!({ "code": "anything" }))
        .await
        .assert_status(422);
    assert!(!browser.signed_in().await);

    Ok(())
}

#[tokio::test]
async fn a_primary_factor_needs_a_key_of_its_own_and_a_category() {
    type Provide = fn(KeyringServiceProvider<Users>) -> KeyringServiceProvider<Users>;
    let refused: [(Provide, &str); 5] = [
        (
            |provider| provider.primary_factor(PrimaryFactor::new("totp", "Token", Partner)),
            "one of Keyring's own factors or routes",
        ),
        (
            |provider| provider.primary_factor(PrimaryFactor::new("challenge", "Token", Partner)),
            "one of Keyring's own factors or routes",
        ),
        (
            |provider| provider.primary_factor(PrimaryFactor::new("Not A Key", "Token", Partner)),
            "lowercase letters, digits and dashes",
        ),
        (
            |provider| {
                provider.primary_factor(
                    PrimaryFactor::new("proves-nothing", "Token", Partner).categories([]),
                )
            },
            "proves no category",
        ),
        (
            |provider| {
                provider
                    .primary_factor(PrimaryFactor::new("twice", "Token", Partner))
                    .primary_factor(PrimaryFactor::new("twice", "Token", Partner))
            },
            "given to the provider twice",
        ),
    ];

    for (provider, reason) in refused {
        let app = support::configure_with(|_| {}, provider).create();

        let error = app.boot().await.expect_err("these can't boot");

        assert!(error.to_string().contains(reason), "{error}");
    }
}

/// Three failures in a row lock a factor, with the per-minute limits out
/// of the way.
fn capped() -> Application {
    app_with(|keyring| {
        keyring.limits.per_ip = None;
        keyring.limits.per_account = 100;
        keyring.limits.consecutive = Some(3);
    })
}

#[laravel::test(app = capped)]
async fn failures_in_a_row_lock_the_factor_for_the_account_it_found(
    app: Application,
) -> laravel::Result<()> {
    use laravel::event;
    use laravel_keyring::events::AccountLocked;

    user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let wrong = json!({ "email": "taylor@example.test", "code": "wrong" });
    let events = event::fake().only::<AccountLocked<User>>();

    for _ in 0..3 {
        browser
            .post("/login/magic", wrong.clone())
            .await
            .assert_status(422);
    }

    // The third failure locked the factor for Taylor, and said so.
    events.assert_dispatched_where::<AccountLocked<User>>(|event| {
        event.user.email == "taylor@example.test" && event.factor == "magic"
    });

    // From then on the right code is refused too, whoever sends it.
    Browser::new(&app, "Browser 2")
        .post(
            "/login/magic",
            json!({ "email": "taylor@example.test", "code": "magic" }),
        )
        .await
        .assert_status(429)
        .assert_json_path(
            "errors.email.0",
            "Too many failed attempts. Reset your password to sign in again.",
        );
    assert!(!browser.signed_in().await);

    // The password counts its failures apart.
    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();

    Ok(())
}
