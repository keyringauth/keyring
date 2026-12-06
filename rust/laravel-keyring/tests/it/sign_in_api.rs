//! Signing someone in from the application's own routes, as the PHP
//! package's `Keyring::attempt()` and `SignIn::as()`: its own sign-up
//! callback, which signs a new account in with what creating it proved and
//! anyone who signed up already through Keyring's pipeline, as its docs'
//! "Signing Up With a Provider" example does.

use crate::support;

use std::sync::Arc;

use laravel::Application;
use laravel::auth::{Auth, UserProvider};
use laravel::db;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::notification;
use laravel::session::Session;
use laravel::testing::prelude::*;
use laravel_keyring::config::EmailCodes;
use laravel_keyring::notifications::{NoticeKind, SecurityNotice};
use laravel_keyring::pipeline::{self, Context, Flow, Handling, Step};
use laravel_keyring::risk::{Assessing, Assessment, Finding, Signal};
use laravel_keyring::sign_in::{self, SignInWith, Verified};
use laravel_keyring::sso::{self, AuthorizationRequest, Identity, IdentityProvider, SsoProvider};
use laravel_keyring::{KeyringConfig, KeyringServiceProvider, Requirement, policy};
use serde_json::{Map, Value, json};

use self::support::passkey::VirtualPasskey;
use self::support::{Browser, MORPH_CLASS, PASSWORD, User, Users, code, totp, user};

const ISSUER: &str = "https://acme.test";
const NEW: &str = "new@example.test";

/// A provider of the application's own: `?code=good&sub=...` comes back as
/// whoever `sub` names, with a verified address.
struct Acme;

impl IdentityProvider for Acme {
    fn name(&self) -> &str {
        "acme"
    }

    fn label(&self) -> String {
        "Acme".to_owned()
    }

    async fn authorization_url(&self, request: &AuthorizationRequest) -> laravel::Result<String> {
        Ok(format!("{ISSUER}/authorize?state={}", request.state))
    }

    async fn identify(
        &self,
        request: &AuthorizationRequest,
        query: &Map<String, Value>,
    ) -> laravel::Result<Identity> {
        let subject = query.get("sub").and_then(Value::as_str).unwrap_or_default();

        Ok(Identity {
            email: Some(NEW.to_owned()),
            email_verified: true,
            ..Identity::new(request, "acme", ISSUER, subject)
        })
    }
}

/// Always finds a critical risk.
#[derive(Debug)]
struct Critical;

impl Signal for Critical {
    fn assess<'a>(&'a self, _: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move { Ok(Some(Finding::new("always", 90, "Always."))) })
    }
}

fn app() -> Application {
    app_with(|_| {}, |provider| provider)
}

fn app_with(
    keyring: impl FnOnce(&mut KeyringConfig) + 'static,
    provider: impl FnOnce(KeyringServiceProvider<Users>) -> KeyringServiceProvider<Users>,
) -> Application {
    let app = support::configure_with(
        move |config: &mut KeyringConfig| {
            config.features.sso = true;
            config.sso.extend("acme", |_| Ok(Acme));
            config
                .sso
                .providers
                .push(SsoProvider::custom("acme", "acme", "client", None));
            keyring(config);
        },
        provider,
    )
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.get("/sign-up/acme", start);
            route.get("/sign-up/acme/callback", callback);
            route.post("/partner/login", partner);
            route.post("/partner/passkey", partner_passkey);
            route.post("/partner/sso", partner_sso);
            route.post("/sign-in-as", sign_in_as);
        });
    })
    .create();
    app.freeze_second();
    app
}

/// Off to the provider to sign up, "remember me" kept with the request
/// when `?remember` asks for it.
async fn start(session: Session, request: Request) -> laravel::Result<Response> {
    let mut data = Map::new();
    data.insert(
        "remember".to_owned(),
        json!(
            request
                .uri()
                .query()
                .unwrap_or_default()
                .contains("remember")
        ),
    );

    let url = sso::start(
        &session,
        "acme",
        "sign-up",
        &sso::redirect_uri("/sign-up/acme/callback"),
        sso::StartOptions {
            data,
            ..sso::StartOptions::default()
        },
    )
    .await?;

    Ok(Json(json!({ "url": url })).into_response())
}

/// The sign-up callback, as the PHP package's docs write it: someone who
/// signed up already signs in through the pipeline, and a new account is
/// created, linked and signed in with what creating it proved.
async fn callback(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let identity = sso::complete(&session, &request, "acme").await?;

    if identity.request.purpose != "sign-up" {
        return Err(laravel::abort(404));
    }

    let remember = identity.request.data.get("remember") == Some(&Value::Bool(true));

    if sso::linked(&identity).await?.is_some() {
        return sign_in::attempt(
            &auth,
            &session,
            &request,
            SignInWith::Sso { identity, remember },
        )
        .await;
    }

    let id = support::user_without_password(NEW).await?;
    let user = Users.find(&id).await?.expect("the new user");
    let link = sso::link_new_account(&user, &identity).await?;

    let alerts = sign_in::as_user(
        &auth,
        &session,
        &request,
        &user,
        &[Verified::authenticator(link)],
        remember,
    )
    .await?;

    Ok(Json(json!({ "signedUp": true, "alerts": alerts })).into_response())
}

/// A sign in of the application's own with the password the form sent.
async fn partner(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    sign_in::attempt(&auth, &session, &request, SignInWith::Password).await
}

/// A sign in of the application's own with the passkey's answer the form
/// sent.
async fn partner_passkey(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    sign_in::attempt(&auth, &session, &request, SignInWith::Passkey).await
}

/// A sign in of the application's own with an identity it made up, as Acme
/// would vouch for `taylor`.
async fn partner_sso(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let made_up = AuthorizationRequest {
        provider: "acme".to_owned(),
        purpose: "sign-up".to_owned(),
        redirect_uri: sso::redirect_uri("/sign-up/acme/callback"),
        state: "state".to_owned(),
        nonce: "nonce".to_owned(),
        code_verifier: "verifier".to_owned(),
        expires_at: i64::MAX,
        data: Map::new(),
        max_age: None,
        created_at: 0,
        login_hint: None,
    };
    let identity = Identity::new(&made_up, "acme", ISSUER, "taylor");

    sign_in::attempt(
        &auth,
        &session,
        &request,
        SignInWith::Sso {
            identity,
            remember: false,
        },
    )
    .await
}

/// Sign in `user` with the `link` given, or the password without one.
async fn sign_in_as(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let input: Map<String, Value> = request.parse()?;
    let id = input["user"].as_i64().unwrap_or_default();
    let user = Users.find(&id).await?.expect("the user");
    let verified = match input.get("link").and_then(Value::as_str) {
        Some(link) => Verified::authenticator(link),
        None => Verified::password(),
    };

    sign_in::as_user(&auth, &session, &request, &user, &[verified], false).await?;

    Ok(Json(json!({ "signedIn": true })).into_response())
}

/// Through the sign-up route as `subject`, from `path`.
async fn through(browser: &mut Browser<'_>, path: &str, subject: &str) {
    let url = browser.get(path).await.json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let state = url::Url::parse(&url)
        .expect("a URL")
        .query_pairs()
        .find(|(key, _)| key == "state")
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default();

    browser
        .get(&format!(
            "/sign-up/acme/callback?state={state}&code=good&sub={subject}"
        ))
        .await;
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

async fn new_user() -> laravel::Result<User> {
    let id: i64 = db::query!("SELECT id FROM users WHERE email = {NEW}")
        .scalar()
        .await?
        .expect("the new user");

    Ok(Users.find(&id).await?.expect("the new user"))
}

#[laravel::test(app = app)]
async fn a_new_account_is_signed_in_with_what_creating_it_proved(
    app: Application,
) -> laravel::Result<()> {
    let notifications = notification::fake();
    let mut browser = Browser::new(&app, "Mozilla/5.0 (Windows NT 10.0) Firefox/140.0");

    through(&mut browser, "/sign-up/acme", "taylor").await;
    browser
        .last()
        .assert_ok()
        .assert_json_path("signedUp", true)
        .assert_json_path("alerts", json!([]));
    assert!(browser.signed_in().await);

    // As every sign in: a session in the registry at what the link proves,
    // the device, the log and the new device email.
    let level: i64 = db::query!("SELECT assurance FROM keyring_sessions")
        .scalar()
        .await?
        .expect("the session's record");
    assert_eq!(level, 1);
    let devices: i64 = db::query!("SELECT COUNT(*) FROM keyring_devices")
        .scalar()
        .await?
        .unwrap_or_default();
    assert_eq!(devices, 1);
    let logged = logged().await?;
    assert!(logged.contains(&"signed_in".to_owned()), "{logged:?}");
    assert!(logged.contains(&"new_device".to_owned()), "{logged:?}");
    notifications.assert_sent_to_where::<SecurityNotice>(&new_user().await?, |sent| {
        sent.notification().kind == NoticeKind::NewDevice
    });

    // The sign up counts as a fresh verification, though the link's
    // provider's sign ins never do: long enough to add a password or a
    // passkey.
    let options = browser.post("/user/authenticators/totp", json!({})).await;
    assert_eq!(options.status(), 200, "{:?}", options.json());

    Ok(())
}

#[laravel::test(app = app)]
async fn someone_who_signed_up_already_signs_in_through_the_pipeline(
    app: Application,
) -> laravel::Result<()> {
    let mut signing_up = Browser::new(&app, "Browser 1");
    through(&mut signing_up, "/sign-up/acme", "taylor").await;
    signing_up.last().assert_json_path("signedUp", true);

    let mut browser = Browser::new(&app, "Browser 2");
    through(&mut browser, "/sign-up/acme", "taylor").await;
    browser
        .last()
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(browser.signed_in().await);

    // Signed in as Keyring's own button would: the link verified.
    let logged = logged().await?;
    assert_eq!(
        logged.iter().filter(|kind| *kind == "signed_in").count(),
        2,
        "{logged:?}"
    );

    Ok(())
}

fn emailed_codes_beside_a_password() -> Application {
    app_with(
        |keyring| keyring.email_codes = Some(EmailCodes::as_sign_in()),
        |provider| provider,
    )
}

fn without_passwords() -> Application {
    app_with(
        |keyring| {
            keyring.factors.password = false;
            keyring.email_codes = Some(EmailCodes::as_sign_in());
        },
        |provider| provider,
    )
}

/// Every user has the emailed code while codes sign in, without adding
/// it, so a new account isn't refused for it, with passwords or without,
/// as the PHP package's example links it.
#[laravel::test(app = emailed_codes_beside_a_password)]
async fn a_new_account_signs_up_while_emailed_codes_sign_in_beside_a_password(
    app: Application,
) -> laravel::Result<()> {
    signs_up_and_in_again(&app).await
}

#[laravel::test(app = without_passwords)]
async fn a_new_account_signs_up_without_passwords(app: Application) -> laravel::Result<()> {
    signs_up_and_in_again(&app).await
}

/// A new account signs up and is signed in, and signs in through the
/// pipeline once it has.
async fn signs_up_and_in_again(app: &Application) -> laravel::Result<()> {
    let mut signing_up = Browser::new(app, "Browser 1");
    through(&mut signing_up, "/sign-up/acme", "taylor").await;
    signing_up
        .last()
        .assert_ok()
        .assert_json_path("signedUp", true);
    assert!(signing_up.signed_in().await);
    let links: i64 = db::query!("SELECT COUNT(*) FROM keyring_authenticators WHERE factor = 'sso'")
        .scalar()
        .await?
        .unwrap_or_default();
    assert_eq!(links, 1);

    // Signed up already, it signs in through the pipeline.
    let mut browser = Browser::new(app, "Browser 2");
    through(&mut browser, "/sign-up/acme", "taylor").await;
    browser
        .last()
        .assert_ok()
        .assert_json_path("status", "authenticated");

    Ok(())
}

/// While codes sign in, the emailed code doesn't count, but everything
/// else does: a password, read as it's stored now, and having signed in
/// before, with nothing else stored.
#[laravel::test(app = emailed_codes_beside_a_password)]
async fn a_user_who_isnt_new_is_still_refused_beside_a_password(
    app: Application,
) -> laravel::Result<()> {
    refuses_whoever_isnt_new().await?;

    // Loaded before a password was saved: the stored one counts.
    let id = support::user_without_password("loaded@example.test").await?;
    let loaded = Users.find(&id).await?.expect("the user");
    let hash = laravel::hash::make(PASSWORD).await?;
    let hash = hash.as_str();
    db::query!("UPDATE users SET password = {hash} WHERE id = {id}")
        .update()
        .await?;
    assert_refused(&loaded, "loaded").await;

    // Signed in with a password, which then went: the session's record
    // stays.
    let id = user("signed-in@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post("/sign-in-as", json!({ "user": id }))
        .await
        .assert_ok();
    db::query!("UPDATE users SET password = NULL WHERE id = {id}")
        .update()
        .await?;
    let signed_in = Users.find(&id).await?.expect("the user");
    assert_refused(&signed_in, "signed-in").await;

    // A session the PHP side wrote under another connection's name for the
    // same table.
    let id = support::user_without_password("elsewhere@example.test").await?;
    let (record, user_id) = (
        laravel::str::ulid().to_string().to_lowercase(),
        id.to_string(),
    );
    let at = laravel::now().timestamp().as_second();
    db::query!(
        "INSERT INTO keyring_sessions (id, user_id, user_type, guard, authenticated_at,
            last_activity_at, expires_at, revoked_at)
        VALUES ({record}, {user_id}, 'elsewhere:users', 'web', {at}, {at}, {at}, {at})"
    )
    .insert()
    .await?;
    assert_refused(&Users.find(&id).await?.expect("the user"), "elsewhere").await;

    assert_eq!(links().await?, 0);

    Ok(())
}

#[laravel::test(app = without_passwords)]
async fn a_user_who_isnt_new_is_still_refused_without_passwords(
    _app: Application,
) -> laravel::Result<()> {
    refuses_whoever_isnt_new().await?;
    assert_eq!(links().await?, 0);

    Ok(())
}

fn sessions_in_the_cache() -> Application {
    app_with(
        |keyring| {
            keyring.sessions.driver = "cache".to_owned();
            keyring.email_codes = Some(EmailCodes::as_sign_in());
        },
        |provider| provider,
    )
}

/// With the cache registry, a user signed in now isn't new either.
#[laravel::test(app = sessions_in_the_cache)]
async fn a_user_signed_in_is_refused_with_sessions_in_the_cache(
    app: Application,
) -> laravel::Result<()> {
    // Signed in with a password, which then went.
    let id = user("signed-in@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post("/sign-in-as", json!({ "user": id }))
        .await
        .assert_ok();
    db::query!("UPDATE users SET password = NULL WHERE id = {id}")
        .update()
        .await?;
    let records: i64 = db::query!("SELECT COUNT(*) FROM keyring_sessions")
        .scalar()
        .await?
        .unwrap_or_default();
    assert_eq!(records, 0, "the cache keeps the sessions");
    // Only the session counts here, not the browser it signed in from.
    db::query!("DELETE FROM keyring_devices WHERE authenticatable_id = {id}")
        .delete()
        .await?;

    assert_refused(&Users.find(&id).await?.expect("the user"), "signed-in").await;
    assert_eq!(links().await?, 0);

    Ok(())
}

fn refusing_keyless_passwords() -> Application {
    app_with(
        |keyring| keyring.email_codes = Some(EmailCodes::as_sign_in()),
        |provider| provider.allow_passwords_when(|user: &User| !user.email.starts_with("keyless@")),
    )
}

/// A stored password counts though the app turns it off for the user now:
/// saying yes again would bring it back.
#[laravel::test(app = refusing_keyless_passwords)]
async fn a_password_the_app_turns_off_still_counts(_app: Application) -> laravel::Result<()> {
    let id = user("keyless@example.test").await?;

    assert_refused(&Users.find(&id).await?.expect("the user"), "keyless").await;
    assert_eq!(links().await?, 0);

    Ok(())
}

/// An emailed code saved while codes were a step after the password is
/// left aside while they sign in, so it doesn't stop the link.
#[laravel::test(app = without_passwords)]
async fn a_stored_emailed_code_doesnt_stop_the_link(_app: Application) -> laravel::Result<()> {
    let id = support::user_without_password("taylor@example.test").await?;
    let (row, now, meta) = (
        laravel::str::ulid().to_string().to_lowercase(),
        laravel::now(),
        json!({}),
    );
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, meta,
                confirmed_at, created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'email-code', 'Email', NULL, {meta}, {now}, {now},
            {now})"
    )
    .insert()
    .await?;
    let user = Users.find(&id).await?.expect("the user");
    let request = AuthorizationRequest {
        provider: "acme".into(),
        purpose: "sign-up".into(),
        redirect_uri: String::new(),
        state: String::new(),
        nonce: String::new(),
        code_verifier: String::new(),
        expires_at: 0,
        data: Map::new(),
        max_age: None,
        created_at: 0,
        login_hint: None,
    };

    sso::link_new_account(&user, &Identity::new(&request, "acme", ISSUER, "taylor")).await?;
    assert_eq!(links().await?, 1);

    Ok(())
}

/// A stored authenticator app or passkey, a session record (ended or not)
/// or a device: each is refused.
async fn refuses_whoever_isnt_new() -> laravel::Result<()> {
    let id = support::user_without_password("totp@example.test").await?;
    totp(id, MORPH_CLASS).await?;
    assert_refused(&Users.find(&id).await?.expect("the user"), "totp").await;

    let id = support::user_without_password("passkey@example.test").await?;
    let (row, now, meta) = (
        laravel::str::ulid().to_string().to_lowercase(),
        laravel::now(),
        json!({}),
    );
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, meta, credential_id,
                confirmed_at, created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'passkey', 'Passkey', 'encrypted', {meta}, {row}, {now},
            {now}, {now})"
    )
    .insert()
    .await?;
    assert_refused(&Users.find(&id).await?.expect("the user"), "passkey").await;

    let id = support::user_without_password("session@example.test").await?;
    let (record, user_id, user_type) = (
        laravel::str::ulid().to_string().to_lowercase(),
        id.to_string(),
        support::session_user_type(),
    );
    let at = laravel::now().timestamp().as_second();
    db::query!(
        "INSERT INTO keyring_sessions (id, user_id, user_type, guard, authenticated_at,
            last_activity_at, expires_at, revoked_at)
        VALUES ({record}, {user_id}, {user_type}, 'web', {at}, {at}, {at}, {at})"
    )
    .insert()
    .await?;
    assert_refused(&Users.find(&id).await?.expect("the user"), "session").await;

    let id = support::user_without_password("device@example.test").await?;
    let row = laravel::str::ulid().to_string().to_lowercase();
    db::query!(
        "INSERT INTO keyring_devices
            (id, authenticatable_type, authenticatable_id, token_hash, last_seen_at, created_at,
                updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, {row}, {now}, {now}, {now})"
    )
    .insert()
    .await?;
    assert_refused(&Users.find(&id).await?.expect("the user"), "device").await;

    Ok(())
}

/// Linking the provider's account as `subject` to the user is refused as a
/// user who isn't new.
async fn assert_refused(user: &User, subject: &str) {
    let request = AuthorizationRequest {
        provider: "acme".into(),
        purpose: "sign-up".into(),
        redirect_uri: String::new(),
        state: String::new(),
        nonce: String::new(),
        code_verifier: String::new(),
        expires_at: 0,
        data: Map::new(),
        max_age: None,
        created_at: 0,
        login_hint: None,
    };
    let identity = Identity::new(&request, "acme", ISSUER, subject);

    let refused = sso::link_new_account(user, &identity).await;

    assert!(
        refused
            .as_ref()
            .is_err_and(|error| matches!(error.downcast_ref(), Some(sso::LinkRefused::NotNew))),
        "linking {subject} answered {refused:?}"
    );
}

/// How many links there are.
async fn links() -> laravel::Result<i64> {
    Ok(
        db::query!("SELECT COUNT(*) FROM keyring_authenticators WHERE factor = 'sso'")
            .scalar()
            .await?
            .unwrap_or_default(),
    )
}

fn second_factor() -> Application {
    app_with(
        |_| {},
        |provider| provider.policy(|_: &User, _: &policy::Attempt| Requirement::aal2()),
    )
}

#[laravel::test(app = second_factor)]
async fn a_policy_asking_for_a_second_factor_turns_it_into_the_challenge(
    app: Application,
) -> laravel::Result<()> {
    let mut signing_up = Browser::new(&app, "Browser 1");
    through(&mut signing_up, "/sign-up/acme", "taylor").await;
    totp(new_user().await?.id, MORPH_CLASS).await?;

    let mut browser = Browser::new(&app, "Browser 2");
    through(&mut browser, "/sign-up/acme", "taylor").await;
    browser
        .last()
        .assert_status(202)
        .assert_json_path("status", "challenge");
    assert!(!browser.signed_in().await);

    // The challenge carries it on, as for Keyring's own sign ins.
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    assert!(browser.signed_in().await);

    Ok(())
}

fn risky() -> Application {
    app_with(
        |keyring| keyring.risk.signals = vec![Arc::new(Critical)],
        |provider| provider,
    )
}

#[laravel::test(app = risky)]
async fn risk_refuses_it_as_a_wrong_password_would_be(app: Application) -> laravel::Result<()> {
    let mut signing_up = Browser::new(&app, "Browser 1");
    through(&mut signing_up, "/sign-up/acme", "taylor").await;
    // A new account isn't assessed: nothing outside the pipeline is.
    signing_up.last().assert_ok();

    let mut browser = Browser::new(&app, "Browser 2");
    through(&mut browser, "/sign-up/acme", "taylor").await;
    let answer = browser.last();
    answer.assert_unprocessable();
    assert_eq!(
        answer.json()["errors"]["email"][0],
        "These credentials do not match our records."
    );
    assert!(!browser.signed_in().await);
    assert!(logged().await?.contains(&"risk_denied".to_owned()));

    Ok(())
}

#[laravel::test(app = app)]
async fn remember_me_carries_on_either_way(app: Application) -> laravel::Result<()> {
    let mut signing_up = Browser::new(&app, "Browser 1");
    through(&mut signing_up, "/sign-up/acme?remember=1", "taylor").await;
    signing_up.last().assert_ok();
    assert!(signing_up.cookie("remember_web").is_some());
    assert!(signing_up.cookie("remembered_session").is_some());

    let mut browser = Browser::new(&app, "Browser 2");
    through(&mut browser, "/sign-up/acme?remember=1", "taylor").await;
    browser.last().assert_ok();
    assert!(browser.cookie("remember_web").is_some());
    assert!(browser.cookie("remembered_session").is_some());

    for browser in [&mut signing_up, &mut browser] {
        let listed = browser.get("/user/sessions").await.json();
        assert_eq!(listed["sessions"][0]["remembered"], true);
    }

    let mut forgetting = Browser::new(&app, "Browser 3");
    through(&mut forgetting, "/sign-up/acme", "taylor").await;
    forgetting.last().assert_ok();
    assert!(forgetting.cookie("remember_web").is_none());

    Ok(())
}

#[laravel::test(app = app)]
async fn the_password_signs_in_from_a_route_of_the_applications_own(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post(
            "/partner/login",
            json!({ "email": "taylor@example.test", "password": "wrong" }),
        )
        .await
        .assert_unprocessable();
    assert!(!browser.signed_in().await);

    browser
        .post(
            "/partner/login",
            json!({ "email": "taylor@example.test", "password": PASSWORD }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(browser.signed_in().await);
    let logged = logged().await?;
    assert!(logged.contains(&"signed_in".to_owned()), "{logged:?}");

    Ok(())
}

#[laravel::test(app = app)]
async fn only_the_users_own_sign_in_methods_count(app: Application) -> laravel::Result<()> {
    let mut signing_up = Browser::new(&app, "Browser 1");
    through(&mut signing_up, "/sign-up/acme", "taylor").await;
    let link: String = db::query!("SELECT id FROM keyring_authenticators")
        .scalar()
        .await?
        .expect("the link");

    let other = user("someone@example.test").await?;

    // Someone else's link, and a password the new account doesn't have.
    let mut browser = Browser::new(&app, "Browser 2");
    browser
        .post("/sign-in-as", json!({ "user": other, "link": link }))
        .await
        .assert_status(500);
    assert!(!browser.signed_in().await);
    let new = new_user().await?.id;
    browser
        .post("/sign-in-as", json!({ "user": new }))
        .await
        .assert_status(500);
    assert!(!browser.signed_in().await);

    // Their own is fine.
    browser
        .post("/sign-in-as", json!({ "user": new, "link": link }))
        .await
        .assert_ok();
    assert!(browser.signed_in().await);

    Ok(())
}

/// Takes the user's passkeys off the account between their proof and the
/// sign in, as a removal from another session that saved meanwhile would.
#[derive(Debug)]
struct TakeOffPasskeys;

impl Step for TakeOffPasskeys {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            if context.factor == "passkey" {
                db::query!("DELETE FROM keyring_authenticators WHERE factor = 'passkey'")
                    .delete()
                    .await?;
            }

            Ok(Flow::Next)
        })
    }
}

/// Changes the user's password between their proof and the sign in, as a
/// reset from another browser that saved meanwhile would.
#[derive(Debug)]
struct ChangePassword;

impl Step for ChangePassword {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            if context.factor == "password" {
                let hash = laravel::hash::make("a new password entirely").await?;
                let hash = hash.as_str();

                db::query!("UPDATE users SET password = {hash}")
                    .update()
                    .await?;
            }

            Ok(Flow::Next)
        })
    }
}

fn changing_meanwhile() -> Application {
    app_with(
        |_| {},
        |provider| {
            provider.pipeline(|steps| {
                steps
                    .after(pipeline::RESOLVE_DEVICE, TakeOffPasskeys)
                    .after(pipeline::RESOLVE_DEVICE, ChangePassword)
            })
        },
    )
}

/// The session records that haven't ended.
async fn live_records() -> laravel::Result<i64> {
    Ok(
        db::query!("SELECT COUNT(*) FROM keyring_sessions WHERE revoked_at IS NULL")
            .scalar::<i64>()
            .await?
            .unwrap_or_default(),
    )
}

#[laravel::test(app = changing_meanwhile)]
async fn a_passkey_taken_off_while_it_signed_in_signs_nobody_in(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    let answer = browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await;

    answer.assert_unprocessable();
    assert_eq!(
        answer.json()["errors"]["email"][0],
        "These credentials do not match our records."
    );
    assert!(!browser.signed_in().await);
    assert_eq!(live_records().await?, 0);

    Ok(())
}

#[laravel::test(app = changing_meanwhile)]
async fn a_password_changed_while_it_signed_in_signs_nobody_in(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // From the application's own route and Keyring's alike.
    for path in ["/partner/login", "/login"] {
        let answer = browser
            .post(
                path,
                json!({ "email": "taylor@example.test", "password": PASSWORD }),
            )
            .await;

        answer.assert_unprocessable();
        assert_eq!(
            answer.json()["errors"]["email"][0],
            "These credentials do not match our records."
        );
        assert!(!browser.signed_in().await);
        assert_eq!(live_records().await?, 0);

        // The step changed it again: put it back for the next.
        let hash = laravel::hash::make(PASSWORD).await?;
        let hash = hash.as_str();
        db::query!("UPDATE users SET password = {hash}")
            .update()
            .await?;
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn a_browser_is_answered_as_keyrings_own_routes_answer_it(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let form = laravel::url::to("/partner");
    let mut browser = Browser::new(&app, "Browser 1");

    // A refusal goes back with the error.
    let request = app
        .post("/partner/login")
        .header("referer", &form)
        .form(json!({ "email": "taylor@example.test", "password": "wrong" }));
    browser
        .send_for_page(request)
        .await
        .assert_redirect_to(&form)
        .assert_session_where("errors", |errors: Value| {
            errors["default"]["email"][0].is_string()
        });

    // Signed in, on to home.
    let request = app
        .post("/partner/login")
        .header("referer", &form)
        .form(json!({ "email": "taylor@example.test", "password": PASSWORD }));
    browser
        .send_for_page(request)
        .await
        .assert_redirect_to(laravel::url::to(&KeyringConfig::default().home));
    assert!(browser.signed_in().await);

    // Signed in already: home, signing nobody else in.
    browser
        .post(
            "/partner/login",
            json!({ "email": "taylor@example.test", "password": PASSWORD }),
        )
        .await
        .assert_redirect_to(laravel::url::to(&KeyringConfig::default().home));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_browser_with_a_second_factor_to_prove_goes_on_to_the_challenge(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let request = app
        .post("/partner/login")
        .form(json!({ "email": "taylor@example.test", "password": PASSWORD }));
    browser
        .send_for_page(request)
        .await
        .assert_redirect_to(laravel::url::to("/login/challenge"));
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_lockout_sends_a_browser_back_with_the_error(app: Application) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let form = laravel::url::to("/partner");
    let mut browser = Browser::new(&app, "Browser 1");

    for _ in 0..5 {
        let request = app
            .post("/partner/login")
            .header("referer", &form)
            .form(json!({ "email": "taylor@example.test", "password": "not the password" }));
        browser
            .send_for_page(request)
            .await
            .assert_redirect_to(&form);
    }

    // A JSON client is told 429; a browser goes back, as on Keyring's routes.
    let request = app
        .post("/partner/login")
        .header("referer", &form)
        .form(json!({ "email": "taylor@example.test", "password": PASSWORD }));
    browser
        .send_for_page(request)
        .await
        .assert_redirect_to(&form)
        .assert_session_where("errors", |errors: Value| {
            errors["default"]["email"][0]
                .as_str()
                .is_some_and(|message| message.starts_with("Too many"))
        });
    assert!(!browser.signed_in().await);

    browser
        .post(
            "/partner/login",
            json!({ "email": "taylor@example.test", "password": PASSWORD }),
        )
        .await
        .assert_status(429);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_signs_in_from_a_route_of_the_applications_own(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/partner/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(browser.signed_in().await);
    let logged = logged().await?;
    assert!(logged.contains(&"signed_in".to_owned()), "{logged:?}");

    Ok(())
}

fn without_sso() -> Application {
    app_with(|keyring| keyring.features.sso = false, |provider| provider)
}

#[laravel::test(app = without_sso)]
async fn an_identity_signs_nobody_in_with_single_sign_on_off(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post("/partner/sso", json!({}))
        .await
        .assert_status(404);
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn an_identity_nobody_linked_is_refused_as_a_wrong_password(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = browser.post("/partner/sso", json!({})).await;
    answer.assert_unprocessable();
    assert_eq!(
        answer.json()["errors"]["email"][0],
        "These credentials do not match our records."
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn an_account_another_user_type_linked_is_taken_and_signs_nobody_in(
    app: Application,
) -> laravel::Result<()> {
    let credential = sso::credential_id(ISSUER, "taylor");
    let now = laravel::time::tz::Offset::UTC.to_datetime(laravel::now().timestamp());
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id, confirmed_at, created_at, updated_at)
        VALUES ('01JTAKENBYANADMIN000000000', 'App\\Models\\Admin', 1, 'sso', 'Acme', {credential}, {now}, {now}, {now})"
    )
    .insert()
    .await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // Linked, as `SingleSignOn::linked()` finds it whoever it's for, so the
    // sign-up route signs in rather than making an account, and the sign in
    // finds nobody of this type.
    through(&mut browser, "/sign-up/acme", "taylor").await;
    browser.last().assert_unprocessable();
    assert!(!browser.signed_in().await);
    let made: i64 = db::query!("SELECT COUNT(*) FROM users")
        .scalar()
        .await?
        .unwrap_or_default();
    assert_eq!(made, 0);

    Ok(())
}

#[laravel::test(app = app)]
async fn the_password_counts_for_a_user_who_has_one(app: Application) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post("/sign-in-as", json!({ "user": id }))
        .await
        .assert_ok();
    assert!(browser.signed_in().await);
    let level: i64 = db::query!("SELECT assurance FROM keyring_sessions")
        .scalar()
        .await?
        .expect("the session's record");
    assert_eq!(level, 1);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_new_sign_in_forgets_the_one_half_done(app: Application) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_status(202);
    browser.get("/login/challenge").await.assert_ok();

    browser
        .post(
            "/partner/login",
            json!({ "email": "taylor@example.test", "password": "wrong" }),
        )
        .await
        .assert_unprocessable();

    // Nothing pending to answer any more.
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await;
    assert!(!browser.last().status().is_success());
    assert!(!browser.signed_in().await);

    Ok(())
}

fn impersonating() -> Application {
    app_with(
        |keyring| {
            keyring.features.impersonation = true;
            keyring.impersonation.requires_aal2 = false;
            keyring.impersonation.fresh_for = None;
        },
        |provider| {
            provider.allow_impersonation_when(|impersonator: &User, _: &User| {
                impersonator.email.starts_with("admin")
            })
        },
    )
}

#[laravel::test(app = impersonating)]
async fn nobody_is_signed_in_over_an_impersonation(app: Application) -> laravel::Result<()> {
    user("admin@example.test").await?;
    let taylor = user("taylor@example.test").await?;
    let jess = user("jess@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .sign_in("admin@example.test", PASSWORD)
        .await
        .assert_ok();
    browser
        .post(&format!("/impersonate/{taylor}"), json!({}))
        .await
        .assert_ok();

    // As Keyring's routes refuse what only the user should do.
    browser
        .post("/sign-in-as", json!({ "user": jess }))
        .await
        .assert_status(403)
        .assert_json_path("status", "impersonating");

    Ok(())
}
