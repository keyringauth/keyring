//! Signing someone in from the application's own routes, as the PHP
//! package's `Keyring::attempt()` and `SignIn::as()`: its own sign-up
//! callback, which signs a new account in with what creating it proved and
//! anyone who signed up already through Keyring's pipeline, as its docs'
//! "Signing Up With a Provider" example does.

mod support;

use std::sync::Arc;

use laravel::Application;
use laravel::auth::{Auth, UserProvider};
use laravel::db;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::notification;
use laravel::session::Session;
use laravel_keyring::notifications::{NoticeKind, SecurityNotice};
use laravel_keyring::risk::{Assessing, Assessment, Finding, Signal};
use laravel_keyring::sign_in::{self, SignInWith, Verified};
use laravel_keyring::sso::{self, AuthorizationRequest, Identity, IdentityProvider, SsoProvider};
use laravel_keyring::{KeyringConfig, KeyringServiceProvider, Requirement, policy};
use serde_json::{Map, Value, json};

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
