//! Single sign-on drivers of the application's own, as the PHP package's
//! `Keyring::sso()->extend()`, and starting and finishing a sign in at a
//! provider for a purpose of the application's own, as its
//! `Keyring::sso()->start()` and `complete()`.

mod support;

use laravel::Application;
use laravel::db;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::session::Session;
use laravel_keyring::KeyringConfig;
use laravel_keyring::sso::{
    self, AuthorizationRequest, Identity, IdentityProvider, SsoFailed, SsoFailure, SsoFreshness,
    SsoProvider, StartOptions,
};
use serde_json::{Map, Value, json};

use self::support::{Browser, MORPH_CLASS, user};

const EMAIL: &str = "taylor@example.test";
const ISSUER: &str = "https://acme.test";

/// A provider of the application's own: it sends the user to acme.test,
/// and takes `?code=good&sub=...` back as whoever `sub` names. What it's
/// built with says the name it reports and whether it can reauthenticate.
struct Acme {
    name: String,
    reauthenticates: bool,
}

impl IdentityProvider for Acme {
    fn name(&self) -> &str {
        &self.name
    }

    fn label(&self) -> String {
        "Acme".to_owned()
    }

    fn supports_reauthentication(&self) -> bool {
        self.reauthenticates
    }

    async fn authorization_url(&self, request: &AuthorizationRequest) -> laravel::Result<String> {
        Ok(format!(
            "{ISSUER}/authorize?state={}&code_challenge={}&redirect_uri={}",
            request.state,
            request.code_challenge(),
            request.redirect_uri
        ))
    }

    async fn identify(
        &self,
        request: &AuthorizationRequest,
        query: &Map<String, Value>,
    ) -> laravel::Result<Identity> {
        if query.get("code").and_then(Value::as_str) != Some("good") {
            return Err(
                SsoFailed::because(SsoFailure::ExchangeFailed, "The code was refused.").into(),
            );
        }

        Ok(Identity {
            request: request.clone(),
            provider: self.name.clone(),
            issuer: ISSUER.to_owned(),
            subject: query
                .get("sub")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            email: Some(EMAIL.to_owned()),
            email_verified: true,
            name: None,
            auth_time: None,
            amr: Vec::new(),
            acr: None,
            claims: Map::new(),
        })
    }
}

/// `acme` with the driver registered, and the providers that can't be
/// built beside it: one reporting another name, one asked to
/// reauthenticate that can't, and one whose driver nobody registered.
fn acme() -> Application {
    let app = support::configure(|keyring: &mut KeyringConfig| {
        keyring.features.sso = true;
        keyring.sso.extend("acme", |provider| {
            Ok(Acme {
                name: provider
                    .options
                    .get("reports")
                    .and_then(Value::as_str)
                    .unwrap_or(&provider.name)
                    .to_owned(),
                reauthenticates: false,
            })
        });
        keyring
            .sso
            .providers
            .push(SsoProvider::custom("acme", "acme", "client", None));

        let mut misnamed = SsoProvider::custom("misnamed", "acme", "client", None);
        misnamed
            .options
            .insert("reports".to_owned(), json!("someone-else"));
        keyring.sso.providers.push(misnamed);

        keyring.sso.providers.push(SsoProvider {
            freshness: Some(SsoFreshness::Reauthenticate),
            ..SsoProvider::custom("stale", "acme", "client", None)
        });
        keyring
            .sso
            .providers
            .push(SsoProvider::custom("unknown", "nobody", "client", None));
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.get("/sign-up/{provider}", sign_up);
            route.get("/sign-up/{provider}/callback", signed_up);
        });
    })
    .create();
    app.freeze_second();
    app
}

/// The application's own route that sends the user to the provider, for
/// its own purpose, with data of its own. `?max_age` asks for a recent
/// sign in.
async fn sign_up(session: Session, request: Request) -> laravel::Result<Response> {
    let provider = request.route("provider").unwrap_or_default().to_owned();
    let mut data = Map::new();
    data.insert("plan".to_owned(), json!("pro"));
    let max_age = request
        .uri()
        .query()
        .and_then(|query| query.strip_prefix("max_age="))
        .and_then(|max_age| max_age.parse().ok());

    let url = sso::start(
        &session,
        &provider,
        "sign-up",
        &laravel::url::to(&format!("/sign-up/{provider}/callback")),
        StartOptions {
            data,
            max_age,
            ..StartOptions::default()
        },
    )
    .await?;

    Ok(Json(json!({ "url": url })).into_response())
}

/// The application's own callback: who the provider vouched for, or why
/// it didn't.
async fn signed_up(session: Session, request: Request) -> laravel::Result<Response> {
    let provider = request.route("provider").unwrap_or_default().to_owned();

    match sso::complete(&session, &request, &provider).await {
        Ok(identity) => Ok(Json(json!({
            "subject": identity.subject,
            "purpose": identity.request.purpose,
            "data": identity.request.data,
            "credential": sso::credential_id(&identity.issuer, &identity.subject),
        }))
        .into_response()),
        Err(error) => match error.downcast_ref::<SsoFailed>() {
            Some(failed) => Ok(Json(json!({ "failed": failed.reason.key() })).into_response()),
            None => Err(error),
        },
    }
}

/// The state in the URL a user was sent to.
fn state_in(url: &str) -> String {
    url::Url::parse(url)
        .expect("a URL")
        .query_pairs()
        .find(|(key, _)| key == "state")
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

/// Link an account at acme.test to the user.
async fn link(user: i64, subject: &str) -> laravel::Result<()> {
    let id = laravel::str::ulid().to_string().to_lowercase();
    let credential = sso::credential_id(ISSUER, subject);
    let meta = json!({ "provider": "acme", "issuer": ISSUER, "subject": subject, "email": null });

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id, meta,
                confirmed_at, created_at, updated_at)
        VALUES ({id}, {MORPH_CLASS}, {user}, 'sso', 'Acme', {credential}, {meta},
            '2026-01-01 00:00:00', '2026-01-01 00:00:00', '2026-01-01 00:00:00')"
    )
    .insert()
    .await?;

    Ok(())
}

#[laravel::test(app = acme)]
async fn a_driver_of_the_applications_own_signs_in_through_keyrings_routes(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    link(id, "taylor").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // Only the providers that can be built are offered, Acme by its label.
    let providers = browser.get("/login").await.json()["props"]["providers"].clone();
    let names: Vec<&str> = providers
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|provider| provider["name"].as_str())
        .collect();
    assert_eq!(names, ["acme"]);
    assert_eq!(providers[0]["label"], "Acme");

    let url = browser.get("/auth/acme/redirect").await.json()["url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        url.starts_with("https://acme.test/authorize?state="),
        "{url}"
    );
    assert!(url.ends_with("/auth/acme/callback"), "{url}");

    browser
        .get(&format!(
            "/auth/acme/callback?state={}&code=good&sub=taylor",
            state_in(&url)
        ))
        .await
        .assert_ok();
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = acme)]
async fn a_provider_that_cant_be_built_fails_its_routes(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    for name in ["misnamed", "stale", "unknown"] {
        browser
            .get(&format!("/auth/{name}/redirect"))
            .await
            .assert_status(500);
    }

    Ok(())
}

#[laravel::test(app = acme)]
async fn the_application_starts_and_finishes_a_sign_in_of_its_own(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    let url = browser.get("/sign-up/acme").await.json()["url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(url.ends_with("/sign-up/acme/callback"), "{url}");
    let state = state_in(&url);

    browser
        .get(&format!(
            "/sign-up/acme/callback?state={state}&code=good&sub=new-user"
        ))
        .await
        .assert_ok()
        .assert_json_path("subject", "new-user")
        .assert_json_path("purpose", "sign-up")
        .assert_json_path("data", json!({ "plan": "pro" }))
        .assert_json_path("credential", sso::credential_id(ISSUER, "new-user"));
    assert!(!browser.signed_in().await);

    // The request is spent once it's back.
    browser
        .get(&format!(
            "/sign-up/acme/callback?state={state}&code=good&sub=new-user"
        ))
        .await
        .assert_ok()
        .assert_json_path("failed", "invalid_state");

    Ok(())
}

#[laravel::test(app = acme)]
async fn keyrings_callback_spends_a_request_of_the_applications_own(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");
    let url = browser.get("/sign-up/acme").await.json()["url"]
        .as_str()
        .unwrap()
        .to_owned();
    let state = state_in(&url);

    browser
        .get(&format!(
            "/auth/acme/callback?state={state}&code=good&sub=taylor"
        ))
        .await
        .assert_not_found();

    browser
        .get(&format!(
            "/sign-up/acme/callback?state={state}&code=good&sub=taylor"
        ))
        .await
        .assert_ok()
        .assert_json_path("failed", "invalid_state");

    Ok(())
}

#[laravel::test(app = acme)]
async fn a_failure_of_the_drivers_comes_back_as_its_reason(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");
    let url = browser.get("/sign-up/acme").await.json()["url"]
        .as_str()
        .unwrap()
        .to_owned();

    browser
        .get(&format!(
            "/sign-up/acme/callback?state={}&code=bad",
            state_in(&url)
        ))
        .await
        .assert_ok()
        .assert_json_path("failed", "exchange_failed");

    Ok(())
}

#[laravel::test(app = acme)]
async fn a_provider_that_cant_reauthenticate_cant_be_asked_for_a_recent_sign_in(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .get("/sign-up/acme?max_age=0")
        .await
        .assert_status(500);
    // A provider nobody configured is nowhere.
    browser.get("/sign-up/nowhere").await.assert_not_found();

    Ok(())
}

/// GitHub's driver replaced with the application's own, as `extend()` can
/// replace one of Keyring's.
fn replacing_github() -> Application {
    let app = support::configure(|keyring: &mut KeyringConfig| {
        keyring.features.sso = true;
        keyring.sso.extend("github", |provider| {
            Ok(Acme {
                name: provider.name.clone(),
                reauthenticates: true,
            })
        });
        keyring
            .sso
            .providers
            .push(SsoProvider::github("github", "client", None));
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = replacing_github)]
async fn one_of_keyrings_drivers_can_be_replaced(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    let providers = browser.get("/login").await.json()["props"]["providers"].clone();
    assert_eq!(providers[0]["label"], "Acme");

    let url = browser.get("/auth/github/redirect").await.json()["url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(url.starts_with("https://acme.test/authorize"), "{url}");

    Ok(())
}
