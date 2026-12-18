//! Single sign-on drivers of the application's own, as the PHP package's
//! `Keyring::sso()->extend()`, and starting and finishing a sign in at a
//! provider for a purpose of the application's own, as its
//! `Keyring::sso()->start()` and `complete()`.

use crate::support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::session::Session;
use laravel::testing::prelude::*;
use laravel_keyring::events::Purpose;
use laravel_keyring::pipeline::{self, Context, Flow, Handling, Step};
use laravel_keyring::sso::{
    self, AuthorizationRequest, Identity, IdentityProvider, SsoFailed, SsoFailure, SsoFreshness,
    SsoProvider, StartOptions,
};
use laravel_keyring::{KeyringConfig, KeyringServiceProvider, Requirement, policy};
use serde_json::{Map, Value, json};

use self::support::{Browser, MORPH_CLASS, PASSWORD, Users, totp, user, user_without_password};

const EMAIL: &str = "taylor@example.test";
const ISSUER: &str = "https://acme.test";

/// A provider of the application's own: it sends the user to acme.test,
/// and takes `?code=good&sub=...` back as whoever `sub` names. What it's
/// built with says the name it reports and whether it can reauthenticate.
/// `&lie=1` has it say it's another provider, which Keyring doesn't take.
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

        let provider = if query.contains_key("lie") {
            "someone-else"
        } else {
            &self.name
        };
        let subject = query.get("sub").and_then(Value::as_str).unwrap_or_default();

        Ok(Identity {
            email: Some(EMAIL.to_owned()),
            email_verified: true,
            ..Identity::new(request, provider, ISSUER, subject)
        })
    }
}

/// Acme built from its entry, reporting the name `options.reports` gives.
fn build_acme(provider: &SsoProvider) -> laravel::Result<Acme> {
    Ok(Acme {
        name: provider
            .options
            .get("reports")
            .and_then(Value::as_str)
            .unwrap_or(&provider.name)
            .to_owned(),
        reauthenticates: false,
    })
}

/// `acme` with the driver registered, `acme-fresh` with it and a config
/// `freshness` of `round_trip` over the driver's `never`, and the providers
/// that can't be built beside them: one reporting another name, one asked
/// to reauthenticate that can't, one whose driver nobody registered, and
/// one whose driver fails to build it.
fn acme() -> Application {
    acme_with(|provider| provider)
}

/// [`acme`], with the provider given more, such as a policy.
fn acme_with(
    provider: impl FnOnce(KeyringServiceProvider<Users>) -> KeyringServiceProvider<Users>,
) -> Application {
    let app = support::configure_with(
        |keyring: &mut KeyringConfig| {
            keyring.features.sso = true;
            keyring.sso.extend("acme", build_acme);
            keyring.sso.extend("failing", |_| -> laravel::Result<Acme> {
                Err(laravel::Error::msg("the driver is down"))
            });
            keyring
                .sso
                .providers
                .push(SsoProvider::custom("acme", "acme", "client", None));
            keyring.sso.providers.push(SsoProvider {
                freshness: Some(SsoFreshness::RoundTrip),
                ..SsoProvider::custom("acme-fresh", "acme", "client", None)
            });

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
            keyring
                .sso
                .providers
                .push(SsoProvider::custom("failing", "failing", "client", None));
        },
        provider,
    )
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
/// the purpose `?purpose` names (`sign-up` without one), with data of its
/// own. `?max_age` asks for a recent sign in.
async fn sign_up(session: Session, request: Request) -> laravel::Result<Response> {
    let provider = request.route("provider").unwrap_or_default().to_owned();
    let query = sso_query(&request);
    let mut data = Map::new();
    data.insert("plan".to_owned(), json!("pro"));

    let url = sso::start(
        &session,
        &provider,
        query.get("purpose").map_or("sign-up", String::as_str),
        &sso::redirect_uri(&format!("/sign-up/{provider}/callback")),
        StartOptions {
            data,
            max_age: query
                .get("max_age")
                .and_then(|max_age| max_age.parse().ok()),
            ..StartOptions::default()
        },
    )
    .await?;

    Ok(Json(json!({ "url": url })).into_response())
}

fn sso_query(request: &Request) -> std::collections::HashMap<String, String> {
    url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
        .into_owned()
        .collect()
}

/// The application's own callback: who the provider vouched for, or why
/// it didn't. `?link` links the account to a new user made for it.
async fn signed_up(session: Session, request: Request) -> laravel::Result<Response> {
    let provider = request.route("provider").unwrap_or_default().to_owned();

    let identity = match sso::complete(&session, &request, &provider).await {
        Ok(identity) => identity,
        Err(error) => {
            return match error.downcast_ref::<SsoFailed>() {
                Some(failed) => Ok(Json(json!({ "failed": failed.reason.key() })).into_response()),
                None => Err(error),
            };
        }
    };

    let linked = if sso_query(&request).contains_key("link") {
        let id = user_without_password("new@example.test").await?;
        let user = Users.find(&id).await?.expect("the new user");

        Some(sso::link_new_account(&user, &identity).await?)
    } else {
        None
    };

    Ok(Json(json!({
        "provider": identity.provider,
        "subject": identity.subject,
        "purpose": identity.request.purpose,
        "data": identity.request.data,
        "linked": linked,
    }))
    .into_response())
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

/// Where a route sends the user, from its JSON.
async fn away(browser: &mut Browser<'_>, path: &str) -> String {
    browser.get(path).await.json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// A user with no password, made with an account at acme.test linked
/// through `provider`, as the sign-up route links one. Returns the user's
/// ID.
async fn signed_up_through(
    browser: &mut Browser<'_>,
    provider: &str,
    subject: &str,
) -> laravel::Result<i64> {
    let url = away(browser, &format!("/sign-up/{provider}")).await;
    browser
        .get(&format!(
            "/sign-up/{provider}/callback?state={}&code=good&sub={subject}&link=1",
            state_in(&url)
        ))
        .await
        .assert_ok();

    Ok(
        db::query!("SELECT id FROM users WHERE email = 'new@example.test'")
            .scalar::<i64>()
            .await?
            .expect("the new user"),
    )
}

/// Sign in through a provider's Keyring routes, as `subject`.
async fn sign_in_through(browser: &mut Browser<'_>, provider: &str, subject: &str) {
    let url = away(browser, &format!("/auth/{provider}/redirect")).await;
    browser
        .get(&format!(
            "/auth/{provider}/callback?state={}&code=good&sub={subject}",
            state_in(&url)
        ))
        .await;
}

#[laravel::test(app = acme)]
async fn a_driver_of_the_applications_own_signs_in_through_keyrings_routes(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    // Only the providers that can be built are offered, Acme by its label.
    let providers = browser.get("/login").await.json()["props"]["providers"].clone();
    let names: Vec<&str> = providers
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|provider| provider["name"].as_str())
        .collect();
    assert_eq!(names, ["acme", "acme-fresh"]);
    assert_eq!(providers[0]["label"], "Acme");

    let url = away(&mut browser, "/auth/acme/redirect").await;
    assert!(
        url.starts_with("https://acme.test/authorize?state="),
        "{url}"
    );
    assert!(url.ends_with("/auth/acme/callback"), "{url}");

    let mut signing_up = Browser::new(&app, "Browser 2");
    signed_up_through(&mut signing_up, "acme", "taylor").await?;

    sign_in_through(&mut browser, "acme", "taylor").await;
    browser.last().assert_ok();
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = acme)]
async fn a_provider_that_cant_be_built_fails_its_routes(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    for name in ["misnamed", "stale", "unknown", "failing"] {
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

    let url = away(&mut browser, "/sign-up/acme").await;
    // From APP_URL, whatever host the request names.
    assert!(
        url.ends_with("redirect_uri=http://localhost/sign-up/acme/callback"),
        "{url}"
    );
    let state = state_in(&url);

    browser
        .get(&format!(
            "/sign-up/acme/callback?state={state}&code=good&sub=new-user"
        ))
        .await
        .assert_ok()
        .assert_json_path("subject", "new-user")
        .assert_json_path("purpose", "sign-up")
        .assert_json_path("data", json!({ "plan": "pro" }));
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
async fn a_redirect_uri_is_app_urls_whatever_host_the_request_names(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    let url = browser
        .send(app.get("/sign-up/acme").header("host", "evil.example"))
        .await
        .json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    assert!(
        url.ends_with("redirect_uri=http://localhost/sign-up/acme/callback"),
        "{url}"
    );

    Ok(())
}

#[laravel::test(app = acme)]
async fn the_application_cant_start_a_sign_in_for_keyrings_own_purposes(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    for purpose in ["login", "link", "confirm"] {
        browser
            .get(&format!("/sign-up/acme?purpose={purpose}"))
            .await
            .assert_status(500);
    }

    Ok(())
}

#[laravel::test(app = acme)]
async fn an_identity_is_the_providers_the_callback_came_to_and_names_an_account(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    // The driver says it's someone else: it's the provider the callback
    // came to, whatever it says.
    let url = away(&mut browser, "/sign-up/acme").await;
    browser
        .get(&format!(
            "/sign-up/acme/callback?state={}&code=good&sub=new-user&lie=1",
            state_in(&url)
        ))
        .await
        .assert_ok()
        .assert_json_path("provider", "acme");

    // Nobody: refused.
    let url = away(&mut browser, "/sign-up/acme").await;
    browser
        .get(&format!(
            "/sign-up/acme/callback?state={}&code=good&sub=",
            state_in(&url)
        ))
        .await
        .assert_ok()
        .assert_json_path("failed", "invalid_response");

    Ok(())
}

#[laravel::test(app = acme)]
async fn keyrings_callback_spends_a_request_of_the_applications_own(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");
    let state = state_in(&away(&mut browser, "/sign-up/acme").await);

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
    let url = away(&mut browser, "/sign-up/acme").await;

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

#[laravel::test(app = acme)]
async fn a_new_account_is_linked_as_keyrings_own_links_are(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");
    let id = signed_up_through(&mut browser, "acme", "new-user").await?;

    let row = db::query!(
        "SELECT factor, name, credential_id, meta FROM keyring_authenticators
        WHERE authenticatable_id = {id}"
    )
    .select_one()
    .await?
    .expect("the link");
    assert_eq!(row.try_get::<String>("factor")?, "sso");
    assert_eq!(row.try_get::<String>("name")?, format!("Acme ({EMAIL})"));
    assert_eq!(
        row.try_get::<String>("credential_id")?,
        sso::credential_id(ISSUER, "new-user")
    );
    let meta: Value = row.try_get("meta")?;
    assert_eq!(meta["provider"], "acme");
    assert_eq!(meta["subject"], "new-user");
    let confirmed = db::query!(
        "SELECT COUNT(*) FROM keyring_authenticators
        WHERE authenticatable_id = {id} AND confirmed_at IS NOT NULL"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(confirmed, Some(1));

    // The same account again, for another new user, is refused.
    let url = away(&mut browser, "/sign-up/acme").await;
    db::query!("DELETE FROM users WHERE email = 'new@example.test'")
        .delete()
        .await?;
    browser
        .get(&format!(
            "/sign-up/acme/callback?state={}&code=good&sub=new-user&link=1",
            state_in(&url)
        ))
        .await
        .assert_status(500);

    Ok(())
}

#[laravel::test(app = acme)]
async fn an_account_with_a_sign_in_method_isnt_linked_without_one(
    _app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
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

    // A password is a sign-in method.
    let refused = sso::link_new_account(&user, &Identity::new(&request, "acme", ISSUER, "x")).await;
    assert!(refused.is_err());

    Ok(())
}

#[laravel::test(app = acme)]
async fn a_driver_of_the_applications_own_links_an_account_from_settings(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let url = browser
        .post(
            "/user/authenticators/sso",
            json!({ "provider": "acme", "password": PASSWORD }),
        )
        .await
        .assert_ok()
        .json()["enrollment"]["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    browser
        .get(&format!(
            "/auth/acme/callback?state={}&code=good&sub=taylor",
            state_in(&url)
        ))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticator-added");

    let linked =
        db::query!("SELECT credential_id FROM keyring_authenticators WHERE factor = 'sso'")
            .scalar::<String>()
            .await?;
    assert_eq!(linked, Some(sso::credential_id(ISSUER, "taylor")));

    Ok(())
}

#[laravel::test(app = acme)]
async fn the_configs_freshness_wins_over_the_drivers(app: Application) -> laravel::Result<()> {
    let mut signing_up = Browser::new(&app, "Browser 1");
    signed_up_through(&mut signing_up, "acme-fresh", "taylor").await?;

    // acme-fresh is a round trip, so a sign in through it is fresh, where
    // the driver's own `never` would leave it stale.
    let mut browser = Browser::new(&app, "Browser 2");
    sign_in_through(&mut browser, "acme-fresh", "taylor").await;
    browser.last().assert_ok();
    browser.delete("/user/sessions").await.assert_ok();

    // And a step-up goes back there, and counts once it's back.
    app.travel(Duration::from_secs(16 * 60));
    browser.delete("/user/sessions").await.assert_status(423);

    let page = browser.get("/confirm/sso").await.json();
    let link = url::Url::parse(
        page["props"]["challenge"]["url"]
            .as_str()
            .unwrap_or_default(),
    )
    .expect("the link's redirect");
    let url = away(
        &mut browser,
        &format!("{}?{}", link.path(), link.query().unwrap_or_default()),
    )
    .await;
    assert!(url.starts_with("https://acme.test/authorize"), "{url}");

    browser
        .get(&format!(
            "/auth/acme-fresh/callback?state={}&code=good&sub=taylor",
            state_in(&url)
        ))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    browser.delete("/user/sessions").await.assert_ok();

    Ok(())
}

#[laravel::test(app = acme)]
async fn a_driver_never_fresh_by_default_isnt_a_recent_verification(
    app: Application,
) -> laravel::Result<()> {
    let mut signing_up = Browser::new(&app, "Browser 1");
    signed_up_through(&mut signing_up, "acme", "taylor").await?;

    let mut browser = Browser::new(&app, "Browser 2");
    sign_in_through(&mut browser, "acme", "taylor").await;
    browser.last().assert_ok();
    // Not fresh, and nothing the account has can be: changes can't confirm,
    // while ending other sessions still goes through for the owner.
    browser
        .get("/danger")
        .await
        .assert_status(403)
        .assert_json_path("status", "cannot-confirm");
    browser.delete("/user/sessions").await.assert_ok();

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

    let url = away(&mut browser, "/auth/github/redirect").await;
    assert!(url.starts_with("https://acme.test/authorize"), "{url}");

    Ok(())
}

// A driver of the application's own goes through what Keyring's own do:
// the policy, the pipeline, risk and who may enroll.

/// Whether [`one_factor`]'s policy was asked about a sign in through a
/// link. Only its own test uses it.
static ASKED_ABOUT_A_LINK: AtomicBool = AtomicBool::new(false);

/// A policy that's asked, with what the attempt proved, whenever a sign in
/// is decided: two kinds of factor after a link, where Keyring's own policy
/// takes the link alone.
fn one_factor() -> Application {
    acme_with(|provider| {
        provider.policy(|_, attempt: &policy::Attempt| {
            if attempt
                .verifications
                .iter()
                .any(|proved| proved.factor == "sso")
            {
                ASKED_ABOUT_A_LINK.store(true, Ordering::SeqCst);

                return Requirement::steps(2);
            }

            Requirement::aal1()
        })
    })
}

#[laravel::test(app = one_factor)]
async fn a_sign_in_through_a_driver_of_the_applications_own_asks_the_policy(
    app: Application,
) -> laravel::Result<()> {
    let mut signing_up = Browser::new(&app, "Browser 1");
    let id = signed_up_through(&mut signing_up, "acme", "taylor").await?;
    totp(id, MORPH_CLASS).await?;

    let mut browser = Browser::new(&app, "Browser 2");
    sign_in_through(&mut browser, "acme", "taylor").await;
    browser
        .last()
        .assert_status(202)
        .assert_json_path("status", "challenge");
    assert!(!browser.signed_in().await);
    assert!(ASKED_ABOUT_A_LINK.load(Ordering::SeqCst));

    Ok(())
}

/// Refuses every verification through a link for the purpose given.
#[derive(Debug)]
struct RefuseLinks(Purpose);

impl Step for RefuseLinks {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            Ok(
                if context.factor == "sso" && context.attempt.purpose == self.0 {
                    Flow::Fail
                } else {
                    Flow::Next
                },
            )
        })
    }
}

fn refusing_sign_ins() -> Application {
    acme_with(|provider| {
        provider
            .pipeline(|steps| steps.after(pipeline::RESOLVE_DEVICE, RefuseLinks(Purpose::Login)))
    })
}

#[laravel::test(app = refusing_sign_ins)]
async fn a_step_of_the_applications_own_runs_for_a_sign_in_through_its_driver(
    app: Application,
) -> laravel::Result<()> {
    let mut signing_up = Browser::new(&app, "Browser 1");
    signed_up_through(&mut signing_up, "acme", "taylor").await?;

    let mut browser = Browser::new(&app, "Browser 2");
    sign_in_through(&mut browser, "acme", "taylor").await;
    browser.last().assert_unprocessable();
    assert!(!browser.signed_in().await);

    Ok(())
}

fn refusing_confirms() -> Application {
    acme_with(|provider| {
        provider
            .pipeline(|steps| steps.after(pipeline::RESOLVE_DEVICE, RefuseLinks(Purpose::Confirm)))
    })
}

#[laravel::test(app = refusing_confirms)]
async fn a_step_of_the_applications_own_runs_for_a_confirm_through_its_driver(
    app: Application,
) -> laravel::Result<()> {
    let mut signing_up = Browser::new(&app, "Browser 1");
    signed_up_through(&mut signing_up, "acme-fresh", "taylor").await?;

    let mut browser = Browser::new(&app, "Browser 2");
    sign_in_through(&mut browser, "acme-fresh", "taylor").await;
    browser.last().assert_ok();

    app.travel(Duration::from_secs(16 * 60));
    browser.delete("/user/sessions").await.assert_status(423);

    let page = browser.get("/confirm/sso").await.json();
    let link = url::Url::parse(
        page["props"]["challenge"]["url"]
            .as_str()
            .unwrap_or_default(),
    )
    .expect("the link's redirect");
    let url = away(
        &mut browser,
        &format!("{}?{}", link.path(), link.query().unwrap_or_default()),
    )
    .await;
    browser
        .get(&format!(
            "/auth/acme-fresh/callback?state={}&code=good&sub=taylor",
            state_in(&url)
        ))
        .await
        .assert_unprocessable();
    browser.delete("/user/sessions").await.assert_status(423);

    Ok(())
}

fn approving_nobody() -> Application {
    acme_with(|provider| provider.allow_enrollment_when(|_: &support::User| false))
}

#[laravel::test(app = approving_nobody)]
async fn a_link_through_a_driver_of_the_applications_own_asks_who_may_enroll(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    browser
        .post(
            "/user/authenticators/sso",
            json!({ "provider": "acme", "password": PASSWORD }),
        )
        .await
        .assert_status(403);

    let linked = db::query!("SELECT COUNT(*) FROM keyring_authenticators WHERE factor = 'sso'")
        .scalar::<i64>()
        .await?;
    assert_eq!(linked, Some(0));

    Ok(())
}

#[laravel::test(app = acme)]
async fn the_application_lists_and_builds_the_configured_providers(
    _app: Application,
) -> laravel::Result<()> {
    use laravel_keyring::sso;

    assert!(laravel_keyring::has_factor("sso"));
    assert!(sso::has("acme"));
    assert!(sso::has("failing"));
    assert!(!sso::has("nobody"));
    assert_eq!(
        sso::names(),
        [
            "acme",
            "acme-fresh",
            "misnamed",
            "stale",
            "unknown",
            "failing"
        ]
    );

    // Only those that can be built, in the config's order.
    let built: Vec<String> = sso::providers()
        .into_iter()
        .map(|provider| provider.name)
        .collect();
    assert_eq!(built, ["acme", "acme-fresh"]);

    let acme = sso::provider("acme-fresh")?;
    assert_eq!(acme.name, "acme-fresh");
    assert_eq!(acme.freshness, SsoFreshness::RoundTrip);
    assert_eq!(sso::freshness("acme")?, SsoFreshness::Never);

    // One that isn't configured is a 404, and one that can't be built is
    // its reason.
    let missing = sso::provider("nobody").unwrap_err();
    assert_eq!(missing.status(), 404);
    assert!(sso::provider("misnamed").is_err());

    Ok(())
}
