//! Drivers of the application's own built on Keyring's OAuth 2.0 and
//! OpenID Connect pieces, as a PHP driver extends `OAuth2Provider` or
//! `OidcProvider`, signing in against the testing feature's
//! `FakeIdentityProvider`.

use crate::support;

use laravel::Application;
use laravel::http::client::{self, Request as FakeRequest};
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::session::Session;
use laravel_keyring::KeyringConfig;
use laravel_keyring::sso::{
    self, AuthorizationRequest, Google, Identity, IdentityProvider, OAuth2, Oidc, OpenIdConnect,
    SsoFailed, SsoFailure, SsoFreshness, SsoProvider, StartOptions, Tokens, oidc,
};
use laravel_keyring::testing::FakeIdentityProvider;
use serde_json::{Map, Value, json};

use self::support::Browser;

const CLIENT_ID: &str = FakeIdentityProvider::CLIENT_ID;

fn secret() -> Option<String> {
    Some(FakeIdentityProvider::CLIENT_SECRET.to_owned())
}

/// GitHub's OAuth 2.0 API, read by a driver of the application's own on
/// [`OAuth2`], as a PHP driver extends `OAuth2Provider`: its endpoints,
/// default scopes and label, and who the access token reads back.
struct Octo {
    oauth: OAuth2,
}

impl Octo {
    fn new(provider: &SsoProvider) -> laravel::Result<Self> {
        Ok(Self {
            oauth: OAuth2::new(provider)?
                .default_scopes(["read:user"])
                .default_label("Octo"),
        })
    }
}

impl IdentityProvider for Octo {
    fn name(&self) -> &str {
        self.oauth.name()
    }

    fn label(&self) -> String {
        self.oauth.label()
    }

    async fn authorization_url(&self, request: &AuthorizationRequest) -> laravel::Result<String> {
        Ok(self.oauth.authorization_url(
            "https://github.com/login/oauth/authorize",
            self.oauth.authorization_parameters(request),
        ))
    }

    async fn identify(
        &self,
        request: &AuthorizationRequest,
        query: &Map<String, Value>,
    ) -> laravel::Result<Identity> {
        let tokens = self
            .oauth
            .tokens(
                "https://github.com/login/oauth/access_token",
                request,
                query,
            )
            .await?;
        let user = self
            .oauth
            .read_api(
                sso::http()
                    .get("https://api.github.com/user")
                    .token(tokens.access_token()),
                "/user",
            )
            .await?;

        let Some(id) = user.get("id").and_then(Value::as_i64) else {
            return Err(SsoFailed::because(SsoFailure::Unavailable, "No account.").into());
        };

        Ok(Identity {
            name: user.get("login").and_then(Value::as_str).map(str::to_owned),
            ..Identity::new(request, self.name(), "https://github.com", id.to_string())
        })
    }
}

/// Google, only for accounts in one Workspace domain, as the PHP docs'
/// driver that extends `GoogleProvider`.
struct Workspace {
    google: Google,
    domain: String,
}

impl OpenIdConnect for Workspace {
    fn oidc(&self) -> &Oidc {
        self.google.oidc()
    }

    fn accepted_issuer(&self, claims: &Map<String, Value>, discovered: &str) -> Option<String> {
        self.google.accepted_issuer(claims, discovered)
    }

    fn takes_claims_parameter(&self, discovery: &Map<String, Value>) -> bool {
        self.google.takes_claims_parameter(discovery)
    }

    fn reauthentication_parameters(&self, max_age: i64) -> Vec<(String, String)> {
        self.google.reauthentication_parameters(max_age)
    }

    async fn identity_from(
        &self,
        request: &AuthorizationRequest,
        tokens: &Tokens,
        query: &Map<String, Value>,
    ) -> laravel::Result<Identity> {
        let identity = oidc::identity_from(self, request, tokens, query).await?;

        if identity.claims.get("hd").and_then(Value::as_str) != Some(self.domain.as_str()) {
            return Err(SsoFailed::because(
                SsoFailure::InvalidToken,
                format!(
                    "[{}] signed in an account outside the workspace.",
                    self.oidc().name()
                ),
            )
            .into());
        }

        Ok(identity)
    }
}

/// Any OpenID Connect provider, asking for fewer scopes, with the user's
/// picture read from its userinfo endpoint.
struct Profiled {
    oidc: Oidc,
}

impl OpenIdConnect for Profiled {
    fn oidc(&self) -> &Oidc {
        &self.oidc
    }

    async fn identity_from(
        &self,
        request: &AuthorizationRequest,
        tokens: &Tokens,
        query: &Map<String, Value>,
    ) -> laravel::Result<Identity> {
        let mut identity = oidc::identity_from(self, request, tokens, query).await?;
        let info = oidc::userinfo(self, tokens.access_token(), &identity.subject).await?;

        if let Some(picture) = info.get("picture") {
            identity
                .claims
                .insert("picture".to_owned(), picture.clone());
        }

        Ok(identity)
    }
}

/// `octo` on GitHub's fake, `workspace` on Google's, and `profiled` on any
/// OpenID Connect provider's, with routes of the application's own that
/// send the user to one and say who came back.
fn app() -> Application {
    let app = support::configure(|keyring: &mut KeyringConfig| {
        keyring.features.sso = true;
        keyring.sso.extend("octo", Octo::new);
        keyring.sso.extend("workspace", |provider| {
            Ok(Workspace {
                google: Google::new(provider)?,
                domain: provider
                    .options
                    .get("domain")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            })
        });
        keyring.sso.extend("profiled", |provider| {
            Ok(Profiled {
                oidc: Oidc::new(provider)?
                    .default_scopes(["openid", "profile"])
                    .default_label("Profiled")
                    .default_freshness(SsoFreshness::RoundTrip),
            })
        });

        keyring
            .sso
            .providers
            .push(SsoProvider::custom("octo", "octo", CLIENT_ID, secret()));

        let mut workspace = SsoProvider::custom("workspace", "workspace", CLIENT_ID, secret());
        workspace
            .options
            .insert("domain".to_owned(), json!("acme.com"));
        workspace
            .parameters
            .push(("hd".to_owned(), "acme.com".to_owned()));
        keyring.sso.providers.push(workspace);

        keyring.sso.providers.push(SsoProvider {
            issuer: Some("https://idp.test".to_owned()),
            ..SsoProvider::custom("profiled", "profiled", CLIENT_ID, secret())
        });
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.get("/own/{provider}", start);
            route.get("/own/{provider}/callback", finish);
        });
    })
    .create();
    app.freeze_second();
    app
}

async fn start(session: Session, request: Request) -> laravel::Result<Response> {
    let provider = request.route("provider").unwrap_or_default().to_owned();
    let url = sso::start(
        &session,
        &provider,
        "own",
        &sso::redirect_uri(&format!("/own/{provider}/callback")),
        StartOptions::default(),
    )
    .await?;

    Ok(Json(json!({ "url": url })).into_response())
}

async fn finish(session: Session, request: Request) -> laravel::Result<Response> {
    let provider = request.route("provider").unwrap_or_default().to_owned();

    match sso::complete(&session, &request, &provider).await {
        Ok(identity) => Ok(Json(json!({
            "provider": identity.provider,
            "issuer": identity.issuer,
            "subject": identity.subject,
            "email": identity.email,
            "email_verified": identity.email_verified,
            "name": identity.name,
            "claims": identity.claims,
        }))
        .into_response()),
        Err(error) => match error.downcast_ref::<SsoFailed>() {
            Some(failed) => Ok(Json(json!({ "failed": failed.reason.key() })).into_response()),
            None => Err(error),
        },
    }
}

/// Where the application sends the user for the provider.
async fn sent_to(browser: &mut Browser<'_>, provider: &str) -> String {
    browser
        .get(&format!("/own/{provider}"))
        .await
        .assert_ok()
        .json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn parameter(url: &str, name: &str) -> Option<String> {
    url::Url::parse(url)
        .expect("a URL")
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// Who came back from the provider, or why nobody did.
async fn came_back(browser: &mut Browser<'_>, callback: &str) -> Value {
    browser.get(callback).await.assert_ok().json()
}

#[laravel::test(app = app)]
async fn an_oauth2_driver_signs_in_with_keyrings_exchange(app: Application) -> laravel::Result<()> {
    let github = FakeIdentityProvider::github();
    github
        .serve()
        .sign_in(json!({ "id": 7001, "login": "otwell" }));
    let mut browser = Browser::new(&app, "Browser");

    let url = sent_to(&mut browser, "octo").await;
    assert!(
        url.starts_with("https://github.com/login/oauth/authorize?"),
        "{url}"
    );
    assert_eq!(parameter(&url, "scope").as_deref(), Some("read:user"));
    assert_eq!(
        parameter(&url, "code_challenge_method").as_deref(),
        Some("S256")
    );

    let identity = came_back(&mut browser, &github.approve(&url)).await;
    assert_eq!(identity["provider"], "octo");
    assert_eq!(identity["issuer"], "https://github.com");
    assert_eq!(identity["subject"], "7001");
    assert_eq!(identity["name"], "otwell");
    assert_eq!(identity["email_verified"], false);

    // The client proved itself the default way, in a Basic header, with
    // the PKCE verifier in the form.
    let exchange = github
        .sent()
        .into_iter()
        .find(|request| request.url() == "https://github.com/login/oauth/access_token")
        .expect("the code's exchange");
    assert!(
        exchange
            .header("authorization")
            .is_some_and(|header| header.starts_with("Basic "))
    );
    assert!(exchange.data().get("code_verifier").is_some());

    // Its button says its default label.
    let providers = browser.get("/login").await.json()["props"]["providers"].clone();
    assert_eq!(providers[0]["label"], "Octo");

    Ok(())
}

#[laravel::test(app = app)]
async fn an_oauth2_driver_refuses_what_the_callback_refuses(
    app: Application,
) -> laravel::Result<()> {
    let github = FakeIdentityProvider::github();
    github.serve();
    let mut browser = Browser::new(&app, "Browser");

    let url = sent_to(&mut browser, "octo").await;
    let refused = came_back(&mut browser, &github.deny(&url, "access_denied")).await;
    assert_eq!(refused["failed"], "denied");

    github.fail_exchange(400, "invalid_grant");
    let url = sent_to(&mut browser, "octo").await;
    let refused = came_back(&mut browser, &github.approve(&url)).await;
    assert_eq!(refused["failed"], "exchange_failed");

    Ok(())
}

#[laravel::test(app = app)]
async fn a_driver_built_on_google_checks_what_it_adds(app: Application) -> laravel::Result<()> {
    let google = FakeIdentityProvider::google();
    google
        .serve()
        .sign_in(json!({ "sub": "g-1", "hd": "acme.com" }));
    let mut browser = Browser::new(&app, "Browser");

    let url = sent_to(&mut browser, "workspace").await;
    assert!(url.starts_with("https://accounts.google.com/"), "{url}");
    assert_eq!(parameter(&url, "hd").as_deref(), Some("acme.com"));
    assert!(parameter(&url, "nonce").is_some());

    let identity = came_back(&mut browser, &google.approve(&url)).await;
    assert_eq!(identity["provider"], "workspace");
    assert_eq!(identity["issuer"], "https://accounts.google.com");
    assert_eq!(identity["subject"], "g-1");
    assert_eq!(identity["email_verified"], true);

    // Google's issuer without its scheme is still Google's.
    google.with_claims(json!({ "iss": "accounts.google.com" }));
    let url = sent_to(&mut browser, "workspace").await;
    let identity = came_back(&mut browser, &google.approve(&url)).await;
    assert_eq!(identity["issuer"], "https://accounts.google.com");

    google.sign_in(json!({ "sub": "g-2", "hd": "elsewhere.com" }));
    let url = sent_to(&mut browser, "workspace").await;
    let refused = came_back(&mut browser, &google.approve(&url)).await;
    assert_eq!(refused["failed"], "invalid_token");

    // Every check Keyring makes still holds.
    google
        .sign_in(json!({ "sub": "g-3", "hd": "acme.com" }))
        .expired();
    let url = sent_to(&mut browser, "workspace").await;
    let refused = came_back(&mut browser, &google.approve(&url)).await;
    assert_eq!(refused["failed"], "invalid_token");

    Ok(())
}

/// The OpenID Connect provider, with a userinfo endpoint that answers for
/// `sub` with a picture, for the access tokens it handed out.
fn serve_with_userinfo(idp: &FakeIdentityProvider, sub: &'static str) {
    idp.with_discovery(json!({ "userinfo_endpoint": "https://idp.test/userinfo" }))
        .serve_with(|fake| {
            fake.with("https://idp.test/userinfo", move |request: &FakeRequest| {
                if !request
                    .header("authorization")
                    .is_some_and(|header| header.starts_with("Bearer fake-access-"))
                {
                    return client::response().status(401);
                }

                client::response().json(json!({ "sub": sub, "picture": "https://idp.test/me.png" }))
            })
        });
}

#[laravel::test(app = app)]
async fn an_oidc_driver_reads_more_from_userinfo(app: Application) -> laravel::Result<()> {
    let idp = FakeIdentityProvider::default();
    serve_with_userinfo(&idp, "248289761001");
    let mut browser = Browser::new(&app, "Browser");

    let url = sent_to(&mut browser, "profiled").await;
    assert!(url.starts_with("https://idp.test/authorize?"), "{url}");
    assert_eq!(parameter(&url, "scope").as_deref(), Some("openid profile"));
    // A round trip, so auth_time isn't asked for.
    assert_eq!(parameter(&url, "claims"), None);

    let identity = came_back(&mut browser, &idp.approve(&url)).await;
    assert_eq!(identity["provider"], "profiled");
    assert_eq!(identity["issuer"], "https://idp.test");
    assert_eq!(identity["subject"], "248289761001");
    assert_eq!(identity["claims"]["picture"], "https://idp.test/me.png");

    let providers = browser.get("/login").await.json()["props"]["providers"].clone();
    assert_eq!(providers[2]["label"], "Profiled");

    Ok(())
}

#[laravel::test(app = app)]
async fn userinfo_for_another_subject_is_refused(app: Application) -> laravel::Result<()> {
    let idp = FakeIdentityProvider::default();
    serve_with_userinfo(&idp, "someone-else");
    let mut browser = Browser::new(&app, "Browser");

    let url = sent_to(&mut browser, "profiled").await;
    let refused = came_back(&mut browser, &idp.approve(&url)).await;
    assert_eq!(refused["failed"], "invalid_token");

    Ok(())
}

#[laravel::test(app = app)]
async fn userinfo_on_a_private_address_is_never_read(app: Application) -> laravel::Result<()> {
    let idp = FakeIdentityProvider::default();
    serve_with_userinfo(&idp, "248289761001");
    idp.with_discovery(json!({ "userinfo_endpoint": "https://10.0.0.1/userinfo" }));
    let mut browser = Browser::new(&app, "Browser");

    let url = sent_to(&mut browser, "profiled").await;
    let refused = came_back(&mut browser, &idp.approve(&url)).await;
    assert_eq!(refused["failed"], "unavailable");

    Ok(())
}

#[test]
fn the_bases_check_the_config_as_the_php_constructors_do() {
    let error = |result: laravel::Result<()>| result.err().map(|error| error.to_string());

    assert_eq!(
        error(OAuth2::new(&SsoProvider::custom("octo", "octo", "", None)).map(drop)),
        Some("Identity provider [octo] needs a client_id.".to_owned())
    );

    let mut reserved = SsoProvider::custom("octo", "octo", "client", None);
    reserved
        .parameters
        .push(("state".to_owned(), "mine".to_owned()));
    assert_eq!(
        error(OAuth2::new(&reserved).map(drop)),
        Some(
            "Identity provider [octo] can't set the [state] parameter: Keyring sends it."
                .to_owned()
        )
    );

    let unknown_method = SsoProvider {
        token_endpoint_auth_method: Some("private_key_jwt".to_owned()),
        ..SsoProvider::custom("octo", "octo", "client", None)
    };
    assert!(OAuth2::new(&unknown_method).is_err());
    assert!(OAuth2::with_auth_methods(&unknown_method, &["private_key_jwt"]).is_ok());

    let plain_http = SsoProvider::oidc("okta", "http://okta.test", "client", None);
    assert_eq!(
        error(Oidc::new(&plain_http).map(drop)),
        Some("Identity provider [okta] needs an HTTPS issuer.".to_owned())
    );

    // An empty scope is one left out, and openid is always asked for.
    let scopes = SsoProvider {
        scopes: Some(vec!["email".to_owned(), String::new()]),
        ..SsoProvider::oidc("okta", "https://okta.test", "client", None)
    };
    let okta = Oidc::new(&scopes).expect("a provider");
    assert_eq!(okta.oauth2().scopes(), ["email"]);
    assert_eq!(okta.scopes(), ["openid", "email"]);
    assert_eq!(okta.label(), "Okta");
    assert_eq!(okta.freshness(), SsoFreshness::Reauthenticate);
    assert!(okta.supports_reauthentication());
}
