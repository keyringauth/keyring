//! Keeping a user who has to choose a new password on the page where they
//! do, as the PHP package's `RequirePasswordChange` middleware, and where
//! they were going when it stopped them, as its `Detours`.

use std::marker::PhantomData;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::http::{
    IntoResponse, Json, Method, Middleware, Next, Redirect, Request, Response, StatusCode, header,
};
use laravel::session::Session;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::config;
use crate::account::Account;
use crate::config::KeyringConfig;
use crate::passwords::holds;
use crate::user::IntegerId;

/// Where a held user was going, as the PHP package's
/// `Detours::PASSWORD_CHANGE`.
const DETOUR: &str = "keyring.continue_after_password_change";

/// Seconds a saved page stays worth going back to.
const LIFETIME: i64 = 3600;

const MESSAGE: &str = "Choose a new password to carry on.";

/// Keeps a user held until they choose a new password
/// ([`require_password_change`](crate::require_password_change)) to the
/// page where they do, `password_change_url`, until they have: a JSON
/// request is the `403` `change-password`, with that page as its
/// `redirect`, and a page visit is sent there.
///
/// Guests are let through, and so are the routes a held user still needs:
/// changing the password, confirming, signing out and verifying their
/// email, the `password_change_url` page itself, and the paths in
/// `password_change_except`.
///
/// [`KeyringServiceProvider`](crate::KeyringServiceProvider) adds it to the
/// end of the `web` group, after [`AuthenticateSession`](super::AuthenticateSession).
pub struct RequirePasswordChange<P>(PhantomData<fn() -> P>);

impl<P> RequirePasswordChange<P> {
    pub fn new() -> Self {
        Self(PhantomData)
    }
}

impl<P> Default for RequirePasswordChange<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P> Clone for RequirePasswordChange<P> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<P> std::fmt::Debug for RequirePasswordChange<P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RequirePasswordChange")
    }
}

impl<P> Middleware for RequirePasswordChange<P>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = config();

        let Some(session) = request.extension::<Session>().cloned() else {
            return Ok(next.run(request).await);
        };

        if excepted(&request, &config) {
            return Ok(next.run(request).await);
        }

        let (request, auth) = super::session::auth_of::<P::User>(request).await?;

        let Some(user) = auth.user().await? else {
            return Ok(next.run(request).await);
        };

        // Only the user can choose their password, so whoever is
        // impersonating them isn't held to it.
        if crate::impersonation::active(&session) {
            return Ok(next.run(request).await);
        }

        let account = Account::of(&user, &config)?;

        if confirms_at_provider::<P>(&request, &session, &config, &user).await?
            || !holds::holds_session(&user, &account, &session).await?
        {
            return Ok(next.run(request).await);
        }

        // Saved here rather than in the answer, so the new password carries
        // them on to it.
        remember(&session, &request, &user, &config)?;

        Ok(required(&request, &config))
    }
}

/// Whether the request is an identity provider's callback for a confirm,
/// which a held user may finish as they may the confirm page's own
/// factors, as the PHP package's `confirmsAtProvider()`: its state names a
/// confirm, expired or not, or names nothing while a confirm is in
/// progress. A callback for a new link isn't let through.
async fn confirms_at_provider<P>(
    request: &Request,
    session: &Session,
    config: &KeyringConfig,
    user: &P::User,
) -> laravel::Result<bool>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    // Only single sign-on's own callback, for a provider that's configured:
    // an application's route of the same shape isn't let through.
    let path = request.path();
    let callback = crate::sso::enabled(config)
        && path
            .strip_prefix("/auth/")
            .and_then(|rest| rest.strip_suffix("/callback"))
            .is_some_and(|name| {
                config
                    .sso
                    .providers
                    .iter()
                    .any(|provider| provider.name == name)
            });
    let state = request.uri().query().and_then(|query| {
        url::form_urlencoded::parse(query.as_bytes())
            .filter(|(key, _)| key == "state")
            .map(|(_, value)| value.into_owned())
            .last()
    });

    let Some(state) = state.filter(|state| callback && !state.is_empty()) else {
        return Ok(false);
    };

    if let Some(pending) = crate::sso::pending::peek(session, &state) {
        return Ok(pending.purpose == crate::sso::CONFIRM);
    }

    let users = laravel::container::resolve::<P>().await?;

    Ok(crate::login::attempts::current_for(
        session,
        crate::login::Purpose::Confirm,
        Some(user.auth_id().to_i64()?),
        &*users,
        config,
        crate::login::unix_now(),
    )
    .await?
    .is_some())
}

/// The routes a held user still needs, as the PHP package's `$except`:
/// `user-password.update`, `keyring.confirm.*`, `logout` and
/// `verification.*`, the page they're sent to for every method, and the
/// application's own `password_change_except`.
fn excepted(request: &Request, config: &KeyringConfig) -> bool {
    let path = request.path();
    let method = request.method();

    let keyrings = (method == Method::PUT && path == "/user/password")
        || path == "/confirm"
        || path.starts_with("/confirm/")
        || (method == Method::POST && path == "/logout")
        || path == "/email/verify"
        || path.starts_with("/email/verify/")
        || (method == Method::POST && path == "/email/verification-notification");

    keyrings
        || config
            .password_change_url
            .as_deref()
            .is_some_and(|url| path == path_of(url))
        || config
            .password_change_except
            .iter()
            .any(|except| match except.strip_suffix('*') {
                Some(prefix) => path.starts_with(prefix),
                None => path == except,
            })
}

/// The path of a URL or path from config.
fn path_of(url: &str) -> String {
    let path = match url.split_once("://") {
        Some((_, rest)) => rest.find('/').map_or("/", |at| &rest[at..]),
        None => url,
    };
    let path = path.split(['?', '#']).next().unwrap_or("/");

    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

/// The PHP package's `PasswordChangeRequiredResponse`: a JSON request is a
/// `403` naming `password_change_url`, and a page visit is sent there, or
/// answered `403` when there's no such page, or it's this one. The JSON
/// `redirect` is the setting as it is.
fn required(request: &Request, config: &KeyringConfig) -> Response {
    // As the config has it, as the PHP package answers a JSON client: a
    // frontend's own page is often a path of its own.
    if request.expects_json() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "status": "change-password",
                "message": MESSAGE,
                "redirect": config.password_change_url,
            })),
        )
            .into_response();
    }

    match config.password_change_url.as_deref() {
        Some(url) if path_of(url) != request.path() => {
            Response::new(Redirect::to(page_url(url))).with("status", "change-password")
        }
        _ => (StatusCode::FORBIDDEN, MESSAGE).into_response(),
    }
}

/// A page of the application's own from config: a full URL as it is, and a
/// path from `APP_URL`, as the PHP package's `Url::page()`.
fn page_url(url: &str) -> String {
    if url.contains("://") {
        url.to_owned()
    } else {
        crate::emails::link(&format!("/{}", url.trim_start_matches('/')))
    }
}

#[derive(Serialize, Deserialize)]
struct Detour {
    url: String,
    user: serde_json::Value,
    at: i64,
}

/// Save where this request was going, as the PHP package's
/// `Detours::remember()`: only for a page the browser navigated to (a `GET`
/// it says is a top-level navigation, not one asking for JSON), and not one
/// of Keyring's own pages, which are no place to come back to.
fn remember<U: Authenticatable>(
    session: &Session,
    request: &Request,
    user: &U,
    config: &KeyringConfig,
) -> laravel::Result<()> {
    let navigation = request.method() == Method::GET
        && !request.expects_json()
        && request.header("sec-fetch-mode") == Some("navigate")
        && matches!(request.header("sec-fetch-dest"), None | Some("document"))
        && !request
            .header("sec-purpose")
            .is_some_and(|purpose| purpose.to_ascii_lowercase().starts_with("prefetch"));

    // Keyring's own pages, and the ones its emailed links open.
    let own = [
        "/login",
        "/register",
        "/forgot-password",
        "/reset-password",
        "/email/verify",
        "/email/verification-notification",
        "/logout",
        "/confirm",
        "/user/sessions",
        "/user/password",
        "/user/authenticators",
        "/user/devices",
        "/user/email",
    ];
    let path = request.path();

    if !navigation
        || own
            .iter()
            .any(|own| path == *own || path.starts_with(&format!("{own}/")))
        || config
            .password_change_url
            .as_deref()
            .is_some_and(|url| path_of(url) == path)
    {
        return Ok(());
    }

    let url = match request.uri().query() {
        Some(query) => laravel::url::to(&format!("{path}?{query}")),
        None => laravel::url::to(path),
    };

    session.put(
        DETOUR,
        Detour {
            url,
            user: serde_json::to_value(user.auth_id())?,
            at: laravel::now().timestamp().as_second(),
        },
    );

    Ok(())
}

/// The page saved by [`remember`], if it's still one to go to for the
/// signed-in user: theirs, on this site, from the last hour. It's forgotten
/// either way.
pub(super) fn pull_detour<U: Authenticatable>(
    session: &Session,
    request: &Request,
    user: &U,
    _config: &KeyringConfig,
) -> laravel::Result<Option<String>> {
    let Some(saved) = session.pull::<Detour>(DETOUR) else {
        return Ok(None);
    };

    let age = laravel::now().timestamp().as_second() - saved.at;
    let origin = request
        .header(header::HOST)
        .map(|_| laravel::url::to("/"))
        .unwrap_or_default();
    let own = |root: &str| {
        let root = root.trim_end_matches('/');
        !root.is_empty()
            && (saved.url == root
                || saved.url.starts_with(&format!("{root}/"))
                || saved.url.starts_with(&format!("{root}?")))
    };

    let carry_on = saved.user == serde_json::to_value(user.auth_id())?
        && (0..=LIFETIME).contains(&age)
        && (own(&origin) || own(&laravel::config().app.url));

    Ok(carry_on.then_some(saved.url))
}
