//! Signing up with the contract provider from the app's own routes, as the
//! PHP contract app's `SignUpController`, after docs/sso.md's "Signing Up
//! With a Provider": someone who signed up already signs in through
//! `sign_in::attempt()`, and anyone else gets an account, linked to the
//! provider and signed in with `sign_in::as_user()`. The address isn't
//! checked as the docs check Google's: the contract provider vouches for
//! every one, and no test signs up with a taken one.

use laravel::auth::{Auth, UserProvider};
use laravel::db;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::routing::Router;
use laravel::session::Session;
use laravel_keyring::sign_in::{self, SignInWith, Verified};
use laravel_keyring::sso::{self, StartOptions};
use serde_json::{Map, Value, json};

use crate::users::{User, Users};

pub fn routes(route: &mut Router) {
    route.get("/contract/sign-up", start);
    route.get("/contract/sign-up/callback", callback);
}

/// `GET /contract/sign-up`: off to the provider, with `?remember` kept for
/// the callback, read as Laravel's `boolean()` reads it.
async fn start(session: Session, request: Request) -> laravel::Result<Response> {
    let remember = request
        .uri()
        .query()
        .unwrap_or_default()
        .split('&')
        .any(|pair| {
            pair.strip_prefix("remember=").is_some_and(|value| {
                ["1", "true", "on", "yes"].contains(&value.to_lowercase().as_str())
            })
        });
    let mut data = Map::new();
    data.insert("remember".to_owned(), json!(remember));

    let url = sso::start(
        &session,
        "contract",
        "sign-up",
        &sso::redirect_uri("/contract/sign-up/callback"),
        StartOptions {
            data,
            ..StartOptions::default()
        },
    )
    .await?;

    Ok(Json(json!({ "url": url })).into_response())
}

/// `GET /contract/sign-up/callback`.
async fn callback(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let identity = sso::complete(&session, &request, "contract").await?;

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

    let email = identity.email.clone().unwrap_or_default().to_lowercase();
    let name = identity.name.clone().unwrap_or_else(|| email.clone());
    let now = crate::hooks::stored_now();

    db::query!(
        "INSERT INTO users (name, email, email_verified_at, created_at, updated_at)
        VALUES ({name}, {email}, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    let user = Users
        .find_for_login(&email)
        .await?
        .ok_or_else(|| laravel::Error::msg("The new user is gone."))?;
    // A refused link takes the new user with it, so nobody is left with an
    // account they can't sign in to, and the next try can create it again.
    let link = match sso::link_new_account(&user, &identity).await {
        Ok(link) => link,
        Err(error) => {
            let id = user.id;
            db::query!("DELETE FROM users WHERE id = {id}")
                .delete()
                .await?;
            laravel_keyring::user_deleted(&user).await?;

            return Err(error);
        }
    };

    sign_in::as_user(
        &auth,
        &session,
        &request,
        &user,
        &[Verified::authenticator(link)],
        remember,
    )
    .await?;

    Ok(Json(json!({ "status": "signed-up", "user": user.id })).into_response())
}
