//! The user's own sessions, straight from Keyring's registry: listing them,
//! and ending one or all of the others, as the PHP package's
//! `SessionController` does.
//!
//! laravel-rust can't destroy another session by its ID, so ending a
//! session ends its record, and [`AuthenticateSession`](super::AuthenticateSession)
//! signs the browser on it out on its very next request, whatever brought
//! it back: its session cookie, or a remember cookie.

use laravel::auth::{Auth, Authenticatable, Authenticated, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::session::Session;
use serde_json::{Value, json};

use super::{config, iso8601};
use crate::config::KeyringConfig;
use crate::devices;
use crate::login::{self, unix_now};
use crate::sessions::{self, EndReason, Owner};
use crate::user::IntegerId;

fn owner<U>(user: &U, config: &KeyringConfig) -> laravel::Result<Owner>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    Ok(Owner {
        id: user.auth_id().to_i64()?.to_string(),
        kind: config.session_user_type.clone(),
    })
}

fn idle(config: &KeyringConfig) -> i64 {
    i64::try_from(config.sessions.idle.as_secs()).unwrap_or(i64::MAX)
}

/// `GET /user/sessions`: where the user is signed in, as the PHP package's
/// `Sessions::list()` answers it.
pub(super) async fn index<U>(
    user: Authenticated<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Json<Value>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();
    let owner = owner(&*user, &config)?;
    let current = session.get::<String>(sessions::KEY);
    let records = sessions::active(&owner, unix_now(), idle(&config)).await?;
    let encrypter = request.encrypter()?;

    let sessions = records
        .into_iter()
        .map(|record| {
            // Someone else signed in as the user: what the record holds is
            // theirs, not the user's. Impersonation isn't ported, so no
            // record has one yet.
            let impersonated = record.impersonator_id.is_some();
            let handle = sessions::handles(encrypter, record.origin())
                .into_iter()
                .next()
                .unwrap_or_default();

            json!({
                "id": handle,
                "name": if impersonated { None } else { sessions::describe_device(record.user_agent.as_deref()) },
                "ip": if impersonated { None } else { record.ip.clone() },
                "device": if impersonated { None } else { record.device_id.clone() },
                "remembered": record.remembered,
                "signedInAt": iso8601(record.authenticated_at),
                "lastActiveAt": iso8601(record.last_activity_at),
                "expiresAt": iso8601(record.expires_at),
                "current": current.as_deref() == Some(record.id.as_str()),
                "impersonated": impersonated,
                "impersonator": null,
            })
        })
        .collect::<Vec<_>>();

    Ok(Json(json!({ "sessions": sessions })))
}

/// Whether the route's parameter is shaped like a handle: 64 lowercase hex
/// characters. Only one that is gets as far as being looked for, as the
/// PHP package's route constraint has it; a record ID never is.
fn is_handle(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// `DELETE /user/sessions/{session}`: end one of the user's sessions, named
/// by its handle. Someone else's, one that has ended, and one that never
/// existed are all the `404` a missing one gets. Ending this one is signing
/// out.
pub(super) async fn destroy<U>(
    user: Authenticated<U>,
    auth: Auth<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();
    let handle = request.route("session").unwrap_or_default();

    if !is_handle(handle) {
        return Err(laravel::abort(404));
    }

    let now = unix_now();
    let Some(record) = sessions::find_by_handle(
        &owner(&*user, &config)?,
        handle,
        request.encrypter()?,
        now,
        idle(&config),
    )
    .await?
    else {
        return Err(laravel::abort(404));
    };

    if session.get::<String>(sessions::KEY).as_deref() == Some(record.id.as_str()) {
        login::sign_out(&auth, &session, EndReason::LoggedOut).await?;

        return Ok(super::signed_out_of_this_browser());
    }

    sessions::revoke(&record, EndReason::Revoked, now).await?;

    Ok(status(
        "session-revoked",
        "That session has been signed out.",
    ))
}

/// `DELETE /user/sessions`: sign out everywhere but here, as the PHP
/// package's `Sessions::signOutOthers()`. The user's remember token
/// changes, so no remember cookie brings another browser back; their
/// devices stop being trusted, and their browsers stop counting as known
/// until each signs in again; and this session moves to a new ID and
/// record, so whoever copied its cookie doesn't get to stay either.
///
/// What ended stays ended when something after it fails, and the session
/// still moves on before the failure is returned.
pub(super) async fn destroy_others<P>(
    user: Authenticated<P::User>,
    users: Inject<P>,
    session: Session,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let now = unix_now();
    let current = session.get::<String>(sessions::KEY);

    let signed_out = async {
        sessions::revoke_others(&owner(&*user, &config)?, current.as_deref(), now).await?;

        // As the PHP package's `cycleRememberToken()`: only a user who has
        // a token gets a new one.
        if user.remember_token().is_some() {
            users
                .update_remember_token(&user, &laravel::str::random(60))
                .await?;
        }

        let kept = match &current {
            Some(id) => sessions::find(id)
                .await?
                .and_then(|record| record.device_id),
            None => None,
        };

        devices::distrust(
            &devices::Owner {
                kind: config.authenticatable_type.clone(),
                id: user.auth_id().to_i64()?,
            },
            kept.as_deref(),
        )
        .await
    }
    .await;

    let rotated = sessions::rotate(&session, now).await;

    signed_out.and(rotated)?;

    Ok(status(
        "sessions-revoked",
        "You've been signed out everywhere else.",
    ))
}

/// A status answer, as the PHP package's `StatusResponse` gives a JSON
/// client.
fn status(status: &str, message: &str) -> Response {
    Json(json!({ "status": status, "message": message })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_64_lowercase_hex_characters_are_a_handle() {
        assert!(is_handle(&"0".repeat(64)));
        assert!(is_handle(&"ab12".repeat(16)));
        assert!(!is_handle(&"A".repeat(64)));
        assert!(!is_handle(&"0".repeat(63)));
        assert!(!is_handle(&"g".repeat(64)));
        // A record ID is never one.
        assert!(!is_handle(&sessions::new_id()));
    }
}
