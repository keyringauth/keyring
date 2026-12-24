//! The user's own sessions, straight from Keyring's registry: listing them,
//! and ending one or all of the others, as the PHP package's
//! `SessionController` does.
//!
//! Laravel for Rust can't destroy another session by its ID, so ending a
//! session ends its record, and [`AuthenticateSession`](super::AuthenticateSession)
//! signs the browser on it out on its very next request, whatever brought
//! it back: its session cookie, or a remember cookie.

use laravel::auth::{Auth, Authenticatable, Authenticated, UserProvider};
use laravel::container::Inject;
use laravel::http::{Json, Middleware, Next, Request, Response};
use laravel::rate_limit::{self, Limit};
use laravel::session::Session;
use serde_json::{Value, json};

use super::{config, iso8601};
use crate::account::Account;
use crate::config::KeyringConfig;
use crate::devices;
use crate::events;
use crate::login::{self, SignInRecord, unix_now};
use crate::sessions::{self, EndReason};
use crate::user::IntegerId;

fn idle(config: &KeyringConfig) -> sessions::Idle {
    sessions::Idle::of(config)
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
    let sessions = list(&*user, &session, request.encrypter()?).await?;

    Ok(Json(json!({ "sessions": sessions })))
}

/// The user's sessions as `GET /user/sessions` lists them, as the PHP
/// package's `Sessions::list()`: most recently active first, each under its
/// handle, `current` for the one `session` is on.
pub(crate) async fn list<U>(
    user: &U,
    session: &Session,
    encrypter: &laravel::crypt::Encrypter,
) -> laravel::Result<Vec<Value>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();
    let account = Account::of(user, &config)?;
    let current = session.get::<String>(sessions::KEY);
    let records = sessions::active(&account, unix_now(), idle(&config)).await?;
    let mut sessions = Vec::with_capacity(records.len());

    for record in records {
        let impersonated = record.is_impersonated();

        // With `impersonation.show_in_sessions` off, an impersonated
        // session is left out, unless it's the one asking.
        if impersonated
            && !config.impersonation.show_in_sessions
            && current.as_deref() != Some(record.id.as_str())
        {
            continue;
        }

        let impersonator = if impersonated {
            crate::impersonation::describe::<U>(&record).await?
        } else {
            None
        };

        // Someone else signed in as the user: what the record holds is
        // theirs, not the user's.
        sessions.push({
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
                "impersonator": impersonator,
            })
        });
    }

    Ok(sessions)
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

/// The PHP package's route constraint on `DELETE /user/sessions/{session}`,
/// `[0-9a-f]{64}`, which Laravel for Rust's router doesn't have: anything not
/// shaped like a handle is the `404` of a route that doesn't match, before
/// the route's other checks, a fresh verification among them.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct OnlyHandles;

impl Middleware for OnlyHandles {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if !request.route("session").is_some_and(is_handle) {
            return Err(laravel::abort(404));
        }

        Ok(next.run(request).await)
    }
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
    let account = Account::of(&*user, &config)?;
    let Some(record) =
        sessions::find_by_handle(&account, handle, request.encrypter()?, now, idle(&config))
            .await?
    else {
        // Someone else's, one that has ended, or one that never existed:
        // the 404 a missing one gets, and the attempt goes on record.
        events::dispatch(events::AccessRefused {
            user: user.0,
            resource: "session".to_owned(),
            id: handle.to_owned(),
        })
        .await?;

        return Err(laravel::abort(404));
    };

    if session.get::<String>(sessions::KEY).as_deref() == Some(record.id.as_str()) {
        login::sign_out(&auth, &session, EndReason::LoggedOut).await?;

        events::dispatch(events::LoggedOut { user: user.0 }).await?;

        return super::signed_out_of_this_browser(&request);
    }

    sessions::revoke(&account, &record, EndReason::Revoked, now).await?;

    events::dispatch(events::SessionsRevoked {
        user: user.0,
        count: 1,
    })
    .await?;

    super::status(&request, "session-revoked", None)
}

/// The PHP package's `keyring-session-changes` limiter, as its
/// `keyring.throttle` runs it: after the session middleware and the fresh
/// check, so a request on a session that has ended is signed out before
/// it's counted. Each session gets its own `limits.session_changes` a
/// minute, kept across the records it moves to, and the user
/// `limits.session_changes_per_user` across all of them, so signing in
/// again and again doesn't buy more. A request on a record that has ended
/// draws on one count for all such records of the user's, so it can't
/// spend the owner's.
///
/// Every limit is checked before any is counted, as Laravel's throttle
/// middleware does with several.
pub(super) async fn limit_session_changes<U: Authenticatable>(
    config: &KeyringConfig,
    user: &str,
    signed_in: &U,
    session: &Session,
    route: &str,
    now: i64,
) -> laravel::Result<()> {
    let per_session = config
        .limits
        .session_changes
        .filter(|limit| *limit > 0)
        .map(Limit::per_minute);
    let per_user = config
        .limits
        .session_changes_per_user
        .filter(|limit| *limit > 0)
        .map(Limit::per_minute);

    let key = |suffix: &str| format!("keyring-session-changes|{user}{suffix}");
    let current = match session.get::<String>(sessions::KEY) {
        Some(id) => Some(sessions::find(&id).await?),
        None => None,
    };

    let limits: Vec<(String, Limit)> = match current {
        Some(record)
            if !record
                .as_ref()
                .is_some_and(|record| active(record, now, config)) =>
        {
            per_session
                .map(|limit| (key("|ended"), limit))
                .into_iter()
                .collect()
        }
        record => {
            let origin = record
                .flatten()
                .map_or_else(|| "none".to_owned(), |record| record.origin().to_owned());

            per_session
                .map(|limit| (key(&format!("|{origin}")), limit))
                .into_iter()
                .chain(per_user.map(|limit| (key(""), limit)))
                .collect()
        }
    };

    for (key, limit) in &limits {
        if let Err(refused) = rate_limit::check(key, *limit).await? {
            events::dispatch(events::RateLimited {
                user: Some(signed_in.clone()),
                limiter: "keyring-session-changes".to_owned(),
                route: Some(route.to_owned()),
                retry_after: super::retry_after(&refused),
            })
            .await?;

            return Err(super::throttled(refused));
        }
    }

    for (key, limit) in &limits {
        rate_limit::hit(key, *limit).await?;
    }

    Ok(())
}

/// Whether the record can still be carried on, as the PHP package's
/// `RegisteredSession::isActive()` asks.
fn active(record: &sessions::Record, now: i64, config: &KeyringConfig) -> bool {
    record.revoked_at.is_none()
        && record.replaced_by.is_none()
        && record.expires_at > now
        && !record.idled_out(now, idle(config))
}

/// `DELETE /user/sessions`: sign out everywhere but here, as the PHP
/// package's `Sessions::signOutOthers()`. The user's remember token
/// changes, so no remember cookie brings another browser back; their
/// devices stop being trusted, and their browsers stop counting as known
/// until each signs in again; and this session moves to a new ID and
/// record, so whoever copied its cookie doesn't get to stay either.
///
/// Each of those happens whatever happened to the ones before it, as the
/// PHP package's `holdingThenThrow()` cycles the token and distrusts the
/// devices after a failed revocation: what ended stays ended, and the first
/// failure is returned once the session has moved on.
pub(super) async fn destroy_others<P>(
    user: Authenticated<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    sign_out_others(
        user,
        &*users,
        &session,
        &request,
        "keyring.sessions.destroy-others",
    )
    .await
}

/// Sign out everywhere but here, for the route named `route`: `DELETE
/// /user/sessions`, or `DELETE /user/devices`, which does the same under
/// another name, as the PHP package's `DeviceController::destroyOthers()`.
pub(super) async fn sign_out_others<P>(
    user: Authenticated<P::User>,
    users: &P,
    session: &Session,
    request: &Request,
    route: &str,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let now = unix_now();
    let account = Account::of(&*user, &config)?;

    limit_session_changes(
        &config,
        &format!(
            "user:{}:{}",
            config.authenticatable_type,
            user.auth_id().to_i64()?
        ),
        &*user,
        session,
        route,
        now,
    )
    .await?;

    sign_out_others_here(users, &user, &account, session, request, now).await?;

    super::status(request, "sessions-revoked", None)
}

/// Sign out everywhere but here, as the PHP package's
/// `Sessions::signOutOthers()`, for `DELETE /user/sessions` and for the
/// application's own code: everywhere else is signed out
/// ([`sign_out_everywhere`]), this session moves to a new ID and record,
/// and [`SessionsRevoked`](events::SessionsRevoked) says how many ended.
/// Returns how many ended.
pub(crate) async fn sign_out_others_here<P>(
    users: &P,
    user: &P::User,
    account: &Account,
    session: &Session,
    request: &Request,
    now: i64,
) -> laravel::Result<u64>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let current = session.get::<String>(sessions::KEY);
    let signed_out = sign_out_everywhere(
        users,
        user,
        account,
        current.as_deref(),
        EndReason::SignedOutEverywhere,
        now,
    )
    .await;
    let rotated = sessions::rotate(account, session, now).await;
    if rotated.is_ok() {
        crate::auth_events::renew_recaller(users, user, account).await;
    }

    let count = signed_out?;
    contested(user, rotated?, request.encrypter()?).await?;

    // The session's new record, for `EndUnsavedSignIns` to end if the
    // session it's in can't be saved. Only once nothing else has failed:
    // a failure here leaves the browser on it, as the PHP package does.
    if let (Some(record), Some(new)) = (
        request.extension::<SignInRecord>(),
        session.get::<String>(sessions::KEY),
    ) {
        record.note(&new);
    }

    // After the session has its new ID, so a listener that fails can't keep
    // it from one, as the PHP package's `signOutOthersThen()` has it.
    events::dispatch(events::SessionsRevoked {
        user: user.clone(),
        count,
    })
    .await?;

    Ok(count)
}

/// End every session of the user's but `except`, give them a new remember
/// token, stop trusting their devices and cancel an email change waiting
/// for confirmation, as the PHP package's `signOutEverywhere()`. The rest
/// is seen to whether or not the revocation failed, and the revocation's
/// failure is the one returned. Returns how many sessions ended, which end for `reason`.
pub(crate) async fn sign_out_everywhere<P>(
    users: &P,
    user: &P::User,
    account: &Account,
    except: Option<&str>,
    reason: EndReason,
    now: i64,
) -> laravel::Result<u64>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    sign_out_everywhere_and(users, user, account, except, reason, now, true).await
}

/// [`sign_out_everywhere`], leaving an email change waiting for
/// confirmation to the caller, for one already holding the user's row:
/// confirming or undoing a change takes the change's row before the
/// user's, as the PHP package's do, so cancelling from inside the user's
/// row could deadlock with one on a database both serve. The caller
/// cancels it before taking the row, or once it has let go.
pub(crate) async fn sign_out_everywhere_but_email_changes<P>(
    users: &P,
    user: &P::User,
    account: &Account,
    reason: EndReason,
    now: i64,
) -> laravel::Result<u64>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    sign_out_everywhere_and(users, user, account, None, reason, now, false).await
}

async fn sign_out_everywhere_and<P>(
    users: &P,
    user: &P::User,
    account: &Account,
    except: Option<&str>,
    reason: EndReason,
    now: i64,
    cancel_email_changes: bool,
) -> laravel::Result<u64>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    // The device this browser is on keeps its trust. Looked for first, as
    // the PHP package does: without it, nothing else is done.
    let kept = match except {
        Some(id) => sessions::find(id)
            .await?
            .and_then(|record| record.device_id),
        None => None,
    };

    let revoked = sessions::revoke_others(account, except, reason, now).await;

    // As the PHP package's `cycleRememberToken()`: only a user who has a
    // token gets a new one.
    let cycled = match user.remember_token() {
        Some(_) => {
            users
                .update_remember_token(user, &laravel::str::random(60))
                .await
        }
        None => Ok(()),
    };

    let distrusted = devices::distrust(account, kept.as_deref()).await;

    // An email change waiting for confirmation is cancelled too, though its
    // "this wasn't me" link keeps working.
    let cancelled = if cancel_email_changes {
        crate::email_changes::cancel_holding(account, &super::config()).await
    } else {
        Ok(())
    };

    let revoked = revoked?;
    cycled.and(distrusted).and(cancelled)?;

    Ok(revoked)
}

/// Say a session was contested ([`SessionContested`](events::SessionContested)),
/// when moving it to a new record found another request had moved it
/// first, and ended wherever it had got to.
pub(crate) async fn contested<U: Authenticatable>(
    user: &U,
    ended: Option<sessions::Record>,
    encrypter: &laravel::crypt::Encrypter,
) -> laravel::Result<()> {
    let Some(ended) = ended else {
        return Ok(());
    };
    let handle = sessions::handles(encrypter, ended.origin())
        .into_iter()
        .next()
        .unwrap_or_default();

    events::dispatch(events::SessionContested {
        user: user.clone(),
        session: events::RegisteredSession {
            handle: handle.clone(),
            device_id: ended.device_id,
            ip: ended.ip,
            user_agent: ended.user_agent,
            authenticated_at: ended.authenticated_at,
            last_activity_at: ended.last_activity_at,
            expires_at: ended.expires_at,
        },
        handle,
    })
    .await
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
