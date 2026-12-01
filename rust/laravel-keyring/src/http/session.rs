//! The session middleware: every signed-in request checked against
//! Keyring's registry, as the PHP package's `AuthenticateSession` does.

use std::marker::PhantomData;

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::http::{Middleware, Next, Request, Response, header};
use laravel::session::Session;

use super::{config, signed_out};
use crate::account::Account;
use crate::config::KeyringConfig;
use crate::devices::{self, QueuedCookie};
use crate::login::{self, unix_now};
use crate::sessions::{self, EndReason, Record};
use crate::user::IntegerId;

/// Checks every request of a signed-in session against its record, so
/// ending a record signs its browser out at once, on any session driver,
/// and a session unused for `sessions.idle` ends. A record that has ended,
/// or can't be found, signs the browser out: it's never started over with a
/// new window. Each request also notes the session's activity, at most once
/// a minute.
///
/// A signed-in session with no record yet started some other way:
///
/// - The application called `Auth::login` itself. Its session is recorded,
///   as the PHP package records one, at no assurance level: Keyring saw
///   nothing proved.
/// - laravel-rust's remember cookie signed the browser in. The PHP package
///   only lets a remember cookie carry on the session its own cookie names,
///   and signs the browser out when there's none. Keyring's remember me
///   isn't ported, so there never is one here, and the browser is signed
///   out: a copy of the cookie kept after a session ended can't start a new
///   one.
///
/// laravel-rust can't destroy another browser's session by its ID, so this
/// check is what ends a session someone revoked from elsewhere (one session,
/// or everywhere else): the browser is signed out on its very next request,
/// whether its session cookie or a remember cookie brought it back.
///
/// It also gives the browser the device cookie a sign in during the request
/// made for it.
///
/// [`KeyringServiceProvider`](crate::KeyringServiceProvider) adds it to the
/// end of the `web` group.
///
/// Signing out here uses `Auth::logout`, which also gives the user a new
/// remember token. The PHP package signs out only this browser
/// (`logoutCurrentDevice`); laravel-rust has no way to leave the token as
/// it is, so the user's other remembered browsers are signed out too.
///
/// `P` is the user provider, as for [`KeyringServiceProvider`](crate::KeyringServiceProvider)
/// and [`RequireFreshVerification`](super::RequireFreshVerification).
pub struct AuthenticateSession<P>(PhantomData<fn() -> P>);

impl<P> AuthenticateSession<P> {
    pub fn new() -> Self {
        Self(PhantomData)
    }
}

impl<P> Default for AuthenticateSession<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P> Clone for AuthenticateSession<P> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<P> std::fmt::Debug for AuthenticateSession<P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AuthenticateSession")
    }
}

impl<P> Middleware for AuthenticateSession<P>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        // Where the security log and emails take the request's address and
        // browser from, wherever in the request they're written.
        crate::security_log::note_request(&request).await;

        let queued = QueuedCookie::default();
        request.extensions_mut().insert(queued.clone());

        let response = self.check(request, next).await?;

        Ok(queued.attach_to(response))
    }
}

impl<P> AuthenticateSession<P>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    async fn check(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let Some(session) = request.extension::<Session>().cloned() else {
            return Ok(next.run(request).await);
        };
        let (request, auth) = auth_of::<P::User>(request).await?;
        let config = config();

        // The guard gives the session a new ID when its remember cookie
        // signs the user in, and only then: a user it finds in the session
        // keeps the ID. laravel-rust doesn't say how the user was loaded any
        // other way. This only sees it while nothing ahead of it in the
        // request has loaded the user, which is why the provider puts it at
        // the end of the `web` group and the README says to keep it there.
        let before = session.id();
        // Read first: a guard that lets the user go empties the session.
        let recorded = session.get::<String>(sessions::KEY);
        let user = auth.user().await?;
        let recalled = user.is_some() && session.id() != before;

        let Some(user) = user else {
            // A session Keyring recorded whose user the guard let go of:
            // laravel-rust's guard signs out every session made before the
            // password changed, by a fingerprint of its hash, without
            // Keyring. The browser is told it was signed out, as the PHP
            // package tells one whose record ended, and the record ends.
            if let Some(id) = recorded {
                sessions::end(&id, EndReason::Revoked, unix_now()).await?;
                session.forget(sessions::KEY);
                crate::assurance::flush(&session);

                return Ok(signed_out(&request));
            }

            let visit = Visit::of(&request);
            let response = next.run(request).await;

            // A sign in the application did itself, which Keyring's own
            // would have recorded by now.
            if let Some(user) = auth.user().await?
                && !session.has(sessions::KEY)
            {
                register(&session, &config, &user, &visit).await?;
            }

            return Ok(response);
        };

        let account = Account::of(&user, &config)?;

        // Someone Keyring no longer lets sign in, as an address that isn't
        // verified where registration hides who has an account, isn't left
        // signed in, whatever kept them so, as the PHP package's `keepOut()`.
        if !crate::verification::allows_sign_in(&user, Some(&session)).await? {
            return sign_out(&auth, &session, &request, &user, EndReason::NotAllowed).await;
        }

        let Some(id) = session.get::<String>(sessions::KEY) else {
            if recalled {
                return sign_out(&auth, &session, &request, &user, EndReason::Expired).await;
            }

            register(&session, &config, &user, &Visit::of(&request)).await?;

            return Ok(next.run(request).await);
        };

        // The session was recorded, but its record is gone: treated as
        // signed out rather than started over with a new window.
        let Some(record) = sessions::find(&id).await? else {
            return sign_out(&auth, &session, &request, &user, EndReason::Revoked).await;
        };

        let now = unix_now();
        let idle = i64::try_from(config.sessions.idle.as_secs()).unwrap_or(i64::MAX);

        if let Some(reason) = ended(&record, &account, now, idle) {
            return sign_out(&auth, &session, &request, &user, reason).await;
        }

        // Before anything checks the level, so inactivity lapses it first.
        crate::assurance::touch(&session, &config);

        // With `sessions.end_on_lapse`, a session ends with the level it
        // signed in at, where it would otherwise carry on at a lower one.
        if let Some(lapse) = crate::assurance::lapse(&session, &config) {
            let reason = if lapse == "idle" {
                EndReason::Idle
            } else {
                EndReason::Expired
            };

            return sign_out(&auth, &session, &request, &user, reason).await;
        }

        if now - record.last_activity_at >= 60 {
            sessions::touch(&record.id, now).await?;
        }

        Ok(next.run(request).await)
    }
}

/// Why the user can't carry on with this record, if they can't, as the PHP
/// package's `AuthenticateSession::ended()` decides.
fn ended(record: &Record, account: &Account, now: i64, idle: i64) -> Option<EndReason> {
    match record.revoked_at {
        // Revoked for timing out, as a sweep ends them, says so.
        Some(revoked_at) if record.replaced_by.is_none() && record.expires_at <= revoked_at => {
            Some(EndReason::Expired)
        }
        Some(revoked_at) if record.replaced_by.is_none() && record.idled_out(revoked_at, idle) => {
            Some(EndReason::Idle)
        }
        Some(_) => Some(EndReason::Revoked),
        None if record.expires_at <= now => Some(EndReason::Expired),
        None if !record.belongs_to(account) => Some(EndReason::OtherUser),
        // One "remember me" carried on from, which the PHP package moves
        // without ending: the browser still on it isn't the one that carried
        // on. A record a confirm or signing out everywhere else moved on from
        // has ended as well, and is caught above.
        None if record.replaced_by.is_some() => Some(EndReason::Revoked),
        None if record.idled_out(now, idle) => Some(EndReason::Idle),
        None => None,
    }
}

/// Sign the browser out for `reason`, say so ([`SessionEnded`](crate::events::SessionEnded)),
/// and answer as a signed-out session.
async fn sign_out<U: Authenticatable>(
    auth: &Auth<U>,
    session: &Session,
    request: &Request,
    user: &U,
    reason: EndReason,
) -> laravel::Result<Response> {
    login::sign_out(auth, session, reason).await?;

    crate::events::dispatch(crate::events::SessionEnded {
        user: user.clone(),
        reason: reason.as_str().to_owned(),
    })
    .await?;

    Ok(signed_out(request))
}

/// What a record keeps of the request that started it, read before the
/// request is handed on.
struct Visit {
    ip: Option<String>,
    user_agent: Option<String>,
    device: Option<String>,
}

impl Visit {
    fn of(request: &Request) -> Self {
        let config = config();

        Self {
            ip: config.recorded_ip(request),
            user_agent: request
                .header(header::USER_AGENT)
                .map(|agent| agent.chars().take(500).collect()),
            device: devices::token(request, &config),
        }
    }
}

/// Record a session that started some other way than Keyring's own sign
/// in. Nothing Keyring saw was proved, so it's at no assurance level.
async fn register<U>(
    session: &Session,
    config: &KeyringConfig,
    user: &U,
    visit: &Visit,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let now = unix_now();
    let account = Account::of(user, config)?;
    let absolute = i64::try_from(config.sessions.absolute.as_secs()).unwrap_or(i64::MAX);
    // The browser's device, if the account has signed in from it: nothing
    // was proved, so it gets no new one.
    let device = devices::find(visit.device.as_deref(), &account).await?;

    let id = sessions::start(sessions::Started {
        account: &account,
        guard: &config.guard,
        assurance: 0,
        device_id: device,
        ip: visit.ip.clone(),
        user_agent: visit.user_agent.clone(),
        now,
        expires_at: now.saturating_add(absolute),
    })
    .await?;

    session.put(sessions::KEY, &id);

    Ok(())
}

/// The request's `Auth`, shared with the handler's: the request caches one
/// per request, so a sign in the handler does is seen here after it.
pub(super) async fn auth_of<U: Authenticatable>(
    request: Request,
) -> laravel::Result<(Request, Auth<U>)> {
    let (parts, body) = request.into_http().into_parts();
    let auth = Auth::<U>::of(&parts).await;
    let request = Request::from_http(laravel::axum::http::Request::from_parts(parts, body));

    Ok((request, auth?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Record {
        Record {
            id: sessions::new_id(),
            user_id: "1".into(),
            user_type: "sqlite:users".into(),
            device_id: None,
            ip: None,
            user_agent: None,
            authenticated_at: 0,
            last_activity_at: 1_000,
            expires_at: 100_000,
            revoked_at: None,
            replaced_by: None,
            remembered: false,
            origin: None,
            impersonator_id: None,
        }
    }

    fn owner() -> Account {
        Account {
            id: 1,
            kind: "App\\Models\\User".into(),
            session_kind: "sqlite:users".into(),
        }
    }

    #[test]
    fn a_record_in_use_carries_on() {
        assert_eq!(ended(&record(), &owner(), 1_500, 7_200), None);
    }

    #[test]
    fn a_record_that_ended_or_ran_out_signs_the_browser_out() {
        let revoked = Record {
            revoked_at: Some(1_100),
            ..record()
        };
        let expired = Record {
            expires_at: 1_500,
            ..record()
        };

        assert_eq!(
            ended(&revoked, &owner(), 1_500, 7_200),
            Some(EndReason::Revoked)
        );
        assert_eq!(
            ended(&expired, &owner(), 1_500, 7_200),
            Some(EndReason::Expired)
        );
        assert_eq!(
            ended(&record(), &owner(), 8_201, 7_200),
            Some(EndReason::Idle)
        );
    }

    #[test]
    fn a_record_revoked_for_timing_out_says_so() {
        let swept = Record {
            revoked_at: Some(9_000),
            ..record()
        };

        assert_eq!(ended(&swept, &owner(), 9_100, 7_200), Some(EndReason::Idle));
    }

    #[test]
    fn another_users_record_signs_the_browser_out() {
        let theirs = Account { id: 2, ..owner() };

        assert_eq!(
            ended(&record(), &theirs, 1_500, 7_200),
            Some(EndReason::OtherUser)
        );
    }
}
