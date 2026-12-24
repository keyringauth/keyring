//! The sessions registry from the application's own code, as the PHP
//! package's `Sessions` service, `SessionRegistry::revokeEveryone()` and
//! `SignIn::out()`: listing where a user is signed in, ending one session
//! or all of them, and signing the browser out.

use std::marker::PhantomData;

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::crypt::Encrypter;
use laravel::http::Request;
use laravel::session::Session;
use serde_json::Value;

use crate::account::Account;
use crate::config::KeyringConfig;
use crate::events;
use crate::login::unix_now;
use crate::sessions::{self, EndReason, Idle, Record};
use crate::user::IntegerId;

/// One of a user's sessions in Keyring's registry, as the PHP package's
/// `RegisteredSession`, without the registry IDs, which never leave the
/// server: whoever could read one could come back as the session. It goes
/// by its [`handle`](Self::handle), as `GET /user/sessions` names it.
///
/// Times are in seconds since the epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RegisteredSession {
    /// What the session goes by outside the server, the same across every
    /// record it moves to.
    pub handle: String,
    /// The device it signed in from, by its ID.
    pub device_id: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub authenticated_at: i64,
    pub last_activity_at: i64,
    pub expires_at: i64,
    /// When it ended, if it has.
    pub revoked_at: Option<i64>,
    /// The user ticked "remember me".
    pub remembered: bool,
    /// Someone else is signed in to it as the user (impersonation).
    pub impersonated: bool,
    /// The record's ID, which stays on the server.
    id: String,
    replaced: bool,
}

impl RegisteredSession {
    fn of(record: Record, encrypter: &Encrypter) -> Self {
        Self {
            handle: sessions::handles(encrypter, record.origin())
                .into_iter()
                .next()
                .unwrap_or_default(),
            device_id: record.device_id.clone(),
            ip: record.ip.clone(),
            user_agent: record.user_agent.clone(),
            authenticated_at: record.authenticated_at,
            last_activity_at: record.last_activity_at,
            expires_at: record.expires_at,
            revoked_at: record.revoked_at,
            remembered: record.remembered,
            impersonated: record.is_impersonated(),
            replaced: record.replaced_by.is_some(),
            id: record.id,
        }
    }

    /// Whether it can still be carried on at `now`, as the PHP package's
    /// `RegisteredSession::isActive()`: not ended, not moved to a newer
    /// record, and not past its end. One that has gone unused too long
    /// counts until something comes across it.
    pub fn is_active(&self, now: i64) -> bool {
        self.revoked_at.is_none() && !self.replaced && self.expires_at > now
    }
}

/// The sessions of the users `P` provides, as the PHP package's `Sessions`
/// service. Each function stands for the PHP method it names, and does what
/// Keyring's own routes do with it: the same reasons for ending a session,
/// the same events (each record that ends is announced as
/// [`RegisteredSessionEnded`](crate::events::RegisteredSessionEnded)), the
/// same security log, and the same lock on the user's sessions, so a change
/// here and one a request is making take turns.
///
/// ```no_run
/// # #[derive(Clone)] struct User;
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { 1 }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # struct Users;
/// # impl laravel::auth::UserProvider for Users {
/// #     type User = User;
/// #     async fn find(&self, _: &i64) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn update_password(&self, _: &User, _: &laravel::hash::PasswordHash) -> laravel::Result<()> { Ok(()) }
/// #     async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> { Ok(()) }
/// # }
/// use laravel_keyring::Sessions;
///
/// # async fn ban(user: User) -> laravel::Result<()> {
/// // Once the application stops letting them sign in.
/// let ended = Sessions::<Users>::sign_out_everywhere(&user, None).await?;
/// # let _ = ended;
/// # Ok(())
/// # }
/// ```
pub struct Sessions<P>(PhantomData<fn() -> P>);

impl<P> Sessions<P>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    /// Sign the user out everywhere but `except`, and close the other ways
    /// back in without a full sign in, as the PHP package's
    /// `Sessions::signOutEverywhere()`: the remember token changes, so no
    /// "remember me" cookie brings a browser back; no device stays trusted
    /// (but `except`'s); and an email change waiting for confirmation is
    /// cancelled, though its "this wasn't me" link keeps working. Returns
    /// how many sessions ended, each for `revoked`, as the PHP package's
    /// registry ends one without a reason given. Nothing else is
    /// dispatched: dispatch [`SessionsRevoked`](events::SessionsRevoked)
    /// yourself if listeners should hear of it, as `keyring:sign-out` does.
    ///
    /// The rest is done whether or not ending the sessions failed part way,
    /// and the first failure is returned once it is: the sessions it ended
    /// stay ended.
    ///
    /// # Errors
    ///
    /// When the database, the cache lock on the user's sessions or the user
    /// provider fails.
    pub async fn sign_out_everywhere(
        user: &P::User,
        except: Option<&RegisteredSession>,
    ) -> laravel::Result<u64> {
        let config = config();
        let users = laravel::container::resolve::<P>().await?;

        crate::http::sign_out_everywhere(
            &*users,
            user,
            &Account::of(user, &config)?,
            except.map(|session| session.id.as_str()),
            EndReason::Revoked,
            unix_now(),
        )
        .await
    }

    /// Sign the user out everywhere but this browser, as the PHP package's
    /// `Sessions::signOutOthers()` and `DELETE /user/sessions`: as
    /// [`sign_out_everywhere`](Self::sign_out_everywhere), for
    /// `signed_out_everywhere`, keeping this session's device trusted, then
    /// this session moves to a new ID and record, so whoever copied its
    /// cookie doesn't get to stay either. Dispatches
    /// [`SessionsRevoked`](events::SessionsRevoked) once the session has
    /// moved, and returns how many sessions ended. The route's rate limit
    /// isn't applied: that's the route's, as in the PHP package.
    ///
    /// # Errors
    ///
    /// As [`sign_out_everywhere`](Self::sign_out_everywhere), and when the
    /// session can't move to a new ID.
    pub async fn sign_out_others(
        user: &P::User,
        session: &Session,
        request: &Request,
    ) -> laravel::Result<u64> {
        let config = config();
        let users = laravel::container::resolve::<P>().await?;

        crate::http::sign_out_others_here(
            &*users,
            user,
            &Account::of(user, &config)?,
            session,
            request,
            unix_now(),
        )
        .await
    }

    /// The user's sessions that can still be carried on, most recently
    /// active first, as the PHP package's `Sessions::active()`. One that has
    /// idled out is over, and left out, though its record only says so once
    /// something comes across it.
    ///
    /// # Errors
    ///
    /// When the database fails.
    pub async fn active(user: &P::User) -> laravel::Result<Vec<RegisteredSession>> {
        let config = config();
        let encrypter = encrypter()?;

        Ok(
            sessions::active(&Account::of(user, &config)?, unix_now(), Idle::of(&config))
                .await?
                .into_iter()
                .map(|record| RegisteredSession::of(record, &encrypter))
                .collect(),
        )
    }

    /// The user's sessions as `GET /user/sessions` lists them, as the PHP
    /// package's `Sessions::list()`: each under its handle, with its device's
    /// name, and `current` for the one `session` is on. An impersonated one
    /// has no name, IP address or device, and is left out with
    /// `impersonation.show_in_sessions` off unless it's this one.
    ///
    /// # Errors
    ///
    /// When the database fails.
    pub async fn list(user: &P::User, session: &Session) -> laravel::Result<Vec<Value>> {
        crate::http::list_sessions(user, session, &encrypter()?).await
    }

    /// The user's session with this handle, if it's one that can still be
    /// carried on, as the PHP package's `Sessions::find()`: only ever looked
    /// for among the user's own. A handle given under a previous
    /// application key still counts.
    ///
    /// # Errors
    ///
    /// When the database fails.
    pub async fn find(user: &P::User, handle: &str) -> laravel::Result<Option<RegisteredSession>> {
        let config = config();
        let encrypter = encrypter()?;

        Ok(sessions::find_by_handle(
            &Account::of(user, &config)?,
            handle,
            &encrypter,
            unix_now(),
            Idle::of(&config),
        )
        .await?
        .map(|record| RegisteredSession::of(record, &encrypter)))
    }

    /// End one of the user's sessions, wherever it is by now, as the PHP
    /// package's `Sessions::revoke()`: "remember me" may have carried it on
    /// to another record since it was found. It ends for `revoked`, and is
    /// announced. Returns whether a session ended here: not when it had
    /// ended already, or isn't the user's.
    ///
    /// Ending the browser's own session this way leaves the browser signed
    /// in until its next request, which `AuthenticateSession` signs out.
    /// Use [`sign_out`](Self::sign_out) for that, as
    /// `DELETE /user/sessions/{session}` does.
    ///
    /// # Errors
    ///
    /// When the database or the cache lock on the user's sessions fails.
    pub async fn revoke(user: &P::User, session: &RegisteredSession) -> laravel::Result<bool> {
        let config = config();
        let account = Account::of(user, &config)?;

        let Some(record) = sessions::find(&session.id).await? else {
            return Ok(false);
        };

        if !record.belongs_to(&account) {
            return Ok(false);
        }

        sessions::revoke(&account, &record, EndReason::Revoked, unix_now()).await
    }

    /// The session the browser is on, whatever its state, as the PHP
    /// package's `Sessions::current()`. `None` outside a session Keyring
    /// registered.
    ///
    /// # Errors
    ///
    /// When the database fails.
    pub async fn current(session: &Session) -> laravel::Result<Option<RegisteredSession>> {
        let Some(id) = session.get::<String>(sessions::KEY) else {
            return Ok(None);
        };
        let encrypter = encrypter()?;

        Ok(sessions::find(&id)
            .await?
            .map(|record| RegisteredSession::of(record, &encrypter)))
    }

    /// Whether the user is still signed in on the session with this handle,
    /// as the PHP package's `Sessions::stillSignedIn()`, for code that knows
    /// a session by its handle and nothing else, such as a single sign-on
    /// provider that signed a client in on it. Only while Keyring still
    /// lets the user sign in, and the session can still be carried on,
    /// under Keyring's guard. Asking changes nothing: it doesn't count as
    /// activity.
    ///
    /// It says only that the user is signed in, not how strongly, and can't
    /// see what only the browser's own requests check: `end_on_lapse`, risk
    /// locks and the per-request risk signals.
    ///
    /// # Errors
    ///
    /// When the database fails.
    pub async fn still_signed_in(user: &P::User, handle: &str) -> laravel::Result<bool> {
        if !crate::verification::allows_sign_in(user, None).await? {
            return Ok(false);
        }

        let Some(session) = Self::find(user, handle).await? else {
            return Ok(false);
        };
        let guard = sessions::find(&session.id)
            .await?
            .map(|record| record.guard);

        Ok(guard.as_deref() == Some(config().guard.as_str()))
    }

    /// Sign every user out of every session, as the PHP package's
    /// `SessionRegistry::revokeEveryone()` and `keyring:sign-out --all`:
    /// every session that signed in up to now ends, and one
    /// [`EveryoneSignedOut`](events::EveryoneSignedOut) says so in place of
    /// an event for each. A sign in after it starts a session as usual.
    /// Trusted devices and passwords are left as they are.
    ///
    /// # Errors
    ///
    /// When the database fails part way. What ended stays ended, and is
    /// announced.
    pub async fn sign_out_everyone() -> laravel::Result<()> {
        crate::announce::revoke_everyone().await
    }

    /// Sign the browser out, as the PHP package's `SignIn::out()` and
    /// `POST /logout`: its session ends, for `logged_out`, and it moves to
    /// a new, empty session, with a new CSRF token. Returns who was signed
    /// in, and dispatches [`LoggedOut`](events::LoggedOut) for them.
    ///
    /// Signing out on purpose gives the user a new remember token, as
    /// Laravel does, which signs out every browser "remember me" would
    /// bring back. With `only_this_browser`, the token is left alone, as
    /// Laravel's `logoutCurrentDevice()` leaves it, unless the session's
    /// record can't be ended: its "remember me" cookies would still bring
    /// it back, so the user gets a new token then too. A browser that's
    /// impersonating someone is always signed out of this browser only,
    /// and the impersonator's own session, parked meanwhile, ends with it.
    /// The user's remember token doesn't change for it, whatever happens
    /// to the record: the browser's cookies are the impersonator's.
    ///
    /// The browser is signed out whatever happens to the record: a record
    /// that can't be ended is returned as the error, never left signed in.
    ///
    /// # Errors
    ///
    /// When the database, the session or the user provider fails, or a
    /// listener does.
    pub async fn sign_out(
        auth: &Auth<P::User>,
        session: &Session,
        request: &Request,
        only_this_browser: bool,
    ) -> laravel::Result<Option<P::User>> {
        let user = auth.user().await?;

        if crate::impersonation::active(session) {
            let ended = crate::impersonation::signed_out::<P::User>(session, request).await;
            let signed_out = crate::impersonation::sign_out_browser(
                auth,
                session,
                EndReason::LoggedOut,
                crate::login::unix_now(),
            )
            .await;

            ended?;
            signed_out?;
        } else if only_this_browser {
            crate::login::sign_out_current_device(auth, session, EndReason::LoggedOut).await?;
        } else {
            crate::login::sign_out(auth, session, EndReason::LoggedOut).await?;
        }

        if let Some(user) = &user {
            events::dispatch(events::LoggedOut { user: user.clone() }).await?;
        }

        Ok(user)
    }
}

impl<P> std::fmt::Debug for Sessions<P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Sessions")
    }
}

fn config() -> KeyringConfig {
    laravel::config().section::<KeyringConfig>().clone()
}

fn encrypter() -> laravel::Result<Encrypter> {
    Ok(Encrypter::from_config(&laravel::config().app)?)
}
