//! The session middleware: every signed-in request checked against
//! Keyring's registry, as the PHP package's `AuthenticateSession` does.

use std::marker::PhantomData;

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::axum::extract::FromRequestParts;
use laravel::http::{Middleware, Next, Request, Response, header};
use laravel::notification::ReceivesMail;
use laravel::session::Session;

use super::{config, session_ended};
use crate::account::Account;
use crate::config::KeyringConfig;
use crate::cookies::{self, QueuedCookies};
use crate::devices;
use crate::events::{self, ImpersonationEndReason};
use crate::impersonation::{self, Ending};
use crate::login::{self, unix_now};
use crate::remember;
use crate::risk::{Assessment, Checkpoint};
use crate::sessions::{self, EndReason, Idle, Record};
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
/// - Laravel for Rust's remember cookie signed the browser in. As in the PHP
///   package, it only carries on the session Keyring's own cookie names,
///   while that session's record is good, moving it to a new record with a
///   new cookie; without one the browser is signed out, so a copy of the
///   cookie kept after a session ended can't start a new one. A cookie used
///   a second time ends the session for both browsers holding it
///   (`reused`), but for the browser's other requests sent alongside the
///   one that used it, which join it within `sessions.remember_grace`.
///
/// Laravel for Rust can't destroy another browser's session by its ID, so this
/// check is what ends a session someone revoked from elsewhere (one session,
/// or everywhere else): the browser is signed out on its very next request,
/// whether its session cookie or a remember cookie brought it back.
///
/// With signals that run at [`Checkpoint::Request`] in `risk.signals`, each
/// request is assessed too, and the answer carried out: signing the session
/// out, or making it verify again before anything sensitive. A risk lock
/// signs out a browser "remember me" would bring back.
///
/// A handler of the application's own that signs the browser out with
/// `Auth::logout` has its session's record ended once it's done, as
/// `logged_out`, as the PHP package's `Logout` listener ends it; a browser
/// that was impersonating someone ends the impersonation too.
///
/// It also gives the browser the device cookie a sign in during the request
/// made for it, and keeps the browser's "remember me" cookie naming the
/// record its session is on.
///
/// [`KeyringServiceProvider`](crate::KeyringServiceProvider) adds it to the
/// end of the `web` group, unless `sessions.middleware` is off
/// ([`Sessions::middleware`](crate::config::Sessions::middleware)): then
/// the application adds it itself, ahead of [`RequirePasswordChange`](super::RequirePasswordChange).
///
/// Signing out here uses `Auth::logout`, which also gives the user a new
/// remember token. The PHP package signs out only this browser
/// (`logoutCurrentDevice`); Laravel for Rust has no way to leave the token as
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
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        // Where the security log and emails take the request's address and
        // browser from, wherever in the request they're written.
        crate::security_log::note_request(&mut request).await;

        let queued = QueuedCookies::default();
        request.extensions_mut().insert(queued.clone());
        let leave = remember::LeaveAlone::default();
        request.extensions_mut().insert(leave.clone());

        // What the browser holds, read before the request is handed on, so
        // the response can keep its "remember me" cookie in step.
        let config = config();
        let sent = cookies::Sent::of(&request);
        let held = remember::held(&request, &config);
        let session = request.extension::<Session>().cloned();

        let response = match self.check(request, next).await {
            Ok(response) => response,
            // A failure after a cookie was queued, such as a listener's after
            // a sign in gave the browser a new device token, still gives the
            // browser the cookie: its session is saved all the same, and
            // without it the browser would hold a value the tables no
            // longer have. The error is rendered as it would have been.
            Err(error) => {
                if let Some(session) = session.as_ref().filter(|_| !leave.left()) {
                    let _ = remember::sync(session, held.as_deref(), &sent, &queued, &config).await;
                }

                if queued.is_empty() {
                    return Err(error);
                }

                return Ok(queued.attach_to(laravel::http::IntoResponse::into_response(error)));
            }
        };

        if let Some(session) = session.filter(|_| !leave.left()) {
            remember::sync(&session, held.as_deref(), &sent, &queued, &config).await?;
        }

        Ok(queued.attach_to(response))
    }
}

impl<P> AuthenticateSession<P>
where
    P: UserProvider,
    P::User: ReceivesMail,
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
        // keeps the ID. Laravel for Rust doesn't say how the user was loaded any
        // other way. This only sees it while nothing ahead of it in the
        // request has loaded the user, which is why the provider puts it at
        // the end of the `web` group and the README says to keep it there.
        let before = session.id();
        // Read first: a guard that lets the user go empties the session.
        let recorded = session.get::<String>(sessions::KEY);
        let parked = impersonation::parked(&session);
        let user = auth.user().await?;
        let recalled = user.is_some() && session.id() != before;

        // Noted at once, before anything can fail: a request that fails
        // before the session is bound to a record or signed out still has
        // its session saved, and the next one, on that session, finds a
        // user and no record. Marked, it's carried on (or signed out) as
        // the recall it was, never recorded as a new sign in.
        if recalled {
            remember::bind(&session, true);
        }

        let Some(user) = user else {
            // Impersonating a user the guard let go of, deleted say, or
            // whose password changed: what's parked isn't left for the next
            // sign in on this session to go back with. It ends, and the
            // browser is signed out.
            if parked.is_some() {
                let current = match &recorded {
                    Some(id) => sessions::find(id).await?,
                    None => None,
                };
                // Boxed, as every impersonation step here: the middleware's
                // own future stays small for the requests that aren't one.
                let reason = Box::pin(impersonation::end(
                    Ending {
                        auth: &auth,
                        session: &session,
                        request: &request,
                        parked,
                        current,
                        user: None,
                    },
                    ImpersonationEndReason::Revoked,
                ))
                .await?;

                return super::impersonation::ended(&request, &session, reason);
            }

            // A session Keyring recorded whose user the guard let go of:
            // Laravel for Rust's guard signs out every session made before the
            // password changed, by a fingerprint of its hash, without
            // Keyring. The browser is told it was signed out, as the PHP
            // package tells one whose record ended, and the record ends.
            if let Some(id) = recorded {
                // The password may have changed under a reset or change
                // that was stopped early: what was started with the old
                // one since goes now ([`unsettled`](crate::passwords::unsettled)).
                if let Some(record) = sessions::find(&id).await? {
                    let users = laravel::container::resolve::<P>().await?;
                    if let Err(error) =
                        crate::passwords::unsettled::settle_for_record(&*users, &record).await
                    {
                        laravel::report(error);
                    }
                }

                sessions::end(&id, EndReason::Revoked, unix_now()).await?;
                session.forget(sessions::KEY);
                remember::bind(&session, false);
                crate::assurance::flush(&session);

                return session_ended(&request, EndReason::Revoked.as_str());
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

        // A reset or change stopped early may have saved since: if so, what
        // the old password started goes, this session's record with it,
        // which the rest of this signs the browser out for, back to the
        // impersonator for one impersonating the user.
        Box::pin(settle_unsettled::<P>(&user, &account)).await;

        let idle = Idle::of(&config);
        let current = match session.get::<String>(sessions::KEY) {
            Some(id) => sessions::find(&id).await?,
            None => None,
        };

        // A browser that's impersonating someone is held to the
        // impersonation, in place of what the user's own sessions are: it
        // ends, back to the impersonator, rather than signing anyone out.
        if parked.is_some() || current.as_ref().is_some_and(Record::is_impersonated) {
            return Box::pin(impersonating(
                &auth, &session, request, next, &config, &account, user, parked, current,
            ))
            .await;
        }

        // Someone Keyring no longer lets sign in (the application's
        // `allow_sign_in_when()`, or an address that isn't verified where
        // registration hides who has an account) isn't left signed in,
        // whatever kept them so, as the PHP package's `keepOut()`: every
        // session of theirs ends, with the remember token, trusted devices
        // and a pending email change, so nothing signs them in again the
        // moment they're let back. Then this browser is signed out.
        if !crate::verification::allows_sign_in(&user, Some(&session)).await? {
            let users = laravel::container::resolve::<P>().await?;
            let count = super::sign_out_everywhere(
                &*users,
                &user,
                &account,
                None,
                EndReason::NotAllowed,
                unix_now(),
            )
            .await?;

            if count > 0 {
                events::dispatch(events::SessionsRevoked {
                    user: user.clone(),
                    count,
                })
                .await?;
            }

            return kept_out(
                &auth,
                &session,
                &request,
                &user,
                &account,
                &config,
                EndReason::NotAllowed,
            )
            .await;
        }

        let Some(id) = session.get::<String>(sessions::KEY) else {
            // A session with no record yet that "remember me" signed in, on
            // this request or one that failed before it was bound.
            if recalled || remember::marked(&session) {
                return match resume(&auth, &session, &request, &user, &account, &config, true)
                    .await?
                {
                    Some(response) => Ok(response),
                    None => hand_on(&auth, &session, request, next).await,
                };
            }

            register(&session, &config, &user, &Visit::of(&request)).await?;

            return hand_on(&auth, &session, request, next).await;
        };

        // The session was recorded, but its record is gone: treated as
        // signed out rather than started over with a new window.
        let Some(record) = current.filter(|record| record.id == id) else {
            return sign_out(&auth, &session, &request, &user, EndReason::Revoked).await;
        };

        let now = unix_now();

        match ended(&record, &account, now, idle) {
            // Still open on a record "remember me" has carried on from, so
            // this isn't the browser that did.
            Some(EndReason::Reused) => {
                let said = reused(&user, &account, &record, idle, request.encrypter()?).await?;
                let response =
                    sign_out(&auth, &session, &request, &user, EndReason::Reused).await?;

                say(said).await?;

                return Ok(response);
            }
            Some(reason) => return sign_out(&auth, &session, &request, &user, reason).await,
            None => {}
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

        if !crate::risk::signals_for(&config, Checkpoint::Request).is_empty()
            // On the heap, as every request's future would otherwise carry
            // the signals' room.
            && let Some(response) = Box::pin(assess_risk::<P>(
                &auth, &session, &request, &user, &account, &config, &record, now,
            ))
            .await?
        {
            return Ok(response);
        }

        if now - record.last_activity_at >= 60 {
            sessions::touch(&record.id, now).await?;
        }

        let mut request = request;
        request.extensions_mut().insert(sessions::Checked(record));

        hand_on(&auth, &session, request, next).await
    }
}

/// Settle the account's mark ([`unsettled`](crate::passwords::unsettled)), if
/// it has one. A failure is reported, not answered: a cache that can't be
/// read doesn't sign anyone out.
async fn settle_unsettled<P>(user: &P::User, account: &Account)
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let settled = async {
        if !crate::passwords::unsettled::marked(account).await? {
            return Ok(None);
        }
        let users = laravel::container::resolve::<P>().await?;

        crate::passwords::unsettled::settle(&*users, user, account).await
    };

    if let Err(error) = settled.await {
        laravel::report(error);
    }
}

/// Hand a signed-in request on, then end its record if the application
/// signed the browser out itself, with `Auth::logout()`, as the PHP package
/// listens for Laravel's `Logout` event (`Sessions::signedOut()`). The
/// guard only forgets who is signed in: left at that, the record would stay
/// good until it timed out, and stay listed. Laravel for Rust announces no
/// sign-out, so this looks at the request's `Auth`, which the handler
/// shares, once the handler is done.
///
/// The record ends as `logged_out`. A browser that was impersonating
/// someone ends the impersonation too: the impersonator's parked session
/// ends with it, as nobody can come back to it now, and `ImpersonationEnded`
/// fires with `signed_out`. Neither fails the application's answer: a
/// registry that can't be reached is reported, as the PHP package rescues
/// both.
///
/// Keyring's own sign-outs have ended the record by the time the guard lets
/// go, and this finds nothing left to do. A handler that signs the user out
/// and someone in again isn't seen: the guard holds a user, as the PHP
/// package's `Login` isn't a sign-out either, though its `Logout` before it
/// is.
///
/// The record ended is the one the session was on when the handler signed
/// out, as the PHP package reads it when `Logout` fires: a handler that
/// moved the session to a new record first, with
/// [`Sessions::sign_out_others`](crate::Sessions::sign_out_others), ends
/// the new one.
async fn hand_on<U>(
    auth: &Auth<U>,
    session: &Session,
    request: Request,
    next: Next,
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    // Read first: signing out empties the session.
    let parked = impersonation::parked(session);
    let encrypter = request.encrypter().ok().cloned();

    let (response, recorded) =
        sessions::noting_the_record(session.get::<String>(sessions::KEY), next.run(request)).await;

    if let Some(id) = recorded
        && let Err(error) = Box::pin(signed_out_by_app(
            auth,
            session,
            &id,
            parked,
            encrypter.as_ref(),
        ))
        .await
    {
        laravel::report(error);
    }

    Ok(response)
}

/// [`hand_on`]'s look at what the handler did.
async fn signed_out_by_app<U>(
    auth: &Auth<U>,
    session: &Session,
    id: &str,
    parked: Option<impersonation::Parked>,
    encrypter: Option<&laravel::crypt::Encrypter>,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    if auth.user().await?.is_some() {
        return Ok(());
    }

    // Ended already, by Keyring's own sign-out, or moved on.
    if !sessions::find(id)
        .await?
        .is_some_and(|record| record.revoked_at.is_none() && record.replaced_by.is_none())
    {
        return Ok(());
    }

    // First, as the PHP package's listener has it, and reported rather than
    // returned, so the record still ends.
    if let (Some(parked), Some(encrypter)) = (parked, encrypter)
        && let Err(error) = impersonation::signed_out_of::<U>(parked, session, encrypter).await
    {
        laravel::report(error);
    }

    sessions::end(id, EndReason::LoggedOut, unix_now()).await?;

    Ok(())
}

/// Cheap mid-session checks, like the session cookie turning up in another
/// browser, as the PHP package's `AuthenticateSession::assessRisk()`.
/// Returns the signed-out answer when the session must end.
#[allow(clippy::too_many_arguments)]
async fn assess_risk<P>(
    auth: &Auth<P::User>,
    session: &Session,
    request: &Request,
    user: &P::User,
    account: &Account,
    config: &KeyringConfig,
    record: &Record,
    now: i64,
) -> laravel::Result<Option<Response>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let registered = registered(record, request.encrypter()?);
    let mut assessment = Assessment::new(Checkpoint::Request, request, user, account, config);
    assessment.session = Some(&registered);

    let risk = crate::risk::assess(&assessment).await?;
    let action =
        crate::risk::enforce_on::<P>(user, account, &risk, Checkpoint::Request, Some(session))
            .await?;

    if action.reauthenticate || action.deny || action.revoke_sessions {
        return Ok(Some(
            kept_out(
                auth,
                session,
                request,
                user,
                account,
                config,
                EndReason::Risk,
            )
            .await?,
        ));
    }

    // A step-up forgets what the session proved, which is the level it
    // signed in at running out. Where that ends a session, it ends this one:
    // with `sessions.end_on_lapse`, for a session that signed in at a level.
    if action.step_up && crate::assurance::ends_on_lapse(session, config) {
        return Ok(Some(
            kept_out(
                auth,
                session,
                request,
                user,
                account,
                config,
                EndReason::Risk,
            )
            .await?,
        ));
    }

    if !action.does_something() {
        return Ok(None);
    }

    // What's been seen, so the same change isn't acted on twice.
    let visit = Visit::of(request);

    // Ask again before anything sensitive. Only this request's copy of the
    // session forgets what it proved, so the session gets a new record.
    if action.step_up {
        crate::assurance::flush(session);
        sessions::reregister_quietly(
            account,
            session,
            record,
            visit.ip.as_deref(),
            visit.user_agent.as_deref(),
            now,
        )
        .await?;
    } else {
        sessions::note_seen(&record.id, visit.ip.as_deref(), visit.user_agent.as_deref()).await?;
    }

    Ok(None)
}

/// Sign out someone Keyring keeps out (`not_allowed`) or a risk answer
/// signs out (`risk`), as the PHP package's `signOut()` does for those: the
/// session "remember me" would carry on ends too, or the same cookies would
/// sign them in again the moment they're let back. Only when the cookie is
/// this account's: it's the browser's to send, and may name someone else's.
async fn kept_out<U>(
    auth: &Auth<U>,
    session: &Session,
    request: &Request,
    user: &U,
    account: &Account,
    config: &KeyringConfig,
    reason: EndReason,
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    if let Some(remembered) = remember::remembered(request, config)
        .await?
        .filter(|remembered| remembered.belongs_to(account))
    {
        sessions::end_latest(account, &remembered, reason, unix_now()).await?;
    }

    sign_out(auth, session, request, user, reason).await
}

/// Carry on impersonating, or end it, as the PHP package's `impersonating()`:
/// once it has run for `impersonation.lifetime`, its session was ended, the
/// impersonator's own one has, or the impersonator may no longer
/// impersonate the user. Nothing here counts as the user's own activity:
/// there's no level the user signed in at to lapse.
#[allow(clippy::too_many_arguments)]
async fn impersonating<U>(
    auth: &Auth<U>,
    session: &Session,
    request: Request,
    next: Next,
    config: &KeyringConfig,
    account: &Account,
    user: U,
    parked: Option<impersonation::Parked>,
    current: Option<Record>,
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    // The address and browser are the impersonator's, so they're left off
    // the user's log entries.
    crate::security_log::note_impersonated(account.id).await;

    let ending = impersonation::ending(
        config,
        request.encrypter()?,
        parked.as_ref(),
        current.as_ref(),
        &user,
    )
    .await?;

    if let Some(reason) = ending {
        let reason = impersonation::end(
            Ending {
                auth,
                session,
                request: &request,
                parked,
                current,
                user: Some(user),
            },
            reason,
        )
        .await?;

        return super::impersonation::ended(&request, session, reason);
    }

    // `ending` found both, or it would have ended it.
    let mut request = request;

    if let (Some(parked), Some(record)) = (parked, current) {
        crate::assurance::touch(session, config);
        impersonation::touch(config, session, &record, parked).await?;
        request.extensions_mut().insert(sessions::Checked(record));
    }

    hand_on(auth, session, request, next).await
}

/// Let "remember me" carry on the session it was ticked for, and nothing
/// else, as the PHP package's `AuthenticateSession::resume()`. Laravel for Rust's
/// remember cookie works for as long as the browser sends it, so on its own
/// a copy kept after a timeout would start a new session with a whole new
/// window. Keyring's cookie names the record it goes with, and the record
/// has to still be good. Returns the signed-out answer when it isn't, or
/// `None` to carry on.
///
/// The cookie works once: the session moves to a new record with a new
/// cookie, so a copy of the pair brings nothing back, and gives itself away
/// when it's tried ([`reused`]).
async fn resume<U>(
    auth: &Auth<U>,
    session: &Session,
    request: &Request,
    user: &U,
    account: &Account,
    config: &KeyringConfig,
    retry: bool,
) -> laravel::Result<Option<Response>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let idle = Idle::of(config);

    // The cookie signs in with nothing proved, so a risk lock refuses it
    // like any other sign in.
    if crate::risk::locked(account).await? {
        return Ok(Some(
            kept_out(
                auth,
                session,
                request,
                user,
                account,
                config,
                EndReason::Risk,
            )
            .await?,
        ));
    }

    // No cookie, or no record left for it: both are kept for as long as the
    // session could last, so it has run out.
    let Some(mut record) = remember::remembered(request, config).await? else {
        return signed_out_for(auth, session, request, user, EndReason::Expired).await;
    };

    let now = unix_now();
    let visit = Visit::of(request);
    let mut ended = ended(&record, account, now, idle);

    // A browser's first requests back arrive together, all with the cookie
    // the first of them uses up. The rest join the session that one carried
    // on, if it's still good.
    let grace = i64::try_from(config.sessions.remember_grace.as_secs()).unwrap_or(i64::MAX);
    let mut joining = false;

    if ended == Some(EndReason::Reused)
        && let Some(resumed) =
            sessions::overlapped(&record, visit.user_agent.as_deref(), grace, now).await?
    {
        joining = true;
        ended = self::ended(&resumed, account, now, idle);
        record = resumed;
    }

    match ended {
        Some(EndReason::Reused) => {
            let said = reused(user, account, &record, idle, request.encrypter()?).await?;
            let response = signed_out_for(auth, session, request, user, EndReason::Reused).await?;

            say(said).await?;

            return Ok(response);
        }
        Some(reason) => {
            // An idle session ends for good, as when its own request shows
            // it.
            if reason == EndReason::Idle {
                sessions::end(&record.id, EndReason::Idle, now).await?;
            }

            return signed_out_for(auth, session, request, user, reason).await;
        }
        None => {}
    }

    // The cookie proves nothing, so it can't carry a session on where a
    // session ends with the level it signed in at.
    if config.sessions.end_on_lapse {
        sessions::end(&record.id, EndReason::Expired, now).await?;

        return signed_out_for(auth, session, request, user, EndReason::Expired).await;
    }

    // Whatever this session held, the cookie proved none of it.
    crate::assurance::flush(session);

    if joining {
        sessions::put_record(session, &record.id);
        remember::bind(session, true);
        crate::assurance::touch(session, config);

        return Ok(None);
    }

    let Some(current) = sessions::resume(
        account,
        &record,
        visit.ip.clone(),
        visit.user_agent.clone(),
        now,
    )
    .await?
    else {
        // A request sent alongside this one used the cookie first, or the
        // session was revoked a moment ago. Looking again says which.
        return if retry {
            Box::pin(resume(auth, session, request, user, account, config, false)).await
        } else {
            signed_out_for(auth, session, request, user, EndReason::Revoked).await
        };
    };

    sessions::put_record(session, &current);
    remember::bind(session, true);

    // Not noted for `EndUnsavedSignIns`, as a sign in's record is: the page
    // the browser came back to may fail for reasons of its own, and the
    // session it's on is the one it had. A session that isn't saved leaves
    // the browser with the cookie it came with, which finds this record as
    // the one its record moved on to.

    // Recorded like a sign in, so a browser the account hasn't used is
    // announced as a new device. The cookie proved nothing, so it never
    // makes room for one under the device limit: at the limit, a browser
    // the account hasn't used gets none, and the owner is told all the same.
    // Revoking or reporting the device it signed in on still ends it
    // (`sessions::end_on_devices`).
    let device = devices::sign_in(request, config, account, devices::Proved::default()).await?;
    let unrecorded = device.is_none() && config.features.devices;
    let device_id = if unrecorded {
        None
    } else {
        device
            .as_ref()
            .map(|device| device.id.clone())
            .or_else(|| record.device_id.clone())
    };

    if device_id != record.device_id {
        sessions::move_to_device(&current, device_id.as_deref()).await?;
    }

    crate::assurance::touch(session, config);

    let Some(resumed) = sessions::find(&current).await? else {
        return Ok(None);
    };
    let registered = registered(&resumed, request.encrypter()?);
    let handle = registered.handle.clone();

    crate::events::dispatch(crate::events::SessionResumed {
        user: user.clone(),
        session: registered,
        handle: handle.clone(),
    })
    .await?;

    match device {
        Some(device) if device.new => {
            crate::events::dispatch(crate::events::NewDeviceSignedIn {
                user: user.clone(),
                device: crate::events::Device {
                    id: device.id,
                    name: device.name,
                    location: device.location,
                },
            })
            .await?;
        }
        None if unrecorded => {
            crate::events::dispatch(crate::events::UnrecordedDeviceSignedIn {
                user: user.clone(),
                handle,
                device: sessions::describe_device(visit.user_agent.as_deref()),
            })
            .await?;
        }
        _ => {}
    }

    Ok(None)
}

/// A record "remember me" already carried on from has turned up again: as
/// its cookie, too late or from another browser to be a request sent
/// alongside, or as a session still open on it. Two browsers held the same
/// cookies, and nothing says which is the owner's, so the session ends for
/// both, as the PHP package's `Sessions::reused()`: the record the other
/// one holds now ends for the reuse, and the used one is revoked, so
/// sending it again is refused as revoked and the reuse is said once.
///
/// A session it was carried on to that has since timed out is no reason to
/// keep quiet: the cookie was still used twice. Nothing is said when it had
/// already ended some other way.
///
/// Returns the [`RememberMeReused`](crate::events::RememberMeReused) to
/// dispatch, if there's one to say, which the caller says once this
/// browser is signed out ([`say`]), so a listener that fails can't leave
/// it signed in.
///
/// The remember token is left as it is here; signing this browser out
/// changes it anyway, as every sign out does (see `login::sign_out`).
pub(crate) async fn reused<U: Authenticatable>(
    user: &U,
    account: &Account,
    record: &Record,
    idle: Idle,
    encrypter: &laravel::crypt::Encrypter,
) -> laravel::Result<Option<crate::events::RememberMeReused<U>>> {
    let now = unix_now();

    let said = match sessions::end_latest(account, record, EndReason::Reused, now).await? {
        Some(current) => Some(current),
        None => sessions::latest(&record.id)
            .await?
            .filter(|latest| latest.timed_out(idle)),
    };

    let Some(said) = said else {
        return Ok(None);
    };

    sessions::end(&record.id, EndReason::Revoked, now).await?;

    let registered = registered(&said, encrypter);

    Ok(Some(crate::events::RememberMeReused {
        user: user.clone(),
        handle: registered.handle.clone(),
        session: registered,
    }))
}

/// Say a reuse [`reused`] found, if it found one.
pub(crate) async fn say<U: Authenticatable>(
    said: Option<crate::events::RememberMeReused<U>>,
) -> laravel::Result<()> {
    match said {
        Some(said) => crate::events::dispatch(said).await,
        None => Ok(()),
    }
}

/// A record as an event carries it, by its handle.
fn registered(
    record: &Record,
    encrypter: &laravel::crypt::Encrypter,
) -> crate::events::RegisteredSession {
    crate::events::RegisteredSession {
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
    }
}

/// [`sign_out`], as a resume that can't carry on answers.
async fn signed_out_for<U: Authenticatable>(
    auth: &Auth<U>,
    session: &Session,
    request: &Request,
    user: &U,
    reason: EndReason,
) -> laravel::Result<Option<Response>> {
    Ok(Some(sign_out(auth, session, request, user, reason).await?))
}

/// Why the user can't carry on with this record, if they can't, as the PHP
/// package's `AuthenticateSession::ended()` decides. [`EndReason::Reused`]
/// is one "remember me" has already carried on from.
fn ended(record: &Record, account: &Account, now: i64, idle: Idle) -> Option<EndReason> {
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
        // One "remember me" carried on from, which moves without ending: the
        // browser still on it isn't the one that carried on. A record a
        // confirm or signing out everywhere else moved on from has ended as
        // well, and is caught above.
        None if record.replaced_by.is_some() => Some(EndReason::Reused),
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

    session_ended(request, reason.as_str())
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
        remembered: false,
        max: config.sessions.max,
        idle: sessions::Idle::of(config),
    })
    .await?;

    sessions::put_record(session, &id);
    remember::bind(session, false);

    Ok(())
}

/// The request's `Auth`, shared with the handler's: the request caches one
/// per request, so a sign in the handler does is seen here after it.
pub(super) async fn auth_of<U: Authenticatable>(
    request: Request,
) -> laravel::Result<(Request, Auth<U>)> {
    let (mut parts, body) = request.into_http().into_parts();
    let auth = <Auth<U> as FromRequestParts<()>>::from_request_parts(&mut parts, &()).await;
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
            guard: "web".into(),
            device_id: None,
            assurance: 0,
            ip: None,
            user_agent: None,
            authenticated_at: 0,
            last_activity_at: 1_000,
            expires_at: 100_000,
            revoked_at: None,
            replaced_by: None,
            replaced_at: None,
            remembered: false,
            origin: None,
            impersonator_id: None,
            impersonator_type: None,
            impersonator_session: None,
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
        assert_eq!(ended(&record(), &owner(), 1_500, Idle::flat(7_200)), None);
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
            ended(&revoked, &owner(), 1_500, Idle::flat(7_200)),
            Some(EndReason::Revoked)
        );
        assert_eq!(
            ended(&expired, &owner(), 1_500, Idle::flat(7_200)),
            Some(EndReason::Expired)
        );
        assert_eq!(
            ended(&record(), &owner(), 8_201, Idle::flat(7_200)),
            Some(EndReason::Idle)
        );
    }

    #[test]
    fn a_record_remember_me_carried_on_from_is_a_reuse() {
        let carried_on = Record {
            replaced_by: Some(sessions::new_id()),
            ..record()
        };
        let idle = Idle::flat(7_200);

        assert_eq!(
            ended(&carried_on, &owner(), 1_500, idle),
            Some(EndReason::Reused)
        );
        // Ahead of idling out: whoever holds it is a second browser.
        assert_eq!(
            ended(&carried_on, &owner(), 8_201, idle),
            Some(EndReason::Reused)
        );
        // Behind running out, another owner, and ending.
        assert_eq!(
            ended(
                &Record {
                    expires_at: 1_500,
                    ..carried_on.clone()
                },
                &owner(),
                1_500,
                idle
            ),
            Some(EndReason::Expired)
        );
        assert_eq!(
            ended(&carried_on, &Account { id: 2, ..owner() }, 1_500, idle),
            Some(EndReason::OtherUser)
        );
        // A record a confirm moved on from is revoked as it moves.
        assert_eq!(
            ended(
                &Record {
                    revoked_at: Some(1_100),
                    ..carried_on
                },
                &owner(),
                1_500,
                idle
            ),
            Some(EndReason::Revoked)
        );
    }

    #[test]
    fn a_remembered_record_idles_out_on_its_own_clock() {
        let remembered = Record {
            remembered: true,
            expires_at: 10_000_000,
            ..record()
        };
        let idle = Idle {
            plain: 7_200,
            remembered: 14 * 24 * 60 * 60,
        };

        assert_eq!(ended(&remembered, &owner(), 8_201, idle), None);
        assert_eq!(
            ended(&remembered, &owner(), 1_000 + 14 * 24 * 60 * 60 + 1, idle),
            Some(EndReason::Idle)
        );
    }

    #[test]
    fn a_record_revoked_for_timing_out_says_so() {
        let swept = Record {
            revoked_at: Some(9_000),
            ..record()
        };

        assert_eq!(
            ended(&swept, &owner(), 9_100, Idle::flat(7_200)),
            Some(EndReason::Idle)
        );
    }

    #[test]
    fn another_users_record_signs_the_browser_out() {
        let theirs = Account { id: 2, ..owner() };

        assert_eq!(
            ended(&record(), &theirs, 1_500, Idle::flat(7_200)),
            Some(EndReason::OtherUser)
        );
    }
}
