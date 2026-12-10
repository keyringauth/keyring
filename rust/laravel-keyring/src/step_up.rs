//! Sending a signed-in user to prove who they are again before going on, as
//! the PHP package's `StepUp` does: deciding whether what the session proved
//! is enough, starting a confirm when it isn't, and finishing one.
//!
//! The `RequireFreshVerification` middleware asks [`unless_fresh`], and so
//! can a handler that only sometimes needs a fresh verification. The confirm
//! routes start one with [`start`] and finish it with [`confirmed`].

use laravel::auth::{Authenticatable, UserProvider};
use laravel::http::{Request, Response};
use laravel::session::Session;

use crate::account::Account;
use crate::assurance::Counted;
use crate::config::KeyringConfig;
use crate::login::attempts::{self, Attempt};
use crate::login::{Purpose, Requirement, SignInRecord, authenticators, unix_now};
use crate::sessions;
use crate::user::IntegerId;

/// The confirm page's URL.
pub(crate) const CONFIRM_PAGE: &str = "/confirm";

/// What a request that needs a verification from `since` on (in seconds
/// since the epoch) is answered with, or `None` when the user has given one,
/// as the PHP package's `StepUp::unlessFresh()`. It asks for the strongest
/// the account can give ([`crate::policy::fresh`]), and goes by when each
/// factor was proved, so give `since` as a fixed moment rather than one that
/// moves on with every request.
///
/// Otherwise it begins a confirm and answers as
/// `RequireFreshVerification` describes: a `423` naming the confirm page for
/// JSON, a redirect there for anything else, or the `403` `enroll-first` for
/// a user who couldn't meet it on the confirm page.
pub(crate) async fn unless_fresh<P>(
    request: &Request,
    session: &Session,
    config: &KeyringConfig,
    user: &P::User,
    since: i64,
) -> laravel::Result<Option<Response>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let authenticators = authenticators::load(
        config,
        user.auth_id().to_i64()?,
        crate::passwords::has_password(user),
    )
    .await?;
    let known = checks_every(user, &authenticators);

    unless_fresh_checked::<P>(
        request,
        session,
        config,
        user,
        since,
        &authenticators,
        known,
    )
    .await
}

async fn unless_fresh_checked<P>(
    request: &Request,
    session: &Session,
    config: &KeyringConfig,
    user: &P::User,
    since: i64,
    authenticators: &[authenticators::Authenticator],
    known: bool,
) -> laravel::Result<Option<Response>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let requirement = crate::policy::fresh(user, request, authenticators, config).await?;
    let proved = proved(request, session, config, user).await?;

    if known && requirement.is_met_by(&proved.since(since)) {
        return Ok(None);
    }

    // Whoever is impersonating the user can't prove anything as them.
    if crate::impersonation::active(session) {
        return crate::http::refuse_while_impersonating(request).map(Some);
    }

    // Without the sign-in methods to meet it on the confirm page,
    // confirming can't help: the user would prove what they can and be
    // stuck, or go round in a loop.
    if !requirement.can_confirm(authenticators, config) {
        return enroll_first(request, session, config, user, None, Some(&requirement)).map(Some);
    }

    let users = laravel::container::resolve::<P>().await?;
    begin(session, &*users, config, user, requirement).await?;

    confirmation_required(request).map(Some)
}

/// What a request that needs the session to be at `level` is answered
/// with, or `None` when it is, as the PHP package's `StepUp::unlessReached()`
/// behind `keyring:aal2`: each level counts what still counts toward it on
/// its own clock, and that has to meet `requirement` too, the level's own
/// or one that asks more of it (`keyring:aal2,device-bound`). Otherwise it
/// begins a confirm for the requirement, building on what still counts toward
/// the level, and answers as [`unless_fresh`] does.
pub(crate) async fn unless_reached<P>(
    request: &Request,
    session: &Session,
    config: &KeyringConfig,
    user: &P::User,
    level: u8,
    requirement: Requirement,
) -> laravel::Result<Option<Response>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let authenticators = authenticators::load(
        config,
        user.auth_id().to_i64()?,
        crate::passwords::has_password(user),
    )
    .await?;
    let known = checks_every(user, &authenticators);

    unless_reached_checked::<P>(
        request,
        session,
        config,
        user,
        level,
        requirement,
        &authenticators,
        known,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn unless_reached_checked<P>(
    request: &Request,
    session: &Session,
    config: &KeyringConfig,
    user: &P::User,
    level: u8,
    requirement: Requirement,
    authenticators: &[authenticators::Authenticator],
    known: bool,
) -> laravel::Result<Option<Response>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let proved = proved(request, session, config, user).await?;

    if !known {
        if crate::impersonation::active(session) {
            return crate::http::refuse_while_impersonating(request).map(Some);
        }

        if !requirement.can_confirm(authenticators, config) {
            return enroll_first(request, session, config, user, None, Some(&requirement))
                .map(Some);
        }

        let users = laravel::container::resolve::<P>().await?;
        begin(session, &*users, config, user, requirement).await?;

        return confirmation_required(request).map(Some);
    }

    if reached(&proved, config, level, &requirement) {
        return Ok(None);
    }

    // Whoever is impersonating the user can't prove anything as them.
    if crate::impersonation::active(session) {
        return crate::http::refuse_while_impersonating(request).map(Some);
    }

    let carried = proved.counting_toward(config, level);

    if !requirement.can_confirm_with(authenticators, &carried, config) {
        return enroll_first(request, session, config, user, None, Some(&requirement)).map(Some);
    }

    let users = laravel::container::resolve::<P>().await?;
    begin_with(session, &*users, config, user, requirement, carried).await?;

    confirmation_required(request).map(Some)
}

/// What a request that needs a verification from `since` on, and the
/// session at `level` when one is given, is answered with, as the PHP
/// package's `StepUp::unlessFresh($request, $since, $level)` behind
/// `unlessMet()`: the fresh requirement with the level's as well, in one
/// confirm. When the account can't give both in one confirm, they're asked
/// in turn: the level first ([`unless_reached`]), then the fresh
/// verification alone. Without a level it's [`unless_fresh`].
pub(crate) async fn unless_fresh_at_level<P>(
    request: &Request,
    session: &Session,
    config: &KeyringConfig,
    user: &P::User,
    since: i64,
    level: Option<u8>,
) -> laravel::Result<Option<Response>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let Some(level) = level else {
        return unless_fresh::<P>(request, session, config, user, since).await;
    };

    let authenticators = authenticators::load(
        config,
        user.auth_id().to_i64()?,
        crate::passwords::has_password(user),
    )
    .await?;
    let requirement =
        crate::policy::fresh_at_level(user, request, &authenticators, config, Some(level)).await?;
    let proved = proved(request, session, config, user).await?;

    let known = checks_every(user, &authenticators);
    if known && verified_since(&proved, config, since, &requirement, Some(level)) {
        return Ok(None);
    }

    if !requirement.can_confirm(&authenticators, config) {
        if let Some(response) = unless_reached_checked::<P>(
            request,
            session,
            config,
            user,
            level,
            Requirement::for_level(level),
            &authenticators,
            known,
        )
        .await?
        {
            return Ok(Some(response));
        }

        return unless_fresh_checked::<P>(
            request,
            session,
            config,
            user,
            since,
            &authenticators,
            known,
        )
        .await;
    }

    // Whoever is impersonating the user can't prove anything as them.
    if crate::impersonation::active(session) {
        return crate::http::refuse_while_impersonating(request).map(Some);
    }

    let users = laravel::container::resolve::<P>().await?;
    begin(session, &*users, config, user, requirement).await?;

    confirmation_required(request).map(Some)
}

/// Whether [`unless_fresh_at_level`] would let the request through, asked
/// without starting a confirm, saving the page to come back to, or sending
/// the user to enroll, as the PHP package's `StepUp::meets()`: `since` is
/// `None` for a level alone.
pub(crate) async fn meets<U>(
    request: &Request,
    session: &Session,
    config: &KeyringConfig,
    user: &U,
    level: Option<u8>,
    since: Option<i64>,
) -> laravel::Result<bool>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let proved = proved(request, session, config, user).await?;
    let authenticators = authenticators::load(
        config,
        user.auth_id().to_i64()?,
        crate::passwords::has_password(user),
    )
    .await?;

    if !checks_every(user, &authenticators) {
        return Ok(false);
    }

    let Some(since) = since else {
        let level = level.unwrap_or(1);

        return Ok(reached(
            &proved,
            config,
            level,
            &Requirement::for_level(level),
        ));
    };

    let requirement =
        crate::policy::fresh_at_level(user, request, &authenticators, config, level).await?;

    if verified_since(&proved, config, since, &requirement, level) {
        return Ok(true);
    }

    let Some(level) = level else {
        return Ok(false);
    };

    // In turn, as a confirm would ask them.
    Ok(!requirement.can_confirm(&authenticators, config)
        && reached(&proved, config, level, &Requirement::for_level(level))
        && verified_since(
            &proved,
            config,
            since,
            &crate::policy::fresh(user, request, &authenticators, config).await?,
            None,
        ))
}

/// What the session proved, counted for `user` alone, as the PHP package
/// reads it through its session guard: the session's record has to belong
/// to them. A route whose user came from elsewhere, such as Laravel for Rust's
/// `Authenticate::via()` with a request guard, can be on a browser session
/// someone else signed in to, and what they proved isn't the user's. Such a
/// session counts as having proved nothing, so the user is asked to
/// confirm (or enroll) rather than let through. Only the user's own
/// authenticators count.
///
/// `AuthenticateSession` has checked the record on most requests, and it's
/// read from there rather than looked up again.
async fn proved<'a, U>(
    request: &Request,
    session: &'a Session,
    config: &KeyringConfig,
    user: &U,
) -> laravel::Result<Counted<'a, Session>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let account = Account::of(user, config)?;
    let Some(id) = session.get::<String>(sessions::KEY) else {
        return Ok(Counted::nothing(session));
    };

    let owned = match request.extension::<sessions::Checked>() {
        Some(checked) if checked.0.id == id => checked.0.belongs_to(&account),
        _ => sessions::find(&id)
            .await?
            .is_some_and(|record| record.belongs_to(&account)),
    };

    if owned {
        Counted::of_owner(session, &account).await
    } else {
        Ok(Counted::nothing(session))
    }
}

/// Whether the session has reached `level`, and what still counts toward it
/// meets `requirement`, as the PHP package's `StepUp::reached()`.
fn reached(
    proved: &Counted<'_, Session>,
    config: &KeyringConfig,
    level: u8,
    requirement: &Requirement,
) -> bool {
    proved.level(config, 0) >= level
        && requirement.is_met_by(&proved.counting_toward(config, level))
}

/// Whether the user proved what `requirement` asks at or after `since`, by
/// when they really proved it, and the session has reached `level` when
/// one is given, as the PHP package's `StepUp::verifiedSince()`.
fn verified_since(
    proved: &Counted<'_, Session>,
    config: &KeyringConfig,
    since: i64,
    requirement: &Requirement,
    level: Option<u8>,
) -> bool {
    if let Some(level) = level
        && !reached(proved, config, level, &Requirement::for_level(level))
    {
        return false;
    }

    requirement.is_met_by(&proved.since(since))
}

/// Begin a confirm for `requirement`, or carry on with the one in progress
/// when it's for the same requirement, so a page that asks again halfway
/// through doesn't lose what the user already proved: the PHP package's
/// `StepUp::begin()`.
async fn begin<P>(
    session: &Session,
    users: &P,
    config: &KeyringConfig,
    user: &P::User,
    requirement: Requirement,
) -> laravel::Result<()>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    begin_with(session, users, config, user, requirement, Vec::new()).await
}

async fn begin_with<P>(
    session: &Session,
    users: &P,
    config: &KeyringConfig,
    user: &P::User,
    requirement: Requirement,
    carried: Vec<crate::login::Proof>,
) -> laravel::Result<()>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let id = user.auth_id().to_i64()?;
    let current = attempts::current_for(
        session,
        Purpose::Confirm,
        Some(id),
        users,
        config,
        unix_now(),
    )
    .await?;

    if current.is_some_and(|(attempt, _)| attempt.requirement == requirement) {
        return Ok(());
    }

    start_with(session, config, user, requirement, carried).map(|_| ())
}

/// Start a confirm for the signed-in user that has to meet `requirement`,
/// asked afresh, and keep it in the session in place of any in progress.
pub(crate) fn start<U>(
    session: &Session,
    config: &KeyringConfig,
    user: &U,
    requirement: Requirement,
) -> laravel::Result<Attempt>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    start_with(session, config, user, requirement, Vec::new())
}

fn start_with<U>(
    session: &Session,
    config: &KeyringConfig,
    user: &U,
    requirement: Requirement,
    carried: Vec<crate::login::Proof>,
) -> laravel::Result<Attempt>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let carried_count = carried.len();
    let mut attempt = Attempt::start(
        Purpose::Confirm,
        user,
        requirement,
        carried,
        config,
        unix_now(),
    )?;
    attempt.carried = carried_count;
    attempts::save(session, &attempt)?;

    Ok(attempt)
}

/// Whether this application knows every factor the user has an
/// authenticator of: an unknown factor fails closed so step-up doesn't
/// fall back to password alone, matching Go's `checksEvery`.
fn checks_every<U>(user: &U, authenticators: &[authenticators::Authenticator]) -> bool
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let unknown: Vec<&str> = authenticators
        .iter()
        .filter_map(|authenticator| match &authenticator.factor {
            crate::login::Factor::Other(key) => Some(key.as_str()),
            _ => None,
        })
        .collect();

    if unknown.is_empty() {
        return true;
    }

    let id = user
        .auth_id()
        .to_i64()
        .map_or_else(|_| "?".to_owned(), |id| id.to_string());
    laravel::report(laravel::Error::msg(format!(
        "Keyring refused step-up for user {id}: account has unregistered factors [{}]",
        unknown.join(", ")
    )));

    false
}

/// Finish a confirm that met its requirement, as the PHP package's
/// `SignIn::confirm()`: the browser moves to a new session ID and a new
/// record, so a copy of the session from before doesn't carry on beside the
/// one that just proved more; what it proved is kept, with when; and the
/// record notes the level the session has reached, with what it proved
/// before and what the confirm added together.
pub(crate) async fn confirmed<U>(
    session: &Session,
    request: &Request,
    config: &KeyringConfig,
    user: &U,
    attempt: &Attempt,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let now = unix_now();
    let account = Account::of(user, config)?;

    let contested = sessions::rotate(&account, session, now).await?;
    crate::http::contested(user, contested, request.encrypter()?).await?;
    crate::assurance::confirm(session, &attempt.verifications, attempt.added());

    if let Some(id) = session.get::<String>(sessions::KEY) {
        sessions::elevate(&id, crate::assurance::level(session, config).await?).await?;

        // The session's new record, for `EndUnsavedSignIns` to end if the
        // session it's in can't be saved.
        if let Some(record) = request.extension::<SignInRecord>() {
            record.note(&id);
        }
    }

    crate::events::dispatch(crate::events::Confirmed {
        user: user.clone(),
        attempt: crate::events::Attempt::of(attempt.purpose, &attempt.verifications),
    })
    .await
}

/// The answer for a user who hasn't set up what's needed, as the PHP
/// package's `StepUp::enrollFirst()` and `EnrollmentRequiredResponse`: a
/// `403` naming `enrollment_url` for JSON, and for a browser, on to that
/// page, or a `403` without one.
///
/// Where they were going is saved, for the enrollment to hand back as
/// `continue` once the account can meet `requirement`: the page itself, or
/// `continue_to` for one of Keyring's own pages that was there on another's
/// behalf. Without a requirement, the first sign-in method added hands it
/// back.
pub(crate) fn enroll_first<U>(
    request: &Request,
    session: &Session,
    config: &KeyringConfig,
    user: &U,
    continue_to: Option<String>,
    requirement: Option<&Requirement>,
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    crate::http::remember_detour(session, request, user, config, continue_to, requirement)?;

    crate::http::respond(
        request,
        &crate::http::KeyringResponse::EnrollmentRequired {
            redirect: config.enrollment_url.clone(),
        },
    )
}

/// To the confirm page, as the PHP package's `ConfirmationRequiredResponse`
/// sends a browser there: a `423` with the page by name and where it is for
/// a JSON request.
fn confirmation_required(request: &Request) -> laravel::Result<Response> {
    crate::http::respond(
        request,
        &crate::http::KeyringResponse::ConfirmationRequired {
            redirect: crate::urls::url(CONFIRM_PAGE),
        },
    )
}
