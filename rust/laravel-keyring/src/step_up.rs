//! Sending a signed-in user to prove who they are again before going on, as
//! the PHP package's `StepUp` does: deciding whether what the session proved
//! is enough, starting a confirm when it isn't, and finishing one.
//!
//! The `RequireFreshVerification` and `RequireOwner` middleware ask
//! [`unless_fresh`] and [`unless_owner`], and so can a handler that only
//! sometimes needs a fresh verification. The confirm routes start one with
//! [`start`] and finish it with [`confirmed`].

use laravel::auth::{Authenticatable, UserProvider};
use laravel::http::{Json, Request, Response, StatusCode};
use laravel::session::Session;
use serde_json::json;

use crate::account::Account;
use crate::assurance::Counted;
use crate::config::KeyringConfig;
use crate::login::attempts::{self, Attempt};
use crate::login::{
    Confirming, Confirms, Factor, Proof, Purpose, Requirement, SignInRecord, authenticators,
    keyring, unix_now,
};
use crate::sessions;
use crate::user::IntegerId;

/// The confirm page's URL.
pub(crate) const CONFIRM_PAGE: &str = "/confirm";

/// What a request that needs a verification from `since` on (in seconds
/// since the epoch) is answered with, or `None` when the user has given one,
/// as the PHP package's `StepUp::unlessFresh()`.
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
    let user_id = user.auth_id().to_i64()?;
    let authenticators =
        authenticators::load(config, user_id, crate::passwords::has_password(user)).await?;
    let changed_at = authenticators::changed_at(config, user_id).await?;
    let known = checks_every(user, &authenticators);

    unless_fresh_checked::<P>(
        request,
        session,
        config,
        user,
        since,
        &authenticators,
        changed_at,
        known,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn unless_fresh_checked<P>(
    request: &Request,
    session: &Session,
    config: &KeyringConfig,
    user: &P::User,
    since: i64,
    authenticators: &[authenticators::Authenticator],
    changed_at: Option<i64>,
    known: bool,
) -> laravel::Result<Option<Response>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let requirement = to_change(user, request, authenticators, changed_at, config, None).await?;
    let proved = proved(request, session, config, user).await?;

    if known
        && verified_since(
            &proved,
            config,
            since,
            &requirement,
            None,
            authenticators,
            changed_at,
        )
    {
        return Ok(None);
    }

    require::<P>(
        request,
        session,
        config,
        user,
        requirement,
        Vec::new(),
        Some(Confirms::Change),
        authenticators,
        changed_at,
    )
    .await
    .map(Some)
}

/// What a request that only ends something or takes away something new asks,
/// as the PHP package's `StepUp::unlessOwner()`: what the account counts on,
/// verified at or after `since`, including a provider that never says when
/// (by when they came back from it). An unregistered factor does not stand
/// in the owner's way here.
pub(crate) async fn unless_owner<P>(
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
    let user_id = user.auth_id().to_i64()?;
    let authenticators =
        authenticators::load(config, user_id, crate::passwords::has_password(user)).await?;
    let changed_at = authenticators::changed_at(config, user_id).await?;
    let confirming = Confirming::new(&authenticators, changed_at, config);
    let policy = crate::policy::for_confirm(user, request, &authenticators, config).await?;
    let recently = confirming.requirement(&policy, true, None);
    let ever = confirming.requirement(&policy, false, None);
    let proved = proved(request, session, config, user)
        .await?
        .proved_or_came_back_since(since);

    if confirming.is_met(&recently, &proved, Confirms::TakeAway)
        || confirming.is_met(&ever, &proved, Confirms::TakeAway)
    {
        return Ok(None);
    }

    let requirement = if confirming.is_possible(&recently, Confirms::Change, &[]) {
        recently
    } else {
        ever
    };

    require::<P>(
        request,
        session,
        config,
        user,
        requirement,
        Vec::new(),
        Some(Confirms::TakeAway),
        &authenticators,
        changed_at,
    )
    .await
    .map(Some)
}

/// What a request that needs the session to be at `level` is answered
/// with, or `None` when it is, as the PHP package's `StepUp::unlessReached()`.
/// With `counted`, only what the account counts on meets it (`Confirms::Level`).
pub(crate) async fn unless_reached<P>(
    request: &Request,
    session: &Session,
    config: &KeyringConfig,
    user: &P::User,
    level: u8,
    requirement: Requirement,
    counted: bool,
) -> laravel::Result<Option<Response>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let user_id = user.auth_id().to_i64()?;
    let authenticators =
        authenticators::load(config, user_id, crate::passwords::has_password(user)).await?;
    let changed_at = authenticators::changed_at(config, user_id).await?;
    let known = checks_every(user, &authenticators);

    unless_reached_checked::<P>(
        request,
        session,
        config,
        user,
        level,
        requirement,
        counted,
        &authenticators,
        changed_at,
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
    counted: bool,
    authenticators: &[authenticators::Authenticator],
    changed_at: Option<i64>,
    known: bool,
) -> laravel::Result<Option<Response>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let confirms = counted.then_some(Confirms::Level);

    if !known {
        return require::<P>(
            request,
            session,
            config,
            user,
            requirement,
            Vec::new(),
            confirms,
            authenticators,
            changed_at,
        )
        .await
        .map(Some);
    }

    let proved = proved(request, session, config, user).await?;
    let counting = proved.counting_toward(config, level);
    let is_reached = match confirms {
        None => reached(&proved, config, level, &requirement),
        Some(confirms) => {
            proved.level(config, 0) >= level
                && Confirming::new(authenticators, changed_at, config).is_met(
                    &requirement,
                    &counting,
                    confirms,
                )
        }
    };

    if is_reached {
        return Ok(None);
    }

    // Not built on a code it doesn't take, or the confirm would be met
    // before it began.
    let counting = without_codes_unless(&requirement, counting);

    require::<P>(
        request,
        session,
        config,
        user,
        requirement,
        counting,
        confirms,
        authenticators,
        changed_at,
    )
    .await
    .map(Some)
}

/// What a request that needs a verification from `since` on, and the
/// session at `level` when one is given, is answered with, as the PHP
/// package's `StepUp::unlessFresh($request, $since, $level)`.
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

    let user_id = user.auth_id().to_i64()?;
    let authenticators =
        authenticators::load(config, user_id, crate::passwords::has_password(user)).await?;
    let changed_at = authenticators::changed_at(config, user_id).await?;
    let requirement = to_change(
        user,
        request,
        &authenticators,
        changed_at,
        config,
        Some(level),
    )
    .await?;
    let proved = proved(request, session, config, user).await?;
    let known = checks_every(user, &authenticators);

    if known
        && verified_since(
            &proved,
            config,
            since,
            &requirement,
            Some(level),
            &authenticators,
            changed_at,
        )
    {
        return Ok(None);
    }

    if in_turn(&requirement, &authenticators, changed_at, config) {
        if let Some(response) = unless_reached_checked::<P>(
            request,
            session,
            config,
            user,
            level,
            Requirement::for_level(level),
            false,
            &authenticators,
            changed_at,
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
            changed_at,
            known,
        )
        .await;
    }

    require::<P>(
        request,
        session,
        config,
        user,
        requirement,
        Vec::new(),
        Some(Confirms::Change),
        &authenticators,
        changed_at,
    )
    .await
    .map(Some)
}

/// Whether [`unless_fresh_at_level`] would let the request through, asked
/// without starting a confirm, saving the page to come back to, or sending
/// the user to enroll, as the PHP package's `StepUp::meets()`.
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
    let user_id = user.auth_id().to_i64()?;
    let authenticators =
        authenticators::load(config, user_id, crate::passwords::has_password(user)).await?;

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

    let changed_at = authenticators::changed_at(config, user_id).await?;
    let requirement = to_change(user, request, &authenticators, changed_at, config, level).await?;

    if verified_since(
        &proved,
        config,
        since,
        &requirement,
        level,
        &authenticators,
        changed_at,
    ) {
        return Ok(true);
    }

    let Some(level) = level else {
        return Ok(false);
    };

    // In turn, as a confirm would ask them.
    Ok(in_turn(&requirement, &authenticators, changed_at, config)
        && reached(&proved, config, level, &Requirement::for_level(level))
        && verified_since(
            &proved,
            config,
            since,
            &to_change(user, request, &authenticators, changed_at, config, None).await?,
            None,
            &authenticators,
            changed_at,
        ))
}

#[allow(clippy::too_many_arguments)]
async fn require<P>(
    request: &Request,
    session: &Session,
    config: &KeyringConfig,
    user: &P::User,
    requirement: Requirement,
    carried: Vec<Proof>,
    confirms: Option<Confirms>,
    authenticators: &[authenticators::Authenticator],
    changed_at: Option<i64>,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    // Whoever is impersonating the user can't prove anything as them.
    if crate::impersonation::active(session) {
        return crate::http::refuse_while_impersonating(request);
    }

    // Where nothing the account counts on can confirm, a confirm would be a
    // dead end, and so would enrolling: that takes one as well. Except for
    // someone who can't reach a level with all they have.
    if let Some(kind) = confirms
        && !Confirming::new(authenticators, changed_at, config).is_possible(
            &requirement,
            kind,
            &carried,
        )
        && (kind != Confirms::Level
            || requirement.can_confirm_with(authenticators, &carried, config))
    {
        return cannot_confirm(request);
    }

    // Without the sign-in methods to meet it on the confirm page, building
    // on what's proved, confirming can't help: the user would prove what
    // they can and be stuck, or go round in a loop.
    if matches!(confirms, None | Some(Confirms::Level))
        && !requirement.can_confirm_with(authenticators, &carried, config)
    {
        return enroll_first(request, session, config, user, None, Some(&requirement));
    }

    let users = laravel::container::resolve::<P>().await?;
    begin_with(
        session,
        &*users,
        config,
        user,
        requirement,
        carried,
        confirms,
    )
    .await?;

    confirmation_required(request)
}

/// Refuse someone whom nothing their account counts on can confirm, as the
/// PHP package's `StepUp::cannotConfirm()`.
pub(crate) fn cannot_confirm(request: &Request) -> laravel::Result<Response> {
    let message = crate::http::status_message("cannot-confirm").unwrap_or_default();

    if crate::http::wants_json(request) {
        return Ok(Response::new(Json(json!({
            "status": "cannot-confirm",
            "message": message,
        })))
        .with_status(StatusCode::FORBIDDEN));
    }

    Err(laravel::abort_with(403, message))
}

async fn to_change<U>(
    user: &U,
    request: &Request,
    authenticators: &[authenticators::Authenticator],
    changed_at: Option<i64>,
    config: &KeyringConfig,
    level: Option<u8>,
) -> laravel::Result<Requirement>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let policy = crate::policy::for_confirm(user, request, authenticators, config).await?;
    let also = level.map(Requirement::for_level);

    Ok(
        Confirming::new(authenticators, changed_at, config).requirement(
            &policy,
            true,
            also.as_ref(),
        ),
    )
}

fn in_turn(
    requirement: &Requirement,
    authenticators: &[authenticators::Authenticator],
    changed_at: Option<i64>,
    config: &KeyringConfig,
) -> bool {
    !Confirming::new(authenticators, changed_at, config).is_possible(
        requirement,
        Confirms::Change,
        &[],
    )
}

/// What the session proved, counted for `user` alone.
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
    let counting = without_codes_unless(requirement, proved.counting_toward(config, level));

    proved.level(config, 0) >= level && requirement.is_met_by(&counting)
}

/// The proofs without recovery codes, unless the requirement takes them.
fn without_codes_unless(requirement: &Requirement, proofs: Vec<Proof>) -> Vec<Proof> {
    if requirement.accepts_recovery_codes {
        return proofs;
    }

    proofs
        .into_iter()
        .filter(|proof| proof.factor != Factor::Recovery)
        .collect()
}

/// Whether the user proved what `requirement` asks at or after `since`, with
/// what the account counts on, as the PHP package's `StepUp::verifiedSince()`.
fn verified_since(
    proved: &Counted<'_, Session>,
    config: &KeyringConfig,
    since: i64,
    requirement: &Requirement,
    level: Option<u8>,
    authenticators: &[authenticators::Authenticator],
    changed_at: Option<i64>,
) -> bool {
    if let Some(level) = level
        && !reached(proved, config, level, &Requirement::for_level(level))
    {
        return false;
    }

    Confirming::new(authenticators, changed_at, config).is_met(
        requirement,
        &proved.since(since),
        Confirms::Change,
    )
}

async fn begin_with<P>(
    session: &Session,
    users: &P,
    config: &KeyringConfig,
    user: &P::User,
    requirement: Requirement,
    carried: Vec<Proof>,
    confirms: Option<Confirms>,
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

    if current.is_some_and(|(attempt, _)| {
        attempt.requirement == requirement && attempt.confirms == confirms
    }) {
        return Ok(());
    }

    start_with(session, config, user, requirement, carried, confirms).map(|_| ())
}

/// Start a confirm for the signed-in user that has to meet `requirement`,
/// asked afresh, and keep it in the session in place of any in progress.
pub(crate) fn start<U>(
    session: &Session,
    config: &KeyringConfig,
    user: &U,
    requirement: Requirement,
    confirms: Option<Confirms>,
) -> laravel::Result<Attempt>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    start_with(session, config, user, requirement, Vec::new(), confirms)
}

fn start_with<U>(
    session: &Session,
    config: &KeyringConfig,
    user: &U,
    requirement: Requirement,
    carried: Vec<Proof>,
    confirms: Option<Confirms>,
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
    attempt.confirms = confirms;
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
            Factor::Other(key) => Some(key.as_str()),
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
/// `SignIn::confirm()`.
pub(crate) async fn confirmed<U>(
    session: &Session,
    request: &Request,
    config: &KeyringConfig,
    user: &U,
    attempt: &Attempt,
    authenticators: &[authenticators::Authenticator],
    changed_at: Option<i64>,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let now = unix_now();
    let account = Account::of(user, config)?;

    let contested = sessions::rotate(&account, session, now).await?;
    crate::http::contested(user, contested, request.encrypter()?).await?;

    // Laravel's own `password.confirm` takes it as the owner's say, which
    // only what the account counts on (without new recovery codes) can be.
    // Beside an unregistered factor, a confirm only ends something.
    let has_unregistered = authenticators
        .iter()
        .any(|authenticator| matches!(authenticator.factor, Factor::Other(_)));
    let added = if has_unregistered {
        Vec::new()
    } else {
        let counted = keyring::counted_at(authenticators, changed_at, config, Some(now));
        let allowed = keyring::without_new_recovery_codes(&counted, config, Some(now));
        keyring::verifications_of(&allowed, authenticators, attempt.added())
    };
    crate::assurance::confirm(session, &attempt.verifications, &added);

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
/// package's `StepUp::enrollFirst()` and `EnrollmentRequiredResponse`.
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
