//! Sending a signed-in user to prove who they are again before going on, as
//! the PHP package's `StepUp` does: deciding whether what the session proved
//! is enough, starting a confirm when it isn't, and finishing one.
//!
//! The `RequireFreshVerification` middleware asks [`unless_fresh`], and so
//! can a handler that only sometimes needs a fresh verification. The confirm
//! routes start one with [`start`] and finish it with [`confirmed`].

use laravel::auth::{Authenticatable, UserProvider};
use laravel::http::{Json, Method, Redirect, Request, Response, StatusCode};
use laravel::session::Session;
use serde_json::json;

use crate::account::Account;
use crate::config::KeyringConfig;
use crate::login::attempts::{self, Attempt};
use crate::login::{Purpose, Requirement, SignInRecord, authenticators, unix_now};
use crate::sessions;
use crate::user::IntegerId;

/// The confirm page's URL.
pub(crate) const CONFIRM_PAGE: &str = "/confirm";

/// The session key a confirm's answer takes the browser back to, as
/// Laravel's `redirect()->setIntendedUrl()` keeps it.
const INTENDED: &str = "url.intended";

/// What a request that needs a verification from `since` on (in seconds
/// since the epoch) is answered with, or `None` when the user has given one,
/// as the PHP package's `StepUp::unlessFresh()`. It asks for the strongest
/// the account can give ([`Requirement::fresh`]), and goes by when each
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
        user.auth_password().is_some(),
    )
    .await?;
    let requirement = Requirement::fresh(&authenticators, config);

    if requirement.is_met_by(&crate::assurance::proved_since(session, since).await?) {
        return Ok(None);
    }

    // Whoever is impersonating the user can't prove anything as them.
    if crate::impersonation::active(session) {
        return crate::http::refuse_while_impersonating(request).map(Some);
    }

    // Without the sign-in methods to meet it on the confirm page,
    // confirming can't help: the user would prove what they can and be
    // stuck, or go round in a loop.
    if !requirement.can_confirm(&authenticators, config) {
        return Ok(Some(enroll_first()));
    }

    let users = laravel::container::resolve::<P>().await?;
    begin(session, &*users, config, user, requirement).await?;
    session.put(INTENDED, intended(request, session, &config.home));

    Ok(Some(confirmation_required(request)))
}

/// What a request that needs the session to be at `level` is answered
/// with, or `None` when it is, as the PHP package's `StepUp::unlessReached()`
/// behind `keyring:aal2`: each level counts what still counts toward it on
/// its own clock. Otherwise it begins a confirm for the level and answers as
/// [`unless_fresh`] does. The confirm asks for the level afresh, where the
/// PHP package's builds on what still counts toward it.
pub(crate) async fn unless_reached<P>(
    request: &Request,
    session: &Session,
    config: &KeyringConfig,
    user: &P::User,
    level: u8,
) -> laravel::Result<Option<Response>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    if crate::assurance::level(session, config).await? >= level {
        return Ok(None);
    }

    // Whoever is impersonating the user can't prove anything as them.
    if crate::impersonation::active(session) {
        return crate::http::refuse_while_impersonating(request).map(Some);
    }

    let authenticators = authenticators::load(
        config,
        user.auth_id().to_i64()?,
        user.auth_password().is_some(),
    )
    .await?;
    let requirement = Requirement::for_level(level);

    if !requirement.can_confirm(&authenticators, config) {
        return Ok(Some(enroll_first()));
    }

    let users = laravel::container::resolve::<P>().await?;
    begin(session, &*users, config, user, requirement).await?;
    session.put(INTENDED, intended(request, session, &config.home));

    Ok(Some(confirmation_required(request)))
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

    start(session, config, user, requirement).map(|_| ())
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
    let attempt = Attempt::start(
        Purpose::Confirm,
        user,
        requirement,
        Vec::new(),
        config,
        unix_now(),
    )?;
    attempts::save(session, &attempt)?;

    Ok(attempt)
}

/// Finish a confirm that met its requirement, as the PHP package's
/// `SignIn::confirm()`: the browser moves to a new session ID and a new
/// record, so a copy of the session from before doesn't carry on beside the
/// one that just proved more; what it proved is kept, with when; and the
/// record notes the level the session has reached, with what it proved
/// before and what the confirm added together.
///
/// Returns where to go next: back where the step-up was asked for, as
/// Laravel's `redirect()->intended()`, or `home`.
pub(crate) async fn confirmed<U>(
    session: &Session,
    request: &Request,
    config: &KeyringConfig,
    user: &U,
    attempt: &Attempt,
) -> laravel::Result<String>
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
    .await?;

    Ok(session
        .pull::<String>(INTENDED)
        .unwrap_or_else(|| laravel::url::to(&config.home)))
}

/// The answer for a user who hasn't set up what a confirm would need, as
/// the PHP package's `EnrollmentRequiredResponse` gives it to a JSON client
/// without an `enrollment_url`: a `403`.
pub(crate) fn enroll_first() -> Response {
    Response::new(Json(json!({
        "status": "enroll-first",
        "message": "Set up another way to sign in, like an authenticator app or a passkey, before going on.",
        "redirect": null,
    })))
    .with_status(StatusCode::FORBIDDEN)
}

/// Where the confirm sends the browser once it's done, as the PHP package's
/// `ChoosesFormat::intendedUrl()`: the page itself for a `GET` that isn't
/// for JSON, otherwise the last page the session visited when it's on this
/// site, or `home`.
pub(crate) fn intended(request: &Request, session: &Session, home: &str) -> String {
    if request.method() == Method::GET && !request.expects_json() {
        return request.full_url();
    }

    session
        .previous_url()
        .filter(|previous| same_origin(previous, &request.full_url()))
        .unwrap_or_else(|| laravel::url::to(home))
}

/// Whether two URLs have the same scheme, host and port.
fn same_origin(one: &str, other: &str) -> bool {
    match (url::Url::parse(one), url::Url::parse(other)) {
        (Ok(one), Ok(other)) => one.origin() == other.origin(),
        _ => false,
    }
}

/// To the confirm page, as the PHP package's `ConfirmationRequiredResponse`
/// sends a browser there: a `423` with the page by name and where it is for
/// a JSON request.
fn confirmation_required(request: &Request) -> Response {
    let url = laravel::url::to(CONFIRM_PAGE);

    if !request.expects_json() {
        return Response::new(Redirect::to(url));
    }

    Response::new(Json(json!({
        "message": "Please confirm it's you to continue.",
        "page": "confirm",
        "redirect": url,
    })))
    .with_status(StatusCode::LOCKED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_page_on_this_site_is_gone_back_to() {
        assert!(same_origin(
            "https://example.test/settings?tab=1",
            "https://example.test/user/sessions"
        ));
        assert!(!same_origin(
            "https://elsewhere.test/settings",
            "https://example.test/user/sessions"
        ));
        assert!(!same_origin(
            "http://example.test/settings",
            "https://example.test/user/sessions"
        ));
        assert!(!same_origin("not a url", "https://example.test/"));
    }
}
