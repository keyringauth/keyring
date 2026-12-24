//! Changing the email address, as the PHP package's
//! `EmailChangeController`: asking for a change, seeing and cancelling the
//! one waiting, and the emailed links that confirm or undo it.
//!
//! The links' `GET` only shows a page with a button: mail scanners open
//! links on their own, so nothing changes until the person presses it. The
//! button posts the link's token in the body, to a URL without it.

use laravel::auth::{Auth, Authenticatable, Authenticated, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::notification::ReceivesMail;
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Map, Value, json};

use super::{config, iso8601, page};
use crate::account::Account;
use crate::actions::{self, Input};
use crate::config::KeyringConfig;
use crate::email_changes::{self, Asked, Confirmation, Confirming};
use crate::sessions;
use crate::user::IntegerId;

const VERIFY_FIRST: &str = "Please verify your email address before changing it.";

fn login() -> String {
    crate::urls::url("/login")
}

/// `POST /user/email` `{ "email" }`: ask to change the address. It answers
/// the same whether or not the address belongs to someone else.
pub(super) async fn store<P>(
    user: Authenticated<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();

    super::forms::limit(&config, &request, Some(&*user), "keyring.email.store").await?;

    let actions = actions::of::<P::User>().await?;
    let has_address = !actions.address(&*user).unwrap_or_default().is_empty();

    // A change waits for the current address to confirm, and one nobody has
    // verified never has. Asking would only send mail, to whoever was typed
    // at registration and whoever is typed now. Asked of the user type, as
    // the PHP package asks `MustVerifyEmail`, whether or not the provider
    // was told with `verify_emails()`. An account with no address yet skips
    // this and requires a freeze-skip proof below.
    if has_address && !crate::notifications::address_proven(&*user) {
        return Err(InvalidInput::new().with(&config.email, VERIFY_FIRST).into());
    }

    let input: Input = request.parse().unwrap_or_default();
    let proof_input = input.clone();
    let email = actions.validate_email_change(&user, input).await?;

    let proved = crate::changes::skips::proves(
        &*user,
        &session,
        &request,
        &proof_input,
        "email",
        &email,
        None,
        &config,
    )
    .await?;

    if !has_address && !proved {
        return Err(crate::changes::invalid(
            "proof",
            crate::changes::skips::NOT_ESTABLISHED,
        ));
    }

    // Every request mails two addresses, so they're counted like the
    // notices they are, not just by the form's own limit.
    let account = Account::of(&*user, &config)?;
    let recipient = format!("{}:{}", account.kind, account.id);

    if let Some(wait) = crate::emails::notifying("email_change", &recipient, &config).await? {
        return Err(throttled(&config, wait));
    }

    let signed_in_at = match session.get::<String>(sessions::KEY) {
        Some(id) => sessions::find(&id)
            .await?
            .map(|record| record.authenticated_at),
        None => None,
    };

    email_changes::request(
        &*users,
        &user,
        &email,
        Asked {
            session: &session,
            signed_in_at,
            proved,
        },
    )
    .await?;

    super::status(&request, "email-change-requested", None)
}

/// Laravel's "too many attempts" message on the address field, as a `429`.
fn throttled(config: &KeyringConfig, seconds: u64) -> laravel::Error {
    let refusal = crate::login::Refusal::Throttled(std::time::Duration::from_secs(seconds));

    super::refused(&config.email, &refusal)
}

/// `GET /user/email`: the change waiting for confirmation, if there is one.
pub(super) async fn show<U>(user: Authenticated<U>) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();
    let change = email_changes::pending(&Account::of(&*user, &config)?, &config).await?;

    Ok(Json(json!({
        "pending": change.map(|change| json!({
            "email": change.value,
            "confirmed": change.confirmed_at.is_some(),
            "needsCurrentConfirmation": change.needs_current_confirmation(),
            "expiresAt": iso8601(change.expires_at),
        })),
    }))
    .into_response())
}

/// `DELETE /user/email`: cancel the change waiting for confirmation.
pub(super) async fn destroy<U>(
    user: Authenticated<U>,
    request: Request,
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();

    email_changes::cancel_holding(&Account::of(&*user, &config)?, &config).await?;

    super::status(&request, "email-change-cancelled", None)
}

/// `GET /email-changes/{change}/confirm/{token}` and `.../revert/{token}`:
/// the page an emailed link opens, which changes nothing. Its `url` is a
/// path, like the other pages', so the form posts back to wherever the page
/// was opened.
pub(super) async fn link_page<U>(auth: Auth<U>, request: Request) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();
    let user = auth.user().await?;
    // By the route, not the path: a prefix may say anything.
    let reverts = request
        .current_route()
        .is_some_and(|route| route.uri().ends_with("/revert/{token}"));
    let action = if reverts { "revert" } else { "confirm" };
    let route = format!("keyring.email.{action}");

    super::forms::limit_pages(&config, &request, user.as_ref(), &route).await?;

    let id = request.route("change").unwrap_or_default().to_owned();
    let token = request.route("token").unwrap_or_default().to_owned();

    let Some(change) = email_changes::find(&id, &config).await? else {
        return Err(laravel::abort(404));
    };

    page(
        &request,
        "email-change",
        json!({
            "action": action,
            "url": crate::urls::path(&format!("/email-changes/{}/{action}", change.id)),
            "token": token,
        }),
    )
}

/// The `token` the page's button posts.
fn token(request: &Request) -> String {
    let input: Map<String, Value> = request.parse().unwrap_or_default();

    input
        .get("token")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// `POST /email-changes/{change}/confirm` `{ "token" }`: confirm from either
/// address. It works signed out, since the link may open in another
/// browser. On to `home` when signed in, or the login page.
pub(super) async fn confirm<P>(
    auth: Auth<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let signed_in = auth.user().await?;

    super::forms::limit(
        &config,
        &request,
        signed_in.as_ref(),
        "keyring.email.confirm.store",
    )
    .await?;

    let id = request.route("change").unwrap_or_default().to_owned();
    let change = email_changes::from_link::<P::User>(&id, "email_change_confirm").await?;
    let signed_in_as_owner = signed_in
        .as_ref()
        .is_some_and(|user| user.auth_id().to_i64().ok() == Some(change.owner));

    let result = email_changes::confirm(
        &*users,
        change,
        &token(&request),
        Confirming {
            session: &session,
            signed_in_as_owner,
            encrypter: request.encrypter()?,
        },
    )
    .await?;

    let status_of = match result {
        Confirmation::Applied => "email-changed",
        Confirmation::NeedsOtherAddress => "email-change-confirmed",
        Confirmation::Invalid => "email-change-invalid",
    };

    // As the PHP package answers it: `home` as it's set, or the login page.
    let redirect = if auth.check().await? {
        config.home.clone()
    } else {
        login()
    };

    // The session's new record, when confirming moved it to one, for
    // `EndUnsavedSignIns` to end if the session can't be saved.
    if result == Confirmation::Applied
        && signed_in_as_owner
        && let (Some(record), Some(new)) = (
            request.extension::<crate::login::SignInRecord>(),
            session.get::<String>(sessions::KEY),
        )
    {
        record.note(&new);
    }

    super::status(&request, status_of, Some(redirect))
}

/// `POST /email-changes/{change}/revert` `{ "token" }`: "this wasn't me".
/// On to reset the password, when the application has that, or the login
/// page. A browser signed in as the owner is signed out here, as every
/// session of theirs is (see `sign_out_if_ended`).
pub(super) async fn revert<P>(
    auth: Auth<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let signed_in = auth.user().await?;

    super::forms::limit(
        &config,
        &request,
        signed_in.as_ref(),
        "keyring.email.revert.store",
    )
    .await?;

    let id = request.route("change").unwrap_or_default().to_owned();
    let change = email_changes::from_link::<P::User>(&id, "email_change_revert").await?;

    if !email_changes::revert(&*users, change, &token(&request)).await? {
        return super::status(&request, "email-change-invalid", Some(login()));
    }

    super::sign_out_if_ended(
        &auth,
        &session,
        crate::sessions::EndReason::EmailChangeUndone,
    )
    .await?;

    let redirect =
        if config.features.reset_passwords && config.registers(&crate::login::Factor::Password) {
            crate::urls::url("/forgot-password")
        } else {
            login()
        };

    super::status(&request, "email-change-reverted", Some(redirect))
}
