//! Email verification, as the PHP package's `EmailVerificationController`.
//!
//! The emailed link is a link signed relative to the site, as Laravel signs
//! it, so one either side sends opens on the other. Its `GET` verifies
//! nothing: whatever opens a link before the person does (a mail scanner, a
//! browser loading it ahead) shouldn't be what verifies the address. The
//! page's button posts the link's `expires` and `signature` back in the
//! body.

use laravel::auth::{Auth, Authenticatable, Authenticated};
use laravel::http::{IntoResponse, Json, Redirect, Request, Response, StatusCode};
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

use super::{config, page, status};
use crate::actions::{self, Emails, Input};
use crate::config::KeyringConfig;
use crate::events;
use crate::login::normalise_username;
use crate::signed;
use crate::user::IntegerId;
use crate::verification;

/// `GET /email/verify`: the page that asks the user to verify their address.
pub(super) async fn notice<U>(user: Authenticated<U>, session: Session) -> laravel::Result<Response>
where
    U: Authenticatable,
{
    let actions = actions::of::<U>().await?;

    if verified(&*user, actions.emails()) {
        return Ok(verified_response(&session, false));
    }

    Ok(page(
        "verify-email",
        json!({ "status": super::status_message(&session) }),
    ))
}

/// `GET /email/verify/{id}/{hash}`: the page the emailed link opens, for
/// whoever opens it. A browser that isn't signed in is sent to sign in:
/// where registration hides who has an account, having followed the link
/// is what lets an unverified user sign in at all, and signing in is what
/// verifies their address.
pub(super) async fn page_for_link<U>(
    auth: Auth<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();
    let path = request.path().to_owned();

    // `keyring.signed:relative`, which puts a link it turns away on record.
    if let Err(refused) = signed::check(&path, request.uri().query(), now()) {
        return Err(link_refused::<U>(None, "verification.verify", refused).await?);
    }

    super::forms::limit_pages::<U>(&config, &request, None, "verification.verify").await?;

    let id = request.route("id").unwrap_or_default().to_owned();
    let hash = request.route("hash").unwrap_or_default().to_owned();

    let Some(user) = auth.user().await? else {
        if config.hides_registered_addresses() {
            let expires = query_value(&request, "expires")
                .and_then(|expires| expires.parse().ok())
                .unwrap_or(0);
            verification::remember(&session, &id, &hash, expires)?;

            return Ok(sign_in_to_verify(&request, &session));
        }

        return Err(laravel::abort(401));
    };

    let actions = actions::of::<U>().await?;
    let emails = actions.emails();

    // Laravel's check that the link is this user's own.
    authorize(&user, emails, &id, &hash).await?;

    if verified(&user, emails) {
        return Ok(verified_response(&session, false));
    }

    Ok(page(
        "email-verification",
        json!({
            "email": emails.map(|emails| emails.address(&user)),
            "url": path,
            "expires": query_value(&request, "expires").unwrap_or_default(),
            "signature": query_value(&request, "signature").unwrap_or_default(),
        }),
    ))
}

/// `POST /email/verify/{id}/{hash}`: the page's button, with the link's
/// `expires` and `signature` in the body.
pub(super) async fn verify<U>(
    user: Authenticated<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();

    super::forms::limit(&config, &request, Some(&*user), "verification.verify.store").await?;

    let input: Input = request.parse().unwrap_or_default();
    let text = |name: &str| {
        input
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };

    if let Err(refused) =
        signed::check_posted(request.path(), &text("expires"), &text("signature"), now())
    {
        return Err(link_refused(Some(&*user), "verification.verify.store", refused).await?);
    }

    let id = request.route("id").unwrap_or_default().to_owned();
    let hash = request.route("hash").unwrap_or_default().to_owned();
    let actions = actions::of::<U>().await?;
    let emails = actions.emails();

    authorize(&*user, emails, &id, &hash).await?;

    if let Some(emails) = emails
        && !emails.verified(&user)
    {
        emails.mark_verified(user.0.clone()).await?;
    }

    Ok(verified_response(&session, true))
}

/// `POST /email/verification-notification`: send another link, out of the
/// count registration mails the address from.
pub(super) async fn send<U>(
    user: Authenticated<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();

    super::forms::limit(&config, &request, Some(&*user), "verification.send").await?;

    let actions = actions::of::<U>().await?;

    let Some(emails) = actions.emails().filter(|emails| !emails.verified(&user)) else {
        return Ok(verified_response(&session, false));
    };

    // The address is whatever was typed at registration, and nobody has
    // shown it's theirs, so it's mailed no more often from here than from
    // the registration form. The account is its own, so it's told when
    // that's used up.
    let address = normalise_username(&emails.address(&user));

    if let Some(wait) =
        crate::emails::notifying("registration", &format!("mail:{address}"), &config).await?
    {
        return Err(throttled(&config, wait));
    }

    verification::send_link(&*user, &config).await?;

    Ok(status(
        "verification-link-sent",
        "We've emailed you a new verification link.",
        None,
    ))
}

/// Laravel's "too many attempts" message on the address field, as a `429`.
fn throttled(config: &KeyringConfig, seconds: u64) -> laravel::Error {
    let seconds = seconds.max(1);
    let unit = if seconds == 1 { "second" } else { "seconds" };

    laravel::Error::new(
        429,
        InvalidInput::new().with(
            &config.email,
            format!("Too many login attempts. Please try again in {seconds} {unit}."),
        ),
    )
}

fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

fn verified<U>(user: &U, emails: Option<&Emails<U>>) -> bool {
    emails.is_none_or(|emails| emails.verified(user))
}

/// Laravel's `EmailVerificationRequest::authorize()`: the link's `{id}` is
/// the user's, and its `{hash}` is their address's. A link that's someone
/// else's, or for an address the account no longer has, goes on record
/// ([`AccessRefused`](events::AccessRefused)) and is Laravel's `403`.
async fn authorize<U>(
    user: &U,
    emails: Option<&Emails<U>>,
    id: &str,
    hash: &str,
) -> laravel::Result<()>
where
    U: Authenticatable,
{
    let own_id = serde_json::to_value(user.auth_id())?;
    let own_id = own_id
        .as_str()
        .map_or_else(|| own_id.to_string(), str::to_owned);
    let own_hash = emails
        .map(|emails| verification::hash(&emails.address(user)))
        .unwrap_or_default();

    let matches = bool::from(own_id.as_bytes().ct_eq(id.as_bytes()))
        & bool::from(own_hash.as_bytes().ct_eq(hash.as_bytes()));

    if emails.is_some() && matches {
        return Ok(());
    }

    events::dispatch(events::AccessRefused {
        user: user.clone(),
        resource: "email_verification".to_owned(),
        id: id.to_owned(),
    })
    .await?;

    Err(laravel::abort_with(403, "This action is unauthorized."))
}

/// A link turned away: on record ([`LinkRefused`](events::LinkRefused)),
/// and Laravel's `403` "Invalid signature.".
async fn link_refused<U: Authenticatable>(
    user: Option<&U>,
    link: &str,
    refused: signed::Refused,
) -> laravel::Result<laravel::Error> {
    events::dispatch(events::LinkRefused {
        link: link.to_owned(),
        reason: refused.reason().to_owned(),
        user: user.cloned(),
    })
    .await?;

    Ok(laravel::abort_with(403, "Invalid signature."))
}

fn query_value(request: &Request, name: &str) -> Option<String> {
    request.uri().query().and_then(|query| {
        url::form_urlencoded::parse(query.as_bytes())
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    })
}

/// The PHP package's `SignInToVerifyResponse`: a JSON request is told in a
/// `401` naming the login page, and a page visit is sent there with the
/// `sign-in-to-verify` status, the link kept as where to come back to.
fn sign_in_to_verify(request: &Request, session: &Session) -> Response {
    let login = laravel::url::to("/login");

    if request.expects_json() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "status": "sign-in-to-verify",
                "message": "Sign in to finish verifying your email address.",
                "page": "login",
                "redirect": login,
            })),
        )
            .into_response();
    }

    let link = match request.uri().query() {
        Some(query) => laravel::url::to(&format!("{}?{query}", request.path())),
        None => laravel::url::to(request.path()),
    };
    session.put("url.intended", link);

    Response::new(Redirect::to(login)).with("status", "sign-in-to-verify")
}

/// The PHP package's `VerifiedResponse`: on to where they were going, with
/// `?verified=1` when the link they followed is what verified them. JSON
/// callers get the same place, and whether it was just now.
fn verified_response(session: &Session, just_now: bool) -> Response {
    let config = config();
    let home = if just_now {
        let separator = if config.home.contains('?') { '&' } else { '?' };
        format!("{}{separator}verified=1", config.home)
    } else {
        config.home.clone()
    };

    let redirect = intended(session).unwrap_or_else(|| laravel::url::to(&home));

    Json(json!({
        "status": "email-verified",
        "message": "Your email address is verified.",
        "justNow": just_now,
        "redirect": redirect,
    }))
    .into_response()
}

/// The page `url.intended` says to come back to, used up, when it's on
/// this site, as the PHP package's `Url::pullIntended()`.
fn intended(session: &Session) -> Option<String> {
    let url = session.pull::<String>("url.intended")?;

    if url.chars().any(char::is_control) {
        return None;
    }

    if url.starts_with('/') && !url.starts_with("//") && !url.starts_with("/\\") {
        return Some(laravel::url::to(&url));
    }

    let root = laravel::config().app.url.trim_end_matches('/').to_owned();
    let here = laravel::url::to("/");
    let here = here.trim_end_matches('/');

    [root.as_str(), here]
        .iter()
        .any(|root| {
            !root.is_empty()
                && (url == *root
                    || url.starts_with(&format!("{root}/"))
                    || url.starts_with(&format!("{root}?")))
        })
        .then_some(url)
}
