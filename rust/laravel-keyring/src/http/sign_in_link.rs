//! The page a sign-in link from an emailed code's email opens, as the PHP
//! package's `SignInLinkController`. Opening it changes nothing, so a mail
//! scanner that follows the link signs nobody in and uses nothing up.
//!
//! In the browser whose sign in the link was sent for, the page's button
//! posts the code, which finishes it as typing the code would. Anywhere else
//! (another browser, the mail app's own, a phone, a scanner) the page asks
//! for the code from the email to be typed where the sign in started: nobody
//! can approve a sign in from somewhere else, such as one started by someone
//! who has the password. Nor is the code in the page there, as scanners keep
//! what they open; whoever opened the link has the email it's in.

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::container::Inject;
use laravel::http::{Request, Response};
use laravel::session::Session;
use serde_json::json;

use super::{config, iso8601, page};
use crate::codes::LINK_PATH;
use crate::events;
use crate::login::attempts;
use crate::login::{Factor, Purpose, unix_now};
use crate::user::IntegerId;

/// `GET /login/challenge/email-code/link?token=`, for anyone who opens it,
/// signed in or not. Registered while `email_codes` sends links.
pub(super) async fn page_for_link<P>(
    auth: Auth<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let user = auth.user().await?;

    super::forms::limit_pages(&config, &request, user.as_ref(), "keyring.login.link").await?;

    let Some(settings) = crate::codes::settings(&Factor::EmailCode, &config) else {
        return Err(laravel::abort(404));
    };
    let token = token(&request);
    let link = crate::codes::open_link(&token, &settings, request.encrypter()?).await?;

    if link.is_none() {
        events::dispatch(events::LinkRefused::<P::User> {
            link: "sign_in_link".to_owned(),
            reason: "token".to_owned(),
            user: None,
        })
        .await?;
    }

    // A pending email sign-in's ID stands in for a pending login's: its
    // codes are kept under it.
    let attempt =
        attempts::current_for(&session, Purpose::Login, None, &*users, &config, unix_now())
            .await?
            .map(|(attempt, _)| attempt.id)
            .or_else(|| super::email_sign_in::pending(&session));

    // A browser that has started signing in again holds a newer attempt,
    // which the link's code can't finish, so for it the link has ended
    // rather than asking for a code that would only use up a guess.
    let works = link.as_ref().filter(|link| {
        link.code.is_some()
            && attempt
                .as_ref()
                .is_none_or(|attempt| *attempt == link.attempt)
    });
    let same_browser = works.filter(|link| attempt.as_ref() == Some(&link.attempt));

    page(
        &request,
        "sign-in-link",
        json!({
            "code": same_browser.and_then(|link| link.code.clone()),
            "sameBrowser": same_browser.is_some(),
            "url": same_browser.map(|_| crate::urls::path(LINK_PATH)),
            "expiresAt": works.and_then(|link| link.expires_at).and_then(iso8601),
        }),
    )
}

/// The link's `token`, from its query.
fn token(request: &Request) -> String {
    request
        .uri()
        .query()
        .and_then(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .find(|(key, _)| key == "token")
                .map(|(_, value)| value.into_owned())
        })
        .unwrap_or_default()
}
