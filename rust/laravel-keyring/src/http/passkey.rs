//! Signing in with a passkey alone: `GET /login/passkey/options` and
//! `POST /login/passkey`, the PHP package's `AuthenticatedSessionController`
//! `options` and `store` for the `passkey` factor.

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::rate_limit::{self, Limit};
use laravel::session::Session;
use serde_json::{Map, Value, json};

use super::{challenge, config, home, refused};
use crate::login::authenticators;
use crate::login::passkeys;
use crate::login::throttle::{self, Throttled};
use crate::login::{self, Factor, Proof, Refusal, assurance, next_factor, pending, unix_now};
use crate::timebox::Timebox;
use crate::user::IntegerId;

/// `GET /login/passkey/options`: a challenge for any of the site's passkeys
/// to sign, which the browser hands to `navigator.credentials.get()`. It's
/// kept in the session until it's answered or runs out, and a new one
/// replaces it.
///
/// The login page asks for these on every load, for passkey autofill, so
/// they have a per-address limit of their own rather than the sign-in
/// limits: the PHP package's `keyring-login-options` limiter.
pub(super) async fn options<U: Authenticatable>(
    auth: Auth<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let config = config();

    if auth.check().await? {
        return Ok(home(&config).into_response());
    }

    if let Some(per_minute) = config.limits.login_options.filter(|limit| *limit > 0) {
        let key = format!("keyring-login-options|{}", request.ip());

        if let Err(refused) = rate_limit::attempt(&key, Limit::per_minute(per_minute)).await? {
            return Err(refused.into());
        }
    }

    let options = passkeys::login_options(&session, &config, unix_now())?;

    Ok(Json(json!({ "options": options })).into_response())
}

/// `POST /login/passkey` `{ "credential" }`: sign in with the answer to the
/// options above. The passkey names its own account, so the only limit
/// before the answer is checked is the address's.
///
/// A passkey that verified the user is two factors, and signs in. One that
/// didn't is one, and the policy asks for more on the challenge page, as
/// after a password.
pub(super) async fn store<P>(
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

    if auth.check().await? {
        return Ok(home(&config).into_response());
    }

    // A sign in that was half done in this browser is over, as the PHP
    // package's `attempt()` forgets it before it starts another.
    pending::forget(&session);

    let input: Map<String, Value> = request.parse()?;
    let timebox = Timebox::start(config.timebox);
    let factor = Factor::Passkey;
    let limits = throttle::identifying_limits(&config.limits, &factor, request.ip());

    let outcome = throttle::run(limits, &config.limits, async || {
        let credential = login::challenge::credential(&input)?;

        // Taken out of the session, and used up on the server, before anyone
        // is looked up: an answer from a key nobody has does the same work
        // as one from a key someone does, and spends the options all the
        // same.
        let options = passkeys::pull_login_options(&session, unix_now()).await?;

        let Some((passkey, owner)) = passkeys::identify(&config, credential).await? else {
            return Ok(None);
        };
        let Some(user) = users.find(&IntegerId::from_i64(owner)?).await? else {
            return Ok(None);
        };
        let Some(options) = options else {
            return Ok(None);
        };
        let Some(asserted) = passkeys::verify(&config, &passkey, credential, &options).await?
        else {
            return Ok(None);
        };

        let authenticators =
            authenticators::load(&config, owner, user.auth_password().is_some()).await?;

        // One Keyring can't check would be skipped, so the sign in is
        // refused instead, as after a password.
        if authenticators
            .iter()
            .any(|authenticator| matches!(authenticator.factor, Factor::Other(_)))
        {
            return Err(login::unavailable(factor.error_key()));
        }

        let enrolled = authenticators
            .iter()
            .filter(|authenticator| authenticator.usable())
            .map(|authenticator| authenticator.factor.clone())
            .collect::<Vec<_>>();
        let proof = Proof {
            user_verified: asserted.user_verified,
            ..Proof::by(Factor::Passkey, passkey.id.clone())
        };

        Ok(Some((user, proof, enrolled)))
    })
    .await;

    let (user, proof, enrolled) = match outcome {
        Ok(Throttled::Verified(verified)) => verified,
        Ok(Throttled::Failed) => {
            timebox.wait().await;

            return Err(refused(factor.error_key(), &Refusal::Credentials));
        }
        Ok(Throttled::LockedOut(retry_after)) => {
            timebox.wait().await;

            return Err(refused(
                factor.error_key(),
                &Refusal::locked_out_of(&factor, retry_after, &config),
            ));
        }
        Err(error) => {
            timebox.wait().await;

            return Err(error);
        }
    };

    let proved = vec![proof];

    if next_factor(&proved, &enrolled).is_some() {
        challenge::begin(&session, &config, &user, proved)?;

        return Ok(challenge::challenged());
    }

    login::complete(
        &auth,
        &session,
        &request,
        &config,
        &user,
        assurance(&proved),
    )
    .await?;

    Ok(Json(json!({
        "status": "authenticated",
        "redirect": laravel::url::to(&config.home),
        "alerts": [],
    }))
    .into_response())
}
