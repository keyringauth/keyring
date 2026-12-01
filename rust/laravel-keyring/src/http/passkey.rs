//! Signing in with a passkey alone: `GET /login/passkey/options` and
//! `POST /login/passkey`, the PHP package's `AuthenticatedSessionController`
//! `options` and `store` for the `passkey` factor.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::rate_limit::{self, Limit};
use laravel::session::Session;
use serde_json::{Map, Value, json};

use super::{config, home, refused};
use crate::events;
use crate::login::authenticators;
use crate::login::passkeys::{self, Checked};
use crate::login::throttle::{self, Throttled};
use crate::login::{self, Factor, Refusal, attempts, unix_now};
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
            // A guest route: nobody is signed in.
            events::dispatch(events::RateLimited::<U> {
                user: None,
                limiter: "keyring-login-options".to_owned(),
                route: Some("keyring.login.options".to_owned()),
                retry_after: super::retry_after(&refused),
            })
            .await?;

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
/// didn't isn't enough alone, and is refused as any wrong answer is: the
/// options ask the key to verify the user, and the answer is checked for it.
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
    attempts::forget(&session);

    let input: Map<String, Value> = request.parse()?;
    let timebox = Timebox::start(config.timebox);
    let factor = Factor::Passkey;
    let limits = throttle::identifying_limits(&config.limits, &factor, request.ip());

    let outcome = async {
        events::dispatch(events::Attempting {
            factor: factor.key().to_owned(),
            purpose: events::Purpose::Login,
        })
        .await?;

        // Who the key is, once it names someone who can be loaded, as the
        // PHP package's attempt starts when the factor identifies them, and
        // whether it answered with a count that didn't go up. A failure
        // before then is nobody's. Noted as the answer is checked, and said
        // once the failure is counted.
        let identified: Mutex<Option<(P::User, events::Authenticator)>> = Mutex::default();
        let cloned = AtomicBool::new(false);
        // A right answer a later step refused: no wrong answer to say.
        let refused = AtomicBool::new(false);
        let device = crate::devices::token(&request, &config);

        throttle::run(
            limits,
            &config.limits,
            &factor,
            async || {
                let credential = login::challenge::credential(&input)?;
                let answer = passkeys::Answer::parse(credential);

                // Taken out of the session, and used up on the server, before
                // anyone is looked up: an answer from a key nobody has does the
                // same work as one from a key someone does, and spends the
                // options all the same.
                let options = passkeys::pull_login_options(&session, unix_now()).await?;

                let Some(answer) = answer else {
                    return Ok(None);
                };
                let Some((passkey, owner)) = passkeys::identify(&config, &answer).await? else {
                    return Ok(None);
                };
                let Some(user) = users.find(&IntegerId::from_i64(owner)?).await? else {
                    return Ok(None);
                };
                // Someone who may not sign in here, as an unverified address
                // where registration hides who has an account, is nobody.
                if !crate::verification::allows_sign_in(&user, Some(&session)).await? {
                    return Ok(None);
                }
                *identified.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some((user.clone(), events::Authenticator::from(&passkey)));

                let Some(options) = options else {
                    return Ok(None);
                };

                let checked = passkeys::verify(&config, &passkey, &answer, &options).await?;
                cloned.store(matches!(checked, Checked::Cloned), Ordering::Relaxed);

                let Some(asserted) = checked.asserted() else {
                    return Ok(None);
                };

                // The options asked the key to verify the user, and webauthn-rs
                // enforces it, but what makes a passkey enough alone is checked
                // here, where it's relied on.
                if !asserted.user_verified {
                    return Ok(None);
                }

                // Right, said where the PHP package's pipeline says it: before
                // the steps after the proof, which may still refuse it.
                let proof =
                    login::keyring::verified(&passkey, Some(asserted), &config).proved_now();

                events::dispatch(events::FactorVerified {
                    user: user.clone(),
                    attempt: events::Attempt::of(
                        login::Purpose::Login,
                        std::slice::from_ref(&proof),
                    ),
                    authenticator: events::Authenticator::from(&passkey),
                    verification: events::Verification::from(&proof),
                })
                .await?;

                // A risk lock, or risk denying it, refuses it now, as after
                // a password.
                if login::assess_risk::<P>(
                    &request,
                    &config,
                    &user,
                    &proof,
                    device.as_deref(),
                    &session,
                )
                .await?
                .is_none()
                {
                    refused.store(true, Ordering::Relaxed);

                    return Ok(None);
                }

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

                Ok(Some((user, proof)))
            },
            async || {
                if refused.load(Ordering::Relaxed) {
                    return Ok(());
                }

                let (user, authenticator) = identified
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                    .unzip();

                if let (true, Some(user), Some(authenticator)) =
                    (cloned.load(Ordering::Relaxed), &user, &authenticator)
                {
                    events::dispatch(events::CloneSuspected {
                        user: user.clone(),
                        authenticator: authenticator.clone(),
                    })
                    .await?;
                }

                events::dispatch(events::FactorFailed {
                    attempt: user
                        .as_ref()
                        .map(|_| events::Attempt::of(login::Purpose::Login, &[])),
                    user,
                    authenticator,
                    factor: factor.key().to_owned(),
                    username: None,
                })
                .await
            },
            // Only the address's limit counts a passkey alone: nothing is
            // ever refused for the account here.
            async || Ok(()),
        )
        .await
    }
    .await;

    let (user, proof) = match outcome {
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

    let ticked = login::Ticked::from_input(&input);
    let alerts =
        login::complete(&auth, &session, &request, &config, &user, &proved, ticked).await?;

    Ok(Json(json!({
        "status": "authenticated",
        "redirect": laravel::url::to(&config.home),
        "alerts": alerts,
    }))
    .into_response())
}
