//! Signing in with a passkey alone: `GET /login/passkey/options` and
//! `POST /login/passkey`, the PHP package's `AuthenticatedSessionController`
//! `options` and `store` for the `passkey` factor.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Request, Response};

use laravel::session::Session;
use serde_json::{Map, Value, json};

use super::{config, home, refused};
use crate::events;
use crate::login::authenticators;
use crate::login::passkeys::{self, Checked};
use crate::login::throttle::{self, Check, Throttled};
use crate::login::{self, AfterFirst, Factor, Refusal, attempts, unix_now};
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
    options_for(&auth, &session, &request, Factor::Passkey).await
}

/// Issue usernameless passkey login options for `factor` (`passkey` or a
/// standalone passkey factor in `webauthn.passkeys`).
pub(super) async fn options_for<U: Authenticatable>(
    auth: &Auth<U>,
    session: &Session,
    request: &Request,
    factor: Factor,
) -> laravel::Result<Response> {
    let config = config();

    if auth.check().await? {
        return Ok(home(&config).into_response());
    }

    // A guest route: nobody is signed in.
    super::forms::limit_login_options::<U>(request, &config, None, "keyring.login.options").await?;

    // Only while the application has this passkey factor, as the PHP package
    // answers `404` for a factor it doesn't have, once its limiter has counted.
    if !config.registers(&factor) || !config.webauthn.is_passkey(&factor) {
        return Err(laravel::abort(404));
    }

    let options = passkeys::login_options(session, &config, &factor, unix_now())?;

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
    if auth.check().await? {
        return Ok(home(&config()).into_response());
    }

    sign_in_with_passkey(&auth, &*users, &session, &request).await
}

/// A sign in with the passkey's answer the request sent: `POST
/// /login/passkey`, and [`crate::sign_in::attempt()`] for a route of the
/// application's own.
pub(crate) async fn sign_in_with_passkey<P>(
    auth: &Auth<P::User>,
    users: &P,
    session: &Session,
    request: &Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    sign_in_with_passkey_factor(auth, users, session, request, Factor::Passkey).await
}

/// A sign in with a passkey factor (`passkey` or a standalone passkey factor
/// in `webauthn.passkeys`): `POST /login/passkey`, `POST /login/{factor}`,
/// and [`crate::sign_in::attempt()`].
///
/// Its work is on the heap so debug builds keep ample stack headroom across
/// the route handler, throttling, WebAuthn verification, pipeline, and
/// session completion steps.
pub(crate) async fn sign_in_with_passkey_factor<P>(
    auth: &Auth<P::User>,
    users: &P,
    session: &Session,
    request: &Request,
    factor: Factor,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    Box::pin(async move {
        let config = config();

        // Only while the application has this passkey factor, as the PHP
        // package's `attempt()` answers `404` for a factor it doesn't have.
        if !config.registers(&factor) || !config.webauthn.is_passkey(&factor) {
            return Err(laravel::abort(404));
        }

        // A sign in that was half done in this browser is over, as the PHP
        // package's `attempt()` forgets it before it starts another.
        attempts::forget(session);

        let input: Map<String, Value> = request.parse()?;
        let ticked = login::Ticked::from_input(&input);
        let timebox = Timebox::start(config.timebox);
        let limits =
            throttle::identifying_limits(&config.limits, &factor, config.client_ip(request));

        let outcome = Box::pin(async {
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

            throttle::run(
                limits,
                &config.limits,
                &factor,
                async || {
                    let credential = login::challenge::credential(&input)?;
                    let incoming_challenge = passkeys::credential_challenge(credential);
                    let answer = passkeys::Answer::parse(credential);

                    // Taken out of the session, and used up on the server, before
                    // anyone is looked up: an answer from a key nobody has does the
                    // same work as one from a key someone does, and spends the
                    // options all the same.
                    let options = passkeys::pull_login_options(
                        session,
                        &factor,
                        unix_now(),
                        incoming_challenge.as_deref(),
                    )
                    .await?;

                    let Some(answer) = answer else {
                        return Ok(Check::Failed);
                    };
                    let Some((passkey, owner)) =
                        passkeys::identify(&config, &factor, &answer).await?
                    else {
                        return Ok(Check::Failed);
                    };
                    let Some(user) = users.find(&IntegerId::from_i64(owner)?).await? else {
                        return Ok(Check::Failed);
                    };
                    // Someone who may not sign in here, as an unverified address
                    // where registration hides who has an account, is nobody.
                    if !crate::verification::allows_sign_in(&user, Some(session)).await? {
                        return Ok(Check::Failed);
                    }
                    *identified.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some((user.clone(), events::Authenticator::from(&passkey)));

                    // A test may decide the answer itself (see `testing::fake`),
                    // proving what the passkey's row says it would.
                    let asserted = match crate::faked::decision(factor.key()).await {
                        Some(passes) => {
                            crate::faked::record(factor.key(), passes).await;

                            if !passes {
                                return Ok(Check::Failed);
                            }

                            None
                        }
                        None => {
                            let Some(options) = options else {
                                crate::faked::record(factor.key(), false).await;

                                return Ok(Check::Failed);
                            };

                            let checked =
                                passkeys::verify(&config, &passkey, &answer, &options).await?;
                            cloned.store(matches!(checked, Checked::Cloned), Ordering::Relaxed);

                            // The options asked the key to verify the user, and
                            // webauthn-rs enforces it, but what makes a passkey
                            // enough alone is checked here, where it's relied on.
                            let asserted =
                                checked.asserted().filter(|asserted| asserted.user_verified);
                            crate::faked::record(factor.key(), asserted.is_some()).await;

                            let Some(asserted) = asserted else {
                                return Ok(Check::Failed);
                            };

                            Some(asserted)
                        }
                    };

                    // Right, said where the PHP package's pipeline says it: before
                    // the steps after the proof, which may still refuse it.
                    let proof = login::keyring::verified(&passkey, asserted, &config).proved_now();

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

                    let authenticators =
                        authenticators::load(&config, owner, crate::passwords::has_password(&user))
                            .await?;

                    // A risk lock, risk denying it, or a step of the
                    // application's own refuses it now, as after a password.
                    let passed = match login::after_first_factor::<P>(
                        request,
                        &config,
                        &user,
                        &proof,
                        ticked.remember,
                        &authenticators,
                        session,
                    )
                    .await?
                    {
                        AfterFirst::Passed(passed) => *passed,
                        AfterFirst::Failed => {
                            refused.store(true, Ordering::Relaxed);

                            return Ok(Check::Failed);
                        }
                        AfterFirst::LockedOut(retry_after) => {
                            return Ok(Check::LockedOut(retry_after));
                        }
                    };

                    // One Keyring can't check would be skipped, so the sign in is
                    // refused instead, as after a password.
                    if authenticators
                        .iter()
                        .any(|authenticator| matches!(authenticator.factor, Factor::Other(_)))
                    {
                        return Err(login::unavailable(factor.error_key()));
                    }

                    Ok(Check::Verified((user, proof, passed)))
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
        })
        .await;

        let (user, proof, passed) = match outcome {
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

        // A passkey that verified the user is two factors, which the default
        // policy is satisfied with. One that asks for more (a third factor, an
        // attested key) goes on to the challenge, as the PHP package's
        // `CompleteAttempt` saves the attempt for it.
        match login::Outcome::of(user, vec![proof], passed) {
            login::Outcome::Authenticated { user, proved } => {
                let alerts =
                    login::complete(auth, session, request, &config, &user, &proved, ticked)
                        .await?;

                super::authenticated(request, &config, Some(alerts), false)
            }
            login::Outcome::Challenge {
                user,
                proved,
                passed,
            } => {
                super::challenge::begin(session, &config, &user, proved, ticked, &passed)?;

                super::challenge::challenged(request, login::Purpose::Login)
            }
            login::Outcome::Refused(refusal) => Err(refused(factor.error_key(), &refusal)),
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct DummyUser;
    impl Authenticatable for DummyUser {
        type Id = i64;
        fn auth_id(&self) -> i64 {
            1
        }
        fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> {
            None
        }
        fn remember_token(&self) -> Option<&str> {
            None
        }
    }

    struct DummyUsers;
    impl UserProvider for DummyUsers {
        type User = DummyUser;
        async fn find(&self, _: &i64) -> laravel::Result<Option<DummyUser>> {
            Ok(None)
        }
        async fn find_for_login(&self, _: &str) -> laravel::Result<Option<DummyUser>> {
            Ok(None)
        }
        async fn update_password(
            &self,
            _: &DummyUser,
            _: &laravel::hash::PasswordHash,
        ) -> laravel::Result<()> {
            Ok(())
        }
        async fn update_remember_token(&self, _: &DummyUser, _: &str) -> laravel::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn passkey_sign_in_futures_stay_bounded() {
        fn size_of_future<F: std::future::Future, Args>(_: fn(Args) -> F) -> usize {
            std::mem::size_of::<F>()
        }

        let store_size = size_of_future(
            |(a, u, s, r): (Auth<DummyUser>, Inject<DummyUsers>, Session, Request)| {
                store::<DummyUsers>(a, u, s, r)
            },
        );
        let sign_in_size = size_of_future(
            |(a, u, s, r): (&Auth<DummyUser>, &DummyUsers, &Session, &Request)| {
                sign_in_with_passkey_factor::<DummyUsers>(a, u, s, r, Factor::Passkey)
            },
        );
        let primary_store_size = size_of_future(
            |(a, u, s, r): (Auth<DummyUser>, Inject<DummyUsers>, Session, Request)| {
                super::super::primary::store::<DummyUsers>(a, u, s, r)
            },
        );
        let complete_size = size_of_future(
            |(a, s, r, c, u): (
                &Auth<DummyUser>,
                &Session,
                &Request,
                &crate::KeyringConfig,
                &DummyUser,
            )| {
                login::complete::<DummyUser>(a, s, r, c, u, &[], login::Ticked::default())
            },
        );
        let verify_size = size_of_future(
            |(c, a, ans, o): (
                &crate::KeyringConfig,
                &authenticators::Authenticator,
                &passkeys::Answer,
                &str,
            )| { passkeys::verify(c, a, ans, o) },
        );

        assert!(
            store_size <= 2048,
            "passkey::store future too large: {store_size} bytes"
        );
        assert!(
            sign_in_size <= 512,
            "sign_in_with_passkey_factor future too large: {sign_in_size} bytes"
        );
        assert!(
            primary_store_size <= 2048,
            "primary::store future too large: {primary_store_size} bytes"
        );
        assert!(
            complete_size <= 512,
            "login::complete future too large: {complete_size} bytes"
        );
        assert!(
            verify_size <= 512,
            "passkeys::verify future too large: {verify_size} bytes"
        );
    }
}
