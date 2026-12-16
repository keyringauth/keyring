//! Signing in with any primary factor: `POST /login/{factor}` and `GET
//! /login/{factor}/options`, the PHP package's `AuthenticatedSessionController`
//! `store` and `options` for a factor other than the password's own form.
//! The password and passkeys sign in as their own routes do, and a first
//! factor of the application's own ([`crate::primary`]) through the same
//! steps.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::session::Session;
use serde_json::{Map, Value, json};

use super::{config, home, refused};
use crate::account::Account;
use crate::events;
use crate::login::authenticators::{self, Authenticator};
use crate::login::throttle::{self, Check, Throttled};
use crate::login::{self, AfterFirst, Factor, Refusal, attempts};
use crate::primary::PrimaryFactor;
use crate::timebox::Timebox;
use crate::user::IntegerId;

/// `POST /login/{factor}`: a sign in with any primary factor that can
/// start one, as the PHP package's `store()`. A `404` for anything else, a
/// second factor, security keys and a factor this application doesn't have
/// among them.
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

    let key = request.route("factor").unwrap_or_default().to_owned();

    sign_in_with_key(&auth, &*users, &session, &request, &key).await
}

/// `GET /login/{factor}/options`: what the browser needs to start a sign
/// in with a primary factor that names its own user, as the PHP package's
/// `options()` for a `DiscoverableFactor`, under `options`: a standalone
/// passkey factor in `webauthn.passkeys`, or a custom discoverable primary
/// factor. Passkeys have their own route too. A `404` for any factor that
/// isn't discoverable. It counts against the login options' limit first, as
/// the PHP package's `throttle:keyring-login-options` does on the route.
pub(super) async fn options<U>(
    auth: Auth<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    U: Authenticatable,
{
    let config = config();

    if auth.check().await? {
        return Ok(home(&config).into_response());
    }

    let key = request.route("factor").unwrap_or_default().to_owned();
    let factor = Factor::from_key(&key);
    if config.registers(&factor) && config.webauthn.is_passkey(&factor) {
        return super::passkey::options_for(&auth, &session, &request, factor).await;
    }

    super::forms::limit_login_options::<U>(&request, &config, None, "keyring.login.options")
        .await?;

    let Some(registered) = crate::primary::find::<U>(&key).await? else {
        return Err(laravel::abort(404));
    };
    let Some(options) = registered.factor.login_options(&request).await? else {
        return Err(laravel::abort(404));
    };

    Ok(Json(json!({ "options": options })).into_response())
}

/// A sign in with the primary factor `key`, as the PHP package's
/// `Keyring::attempt()` takes any: the password and passkeys (including
/// standalone passkey factors in `webauthn.passkeys`) as their own routes
/// sign in, single sign-on with no identity as one nobody linked, and a
/// first factor of the application's own. A `404` for any other factor.
pub(crate) async fn sign_in_with_key<P>(
    auth: &Auth<P::User>,
    users: &P,
    session: &Session,
    request: &Request,
    key: &str,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    Box::pin(async move {
        let factor = Factor::from_key(key);
        let is_custom_passkey =
            matches!(factor, Factor::Key(_)) && config().webauthn.is_passkey(&factor);
        let sso_enabled = matches!(factor, Factor::Sso) && crate::sso::enabled(&config());

        match factor {
            Factor::Password => {
                Box::pin(super::sign_in_with_password::<P>(
                    auth, users, session, request,
                ))
                .await
            }
            Factor::Passkey => {
                super::passkey::sign_in_with_passkey_factor::<P>(
                    auth,
                    users,
                    session,
                    request,
                    Factor::Passkey,
                )
                .await
            }
            Factor::Key(key) if is_custom_passkey => {
                super::passkey::sign_in_with_passkey_factor::<P>(
                    auth,
                    users,
                    session,
                    request,
                    Factor::Key(key),
                )
                .await
            }
            Factor::Sso if sso_enabled => {
                Box::pin(sign_in_with_no_identity::<P::User>(session, request)).await
            }
            Factor::Primary(key) => match crate::primary::find::<P::User>(&key).await? {
                Some(registered) => {
                    Box::pin(sign_in_with_factor::<P>(
                        auth,
                        users,
                        session,
                        request,
                        &registered,
                    ))
                    .await
                }
                None => Err(laravel::abort(404)),
            },
            _ => Err(laravel::abort(404)),
        }
    })
    .await
}

/// Single sign-on at `POST /login/sso`, which no provider sent back: its
/// identity only comes with Keyring's callback, so it names nobody and is
/// refused as an account nobody linked is, under the address's limit, as
/// the PHP package's `SingleSignOn::identify()` finds nobody without one.
async fn sign_in_with_no_identity<U: Authenticatable>(
    session: &Session,
    request: &Request,
) -> laravel::Result<Response> {
    let config = config();
    let factor = Factor::Sso;

    attempts::forget(session);

    let timebox = Timebox::start(config.timebox);
    let limits = throttle::identifying_limits(&config.limits, &factor, config.client_ip(request));

    let outcome = async {
        events::dispatch(events::Attempting {
            factor: factor.key().to_owned(),
            purpose: events::Purpose::Login,
        })
        .await?;

        throttle::run::<()>(
            limits,
            &config.limits,
            &factor,
            async || Ok(Check::Failed),
            async || {
                events::dispatch(events::FactorFailed::<U> {
                    attempt: None,
                    user: None,
                    authenticator: None,
                    factor: factor.key().to_owned(),
                    username: None,
                })
                .await
            },
            async || Ok(()),
        )
        .await
    }
    .await;

    timebox.wait().await;

    let refusal = match outcome? {
        Throttled::LockedOut(retry_after) => Refusal::locked_out_of(&factor, retry_after, &config),
        _ => Refusal::Credentials,
    };

    Err(refused(&config.username, &refusal))
}

/// Who a primary factor of the application's own found, once they can be
/// signed in here, and the authenticator the request is aimed at.
struct Found<U> {
    user: U,
    authenticator: Authenticator,
}

/// A sign in with a first factor of the application's own, as the PHP
/// package's pipeline runs one: under its limits (the address's, or the
/// name's and its account's for a factor that names its user by the
/// username), the factor finds the user and checks their proof, and the
/// steps after the proof, risk and the policy run as after a password.
/// Signed in, or on to the challenge, as the answer; a refusal as the
/// error, on the factor's first identifying field.
pub(crate) async fn sign_in_with_factor<P>(
    auth: &Auth<P::User>,
    users: &P,
    session: &Session,
    request: &Request,
    registered: &PrimaryFactor<P::User>,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let settings = &registered.settings;
    let factor = Factor::Primary(settings.key.clone());
    let field = settings.field().to_owned();

    // A sign in that was half done in this browser is over, as the PHP
    // package's `attempt()` forgets it before it starts another.
    attempts::forget(session);

    let input: Map<String, Value> = request.parse()?;

    // Before the limits, as the PHP package's `VerifyFactor` validates
    // before it looks at a quiet refusal: a missing field is answered the
    // same whether or not the account is refused. A test that decides the
    // factor skips it, as the PHP package's fake skips the rules.
    if crate::faked::decision(factor.key()).await.is_none() {
        registered.factor.validate(request, &input).await?;
    }

    let ticked = login::Ticked::from_input(&input);
    let timebox = Timebox::start(config.timebox);

    let outcome = async {
        // A factor that names its user by the username counts under the
        // name and its account, as the password does. Any other names its
        // own user, so only the address's limit counts before the proof.
        let typed = settings
            .identifies_by(&config.username)
            .then(|| {
                Some(login::normalise_username(
                    input.get(&config.username)?.as_str()?,
                ))
            })
            .flatten()
            .filter(|typed| !typed.is_empty());
        let limits = match &typed {
            Some(typed) => {
                let found = users.find_for_login(typed).await?;
                let account = match &found {
                    Some(user) => Some(Account::of(user, &config)?),
                    None => None,
                };
                let device = crate::devices::token(request, &config);
                let known = login::known_browser(device.as_deref(), account.as_ref()).await?;
                // Looked for whoever has the name, so it costs what a real
                // one does.
                let cleared = throttle::cleared(
                    &account
                        .as_ref()
                        .map_or_else(|| format!("name:{typed}"), Account::key),
                )
                .await?;

                throttle::limits_for_factor(
                    &config.limits,
                    &settings.key,
                    typed,
                    config.client_ip(request),
                    account.as_ref(),
                    known,
                    &cleared,
                )
            }
            None => {
                throttle::identifying_limits(&config.limits, &factor, config.client_ip(request))
            }
        };

        events::dispatch(events::Attempting {
            factor: factor.key().to_owned(),
            purpose: events::Purpose::Login,
        })
        .await?;

        // Who the factor found, once they can be signed in here, noted for
        // a failure to name them, as the PHP package's attempt starts when
        // the factor identifies them.
        let identified: Mutex<Option<(P::User, events::Authenticator)>> = Mutex::default();
        // Whether the factor was asked at all: a quiet refusal never asks
        // it, and spends the time its proof would have instead.
        let asked = AtomicBool::new(false);
        // A right answer a later step refused: no wrong answer to say.
        let refused = AtomicBool::new(false);

        let throttled = throttle::run(
            limits,
            &config.limits,
            &factor,
            async || {
                asked.store(true, Ordering::Relaxed);

                let Some(found) =
                    identify::<P>(registered, request, &input, session, &config).await?
                else {
                    return Ok(Check::Failed);
                };
                let Found {
                    user,
                    authenticator,
                } = found;

                *identified.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some((user.clone(), events::Authenticator::from(&authenticator)));

                // A test may decide the proof itself (see `testing::fake`).
                let right = match crate::faked::decision(factor.key()).await {
                    Some(passes) => passes,
                    None => {
                        registered
                            .factor
                            .verify(
                                &user,
                                &crate::primary::Authenticator::from(&authenticator),
                                request,
                                &input,
                            )
                            .await?
                    }
                };
                crate::faked::record(factor.key(), right).await;

                if !right {
                    return Ok(Check::Failed);
                }

                if !authenticator.is_virtual() {
                    authenticators::mark_used(&authenticator).await?;
                }

                // Right, said where the PHP package's pipeline says it:
                // before the steps after the proof, which may still refuse
                // it.
                let proof = login::keyring::verified(&authenticator, None, &config).proved_now();

                events::dispatch(events::FactorVerified {
                    user: user.clone(),
                    attempt: events::Attempt::of(
                        login::Purpose::Login,
                        std::slice::from_ref(&proof),
                    ),
                    authenticator: events::Authenticator::from(&authenticator),
                    verification: events::Verification::from(&proof),
                })
                .await?;

                let authenticators = authenticators::load(
                    &config,
                    user.auth_id().to_i64()?,
                    crate::passwords::has_password(&user),
                )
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

                // One Keyring can't check would be skipped, so the sign in
                // is refused instead, as after a password.
                if authenticators
                    .iter()
                    .any(|authenticator| matches!(authenticator.factor, Factor::Other(_)))
                {
                    return Err(login::unavailable(&field));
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
                    .clone()
                    .unzip();

                events::dispatch(events::FactorFailed {
                    attempt: user
                        .as_ref()
                        .map(|_| events::Attempt::of(login::Purpose::Login, &[])),
                    user,
                    authenticator,
                    factor: factor.key().to_owned(),
                    username: typed.clone(),
                })
                .await
            },
            // A failure that got the factor refused for the account until
            // its limits are cleared, for whoever the factor found.
            async || {
                let user = identified
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                    .map(|(user, _)| user.clone());

                match user {
                    Some(user) => {
                        events::dispatch(events::AccountLocked {
                            user,
                            factor: factor.key().to_owned(),
                        })
                        .await
                    }
                    None => Ok(()),
                }
            },
        )
        .await?;

        // Refused without saying so, before the factor was asked: it costs
        // what checking a proof would have.
        if matches!(throttled, Throttled::Failed) && !asked.load(Ordering::Relaxed) {
            registered.factor.stall().await;
        }

        Ok::<_, laravel::Error>(throttled)
    }
    .await;

    let (user, proof, passed) = match outcome {
        Ok(Throttled::Verified(verified)) => verified,
        Ok(Throttled::Failed) => {
            timebox.wait().await;

            return Err(refused(&field, &Refusal::Credentials));
        }
        Ok(Throttled::LockedOut(retry_after)) => {
            timebox.wait().await;

            return Err(refused(
                &field,
                &Refusal::locked_out_of(&factor, retry_after, &config),
            ));
        }
        Err(error) => {
            timebox.wait().await;

            return Err(error);
        }
    };

    // Signed in when what it proved is enough, and otherwise on to the
    // challenge, as the PHP package's `CompleteAttempt` saves the attempt.
    match login::Outcome::of(user, vec![proof], passed) {
        login::Outcome::Authenticated { user, proved } => {
            let alerts =
                login::complete(auth, session, request, &config, &user, &proved, ticked).await?;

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
        login::Outcome::Refused(refusal) => Err(refused(&field, &refusal)),
    }
}

/// Who the factor found, as the PHP package's `VerifyFactor::identify()`
/// takes it: someone the application doesn't let sign in here, or a row
/// that isn't one of theirs of this factor, is nobody, after the time
/// checking their proof would have taken.
async fn identify<P>(
    registered: &PrimaryFactor<P::User>,
    request: &Request,
    input: &Map<String, Value>,
    session: &Session,
    config: &crate::KeyringConfig,
) -> laravel::Result<Option<Found<P::User>>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let Some(identified) = registered.factor.identify(request, input).await? else {
        return Ok(None);
    };
    let user = identified.user;

    if !crate::verification::allows_sign_in(&user, Some(session)).await? {
        registered.factor.stall().await;

        return Ok(None);
    }

    let settings = &registered.settings;
    let factor = Factor::Primary(settings.key.clone());

    let authenticator = match identified.authenticator {
        // One of the user's own rows of the factor, as their keyring has
        // it: anything else names nobody.
        Some(id) => {
            let held = authenticators::load(
                config,
                user.auth_id().to_i64()?,
                crate::passwords::has_password(&user),
            )
            .await?;

            match held
                .into_iter()
                .find(|held| !held.is_virtual() && held.id == id && held.factor == factor)
            {
                Some(authenticator) => authenticator,
                None => {
                    registered.factor.stall().await;

                    return Ok(None);
                }
            }
        }
        None => Authenticator {
            id: settings.key.clone(),
            factor,
            name: settings.default_name.clone(),
            ..Authenticator::password()
        },
    };

    Ok(Some(Found {
        user,
        authenticator,
    }))
}
