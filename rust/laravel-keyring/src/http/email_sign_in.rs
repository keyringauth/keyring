//! Signing in with an emailed code, while the codes sign in on their own
//! ([`EmailCodes::as_sign_in`](crate::config::EmailCodes::as_sign_in)): the
//! PHP package's email sign-in routes. `POST /login/email-code/send`
//! asks for a code for an address, and `POST /login/email-code` signs in
//! with it.
//!
//! Asking gets the same answer, in the same time, whether the address has
//! an account or not, and the email goes out after the answer. Only an
//! account that may sign in by email is sent a code; every other address
//! gets a pending sign in all the same, whose guesses count as any other's.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Request, Response};
use laravel::notification::ReceivesMail;
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq;

use super::challenge::{EXPIRED, TOO_MANY_CODES, start_again};
use super::{RefusalReason, config, home, refused, status};
use crate::account::Account;
use crate::config::{EmailCodes, KeyringConfig};
use crate::events;
use crate::login::authenticators::{self, Authenticator};
use crate::login::email_sign_in::{self, Pending};
use crate::login::throttle::{self, Check, Throttled};
use crate::login::{
    self, AfterFirst, Factor, Purpose, Refusal, attempts, normalise_username, unix_now,
};
use crate::timebox::Timebox;
use crate::user::IntegerId;

/// The longest address taken, as Laravel's `max:255`.
const MAX_ADDRESS: usize = 255;

/// `POST /login/email-code/send`: start an email sign-in for the address
/// typed, under the username's field, and send its account a code if it may
/// sign in by email.
pub(super) async fn send<P>(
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

    if auth.check().await? {
        return Ok(home(&config).into_response());
    }

    let Some(settings) = settings(&config) else {
        return Err(laravel::abort(404));
    };

    // Per IP address, as registering is, so a `429` here is the same
    // whether the address has an account or not.
    super::forms::limit::<P::User>(&config, &request, None, "keyring.login.email.send").await?;

    let input: Map<String, Value> = request.parse()?;
    let field = config.username.clone();
    let mut errors = InvalidInput::new();
    let typed = super::required_string(&input, &field, &mut errors);

    if typed
        .as_ref()
        .is_some_and(|typed| typed.chars().count() > MAX_ADDRESS)
    {
        errors.add(
            &field,
            format!(
                "The {} field must not be greater than {MAX_ADDRESS} characters.",
                field.replace('_', " ")
            ),
        );
    }

    let Some(typed) = typed.filter(|_| errors.is_empty()) else {
        return Err(errors.into());
    };

    let address = normalise_username(&typed);
    let timebox = Timebox::start(config.timebox);
    let started = start::<P>(&users, &session, &request, &config, &settings, &address).await;

    // However it went, it takes as long: whether the address has an
    // account doesn't show.
    timebox.wait().await;
    started?;

    status(&request, "code-sent", None)
}

/// Count the send against the address, keep the pending sign in, and
/// make, keep and mail a code for an account that may sign in by email.
async fn start<P>(
    users: &P,
    session: &Session,
    request: &Request,
    config: &KeyringConfig,
    settings: &crate::codes::Settings,
    address: &str,
) -> laravel::Result<()>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    // Only an account that may sign in by email counts as found.
    let found = match users.find_by_email(address).await? {
        Some(user)
            if crate::verification::allows_sign_in_by_email(&user, Some(session)).await? =>
        {
            Some(user)
        }
        _ => None,
    };
    let account = match &found {
        Some(user) => Some(Account::of(user, config)?),
        None => None,
    };
    let bucket = match &account {
        Some(account) => crate::codes::send_bucket(request, config, account, false).await?,
        None => "",
    };

    crate::codes::sending_to(address, bucket, &config.username, config).await?;

    // The account is counted too, as several ways of typing it may find
    // it: over its limit, quietly nothing is sent, as for an address with
    // no account, since a `429` would say it has one.
    let found = match &account {
        Some(account) if crate::codes::sending_to_account(account, bucket, config).await? => None,
        _ => found,
    };

    let now = unix_now();
    // The same address carries on where it was, wrong guesses and all,
    // unless it's out of them: then the sign in is over, and asking again
    // starts a new one, with or without an account, so the code sent can be
    // used. The address's own caps on codes and guesses still hold.
    let carried = match email_sign_in::current(session, config, now)
        .filter(|pending| pending.address == address)
    {
        Some(pending)
            if crate::codes::guesses(&Factor::EmailCode, &pending.id).await?
                < u64::from(settings.max_guesses) =>
        {
            Some(pending.id)
        }
        _ => None,
    };
    let id = carried.unwrap_or_else(|| laravel::str::random(40));
    let pending = Pending {
        id,
        user: Pending::user_field(
            found
                .as_ref()
                .map(|user| user.auth_id().to_i64())
                .transpose()?,
        ),
        guard: config.guard.clone(),
        address: address.to_owned(),
        credentials: match &found {
            Some(user) => attempts::credentials(user),
            None => Pending::no_credentials()?,
        },
        mailed: match &found {
            Some(user) => Pending::mailed_to(user),
            None => Pending::no_credentials()?,
        },
        code_expires_at: now.saturating_add(settings.ttl_seconds()),
        expires_at: now
            .saturating_add(i64::try_from(config.pending_logins.as_secs()).unwrap_or(i64::MAX)),
    };

    // A sign in half done in this browser is over.
    attempts::forget_for(session, Purpose::Login);
    email_sign_in::save(session, &pending)?;

    let Some(user) = found else {
        return Ok(());
    };
    let encrypter = request.encrypter()?;
    let Some(code) = crate::codes::issue_for_sign_in(&pending.id, settings, encrypter).await?
    else {
        return Ok(());
    };
    let url = EmailCodes::sends_links(config)
        .then(|| crate::codes::link_for(&pending.id, pending.expires_at, &code, encrypter))
        .transpose()?;
    let config = config.clone();

    // After the answer, so how long the email takes doesn't show.
    laravel::task::background(async move {
        crate::codes::mail_for_sign_in(&user, &code, url, &config).await
    })?;

    Ok(())
}

/// `POST /login/email-code`: sign in with the code sent for this browser's
/// pending email sign-in.
pub(super) async fn store<P>(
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

    if auth.check().await? {
        return Ok(home(&config).into_response());
    }

    if settings(&config).is_none() {
        return Err(laravel::abort(404));
    }

    let input: Map<String, Value> = request.parse()?;
    let mut errors = InvalidInput::new();
    let code = super::required_string(&input, "code", &mut errors);
    let longest = Factor::EmailCode.max_input().unwrap_or(32);

    if code
        .as_ref()
        .is_some_and(|code| code.chars().count() > longest)
    {
        errors.add(
            "code",
            format!("The code field must not be greater than {longest} characters."),
        );
    }

    let Some(code) = code.filter(|_| errors.is_empty()) else {
        return Err(errors.into());
    };

    sign_in::<P>(&auth, &users, &session, &request, &input, &code).await
}

/// Whether this browser holds an email sign-in, for the sign-in link's
/// button, which finishes one as typing its code would.
pub(super) fn pending(session: &Session) -> Option<String> {
    email_sign_in::current(session, &config(), unix_now()).map(|pending| pending.id)
}

/// The login page's `emailSignIn`: `null` unless the codes sign in, and
/// otherwise how many digits, whether this browser holds an email sign-in
/// (asked for, whether or not anything was sent), and until when its last
/// code works.
pub(super) fn props(session: &Session, config: &KeyringConfig) -> Value {
    let Some(settings) = settings(config) else {
        return Value::Null;
    };
    let pending = email_sign_in::current(session, config, unix_now());

    json!({
        "length": settings.length,
        "sent": pending.is_some(),
        "expiresAt": pending.and_then(|pending| super::iso8601(pending.code_expires_at)),
    })
}

/// The emailed code's settings, while the codes sign in.
fn settings(config: &KeyringConfig) -> Option<crate::codes::Settings> {
    crate::codes::settings(&Factor::EmailCode, config).filter(|_| EmailCodes::signs_in(config))
}

/// Check the code for the pending email sign-in, under the client IP's
/// limit and the caps on guesses for it, as a first factor's proof: the
/// pipeline's steps, risk and the policy run as after a password. Signed
/// in, or on to the challenge, as the answer.
pub(super) async fn sign_in<P>(
    auth: &Auth<P::User>,
    users: &P,
    session: &Session,
    request: &Request,
    input: &Map<String, Value>,
    code: &str,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let Some(settings) = settings(&config) else {
        return Err(laravel::abort(404));
    };
    let username = config.username.clone();
    let now = unix_now();

    let Some(pending) = email_sign_in::current(session, &config, now) else {
        return Ok(start_again(
            request,
            Purpose::Login,
            &username,
            (RefusalReason::Expired, EXPIRED),
        ));
    };

    // Out of guesses at this sign in: only asking again, for a new one,
    // goes on from here. Keyed on the pending sign in alone, so it costs
    // the same with an account or without.
    if crate::codes::guesses(&Factor::EmailCode, &pending.id).await?
        >= u64::from(settings.max_guesses)
    {
        return Ok(too_many_codes(session, request, &username));
    }

    let factor = Factor::EmailCode;
    let ticked = login::Ticked::from_input(input);
    let timebox = Timebox::start(config.timebox);

    // Inside the timebox from here: finding the account, and the caps on
    // guesses at the address and the account, take longer when there is
    // one.
    let found = match guessing(users, request, &pending, &settings, &config).await {
        Ok(Some(found)) => found,
        Ok(None) => {
            timebox.wait().await;

            return Ok(too_many_codes(session, request, &username));
        }
        Err(error) => {
            timebox.wait().await;

            return Err(error);
        }
    };

    attempts::forget_for(session, Purpose::Login);

    let encrypter = request.encrypter()?;
    let identified: Mutex<Option<P::User>> = Mutex::default();
    // A right code a later step refused: no wrong answer to say.
    let refused_after = AtomicBool::new(false);

    // Only the IP address's limit, as for any proof that finds its user:
    // the guesses are capped per sign in and per address already
    // (`guessing_sign_in`), and an account's limits would lock its owner
    // out of the one way they sign in, for guesses from anywhere.
    let limits = throttle::identifying_limits(&config.limits, &factor, config.client_ip(request));

    let outcome = async {
        events::dispatch(events::Attempting {
            factor: factor.key().to_owned(),
            purpose: events::Purpose::Login,
        })
        .await?;

        throttle::run(
            limits,
            &config.limits,
            &factor,
            async || {
                let Some(user) = identify(found, &pending, session).await? else {
                    return Ok(Check::Failed);
                };

                *identified.lock().unwrap_or_else(PoisonError::into_inner) = Some(user.clone());

                let authenticator = Authenticator::email_code();
                // A test may decide the code itself (see `testing::fake`).
                let right = match crate::faked::decision(factor.key()).await {
                    Some(passes) => passes,
                    // With no code on record (it expired, or the store lost
                    // it), a guess still counts, as for an address with no
                    // account.
                    None if !crate::codes::has_code(&factor, &pending.id).await? => {
                        crate::codes::guessed(
                            &factor,
                            &pending.id,
                            pending.expires_at.saturating_sub(unix_now()),
                            &settings,
                        )
                        .await?;

                        false
                    }
                    None => {
                        crate::codes::verify(
                            &pending.id,
                            pending.expires_at,
                            &authenticator,
                            code,
                            &settings,
                            encrypter,
                        )
                        .await?
                        .0
                    }
                };
                crate::faked::record(factor.key(), right).await;

                if !right {
                    return Ok(Check::Failed);
                }

                // The address it went to is proven, while it's still the
                // account's. Otherwise the guess counts, as one at a sign in
                // the account can't use does, and the sign in carries on as
                // after a wrong code. Used up, the sign in is over.
                let Some(user) = claim_address(users, user, &pending, &config).await? else {
                    crate::codes::guessed(
                        &factor,
                        &pending.id,
                        pending.expires_at.saturating_sub(unix_now()),
                        &settings,
                    )
                    .await?;

                    return Ok(Check::Failed);
                };
                email_sign_in::forget(session);
                let proof = login::keyring::verified(&authenticator, None, &config).proved_now();

                events::dispatch(events::FactorVerified {
                    user: user.clone(),
                    attempt: events::Attempt::of(Purpose::Login, std::slice::from_ref(&proof)),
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
                        refused_after.store(true, Ordering::Relaxed);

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
                    return Err(login::unavailable("code"));
                }

                Ok(Check::Verified((user, proof, passed)))
            },
            async || {
                if refused_after.load(Ordering::Relaxed) {
                    return Ok(());
                }

                let user = identified
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();

                events::dispatch(events::FactorFailed {
                    attempt: user
                        .as_ref()
                        .map(|_| events::Attempt::of(Purpose::Login, &[])),
                    authenticator: user
                        .as_ref()
                        .map(|_| events::Authenticator::from(&Authenticator::email_code())),
                    user,
                    factor: factor.key().to_owned(),
                    username: Some(pending.address.clone()),
                })
                .await
            },
            // Only the IP address's limit counts an emailed code: nothing
            // is ever refused for the account here.
            async || Ok(()),
        )
        .await
    }
    .await;

    let (user, proof, passed) = match outcome {
        Ok(Throttled::Verified(verified)) => verified,
        Ok(Throttled::Failed) => {
            // A code for nobody counts a guess as a wrong one would, so it
            // runs out of guesses the same way.
            let nobody = identified
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_none();

            if nobody && !refused_after.load(Ordering::Relaxed) {
                crate::codes::guessed(
                    &factor,
                    &pending.id,
                    pending.expires_at.saturating_sub(unix_now()),
                    &settings,
                )
                .await?;
            }

            timebox.wait().await;

            return Err(refused("code", &Refusal::Credentials));
        }
        Ok(Throttled::LockedOut(retry_after)) => {
            timebox.wait().await;

            return Err(refused(
                "code",
                &Refusal::locked_out_of(&factor, retry_after, &config),
            ));
        }
        Err(error) => {
            timebox.wait().await;

            return Err(error);
        }
    };

    // Signed in when what it proved is enough, and otherwise on to the
    // challenge, as after any first factor.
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

            super::challenge::challenged(request, Purpose::Login)
        }
        login::Outcome::Refused(refusal) => Err(refused("code", &refusal)),
    }
}

/// Find the account the pending sign in is for, and count the guess
/// against the caps on the address and the account across sign ins and
/// browsers (`guessing_sign_in`). `None` once either has had too many, and
/// otherwise the account found, if any, for [`identify`] to check.
async fn guessing<P>(
    users: &P,
    request: &Request,
    pending: &Pending,
    settings: &crate::codes::Settings,
    config: &KeyringConfig,
) -> laravel::Result<Option<Option<P::User>>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let found = match pending.user_id() {
        Some(id) => users.find(&IntegerId::from_i64(id)?).await?,
        None => None,
    };
    // The account it's for, while its password and address are the ones it
    // had when the code was sent.
    let still = found.as_ref().filter(|user| {
        bool::from(
            pending
                .credentials
                .as_bytes()
                .ct_eq(attempts::credentials(*user).as_bytes()),
        )
    });
    let account = match still {
        Some(user) => Some(Account::of(user, config)?),
        None => None,
    };
    let bucket = match &account {
        Some(account) => crate::codes::send_bucket(request, config, account, false).await?,
        None => "",
    };
    let capped = crate::codes::guessing_sign_in(
        &pending.address,
        account.as_ref(),
        bucket,
        settings.max_guesses,
        config,
    )
    .await?;

    Ok((!capped).then_some(found))
}

/// Out of guesses, with an account or without: the pending sign in is over,
/// and only asking again starts another.
fn too_many_codes(session: &Session, request: &Request, username: &str) -> Response {
    email_sign_in::forget(session);

    start_again(
        request,
        Purpose::Login,
        username,
        (RefusalReason::TooManyCodes, TOO_MANY_CODES),
    )
}

/// Who the pending sign in is for, as the PHP package's
/// `VerifyFactor::identify()` finds them: the account the address found,
/// still there, whose password and address haven't changed since, and
/// that may sign in by email. Anyone else is nobody.
async fn identify<U>(
    found: Option<U>,
    pending: &Pending,
    session: &Session,
) -> laravel::Result<Option<U>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Some(user) = found else {
        return Ok(None);
    };
    let same = bool::from(
        pending
            .credentials
            .as_bytes()
            .ct_eq(attempts::credentials(&user).as_bytes()),
    );

    if !same || !crate::verification::allows_sign_in_by_email(&user, Some(session)).await? {
        return Ok(None);
    }

    Ok(Some(user))
}

/// Whether the code just typed still signs the user in, and the user as
/// they are since: while their password and address are the ones they had
/// when it was sent, which [`identify`] found them with, the address
/// typed still finds them, and their mail still goes where the code went. An address changed
/// since, by a confirmed email change say, went to someone else, so the code
/// proves nothing about it now. Likewise for an account the users no longer
/// find, a deleted one among them. The PHP package's
/// `EmailCode::claimAddress()`.
///
/// The code proved the inbox: an address that wasn't verified is now, as
/// following the verification link would. Whoever registered the address may
/// still be signed in, so every session of the account ends (`revoked`): the
/// one signing in isn't one yet. `None`, leaving the account unverified, when
/// a way in was stored since the account was looked up: whoever registered
/// the address, still signed in, could have saved a password or a passkey in
/// between, and it would outlive the verification.
///
/// Checked, signed out and verified under the lock on the user and their row
/// ([`crate::changes::holding`]), as saving a sign-in method and confirming
/// an email change are, so one waits for the other, and a method saved after
/// this finds its session ended. The sessions end before the address is
/// marked, so a failure part way, as on SQLite where there's no transaction
/// to roll back, leaves it unverified. An email change waiting for
/// confirmation (whoever registered the address may have asked for it) is
/// cancelled outside the row, which confirming or undoing one takes after
/// the change's own: before, once the account has been checked again, and
/// after, for one asked for in between.
async fn claim_address<P>(
    users: &P,
    user: P::User,
    pending: &Pending,
    config: &KeyringConfig,
) -> laravel::Result<Option<P::User>>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let actions = crate::actions::of::<P::User>().await?;
    let emails = actions.emails();
    let account = Account::of(&user, config)?;
    let sent_to = |fresh: &P::User| {
        bool::from(
            pending
                .credentials
                .as_bytes()
                .ct_eq(attempts::credentials(fresh).as_bytes()),
        )
    };

    if let Some(emails) = emails
        && let Some(before) = users.find(&user.auth_id()).await?
        && !emails.verified(&before)
        && sent_to(&before)
        && !crate::verification::has_sign_in_method(&before).await?
    {
        crate::email_changes::cancel_holding(&account, config).await?;
    }

    let claimed = crate::changes::holding(&account, || async {
        let Some(fresh) = users.find(&user.auth_id()).await? else {
            return Ok(None);
        };

        if !sent_to(&fresh) {
            return Ok(None);
        }

        // The address still finds this account. Where Keyring can't read
        // the address (no email verification and no email changes action),
        // the credentials only cover the password, so this is what notices
        // an address the application changed itself.
        let Some(found) = users.find_by_email(&pending.address).await? else {
            return Ok(None);
        };
        if found.auth_id().to_i64()? != fresh.auth_id().to_i64()? {
            return Ok(None);
        }

        // The mail still goes where the code went. The address typed may
        // find the account by something else, such as a handle, so the
        // look-up above can't tell.
        let mailed = Pending::mailed_to(&fresh);
        if mailed.is_empty() || !bool::from(pending.mailed.as_bytes().ct_eq(mailed.as_bytes())) {
            return Ok(None);
        }

        // Verified, or verified meanwhile: the user signing in is as it's
        // stored.
        let Some(emails) = emails.filter(|emails| !emails.verified(&fresh)) else {
            return Ok(Some((fresh, false)));
        };

        if crate::verification::has_sign_in_method(&fresh).await? {
            return Ok(None);
        }

        super::sessions::sign_out_everywhere_but_email_changes(
            users,
            &fresh,
            &account,
            crate::sessions::EndReason::Revoked,
            unix_now(),
        )
        .await?;
        emails.mark_verified(fresh.clone()).await?;
        let user = users.find(&fresh.auth_id()).await?.unwrap_or(fresh);

        Ok(Some((user, true)))
    })
    .await?;

    let Some((user, marked)) = claimed else {
        return Ok(None);
    };

    // Once the lock has gone, for one asked for in between.
    if marked {
        crate::email_changes::cancel_holding(&account, config).await?;
        crate::auth_events::announce(laravel::auth::events::EmailVerified { user: user.clone() })
            .await;
    }

    Ok(Some(user))
}
