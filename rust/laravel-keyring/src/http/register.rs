//! Registering, as the PHP package's `RegisteredUserController` and
//! `Registration`: the application's [`CreatesNewUsers`](crate::CreatesNewUsers)
//! validates the form and creates the user, and whether the address is
//! free is Keyring's to decide, so the action can't give it away.
//!
//! By default nobody can use the form to find out who has an account. A
//! free address and a taken one get the same answer, in the same time,
//! after the same validation. A new user is left signed out and emailed a
//! verification link, and a taken address is emailed that someone tried to
//! register with it. With `registration.reveal_taken` the form says when an
//! address is taken instead, and new users are signed in.

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Request, Response};
use laravel::notification::ReceivesMail;
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Value, json};

use super::{config, home, page, status};

use crate::actions::{self, Input};
use crate::config::KeyringConfig;
use crate::login::{self, Factor, Proof, attempts, normalise_username};
use crate::timebox::Timebox;
use crate::user::IntegerId;

/// `GET /register`.
pub(super) async fn create<U: Authenticatable>(
    auth: Auth<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    if auth.check().await? {
        return Ok(super::home_keeping_status(&config(), &session));
    }

    page(&request, "register", json!({}))
}

/// `POST /register`.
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

    ensure_ready(&config)?;

    super::forms::limit::<P::User>(&config, &request, None, "register.store").await?;

    let mut input: Input = request.parse()?;
    crate::passwords::rules::normalize_input(&mut input);

    // The same answer whether the address was free or not. Nobody is signed
    // in: only a new account could be, and that would show.
    if config.hides_registered_addresses() {
        let timebox = Timebox::start(config.timebox);
        let registered = quietly(&*users, &config, input).await;
        // Never left early: a refused form takes as long as the rest.
        timebox.wait().await;
        registered?;

        return status(
            &request,
            "registration-received",
            Some(crate::urls::url("/login")),
        );
    }

    let user = openly(&*users, &config, input).await?;

    // Laravel's `Registered`, for the application's listeners. One that
    // fails is reported: the account exists by now, and is still mailed its
    // link and signed in.
    crate::auth_events::announce(laravel::auth::events::Registered { user: user.clone() }).await;

    // Mailed the verification link, counted with what the address is sent
    // if a new one is asked for, as Laravel's `Registered` listener mails it.
    send_verification(&user, &config).await?;

    // An application that holds new users back, or keeps them out, sends
    // them to sign in instead, as the PHP package's
    // `signsInAfterRegistering()`.
    if !crate::verification::signs_in_after_registering(&user, &request).await? {
        return status(&request, "registered", Some(crate::urls::url("/login")));
    }

    // They just chose their password, which counts as knowing it.
    let proved = if crate::passwords::has_password(&user) {
        vec![Proof::new(Factor::Password).proved_now()]
    } else {
        Vec::new()
    };

    attempts::forget(&session);
    let alerts = login::complete(
        &auth,
        &session,
        &request,
        &config,
        &user,
        &proved,
        login::Ticked::default(),
    )
    .await?;

    super::authenticated(&request, &config, Some(alerts), true)
}

/// Refuse to register anyone who would have no way in, as the PHP
/// package's `Registration::ensureReady()` throws `EmailSignInRequired`:
/// without the password factor, a new account signs in with an emailed
/// code, so the codes have to sign in
/// ([`EmailCodes::as_sign_in`](crate::config::EmailCodes::as_sign_in)).
fn ensure_ready(config: &KeyringConfig) -> laravel::Result<()> {
    if config.registers(&Factor::Password) || crate::config::EmailCodes::signs_in(config) {
        return Ok(());
    }

    Err(laravel::Error::msg(
        "Keyring can't register users without the password factor unless they can sign in by \
         email: set KeyringConfig::email_codes to EmailCodes::as_sign_in(), or turn \
         features.registration off.",
    ))
}

/// Mail a new user their verification link, counted against the address.
async fn send_verification<U>(user: &U, config: &KeyringConfig) -> laravel::Result<()>
where
    U: Authenticatable,
{
    let actions = actions::of::<U>().await?;

    if let Some(emails) = actions
        .emails()
        .filter(|_| config.features.email_verification)
    {
        let address = normalise_username(&emails.address(user));

        crate::emails::notifying("registration", &format!("mail:{address}"), config).await?;
        crate::verification::send_link(user, config).await?;
    }

    Ok(())
}

/// Register without giving away whether the address had an account. Every
/// email goes out after the answer, in the background, and each path makes
/// one password hash, the slowest thing either does.
///
/// Anything the action's `create` fails with is reported and answered like
/// the rest, with nothing sent. An `InvalidInput` is the action refusing
/// the form on purpose, and is passed on.
async fn quietly<P>(users: &P, config: &KeyringConfig, input: Input) -> laravel::Result<()>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let actions = actions::of::<P::User>().await?;
    let validated = validate(&actions, input.clone()).await?;
    let email = address(config, &validated, &input);

    let created = if taken(users, &email).await? {
        None
    } else {
        match actions.create(validated).await {
            Ok(user) => Some(user),
            Err(error) if error.is::<InvalidInput>() => return Err(error),
            // Taken in the moment since it was checked, or by an account the
            // provider doesn't find, which the users table's unique index
            // refused: answered like any that's taken.
            Err(error) if laravel::db::is_unique_violation(&error) => None,
            Err(error) => {
                laravel::report(error);

                return Ok(());
            }
        }
    };

    let config = config.clone();

    if let Some(user) = created {
        laravel::task::background(async move {
            crate::auth_events::announce(laravel::auth::events::Registered { user: user.clone() })
                .await;
            send_verification(&user, &config).await
        })?;

        return Ok(());
    }

    // As much work as creating the account: the hash of its password, while
    // there are passwords.
    if config.registers(&Factor::Password) {
        laravel::hash::make(laravel::str::random(32)).await?;
    }

    let pending = match users.find_by_email(&email).await? {
        Some(user) if !verified(&user).await? => Some(user),
        _ => None,
    };

    laravel::task::background(async move { tell(&email, pending, &config).await })?;

    Ok(())
}

/// Whether the user's address is verified, or their type doesn't verify
/// one.
async fn verified<U: Authenticatable>(user: &U) -> laravel::Result<bool> {
    let actions = actions::of::<U>().await?;

    Ok(actions.emails().is_none_or(|emails| emails.verified(user)))
}

/// Mail a taken address: another verification link for an account that's
/// still waiting for one, and otherwise that someone tried to register with
/// it. Counted per address like any notice, so the form can't be used to
/// mail one without end.
async fn tell<U>(email: &str, pending: Option<U>, config: &KeyringConfig) -> laravel::Result<()>
where
    U: Authenticatable,
{
    if crate::emails::notifying("registration", &format!("mail:{email}"), config)
        .await?
        .is_some()
    {
        return Ok(());
    }

    if let Some(user) = pending {
        return crate::verification::send_link(&user, config).await;
    }

    let reset = (config.features.reset_passwords && config.registers(&Factor::Password))
        .then(|| crate::emails::link(&crate::urls::path("/forgot-password")));

    let message =
        config
            .notifications
            .already_registered_message(&crate::notifications::AlreadyRegistered {
                login_url: crate::emails::link(&crate::urls::path("/login")),
                reset_url: reset,
                greeting: config
                    .notifications
                    .greeting(crate::notifications::Notifiable::Address(email)),
            });

    crate::emails::send(email, message).await
}

/// Register, saying so when the address is taken, next to whatever else
/// is wrong with the form.
async fn openly<P>(users: &P, config: &KeyringConfig, input: Input) -> laravel::Result<P::User>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let actions = actions::of::<P::User>().await?;

    let validated = match validate(&actions, input.clone()).await {
        Ok(validated) => validated,
        Err(error) => {
            let email = address(config, &Input::new(), &input);

            if let Some(invalid) = error.downcast_ref::<InvalidInput>()
                && !email.is_empty()
                && taken(users, &email).await?
            {
                let mut invalid = invalid.clone();
                invalid.add(&config.email, already_taken(config));

                return Err(invalid.into());
            }

            return Err(error);
        }
    };

    let email = address(config, &validated, &input);
    let refused = || InvalidInput::new().with(&config.email, already_taken(config));

    if taken(users, &email).await? {
        return Err(refused().into());
    }

    match actions.create(validated).await {
        Ok(user) => Ok(user),
        Err(error) if laravel::db::is_unique_violation(&error) => Err(refused().into()),
        Err(error) => Err(error),
    }
}

fn already_taken(config: &KeyringConfig) -> String {
    format!("The {} has already been taken.", config.email)
}

/// The action's validation, then Keyring's own check that the password can
/// be hashed: whatever rules the action has, a password bcrypt would cut
/// short or can't take is refused here, the same for every address.
async fn validate<U: Authenticatable>(
    actions: &actions::Actions<U>,
    input: Input,
) -> laravel::Result<Input> {
    let validated = actions.validate_registration(input).await?;

    if let Some(message) = validated
        .get("password")
        .and_then(Value::as_str)
        .and_then(crate::passwords::rules::unhashable)
    {
        return Err(InvalidInput::new().with("password", message).into());
    }

    Ok(validated)
}

/// The address as the action validated it, which is how it's stored, or
/// as it was typed.
fn address(config: &KeyringConfig, validated: &Input, input: &Input) -> String {
    let typed = validated
        .get(&config.email)
        .or_else(|| input.get(&config.email))
        .and_then(Value::as_str)
        .unwrap_or_default();

    normalise_username(typed)
}

/// Whether nobody new can have the address: the action says so, or by
/// default the provider finds an account with it, or it's held for its
/// owner while an email change that replaced it can still be undone, as
/// the PHP package's `Registration::taken()`.
async fn taken<P: UserProvider>(users: &P, email: &str) -> laravel::Result<bool> {
    if email.is_empty() {
        return Ok(false);
    }

    let found = match actions::of::<P::User>().await?.taken(email).await? {
        Some(taken) => taken,
        None => users.find_by_email(email).await?.is_some(),
    };

    Ok(found || crate::email_changes::reserved::held(email, None, &super::config()).await?)
}
