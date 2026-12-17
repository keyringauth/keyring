//! Forgotten passwords and changing the password, as the PHP package's
//! `PasswordResetController` and `PasswordController`.
//!
//! A reset gives the same answer for every address, builds its link from
//! `APP_URL`, signs nobody in, and signs every session out afterwards. A
//! change asks for the current password itself, so that doesn't rest on what
//! the application's action checks: a fresh verification can be a passkey.

use laravel::auth::{Auth, Authenticatable, Authenticated, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Request, Response};
use laravel::notification::ReceivesMail;
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Value, json};

use super::{RefusalReason, config, home, page, status};
use crate::actions::Input;
use crate::config::KeyringConfig;
use crate::events;
use crate::login::{normalise_username, unix_now};
use crate::passwords::{self, Change, Reset, holds, tokens};
use crate::timebox::Timebox;
use crate::user::IntegerId;

const INVALID_TOKEN: &str = "This password reset token is invalid.";

/// `GET /forgot-password`.
pub(super) async fn create<U: Authenticatable>(
    auth: Auth<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    if auth.check().await? {
        return Ok(super::home_keeping_status(&config(), &session));
    }

    page(
        &request,
        "forgot-password",
        json!({ "status": super::status_message_of(&session) }),
    )
}

/// `POST /forgot-password`: email a reset link, if the address has an
/// account. The same answer for every address, and the link goes out after
/// it, so how long it takes doesn't say whether the address has an account.
pub(super) async fn store<P>(auth: Auth<P::User>, request: Request) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();

    if auth.check().await? {
        return Ok(home(&config).into_response());
    }

    super::forms::limit::<P::User>(&config, &request, None, "password.email").await?;

    let input: Input = request.parse()?;
    let mut errors = InvalidInput::new();
    let email = super::email_field(&input, &config.email, &mut errors);

    if !errors.is_empty() {
        return Err(errors.into());
    }

    let email = normalise_username(&email.unwrap_or_default());
    let requested_at = laravel::now().timestamp();

    laravel::task::background(
        async move { send_reset_link::<P>(&email, &config, requested_at).await },
    )?;

    status(&request, "reset-link-sent", None)
}

/// Laravel's `PasswordBroker::sendResetLink()`: nothing for an address
/// nobody has, or one sent a link within `passwords.throttle`.
async fn send_reset_link<P>(
    email: &str,
    config: &KeyringConfig,
    requested_at: laravel::time::Timestamp,
) -> laravel::Result<()>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let users = laravel::container::resolve::<P>().await?;

    let Some(user) = users.find_by_email(email).await? else {
        return Ok(());
    };
    // A reset would set a password the application keeps them from having,
    // and unlink every identity provider, which may be their only way in.
    if !passwords::allows_password(&user) {
        return Ok(());
    }
    // A reset or change stopped early may have saved since.
    crate::passwords::unsettled::settle_user(&user).await;
    let Some(address) = passwords::address_of(&user).await? else {
        return Ok(());
    };

    if tokens::recently_created_at(&address, config, requested_at).await? {
        return Ok(());
    }

    let key = laravel::config().app.key.clone().unwrap_or_default();
    let token = tokens::create_at(&address, key.as_bytes(), requested_at).await?;
    let url = crate::emails::link(&crate::urls::path(&format!(
        "/reset-password/{token}?{}",
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair(&config.email, &address)
            .finish()
    )));

    let email = crate::notifications::ResetLink {
        url,
        token,
        address,
        minutes: config.passwords.expire.as_secs() / 60,
        greeting: config
            .notifications
            .greeting(crate::notifications::Notifiable::User(&user)),
        user: std::sync::Arc::new(user.clone()),
    };

    crate::emails::send(
        &email.address,
        config.notifications.reset_link_message(&email),
    )
    .await?;

    crate::auth_events::announce(laravel::auth::events::PasswordResetLinkSent { user }).await;

    Ok(())
}

/// `GET /reset-password/{token}`: the page the emailed link opens, with
/// what it posts back.
pub(super) async fn edit<U: Authenticatable>(
    auth: Auth<U>,
    request: Request,
) -> laravel::Result<Response> {
    let config = config();

    if auth.check().await? {
        return Ok(home(&config).into_response());
    }

    let token = request.route("token").unwrap_or_default().to_owned();
    let email = request
        .uri()
        .query()
        .and_then(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .find(|(name, _)| name == config.email.as_str())
                .map(|(_, value)| value.into_owned())
        })
        .unwrap_or_default();

    page(
        &request,
        "reset-password",
        json!({ "token": token, "email": email }),
    )
}

/// `POST /reset-password`: set a new password with a link's token.
///
/// The application's action checks the password rules, and only once the
/// token has been accepted: checking them first would tell anyone whether
/// an address has an account. Every refusal is held for the timebox, so how
/// long it takes doesn't say which addresses have a link outstanding, and
/// every one is answered as a bad token.
pub(super) async fn update<P>(
    auth: Auth<P::User>,
    users: Inject<P>,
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

    super::forms::limit::<P::User>(&config, &request, None, "password.update").await?;

    let mut input: Input = request.parse()?;
    passwords::rules::normalize_input(&mut input);
    let mut errors = InvalidInput::new();
    let token = super::required_string(&input, "token", &mut errors);
    let email = super::email_field(&input, &config.email, &mut errors);
    let password = super::required_string(&input, "password", &mut errors);

    let (Some(token), Some(email), Some(password)) = (token, email, password) else {
        return Err(errors.into());
    };

    let timebox = Timebox::start(config.timebox);
    let email = normalise_username(&email);

    // In a task of its own, so a client that goes away mid-reset can't cut
    // it short: once the action has run, whoever knew the old password is
    // signed out whether or not anyone is waiting for the answer.
    let users = users.clone();
    let task_config = config.clone();
    let reset = laravel::task::spawn(crate::config::propagate(task_config, async move {
        let Some(user) = users.find_by_email(&email).await? else {
            return Ok(None);
        };

        // Refused as a bad token for a user the application keeps from
        // having a password: the reset must never run for them.
        if !passwords::allows_password(&user) {
            return Ok(None);
        }

        Ok(
            match passwords::reset(&*users, &user, &token, input, &password).await? {
                Reset::Done(saved) => Some(saved),
                Reset::Refused => None,
            },
        )
    }))
    .await
    .unwrap_or_else(|failed| Err(failed.into()));

    let saved = match reset {
        Ok(Some(saved)) => saved,
        Ok(None) => {
            timebox.wait().await;

            events::dispatch(events::LinkRefused::<P::User> {
                link: "password_reset".to_owned(),
                reason: "token".to_owned(),
                user: None,
            })
            .await?;

            return Err(InvalidInput::new()
                .with(&config.email, INVALID_TOKEN)
                .into());
        }
        Err(error) => {
            timebox.wait().await;

            return Err(error);
        }
    };

    crate::verification::password_reset(&saved).await?;

    status(&request, "password-reset", Some(crate::urls::url("/login")))
}

/// `PUT /user/password`: change the password through the application's
/// [`UpdatesUserPasswords`](crate::UpdatesUserPasswords), once Keyring has
/// checked the current one, when the user has one.
pub(super) async fn change<P>(
    user: Authenticated<P::User>,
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
    let account = crate::account::Account::of(&*user, &config)?;

    // Nothing to set for a user the application keeps from having one.
    if !passwords::allows_password(&*user) {
        return Err(laravel::abort(404));
    }

    super::sessions::limit_session_changes(
        &config,
        &account.key(),
        &*user,
        &session,
        "user-password.update",
        unix_now(),
    )
    .await?;

    let mut input: Input = request.parse()?;
    passwords::rules::normalize_input(&mut input);
    let mut errors = InvalidInput::new();
    let sign_out_others = sign_out_others(&input, &mut errors);

    // Only an account that counts on its password takes typing the current
    // one (`takes_current_password()`). A password set from a session that
    // doesn't count yet can be replaced by the owner without knowing it.
    let all = crate::changes::load(&*user, &config).await?;
    let changed_at = crate::changes::changed_at(&account).await?;
    let takes_current = passwords::has_password(&*user)
        && crate::login::keyring::takes_current_password(&all, changed_at, &config);

    let mut wrong_current = false;
    let current = match user.auth_password().filter(|_| takes_current) {
        Some(hash) => match input.get("current_password") {
            None | Some(Value::Null) => {
                errors.add(
                    "current_password",
                    "The current password field is required.",
                );
                None
            }
            Some(Value::String(current)) if current.is_empty() => {
                errors.add(
                    "current_password",
                    "The current password field is required.",
                );
                None
            }
            Some(Value::String(current)) => {
                let checked = passwords::rules::for_verifying(current, Some(hash.as_str()));

                wrong_current = !laravel::hash::check(checked, hash.as_str()).await;
                Some(current.clone())
            }
            Some(_) => {
                errors.add(
                    "current_password",
                    "The current password field must be a string.",
                );
                None
            }
        },
        None => None,
    };

    if !errors.is_empty() {
        return Err(errors.into());
    }
    // A wrong one is a wrong proof, as a wrong password to add a sign-in
    // method is, so its JSON says why.
    if wrong_current {
        return Err(crate::changes::invalid_because(
            RefusalReason::InvalidProof,
            "current_password",
            passwords::WRONG_CURRENT,
        ));
    }

    // Asked before the change, which lifts the hold.
    let held = holds::holds(&*user, &account).await?;
    let new = input
        .get("password")
        .and_then(Value::as_str)
        .map(str::to_owned);

    // In a task of its own, as a reset is, so a client that goes away
    // mid-change can't cut short what follows the action.
    let (changed, request) = {
        let (auth, users, session, user, task_config) = (
            auth.clone(),
            users.clone(),
            session.clone(),
            (*user).clone(),
            config.clone(),
        );

        laravel::task::spawn(crate::config::propagate(task_config, async move {
            let changed = passwords::change(
                &auth,
                &*users,
                &user,
                &session,
                &request,
                input,
                Change {
                    current: current.as_deref(),
                    new: new.as_deref(),
                    sign_out_others,
                },
            )
            .await;

            (changed, request)
        }))
        .await?
    };
    changed?;

    // Held, they carry on to where they were going when it stopped them. A
    // change they chose leaves them where they are, and drops whatever an
    // earlier hold saved.
    let carry_on = super::detours::pull(
        &session,
        &request,
        &*user,
        &config,
        super::detours::PASSWORD_CHANGE,
    )
    .await?;

    status(
        &request,
        "password-updated",
        if held { carry_on } else { None },
    )
}

/// `DELETE /user/password`: remove the password, once Keyring has checked
/// it, as the PHP package's `PasswordController::destroy()`. A `404` for a
/// user who has none.
pub(super) async fn destroy<P>(
    user: Authenticated<P::User>,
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
    let account = crate::account::Account::of(&*user, &config)?;
    let Some(hash) = user
        .auth_password()
        .filter(|_| passwords::has_password(&*user))
    else {
        return Err(laravel::abort(404));
    };

    super::sessions::limit_session_changes(
        &config,
        &account.key(),
        &*user,
        &session,
        "user-password.destroy",
        unix_now(),
    )
    .await?;

    let input: Input = request.parse()?;
    let mut errors = InvalidInput::new();
    let sign_out_others = sign_out_others(&input, &mut errors);

    let all = crate::changes::load(&*user, &config).await?;
    let changed_at = crate::changes::changed_at(&account).await?;
    let takes_current = crate::login::keyring::takes_current_password(&all, changed_at, &config);
    let current = if takes_current {
        super::required_string(&input, "current_password", &mut errors)
    } else {
        None
    };

    if !errors.is_empty() {
        return Err(errors.into());
    }

    if let Some(current) = current {
        let checked = passwords::rules::for_verifying(&current, Some(hash.as_str()));

        // As a wrong one to change it is.
        if !laravel::hash::check(checked, hash.as_str()).await {
            return Err(crate::changes::invalid_because(
                RefusalReason::InvalidProof,
                "current_password",
                passwords::WRONG_CURRENT,
            ));
        }
    }

    let proved = crate::changes::skips::proves(
        &*user, &session, &request, &input, "remove", "password", None, &config,
    )
    .await?;

    match passwords::remove(
        &auth,
        &*users,
        &user,
        &session,
        &request,
        sign_out_others,
        proved,
    )
    .await
    {
        Ok(()) => status(&request, "password-removed", None),
        Err(crate::changes::Refused::Frozen(freeze, provable)) => {
            let skip = if provable {
                crate::changes::skips::factors(&session, &all, &config).await?
            } else {
                Vec::new()
            };
            super::authenticators::frozen(&request, "password", &freeze, &skip)
        }
        Err(
            crate::changes::Refused::Error(error) | crate::changes::Refused::AfterSaved(_, error),
        ) => Err(error),
    }
}

/// `sign_out_others`, `true` unless it says otherwise: Laravel's `boolean`
/// rule, with its message when it isn't one.
fn sign_out_others(input: &Input, errors: &mut InvalidInput) -> bool {
    match input.get("sign_out_others") {
        None => true,
        Some(value) => boolean(value).unwrap_or_else(|| {
            errors.add(
                "sign_out_others",
                "The sign out others field must be true or false.",
            );
            true
        }),
    }
}

/// A value Laravel's `boolean` rule takes, as what it means.
fn boolean(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(value) => Some(*value),
        Value::Number(number) => match number.as_i64() {
            Some(1) => Some(true),
            Some(0) => Some(false),
            _ => None,
        },
        Value::String(text) => match text.as_str() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}
