//! What always happens around a new password, whatever the application's
//! action does to validate and save it, as the PHP package's
//! `PasswordChanges`: whoever knew the old one shouldn't keep what they did
//! with it. Outstanding reset links stop working, an email change waiting
//! for confirmation is cancelled, a hold waiting for a new password is
//! lifted, devices stop being trusted, the account's sign-in limits start
//! over, and other sessions are signed out.
//!
//! And the holds themselves, [`require_password_change`] and the rest, as
//! the PHP package's `Keyring::requirePasswordChange()`.

pub(crate) mod holds;
pub(crate) mod rules;
pub(crate) mod tokens;
pub(crate) mod unsettled;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::hash::PasswordHash;
use laravel::http::Request;
use laravel::notification::ReceivesMail;
use laravel::session::Session;
use laravel::validation::InvalidInput;

use crate::account::Account;
use crate::actions::{self, Input};
use crate::config::KeyringConfig;
use crate::devices;
use crate::events;
use crate::login::{SignInRecord, unix_now};
use crate::sessions::{self, EndReason};
use crate::user::IntegerId;

const UNCHANGED: &str = "That is your current password. Choose another.";
const HELD: &str = "You can't go back to that password. Choose another.";
pub(crate) const WRONG_CURRENT: &str = "The password is incorrect.";

/// Hold the user until they choose a new password, as the PHP package's
/// `Keyring::requirePasswordChange()`, for evidence that someone else knows
/// it. Returns whether they're held: a user without a password isn't, as a
/// hold would only lock them out. Their sessions find out within a minute,
/// and are then kept to changing it (see the README).
/// [`PasswordChangeRequired`](events::PasswordChangeRequired) is dispatched
/// when the hold is new.
pub async fn require_password_change<U>(user: &U, reason: Option<&str>) -> laravel::Result<bool>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let account = Account::of(user, &config())?;

    holds::place(user, &account, reason, None).await
}

/// Whether the user is held until they choose a new password, as the PHP
/// package's `Keyring::requiresPasswordChange()`.
pub async fn requires_password_change<U>(user: &U) -> laravel::Result<bool>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    holds::holds(user, &Account::of(user, &config())?).await
}

/// Why the user is held, if a reason was given, as the PHP package's
/// `PasswordHolds::reason()`.
pub async fn password_change_reason<U>(user: &U) -> laravel::Result<Option<String>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    holds::reason(&Account::of(user, &config())?).await
}

/// Let the user go without a new password, as the PHP package's
/// `Keyring::cancelPasswordChange()`: the evidence was wrong.
pub async fn cancel_password_change<U>(user: &U) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    holds::cancel(&Account::of(user, &config())?).await
}

fn config() -> KeyringConfig {
    crate::config::current()
}

/// The application's say on which users may have a password, from
/// [`allow_passwords_when()`](crate::KeyringServiceProvider::allow_passwords_when).
pub(crate) struct PasswordsWhen<U>(pub(crate) std::sync::Arc<dyn Fn(&U) -> bool + Send + Sync>);

/// Whether the user may have a password, as the PHP package's
/// `Keyring::allowsPassword()`: the password factor is on
/// (`factors.password`), and the application's
/// [`allow_passwords_when()`](crate::KeyringServiceProvider::allow_passwords_when),
/// if it gave one, says yes. For a user it says no to, a password still in
/// the users table counts nowhere: it signs nobody in, can't be changed,
/// removed or reset, and nothing holds them until they change it.
pub fn allows_password<U: Authenticatable>(user: &U) -> bool {
    let config = laravel::config();

    config
        .get::<KeyringConfig>()
        .is_some_and(|keyring| keyring.factors.password)
        && config
            .get::<PasswordsWhen<U>>()
            .is_none_or(|allowed| (allowed.0)(user))
}

/// Whether the user has a password, as Keyring counts one everywhere: one
/// they're [allowed](allows_password), whose hash isn't empty. An empty hash
/// is no password, as the PHP package reads one.
pub fn has_password<U: Authenticatable>(user: &U) -> bool {
    allows_password(user)
        && user
            .auth_password()
            .is_some_and(|hash| !hash.as_str().is_empty())
}

/// The address the user's reset links were sent to, as Laravel's
/// `getEmailForPasswordReset()`: the one they verify, when the user type
/// does, and otherwise the one their email goes to.
pub(crate) async fn address_of<U>(user: &U) -> laravel::Result<Option<String>>
where
    U: Authenticatable + ReceivesMail,
{
    let actions = actions::of::<U>().await?;

    // As the account stores it, as Laravel's broker keys a link by it.
    Ok(match actions.emails() {
        Some(emails) => Some(emails.address(user)),
        None => user
            .mail_address()
            .map(|address| address.email().to_owned()),
    })
}

fn hash_of<U: Authenticatable>(user: &U) -> String {
    user.auth_password()
        .map(PasswordHash::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// Whether the password is the one the hash was made from. A missing hash,
/// or one the hasher won't check, matches nothing.
async fn matches(password: Option<&str>, hash: Option<&str>) -> bool {
    match (password, hash) {
        (Some(password), Some(hash)) if !hash.is_empty() => {
            laravel::hash::check(rules::for_verifying(password, Some(hash)), hash).await
        }
        _ => false,
    }
}

fn invalid(field: &str, message: &str) -> laravel::Error {
    InvalidInput::new().with(field, message).into()
}

/// A new password bcrypt can't take, refused before the action runs, with
/// every rule of [`PasswordRules`](rules::PasswordRules) it breaks, as the
/// PHP package's action would answer it, rather than bcrypt's message
/// alone: the PHP package has no such check ahead of the action, and the
/// action's rules refuse it there with the rest.
async fn unhashable<U>(user: &U, input: &Input) -> laravel::Result<laravel::Error>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    let mut errors = InvalidInput::new();
    rules::PasswordRules::for_user(user)
        .await?
        .validate(input, &mut errors)
        .await;

    Ok(errors.into())
}

fn unauthenticated() -> laravel::Error {
    laravel::abort(401)
}

/// The action returned without a new password, which nothing after it
/// would be true of: the PHP package's `LogicException`.
fn not_saved() -> laravel::Error {
    laravel::Error::msg(
        "The password action returned without saving a new password. Fail with InvalidInput to refuse it.",
    )
}

/// Keep the first failure of several steps that each run whatever the one
/// before did, as the PHP package's `eachThenThrow()`.
#[derive(Default)]
struct Failures(Option<laravel::Error>);

impl Failures {
    fn note(&mut self, result: laravel::Result<impl Sized>) {
        if let Err(error) = result {
            match self.0 {
                None => self.0 = Some(error),
                Some(_) => laravel::report(error),
            }
        }
    }

    fn into_result(self) -> laravel::Result<()> {
        self.0.map_or(Ok(()), Err)
    }
}

/// What a password change was asked with.
pub(crate) struct Change<'a> {
    /// The current password the user proved, when they have one: the
    /// caller has checked it against the user's hash.
    pub current: Option<&'a str>,
    /// The password they chose, so one a hold was placed over is refused.
    pub new: Option<&'a str>,
    /// Whether every other session is signed out.
    pub sign_out_others: bool,
}

/// The signed-in user chose a new password, which the application's
/// [`UpdatesUserPasswords`](crate::UpdatesUserPasswords) saves, as the PHP
/// package's `PasswordChanges::change()`.
///
/// The current password again, one bcrypt can't take, and one a hold was
/// placed over are refused before the action runs. The save goes ahead
/// under the lock on the user's sessions, done a little before it lapses
/// ([`sessions::before_lock_lapses`]), only while this session's record
/// is still active and over the password the user was loaded with, the one
/// `current` was checked against: a reset or another change that finished
/// since stored a different one, and this is refused.
///
/// Once the password has changed, its reset links are forgotten, an email
/// change waiting for confirmation is cancelled, a hold is lifted, the user's devices stop being trusted, the account's sign-in
/// limits start over, every other session ends (`password_changed`), and
/// this one is signed in again under the new password and moves to a new ID
/// and record. The other sessions end whatever `sign_out_others` says:
/// Laravel for Rust's guard signs out every session made before the password
/// changed, so their records end with them, and only the rest of signing
/// out everywhere (a new remember token) waits for `sign_out_others`. Each
/// is tried even when one before it fails, and the first failure is
/// returned once the session has moved on, as it is when the action fails
/// after its write landed. [`PasswordChanged`](events::PasswordChanged) is
/// only dispatched when they all worked.
///
/// An action stopped at its deadline may still save the password after
/// Keyring has looked ([`sessions::OutOfTime`]). The change fails, and the
/// reset links, an email change, the devices' trust and the other
/// sessions go as they would after a change, while the hold, the sign-in
/// limits and this session stay as they were: once the password lands,
/// the guard signs this session out too.
pub(crate) async fn change<P>(
    auth: &laravel::auth::Auth<P::User>,
    users: &P,
    user: &P::User,
    session: &Session,
    request: &Request,
    input: Input,
    change: Change<'_>,
) -> laravel::Result<()>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let account = Account::of(user, &config)?;
    let actions = actions::of::<P::User>().await?;
    let checked = hash_of(user);
    let held = holds::held_password(&account).await?;

    if change.new.and_then(rules::unhashable).is_some() {
        return Err(unhashable(user, &input).await?);
    }

    // The current password again, refused before the action saves it: a new
    // hash of it would sign out every session for nothing.
    let unchanged = !checked.is_empty()
        && match (change.new, change.current) {
            (Some(new), Some(current)) if rules::normalize(new) == rules::normalize(current) => {
                true
            }
            (Some(_), _) => matches(change.new, Some(&checked)).await,
            _ => false,
        };

    if unchanged {
        return Err(invalid("password", UNCHANGED));
    }

    if matches(change.new, held.as_deref()).await {
        return Err(invalid("password", HELD));
    }

    let idle = sessions::Idle::of(&config);

    let written = sessions::holding(&account, || async {
        let taken = tokio::time::Instant::now();
        let Some(stored) = users.find(&user.auth_id()).await? else {
            return Err(unauthenticated());
        };

        // A session that has ended since this request began, as a reset
        // signs every session out, changes nothing.
        if let Some(id) = session.get::<String>(sessions::KEY) {
            let now = unix_now();
            let active = sessions::find(&id).await?.is_some_and(|record| {
                record.revoked_at.is_none()
                    && record.replaced_by.is_none()
                    && record.expires_at > now
                    && !record.idled_out(now, idle)
                    && record.belongs_to(&account)
            });

            if !active {
                return Err(unauthenticated());
            }
        }

        if hash_of(&stored) != checked {
            return Err(crate::changes::invalid_because(
                crate::http::RefusalReason::InvalidProof,
                "current_password",
                WRONG_CURRENT,
            ));
        }

        // One that the account counted on is gone then. What was new beside
        // it mustn't become what the account began with.
        let is_lost = if change.current.is_none() && !checked.is_empty() {
            let all = crate::changes::load(&stored, &config).await?;
            let changed = crate::changes::changed_at(&account).await?;
            crate::login::keyring::takes_current_password(&all, changed, &config)
        } else {
            false
        };

        // A flow that may change the password and nothing else, done before
        // the lock lapses.
        let wrote = sessions::before_lock_lapses(
            taken,
            crate::protection::changing(Some(&["password"]), actions.update(&stored, input)),
        )
        .await;
        // Stopped early, it may still save: the next time Keyring loads the
        // user, it looks again ([`unsettled`]).
        if wrote
            .as_ref()
            .is_err_and(|error| error.is::<sessions::OutOfTime>())
            && let Err(also) =
                unsettled::mark(&account, &checked, unsettled::Via::Change, None).await
        {
            laravel::report(also);
        }

        // Under the same lock as the password, so the two go together: a
        // password set from a session without typing the old one isn't
        // established until it's had a while, as the PHP package's
        // `datePassword()` notes. Dated whenever one was saved, by an action
        // that failed after its write too, and one stopped early may still.
        if change.current.is_none() {
            let saved = match &wrote {
                Err(error) if error.is::<sessions::OutOfTime>() => true,
                _ => match users.find(&user.auth_id()).await {
                    Ok(saved) => saved.is_some_and(|saved| hash_of(&saved) != checked),
                    Err(_) => wrote.is_ok(),
                },
            };

            if saved && let Err(also) = crate::changes::date_password(&account, true, is_lost).await
            {
                if wrote.is_ok() {
                    return Err(also);
                }
                // The action's failure is the one returned.
                laravel::report(also);
            }
        }
        wrote?;

        // One that went through settles a reset or change stopped before it
        // ([`unsettled::settled_by`]).
        if unsettled::marked(&account).await.unwrap_or(false)
            && let Ok(Some(saved)) = users.find(&user.auth_id()).await
            && hash_of(&saved) != checked
            && let Err(also) =
                unsettled::settled_by(&account, &hash_of(&saved), unsettled::Via::Change).await
        {
            laravel::report(also);
        }

        Ok(())
    })
    .await;

    let stored = users.find(&user.auth_id()).await;

    if let Err(error) = written {
        let after = After {
            account: &account,
            before: &checked,
            session,
            request,
            sign_out_others: change.sign_out_others,
            reason: EndReason::PasswordChanged,
        };
        let mut failures = Failures::default();

        // An action that saved and then failed, as something run after its
        // write can: whoever knew the old password doesn't keep what they
        // did with it, and this session carries on under the new one.
        if let Ok(Some(stored)) = &stored
            && hash_of(stored) != checked
            && !matches(change.current, Some(&hash_of(stored))).await
        {
            changed_over(auth, users, stored, &after, &mut failures).await;
        } else if error.is::<sessions::OutOfTime>() {
            // One stopped at its deadline may still save it after this
            // looked: what whoever knew the old password started with it
            // ends now. The hold, the sign-in limits and this session's
            // sign-in stay as they are: only a password known to have
            // changed moves them on.
            take_from_old_password(
                users,
                user,
                &account,
                session.get::<String>(sessions::KEY),
                change.sign_out_others,
                EndReason::PasswordChanged,
                &mut failures,
            )
            .await;
        }

        if let Err(also) = failures.into_result() {
            laravel::report(also);
        }
        if error.is::<sessions::OutOfTime>() {
            outcome_unknown(user, unsettled::Via::Change).await;
        }

        return Err(error);
    }

    let saved = stored?.ok_or_else(unauthenticated)?;
    let after_hash = hash_of(&saved);

    if after_hash == checked {
        return Err(not_saved());
    }

    let mut failures = Failures::default();

    // Caught above, unless the action saved something other than the
    // password it was sent: the password the session holds is gone either
    // way, so it carries on under the new hash before it's refused.
    if !checked.is_empty() && matches(change.current, Some(&after_hash)).await {
        failures.note(carry_on_as(auth, users, &saved, &account, session).await);
        failures.into_result()?;

        return Err(invalid("password", UNCHANGED));
    }

    let after = After {
        account: &account,
        before: &checked,
        session,
        request,
        sign_out_others: change.sign_out_others,
        reason: EndReason::PasswordChanged,
    };
    changed_over(auth, users, &saved, &after, &mut failures).await;

    failures.into_result()?;

    events::dispatch(events::PasswordChanged { user: saved }).await
}

/// What a change's follow-ups need.
struct After<'a> {
    account: &'a Account,
    /// The hash the password had until it changed.
    before: &'a str,
    session: &'a Session,
    request: &'a Request,
    sign_out_others: bool,
    /// Why the other sessions end: `password_changed`, or
    /// `password_removed`, which leaves the account's sign-in limits be.
    reason: EndReason,
}

/// What follows a new password from a change, or none from a removal, each
/// step tried whatever happened to the one before, the failures kept in
/// `failures`.
async fn changed_over<P>(
    auth: &laravel::auth::Auth<P::User>,
    users: &P,
    saved: &P::User,
    after: &After<'_>,
    failures: &mut Failures,
) where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let (account, session, request) = (after.account, after.session, after.request);

    let current = session.get::<String>(sessions::KEY);
    take_from_old_password(
        users,
        saved,
        account,
        current,
        after.sign_out_others,
        after.reason,
        failures,
    )
    .await;
    failures.note(holds::lift(account, Some(after.before)).await);
    if after.reason == EndReason::PasswordChanged {
        failures.note(crate::login::clear_account(saved).await);
    }

    match carry_on_as(auth, users, saved, account, session).await {
        Ok(contested) => match request.encrypter() {
            Ok(encrypter) => {
                failures.note(crate::http::contested(saved, contested, encrypter).await);
            }
            Err(error) => failures.note(Err::<(), _>(error)),
        },
        Err(error) => failures.note(Err::<(), _>(error)),
    }

    if let (Some(record), Some(new)) = (
        request.extension::<SignInRecord>(),
        session.get::<String>(sessions::KEY),
    ) {
        record.note(&new);
    }
}

/// Move the record before logging in under the new password. A request
/// that lost the move to a copy must not get a fresh remember cookie.
async fn carry_on_as<P: UserProvider>(
    auth: &laravel::auth::Auth<P::User>,
    users: &P,
    saved: &P::User,
    account: &Account,
    session: &Session,
) -> laravel::Result<Option<sessions::Record>> {
    let before = session.get::<String>(sessions::KEY);
    let contested = sessions::rotate(account, session, unix_now()).await?;
    if before.is_some() && session.get::<String>(sessions::KEY) == before {
        return Ok(contested);
    }

    let fresh = crate::auth_events::remembered_here(users, saved, account).await;
    let login = auth
        .login(fresh.as_ref().unwrap_or(saved))
        .remember(fresh.is_some());
    crate::auth_events::in_own_login(login).await?;

    Ok(contested)
}

/// Whoever knew the old password doesn't keep what they started with it:
/// the reset links it could have asked for, an email change waiting for
/// confirmation, the devices it trusted, and the other sessions it signed
/// in. Each step is tried whatever happened to the one before.
async fn take_from_old_password<P>(
    users: &P,
    user: &P::User,
    account: &Account,
    current: Option<String>,
    sign_out_others: bool,
    reason: EndReason,
    failures: &mut Failures,
) where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    failures.note(crate::email_changes::cancel_holding(account, &config()).await);
    failures.note(devices::distrust(account, None).await);

    let now = unix_now();

    if sign_out_others {
        failures.note(
            crate::http::sign_out_everywhere(users, user, account, current.as_deref(), reason, now)
                .await,
        );
    } else {
        // Laravel for Rust's guard signs them out anyway once the password
        // has changed, so their records end now, and each is said to have,
        // rather than on its next request.
        match sessions::revoke_others(account, current.as_deref(), reason, now).await {
            Ok(ended) => {
                for _ in 0..ended {
                    failures.note(
                        events::dispatch(events::SessionEnded {
                            user: user.clone(),
                            reason: reason.as_str().to_owned(),
                        })
                        .await,
                    );
                }
            }
            Err(error) => failures.note(Err::<(), _>(error)),
        }
    }
}

/// How a removal of the password went, under the lock.
enum Removal {
    Removed,
    Frozen(crate::changes::Freeze, bool),
    LastFactor,
}

/// The signed-in user removed their password, as the PHP package's
/// `PasswordChanges::remove()`.
pub(crate) async fn remove<P>(
    auth: &laravel::auth::Auth<P::User>,
    users: &P,
    user: &P::User,
    session: &Session,
    request: &Request,
    sign_out_others: bool,
    proved: bool,
) -> Result<(), crate::changes::Refused>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let account = Account::of(user, &config)?;
    let checked = hash_of(user);
    let idle = sessions::Idle::of(&config);

    let removal = crate::changes::holding(&account, || async {
        let taken = tokio::time::Instant::now();
        let Some(stored) = users.find(&user.auth_id()).await? else {
            return Err(unauthenticated());
        };

        // A session signed out since this request began removes nothing.
        if let Some(id) = session.get::<String>(sessions::KEY) {
            let now = unix_now();
            let active = sessions::find(&id).await?.is_some_and(|record| {
                record.revoked_at.is_none()
                    && record.replaced_by.is_none()
                    && record.expires_at > now
                    && !record.idled_out(now, idle)
                    && record.belongs_to(&account)
            });

            if !active {
                return Err(unauthenticated());
            }
        }

        // Changed meanwhile: the one typed is no longer it.
        if hash_of(&stored) != checked || !has_password(&stored) {
            return Err(crate::changes::invalid_because(
                crate::http::RefusalReason::InvalidProof,
                "current_password",
                WRONG_CURRENT,
            ));
        }

        let all = crate::changes::load(&stored, &config).await?;
        let changed = crate::changes::changed_at(&account).await?;
        let password = all
            .iter()
            .find(|authenticator| authenticator.factor == crate::login::Factor::Password)
            .cloned();
        let left: Vec<_> = all
            .iter()
            .filter(|authenticator| authenticator.factor != crate::login::Factor::Password)
            .cloned()
            .collect();

        let destructive = match password {
            Some(ref password) => match crate::changes::ensure_may_lose(
                &account,
                &all,
                changed,
                &[password],
                false,
                proved,
                || crate::login::keyring::would_rest_on_new(&all, &left, changed, false, &config),
                &config,
            )
            .await?
            {
                Ok(destructive) => destructive,
                Err((freeze, provable)) => return Ok(Removal::Frozen(freeze, provable)),
            },
            None => false,
        };

        // As the PHP package asks it, about a sign in Keyring knows nothing
        // of: no device and no risk.
        let policy = crate::policy::ask(
            &stored,
            &crate::policy::Attempt::unknown(crate::events::Purpose::Login),
        );

        if !crate::login::keyring::can_sign_in(&left, &config)
            || (!policy.if_enrolled && !crate::login::keyring::can_meet(&left, &policy, &config))
        {
            return Ok(Removal::LastFactor);
        }

        sessions::before_lock_lapses(taken, save_none(users, &stored)).await?;
        crate::changes::date_password(&account, false, false).await?;

        if destructive {
            crate::changes::record_change(&account).await?;
        }

        Ok(Removal::Removed)
    })
    .await?;

    match removal {
        Removal::Removed => {}
        Removal::Frozen(freeze, provable) => {
            refuse_removal(user, "frozen").await?;

            return Err(crate::changes::Refused::Frozen(freeze, provable));
        }
        Removal::LastFactor => {
            refuse_removal(user, "last_factor").await?;

            return Err(crate::changes::invalid("password", crate::changes::LAST_FACTOR).into());
        }
    }

    let saved = users
        .find(&user.auth_id())
        .await?
        .ok_or_else(unauthenticated)?;
    let mut failures = Failures::default();
    let after = After {
        account: &account,
        before: &checked,
        session,
        request,
        sign_out_others,
        reason: EndReason::PasswordRemoved,
    };
    changed_over(auth, users, &saved, &after, &mut failures).await;

    failures.into_result()?;

    events::dispatch(events::PasswordRemoved { user: saved }).await?;

    Ok(())
}

async fn refuse_removal<U: Authenticatable>(user: &U, reason: &str) -> laravel::Result<()> {
    events::dispatch(events::PasswordRemovalRefused {
        user: user.clone(),
        reason: reason.to_owned(),
    })
    .await
}

/// Save the user without a password: an empty hash, through the provider,
/// as a flow that may change the password and nothing else.
async fn save_none<P: UserProvider>(users: &P, user: &P::User) -> laravel::Result<()> {
    crate::protection::changing(
        Some(&["password"]),
        users.update_password(user, &PasswordHash::from(String::new())),
    )
    .await
}

/// Take the user's password away, whatever their policy, the freeze and
/// what else they can sign in with say, as the PHP package's
/// `PasswordChanges::forceRemove()`: for your own code once it has decided,
/// such as an admin tool, never for a user's say-so (`DELETE /user/password`
/// is for that). Returns `false`, doing nothing, for a user with no
/// password.
///
/// The hash is saved empty through your user provider's `update_password()`,
/// under the lock on the user. The date a first password was set is
/// forgotten, and losing an established one starts the freeze over. Then
/// reset links are forgotten, an email change waiting for confirmation is
/// cancelled, a hold is lifted, the user's devices stop being trusted, and
/// every one of their sessions ends (`password_removed`), each tried
/// whatever happened to the one before, before
/// [`PasswordRemoved`](events::PasswordRemoved) is dispatched, which writes
/// the security log and emails the user.
///
/// Every session ends, not only those the password signed in: Keyring
/// doesn't record which proofs a session signed in with, and whoever knew a
/// password the application no longer trusts shouldn't keep what it got
/// them. To keep it from being set again, refuse it with
/// [`allow_passwords_when()`](crate::KeyringServiceProvider::allow_passwords_when).
///
/// # Errors
///
/// Fails when the user can't be saved, the database can't be read or
/// written, a listener fails, or Keyring's service provider wasn't added
/// for the user type.
pub async fn force_remove_password<U>(user: &U) -> laravel::Result<bool>
where
    U: Authenticatable,
{
    let remove = laravel::config()
        .get::<ForceRemove<U>>()
        .map(|support| std::sync::Arc::clone(&support.remove))
        .ok_or_else(|| {
            laravel::Error::msg(
                "force_remove_password() needs KeyringServiceProvider added for this user type",
            )
        })?;

    remove(user.clone()).await
}

type Boxed<T> = std::pin::Pin<Box<dyn std::future::Future<Output = laravel::Result<T>> + Send>>;

/// [`force_remove_password`] for the users one provider finds, set as the
/// provider is added, so the function needs only the user. With it, how that
/// provider finds the user again ([`stored`]).
pub(crate) struct ForceRemove<U> {
    remove: std::sync::Arc<dyn Fn(U) -> Boxed<bool> + Send + Sync>,
    find: std::sync::Arc<dyn Fn(U) -> Boxed<Option<U>> + Send + Sync>,
}

/// The user as they're stored now, for a function that's given only the
/// user: the one it's given may be from before another password was saved.
/// That one, where it's gone, or Keyring's provider wasn't added for it.
pub(crate) async fn stored<U: Authenticatable>(user: &U) -> laravel::Result<U> {
    let find = laravel::config()
        .get::<ForceRemove<U>>()
        .map(|support| std::sync::Arc::clone(&support.find));

    Ok(match find {
        Some(find) => find(user.clone()).await?,
        None => None,
    }
    .unwrap_or_else(|| user.clone()))
}

impl<U> ForceRemove<U> {
    pub(crate) fn of<P>() -> Self
    where
        P: UserProvider<User = U>,
        U: Authenticatable + ReceivesMail,
        U::Id: IntegerId,
    {
        Self {
            remove: std::sync::Arc::new(|user: U| {
                Box::pin(async move {
                    let users = laravel::container::resolve::<P>().await?;

                    force_remove::<P>(&*users, &user).await
                })
            }),
            find: std::sync::Arc::new(|user: U| {
                Box::pin(async move {
                    let users = laravel::container::resolve::<P>().await?;

                    users.find(&user.auth_id()).await
                })
            }),
        }
    }
}

async fn force_remove<P>(users: &P, user: &P::User) -> laravel::Result<bool>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let account = Account::of(user, &config)?;

    let removed = crate::changes::holding(&account, || async {
        let Some(stored) = users.find(&user.auth_id()).await? else {
            return Ok(None);
        };
        let before = hash_of(&stored);

        if before.is_empty() {
            return Ok(None);
        }

        // A password the account didn't count on (`allow_passwords_when()`
        // says no, or not counted on) starts no freeze: nothing it stood for
        // is gone.
        let all = crate::changes::load(&stored, &config).await?;
        let changed = crate::changes::changed_at(&account).await?;
        let counts = allows_password(&stored)
            && all
                .iter()
                .find(|a| a.factor == crate::login::Factor::Password)
                .is_some_and(|password| {
                    crate::login::keyring::counts_on(password, &all, changed, &config)
                });
        save_none(users, &stored).await?;
        crate::changes::date_password(&account, false, false).await?;

        if counts {
            crate::changes::record_change(&account).await?;
        }

        Ok(Some((stored, before)))
    })
    .await?;

    let Some((stored, before)) = removed else {
        return Ok(false);
    };
    let saved = users.find(&user.auth_id()).await?.unwrap_or(stored);
    let mut failures = Failures::default();

    // Every session, this browser's among them (there's none to keep).
    take_from_old_password(
        users,
        &saved,
        &account,
        None,
        true,
        EndReason::PasswordRemoved,
        &mut failures,
    )
    .await;
    failures.note(holds::lift(&account, Some(&before)).await);

    failures.into_result()?;

    events::dispatch(events::PasswordRemoved { user: saved }).await?;

    Ok(true)
}

/// Set a user's password without proving the previous one (as PHP's
/// `PasswordChanges::change($user, $save, null)` for support tooling):
/// validates that the password is non-empty, not unchanged, and not held,
/// hashes and saves it under the user's lock, dates `password_set_at = now`
/// (and sets `changed_at = now` when replacing a counted password), cancels
/// pending email changes, lifts holds, distrusts devices, clears account
/// throttle, signs out every session, and dispatches `PasswordChanged`.
pub async fn force_set_password<P>(users: &P, user: &P::User, new: &str) -> laravel::Result<()>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let account = Account::of(user, &config)?;
    let normalized = rules::normalize(new);
    if normalized.is_empty() {
        return Err(invalid("password", "The password field is required."));
    }
    let held = holds::held_password(&account).await?;
    if matches(Some(&normalized), held.as_deref()).await {
        return Err(invalid("password", HELD));
    }

    let hashed = laravel::hash::make(&normalized).await?;

    let before = crate::changes::holding(&account, || async {
        let Some(stored) = users.find(&user.auth_id()).await? else {
            return Err(unauthenticated());
        };
        let before = hash_of(&stored);
        if !before.is_empty() && matches(Some(&normalized), Some(&before)).await {
            return Err(invalid("password", UNCHANGED));
        }

        let is_lost = if !before.is_empty() {
            let all = crate::changes::load(&stored, &config).await?;
            let changed = crate::changes::changed_at(&account).await?;
            crate::login::keyring::takes_current_password(&all, changed, &config)
        } else {
            false
        };

        // Both or neither: without its date, the password would count at once.
        laravel::db::transaction(async |_| {
            crate::protection::changing(
                Some(&["password"]),
                users.update_password(&stored, &hashed),
            )
            .await?;

            crate::changes::date_password(&account, true, is_lost).await
        })
        .await?;

        Ok(before)
    })
    .await?;

    let saved = users
        .find(&user.auth_id())
        .await?
        .ok_or_else(unauthenticated)?;
    let mut failures = Failures::default();
    take_from_old_password(
        users,
        &saved,
        &account,
        None,
        true,
        EndReason::PasswordChanged,
        &mut failures,
    )
    .await;
    failures.note(holds::lift(&account, Some(&before)).await);
    failures.note(crate::login::clear_account(&saved).await);
    failures.into_result()?;

    events::dispatch(events::PasswordChanged { user: saved }).await
}

#[cfg(feature = "testing")]
#[doc(hidden)]
pub async fn set_password_without_current<P>(
    users: &P,
    user: &P::User,
    new: &str,
) -> laravel::Result<()>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    force_set_password(users, user, new).await
}

/// Whether a reset was made, or its link refused.
pub(crate) enum Reset<U> {
    Done(U),
    /// The token isn't the address's, or has run out.
    Refused,
}

/// The user proved they own the address with a reset link, and the
/// application's [`ResetsUserPasswords`](crate::ResetsUserPasswords) set
/// the new password, as the PHP package's `PasswordChanges::reset()`.
///
/// The token is checked, the action run and the token used up under the
/// lock on the user's sessions, so of two resets sent with one link only
/// one goes through. The action has to be done a little before the lock
/// lapses ([`sessions::before_lock_lapses`]). One stopped there may still
/// save the password after Keyring has looked ([`sessions::OutOfTime`]),
/// so the reset fails with its link used up and everyone signed out as
/// after a reset that saved, the hold left as it was. A password bcrypt can't take is refused once the
/// token is accepted. Then every session is signed out, the accounts at
/// identity providers linked to it are unlinked (`sso` authenticators,
/// which stand in for the password), and the account's sign-in limits are
/// cleared, so a lock can't keep the owner out for good. A second factor
/// stays: a reset only proves the address.
///
/// `new` is the password they sent. When it's the one the account already
/// had, or the one a hold was placed over, the reset goes through like any
/// other, so the form doesn't tell a link's holder that a guess was right,
/// but the hold stays, or is put back in force.
pub(crate) async fn reset<P>(
    users: &P,
    user: &P::User,
    token: &str,
    input: Input,
    new: &str,
) -> laravel::Result<Reset<P::User>>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let account = Account::of(user, &config)?;
    let actions = actions::of::<P::User>().await?;
    let Some(address) = address_of(user).await? else {
        return Ok(Reset::Refused);
    };

    // One stopped early before this may have landed since.
    unsettled::settle(users, user, &account).await?;

    let written = sessions::holding(&account, || async {
        let taken = tokio::time::Instant::now();
        if !tokens::exists(&address, token, &config).await? {
            return Ok(None);
        }

        if rules::unhashable(new).is_some() {
            return Err(unhashable(user, &input).await?);
        }

        let Some(stored) = users.find(&user.auth_id()).await? else {
            return Ok(None);
        };
        ensure_long_enough_alone(&stored, new, &config).await?;
        let before = hash_of(&stored);
        let held = holds::held_password(&account).await?;

        let wrote = sessions::before_lock_lapses(
            taken,
            crate::protection::changing(Some(&["password"]), actions.reset(&stored, input)),
        )
        .await;
        let after = users.find(&user.auth_id()).await.ok().flatten();
        let saved = after.as_ref().is_some_and(|after| hash_of(after) != before);

        // The link is used up once the password is saved, whatever followed,
        // or may still be, by an action stopped at its deadline. A failure
        // to forget it fails the reset only once whoever knew the old
        // password is signed out, below.
        let out_of_time = wrote
            .as_ref()
            .is_err_and(|error| error.is::<sessions::OutOfTime>());
        // One that went through settles a reset or change stopped before it
        // ([`unsettled::settled_by`]).
        if saved
            && wrote.is_ok()
            && let Some(after) = &after
            && let Err(also) =
                unsettled::settled_by(&account, &hash_of(after), unsettled::Via::Reset).await
        {
            laravel::report(also);
        }
        let forgot = if saved || out_of_time {
            tokens::forget(&address).await
        } else {
            Ok(())
        };
        // Stopped early, it may still save: the next time Keyring loads the
        // user, it looks again ([`unsettled`]).
        if out_of_time
            && let Err(also) =
                unsettled::mark(&account, &before, unsettled::Via::Reset, Some(&address)).await
        {
            laravel::report(also);
        }

        laravel::Result::Ok(Some((first_failure(wrote, forgot), before, held, after)))
    })
    .await?;

    let Some((wrote, before, held, after)) = written else {
        return Ok(Reset::Refused);
    };
    let saved_over = after.filter(|after| hash_of(after) != before);

    let saved = match (wrote, saved_over) {
        (Ok(()), Some(saved)) => saved,
        (Ok(()), None) => return Err(not_saved()),
        (Err(error), saved) => {
            // Once a write has landed, whoever knew the old password is
            // signed out whatever failed after it. An action stopped at its
            // deadline may still land one after this looked, so it signs
            // them out too. The hold stays: only a password known to have
            // changed lifts it.
            let may_have_saved = error.is::<sessions::OutOfTime>().then_some(user);

            if let Some(saved) = saved.as_ref().or(may_have_saved) {
                let mut failures = Failures::default();
                sign_out_after_reset(users, saved, &account, &mut failures).await;

                if let Err(also) = failures.into_result() {
                    laravel::report(also);
                }
            }
            if may_have_saved.is_some() {
                outcome_unknown(user, unsettled::Via::Reset).await;
            }

            return Err(error);
        }
    };

    let held_over = matches(Some(new), held.as_deref()).await;
    let same = held_over || matches(Some(new), Some(&before)).await;
    // The held password is no new one, even over none: a removal lifts the
    // hold, and a reset back to it after one puts it back.
    let changed = !held_over && (before.is_empty() || !same);

    // Whoever chose it proved the address: it's the owner's, and
    // established, whoever set the one before it. Only noted: an account
    // left with the date stays not established, the safer of the two.
    if let Err(error) = crate::changes::date_password(&account, false, false).await {
        laravel::report(error);
    }

    let mut failures = Failures::default();

    if changed {
        failures.note(holds::lift(&account, Some(&before)).await);
    } else if held_over {
        failures.note(holds::restore(&saved, &account).await);
    }

    sign_out_after_reset(users, &saved, &account, &mut failures).await;
    failures.note(crate::risk::lift(&account).await);
    failures.note(crate::login::clear_account(&saved).await);

    failures.into_result()?;

    events::dispatch(events::PasswordReset::new(saved.clone())).await?;

    Ok(Reset::Done(saved))
}

/// Say a reset's or change's action was stopped early, so the password may
/// have changed ([`PasswordOutcomeUnknown`](events::PasswordOutcomeUnknown)).
/// Reported, not returned: the action's failure is the one the request
/// answers with.
async fn outcome_unknown<U: Clone + Send + Sync + 'static>(user: &U, via: unsettled::Via) {
    let said = events::dispatch(events::PasswordOutcomeUnknown {
        user: user.clone(),
        via: via.as_str().to_owned(),
    })
    .await;

    if let Err(error) = said {
        laravel::report(error);
    }
}

/// The action's failure, or else the step's after it, reporting the step's
/// when both failed.
fn first_failure(action: laravel::Result<()>, then: laravel::Result<()>) -> laravel::Result<()> {
    match (action, then) {
        (Err(error), Err(also)) => {
            laravel::report(also);
            Err(error)
        }
        (Ok(()), then) => then,
        (action, Ok(())) => action,
    }
}

/// What a reset takes away once the password is saved, as the PHP
/// package's `signOutAfterReset()`: identity provider links and new
/// authenticators that go with a reset, then every session (which cancels an
/// email change waiting for confirmation), then once more for anything added
/// while the first pass ran.
async fn sign_out_after_reset<P>(
    users: &P,
    saved: &P::User,
    account: &Account,
    failures: &mut Failures,
) where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    failures.note(remove_after_reset(saved, account, &config).await);
    failures.note(
        crate::http::sign_out_everywhere(
            users,
            saved,
            account,
            None,
            EndReason::PasswordReset,
            unix_now(),
        )
        .await,
    );
    failures.note(remove_after_reset(saved, account, &config).await);
}

/// Confirm the new password is long enough to stand alone when the reset
/// removes every possession factor the account had, as the PHP package's
/// `PasswordChanges::ensureLongEnoughAlone()`.
async fn ensure_long_enough_alone<U>(
    user: &U,
    new: &str,
    config: &KeyringConfig,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let all = crate::changes::load(user, config).await?;
    let stored: Vec<_> = all.iter().filter(|a| !a.is_virtual()).cloned().collect();
    let ago = i64::try_from(config.passwords.expire.as_secs()).unwrap_or(i64::MAX);
    let goes = crate::login::keyring::goes_with_reset(&stored, config, ago);

    if goes.is_empty() {
        return Ok(());
    }

    let left = crate::login::keyring::without(&all, &goes);

    if crate::login::keyring::possessions(&left, config).is_empty() {
        let min = config.passwords.min_without_mfa;
        if unicode_normalization::UnicodeNormalization::nfc(new).count() < min {
            return Err(invalid(
                "password",
                &format!("The password field must be at least {min} characters."),
            ));
        }
    }

    Ok(())
}

/// Remove every link to an identity provider (`sso`) and every authenticator
/// that goes with a reset (`keyring::goes_with_reset`), one by one, so each
/// is logged and announced like any other removal, as the PHP package's
/// `PasswordChanges::removeAfterReset()`.
pub(super) async fn remove_after_reset<U>(
    user: &U,
    account: &Account,
    config: &KeyringConfig,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let (kind, id) = (&account.kind, account.id);
    let all = crate::changes::load(user, config).await?;
    let stored: Vec<_> = all.iter().filter(|a| !a.is_virtual()).cloned().collect();
    let ago = i64::try_from(config.passwords.expire.as_secs()).unwrap_or(i64::MAX);
    let goes: Vec<String> = crate::login::keyring::goes_with_reset(&stored, config, ago)
        .into_iter()
        .map(|a| a.id)
        .collect();
    let links = crate::sso::revocation::kept_by_account(kind, id).await;

    let rows = if goes.is_empty() {
        laravel::db::query!(
            "SELECT id, factor, name FROM keyring_authenticators
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND factor = 'sso'"
        )
        .select()
        .await?
    } else {
        laravel::db::query!(
            "SELECT id, factor, name FROM keyring_authenticators
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
                AND (factor = 'sso' OR id IN ({...goes}))"
        )
        .select()
        .await?
    };

    for row in rows {
        let row_id: String = row.try_get("id")?;
        let factor: String = row.try_get("factor").unwrap_or_default();
        let name: String = row.try_get("name").unwrap_or_default();

        let removed = laravel::db::query!("DELETE FROM keyring_authenticators WHERE id = {row_id}")
            .delete()
            .await?;

        // A link at a provider that revokes has its refresh token revoked
        // as soon as it's gone, as the PHP package's model's `deleted` hook
        // does, so an error from what follows can't leave it unrevoked.
        if removed > 0 {
            let gone: Vec<_> = links.iter().filter(|link| link.id == row_id).collect();
            crate::sso::revocation::revoke(&gone).await;
        }

        // Its failures in a row go with it, as the PHP package's model's
        // `deleted` hook forgets them.
        laravel::db::query!(
            "DELETE FROM keyring_failure_counts
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND authenticator = {row_id}"
        )
        .delete()
        .await?;

        if removed > 0 {
            events::dispatch(events::AuthenticatorRemoved {
                user: user.clone(),
                authenticator: events::Authenticator {
                    id: Some(row_id),
                    factor,
                    name,
                },
            })
            .await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use laravel::Application;
    use laravel::db;

    use super::{
        Account, Authenticatable, KeyringConfig, PasswordHash, events, remove_after_reset,
    };
    use crate::sso::Apple;
    use crate::sso::revocation::RevokeProviderToken;
    use crate::test_support;
    use crate::testing::{AuthenticatorFactory, FakeIdentityProvider};

    #[derive(Clone)]
    struct User;

    impl Authenticatable for User {
        type Id = i64;

        fn auth_id(&self) -> i64 {
            1
        }

        fn auth_password(&self) -> Option<&PasswordHash> {
            None
        }

        fn remember_token(&self) -> Option<&str> {
            None
        }
    }

    fn app() -> Application {
        configure().create()
    }

    /// With a listener for the removal that fails.
    fn failing_listener() -> Application {
        async fn fails(
            _: laravel::event::Event<events::AuthenticatorRemoved<User>>,
        ) -> laravel::Result<()> {
            Err(laravel::Error::msg("the listener is down"))
        }

        configure()
            .with_events(|events, _| {
                events.listen(fails);
            })
            .create()
    }

    fn configure() -> laravel::foundation::ApplicationBuilder {
        let apple = FakeIdentityProvider::apple().provider("apple");

        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_migrations(crate::provider::migrations())
            .with_config(move |config, _| {
                let mut keyring = KeyringConfig::default();
                keyring.features.sso = true;
                keyring.sso.providers.push(apple);
                config.set(keyring);
            })
            .with_envs(test_support::database::refreshed())
            .refresh_database()
    }

    /// User 1's link to Apple, with a refresh token kept on it.
    async fn linked() -> laravel::Result<Account> {
        AuthenticatorFactory::sso("apple", "apple.reset", Apple::ISSUER, None)
            .create_for(1)
            .await?;
        let secret = laravel::crypt::encrypt_string("fake-refresh-kept")?;
        db::query!("UPDATE keyring_authenticators SET secret = {secret}")
            .update()
            .await?;

        Account::of(&User, &crate::config::current())
    }

    async fn links() -> laravel::Result<usize> {
        Ok(db::query!("SELECT id FROM keyring_authenticators")
            .select()
            .await?
            .len())
    }

    #[laravel::test(app = app)]
    async fn a_resets_unlink_revokes_only_once_its_transaction_commits(
        _app: Application,
    ) -> laravel::Result<()> {
        let account = linked().await?;
        let queue = laravel::queue::fake();

        let rolled_back = db::transaction(async |_| {
            remove_after_reset(&User, &account, &crate::config::current()).await?;

            laravel::Result::<()>::Err(laravel::Error::msg("rolled back"))
        })
        .await;

        assert!(rolled_back.is_err());
        queue.assert_nothing_pushed();
        assert_eq!(links().await?, 1);

        db::transaction(async |_| {
            remove_after_reset(&User, &account, &crate::config::current()).await?;
            queue.assert_nothing_pushed();

            Ok(())
        })
        .await?;

        queue.assert_pushed_where::<RevokeProviderToken>(|job| job.provider == "apple");
        assert_eq!(links().await?, 0);

        Ok(())
    }

    #[laravel::test(app = failing_listener)]
    async fn a_link_a_reset_removed_is_revoked_even_when_a_listener_fails(
        _app: Application,
    ) -> laravel::Result<()> {
        let account = linked().await?;
        let queue = laravel::queue::fake();

        assert!(
            remove_after_reset(&User, &account, &crate::config::current())
                .await
                .is_err()
        );

        assert_eq!(links().await?, 0);
        queue.assert_pushed_where::<RevokeProviderToken>(|job| {
            job.provider == "apple"
                && laravel::crypt::decrypt_string(&job.token).ok().as_deref()
                    == Some("fake-refresh-kept")
        });

        Ok(())
    }
}
