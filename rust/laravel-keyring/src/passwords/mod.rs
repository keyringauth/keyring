//! What always happens around a new password, whatever the application's
//! action does to validate and save it, as the PHP package's
//! `PasswordChanges`: whoever knew the old one shouldn't keep what they did
//! with it. Outstanding reset links stop working, a hold waiting for a new
//! password is lifted, devices stop being trusted, the account's sign-in
//! limits start over, and other sessions are signed out.
//!
//! And the holds themselves, [`require_password_change`] and the rest, as
//! the PHP package's `Keyring::requirePasswordChange()`.

pub(crate) mod holds;
pub(crate) mod tokens;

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
const WRONG_CURRENT: &str = "The password is incorrect.";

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
    laravel::config().section::<KeyringConfig>().clone()
}

/// The address the user's reset links were sent to, as Laravel's
/// `getEmailForPasswordReset()`: the one they verify, when the user type
/// does, and otherwise the one their email goes to.
pub(crate) async fn address_of<U>(user: &U) -> laravel::Result<Option<String>>
where
    U: Authenticatable + ReceivesMail,
{
    let actions = actions::of::<U>().await?;

    Ok(match actions.emails() {
        Some(emails) => Some(emails.address(user)),
        None => user
            .mail_address()
            .map(|address| address.email().to_owned()),
    }
    .map(|address| crate::login::normalise_username(&address)))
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
            laravel::hash::check(password, hash).await
        }
        _ => false,
    }
}

fn invalid(field: &str, message: &str) -> laravel::Error {
    InvalidInput::new().with(field, message).into()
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
/// The save goes ahead under the lock on the user's sessions, only while
/// this session's record is still active and over the password the user
/// was loaded with, the one `current` was checked against: a reset or
/// another change that finished since stored a different one, and this is
/// refused. Choosing the current password again, or one a hold was placed
/// over, is refused too.
///
/// Once the password has changed, its reset links are forgotten, a hold is
/// lifted, the user's devices stop being trusted, the account's sign-in
/// limits start over, every other session is signed out (unless they asked
/// not to), and this one moves to a new ID and record. Each is tried even
/// when one before it fails, and the first failure is returned once the
/// session has moved on. [`PasswordChanged`](events::PasswordChanged) is
/// only dispatched when they all worked.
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

    // The current password again is refused as unchanged, below.
    let held_over = matches(change.new, held.as_deref()).await;

    if held_over && !matches(change.new, Some(&checked)).await {
        return Err(invalid("password", HELD));
    }

    let idle = i64::try_from(config.sessions.idle.as_secs()).unwrap_or(i64::MAX);

    sessions::holding(&account, || async {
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
            return Err(invalid("current_password", WRONG_CURRENT));
        }

        actions.update(&stored, input).await?;

        // Under the same lock as the password, so the two go together: a
        // first password set from a session isn't established until it's
        // had a while, as the PHP package's `datePassword()` notes.
        if checked.is_empty() {
            crate::changes::date_password(&account, true).await?;
        }

        Ok(())
    })
    .await?;

    let saved = users
        .find(&user.auth_id())
        .await?
        .ok_or_else(unauthenticated)?;
    let after = hash_of(&saved);

    if after == checked {
        return Err(not_saved());
    }

    // `current` was checked against the password the change started from,
    // so it's the same password when it's the new one too. Each check is a
    // hash, so the cheapest go first, and none is made that isn't needed.
    let same = held_over
        || matches(change.current, Some(&after)).await
        || matches(change.new, Some(&checked)).await;

    if !checked.is_empty() && same {
        return Err(invalid("password", UNCHANGED));
    }

    let mut failures = Failures::default();

    // Whoever knew the old password doesn't keep what they started with
    // it: the reset links it could have asked for, the devices it trusted,
    // and the sessions it signed in.
    if let Some(address) = address_of(&saved).await? {
        failures.note(tokens::forget(&address).await);
    }
    failures.note(holds::lift(&account, Some(&checked)).await);
    failures.note(devices::distrust(&account, None).await);
    failures.note(crate::login::clear_account(&saved).await);

    let now = unix_now();

    if change.sign_out_others {
        let current = session.get::<String>(sessions::KEY);

        failures.note(
            crate::http::sign_out_everywhere(
                users,
                &saved,
                &account,
                current.as_deref(),
                EndReason::PasswordChanged,
                now,
            )
            .await,
        );
    }

    // laravel-rust's guard keeps a fingerprint of the password hash in the
    // session, and signs out every session whose fingerprint is of another:
    // this one carries on under the new one.
    failures.note(auth.login(&saved).await);

    // The session moves on from the record the sign-out kept, so a copy of
    // its cookie doesn't stay signed in there.
    match sessions::rotate(&account, session, now).await {
        Ok(contested) => {
            failures.note(crate::http::contested(&saved, contested, request.encrypter()?).await);
        }
        Err(error) => failures.note(Err::<(), _>(error)),
    }

    if let (Some(record), Some(new)) = (
        request.extension::<SignInRecord>(),
        session.get::<String>(sessions::KEY),
    ) {
        record.note(&new);
    }

    failures.into_result()?;

    events::dispatch(events::PasswordChanged { user: saved }).await
}

/// The user proved they own the address with a reset link, and the
/// application's [`ResetsUserPasswords`](crate::ResetsUserPasswords) set
/// the new password, as the PHP package's `PasswordChanges::reset()`. Every
/// session is signed out, and the account's sign-in limits are cleared, so
/// a lock can't keep the owner out for good. A second factor stays: a
/// reset only proves the address.
///
/// `new` is the password they sent. When it's the one the account already
/// had, or the one a hold was placed over, the reset goes through like any
/// other, so the form doesn't tell a link's holder that a guess was right,
/// but the hold stays, or is put back in force.
///
/// Returns the user as they are now.
pub(crate) async fn reset<P>(
    users: &P,
    user: &P::User,
    input: Input,
    new: &str,
) -> laravel::Result<P::User>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let account = Account::of(user, &config)?;
    let actions = actions::of::<P::User>().await?;
    let before = hash_of(user);
    let held = holds::held_password(&account).await?;

    // Under the lock on the user, as a change to their sign-in methods is,
    // so neither comes between the other's checks and its write.
    if let Err(error) = sessions::holding(&account, || actions.reset(user, input)).await {
        // Once a write has landed, whoever knew the old password is
        // signed out whatever failed after it.
        let stored = users.find(&user.auth_id()).await.ok().flatten();

        if stored.is_some_and(|stored| hash_of(&stored) != before) {
            let signed_out = crate::http::sign_out_everywhere(
                users,
                user,
                &account,
                None,
                EndReason::PasswordReset,
                unix_now(),
            )
            .await;

            if let Err(signed_out) = signed_out {
                laravel::report(signed_out);
            }
        }

        return Err(error);
    }

    let saved = users
        .find(&user.auth_id())
        .await?
        .ok_or_else(|| laravel::Error::msg("the user whose password was reset is gone"))?;
    let after = hash_of(&saved);

    if after == before {
        return Err(not_saved());
    }

    let held_over = matches(Some(new), held.as_deref()).await;
    let same = matches(Some(new), Some(&before)).await || held_over;
    let changed = before.is_empty() || !same;

    // Whoever chose it proved the address: it's the owner's, and
    // established, whoever set the one before it. Only noted: an account
    // left with the date stays not established, the safer of the two.
    if let Err(error) = crate::changes::date_password(&account, false).await {
        laravel::report(error);
    }

    let mut failures = Failures::default();

    if let Some(address) = address_of(&saved).await? {
        failures.note(tokens::forget(&address).await);
    }
    if changed {
        failures.note(holds::lift(&account, Some(&before)).await);
    } else if held_over {
        failures.note(holds::restore(&saved, &account).await);
    }

    failures.note(
        crate::http::sign_out_everywhere(
            users,
            &saved,
            &account,
            None,
            EndReason::PasswordReset,
            unix_now(),
        )
        .await,
    );
    failures.note(crate::login::clear_account(&saved).await);

    failures.into_result()?;

    events::dispatch(events::PasswordReset {
        user: saved.clone(),
    })
    .await?;

    Ok(saved)
}
