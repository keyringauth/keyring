//! Changing the email address, as the PHP package's `EmailChanges`:
//!
//!  1. The user proves who they are again (the fresh verification) and asks
//!     for a new address.
//!  2. The new address gets a link to confirm it. The current address gets
//!     a notice with a "this wasn't me" link, and has to confirm too unless
//!     this session proved a second factor the account has had a while.
//!  3. Once confirmed, the change applies, and the old address can still
//!     undo it for a while, during which nobody else can take the old
//!     address. Undoing signs everything out, closes any later changes, and
//!     removes sign-in methods too new to be the owner's for certain.
//!
//! Nothing gives away whether the new address belongs to another account.
//!
//! Changes are kept in `keyring_pending_changes` as the PHP package keeps
//! them: both addresses encrypted with the application key, the tokens as
//! SHA-256 hashes, and the replaced address's keyed hash beside it (see
//! [`reserved`]), so a change either side asked for confirms and undoes on
//! the other. The PHP package locks the change's row and the user's; here
//! every step runs under the lock on the user that their sessions, password
//! and sign-in methods take (see [`sessions::holding`]).

mod fold_table;
pub(crate) mod reserved;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::db;
use laravel::db::AnyRow as Row;
use laravel::notification::ReceivesMail;
use laravel::session::Session;
use laravel::time::Timestamp;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::account::Account;
use crate::actions::{self, Actions};
use crate::config::KeyringConfig;
use crate::events;
use crate::login::{Category, Factor, normalise_username, unix_now};
use crate::sessions::{self, EndReason};
use crate::user::IntegerId;

/// What a confirmation from one of a change's links did, as the PHP
/// package's `EmailConfirmation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Confirmation {
    /// Both addresses that had to confirm have, and the change applied.
    Applied,
    /// This address confirmed; the other one still has to.
    NeedsOtherAddress,
    /// The link was wrong, used up, or the change can no longer apply.
    Invalid,
}

/// Which of a change's tokens a link carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    Confirm,
    Current,
    Revert,
}

/// A change as its row holds it, with both addresses decrypted.
#[derive(Clone)]
pub(crate) struct Stored {
    pub id: String,
    pub owner: i64,
    pub value: String,
    pub previous_value: Option<String>,
    confirm_token: String,
    current_token: Option<String>,
    revert_token: String,
    pub confirmed_at: Option<i64>,
    pub current_confirmed_at: Option<i64>,
    pub applied_at: Option<i64>,
    pub reverted_at: Option<i64>,
    pub cancelled_at: Option<i64>,
    pub signed_in_at: Option<i64>,
    pub expires_at: i64,
    pub revertable_until: Option<i64>,
    pub created_at: Option<i64>,
}

impl Stored {
    fn from_row(row: &Row) -> laravel::Result<Self> {
        let time = |column: &str| -> laravel::Result<Option<i64>> {
            Ok(row
                .try_get::<Option<Timestamp>>(column)?
                .map(Timestamp::as_second))
        };
        let previous: Option<String> = row.try_get("previous_value")?;

        Ok(Self {
            id: row.try_get("id")?,
            owner: row.try_get("authenticatable_id")?,
            value: laravel::crypt::decrypt_string(&row.try_get::<String>("value")?)?,
            previous_value: previous
                .map(|previous: String| laravel::crypt::decrypt_string(&previous))
                .transpose()?,
            confirm_token: row.try_get("confirm_token")?,
            current_token: row.try_get("current_token")?,
            revert_token: row.try_get("revert_token")?,
            confirmed_at: time("confirmed_at")?,
            current_confirmed_at: time("current_confirmed_at")?,
            applied_at: time("applied_at")?,
            reverted_at: time("reverted_at")?,
            cancelled_at: time("cancelled_at")?,
            signed_in_at: time("signed_in_at")?,
            expires_at: time("expires_at")?.unwrap_or(0),
            revertable_until: time("revertable_until")?,
            created_at: time("created_at")?,
        })
    }

    /// Waiting for confirmation: not applied, cancelled or undone, and not
    /// expired.
    pub fn is_pending(&self, now: i64) -> bool {
        self.applied_at.is_none()
            && self.cancelled_at.is_none()
            && self.reverted_at.is_none()
            && self.expires_at > now
    }

    pub fn needs_current_confirmation(&self) -> bool {
        self.current_token.is_some() && self.current_confirmed_at.is_none()
    }

    fn is_ready(&self) -> bool {
        self.confirmed_at.is_some() && !self.needs_current_confirmation()
    }

    /// Whether the old address can still undo it: while it's pending, and
    /// until `revertable_until` once it applied or was cancelled.
    fn can_revert(&self, now: i64) -> bool {
        self.reverted_at.is_none()
            && (self.is_pending(now) || self.revertable_until.is_some_and(|until| until > now))
    }

    /// Whether the token is the one kept for this link, compared as hashes
    /// in constant time.
    fn matches(&self, token: Token, given: &str) -> bool {
        let stored = match token {
            Token::Confirm => Some(&self.confirm_token),
            Token::Current => self.current_token.as_ref(),
            Token::Revert => Some(&self.revert_token),
        };

        stored
            .is_some_and(|stored| bool::from(stored.as_bytes().ct_eq(hash_token(given).as_bytes())))
    }

    pub fn event(&self) -> events::EmailChange {
        events::EmailChange {
            id: self.id.clone(),
            value: self.value.clone(),
            previous_value: self.previous_value.clone(),
            confirmed_at: self.confirmed_at,
            current_confirmed_at: self.current_confirmed_at,
            needs_current_confirmation: self.needs_current_confirmation(),
            applied_at: self.applied_at,
            reverted_at: self.reverted_at,
            cancelled_at: self.cancelled_at,
            expires_at: self.expires_at,
            revertable_until: self.revertable_until,
            created_at: self.created_at,
        }
    }

    fn account(&self, config: &KeyringConfig) -> Account {
        Account {
            id: self.owner,
            kind: config.authenticatable_type.clone(),
            session_kind: config.session_user_type.clone(),
        }
    }
}

/// A token as it's kept: its SHA-256, as the PHP package's `hashToken()`.
/// They're long and random, so a plain hash stops a copy of the table being
/// used to forge one.
fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// A time as a timestamp column stores it.
fn stored(seconds: i64) -> laravel::time::civil::DateTime {
    crate::time::stored(Timestamp::from_second(seconds).unwrap_or(Timestamp::UNIX_EPOCH))
}

fn seconds(duration: std::time::Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

fn config() -> KeyringConfig {
    laravel::config().section::<KeyringConfig>().clone()
}

/// The change with this ID, if it's one of the users' Keyring keeps.
pub(crate) async fn find(id: &str, config: &KeyringConfig) -> laravel::Result<Option<Stored>> {
    let (kind, attribute) = (&config.authenticatable_type, &config.email);

    let row = db::query!(
        "SELECT id, authenticatable_id, value, previous_value, confirm_token, current_token,
            revert_token, confirmed_at, current_confirmed_at, applied_at, reverted_at,
            cancelled_at, signed_in_at, expires_at, revertable_until, created_at
        FROM keyring_pending_changes
        WHERE id = {id} AND authenticatable_type = {kind} AND attribute = {attribute}"
    )
    .select_one()
    .await?;

    row.as_ref().map(Stored::from_row).transpose()
}

/// The change with this ID, read once its row is locked for the rest of the
/// transaction the caller runs, as the PHP package's `RowLock::hold()` on
/// the change: a write that changes nothing takes the row's lock on every
/// database (the whole database's, on SQLite), so the read after it sees
/// whatever another request, on this side or the PHP side, wrote first.
/// The lock on the user alone isn't enough once its time runs out, nor
/// against the PHP side, which takes row locks.
async fn lock_row(id: &str, config: &KeyringConfig) -> laravel::Result<Option<Stored>> {
    db::query!("UPDATE keyring_pending_changes SET updated_at = updated_at WHERE id = {id}")
        .update()
        .await?;

    find(id, config).await
}

/// The change still waiting for confirmation, if there is one: the latest.
pub(crate) async fn pending(
    account: &Account,
    config: &KeyringConfig,
) -> laravel::Result<Option<Stored>> {
    let (kind, id, attribute, now) = (&account.kind, account.id, &config.email, crate::time::now());

    let row = db::query!(
        "SELECT id, authenticatable_id, value, previous_value, confirm_token, current_token,
            revert_token, confirmed_at, current_confirmed_at, applied_at, reverted_at,
            cancelled_at, signed_in_at, expires_at, revertable_until, created_at
        FROM keyring_pending_changes
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND attribute = {attribute}
            AND applied_at IS NULL AND cancelled_at IS NULL AND reverted_at IS NULL
            AND expires_at > {now}
        ORDER BY created_at DESC, id DESC"
    )
    .select_one()
    .await?;

    row.as_ref().map(Stored::from_row).transpose()
}

/// Cancel every change of the user's still waiting for confirmation, as
/// the PHP package's `PendingEmailChanges::cancel()`: after a password
/// reset or change, signing out everywhere else, a new change, or the user
/// asking. The "this wasn't me" link keeps working until the change would
/// have expired: whoever asked for it can cancel it too, and that mustn't
/// take the owner's way to undo what they did.
pub(crate) async fn cancel(account: &Account, config: &KeyringConfig) -> laravel::Result<()> {
    let (kind, id, attribute, now) = (&account.kind, account.id, &config.email, crate::time::now());

    db::query!(
        "UPDATE keyring_pending_changes
        SET cancelled_at = {now}, revertable_until = expires_at, updated_at = {now}
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND attribute = {attribute}
            AND applied_at IS NULL AND cancelled_at IS NULL AND reverted_at IS NULL
            AND expires_at > {now}"
    )
    .update()
    .await?;

    Ok(())
}

/// [`cancel`], holding the lock on the user, so it can't land between a
/// confirmation checking the change and applying it. For callers that
/// don't hold the lock already: it doesn't nest.
pub(crate) async fn cancel_holding(
    account: &Account,
    config: &KeyringConfig,
) -> laravel::Result<()> {
    sessions::holding(account, || cancel(account, config)).await
}

/// Whether another account has the address, or it's held for someone
/// during their own change, as the PHP package's `EmailChanges::taken()`.
async fn taken<P>(
    users: &P,
    actions: &Actions<P::User>,
    user: &P::User,
    email: &str,
    config: &KeyringConfig,
) -> laravel::Result<bool>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let account = Account::of(user, config)?;

    let others = match actions.email_taken(user, email).await? {
        Some(taken) => taken,
        None => users
            .find_for_login(email)
            .await?
            .is_some_and(|found| found.auth_id().to_i64().ok() != Some(account.id)),
    };

    Ok(others || reserved::held(email, Some(&account), config).await?)
}

/// What asking for a change needs from the request.
pub(crate) struct Asked<'a> {
    pub session: &'a Session,
    /// When this session signed in, from its record.
    pub signed_in_at: Option<i64>,
}

/// Ask to change the user's address to `email`, as the PHP package's
/// `EmailChanges::request()`. A taken address is asked for like any other,
/// so nothing the account can see (the pending change, the notice to its
/// current address) gives away that it's taken: only the email to the new
/// address differs, and with no link to confirm it the change can never
/// apply. `None` when the address is the one the user has.
///
/// The change is saved under the lock on the user, only while this
/// session is still signed in, over the address the user has now, after
/// the user's other changes waiting for confirmation are cancelled. The
/// emails go out after the answer, so timing doesn't give away which case
/// it was.
pub(crate) async fn request<P>(
    users: &P,
    user: &P::User,
    email: &str,
    asked: Asked<'_>,
) -> laravel::Result<Option<Stored>>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let actions = actions::of::<P::User>().await?;
    let account = Account::of(user, &config)?;
    let email = normalise_username(email);

    if email == normalise_username(&actions.address(user).unwrap_or_default()) {
        return Ok(None);
    }

    let taken = taken(users, &actions, user, &email, &config).await?;
    let tokens = [
        laravel::str::random(48),
        laravel::str::random(48),
        laravel::str::random(48),
    ];
    let needs_current =
        !proved_established_second_factor(asked.session, &account, asked.signed_in_at, &config)
            .await?;
    let saved = sessions::holding(&account, || async {
        // A session that has ended since this request began, as an undo
        // signs every session out, asks for nothing.
        crate::changes::ensure_signed_in(asked.session, &account).await?;

        // The address is the row's, not the one this request loaded before
        // an undo moved it.
        let Some(stored) = users.find(&user.auth_id()).await? else {
            return Err(laravel::abort(401));
        };
        let current = actions.address(&stored).unwrap_or_default();

        if email == normalise_username(&current) {
            return Ok(None);
        }

        cancel(&account, &config).await?;
        let id = insert(
            &account,
            &config,
            &email,
            &current,
            &tokens,
            needs_current,
            asked.signed_in_at,
        )
        .await?;

        Ok(Some((id, current)))
    })
    .await?;

    let Some((id, current)) = saved else {
        return Ok(None);
    };
    let change = find(&id, &config)
        .await?
        .ok_or_else(|| laravel::Error::msg("the email change wasn't saved"))?;

    let [confirm, current_token, revert] = tokens;
    let mail = Mail {
        id: id.clone(),
        email: email.clone(),
        current,
        confirm,
        current_token: needs_current.then_some(current_token),
        revert,
        expires_at: change.expires_at,
        taken,
    };
    let mail_config = config.clone();
    laravel::task::background(async move { mail.send(&mail_config).await })?;

    events::dispatch(events::EmailChangeRequested {
        user: user.clone(),
        change: change.event(),
    })
    .await?;

    Ok(Some(change))
}

async fn insert(
    account: &Account,
    config: &KeyringConfig,
    email: &str,
    current: &str,
    tokens: &[String; 3],
    needs_current: bool,
    signed_in_at: Option<i64>,
) -> laravel::Result<String> {
    // Lowercase ULIDs that go up within a millisecond, as the PHP package's
    // `HasUlids` makes them: a later change has the greater ID, which an
    // undo relies on to find the changes after it.
    let id = crate::security_log::next_id();
    let (kind, owner, attribute) = (&account.kind, account.id, &config.email);
    let value = laravel::crypt::encrypt_string(email)?;
    let previous = laravel::crypt::encrypt_string(current)?;
    let previous_hash = reserved::lookup_hash(current)?;
    let confirm = hash_token(&tokens[0]);
    let current_token = needs_current.then(|| hash_token(&tokens[1]));
    let revert = hash_token(&tokens[2]);
    let now = unix_now();
    let signed_in_at = signed_in_at.map(stored);
    let expires_at = stored(now.saturating_add(seconds(config.email_changes.confirmable_for)));
    let now = stored(now);

    db::query!(
        "INSERT INTO keyring_pending_changes
            (id, authenticatable_type, authenticatable_id, attribute, value, previous_value,
                previous_value_hash, confirm_token, current_token, revert_token, signed_in_at,
                expires_at, created_at, updated_at)
        VALUES ({id}, {kind}, {owner}, {attribute}, {value}, {previous}, {previous_hash},
            {confirm}, {current_token}, {revert}, {signed_in_at}, {expires_at}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(id)
}

/// Whether the current address's confirmation can be skipped, as the PHP
/// package's `sessionProvedEstablishedSecondFactor()`: this session proved
/// something the user has (not a recovery code) that the account has had
/// for `email_changes.established_after`, and since before the session
/// signed in. A newer one doesn't count, or whoever got in could add one,
/// prove it and skip the check. Only this account's own count.
async fn proved_established_second_factor(
    session: &Session,
    account: &Account,
    signed_in_at: Option<i64>,
    config: &KeyringConfig,
) -> laravel::Result<bool> {
    let Some(signed_in_at) = signed_in_at else {
        return Ok(false);
    };

    let proved = crate::assurance::all(session).await?;
    let ids: Vec<String> = proved
        .iter()
        .filter(|proof| {
            proof.factor != Factor::Recovery && proof.categories().contains(&Category::Possession)
        })
        .filter_map(|proof| proof.authenticator.clone())
        .collect();

    if ids.is_empty() {
        return Ok(false);
    }

    let before = signed_in_at.min(unix_now() - seconds(config.email_changes.established_after));
    let (kind, id) = (&account.kind, account.id);

    // Compared here rather than in SQL, so a time in any format the column
    // holds reads as the time it is.
    let rows = db::query!(
        "SELECT created_at FROM keyring_authenticators
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND id IN ({...ids})
            AND confirmed_at IS NOT NULL"
    )
    .select()
    .await?;

    let mut found = 0;
    for row in &rows {
        if row
            .try_get::<Option<Timestamp>>("created_at")?
            .is_some_and(|created| created.as_second() < before)
        {
            found += 1;
        }
    }

    Ok(found > 0)
}

/// The emails a change sends, after the answer.
struct Mail {
    id: String,
    email: String,
    current: String,
    confirm: String,
    current_token: Option<String>,
    revert: String,
    expires_at: i64,
    taken: bool,
}

impl Mail {
    async fn send(self, config: &KeyringConfig) -> laravel::Result<()> {
        let link = |action: &str, token: &str| {
            crate::emails::link(&crate::urls::path(&format!(
                "/email-changes/{}/{action}/{token}",
                self.id
            )))
        };

        // The typed address is anyone's until it confirms, so it's only
        // mailed so often, whichever accounts ask, and skipped out of sight
        // like the rest of what happens to it.
        let to_new = async {
            if crate::emails::notifying("email_change", &format!("mail:{}", self.email), config)
                .await?
                .is_some()
            {
                return Ok(());
            }

            let greeting = config
                .notifications
                .greeting(crate::notifications::Notifiable::Address(&self.email));
            let message = if self.taken {
                config.notifications.email_address_in_use_message(
                    &crate::notifications::EmailAddressInUse { greeting },
                )
            } else {
                config.notifications.confirm_email_change_message(
                    &crate::notifications::ConfirmEmailChange {
                        url: link("confirm", &self.confirm),
                        expires_at: Timestamp::from_second(self.expires_at)
                            .unwrap_or(Timestamp::MAX),
                        greeting,
                    },
                )
            };

            crate::emails::send(&self.email, message).await
        }
        .await;

        // The owner hears about it whatever became of the other email: the
        // notice carries their way to undo it.
        let confirm = self
            .current_token
            .as_ref()
            .map(|token| link("confirm", token));

        let to_current = crate::emails::send(
            &self.current,
            config.notifications.email_change_notice_message(
                &crate::notifications::EmailChangeNotice {
                    email: crate::codes::mask_address(&self.email),
                    revert_url: link("revert", &self.revert),
                    confirm_url: confirm,
                    contact: config.support_contact.clone(),
                    greeting: config
                        .notifications
                        .greeting(crate::notifications::Notifiable::Address(&self.current)),
                },
            ),
        )
        .await;

        to_new.and(to_current)
    }
}

/// The change an emailed link names, as the PHP package's `fromLink()`. A
/// link for one that doesn't exist is a `404`, and goes on record
/// ([`LinkRefused`](events::LinkRefused), `unknown`): it was made up, or
/// its change was pruned long ago.
pub(crate) async fn from_link<U>(id: &str, link: &str) -> laravel::Result<Stored>
where
    U: Authenticatable,
{
    if let Some(change) = find(id, &config()).await? {
        return Ok(change);
    }

    events::dispatch(events::LinkRefused::<U> {
        link: link.to_owned(),
        reason: "unknown".to_owned(),
        user: None,
    })
    .await?;

    Err(laravel::abort(404))
}

/// A link that did nothing goes on record against the account it was for,
/// as the PHP package's `refused()`: `token` for a wrong token, `ended` for
/// the right one to a change that's over.
async fn refused<P>(
    users: &P,
    link: &str,
    change: Option<&Stored>,
    token: &str,
    tokens: &[Token],
) -> laravel::Result<()>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let known = change.is_some_and(|change| tokens.iter().any(|kind| change.matches(*kind, token)));
    let user = match change {
        Some(change) => users.find(&IntegerId::from_i64(change.owner)?).await?,
        None => None,
    };

    events::dispatch(events::LinkRefused {
        link: link.to_owned(),
        reason: if known { "ended" } else { "token" }.to_owned(),
        user,
    })
    .await
}

/// What confirming needs from the request: whether this browser is signed
/// in as the change's owner, its session, and the key a contested move to
/// a new record names the session's handle with.
pub(crate) struct Confirming<'a> {
    pub session: &'a Session,
    pub signed_in_as_owner: bool,
    pub encrypter: &'a laravel::crypt::Encrypter,
}

/// Confirm from either address, as the PHP package's
/// `EmailChanges::confirm()`. Once every address that has to has
/// confirmed, the change applies, only if the address is still the one it
/// was asked from and the new one is still free: otherwise it's cancelled.
/// Applying it marks the new address verified, stops trusting the user's
/// devices, and signs out the account's other sessions unless
/// `email_changes.sign_out_others` is off. The browser that confirmed keeps
/// its own, under a new ID, only if it's signed in as the account.
///
/// The press, the new address (the action's write joins the transaction)
/// and the change marked applied are one transaction, under the lock on
/// the user, as the PHP package's row locks hold them: a failure part way
/// leaves nothing changed, and the link working.
pub(crate) async fn confirm<P>(
    users: &P,
    change: Stored,
    token: &str,
    confirming: Confirming<'_>,
) -> laravel::Result<Confirmation>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let actions = actions::of::<P::User>().await?;
    let account = change.account(&config);

    let pressed = sessions::holding(&account, || {
        db::transaction(async |_| {
            press(users, &actions, &change.id, token, &account, &config).await
        })
    })
    .await;
    let (pressed, late) = committed(pressed)?;

    let fresh = find(&change.id, &config).await?;

    // A listener held for the commit failed: what the press did is in the
    // row.
    let result = pressed.unwrap_or(match &fresh {
        Some(fresh) if fresh.applied_at.is_some() => Confirmation::Applied,
        Some(fresh) if fresh.is_pending(unix_now()) => Confirmation::NeedsOtherAddress,
        _ => Confirmation::Invalid,
    });

    match result {
        Confirmation::Applied => {
            if let (Some(fresh), Some(user)) = (
                &fresh,
                users.find(&IntegerId::from_i64(change.owner)?).await?,
            ) {
                end_other_sessions(users, &user, &account, &confirming, &config).await?;

                events::dispatch(events::EmailChanged {
                    user,
                    change: fresh.event(),
                })
                .await?;
            }
        }
        Confirmation::Invalid => {
            refused(
                users,
                "email_change_confirm",
                fresh.as_ref(),
                token,
                &[Token::Confirm, Token::Current],
            )
            .await?;
        }
        Confirmation::NeedsOtherAddress => {}
    }

    late.map_or(Ok(result), Err)
}

/// A transaction's result, telling apart one that committed and then had
/// a listener held for the commit fail (Laravel for Rust holds an event's
/// listeners until the outermost transaction commits): its work stands, so
/// what follows it still runs, and the listener's error is returned at the
/// end, as for any listener that fails once the change behind its event is
/// done.
fn committed<T>(
    result: laravel::Result<T>,
) -> laravel::Result<(Option<T>, Option<laravel::Error>)> {
    match result {
        Ok(value) => Ok((Some(value), None)),
        Err(error) if error.is::<db::AfterCommitError>() => Ok((None, Some(error))),
        Err(error) => Err(error),
    }
}

/// Note the press of a confirm link, and apply the change once it's ready.
async fn press<P>(
    users: &P,
    actions: &Actions<P::User>,
    id: &str,
    token: &str,
    account: &Account,
    config: &KeyringConfig,
) -> laravel::Result<Confirmation>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let now = unix_now();

    // An account that can't be loaded can't have the change applied, so the
    // press isn't recorded either: a link answered as no good has done
    // nothing.
    let Some(mut change) = lock_row(id, config).await? else {
        return Ok(Confirmation::Invalid);
    };
    let Some(user) = users.find(&IntegerId::from_i64(change.owner)?).await? else {
        return Ok(Confirmation::Invalid);
    };

    if !change.is_pending(now) {
        return Ok(Confirmation::Invalid);
    }

    let at = stored(now);

    if change.matches(Token::Confirm, token) {
        let confirmed = stored(*change.confirmed_at.get_or_insert(now));
        db::query!(
            "UPDATE keyring_pending_changes SET confirmed_at = {confirmed}, updated_at = {at}
            WHERE id = {id}"
        )
        .update()
        .await?;
    } else if change.matches(Token::Current, token) {
        let confirmed = stored(*change.current_confirmed_at.get_or_insert(now));
        db::query!(
            "UPDATE keyring_pending_changes SET current_confirmed_at = {confirmed},
                updated_at = {at}
            WHERE id = {id}"
        )
        .update()
        .await?;
    } else {
        return Ok(Confirmation::Invalid);
    }

    if !change.is_ready() {
        return Ok(Confirmation::NeedsOtherAddress);
    }

    Ok(
        if apply(users, actions, &user, &change, account, config).await? {
            Confirmation::Applied
        } else {
            Confirmation::Invalid
        },
    )
}

/// Apply a change that every address confirmed, as the PHP package's
/// `apply()`: only while the address is still the one the change was asked
/// from, and the new one is still free. Otherwise it's cancelled, and its
/// undo link stops working at once.
///
/// The change is claimed (marked applied while it's still waiting) before
/// the address is saved, so a cancellation that got in first leaves the
/// address alone, and one that comes after finds it applied, reserving the
/// old address and keeping its undo.
async fn apply<P>(
    users: &P,
    actions: &Actions<P::User>,
    user: &P::User,
    change: &Stored,
    account: &Account,
    config: &KeyringConfig,
) -> laravel::Result<bool>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let now = unix_now();
    let (id, at) = (&change.id, stored(now));
    let saved = actions.address(user);
    let current = normalise_username(saved.as_deref().unwrap_or_default());
    let previous = change.previous_value.as_deref().unwrap_or_default();
    let until = stored(now.saturating_add(seconds(config.email_changes.revertable_for)));

    // The account has the new address already: an earlier press saved it
    // through an action that wrote outside this transaction, and the claim
    // that went with it rolled back. The change is finished, so the old
    // address stays reserved and its undo works, rather than cancelled.
    if current == normalise_username(&change.value) {
        let claimed = db::query!(
            "UPDATE keyring_pending_changes
            SET applied_at = {at}, revertable_until = {until}, updated_at = {at}
            WHERE id = {id} AND applied_at IS NULL AND cancelled_at IS NULL AND reverted_at IS NULL"
        )
        .update()
        .await?;

        if claimed != 1 {
            return Ok(false);
        }

        crate::devices::distrust(account, None).await?;

        return Ok(true);
    }

    if current != normalise_username(previous)
        || taken(users, actions, user, &change.value, config).await?
    {
        db::query!(
            "UPDATE keyring_pending_changes SET cancelled_at = {at}, updated_at = {at}
            WHERE id = {id} AND applied_at IS NULL AND cancelled_at IS NULL AND reverted_at IS NULL"
        )
        .update()
        .await?;

        return Ok(false);
    }

    let claimed = db::query!(
        "UPDATE keyring_pending_changes
        SET applied_at = {at}, revertable_until = {until}, updated_at = {at}
        WHERE id = {id} AND applied_at IS NULL AND cancelled_at IS NULL AND reverted_at IS NULL"
    )
    .update()
    .await?;

    if claimed != 1 {
        return Ok(false);
    }

    crate::protection::changing(None, actions.save_email(user, &change.value, true)).await?;
    forget_reset_links(saved.as_deref(), config).await?;
    crate::devices::distrust(account, None).await?;

    Ok(true)
}

/// A reset link is tied to an address, so one sent before the address
/// changed must not work again if it comes back, or for whoever gets it
/// next, as the PHP package's `HasKeyring` forgets the address it replaced
/// once the user is saved (`ResetTokens::forget()`): only with password
/// resets on, as without them there may be no token table.
async fn forget_reset_links(replaced: Option<&str>, config: &KeyringConfig) -> laravel::Result<()> {
    match replaced {
        Some(address) if config.features.reset_passwords && !address.is_empty() => {
            crate::passwords::tokens::forget(address).await
        }
        _ => Ok(()),
    }
}

/// Whoever else was signed in shouldn't keep the account once the address
/// has moved, as the PHP package's `endOtherSessions()`: other sessions
/// end, unless the application opted out. The browser that confirmed moves
/// on from its record even when the sign-out fails part way, and the
/// sign-out's failure is the one returned.
async fn end_other_sessions<P>(
    users: &P,
    user: &P::User,
    account: &Account,
    confirming: &Confirming<'_>,
    config: &KeyringConfig,
) -> laravel::Result<()>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let here = confirming.signed_in_as_owner;
    let current = here
        .then(|| confirming.session.get::<String>(sessions::KEY))
        .flatten();
    let now = unix_now();

    let signed_out = if config.email_changes.sign_out_others {
        crate::http::sign_out_everywhere(
            users,
            user,
            account,
            current.as_deref(),
            EndReason::EmailChanged,
            now,
        )
        .await
        .map(|_| ())
    } else {
        Ok(())
    };

    if here {
        // A move another request made first ends the session for both,
        // and is said to have.
        let rotated = match sessions::rotate(account, confirming.session, now).await {
            Ok(contested) => crate::http::contested(user, contested, confirming.encrypter).await,
            Err(error) => Err(error),
        };

        if signed_out.is_ok() {
            rotated?;
        } else if let Err(error) = rotated {
            laravel::report(error);
        }
    }

    signed_out
}

/// "This wasn't me", as the PHP package's `EmailChanges::revert()`: put the
/// address back, close every later change, remove sign-in methods that
/// weren't established when the change was asked for, and sign out
/// everywhere. The address goes back even when it was a later change that
/// moved it, since the link of an earlier, cancelled one still works.
/// Returns whether the link was good.
///
/// What it changes in the tables (the address, the later changes, the
/// removed methods and the change marked undone, last) is one transaction
/// on the change's row lock, under the lock on the user, so a failure part
/// way leaves the link working. What it removed is announced
/// ([`AuthenticatorRemoved`](events::AuthenticatorRemoved)) once that has
/// committed and everyone is signed out, each whatever happened to the one
/// before, as a removal from the sign-in methods page is: a listener that
/// fails can't take the undo back, and its error is returned at the end.
pub(crate) async fn revert<P>(users: &P, change: Stored, token: &str) -> laravel::Result<bool>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let actions = actions::of::<P::User>().await?;
    let account = change.account(&config);

    let undone = sessions::holding(&account, || {
        db::transaction(async |_| undo(users, &actions, &change.id, token, &account, &config).await)
    })
    .await;
    let (undone, mut late) = committed(undone)?;

    let fresh = find(&change.id, &config).await?;
    let link_refused = matches!(undone, Some(None));

    // A listener of the application's own, held for the commit, failed:
    // whether the undo went through is in the row.
    let mut removed = match undone {
        Some(Some(removed)) => removed,
        Some(None) => Vec::new(),
        None if fresh
            .as_ref()
            .is_some_and(|fresh| fresh.reverted_at.is_some()) =>
        {
            Vec::new()
        }
        None => {
            return Err(late.unwrap_or_else(|| laravel::Error::msg("the undo didn't go through")));
        }
    };

    if link_refused {
        refused(
            users,
            "email_change_revert",
            fresh.as_ref(),
            token,
            &[Token::Revert],
        )
        .await?;

        return late.map_or(Ok(false), Err);
    }

    let (Some(fresh), Some(user)) = (
        fresh,
        users.find(&IntegerId::from_i64(change.owner)?).await?,
    ) else {
        return late.map_or(Ok(true), Err);
    };

    crate::http::sign_out_everywhere(
        users,
        &user,
        &account,
        None,
        EndReason::EmailChangeUndone,
        unix_now(),
    )
    .await?;

    // Once more, now no session is left to make another. A request that was
    // under way while the undo ran either waited for the sign-out and was
    // refused, or saved what it was saving before it: a later change, or a
    // sign-in method, that the first look was too early to find.
    let again = sessions::holding(&account, || {
        db::transaction(async |_| {
            close_later_changes(&account, &fresh, &config).await?;
            remove_authenticators_added_since(
                &user,
                &account,
                unestablished_since(&fresh, &config),
                &config,
            )
            .await
        })
    })
    .await;
    let (more, also) = committed(again)?;
    late = late.or(also);
    removed.extend(more.unwrap_or_default());

    // Each announced whatever happened to the one before, the first
    // failure kept to return.
    for authenticator in removed {
        if let Err(error) = events::dispatch(events::AuthenticatorRemoved {
            user: user.clone(),
            authenticator,
        })
        .await
        {
            match late {
                None => late = Some(error),
                Some(_) => laravel::report(error),
            }
        }
    }

    if let Err(error) = events::dispatch(events::EmailChangeReverted {
        user,
        change: fresh.event(),
    })
    .await
    {
        match late {
            None => late = Some(error),
            Some(_) => laravel::report(error),
        }
    }

    late.map_or(Ok(true), Err)
}

/// The undo's changes to the tables, the change marked undone last: what it
/// removed, or `None` when the link is no good.
async fn undo<P>(
    users: &P,
    actions: &Actions<P::User>,
    id: &str,
    token: &str,
    account: &Account,
    config: &KeyringConfig,
) -> laravel::Result<Option<Vec<events::Authenticator>>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let now = unix_now();

    let Some(change) = lock_row(id, config).await? else {
        return Ok(None);
    };

    if !change.can_revert(now) || !change.matches(Token::Revert, token) {
        return Ok(None);
    }

    // With no account the provider finds, there's nothing to undo, and the
    // link isn't spent on saying there was. (The PHP package finds a
    // deactivated account too: the provider here decides.)
    let Some(user) = users.find(&IntegerId::from_i64(change.owner)?).await? else {
        return Ok(None);
    };

    // Later changes are closed first, so none can move the address once
    // this has looked.
    close_later_changes(account, &change, config).await?;

    // Back to the old address when this change, or a later one, moved it,
    // and when the account has the new one anyway, as a change that only
    // got part of the way would leave it.
    let replaced = actions.address(&user);
    let has_new = replaced
        .as_deref()
        .is_some_and(|current| normalise_username(current) == normalise_username(&change.value));

    if (has_new || moved_address(account, &change, config).await?)
        && let Some(previous) = &change.previous_value
    {
        crate::protection::changing(None, actions.save_email(&user, previous, false)).await?;

        // As the PHP package's `HasKeyring` does when the save changed the
        // address.
        if replaced.as_deref() != Some(previous.as_str()) {
            forget_reset_links(replaced.as_deref(), config).await?;
        }
    }

    let user = users.find(&user.auth_id()).await?.unwrap_or(user);
    let removed = remove_authenticators_added_since(
        &user,
        account,
        unestablished_since(&change, config),
        config,
    )
    .await?;

    let at = stored(now);
    db::query!(
        "UPDATE keyring_pending_changes SET reverted_at = {at}, updated_at = {at} WHERE id = {id}"
    )
    .update()
    .await?;

    Ok(Some(removed))
}

/// Close the user's changes asked for after this one, which whoever had
/// the account made: their links mustn't move the address away again.
async fn close_later_changes(
    account: &Account,
    change: &Stored,
    config: &KeyringConfig,
) -> laravel::Result<()> {
    let (kind, owner, attribute, id, now) = (
        &account.kind,
        account.id,
        &config.email,
        &change.id,
        crate::time::now(),
    );

    // ULIDs sort by when they were made.
    db::query!(
        "UPDATE keyring_pending_changes
        SET cancelled_at = {now}, revertable_until = {now}, updated_at = {now}
        WHERE authenticatable_type = {kind} AND authenticatable_id = {owner}
            AND attribute = {attribute} AND id > {id} AND reverted_at IS NULL"
    )
    .update()
    .await?;

    Ok(())
}

/// Whether this change, or one asked for after it, moved the address and
/// hasn't been undone.
async fn moved_address(
    account: &Account,
    change: &Stored,
    config: &KeyringConfig,
) -> laravel::Result<bool> {
    let (kind, owner, attribute, id) = (&account.kind, account.id, &config.email, &change.id);

    let found = db::query!(
        "SELECT COUNT(*) FROM keyring_pending_changes
        WHERE authenticatable_type = {kind} AND authenticatable_id = {owner}
            AND attribute = {attribute} AND id >= {id}
            AND applied_at IS NOT NULL AND reverted_at IS NULL"
    )
    .scalar::<i64>()
    .await?;

    Ok(found.unwrap_or(0) > 0)
}

/// Since when a sign-in method could be the work of whoever asked for the
/// change, as the PHP package's `unestablishedSince()`: it wasn't
/// established yet when they asked, or it was added after their session
/// signed in.
fn unestablished_since(change: &Stored, config: &KeyringConfig) -> i64 {
    let asked = change.created_at.unwrap_or_else(unix_now);
    let established_before = asked - seconds(config.email_changes.established_after);

    change.signed_in_at.unwrap_or(asked).min(established_before)
}

/// Remove the user's authenticators added since `since`, confirmed or not,
/// as the PHP package's query finds them, one by one with the failures in
/// a row counted against each. Recovery codes go too when what went was
/// the last factor they recover, as they do when the user removes it.
/// Neither the freeze holds these back, nor do they start one. Returns what
/// went, for the caller to announce once its transaction has committed.
async fn remove_authenticators_added_since<U>(
    user: &U,
    account: &Account,
    since: i64,
    config: &KeyringConfig,
) -> laravel::Result<Vec<events::Authenticator>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let all = crate::changes::load(user, config).await?;
    let mut removed = Vec::new();

    // One with no date is passed over, as the PHP package's query passes it
    // over. The password has no row to remove.
    for authenticator in all.iter().filter(|authenticator| {
        !authenticator.is_virtual() && authenticator.created_at.is_some_and(|added| added >= since)
    }) {
        crate::changes::delete(account, &[authenticator]).await?;
        removed.push(events::Authenticator::from(authenticator));
    }

    // Rows nobody confirmed, which the loader leaves out.
    let (kind, owner) = (&account.kind, account.id);
    let unconfirmed = db::query!(
        "SELECT id, factor, name, created_at FROM keyring_authenticators
        WHERE authenticatable_type = {kind} AND authenticatable_id = {owner}
            AND confirmed_at IS NULL"
    )
    .select()
    .await?;

    for row in &unconfirmed {
        let added = row
            .try_get::<Option<Timestamp>>("created_at")?
            .map(Timestamp::as_second);

        if !added.is_some_and(|added| added >= since) {
            continue;
        }

        let id: String = row.try_get("id")?;

        db::query!("DELETE FROM keyring_authenticators WHERE id = {id}")
            .delete()
            .await?;
        db::query!(
            "DELETE FROM keyring_failure_counts
            WHERE authenticatable_type = {kind} AND authenticatable_id = {owner}
                AND authenticator = {id}"
        )
        .delete()
        .await?;

        removed.push(events::Authenticator {
            id: Some(id),
            factor: row.try_get("factor")?,
            name: row.try_get("name").unwrap_or_default(),
        });
    }

    if removed.is_empty() {
        return Ok(removed);
    }

    let left = crate::changes::load(user, config).await?;

    if crate::login::keyring::has_factor_to_recover(&left) {
        return Ok(removed);
    }

    for codes in left
        .iter()
        .filter(|authenticator| authenticator.factor == Factor::Recovery)
    {
        crate::changes::delete(account, &[codes]).await?;
        removed.push(events::Authenticator::from(codes));
    }

    Ok(removed)
}

/// When the user's address last changed or was changed back, as the PHP
/// package's `lastChangedAt()`, in seconds since the epoch.
pub(crate) async fn last_changed_at(
    account: &Account,
    config: &KeyringConfig,
) -> laravel::Result<Option<i64>> {
    let (kind, owner, attribute) = (&account.kind, account.id, &config.email);

    let rows = db::query!(
        "SELECT applied_at, reverted_at FROM keyring_pending_changes
        WHERE authenticatable_type = {kind} AND authenticatable_id = {owner}
            AND attribute = {attribute} AND applied_at IS NOT NULL"
    )
    .select()
    .await?;

    let mut latest = None;

    for row in &rows {
        for column in ["applied_at", "reverted_at"] {
            if let Some(at) = row.try_get::<Option<Timestamp>>(column)? {
                latest = latest.max(Some(at.as_second()));
            }
        }
    }

    Ok(latest)
}

/// The user's email change still waiting for confirmation, if there is
/// one, as the PHP package's `EmailChanges::pending()`.
pub async fn pending_email_change<U>(user: &U) -> laravel::Result<Option<events::EmailChange>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();

    Ok(pending(&Account::of(user, &config)?, &config)
        .await?
        .map(|change| change.event()))
}

/// Cancel the user's email changes still waiting for confirmation, as the
/// PHP package's `EmailChanges::cancel()`. Their "this wasn't me" links
/// keep working until the changes would have expired. A password reset, a
/// password change and signing out everywhere else cancel them already.
///
/// It takes the lock on the user, so a confirmation can't apply a change
/// it has just cancelled. So it can't be called from code Keyring runs
/// under that lock: [`ChangesEmails::update`](crate::ChangesEmails::update)
/// or the password actions.
pub async fn cancel_email_changes<U>(user: &U) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();

    cancel_holding(&Account::of(user, &config)?, &config).await
}

/// When the user's address last changed or was changed back, as the PHP
/// package's `EmailChanges::lastChangedAt()`: a recovery risk worth
/// weighing.
pub async fn email_last_changed_at<U>(user: &U) -> laravel::Result<Option<Timestamp>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();

    Ok(last_changed_at(&Account::of(user, &config)?, &config)
        .await?
        .and_then(|at| Timestamp::from_second(at).ok()))
}

/// Whether the address is held for someone other than `except`, while an
/// email change that replaced it can still be undone, as the PHP package's
/// `ReservedAddresses::has()`. Lookalikes a database collation would take
/// for it are held too. The application's own code that creates users or
/// changes addresses, such as an admin screen or an import, checks it
/// beside its own uniqueness check, as the PHP package's
/// `UnreservedAddress` rule does. Registration and email changes already
/// check it.
pub async fn address_reserved<U>(address: &str, except: Option<&U>) -> laravel::Result<bool>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();
    let except = except.map(|user| Account::of(user, &config)).transpose()?;

    reserved::held(address, except.as_ref(), &config).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change() -> Stored {
        Stored {
            id: "01".into(),
            owner: 1,
            value: "new@example.test".into(),
            previous_value: Some("old@example.test".into()),
            confirm_token: hash_token("confirm"),
            current_token: Some(hash_token("current")),
            revert_token: hash_token("revert"),
            confirmed_at: None,
            current_confirmed_at: None,
            applied_at: None,
            reverted_at: None,
            cancelled_at: None,
            signed_in_at: None,
            expires_at: 1_000,
            revertable_until: None,
            created_at: Some(0),
        }
    }

    #[test]
    fn tokens_are_kept_as_their_sha256() {
        // hash('sha256', 'confirm'), as the PHP package's hashToken().
        assert_eq!(
            hash_token("confirm"),
            "3f267c2ab422e502bad8e60ff9e55666ec59b725e561bf1629c48a1578a08c79"
        );
        assert!(change().matches(Token::Confirm, "confirm"));
        assert!(!change().matches(Token::Confirm, "current"));
        assert!(change().matches(Token::Current, "current"));
        assert!(!change().matches(Token::Revert, ""));
    }

    #[test]
    fn a_change_is_ready_once_every_address_that_has_to_has_confirmed() {
        let mut change = change();
        assert!(change.is_pending(999) && !change.is_pending(1_000));
        assert!(change.needs_current_confirmation());

        change.confirmed_at = Some(10);
        assert!(!change.is_ready());

        change.current_confirmed_at = Some(20);
        assert!(change.is_ready());

        change.current_token = None;
        change.current_confirmed_at = None;
        assert!(change.is_ready());
    }

    #[test]
    fn a_cancelled_change_can_be_undone_until_it_would_have_expired() {
        let mut change = change();
        assert!(change.can_revert(999));

        change.cancelled_at = Some(10);
        assert!(!change.can_revert(999));

        change.revertable_until = Some(1_000);
        assert!(change.can_revert(999));
        assert!(!change.can_revert(1_000));

        change.reverted_at = Some(20);
        assert!(!change.can_revert(999));
    }

    #[test]
    fn methods_added_since_the_session_signed_in_or_before_they_were_established_are_suspect() {
        let mut config = KeyringConfig::default();
        config.email_changes.established_after = std::time::Duration::from_secs(100);
        let mut change = change();
        change.created_at = Some(1_000);

        // Signed in long ago: what wasn't established when the change was
        // asked for.
        change.signed_in_at = Some(10);
        assert_eq!(unestablished_since(&change, &config), 10);

        change.signed_in_at = Some(950);
        assert_eq!(unestablished_since(&change, &config), 900);

        change.signed_in_at = None;
        assert_eq!(unestablished_since(&change, &config), 900);
    }
}
