//! A pending email sign-in, as the PHP package keeps it in the session
//! under `keyring.email_sign_in`: the address a code was asked for, and the account it
//! found, if any, while the code is typed. Kept as JSON encrypted with the
//! application key, as a pending login is, for `pending_logins`.
//!
//! An address with no account, or one that can't sign in by email, gets one
//! too, with no user: the answer and what the session holds look the same,
//! and nothing is sent.

use laravel::notification::ReceivesMail;
use laravel::session::Session;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::KeyringConfig;

/// The session key, as the PHP package's.
const KEY: &str = "keyring.email_sign_in";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Pending {
    /// 40 random characters: where its code and wrong guesses are kept, as
    /// a pending login's ID is. Asking again for the same address keeps
    /// it, so the guesses carry on.
    pub id: String,
    /// The account the address found, if it may sign in by email, by its
    /// ID as JSON (`null` for none), padded to [`USER_WIDTH`]: the same
    /// length with an account or without, so a session the browser holds
    /// itself (the cookie driver) doesn't say which.
    pub user: String,
    pub guard: String,
    /// The address typed, normalized as a username is.
    pub address: String,
    /// What stands in for the account's password hash and address when it
    /// was found, so a change since ends the sign in, or as many random hex
    /// digits for an address with no account.
    pub credentials: String,
    /// A SHA-256 of the address the code was mailed to, normalized as a
    /// username is ([`Pending::mailed_to`]), or as many random hex digits
    /// for an address with no account. The address typed may find the
    /// account by something else, such as a handle, so this is what says
    /// the mail still goes where the code went. Empty in a sign in kept
    /// before it was, which then never signs in.
    #[serde(default)]
    pub mailed: String,
    /// When the last code asked for runs out, in seconds since the epoch.
    pub code_expires_at: i64,
    /// When the sign in ends, in seconds since the epoch.
    pub expires_at: i64,
}

/// How wide the user's ID is kept, as padded JSON: wider than any ID a
/// users table holds, as the PHP package's `USER_WIDTH`.
const USER_WIDTH: usize = 64;

impl Pending {
    pub(crate) fn expired(&self, now: i64) -> bool {
        self.expires_at < now
    }

    /// The user's ID, kept as [`Pending::user`] keeps it.
    pub(crate) fn user_field(user: Option<i64>) -> String {
        let json = user.map_or_else(|| "null".to_owned(), |id| id.to_string());

        format!("{json:<USER_WIDTH$}")
    }

    /// The account it's for, if it found one that may sign in by email.
    pub(crate) fn user_id(&self) -> Option<i64> {
        serde_json::from_str::<Option<i64>>(self.user.trim())
            .ok()
            .flatten()
    }

    /// A SHA-256, in hex, of the address mail to the user goes to, normalized
    /// as a username is. Empty for a user with none.
    pub(crate) fn mailed_to<U: ReceivesMail>(user: &U) -> String {
        user.mail_address().map_or_else(String::new, |address| {
            hex::encode(Sha256::digest(
                crate::login::normalise_username(address.email()).as_bytes(),
            ))
        })
    }

    /// Credentials no account has, for an address with no account: as long
    /// as a real one, a SHA-256 in hex.
    pub(crate) fn no_credentials() -> laravel::Result<String> {
        let mut bytes = [0_u8; 32];
        getrandom::fill(&mut bytes).map_err(|error| laravel::Error::msg(error.to_string()))?;

        Ok(hex::encode(bytes))
    }
}

/// Keep it in the session, replacing any there was.
pub(crate) fn save(session: &Session, pending: &Pending) -> laravel::Result<()> {
    session.put(KEY, laravel::crypt::encrypt(pending)?);

    Ok(())
}

pub(crate) fn forget(session: &Session) {
    session.forget(KEY);
}

/// The pending email sign-in in the session, unless it can't be read back,
/// it expired or it started under another guard: one that doesn't stand is
/// forgotten.
pub(crate) fn current(session: &Session, config: &KeyringConfig, now: i64) -> Option<Pending> {
    let pending = session
        .get::<String>(KEY)
        .and_then(|payload| laravel::crypt::decrypt::<Pending>(&payload).ok())
        .filter(|pending| !pending.expired(now) && pending.guard == config.guard);

    if pending.is_none() && session.has(KEY) {
        forget(session);
    }

    pending
}
