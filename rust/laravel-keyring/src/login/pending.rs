//! A pending login: a sign in that proved its password and waits for a
//! second factor, kept in the session as the PHP package's `Attempt` and
//! `AttemptStore` keep it. A confirm (step-up) in progress is kept the same
//! way, under a session key of its own, with the requirement it has to meet.
//!
//! It's stored as JSON encrypted with the application key, even where the
//! session already is, so a session store that leaks doesn't give away what
//! a sign in has proved. It lasts `pending_logins` (ten minutes) from the
//! password, and ends early when the user is gone, their password changed,
//! or an authenticator it proved was taken off the account.

use std::collections::BTreeMap;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::db;
use laravel::session::Session;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::authenticators::Authenticator;
use super::factor::{Factor, Proof, next_factor};
use super::requirement::Requirement;
use crate::config::KeyringConfig;
use crate::user::IntegerId;

/// What an attempt is for, as the PHP package's `Purpose`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Purpose {
    /// A sign in waiting for its second factor.
    #[default]
    Login,
    /// A signed-in user proving who they are again.
    Confirm,
}

impl Purpose {
    /// The session key its attempt is kept under: the PHP package's
    /// `AttemptStore::key()`. Each purpose has its own, so what one keeps,
    /// such as a passkey's options, can never answer the other.
    pub fn key(self) -> &'static str {
        match self {
            Self::Login => "keyring.attempt.login",
            Self::Confirm => "keyring.attempt.confirm",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PendingLogin {
    /// 40 random characters, which every copy of the session that holds it
    /// shares: where a factor keeps what it sent for this sign in.
    pub id: String,
    #[serde(default)]
    pub purpose: Purpose,
    pub guard: String,
    pub user_id: i64,
    /// When it ends, in seconds since the epoch.
    pub expires_at: i64,
    pub remember: bool,
    /// What it has proved so far, the password first.
    pub verifications: Vec<Proof>,
    /// What a factor keeps between showing its challenge and checking the
    /// answer, by factor, such as a passkey's options. Nothing that has to
    /// be used once belongs here alone: an earlier copy of the session
    /// brings it back.
    #[serde(default)]
    pub state: Map<String, Value>,
    /// Which authenticator the challenge page last showed, by factor.
    #[serde(default)]
    pub presented: BTreeMap<String, String>,
    /// Whether a sent code ran out of guesses, so the user has to start
    /// again. No factor ported yet sends codes.
    #[serde(default)]
    pub exhausted: bool,
    /// What a confirm has to meet. `None` for a sign in, which the default
    /// policy decides.
    #[serde(default)]
    pub requirement: Option<Requirement>,
    /// How many of the verifications it started with: what a confirm built
    /// on. The rest were proved during the attempt.
    #[serde(default)]
    pub carried: usize,
    /// Stands in for the user's password hash, so a password changed since
    /// ends the sign in. Taken from the user the password check returned,
    /// after any rehash.
    credentials: String,
}

impl PendingLogin {
    pub fn start<U>(
        user: &U,
        proved: Vec<Proof>,
        config: &KeyringConfig,
        now: i64,
    ) -> laravel::Result<Self>
    where
        U: Authenticatable,
        U::Id: IntegerId,
    {
        let keep_for = i64::try_from(config.pending_logins.as_secs()).unwrap_or(i64::MAX);

        Ok(Self {
            id: laravel::str::random(40),
            purpose: Purpose::Login,
            guard: config.guard.clone(),
            user_id: user.auth_id().to_i64()?,
            expires_at: now.saturating_add(keep_for),
            remember: false,
            verifications: proved,
            state: Map::new(),
            presented: BTreeMap::new(),
            exhausted: false,
            requirement: None,
            carried: 0,
            credentials: credentials(user),
        })
    }

    /// A confirm for the signed-in user, which has to meet `requirement`,
    /// asked afresh.
    pub fn confirm<U>(
        user: &U,
        requirement: Requirement,
        config: &KeyringConfig,
        now: i64,
    ) -> laravel::Result<Self>
    where
        U: Authenticatable,
        U::Id: IntegerId,
    {
        Ok(Self {
            purpose: Purpose::Confirm,
            requirement: Some(requirement),
            ..Self::start(user, Vec::new(), config, now)?
        })
    }

    /// The authenticators that would bring it closer to done, in the order
    /// they're offered: for a sign in, the default policy's, and for a
    /// confirm, its requirement's.
    pub fn options<'a>(
        &self,
        authenticators: &'a [Authenticator],
        config: &KeyringConfig,
    ) -> Vec<&'a Authenticator> {
        match &self.requirement {
            Some(requirement) => requirement.options(&self.verifications, authenticators, config),
            None => super::challenge::options(&self.verifications, authenticators),
        }
    }

    /// Whether what it has proved is enough.
    pub fn complete(&self, authenticators: &[Authenticator]) -> bool {
        match &self.requirement {
            Some(requirement) => requirement.is_met_by(&self.verifications),
            None => {
                let enrolled: Vec<Factor> = authenticators
                    .iter()
                    .filter(|authenticator| authenticator.usable())
                    .map(|authenticator| authenticator.factor.clone())
                    .collect();

                next_factor(&self.verifications, &enrolled).is_none()
            }
        }
    }

    /// What it proved itself, without what it started with.
    pub fn added(&self) -> &[Proof] {
        self.verifications.get(self.carried..).unwrap_or_default()
    }

    pub fn expired(&self, now: i64) -> bool {
        self.expires_at < now
    }

    /// Note a factor proved, and forget what it kept and what was shown for
    /// it.
    pub fn record(&mut self, proof: Proof) {
        self.state.remove(proof.factor.key());
        self.presented.remove(proof.factor.key());
        self.verifications.push(proof.proved_now());
    }

    /// Remember which authenticator the challenge page showed for a factor.
    pub fn present(&mut self, factor: &Factor, id: &str) {
        self.presented
            .insert(factor.key().to_owned(), id.to_owned());
    }

    pub fn presented(&self, factor: &Factor) -> Option<&str> {
        self.presented.get(factor.key()).map(String::as_str)
    }
}

/// What stands in for the user's credentials: a SHA-256 of their password
/// hash. The PHP package adds the email address, which laravel-rust's
/// `Authenticatable` doesn't give, and email changes aren't ported.
fn credentials<U: Authenticatable>(user: &U) -> String {
    let hash = user.auth_password().map_or("", |hash| hash.as_str());

    hex::encode(Sha256::digest(format!("{hash}|").as_bytes()))
}

/// Keep the attempt in the session under its purpose's key, replacing any
/// there was.
pub(crate) fn save(session: &Session, pending: &PendingLogin) -> laravel::Result<()> {
    session.put(pending.purpose.key(), laravel::crypt::encrypt(pending)?);

    Ok(())
}

/// Forget the pending login.
pub(crate) fn forget(session: &Session) {
    forget_for(session, Purpose::Login);
}

pub(crate) fn forget_for(session: &Session, purpose: Purpose) {
    session.forget(purpose.key());
}

/// The attempt for `purpose` in the session and its user, unless it can't
/// be read back (the key changed, or it isn't Keyring's), it expired, it
/// started under another guard, its user is gone, their password changed
/// since, or an authenticator it proved is no longer on the account. A
/// confirm also has to be the signed-in user's (`signed_in`, their ID). One
/// that doesn't stand is forgotten.
pub(crate) async fn current_for<P>(
    session: &Session,
    purpose: Purpose,
    signed_in: Option<i64>,
    users: &P,
    config: &KeyringConfig,
    now: i64,
) -> laravel::Result<Option<(PendingLogin, P::User)>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let Some(payload) = session.get::<String>(purpose.key()) else {
        // Something else under the key isn't an attempt.
        forget_for(session, purpose);

        return Ok(None);
    };

    let found = match laravel::crypt::decrypt::<PendingLogin>(&payload) {
        Ok(pending)
            if pending.purpose == purpose
                && (purpose == Purpose::Login || signed_in == Some(pending.user_id)) =>
        {
            still_stands(pending, users, config, now).await?
        }
        _ => None,
    };

    if found.is_none() {
        forget_for(session, purpose);
    }

    Ok(found)
}

async fn still_stands<P>(
    pending: PendingLogin,
    users: &P,
    config: &KeyringConfig,
    now: i64,
) -> laravel::Result<Option<(PendingLogin, P::User)>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    if pending.expired(now) || pending.guard != config.guard {
        return Ok(None);
    }

    let Some(user) = users.find(&IntegerId::from_i64(pending.user_id)?).await? else {
        return Ok(None);
    };

    // Compared in constant time: it's a hash, but of the password's hash.
    let same = bool::from(
        pending
            .credentials
            .as_bytes()
            .ct_eq(credentials(&user).as_bytes()),
    );

    if !same || !keeps_its_authenticators(&pending, config).await? {
        return Ok(None);
    }

    Ok(Some((pending, user)))
}

/// Whether every authenticator the pending login has proved is still on
/// the account: one taken off since counts for nothing.
async fn keeps_its_authenticators(
    pending: &PendingLogin,
    config: &KeyringConfig,
) -> laravel::Result<bool> {
    let ids: Vec<&str> = pending
        .verifications
        .iter()
        .filter_map(|proof| proof.authenticator.as_deref())
        .collect();

    if ids.is_empty() {
        return Ok(true);
    }

    let (kind, user) = (&config.authenticatable_type, pending.user_id);
    let found = db::query!(
        "SELECT COUNT(DISTINCT id) FROM keyring_authenticators
        WHERE authenticatable_type = {kind} AND authenticatable_id = {user}
            AND confirmed_at IS NOT NULL AND id IN ({...ids})"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);

    let distinct = ids.iter().collect::<std::collections::BTreeSet<_>>().len();

    Ok(usize::try_from(found).is_ok_and(|found| found == distinct))
}
