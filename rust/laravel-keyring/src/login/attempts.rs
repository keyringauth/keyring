//! Attempts, as the PHP package's `Attempt` and `AttemptStore` keep them in
//! the session: a sign in that proved its password and waits for a second
//! factor (a pending login), or a confirm (step-up) in progress, each under
//! a session key of its own, with the [`Requirement`] it has to meet.
//!
//! It's stored as JSON encrypted with the application key, even where the
//! session already is, so a session store that leaks doesn't give away what
//! a sign in has proved. It lasts `pending_logins` (ten minutes) from the
//! password, and ends early when the user is gone, their password or
//! address changed, or an authenticator it proved was taken off the
//! account.

use std::collections::BTreeMap;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::db;
use laravel::session::Session;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::authenticators::Authenticator;
use super::confirming::{Confirming, Confirms};
use super::factor::{Factor, Proof};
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
pub(crate) struct Attempt {
    /// 40 random characters, which every copy of the session that holds it
    /// shares: where a factor keeps what it sent for this sign in.
    pub id: String,
    #[serde(default)]
    pub purpose: Purpose,
    pub guard: String,
    pub user_id: i64,
    /// When it ends, in seconds since the epoch.
    pub expires_at: i64,
    /// The user ticked "remember me" with the first factor.
    pub remember: bool,
    /// The user ticked "don't ask again on this device", at any step.
    #[serde(default)]
    pub trust_device: bool,
    /// The user's device for this browser, by its ID, as the steps after
    /// the first factor found it (the PHP package's `ResolveDevice`): `None`
    /// for a browser the account hasn't signed in from. The policy is shown
    /// it as it is when it's asked, trusted or not.
    #[serde(default)]
    pub device: Option<String>,
    /// Whether the device has been looked for.
    #[serde(default)]
    pub device_resolved: bool,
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
    /// again.
    #[serde(default)]
    pub exhausted: bool,
    /// What it has to meet. A sign in's is the policy's, asked again with
    /// each answer (the `DetermineRequirement` step); a confirm's is what
    /// the step-up asked for, and stays.
    #[serde(default = "Requirement::aal2", deserialize_with = "requirement")]
    pub requirement: Requirement,
    /// How many of the verifications it started with: what a confirm built
    /// on. The rest were proved during the attempt.
    #[serde(default)]
    pub carried: usize,
    /// What the risk signals found when the first factor was proved, so a
    /// sign in is assessed once, as the PHP package's `Attempt::$risk`.
    #[serde(default)]
    pub risk: Option<Vec<crate::risk::Finding>>,
    /// Risk asked for another factor: the requirement is at least what a
    /// second factor would give, as far as the user can give it.
    #[serde(default)]
    pub step_up: bool,
    /// What a confirm is for, when it checks against what the account counts
    /// on, as the PHP package's `Attempt::$confirms`. `None` for sign-in
    /// attempts and uncounted level step-ups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirms: Option<Confirms>,
    /// Stands in for the user's password hash and address, so a password
    /// or address changed since ends the sign in. Taken from the user the password check returned,
    /// after any rehash.
    credentials: String,
}

impl Attempt {
    /// An attempt for `purpose` by `user`, which has to meet `requirement`,
    /// with what's been `proved` so far: the password for a sign in, what still
    /// counts toward a level confirm (marked via `carried`), or nothing for a
    /// fresh confirm.
    pub fn start<U>(
        purpose: Purpose,
        user: &U,
        requirement: Requirement,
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
            purpose,
            guard: config.guard.clone(),
            user_id: user.auth_id().to_i64()?,
            expires_at: now.saturating_add(keep_for),
            remember: false,
            trust_device: false,
            device: None,
            device_resolved: false,
            verifications: proved,
            state: Map::new(),
            presented: BTreeMap::new(),
            exhausted: false,
            requirement,
            carried: 0,
            risk: None,
            step_up: false,
            confirms: None,
            credentials: credentials(user),
        })
    }

    /// The authenticators that would bring it closer to its requirement, in
    /// the order they're offered.
    pub fn options<'a>(
        &self,
        authenticators: &'a [Authenticator],
        changed_at: Option<i64>,
        config: &KeyringConfig,
    ) -> Vec<&'a Authenticator> {
        match self.confirms {
            Some(confirms) => Confirming::new(authenticators, changed_at, config).options(
                &self.requirement,
                &self.verifications,
                confirms,
            ),
            None => {
                self.requirement
                    .options(&self.verifications, authenticators, config, self.purpose)
            }
        }
    }

    /// Whether what it has proved meets its requirement.
    pub fn complete(
        &self,
        authenticators: &[Authenticator],
        changed_at: Option<i64>,
        config: &KeyringConfig,
    ) -> bool {
        match self.confirms {
            Some(confirms) => Confirming::new(authenticators, changed_at, config).is_met(
                &self.requirement,
                &self.verifications,
                confirms,
            ),
            None => self.requirement.is_met_by(&self.verifications),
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

/// A sign in kept before attempts kept their requirement has none (`null`).
/// Its requirement is determined again before it's used, so the policy's
/// strictest stands in until then, and such a sign in carries on.
fn requirement<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Requirement, D::Error> {
    Ok(Option::<Requirement>::deserialize(deserializer)?.unwrap_or_else(Requirement::aal2))
}

/// What stands in for the user's credentials: a SHA-256 of their password
/// hash and their address, as the PHP package's `AttemptStore` takes it.
/// The address is the one the email changes action reads, or the one the
/// user type verifies; a user type with neither has none Keyring can read,
/// and only the password counts.
pub(crate) fn credentials<U: Authenticatable>(user: &U) -> String {
    let hash = user.auth_password().map_or("", |hash| hash.as_str());
    let address = crate::actions::address_now(user)
        .map(|address| crate::login::normalise_username(&address))
        .unwrap_or_default();

    hex::encode(Sha256::digest(format!("{hash}|{address}").as_bytes()))
}

/// Keep the attempt in the session under its purpose's key, replacing any
/// there was.
pub(crate) fn save(session: &Session, attempt: &Attempt) -> laravel::Result<()> {
    session.put(attempt.purpose.key(), laravel::crypt::encrypt(attempt)?);

    Ok(())
}

/// Forget the pending login, as starting a sign in does, and a pending
/// email sign-in with it.
pub(crate) fn forget(session: &Session) {
    forget_for(session, Purpose::Login);
    super::email_sign_in::forget(session);
}

pub(crate) fn forget_for(session: &Session, purpose: Purpose) {
    session.forget(purpose.key());
}

/// The attempt for `purpose` in the session and its user, unless it can't
/// be read back (the key changed, or it isn't Keyring's), it expired, it
/// started under another guard, its user is gone, their password or
/// address changed since, an authenticator it proved is no longer on the
/// account, or the user may no longer sign in
/// ([`allows_sign_in`](crate::verification::allows_sign_in)), as the PHP
/// package's `AttemptStore::stillStands()`. A confirm also has to be the
/// signed-in user's (`signed_in`, their ID). One that doesn't stand is
/// forgotten, and answered as one that expired.
pub(crate) async fn current_for<P>(
    session: &Session,
    purpose: Purpose,
    signed_in: Option<i64>,
    users: &P,
    config: &KeyringConfig,
    now: i64,
) -> laravel::Result<Option<(Attempt, P::User)>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let Some(payload) = session.get::<String>(purpose.key()) else {
        // Something else under the key isn't an attempt.
        forget_for(session, purpose);

        return Ok(None);
    };

    let found = match laravel::crypt::decrypt::<Attempt>(&payload) {
        Ok(attempt)
            if attempt.purpose == purpose
                && (purpose == Purpose::Login || signed_in == Some(attempt.user_id)) =>
        {
            still_stands(attempt, users, session, config, now).await?
        }
        _ => None,
    };

    if found.is_none() {
        forget_for(session, purpose);
    }

    Ok(found)
}

async fn still_stands<P>(
    attempt: Attempt,
    users: &P,
    session: &Session,
    config: &KeyringConfig,
    now: i64,
) -> laravel::Result<Option<(Attempt, P::User)>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    if attempt.expired(now) || attempt.guard != config.guard {
        return Ok(None);
    }

    let Some(user) = users.find(&IntegerId::from_i64(attempt.user_id)?).await? else {
        return Ok(None);
    };

    // Compared in constant time: it's a hash, but of the password's hash.
    let same = bool::from(
        attempt
            .credentials
            .as_bytes()
            .ct_eq(credentials(&user).as_bytes()),
    );

    if !same || !keeps_its_authenticators(&attempt.verifications, attempt.user_id, config).await? {
        return Ok(None);
    }

    // Banned, say, since the first factor: no challenge page, no codes
    // sent, and nothing single use spent on a sign in that can't finish.
    if !crate::verification::allows_sign_in(&user, Some(session)).await? {
        return Ok(None);
    }

    Ok(Some((attempt, user)))
}

/// Whether every authenticator in `proved` is still on the account of the
/// user with the ID `user`, as the PHP package's `keepsItsAuthenticators()`:
/// one taken off since counts for nothing.
pub(crate) async fn keeps_its_authenticators(
    proved: &[Proof],
    user: i64,
    config: &KeyringConfig,
) -> laravel::Result<bool> {
    let ids: Vec<&str> = proved
        .iter()
        .filter_map(|proof| proof.authenticator.as_deref())
        .collect();

    if ids.is_empty() {
        return Ok(true);
    }

    let kind = &config.authenticatable_type;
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_sign_in_kept_without_its_requirement_still_reads_back() {
        let kept = json!({
            "id": "x",
            "purpose": "login",
            "guard": "web",
            "user_id": 1,
            "expires_at": 0,
            "remember": false,
            "verifications": [],
            "requirement": null,
            "credentials": "",
        });

        let attempt: Attempt = serde_json::from_value(kept.clone()).unwrap();
        assert_eq!(attempt.requirement, Requirement::aal2());

        let mut older = kept;
        older.as_object_mut().unwrap().remove("requirement");
        let attempt: Attempt = serde_json::from_value(older).unwrap();
        assert_eq!(attempt.requirement, Requirement::aal2());
    }

    #[test]
    fn added_returns_only_proofs_after_carried() {
        let carried = Proof {
            at: 100,
            ..Proof::by(Factor::Totp, "app")
        };
        let added = Proof {
            at: 200,
            authenticated_at: Some(Proof::UNKNOWN),
            ..Proof::by(Factor::Sso, "link")
        };
        let kept = json!({
            "id": "x",
            "purpose": "confirm",
            "guard": "web",
            "user_id": 1,
            "expires_at": 0,
            "remember": false,
            "verifications": [carried, added],
            "carried": 1,
            "requirement": null,
            "credentials": "",
        });

        let attempt: Attempt = serde_json::from_value(kept).unwrap();
        assert_eq!(attempt.added().len(), 1);
        assert_eq!(attempt.added()[0].factor, Factor::Sso);
        assert_eq!(attempt.added()[0].proved_at(), 0);
    }
}
