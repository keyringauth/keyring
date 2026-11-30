//! Signing in, as a pipeline of steps in Keyring's own code that ends in
//! `Auth::login`.
//!
//! laravel-rust's `Auth::login` signs the user in at once, with no hook
//! before it, so Keyring decides everything first: the rate limits, the
//! password, and whether the policy wants another factor. Only an
//! [`Outcome::Authenticated`] reaches `Auth::login`. An
//! [`Outcome::Challenge`] is where a second factor's challenge step will
//! start, with what's been proved so far.

pub mod factor;
pub mod throttle;

use std::net::IpAddr;
use std::time::Duration;

use laravel::auth::{Auth, Authenticatable};
use laravel::db;
use laravel::hash::Password;

pub use self::factor::{Factor, Proof, next_factor};
use crate::config::KeyringConfig;
use crate::sessions::Owner;

/// What a sign-in form sent, once validated.
#[derive(Debug)]
pub struct Credentials {
    /// The username, normalised with [`normalise_username`].
    pub username: String,
    pub password: Password,
}

impl Credentials {
    pub fn new(username: &str, password: impl Into<Password>) -> Self {
        Self {
            username: normalise_username(username),
            password: password.into(),
        }
    }
}

/// Usernames are matched without regard to case or the spaces around them,
/// as the PHP package matches them, so `Taylor@Example.com ` is the account
/// `taylor@example.com`. The user provider then finds that exact name.
pub fn normalise_username(username: &str) -> String {
    username.trim().to_lowercase()
}

/// Where a sign in got to.
#[derive(Debug)]
pub enum Outcome<U> {
    /// The user proved enough: sign them in.
    Authenticated(U),
    /// The user proved their password, and the policy asks for `factor` next.
    Challenge {
        user: U,
        proved: Vec<Proof>,
        factor: Factor,
    },
    /// Nobody is signed in.
    Refused(Refusal),
}

/// Why a sign in was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The username and password don't match an account. A wrong password
    /// and a name nobody has are refused alike.
    Credentials,
    /// Too many attempts for the account or the address. The next is
    /// allowed after this long.
    Throttled(Duration),
}

impl Refusal {
    /// The status the refusal answers with.
    pub fn status(&self) -> u16 {
        match self {
            Self::Credentials => 422,
            Self::Throttled(_) => 429,
        }
    }

    /// The message on the username field.
    pub fn message(&self) -> String {
        match self {
            Self::Credentials => "These credentials do not match our records.".to_owned(),
            Self::Throttled(wait) => {
                let seconds = wait.as_millis().div_ceil(1000).max(1);
                let unit = if seconds == 1 { "second" } else { "seconds" };
                format!("Too many login attempts. Please try again in {seconds} {unit}.")
            }
        }
    }
}

/// Run a password sign in up to the point of signing in. Nothing here
/// changes the session: the caller signs the user in for an
/// [`Outcome::Authenticated`], and answers the others.
pub async fn attempt<U: Authenticatable>(
    auth: &Auth<U>,
    config: &KeyringConfig,
    credentials: &Credentials,
    ip: IpAddr,
) -> laravel::Result<Outcome<U>> {
    if let Some(wait) = throttle::attempt(&credentials.username, ip, &config.limits).await? {
        return Ok(Outcome::Refused(Refusal::Throttled(wait)));
    }

    // Auth::validate takes as long for a name nobody has as for a wrong
    // password, and the caller's timebox evens out the rest.
    let Some(user) = auth
        .validate(&credentials.username, &credentials.password)
        .await?
    else {
        return Ok(Outcome::Refused(Refusal::Credentials));
    };

    let proved = vec![Proof::new(Factor::Password)];
    let owner = Owner::new(&serde_json::to_value(user.auth_id())?, &config.user_type);
    let enrolled = enrolled_factors(&owner).await?;

    Ok(match next_factor(&proved, &enrolled) {
        None => Outcome::Authenticated(user),
        Some(factor) => Outcome::Challenge {
            user,
            proved,
            factor,
        },
    })
}

/// The user's confirmed authenticators' factors, their default first.
async fn enrolled_factors(owner: &Owner) -> laravel::Result<Vec<Factor>> {
    let (kind, id) = (&owner.kind, &owner.id);

    // authenticatable_id is a number, as the PHP package's morphs make it,
    // so an ID that is one is compared as one: PostgreSQL won't compare a
    // bigint with text.
    let rows = match id.parse::<i64>() {
        Ok(id) => db::query!(
            "SELECT factor FROM keyring_authenticators
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND confirmed_at IS NOT NULL
            ORDER BY is_default DESC, created_at ASC"
        )
        .select()
        .await?,
        Err(_) => db::query!(
            "SELECT factor FROM keyring_authenticators
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND confirmed_at IS NOT NULL
            ORDER BY is_default DESC, created_at ASC"
        )
        .select()
        .await?,
    };

    rows.iter()
        .map(|row| Ok(Factor::from_key(&row.try_get::<String>("factor")?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames_are_matched_without_case_or_surrounding_spaces() {
        assert_eq!(
            normalise_username("  Taylor@Example.COM "),
            "taylor@example.com"
        );
    }

    #[test]
    fn credentials_hold_the_normalised_username() {
        assert_eq!(Credentials::new("A@B.TEST", "secret").username, "a@b.test");
    }

    #[test]
    fn wrong_credentials_are_a_422_and_too_many_attempts_a_429() {
        assert_eq!(Refusal::Credentials.status(), 422);
        assert_eq!(Refusal::Throttled(Duration::from_secs(12)).status(), 429);
    }

    #[test]
    fn a_throttled_sign_in_says_how_long_to_wait_in_whole_seconds() {
        let message = Refusal::Throttled(Duration::from_millis(11_200)).message();

        assert_eq!(
            message,
            "Too many login attempts. Please try again in 12 seconds."
        );
    }

    #[test]
    fn a_throttled_sign_in_never_says_to_wait_no_time_at_all() {
        let message = Refusal::Throttled(Duration::ZERO).message();

        assert_eq!(
            message,
            "Too many login attempts. Please try again in 1 second."
        );
    }
}
