//! Reading what a session proved, as the PHP package's `Assurance` enum and
//! `SessionAssurance` give it: for an integration that says how the user
//! authenticated, as an ID token's `amr`, `acr` and `auth_time`.

use std::fmt;

use laravel::session::Session;

use crate::config::KeyringConfig;
use crate::events::Verification;
use crate::login::Proof;

/// An assurance level, as the PHP package's `Assurance` enum: what NIST SP
/// 800-63B-4 calls AAL1 to AAL3, and `None` for a session that proved
/// nothing that counts. Levels compare in order, so
/// `level >= Assurance::Aal2` is [`at_least`](Self::at_least).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Assurance {
    /// Nothing that counts toward a level.
    #[default]
    None,
    /// At least one factor.
    Aal1,
    /// Two kinds of factor, one of them something the user has. An emailed
    /// code isn't a factor, so a password and a code is AAL1.
    Aal2,
    /// Two factors, one of them a key that can't leave its device and that
    /// its maker vouched for when it was added; the other that key verifying
    /// the user itself, or a password.
    Aal3,
}

impl Assurance {
    /// The highest level these verifications reach together, as the PHP
    /// package's `Assurance::of()`: by the same requirements step-up asks
    /// ([`Requirement::for_level`](crate::Requirement::for_level)), so the
    /// two never disagree.
    ///
    /// Don't use it to rebuild a session's level from what counts toward a
    /// lower one: each level lapses on its own clock, so ask
    /// [`SessionAssurance::level`] for that.
    pub fn of(verifications: &[Verification]) -> Self {
        let proofs: Vec<Proof> = verifications.iter().map(Verification::proof).collect();

        Self::from(crate::login::assurance(&proofs))
    }

    /// The level with this name, `none`, `aal1`, `aal2` or `aal3`, matched
    /// without case, as the PHP package's `Assurance::fromName()`.
    ///
    /// # Errors
    ///
    /// For a name it doesn't know, as the PHP package throws an
    /// `InvalidArgumentException`.
    pub fn from_name(name: &str) -> laravel::Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "aal1" => Ok(Self::Aal1),
            "aal2" => Ok(Self::Aal2),
            "aal3" => Ok(Self::Aal3),
            _ => Err(laravel::Error::msg(format!(
                "Unknown assurance level [{name}]."
            ))),
        }
    }

    /// Whether it's `level` or higher, as the PHP package's `atLeast()`.
    pub fn at_least(self, level: Self) -> bool {
        self >= level
    }

    /// Its number, 0 to 3, as the PHP package's enum values are, and as
    /// `keyring_sessions.assurance` keeps it.
    pub fn value(self) -> u8 {
        self as u8
    }

    /// Its name as the PHP package's enum cases have it: `None`, `AAL1`,
    /// `AAL2` or `AAL3`.
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Aal1 => "AAL1",
            Self::Aal2 => "AAL2",
            Self::Aal3 => "AAL3",
        }
    }
}

/// A level by its number: 0 is `None`, and 3 or more is AAL3.
impl From<u8> for Assurance {
    fn from(level: u8) -> Self {
        match level {
            0 => Self::None,
            1 => Self::Aal1,
            2 => Self::Aal2,
            _ => Self::Aal3,
        }
    }
}

impl From<Assurance> for u8 {
    fn from(level: Assurance) -> Self {
        level.value()
    }
}

impl fmt::Display for Assurance {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// What the signed-in user proved during this session, and when, as the
/// PHP package's `SessionAssurance`: one [`Verification`] per authenticator
/// (or factor, for one with no authenticator of its own, like the
/// password), the latest proof of each. An authenticator taken off the
/// account since stops counting.
///
/// Each level counts what was proved on its own clock
/// (`sessions.levels`), so a session can hold AAL1 after AAL2 has lapsed.
/// Report from [`level`](Self::level) and
/// [`counting_toward`](Self::counting_toward), never from
/// [`all`](Self::all), which overstates the session:
///
/// ```no_run
/// use laravel::session::Session;
/// use laravel_keyring::{Assurance, SessionAssurance};
///
/// # async fn claims(session: Session) -> laravel::Result<()> {
/// let assurance = SessionAssurance::of(&session);
/// let level = assurance.level(0).await?;
/// let proved = if level == Assurance::None {
///     Vec::new()
/// } else {
///     assurance.counting_toward(level, 0).await?
/// };
///
/// // `auth_time`: the oldest moment behind `amr`, left out when one isn't
/// // known.
/// let auth_time = proved
///     .iter()
///     .map(|verification| verification.proved_at_if_known())
///     .collect::<Option<Vec<i64>>>()
///     .and_then(|times| times.into_iter().min());
/// # let _ = auth_time;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct SessionAssurance {
    session: Session,
}

impl SessionAssurance {
    /// What the session proved: the request's `Session`, which a handler
    /// takes as an extractor.
    pub fn of(session: &Session) -> Self {
        Self {
            session: session.clone(),
        }
    }

    /// The highest level the session holds now, as the PHP package's
    /// `SessionAssurance::level()`. Given a moment, in seconds since the
    /// epoch, the highest it holds from what was proved since then alone,
    /// each level still on its own clock: a level that lapsed isn't rebuilt
    /// from what counts toward a lower one. 0 counts everything.
    ///
    /// # Errors
    ///
    /// When the database fails, looking for authenticators taken off the
    /// account.
    pub async fn level(&self, since: i64) -> laravel::Result<Assurance> {
        crate::assurance::level_since(&self.session, &config(), since)
            .await
            .map(Assurance::from)
    }

    /// What the session proved that still counts toward `level`, as the
    /// PHP package's `SessionAssurance::countingToward()`: within the
    /// level's overall limit, and since inactivity last lapsed it. Given a
    /// moment, in seconds since the epoch, only what was proved since then
    /// too.
    ///
    /// # Errors
    ///
    /// As [`level`](Self::level).
    pub async fn counting_toward(
        &self,
        level: Assurance,
        since: i64,
    ) -> laravel::Result<Vec<Verification>> {
        Ok(
            crate::assurance::counting_toward(&self.session, &config(), level.value())
                .await?
                .iter()
                .filter(|proof| proof.at >= since)
                .map(Verification::from)
                .collect(),
        )
    }

    /// Every verification in the session, those that no longer count
    /// toward any level among them, such as a code proved a day ago, as the
    /// PHP package's `SessionAssurance::all()`. Only an authenticator taken
    /// off the account is left out.
    ///
    /// # Errors
    ///
    /// As [`level`](Self::level).
    pub async fn all(&self) -> laravel::Result<Vec<Verification>> {
        Ok(crate::assurance::all(&self.session)
            .await?
            .iter()
            .map(Verification::from)
            .collect())
    }
}

fn config() -> KeyringConfig {
    laravel::config().section::<KeyringConfig>().clone()
}
