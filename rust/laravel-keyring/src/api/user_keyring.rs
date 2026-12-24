//! A user's sign-in methods as the application's own code asks about them,
//! the PHP package's `UserKeyring` (`$user->keyring`, `Keyring::for()`).

use laravel::auth::Authenticatable;

use crate::config::KeyringConfig;
use crate::events::Verification;
use crate::login::authenticators::{self, Authenticator};
use crate::login::keyring;
use crate::login::requirement::answers;
use crate::login::{Category, Factor, Proof, Requirement};
use crate::user::IntegerId;

/// One of the user's confirmed sign-in methods, as [`UserKeyring`] lists
/// them: the PHP package's `Authenticator` model without its secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyringAuthenticator {
    /// The row's ID, or `None` for one with no row of its own, the
    /// password.
    pub id: Option<String>,
    /// Its factor's key, such as `totp`.
    pub factor: String,
    pub name: String,
    pub is_default: bool,
    /// When it was added, in seconds since the epoch (for the password,
    /// when a first one was set from a session, if one was).
    pub created_at: Option<i64>,
    /// When it last signed the user in or confirmed a change.
    pub last_used_at: Option<i64>,
}

/// The user's confirmed sign-in methods, the password among them, as the
/// PHP package's `UserKeyring`: what they are, and what they could prove.
/// It's what they were when [`UserKeyring::of()`] loaded them: load it
/// again after changing them, as the PHP package's `refresh()`.
#[derive(Debug, Clone)]
pub struct UserKeyring {
    authenticators: Vec<Authenticator>,
    changed_at: Option<i64>,
    config: KeyringConfig,
}

impl UserKeyring {
    /// The user's keyring, as `$user->keyring` or `Keyring::for($user)`.
    ///
    /// # Errors
    ///
    /// When the user's ID isn't an integer Keyring can store, or the
    /// database fails.
    pub async fn of<U>(user: &U) -> laravel::Result<Self>
    where
        U: Authenticatable,
        U::Id: IntegerId,
    {
        let config = crate::config::current();
        let user_id = user.auth_id().to_i64()?;
        let authenticators =
            authenticators::load(&config, user_id, crate::passwords::has_password(user)).await?;
        let changed_at = authenticators::changed_at(&config, user_id).await?;

        Ok(Self {
            authenticators,
            changed_at,
            config,
        })
    }

    fn with(&self, authenticators: Vec<Authenticator>) -> Self {
        Self {
            authenticators,
            changed_at: self.changed_at,
            config: self.config.clone(),
        }
    }

    fn present(authenticator: &Authenticator) -> KeyringAuthenticator {
        KeyringAuthenticator {
            id: (!authenticator.is_virtual()).then(|| authenticator.id.clone()),
            factor: authenticator.factor.key().to_owned(),
            name: authenticator.name.clone(),
            is_default: authenticator.is_default,
            created_at: authenticator.created_at,
            last_used_at: authenticator.last_used_at,
        }
    }

    /// Every confirmed authenticator, the default first, then by the
    /// factor's priority, as `all()`.
    pub fn all(&self) -> Vec<KeyringAuthenticator> {
        self.authenticators.iter().map(Self::present).collect()
    }

    /// The authenticator offered first for an extra factor: the default, or
    /// the first one a challenge can ask for, as `default()`.
    pub fn default_authenticator(&self) -> Option<KeyringAuthenticator> {
        let eligible = |authenticator: &&Authenticator| {
            !authenticator.is_virtual()
                && authenticator.usable()
                && answers(
                    authenticator,
                    crate::login::attempts::Purpose::Login,
                    &self.config,
                )
        };

        self.authenticators
            .iter()
            .find(|authenticator| authenticator.is_default && eligible(authenticator))
            .or_else(|| self.authenticators.iter().find(eligible))
            .map(Self::present)
    }

    /// One factor's authenticators, as `of()`.
    pub fn of_factor(&self, factor: &str) -> Vec<KeyringAuthenticator> {
        self.authenticators
            .iter()
            .filter(|authenticator| authenticator.factor.key() == factor)
            .map(Self::present)
            .collect()
    }

    /// The authenticator with the ID, as `find()`.
    pub fn find(&self, id: &str) -> Option<KeyringAuthenticator> {
        self.authenticators
            .iter()
            .find(|authenticator| !authenticator.is_virtual() && authenticator.id == id)
            .map(Self::present)
    }

    /// The keys of the factors the user has authenticators for that the
    /// application doesn't have, as `unregistered()`: Keyring can't check
    /// those, so it won't sign the user in without them.
    pub fn unregistered(&self) -> Vec<String> {
        let mut keys: Vec<String> = Vec::new();

        for authenticator in &self.authenticators {
            let key = authenticator.factor.key().to_owned();

            if !self.config.registers(&authenticator.factor) && !keys.contains(&key) {
                keys.push(key);
            }
        }

        keys
    }

    /// Whether any of them proves the kind of factor, as `has()`.
    pub fn has(&self, category: Category) -> bool {
        self.authenticators.iter().any(|authenticator| {
            authenticator.usable()
                && keyring::would_prove(authenticator, &self.config)
                    .categories()
                    .contains(&category)
        })
    }

    /// Whether the user has a real second factor, as `hasSecondFactor()`:
    /// recovery codes aren't one to rely on, and an emailed code isn't a
    /// factor at all.
    pub fn has_second_factor(&self) -> bool {
        keyring::has_second_factor(&self.authenticators, &self.config)
    }

    /// Whether the user has a factor recovery codes can stand in for, as
    /// `hasFactorToRecover()`.
    pub fn has_factor_to_recover(&self) -> bool {
        keyring::has_factor_to_recover(&self.authenticators)
    }

    /// Whether the user has any recovery codes left, as
    /// `hasRecoveryCodes()`.
    pub fn has_recovery_codes(&self) -> bool {
        keyring::has_recovery_codes(&self.authenticators)
    }

    /// Whether a recovery code has been used since the set was made, so the
    /// application should ask the user to make a new one, as
    /// `shouldReplaceRecoveryCodes()`.
    pub fn should_replace_recovery_codes(&self) -> bool {
        self.authenticators.iter().any(|authenticator| {
            authenticator.factor == Factor::Recovery
                && authenticator
                    .meta
                    .get(crate::login::recovery::USED_AT)
                    .is_some_and(|used| !used.is_null())
        })
    }

    /// The keyring without recovery codes, as `withoutFallbacks()`.
    #[must_use]
    pub fn without_fallbacks(&self) -> Self {
        self.with(keyring::without_fallbacks(&self.authenticators))
    }

    /// Whether the account has had the authenticator long enough to count
    /// on it (`authenticator_changes.established_after`), by its ID, or the
    /// factor's key for the password, as `isEstablished()`. `false` for one
    /// it doesn't have.
    pub fn is_established(&self, id: &str) -> bool {
        self.authenticators
            .iter()
            .find(|authenticator| authenticator.id == id)
            .is_some_and(|authenticator| keyring::is_established(authenticator, &self.config))
    }

    /// The keyring without what isn't established yet, as `established()`.
    #[must_use]
    pub fn established(&self) -> Self {
        self.with(keyring::established(&self.authenticators, &self.config))
    }

    /// Only what the account counts on, as `counted()`.
    #[must_use]
    pub fn counted(&self) -> Self {
        self.with(keyring::counted(
            &self.authenticators,
            self.changed_at,
            &self.config,
        ))
    }

    /// Whether the account counts on the authenticator with `id` (or the
    /// factor's key for a virtual one like `"password"`), as `counts()`.
    pub fn counts(&self, id: &str) -> bool {
        self.authenticators
            .iter()
            .find(|authenticator| authenticator.id == id)
            .is_some_and(|authenticator| {
                keyring::counts(
                    authenticator,
                    &self.authenticators,
                    self.changed_at,
                    &self.config,
                )
            })
    }

    /// Whether changing or removing the password takes typing the current
    /// one, as `takesCurrentPassword()`.
    pub fn takes_current_password(&self) -> bool {
        keyring::takes_current_password(&self.authenticators, self.changed_at, &self.config)
    }

    /// The keyring without recovery codes that aren't established yet, as
    /// `withoutNewRecoveryCodes()`.
    #[must_use]
    pub fn without_new_recovery_codes(&self) -> Self {
        self.with(keyring::without_new_recovery_codes(
            &self.authenticators,
            &self.config,
            None,
        ))
    }

    /// The keyring without what can never count toward a fresh
    /// verification, such as a single sign-on link whose sign ins are never
    /// fresh, as `freshlyProvable()`.
    #[must_use]
    pub fn freshly_provable(&self) -> Self {
        self.with(keyring::freshly_provable(
            &self.authenticators,
            &self.config,
        ))
    }

    /// Whether they could, together, meet the requirement, as `canMeet()`.
    pub fn can_meet(&self, requirement: &Requirement) -> bool {
        keyring::can_meet(&self.authenticators, requirement, &self.config)
    }

    /// The requirement as far as their established authenticators can meet
    /// it, as `reachable()`: all of it when they can, else the strongest
    /// version they can give.
    pub fn reachable(&self, requirement: Requirement) -> Requirement {
        keyring::reachable(&self.authenticators, requirement, &self.config)
    }

    /// Whether a confirm could meet the requirement, building on what the
    /// session already proved, with everything the confirm page can ask
    /// for, as `canConfirm()`.
    pub fn can_confirm(&self, requirement: &Requirement, proved: &[Verification]) -> bool {
        let mut all: Vec<Proof> = proved.iter().map(Verification::proof).collect();
        all.extend(
            self.authenticators
                .iter()
                .filter(|authenticator| {
                    authenticator.usable()
                        && answers(
                            authenticator,
                            crate::login::attempts::Purpose::Confirm,
                            &self.config,
                        )
                })
                .map(|authenticator| keyring::would_prove(authenticator, &self.config)),
        );

        requirement.is_met_by(&all)
    }

    /// Whether anything can start a sign in on its own, as `canSignIn()`.
    pub fn can_sign_in(&self) -> bool {
        keyring::can_sign_in(&self.authenticators, &self.config)
    }
}
