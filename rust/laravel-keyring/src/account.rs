//! The user as Keyring's tables and rate limits name them.

use laravel::auth::Authenticatable;

use crate::config::KeyringConfig;
use crate::user::IntegerId;

/// A user's account, with each name Keyring keeps for it. The PHP package
/// names a user's type differently in two places (see the README's "The Two
/// User Types"), so this carries both, and each module reads the one its
/// tables use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Account {
    /// The user's ID.
    pub id: i64,
    /// The `authenticatable_type` setting: the user model's morph class, as
    /// `keyring_authenticators`, `keyring_devices` and
    /// `keyring_failure_counts` keep it beside the ID.
    pub kind: String,
    /// The `session_user_type` setting, `connection:table`, as
    /// `keyring_sessions.user_type` keeps it.
    pub session_kind: String,
}

impl Account {
    /// The account of `user`, as the settings name it.
    pub fn of<U>(user: &U, config: &KeyringConfig) -> laravel::Result<Self>
    where
        U: Authenticatable,
        U::Id: IntegerId,
    {
        Ok(Self {
            id: user.auth_id().to_i64()?,
            kind: config.authenticatable_type.clone(),
            session_kind: config.session_user_type.clone(),
        })
    }

    /// The account as its rate limits name it, the PHP package's
    /// `Throttle::accountOf()`.
    pub fn key(&self) -> String {
        format!("user:{}:{}", self.kind, self.id)
    }

    /// The user's ID as `keyring_sessions.user_id` keeps it: as text, since
    /// the PHP package's sessions table takes any key.
    pub fn session_user_id(&self) -> String {
        self.id.to_string()
    }

    /// Whose sessions these are, as the registry names them.
    pub fn session_owner(&self) -> crate::registry::SessionOwner {
        crate::registry::SessionOwner {
            user_type: self.session_kind.clone(),
            user_id: self.session_user_id(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limits_name_the_account_by_its_morph_class() {
        let account = Account {
            id: 7,
            kind: "App\\Models\\User".into(),
            session_kind: "pgsql:users".into(),
        };

        assert_eq!(account.key(), "user:App\\Models\\User:7");
        assert_eq!(account.session_user_id(), "7");
    }
}
