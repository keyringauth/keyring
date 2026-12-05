//! Protected attributes, as the PHP package's `ProtectedAttributes`: the
//! user's attributes that may only change through Keyring's flows. The
//! password, once Keyring changes passwords (`features.update_passwords`),
//! the address, once it changes addresses (`features.email_changes`), and
//! any the application lists in [`KeyringConfig::protected`](crate::config::KeyringConfig::protected).
//!
//! The PHP package checks every save of the user model, on Eloquent's
//! `updating` event. Laravel for Rust has no model events, so the application
//! checks where it saves its users, with [`guard`], naming the attributes
//! the save changes:
//!
//! ```no_run
//! # async fn save_profile(email: &str) -> laravel::Result<()> {
//! // The profile form saves the name, and the address only if it changed.
//! laravel_keyring::protection::guard(&["name", "email"])?;
//! # let _ = email;
//! # Ok(())
//! # }
//! ```
//!
//! That fails outside Keyring's flows for any protected attribute it names.
//! Keyring's flows run the application's actions (a new password, a new
//! address) inside [`changing`], which lets them through. For trusted
//! admin tooling, such as a support agent fixing an address,
//! [`without_protection`] lets a change through, announced with
//! [`ProtectionBypassed`](crate::events::ProtectionBypassed) and logged
//! first.

use std::future::Future;

use laravel::auth::Authenticatable;

use crate::config::KeyringConfig;
use crate::events;
use crate::user::IntegerId;

tokio::task_local! {
    /// The Keyring flows running now, innermost last: each lists the
    /// attributes it may change, or `None` for all of them.
    static FLOWS: Vec<Option<Vec<String>>>;
}

/// The attributes only Keyring's flows may change: `password` once Keyring
/// changes passwords, the address (`KeyringConfig::email`) once it changes
/// addresses, and those the application lists in `protected`.
pub fn attributes() -> Vec<String> {
    attributes_of(laravel::config().section::<KeyringConfig>())
}

fn attributes_of(config: &KeyringConfig) -> Vec<String> {
    let mut all = Vec::new();

    if config.features.update_passwords {
        all.push("password".to_owned());
    }
    if config.features.email_changes {
        all.push(config.email.clone());
    }
    all.extend(config.protected.iter().cloned());

    let mut seen = std::collections::BTreeSet::new();
    all.retain(|attribute| seen.insert(attribute.clone()));

    all
}

/// A change to protected attributes outside Keyring's flows, as the PHP
/// package's `ProtectedAttributeException`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedAttribute {
    /// The protected attributes the change named.
    pub attributes: Vec<String>,
}

impl std::fmt::Display for ProtectedAttribute {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Attempted to change protected attribute(s) [{}] outside a Keyring flow. Use Keyring's \
            email/password change flows, or laravel_keyring::protection::without_protection() for \
            trusted admin tooling.",
            self.attributes.join(", ")
        )
    }
}

impl std::error::Error for ProtectedAttribute {}

/// Refuse a change to the user that names protected attributes, unless a
/// Keyring flow that may change them is running: the PHP package's
/// `ProtectedAttributes::guard()`, which runs as the user model is saved.
/// Name the attributes the save changes. Creating a user isn't a change:
/// there's nothing to call this for.
///
/// # Errors
///
/// [`ProtectedAttribute`], naming the protected attributes that aren't
/// allowed to change here.
pub fn guard(changed: &[&str]) -> Result<(), ProtectedAttribute> {
    guard_with(&attributes(), changed)
}

fn guard_with(protected: &[String], changed: &[&str]) -> Result<(), ProtectedAttribute> {
    let allowed = FLOWS.try_with(|flows| flows.last().cloned()).ok().flatten();

    let refused: Vec<String> = match allowed {
        // A flow that may change all of them.
        Some(None) => return Ok(()),
        Some(Some(allowed)) => protected
            .iter()
            .filter(|attribute| {
                changed.contains(&attribute.as_str()) && !allowed.contains(attribute)
            })
            .cloned()
            .collect(),
        None => protected
            .iter()
            .filter(|attribute| changed.contains(&attribute.as_str()))
            .cloned()
            .collect(),
    };

    if refused.is_empty() {
        Ok(())
    } else {
        Err(ProtectedAttribute {
            attributes: refused,
        })
    }
}

/// Run `change` as a flow allowed to change protected attributes: all of
/// them (`None`), or only those listed, as an application's password action
/// may change the password and nothing else. The PHP package's
/// `ProtectedAttributes::changing()`. It reaches what `change` awaits, not
/// a task it spawns.
pub async fn changing<T, F>(only: Option<&[&str]>, change: F) -> T
where
    F: Future<Output = T>,
{
    let mut flows = FLOWS.try_with(Clone::clone).unwrap_or_default();
    flows.push(only.map(|only| {
        only.iter()
            .map(|attribute| (*attribute).to_owned())
            .collect()
    }));

    FLOWS.scope(flows, change).await
}

/// Change protected attributes outside Keyring's flows, for trusted admin
/// tooling, as the PHP package's `Keyring::withoutProtection()`. Every use
/// dispatches [`ProtectionBypassed`](events::ProtectionBypassed), with
/// `actor` (whoever is signed in and making the change, not the user being
/// changed) and the `reason`, and is written to the security log as
/// `protection_bypassed` before `change` runs: a bypass that can't be
/// logged doesn't happen.
///
/// # Errors
///
/// The security log's error when the entry can't be written (and `change`
/// hasn't run), or a listener's.
pub async fn without_protection<U, T, F>(
    actor: Option<&U>,
    reason: Option<&str>,
    change: F,
) -> laravel::Result<T>
where
    U: Authenticatable,
    U::Id: IntegerId,
    F: Future<Output = T>,
{
    events::dispatch(events::ProtectionBypassed {
        user: actor.cloned(),
        reason: reason.map(str::to_owned),
    })
    .await?;

    Ok(changing(None, change).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protected() -> Vec<String> {
        vec!["password".to_owned(), "email".to_owned()]
    }

    #[test]
    fn the_password_and_the_address_are_protected_once_keyring_changes_them() {
        let mut config = KeyringConfig {
            protected: vec!["phone".to_owned(), "email".to_owned()],
            ..KeyringConfig::default()
        };
        assert_eq!(attributes_of(&config), ["phone", "email"]);

        config.features.update_passwords = true;
        config.features.email_changes = true;
        assert_eq!(attributes_of(&config), ["password", "email", "phone"]);
    }

    #[tokio::test]
    async fn a_change_outside_a_flow_is_refused() {
        let refused = guard_with(&protected(), &["name", "email"]).unwrap_err();

        assert_eq!(refused.attributes, ["email"]);
        assert!(refused.to_string().contains("[email]"));
        assert!(guard_with(&protected(), &["name"]).is_ok());
    }

    #[tokio::test]
    async fn a_flow_changes_what_it_may_and_nothing_else() {
        changing(Some(&["password"]), async {
            assert!(guard_with(&protected(), &["password"]).is_ok());
            assert_eq!(
                guard_with(&protected(), &["password", "email"])
                    .unwrap_err()
                    .attributes,
                ["email"]
            );

            // The innermost flow decides.
            changing(None, async {
                assert!(guard_with(&protected(), &["email"]).is_ok());
            })
            .await;

            assert!(guard_with(&protected(), &["email"]).is_err());
        })
        .await;

        assert!(guard_with(&protected(), &["password"]).is_err());
    }
}
