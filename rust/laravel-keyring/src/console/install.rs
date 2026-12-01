//! `keyring:install`, the PHP package's `InstallCommand`, for an
//! application in Rust.
//!
//! The PHP command publishes the config, the migrations, a service provider
//! and the account actions into the application. Here those are the
//! application's own Rust code: the migrations come with the provider, and
//! the config, the provider and the actions are written in `main`. So this
//! checks the sign-in methods and features asked for, and prints the code
//! that turns them on, with what's left to do.

use laravel::console::{Console, clap};
use laravel::db;

use super::{FAILURE, SUCCESS};

/// Sign-in methods besides the password, with each one's line in the
/// config. None is picked unless asked for: a new app starts with the
/// password.
const FACTORS: [(&str, &str); 4] = [
    (
        "totp",
        "// Authenticator apps are always on: users add one under /user/authenticators.",
    ),
    (
        "passkeys",
        "// Passkeys are always on: users add one under /user/authenticators.",
    ),
    (
        "security-keys",
        "keyring.webauthn.security_keys = Some(laravel_keyring::config::KeyProfile::security_keys());",
    ),
    (
        "email-codes",
        "// An extra step at sign in, not a second factor: a password and an emailed code is still AAL1.\n    keyring.email_codes = Some(laravel_keyring::config::EmailCodes::as_extra_step());",
    ),
];

/// What `--factor` takes to mean the password alone.
const NO_FACTORS: &str = "none";

/// The sign-in methods that count as a second factor everyone could be made
/// to set up. An emailed code doesn't: the inbox also resets the password.
const SECOND_FACTORS: [&str; 3] = ["totp", "passkeys", "security-keys"];

/// Features, each with its switch in `KeyringConfig::features`, or `None`
/// for one the crate doesn't have yet.
const FEATURES: [(&str, Option<&str>); 9] = [
    ("registration", Some("registration")),
    ("reset-passwords", Some("reset_passwords")),
    ("email-verification", Some("email_verification")),
    ("update-passwords", Some("update_passwords")),
    ("manage-authenticators", Some("manage_authenticators")),
    ("devices", Some("devices")),
    ("email-changes", None),
    ("security-log", Some("security_log")),
    ("impersonation", Some("impersonation")),
];

/// The features turned on unless others are picked, as the PHP package's
/// config ships with them.
const DEFAULT_FEATURES: [&str; 5] = [
    "registration",
    "reset-passwords",
    "email-verification",
    "update-passwords",
    "security-log",
];

/// Install Keyring: check the sign-in methods and features asked for, and
/// say what to set for them.
#[derive(clap::Parser)]
#[command(
    name = "keyring:install",
    about = "Install Keyring: pick sign-in methods and features, then see the config to set and what's left to do"
)]
pub struct Install {
    /// A sign-in method to add besides the password: totp, passkeys, security-keys or email-codes. Without one, or with none, users sign in with the password alone
    #[arg(long = "factor")]
    factors: Vec<String>,
    /// A feature to turn on, replacing the defaults (registration, reset-passwords, email-verification, update-passwords and security-log): registration, reset-passwords, email-verification, update-passwords, manage-authenticators, devices, security-log or impersonation
    #[arg(long = "feature")]
    features: Vec<String>,
    /// Make every user set up a second factor. Not ported to this crate yet
    #[arg(long)]
    require_second_factor: bool,
    /// Leave setting up a second factor to each user
    #[arg(long)]
    optional_second_factor: bool,
}

#[laravel::console::command]
impl Install {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        let factor_names: Vec<&str> = FACTORS.iter().map(|(name, _)| *name).collect();
        let feature_names: Vec<&str> = FEATURES.iter().map(|(name, _)| *name).collect();

        let unknown_factors: Vec<&str> = self
            .factors
            .iter()
            .map(String::as_str)
            .filter(|factor| *factor != NO_FACTORS && !factor_names.contains(factor))
            .collect();
        let unknown_features: Vec<&str> = self
            .features
            .iter()
            .map(String::as_str)
            .filter(|feature| !feature_names.contains(feature))
            .collect();

        if !unknown_factors.is_empty() {
            console.error(format!(
                "Unknown --factor: {}. Pick from: {}, {NO_FACTORS}.",
                unknown_factors.join(", "),
                factor_names.join(", ")
            ));
        }

        if !unknown_features.is_empty() {
            console.error(format!(
                "Unknown --feature: {}. Pick from: {}.",
                unknown_features.join(", "),
                feature_names.join(", ")
            ));
        }

        if !unknown_factors.is_empty() || !unknown_features.is_empty() {
            return Ok(FAILURE);
        }

        let factors: Vec<&str> = factor_names
            .iter()
            .copied()
            .filter(|factor| self.factors.iter().any(|chosen| chosen == factor))
            .collect();

        if self.require_second_factor {
            let has_second = factors.iter().any(|factor| SECOND_FACTORS.contains(factor));
            console.error(if has_second {
                "Requiring everyone to set up a second factor needs the enrollment page (enrollment_url and the keyring.enrolled middleware), which isn't ported to the Rust crate yet. Leave it to each user with --optional-second-factor.".to_owned()
            } else {
                format!(
                    "Requiring a second factor needs one users can set up{}. Add --factor={}.",
                    if factors.contains(&"email-codes") {
                        ", and an emailed code isn't one"
                    } else {
                        ""
                    },
                    SECOND_FACTORS.join(", --factor=")
                )
            });

            return Ok(FAILURE);
        }

        let mut features: Vec<&str> = if self.features.is_empty() {
            DEFAULT_FEATURES.to_vec()
        } else {
            feature_names
                .iter()
                .copied()
                .filter(|feature| self.features.iter().any(|chosen| chosen == feature))
                .collect()
        };

        if features.contains(&"email-changes") {
            console.error("Email changes aren't ported to the Rust crate yet. Leave out --feature=email-changes.");

            return Ok(FAILURE);
        }

        // Without it nobody can set up the sign-in methods picked.
        if !factors.is_empty() && !features.contains(&"manage-authenticators") {
            features.push("manage-authenticators");
        }

        console.line(config_snippet(&factors, &features));

        let migrated = match db::default_connection() {
            Ok(connection) => connection
                .schema()
                .has_table("keyring_authenticators")
                .await
                .unwrap_or(false),
            Err(_) => false,
        };

        console.info("Keyring installed.");
        console.line(bullets(
            [
                Some("Add laravel_keyring::KeyringServiceProvider::<Users>::new() to with_providers, for your user provider, with your actions for the features above (create_users_using, reset_user_passwords_using, update_user_passwords_using)".to_owned()),
                features.contains(&"email-verification").then(|| "Derive MustVerifyEmail on your user type, and call verify_emails() on the provider".to_owned()),
                features.contains(&"impersonation").then(|| "Say who may impersonate whom with allow_impersonation_when() on the provider: until then nobody may".to_owned()),
                (!migrated).then(|| "Run your application's migrate command: the provider brings Keyring's migrations".to_owned()),
                Some("Build Keyring's pages in your frontend, see the \"Headless Frontends\" docs".to_owned()),
                Some("Set support_contact to a page or an address users can reach you at: the emails then say who to contact if something wasn't them".to_owned()),
                factors.is_empty().then(|| "Users sign in with a password alone. Add --factor to see the config for an authenticator app, passkeys or security keys".to_owned()),
                factors.contains(&"email-codes").then(|| "Email codes are an extra step at sign in, not a second factor: a password and an emailed code is still AAL1".to_owned()),
            ]
            .into_iter()
            .flatten(),
        ));

        // What whoever runs the app will want to know before it's live.
        console.info("Once it's running, see \"After Installing\" in the \"Installation\" docs.");
        console.line(bullets(
            [
                "Sessions end after two hours unused. Set sessions.idle to change that",
                "Run the scheduler (schedule:run): it prunes the security log and other old records every day, and runs keyring:sweep once sessions.sweep_every is set",
                "Run a queue worker, or use the sync queue connection: the security emails are queued",
                "keyring:sign-out signs one user out everywhere, or everyone with --all",
            ]
            .map(str::to_owned),
        ));

        Ok(SUCCESS)
    }
}

/// The `with_config` that turns on what was picked.
fn config_snippet(factors: &[&str], features: &[&str]) -> String {
    let mut lines = vec![
        ".with_config(|config, _| {".to_owned(),
        "    let keyring = config.section_mut::<laravel_keyring::KeyringConfig>();".to_owned(),
    ];

    for (feature, field) in FEATURES {
        let Some(field) = field else { continue };
        let on = features.contains(&feature);

        // The security log starts on, and the rest off.
        if field == "security_log" {
            if !on {
                lines.push("    keyring.security_log.enabled = false;".to_owned());
            }
        } else if on {
            lines.push(format!("    keyring.features.{field} = true;"));
        }
    }

    for (factor, line) in FACTORS {
        if factors.contains(&factor) {
            lines.push(format!("    {line}"));
        }
    }

    lines.push("})".to_owned());
    lines.join("\n")
}

/// A list, a line each.
fn bullets(items: impl IntoIterator<Item = String>) -> String {
    items
        .into_iter()
        .map(|item| format!("  ⇂ {item}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_snippet_turns_on_what_was_picked() {
        let snippet = config_snippet(&["email-codes"], &["registration", "devices"]);

        assert!(snippet.contains("keyring.features.registration = true;"));
        assert!(snippet.contains("keyring.features.devices = true;"));
        assert!(snippet.contains("keyring.security_log.enabled = false;"));
        assert!(snippet.contains("EmailCodes::as_extra_step()"));
        assert!(!snippet.contains("reset_passwords"));
    }
}
