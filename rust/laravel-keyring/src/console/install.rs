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

/// Features, each with its switch in `KeyringConfig::features`.
const FEATURES: [(&str, &str); 11] = [
    ("registration", "registration"),
    ("reset-passwords", "reset_passwords"),
    ("email-verification", "email_verification"),
    ("update-passwords", "update_passwords"),
    ("manage-authenticators", "manage_authenticators"),
    ("devices", "devices"),
    ("email-changes", "email_changes"),
    ("security-log", "security_log"),
    ("impersonation", "impersonation"),
    ("last-login-method", "last_login_method"),
    ("bearer-tokens", "bearer_tokens"),
];

/// Where users are sent to set up a second factor, as the Quick Start
/// names the settings page.
const ENROLLMENT_URL: &str = "/settings/security";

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
    /// A feature to turn on, replacing the defaults (registration, reset-passwords, email-verification, update-passwords and security-log): registration, reset-passwords, email-verification, update-passwords, manage-authenticators, devices, email-changes, security-log, impersonation, last-login-method or bearer-tokens
    #[arg(long = "feature")]
    features: Vec<String>,
    /// Make every user set up a second factor (the default once you add an authenticator app, passkeys or security keys)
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

        let has_second = factors.iter().any(|factor| SECOND_FACTORS.contains(factor));

        // Nobody could meet it, and every page would send them to set up a
        // sign-in method the app doesn't offer.
        if self.require_second_factor && !has_second {
            console.error(format!(
                "Requiring a second factor needs one users can set up{}. Add --factor={}.",
                if factors.contains(&"email-codes") {
                    ", and an emailed code isn't one"
                } else {
                    ""
                },
                SECOND_FACTORS.join(", --factor=")
            ));

            return Ok(FAILURE);
        }

        // Yes whenever there's a second factor they could set up, unless
        // told otherwise, as the PHP command answers without asking.
        let enrolled = has_second && (self.require_second_factor || !self.optional_second_factor);

        let mut features: Vec<&str> = if self.features.is_empty() {
            DEFAULT_FEATURES.to_vec()
        } else {
            feature_names
                .iter()
                .copied()
                .filter(|feature| self.features.iter().any(|chosen| chosen == feature))
                .collect()
        };

        // Without it nobody can set up the sign-in methods picked.
        if !factors.is_empty() && !features.contains(&"manage-authenticators") {
            features.push("manage-authenticators");
        }

        console.line(config_snippet(&factors, &features, enrolled));

        if enrolled {
            console.line(middleware_snippet());
        }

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
                features.contains(&"email-changes").then(|| "Give the provider your ChangesEmails with change_emails_using(), which saves the new address".to_owned()),
                features.contains(&"impersonation").then(||"Say who may impersonate whom with allow_impersonation_when() on the provider: until then nobody may".to_owned()),
                features.contains(&"last-login-method").then(|| "Leave the last login method cookie unencrypted, so your pages' scripts can read it: add laravel_keyring::last_login_method::unencrypted_cookies() to EncryptCookies::except in with_middleware".to_owned()),
                (!migrated).then(|| "Run your application's migrate command: the provider brings Keyring's migrations".to_owned()),
                Some("Build Keyring's pages in your frontend, see the \"Headless Frontends\" docs".to_owned()),
                Some("Set support_contact to a page or an address users can reach you at: the emails then say who to contact if something wasn't them".to_owned()),
                enrolled.then(|| format!("Build your page for adding a sign-in method at {ENROLLMENT_URL}, or point enrollment_url at yours: users are sent there until they have a second factor")),
                factors.is_empty().then(|| "Users sign in with a password alone. Add --factor to see the config for an authenticator app, passkeys or security keys".to_owned()),
                (!factors.is_empty() && !enrolled).then(|| "Nothing makes users set up a second factor. To require one, see \"Requiring a Second Factor\" in the \"Laravel for Rust\" docs".to_owned()),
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
            .map(str::to_owned)
            .into_iter()
            .chain([shared_database_note(&super::config().session_user_type)]),
        ));

        Ok(SUCCESS)
    }
}

/// What to set when the PHP package shares the database, which writes its
/// own connection's name into `keyring_sessions.user_type`.
fn shared_database_note(session_user_type: &str) -> String {
    format!(
        "If the PHP package shares this database, set session_user_type (or KEYRING_SESSION_USER_TYPE) to the connection and table it writes, such as pgsql:users. It's {session_user_type} now, and a sign in fails while a user has open sessions under another connection for the same table"
    )
}

/// The `with_config` that turns on what was picked.
fn config_snippet(factors: &[&str], features: &[&str], enrolled: bool) -> String {
    let mut lines = vec![
        ".with_config(|config, _| {".to_owned(),
        "    let keyring = config.section_mut::<laravel_keyring::KeyringConfig>();".to_owned(),
    ];

    for (feature, field) in FEATURES {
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

    if enrolled {
        lines.push(format!(
            "    keyring.enrollment_url = Some(\"{ENROLLMENT_URL}\".to_owned());"
        ));
    }

    lines.push("})".to_owned());
    lines.join("\n")
}

/// The `with_middleware` that makes everyone set up a second factor, as
/// the PHP command adds `keyring.enrolled` to the `web` group.
fn middleware_snippet() -> String {
    [
        "// Everyone needs a second factor: until they've set one up, every page",
        "// sends them to enrollment_url.",
        ".with_middleware(|middleware, _| {",
        "    middleware.web(|web| {",
        "        web.append(laravel_keyring::http::RequireEnrollment::<Users>::new());",
        "    });",
        "})",
    ]
    .join("\n")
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
        let snippet = config_snippet(&["email-codes"], &["registration", "devices"], false);

        assert!(snippet.contains("keyring.features.registration = true;"));
        assert!(snippet.contains("keyring.features.devices = true;"));
        assert!(snippet.contains("keyring.security_log.enabled = false;"));
        assert!(snippet.contains("EmailCodes::as_extra_step()"));
        assert!(!snippet.contains("reset_passwords"));
        assert!(!snippet.contains("enrollment_url"));
    }

    #[test]
    fn requiring_a_second_factor_sets_the_enrollment_page() {
        let snippet = config_snippet(&["totp"], &["manage-authenticators"], true);

        assert!(
            snippet.contains("keyring.enrollment_url = Some(\"/settings/security\".to_owned());")
        );
        assert!(middleware_snippet().contains("RequireEnrollment::<Users>::new()"));
    }
}
