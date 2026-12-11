//! The account actions Keyring calls: validate the form and save. Keyring
//! checks whether an address is taken itself, after `validate` and before
//! `create`, so these never do.
//!
//! New passwords are checked with Keyring's `PasswordRules`, as the PHP
//! package's published actions check them: long enough for the account (15
//! characters without a second factor, 8 with one), not too long, not a
//! common or breached password, and not made of the app's name or the
//! user's own name and address. Change the lengths and the breach check in
//! `KeyringConfig::passwords`.

use laravel::auth::UserProvider;
use laravel::db;
use laravel::validation::{InvalidInput, Rule, Rules};
use laravel_keyring::{
    ChangesEmails, CreatesNewUsers, Input, PasswordRules, ResetsUserPasswords, UpdatesUserPasswords,
};
use serde_json::Value;

use crate::users::{User, Users, now};

/// Registers users: a name, an address and a password, with Keyring's
/// password rules. With Keyring's password factor off
/// (`PASSWORD_SIGN_IN=false`), there's no password: the new user signs in
/// with an emailed code.
pub struct CreateNewUser;

impl CreatesNewUsers<User> for CreateNewUser {
    async fn validate(&self, mut input: Input) -> laravel::Result<Input> {
        if let Some(Value::String(email)) = input.get("email") {
            let email = email.trim().to_lowercase();
            input.insert("email".into(), Value::String(email));
        }

        let mut errors = InvalidInput::new();
        let name = text(&input, "name", &mut errors, 255);
        let email = text(&input, "email", &mut errors, 255);

        if let Some(email) = &email
            && !valid_email(email).await
        {
            errors.add("email", "The email field must be a valid email address.");
        }

        // There's no user yet, so the name and address given count as the
        // words a password mustn't be made of.
        let password = if passwords() {
            let context = [name.clone(), email.clone()].into_iter().flatten();
            PasswordRules::new()
                .context(context)
                .validate(&input, &mut errors)
                .await
        } else {
            None
        };

        if !errors.is_empty() {
            return Err(errors.into());
        }

        let mut validated = Input::new();
        validated.insert("name".into(), Value::from(name));
        validated.insert("email".into(), Value::from(email));
        if let Some(password) = password {
            validated.insert("password".into(), Value::from(password));
        }

        Ok(validated)
    }

    async fn create(&self, input: Input) -> laravel::Result<User> {
        let name = input["name"].as_str().unwrap_or_default();
        let email = input["email"].as_str().unwrap_or_default();
        let hash = match input.get("password").and_then(Value::as_str) {
            Some(password) => Some(laravel::hash::make(password).await?),
            None => None,
        };
        let (hash, now) = (hash.as_ref().map(|hash| hash.as_str()), now());

        db::query!(
            "INSERT INTO users (name, email, password, created_at, updated_at)
            VALUES ({name}, {email}, {hash}, {now}, {now})"
        )
        .insert()
        .await?;

        Users
            .find_for_login(email)
            .await?
            .ok_or_else(|| laravel::Error::msg("the new user wasn't saved"))
    }
}

/// Whether users have passwords: Keyring's password factor.
fn passwords() -> bool {
    laravel::config()
        .section::<laravel_keyring::KeyringConfig>()
        .factors
        .password
}

pub struct ResetUserPassword;

impl ResetsUserPasswords<User> for ResetUserPassword {
    async fn reset(&self, user: &User, input: Input) -> laravel::Result<()> {
        save(user, &input).await
    }
}

pub struct UpdateUserPassword;

impl UpdatesUserPasswords<User> for UpdateUserPassword {
    async fn update(&self, user: &User, input: Input) -> laravel::Result<()> {
        save(user, &input).await
    }
}

/// The PHP stub's `ValidateEmailChange`: an address, lowercased, of at most
/// 255 characters. Keyring checks whether it's taken.
pub struct ChangeEmail;

impl ChangesEmails<User> for ChangeEmail {
    async fn validate(&self, _user: &User, mut input: Input) -> laravel::Result<String> {
        if let Some(Value::String(email)) = input.get("email") {
            let email = email.trim().to_lowercase();
            input.insert("email".into(), Value::String(email));
        }

        let mut errors = InvalidInput::new();
        let email = text(&input, "email", &mut errors, 255);

        if let Some(email) = &email
            && !valid_email(email).await
        {
            errors.add("email", "The email field must be a valid email address.");
        }

        match email {
            Some(email) if errors.is_empty() => Ok(email),
            _ => Err(errors.into()),
        }
    }

    fn email(&self, user: &User) -> String {
        user.email.clone()
    }

    async fn update(&self, user: &User, email: &str, verified: bool) -> laravel::Result<()> {
        // Keyring calls this inside its flow, which lets the protected
        // address through. Anywhere else it fails.
        laravel_keyring::protection::guard(&["email"])?;
        let (id, now) = (user.id, now());

        if verified {
            db::query!(
                "UPDATE users SET email = {email}, email_verified_at = {now}, updated_at = {now}
                WHERE id = {id}"
            )
            .update()
            .await?;
        } else {
            db::query!("UPDATE users SET email = {email}, updated_at = {now} WHERE id = {id}")
                .update()
                .await?;
        }

        Ok(())
    }
}

/// A new password for the user, reset or changed: the rules for their
/// account, with their name and address as words of their own.
async fn save(user: &User, input: &Input) -> laravel::Result<()> {
    let password = PasswordRules::for_user(user).await?.check(input).await?;
    let hash = laravel::hash::make(&password).await?;

    Users.update_password(user, &hash).await
}

/// Whether it's one address, as Laravel for Rust's `email` rule checks it: no
/// display name, comment, whitespace, control character or second `@`, and
/// a domain that converts to ASCII.
pub(crate) async fn valid_email(email: &str) -> bool {
    let input = Input::from_iter([("email".to_owned(), Value::from(email))]);

    Rules::new()
        .field("email", [Rule::email()])
        .validate(&input)
        .await
        .is_ok()
}

pub(crate) fn text(
    input: &Input,
    field: &str,
    errors: &mut InvalidInput,
    max: usize,
) -> Option<String> {
    match input.get(field) {
        Some(Value::String(value)) if !value.trim().is_empty() => {
            if value.chars().count() > max {
                errors.add(
                    field,
                    format!("The {field} field must not be greater than {max} characters."),
                );
            }
            Some(value.clone())
        }
        Some(Value::String(_)) | None | Some(Value::Null) => {
            errors.add(field, format!("The {field} field is required."));
            None
        }
        Some(_) => {
            errors.add(field, format!("The {field} field must be a string."));
            None
        }
    }
}
