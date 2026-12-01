//! The account actions Keyring calls: validate the form and save. Keyring
//! checks whether an address is taken itself, after `validate` and before
//! `create`, so these never do.
//!
//! The password rules are the PHP package's minimum: required, a
//! confirmation that matches, at least 15 characters for an account without
//! a second factor, and at most 128. Add a list of common passwords here if
//! you want one, as the PHP package's published actions have.

use laravel::auth::UserProvider;
use laravel::db;
use laravel::validation::{InvalidInput, Rule, Rules};
use laravel_keyring::{
    ChangesEmails, CreatesNewUsers, Input, ResetsUserPasswords, UpdatesUserPasswords,
};
use serde_json::Value;

use crate::users::{User, Users, now};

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

        let password = password(&input, &mut errors);

        if !errors.is_empty() {
            return Err(errors.into());
        }

        let mut validated = Input::new();
        validated.insert("name".into(), Value::from(name));
        validated.insert("email".into(), Value::from(email));
        validated.insert("password".into(), Value::from(password));

        Ok(validated)
    }

    async fn create(&self, input: Input) -> laravel::Result<User> {
        let name = input["name"].as_str().unwrap_or_default();
        let email = input["email"].as_str().unwrap_or_default();
        let hash = laravel::hash::make(input["password"].as_str().unwrap_or_default()).await?;
        let (hash, now) = (hash.as_str(), now());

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

async fn save(user: &User, input: &Input) -> laravel::Result<()> {
    let mut errors = InvalidInput::new();
    let password = password(input, &mut errors);

    let Some(password) = password.filter(|_| errors.is_empty()) else {
        return Err(errors.into());
    };

    let hash = laravel::hash::make(&password).await?;

    Users.update_password(user, &hash).await
}

/// Whether it's one address, as laravel-rust's `email` rule checks it: no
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

/// The new password's rules.
fn password(input: &Input, errors: &mut InvalidInput) -> Option<String> {
    let password = text(input, "password", errors, 128)?;

    if password.chars().count() < 15 {
        errors.add(
            "password",
            "The password field must be at least 15 characters.",
        );
    }

    if input.get("password_confirmation").and_then(Value::as_str) != Some(password.as_str()) {
        errors.add(
            "password",
            "The password field confirmation does not match.",
        );
    }

    Some(password)
}
