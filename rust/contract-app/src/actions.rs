//! The contract app's account actions, as the PHP contract app's published
//! stubs (`stubs/app/Actions/Keyring`) are: validate the form and save, with
//! Keyring's `PasswordRules` for the new password, as the stubs'
//! `PasswordValidationRules` has it.

use laravel::auth::UserProvider;
use laravel::db;
use laravel::validation::InvalidInput;
use laravel_keyring::{
    ChangesEmails, CreatesNewUsers, Input, PasswordRules, ResetsUserPasswords, UpdatesUserPasswords,
};
use serde_json::Value;

use crate::hooks::stored_now;
use crate::users::{User, Users};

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
            && !email
                .split_once('@')
                .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
        {
            errors.add("email", "The email field must be a valid email address.");
        }

        // The name and address given, as there's no user yet.
        let context = [name.clone(), email.clone()].into_iter().flatten();
        let password = PasswordRules::new()
            .context(context)
            .validate(&input, &mut errors)
            .await;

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
        let (hash, now) = (hash.as_str(), stored_now());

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

/// Registration in passwordless mode, as the PHP contract app's
/// `CreateUserWithoutPassword`: a name and an address, and no password.
pub struct CreateUserWithoutPassword;

impl CreatesNewUsers<User> for CreateUserWithoutPassword {
    async fn validate(&self, mut input: Input) -> laravel::Result<Input> {
        if let Some(Value::String(email)) = input.get("email") {
            let email = email.trim().to_lowercase();
            input.insert("email".into(), Value::String(email));
        }

        let mut errors = InvalidInput::new();
        let name = text(&input, "name", &mut errors, 255);
        let email = text(&input, "email", &mut errors, 255);

        if let Some(email) = &email
            && !email
                .split_once('@')
                .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
        {
            errors.add("email", "The email field must be a valid email address.");
        }

        if !errors.is_empty() {
            return Err(errors.into());
        }

        let mut validated = Input::new();
        validated.insert("name".into(), Value::from(name));
        validated.insert("email".into(), Value::from(email));

        Ok(validated)
    }

    async fn create(&self, input: Input) -> laravel::Result<User> {
        let name = input["name"].as_str().unwrap_or_default();
        let email = input["email"].as_str().unwrap_or_default();
        let now = stored_now();

        db::query!(
            "INSERT INTO users (name, email, created_at, updated_at)
            VALUES ({name}, {email}, {now}, {now})"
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
            && !email
                .split_once('@')
                .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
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
        let (id, now) = (user.id, stored_now());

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
    let password = PasswordRules::for_user(user).await?.check(input).await?;
    let hash = laravel::hash::make(&password).await?;

    Users.update_password(user, &hash).await
}

fn text(input: &Input, field: &str, errors: &mut InvalidInput, max: usize) -> Option<String> {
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
