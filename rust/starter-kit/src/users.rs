//! The users: the `users` table, and the provider Laravel for Rust's session
//! guard and Keyring find them with.

use laravel::auth::{Authenticatable, MustVerifyEmail, UserProvider};
use laravel::db;
use laravel::hash::PasswordHash;
use serde_json::{Value, json};

// `verified` is whether `email_verified_at` is set, which is all
// `MustVerifyEmail` asks. Deriving it makes a new account verify its address
// before it can add a sign-in method or reach the dashboard.
#[derive(Clone, db::FromRow, MustVerifyEmail)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    #[auth(email_verified_at)]
    pub verified: bool,
    pub password: Option<PasswordHash>,
    pub remember_token: Option<String>,
}

impl User {
    /// What every page gets as `auth.user`: never the password's hash.
    pub fn shared(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "email": self.email,
            "emailVerified": self.verified,
        })
    }
}

// Keyring's emails go to the user's address. The name is the one Keyring
// shows for an impersonator.
impl laravel::notification::ReceivesMail for User {
    fn mail_address(&self) -> Option<laravel::mail::Address> {
        Some(laravel::mail::Address::new(&self.email).with_name(&self.name))
    }
}

impl Authenticatable for User {
    type Id = i64;

    fn auth_id(&self) -> i64 {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        self.password.as_ref()
    }

    fn remember_token(&self) -> Option<&str> {
        self.remember_token.as_deref()
    }
}

pub struct Users;

impl UserProvider for Users {
    type User = User;

    async fn find(&self, id: &i64) -> laravel::Result<Option<User>> {
        db::query!(
            "SELECT id, name, email, email_verified_at IS NOT NULL AS verified, password, remember_token
            FROM users WHERE id = {id}"
        )
        .select_one_as()
        .await
    }

    // Addresses are stored lowercased, and Keyring lowercases what's typed.
    async fn find_for_login(&self, email: &str) -> laravel::Result<Option<User>> {
        db::query!(
            "SELECT id, name, email, email_verified_at IS NOT NULL AS verified, password, remember_token
            FROM users WHERE email = {email}"
        )
        .select_one_as()
        .await
    }

    // The password is protected: only Keyring's flows (a reset, a change
    // through `PUT /user/password`) may change it, and this fails anywhere
    // else, as the PHP package's check on saving the user model does.
    async fn update_password(&self, user: &User, password: &PasswordHash) -> laravel::Result<()> {
        laravel_keyring::protection::guard(&["password"])?;
        let (id, password, now) = (user.id, password.as_str(), now());
        db::query!("UPDATE users SET password = {password}, updated_at = {now} WHERE id = {id}")
            .update()
            .await?;

        Ok(())
    }

    async fn update_remember_token(&self, user: &User, token: &str) -> laravel::Result<()> {
        let id = user.id;
        db::query!("UPDATE users SET remember_token = {token} WHERE id = {id}")
            .update()
            .await?;

        Ok(())
    }

    async fn mark_email_as_verified(&self, user: &User) -> laravel::Result<()> {
        let (id, now) = (user.id, now());
        db::query!(
            "UPDATE users SET email_verified_at = {now}, updated_at = {now} WHERE id = {id}"
        )
        .update()
        .await?;

        Ok(())
    }
}

/// Now, as a timestamp column stores it.
pub fn now() -> String {
    laravel::now().strftime("%Y-%m-%d %H:%M:%S").to_string()
}
