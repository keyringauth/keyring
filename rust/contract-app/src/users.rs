//! The contract app's users: a `users` table, as a new Laravel app has, and
//! the provider Laravel for Rust's session guard finds them with.

use laravel::auth::{Authenticatable, MustVerifyEmail, UserProvider};
use laravel::db;
use laravel::hash::PasswordHash;

// The PHP contract app's user implements MustVerifyEmail too. `verified`
// is whether `email_verified_at` is set, which is all it asks.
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

// Keyring's security emails go to the user's address. Nothing leaves the
// app: its mailer only writes them to the log. The name is the one Keyring
// shows for an impersonator, as the PHP app's user's `name`.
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

    async fn update_password(&self, user: &User, password: &PasswordHash) -> laravel::Result<()> {
        let (id, password) = (user.id, password.as_str());
        db::query!("UPDATE users SET password = {password} WHERE id = {id}")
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
        let (id, now) = (user.id, crate::hooks::stored_now());
        db::query!(
            "UPDATE users SET email_verified_at = {now}, updated_at = {now} WHERE id = {id}"
        )
        .update()
        .await?;

        Ok(())
    }
}
