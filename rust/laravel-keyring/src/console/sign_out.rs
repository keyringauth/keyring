//! `keyring:sign-out`, the PHP package's `SignOutCommand`.

use std::marker::PhantomData;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::console::{Command, Console, clap};
use laravel::notification::ReceivesMail;

use super::{FAILURE, INVALID, SUCCESS, config};
use crate::account::Account;
use crate::events;
use crate::sessions::EndReason;
use crate::user::IntegerId;

/// For whoever runs the app: end one user's sessions, or everyone's,
/// without waiting for them to time out. A stolen laptop, an account that
/// was got into, a leaked application key.
///
/// `P` is the provider of the application's users, as
/// [`KeyringServiceProvider`](crate::KeyringServiceProvider) has it, which
/// registers the command for it.
#[derive(clap::Parser)]
#[command(
    name = "keyring:sign-out",
    about = "Sign one user out of every session, or every user with --all"
)]
pub struct SignOut<P: UserProvider + 'static> {
    /// The user's ID, or their username
    user: Option<String>,
    /// Read the user as an ID only, when it is also someone else's username
    #[arg(long)]
    id: bool,
    /// Sign every user out
    #[arg(long)]
    all: bool,
    /// Sign every user out without asking first
    #[arg(long)]
    force: bool,
    #[arg(skip)]
    provider: PhantomData<fn() -> P>,
}

impl<P> Command for SignOut<P>
where
    P: UserProvider + 'static,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        if self.all == self.user.is_some() {
            console.error("Name one user to sign out, or pass --all to sign out everyone.");

            return Ok(INVALID);
        }

        if super::cache_is_process_local() {
            console.warn(
                "The default cache store is this process's alone, so its locks don't keep the web server's requests out while this runs. Keyring looks for the user's sessions again until none are left open, on every session driver, but use a store every process shares, such as database or redis, wherever the app runs.",
            );
        }

        match &self.user {
            Some(name) => self.one(console, name).await,
            None => self.everyone(console).await,
        }
    }
}

impl<P> SignOut<P>
where
    P: UserProvider + 'static,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    /// Every session ends, and with it what "remember me" could bring back.
    /// Trusted devices and passwords are left as they are: this signs people
    /// out, it doesn't say their accounts were taken.
    async fn everyone(&self, console: &mut Console) -> laravel::Result<u8> {
        if !self.force
            && !console
                .confirm("Sign every user out of every session?")
                .default(false)
                .await?
        {
            console.warn("Nobody was signed out.");

            return Ok(FAILURE);
        }

        crate::announce::revoke_everyone().await?;

        console.info("Signed everyone out. Each browser finds out on its next request.");

        Ok(SUCCESS)
    }

    async fn one(&self, console: &mut Console, name: &str) -> laravel::Result<u8> {
        let users = laravel::container::resolve::<P>().await?;
        let mut found = self.find(&users, name).await?;

        if found.len() != 1 {
            console.error(if found.is_empty() {
                format!("No user has the ID or username [{name}].")
            } else {
                format!(
                    "[{name}] could be {}. Pass --id with the ID of the one you mean.",
                    found.iter().map(describe).collect::<Vec<_>>().join(" or ")
                )
            });

            return Ok(FAILURE);
        }

        let user = found.remove(0);
        let config = config();
        let account = Account::of(&user, &config)?;
        let count = crate::http::sign_out_everywhere(
            &*users,
            &user,
            &account,
            None,
            EndReason::SignedOutEverywhere,
            crate::login::unix_now(),
        )
        .await?;

        let described = describe(&user);
        events::dispatch(events::SessionsRevoked { user, count }).await?;

        console.info(format!(
            "Signed out {described}: {count} {} ended.",
            if count == 1 { "session" } else { "sessions" }
        ));

        Ok(SUCCESS)
    }

    /// Whoever goes by the name: the user with that ID and the user with
    /// that username, who are usually the same person or only one of them.
    /// Both are looked for, so a name that could mean two people signs out
    /// neither.
    async fn find(&self, users: &P, name: &str) -> laravel::Result<Vec<P::User>> {
        let mut found: Vec<P::User> = Vec::new();

        // Only a name shaped like an ID is looked for as one: the IDs
        // Keyring takes are integers.
        if let Some(id) = could_be_key(name) {
            found.extend(users.find(&id).await?);
        }

        if !self.id
            && let Some(user) = users
                .find_for_login(&crate::login::normalise_username(name))
                .await?
            && !found.iter().any(|other| other.auth_id() == user.auth_id())
        {
            found.push(user);
        }

        Ok(found)
    }
}

/// The name as a user ID, when it's shaped like one: digits, and few enough
/// of them to fit.
fn could_be_key<Id: IntegerId>(name: &str) -> Option<Id> {
    if name.is_empty() || name.len() > 18 || !name.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }

    Id::from_i64(name.parse().ok()?).ok()
}

/// A user as the command names them: their address, and their ID.
fn describe<U>(user: &U) -> String
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    let id = user
        .auth_id()
        .to_i64()
        .map_or_else(|_| "?".to_owned(), |id| id.to_string());

    match user.mail_address() {
        Some(address) => format!("{} (ID {id})", address.email()),
        None => format!("ID {id}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_digits_that_fit_could_be_an_id() {
        assert_eq!(could_be_key::<i64>("42"), Some(42));
        assert_eq!(could_be_key::<i64>("taylor@example.test"), None);
        assert_eq!(could_be_key::<i64>(""), None);
        assert_eq!(could_be_key::<i64>("-1"), None);
        assert_eq!(could_be_key::<i64>("1234567890123456789"), None);
        assert_eq!(could_be_key::<u32>("99999999999"), None);
    }
}
