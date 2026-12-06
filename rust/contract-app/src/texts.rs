//! The contract app's own code factor, `text`, as the PHP app's
//! `Workbench\App\Factors\TextMessage`: a step at sign in sent to an address
//! of its own, as a text message to a number given at enrollment would be.
//! Its "number" is an email address, and a code goes out as the
//! verification code email to it, so the suite reads it with the mail hook.
//! Only a user who adds one ever sees it.

use laravel::mail::Address;
use laravel::validation::InvalidInput;
use laravel_keyring::codes::{CodeFactor, Input, NewAuthenticator, Recipient, SendsCodes};
use laravel_keyring::notifications::VerificationCode;
use serde_json::Value;

use crate::users::User;

pub struct Texts;

impl SendsCodes<User> for Texts {
    async fn deliver(&self, _user: &User, to: &Recipient, code: &str) -> laravel::Result<()> {
        let Some(number) = to.secret.as_deref() else {
            return Ok(());
        };

        let message = VerificationCode {
            code: code.to_owned(),
            minutes: to.expires_in.as_secs() / 60,
            enrolling: to.enrolling,
            signing_in: false,
            without_password: false,
            contact: None,
            url: None,
            greeting: None,
        }
        .message();

        laravel::mail::to(Address::new(number))
            .send(message)
            .await?;

        Ok(())
    }

    async fn new_authenticator(
        &self,
        _user: &User,
        input: &Input,
    ) -> laravel::Result<NewAuthenticator> {
        let Some(number) = input
            .get("phone")
            .and_then(Value::as_str)
            .filter(|number| !number.is_empty())
        else {
            return Err(InvalidInput::new()
                .with("phone", "The phone field is required.")
                .into());
        };

        Ok(NewAuthenticator {
            secret: Some(number.to_owned()),
            ..NewAuthenticator::default()
        })
    }
}

/// The factor, as the provider is given it.
pub fn factor() -> CodeFactor<User> {
    CodeFactor::new("text", "Text message", Texts).sent_to_an_address()
}
