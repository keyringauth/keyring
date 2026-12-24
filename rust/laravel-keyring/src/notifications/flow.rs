//! The emails the account flows send, as the application sees them when it
//! gives one of its own: a value for each with what the email has to say,
//! and Keyring's own email for it as [`message()`](ResetLink::message).
//!
//! The PHP package sends these as notifications an application replaces in
//! `Keyring::notifications()` (`already_registered`, `confirm_email_change`,
//! `email_change_notice`, `email_address_in_use`, `verification_code`), or,
//! for the reset and verification links, as Laravel's `ResetPassword` and
//! `VerifyEmail`, which it customises with `toMailUsing()`. Here each is
//! replaced with a closure on
//! [`Notifications`](crate::config::Notifications), such as
//! [`reset_link`](crate::config::Notifications::reset_link), given the
//! value and returning the message. The recipient's address is added to it,
//! and the link, the counting and what's stored stay as they are.
//!
//! Every link here is a secret that signs in, resets a password or moves an
//! account: put it only in the email, never in a log. Their `Debug` leaves
//! them out.

use std::any::Any;
use std::sync::Arc;

use laravel::mail::Message;
use laravel::time::Timestamp;

use crate::config::Notifications;

/// The link to reset a forgotten password, as Laravel's `ResetPassword`
/// notification has it.
#[derive(Clone)]
pub struct ResetLink {
    /// The reset page's link, with the token and the address, from the
    /// [link root](crate::link_root).
    pub url: String,
    /// The reset token in the link, for an application that links to a page
    /// of its own, as with Laravel's `ResetPassword::createUrlUsing()`.
    pub token: String,
    /// The address the link goes to, and that the link resets.
    pub address: String,
    /// How long the link stays good, in whole minutes: `passwords.expire`.
    pub minutes: u64,
    /// The greeting for the user, such as "Hello Taylor,", from
    /// [`greet_using`](crate::config::Notifications::greet_using), or `None`.
    /// Keyring's own email leaves it out, keeping Laravel's wording, so it's
    /// for an email of the application's own. Plain text, so escape it in
    /// HTML.
    pub greeting: Option<String>,
    pub(crate) user: Arc<dyn Any + Send + Sync>,
}

impl ResetLink {
    /// The user it's for, as the application's own user type: `None` for
    /// another type.
    pub fn user<U: 'static>(&self) -> Option<&U> {
        self.user.downcast_ref()
    }

    /// Laravel's own email for the link, with its wording.
    pub fn message(&self) -> Message {
        crate::emails::reset_link(&self.url, self.minutes)
    }
}

impl std::fmt::Debug for ResetLink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResetLink")
            .field("url", &"[redacted]")
            .field("token", &"[redacted]")
            .field("address", &self.address)
            .field("minutes", &self.minutes)
            .field("greeting", &self.greeting)
            .finish_non_exhaustive()
    }
}

/// The link to verify an address, as Laravel's `VerifyEmail` notification
/// has it.
#[derive(Clone)]
pub struct VerificationLink {
    /// The signed link, from the [link root](crate::link_root).
    pub url: String,
    /// The address it verifies, and goes to.
    pub address: String,
    /// How long the link stays good, in whole minutes:
    /// `verification_expire`.
    pub minutes: u64,
    /// The greeting for the user, such as "Hello Taylor,", from
    /// [`greet_using`](crate::config::Notifications::greet_using), or `None`.
    /// Keyring's own email leaves it out, keeping Laravel's wording, so it's
    /// for an email of the application's own. Plain text, so escape it in
    /// HTML.
    pub greeting: Option<String>,
    pub(crate) user: Arc<dyn Any + Send + Sync>,
}

impl VerificationLink {
    /// The user it's for, as the application's own user type: `None` for
    /// another type.
    pub fn user<U: 'static>(&self) -> Option<&U> {
        self.user.downcast_ref()
    }

    /// Laravel's own email for the link, with its wording.
    pub fn message(&self) -> Message {
        crate::emails::verification_link(&self.url)
    }
}

impl std::fmt::Debug for VerificationLink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerificationLink")
            .field("url", &"[redacted]")
            .field("address", &self.address)
            .field("minutes", &self.minutes)
            .field("greeting", &self.greeting)
            .finish_non_exhaustive()
    }
}

/// To an address someone tried to register with that already has an
/// account, while registration hides who has one: Keyring's
/// `AlreadyRegistered`. Sent to the address typed, with no user.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AlreadyRegistered {
    /// The sign-in page.
    pub login_url: String,
    /// The forgotten password page, while password resets are on.
    pub reset_url: Option<String>,
    /// The greeting for the address, such as "Hello there,", from
    /// [`greet_using`](crate::config::Notifications::greet_using), which is
    /// given the bare address, or `None`. Plain text, so escape it in HTML.
    pub greeting: Option<String>,
}

impl AlreadyRegistered {
    /// Keyring's own email, with the PHP package's wording.
    pub fn message(&self) -> Message {
        crate::emails::already_registered(
            self.greeting.as_deref(),
            &self.login_url,
            self.reset_url.as_deref(),
        )
    }
}

/// To the new address of an email change: the link that confirms it's
/// theirs, Keyring's `ConfirmEmailChange`.
#[derive(Clone)]
#[non_exhaustive]
pub struct ConfirmEmailChange {
    /// The link that confirms the change.
    pub url: String,
    /// When the change, and the link, run out.
    pub expires_at: Timestamp,
    /// The greeting for the address, such as "Hello there,", from
    /// [`greet_using`](crate::config::Notifications::greet_using), which is
    /// given the bare address, or `None`. Plain text, so escape it in HTML.
    pub greeting: Option<String>,
}

impl ConfirmEmailChange {
    /// Keyring's own email, with the PHP package's wording: when it runs out
    /// is said as Carbon's `diffForHumans()` would, from now.
    pub fn message(&self) -> Message {
        // From now to the millisecond, so a link that has just under a day
        // left says "23 hours", as Carbon's would.
        let left = self.expires_at.as_millisecond() - laravel::now().timestamp().as_millisecond();

        crate::emails::confirm_email_change(self.greeting.as_deref(), &self.url, left / 1_000)
    }
}

impl std::fmt::Debug for ConfirmEmailChange {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ConfirmEmailChange")
            .field("url", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .field("greeting", &self.greeting)
            .finish()
    }
}

/// To the current address of an email change: the address is being
/// changed, with the link that undoes it, Keyring's `EmailChangeNotice`.
#[derive(Clone)]
#[non_exhaustive]
pub struct EmailChangeNotice {
    /// The new address, most of its name hidden, such as `t•••@new.test`.
    pub email: String,
    /// The link that cancels the change and signs the account out
    /// everywhere.
    pub revert_url: String,
    /// The link that confirms the change from this address too, when the
    /// change needs it.
    pub confirm_url: Option<String>,
    /// `support_contact`: a URL or an address.
    pub contact: Option<String>,
    /// The greeting for the address, such as "Hello there,", from
    /// [`greet_using`](crate::config::Notifications::greet_using), which is
    /// given the bare address, or `None`. Plain text, so escape it in HTML.
    pub greeting: Option<String>,
}

impl EmailChangeNotice {
    /// Keyring's own email, with the PHP package's wording.
    pub fn message(&self) -> Message {
        crate::emails::email_change_notice(
            self.greeting.as_deref(),
            &self.email,
            &self.revert_url,
            self.confirm_url.as_deref(),
            self.contact.as_deref(),
        )
    }
}

impl std::fmt::Debug for EmailChangeNotice {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EmailChangeNotice")
            .field("email", &self.email)
            .field("revert_url", &"[redacted]")
            .field(
                "confirm_url",
                &self.confirm_url.as_ref().map(|_| "[redacted]"),
            )
            .field("contact", &self.contact)
            .field("greeting", &self.greeting)
            .finish()
    }
}

/// To the new address of an email change when it already has an account,
/// in place of a link to confirm it, Keyring's `EmailAddressInUse`: nothing
/// tells whoever asked that it's taken.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EmailAddressInUse {
    /// The greeting for the address, such as "Hello there,", from
    /// [`greet_using`](crate::config::Notifications::greet_using), which is
    /// given the bare address, or `None`. Plain text, so escape it in HTML.
    pub greeting: Option<String>,
}

impl EmailAddressInUse {
    /// Keyring's own email, with the PHP package's wording.
    pub fn message(&self) -> Message {
        crate::emails::email_address_in_use(self.greeting.as_deref())
    }
}

/// The application's own email for one of the flow emails, given what it
/// has to say.
pub type MailWith<T> = Arc<dyn Fn(&T) -> Message + Send + Sync>;

/// The application's own flow emails, each `None` for Keyring's.
#[derive(Clone, Default)]
pub(crate) struct FlowMail {
    reset_link: Option<MailWith<ResetLink>>,
    verification_link: Option<MailWith<VerificationLink>>,
    already_registered: Option<MailWith<AlreadyRegistered>>,
    confirm_email_change: Option<MailWith<ConfirmEmailChange>>,
    email_change_notice: Option<MailWith<EmailChangeNotice>>,
    email_address_in_use: Option<MailWith<EmailAddressInUse>>,
    verification_code: Option<MailWith<super::VerificationCode>>,
}

impl FlowMail {
    /// The types given an email of the application's own, for `Debug`.
    pub(crate) fn replaced(&self) -> Vec<&'static str> {
        [
            ("reset_link", self.reset_link.is_some()),
            ("verification_link", self.verification_link.is_some()),
            ("already_registered", self.already_registered.is_some()),
            ("confirm_email_change", self.confirm_email_change.is_some()),
            ("email_change_notice", self.email_change_notice.is_some()),
            ("email_address_in_use", self.email_address_in_use.is_some()),
            ("verification_code", self.verification_code.is_some()),
        ]
        .into_iter()
        .filter_map(|(key, replaced)| replaced.then_some(key))
        .collect()
    }
}

fn build<T>(own: Option<&MailWith<T>>, email: &T, keyrings: impl FnOnce(&T) -> Message) -> Message {
    match own {
        Some(mail) => mail(email),
        None => keyrings(email),
    }
}

/// The flow emails. None of them can be turned off: each flow needs its
/// email, as the PHP package's `requiredNotification()` refuses a flow
/// whose notification was set to `null`. Turn the flow off instead
/// (`email_codes`, `features.email_changes`, `features.reset_passwords`,
/// `features.email_verification`, or registration that reveals a taken
/// address).
impl Notifications {
    /// The application's own email for a password reset link, in place of
    /// Laravel's, as `ResetPassword::toMailUsing()`. A later one replaces it.
    pub fn reset_link(
        &mut self,
        mail: impl Fn(&ResetLink) -> Message + Send + Sync + 'static,
    ) -> &mut Self {
        self.flow.reset_link = Some(Arc::new(mail));
        self
    }

    /// The application's own email for an email verification link, in place
    /// of Laravel's, as `VerifyEmail::toMailUsing()`. A later one replaces
    /// it.
    pub fn verification_link(
        &mut self,
        mail: impl Fn(&VerificationLink) -> Message + Send + Sync + 'static,
    ) -> &mut Self {
        self.flow.verification_link = Some(Arc::new(mail));
        self
    }

    /// The application's own email to an address someone tried to register
    /// again, as `Keyring::notifications(['already_registered' => ...])`. A
    /// later one replaces it.
    pub fn already_registered(
        &mut self,
        mail: impl Fn(&AlreadyRegistered) -> Message + Send + Sync + 'static,
    ) -> &mut Self {
        self.flow.already_registered = Some(Arc::new(mail));
        self
    }

    /// The application's own email with the link that confirms a new
    /// address, as `Keyring::notifications(['confirm_email_change' =>
    /// ...])`. A later one replaces it.
    pub fn confirm_email_change(
        &mut self,
        mail: impl Fn(&ConfirmEmailChange) -> Message + Send + Sync + 'static,
    ) -> &mut Self {
        self.flow.confirm_email_change = Some(Arc::new(mail));
        self
    }

    /// The application's own email to the current address of an email
    /// change, as `Keyring::notifications(['email_change_notice' => ...])`.
    /// Keep the undo link in it: it's the owner's way back from a change
    /// they didn't make. A later one replaces it.
    pub fn email_change_notice(
        &mut self,
        mail: impl Fn(&EmailChangeNotice) -> Message + Send + Sync + 'static,
    ) -> &mut Self {
        self.flow.email_change_notice = Some(Arc::new(mail));
        self
    }

    /// The application's own email to a new address that already has an
    /// account, as `Keyring::notifications(['email_address_in_use' =>
    /// ...])`. A later one replaces it.
    pub fn email_address_in_use(
        &mut self,
        mail: impl Fn(&EmailAddressInUse) -> Message + Send + Sync + 'static,
    ) -> &mut Self {
        self.flow.email_address_in_use = Some(Arc::new(mail));
        self
    }

    /// The application's own email for an emailed code, as
    /// `Keyring::notifications(['verification_code' => ...])`. It goes
    /// before [`EmailCodes::mail_using`](crate::config::EmailCodes::mail_using).
    /// Never log the code. A later one replaces it.
    pub fn verification_code(
        &mut self,
        mail: impl Fn(&super::VerificationCode) -> Message + Send + Sync + 'static,
    ) -> &mut Self {
        self.flow.verification_code = Some(Arc::new(mail));
        self
    }

    pub(crate) fn reset_link_message(&self, email: &ResetLink) -> Message {
        build(self.flow.reset_link.as_ref(), email, ResetLink::message)
    }

    pub(crate) fn verification_link_message(&self, email: &VerificationLink) -> Message {
        build(
            self.flow.verification_link.as_ref(),
            email,
            VerificationLink::message,
        )
    }

    pub(crate) fn already_registered_message(&self, email: &AlreadyRegistered) -> Message {
        build(
            self.flow.already_registered.as_ref(),
            email,
            AlreadyRegistered::message,
        )
    }

    pub(crate) fn confirm_email_change_message(&self, email: &ConfirmEmailChange) -> Message {
        build(
            self.flow.confirm_email_change.as_ref(),
            email,
            ConfirmEmailChange::message,
        )
    }

    pub(crate) fn email_change_notice_message(&self, email: &EmailChangeNotice) -> Message {
        build(
            self.flow.email_change_notice.as_ref(),
            email,
            EmailChangeNotice::message,
        )
    }

    pub(crate) fn email_address_in_use_message(&self, email: &EmailAddressInUse) -> Message {
        build(
            self.flow.email_address_in_use.as_ref(),
            email,
            EmailAddressInUse::message,
        )
    }

    /// The code's email: the application's own from here, else
    /// `email_codes.mail_using`'s, else Keyring's.
    pub(crate) fn verification_code_message(
        &self,
        code: &super::VerificationCode,
        mail_using: Option<fn(&super::VerificationCode) -> Message>,
    ) -> Message {
        build(self.flow.verification_code.as_ref(), code, |code| {
            mail_using.map_or_else(|| code.message(), |mail| mail(code))
        })
    }
}
