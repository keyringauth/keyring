//! The security emails: a notice to the user for each event worth telling
//! them about, as the PHP package's `SendSecurityNotifications` sends them,
//! through Laravel for Rust's notifications and mail.
//!
//! Each is a [`SecurityNotice`] queued to the user, who has to implement
//! Laravel for Rust's [`ReceivesMail`]: a user whose `mail_address()` is `None`
//! gets none. A user type that derives Laravel for Rust's `MustVerifyEmail`
//! gets none until their address is verified, as in the PHP package. Each
//! kind can be turned off, or given an email of the application's own, in
//! [`KeyringConfig::notifications`](crate::config::Notifications),
//! and an account gets each kind at most `limits.notices` times every
//! `limits.notices_per`. The security log has every event either way.
//!
//! Queued, as the PHP package's notices are queued once any open database
//! transaction commits: the application needs a queue worker, or the `sync`
//! queue connection.

mod country_names;
pub(crate) mod flow;
pub(crate) mod greeting;

use std::any::{Any, TypeId};
use std::borrow::Cow;
use std::sync::Arc;
use std::sync::LazyLock;

use laravel::auth::Authenticatable;
use laravel::event::{Dispatcher, Event};
use laravel::mail::{Mailable, Message};
use laravel::notification::{Mail, Notification, ReceivesMail, ToMail};
use laravel::time::Timestamp;
use laravel::time::tz::TimeZone;
use regex::Regex;
use sha1::{Digest, Sha1};

use crate::config::KeyringConfig;
use crate::events;
use crate::location::Location;
use crate::login::throttle::rate;
use crate::security_log;
use crate::sessions::describe_device;
use crate::user::IntegerId;

pub use self::flow::{
    AlreadyRegistered, ConfirmEmailChange, EmailAddressInUse, EmailChangeNotice, MailWith,
    ResetLink, VerificationLink,
};
pub use self::greeting::{Notifiable, greeting};

/// Every kind of security notice, as the PHP package's notification types
/// name them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NoticeKind {
    NewDevice,
    PasswordChanged,
    PasswordRemoved,
    /// A reset's or change's action was stopped early, so the password may
    /// have changed. The ports' own: the PHP package has no deadline.
    PasswordOutcomeUnknown,
    AuthenticatorAdded,
    AuthenticatorRemoved,
    SecondFactorFailed,
    RecoveryCodeUsed,
    RecoveryCodesGenerated,
    SuspiciousActivity,
    CloneSuspected,
    AccountLocked,
    EmailChanged,
    EmailChangeReverted,
}

impl NoticeKind {
    /// Its type, as the PHP package's `Keyring::notifications()` names it.
    pub fn key(self) -> &'static str {
        match self {
            Self::NewDevice => "new_device",
            Self::PasswordChanged => "password_changed",
            Self::PasswordRemoved => "password_removed",
            Self::PasswordOutcomeUnknown => "password_outcome_unknown",
            Self::AuthenticatorAdded => "authenticator_added",
            Self::AuthenticatorRemoved => "authenticator_removed",
            Self::SecondFactorFailed => "second_factor_failed",
            Self::RecoveryCodeUsed => "recovery_code_used",
            Self::RecoveryCodesGenerated => "recovery_codes_generated",
            Self::SuspiciousActivity => "suspicious_activity",
            Self::CloneSuspected => "clone_suspected",
            Self::AccountLocked => "account_locked",
            Self::EmailChanged => "email_changed",
            Self::EmailChangeReverted => "email_change_reverted",
        }
    }
}

/// A security notice, as the PHP package's `SecurityNotice` holds it: what
/// happened, and whichever of these it has to say. Some hold what users and
/// browsers sent (a key's name, a user agent), cut to one line of at most
/// 500 characters, so escape them wherever you show them.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SecurityNotice {
    pub kind: NoticeKind,
    /// `at` as text, such as "Mon, Nov 30, 2026 3:04 PM", in UTC.
    /// [`when_shown`](Self::when_shown) is the time as the email shows it.
    pub when: String,
    pub at: Timestamp,
    /// The timezone the email shows `at` in: the user's, as
    /// [`timezone_using`](crate::KeyringServiceProvider::timezone_using)
    /// gives it, or UTC.
    pub timezone: TimeZone,
    /// A readable name for the browser of the request it happened in.
    pub device: Option<String>,
    pub ip: Option<String>,
    /// The authenticator it's about, or for `second_factor_failed` the first
    /// step's method when it wasn't the password.
    pub name: Option<String>,
    /// For `recovery_code_used`, how many codes are left.
    pub remaining: Option<usize>,
    pub reasons: Option<String>,
    /// Where its button goes, for a notice with one.
    pub url: Option<String>,
    /// `support_contact`: a URL or an address.
    pub contact: Option<String>,
    /// Where `devices.locator` placed the request it happened in: whichever
    /// of `city`, `region` and `country` it knew, each as text cut to one
    /// line, and nothing else, so coordinates stay off the queue. `None`
    /// when it placed it nowhere. [`place`](Self::place) says it in words.
    pub location: Option<Location>,
    /// The greeting for who it's to, such as "Hello Taylor,", from
    /// [`greet_using`](crate::config::Notifications::greet_using), or `None`
    /// for none. Plain text, so escape it in HTML.
    pub greeting: Option<String>,
}

impl SecurityNotice {
    /// A security notice of `kind` at `at` in `timezone`, with every other
    /// field unset.
    pub fn new(kind: NoticeKind, at: Timestamp, timezone: TimeZone) -> Self {
        Self {
            kind,
            when: at.strftime(NOTICE_TIME).to_string(),
            at,
            timezone,
            device: None,
            ip: None,
            name: None,
            remaining: None,
            reasons: None,
            url: None,
            contact: None,
            location: None,
            greeting: None,
        }
    }

    /// Where the request came from, as the email says it: "near Leeds,
    /// United Kingdom", or "United Kingdom" when the country is all the
    /// locator knew, or `None`. An IP address only places someone roughly,
    /// so a town is "near". A two-letter country code is named in English,
    /// from the table the PHP package and the Go module share.
    pub fn place(&self) -> Option<String> {
        let text = |field: &str| {
            self.location
                .as_ref()?
                .get(field)?
                .as_str()
                .map(str::trim)
                .filter(|value| !value.is_empty())
        };
        let town = text("city").or_else(|| text("region"));
        let country = text("country").map(country_name);

        match (town, country) {
            (None, country) => country,
            (Some(town), None) => Some(format!("near {town}")),
            (Some(town), Some(country)) => Some(format!("near {town}, {country}")),
        }
    }

    /// The email's subject.
    pub fn subject(&self) -> String {
        match self.kind {
            NoticeKind::NewDevice => "New sign-in to your account".into(),
            NoticeKind::PasswordChanged => "Your password was changed".into(),
            NoticeKind::PasswordRemoved => "Your password was removed".into(),
            NoticeKind::PasswordOutcomeUnknown => "Your password may have been changed".into(),
            NoticeKind::AuthenticatorAdded => "A sign-in method was added".into(),
            NoticeKind::AuthenticatorRemoved => "A sign-in method was removed".into(),
            NoticeKind::SecondFactorFailed if self.name.is_none() => {
                "Someone entered your password".into()
            }
            NoticeKind::SecondFactorFailed => "Someone started signing in to your account".into(),
            NoticeKind::RecoveryCodeUsed => "A recovery code was used".into(),
            NoticeKind::RecoveryCodesGenerated => {
                "New recovery codes were made for your account".into()
            }
            NoticeKind::SuspiciousActivity => "Unusual activity on your account".into(),
            NoticeKind::CloneSuspected => "A security key may have been copied".into(),
            NoticeKind::AccountLocked => "Your account is locked".into(),
            NoticeKind::EmailChanged => "Your email address was changed".into(),
            NoticeKind::EmailChangeReverted => "Your email address change was undone".into(),
        }
    }

    /// What happened, the email's first line.
    pub fn intro(&self) -> String {
        let name = self.name.as_deref().unwrap_or_default();

        match self.kind {
            NoticeKind::NewDevice => {
                "Your account was just signed in to from a device we haven't seen before.".into()
            }
            NoticeKind::PasswordChanged => "The password for your account was just changed.".into(),
            NoticeKind::PasswordRemoved => "The password for your account was just removed. You \
                now sign in another way, such as with a passkey."
                .into(),
            NoticeKind::PasswordOutcomeUnknown => {
                "A change to the password for your account may have gone through, so your other \
                sessions were signed out."
                    .into()
            }
            NoticeKind::AuthenticatorAdded => {
                format!("\"{name}\" was added as a way to sign in to your account.")
            }
            NoticeKind::AuthenticatorRemoved => {
                format!("\"{name}\" was removed from your account.")
            }
            NoticeKind::SecondFactorFailed if self.name.is_none() => {
                "Someone signed in with your password but couldn't complete the second step. If \
                this wasn't you, your password is probably known to someone else."
                    .into()
            }
            NoticeKind::SecondFactorFailed => format!(
                "Someone signed in with {name} but couldn't complete the second step. If this \
                wasn't you, someone else can probably sign in to that account."
            ),
            NoticeKind::RecoveryCodeUsed => format!(
                "A recovery code was used to sign in to your account. You have {} left.",
                self.remaining.unwrap_or_default()
            ),
            NoticeKind::RecoveryCodesGenerated => {
                "A new set of recovery codes was made for your account. Any codes you saved \
                before no longer work."
                    .into()
            }
            NoticeKind::SuspiciousActivity => format!(
                "We noticed something unusual and asked for extra verification: {}",
                self.reasons.as_deref().unwrap_or_default()
            ),
            NoticeKind::CloneSuspected => format!(
                "\"{name}\" answered with an out-of-date counter, which can mean it was copied. \
                We refused the sign-in."
            ),
            NoticeKind::AccountLocked => {
                "Too many failed attempts to sign in have locked your account. Reset your \
                password to unlock it."
                    .into()
            }
            NoticeKind::EmailChanged => {
                "The email address on your account was just changed. You now sign in and recover \
                your account with the new address. To undo it, use the link in the email we \
                sent to the old address when the change was requested."
                    .into()
            }
            NoticeKind::EmailChangeReverted => {
                "A change to the email address on your account was just undone, and you were \
                signed out everywhere."
                    .into()
            }
        }
    }

    /// The label of the button to `url`, for notices that have one.
    pub fn action(&self) -> Option<&'static str> {
        match self.kind {
            NoticeKind::NewDevice => Some("This wasn't me"),
            NoticeKind::AuthenticatorAdded | NoticeKind::RecoveryCodesGenerated => {
                Some("Review your sign-in methods")
            }
            NoticeKind::AccountLocked => Some("Reset your password"),
            _ => None,
        }
    }

    /// What to do if it wasn't the user, the email's last word before who
    /// to contact.
    pub fn if_not_you(&self) -> &'static str {
        match self.kind {
            NoticeKind::AuthenticatorAdded => {
                "If you didn't add it, someone else may be signed in to your account. Remove it, \
                sign out of your account everywhere, and change your password straight away."
            }
            NoticeKind::PasswordOutcomeUnknown => {
                "If this wasn't you, reset your password and check your sign-in methods straight \
                away."
            }
            // Not a password to change: there's none now.
            NoticeKind::PasswordRemoved => {
                "If this wasn't you, someone else may be signed in to your account. Sign out of \
                your account everywhere and remove any sign-in method you don't recognise \
                straight away."
            }
            NoticeKind::RecoveryCodesGenerated => {
                "If you didn't make them, someone else may be signed in to your account. Sign out \
                of your account everywhere, change your password, and remove any sign-in method \
                you don't recognise straight away."
            }
            _ => {
                "If this wasn't you, change your password and check your sign-in methods straight \
                away."
            }
        }
    }

    /// `at` as the email shows it, as the PHP package's
    /// `SecurityNotice::whenFor()` with an English locale: Carbon's `llll`,
    /// such as "Thu, Dec 3, 2026 7:41 PM", in [`timezone`](Self::timezone).
    /// Each notice is made for the one person it goes to, so it takes no
    /// notifiable.
    pub fn when_shown(&self) -> String {
        self.at
            .to_zoned_datetime(self.timezone.clone())
            .strftime(NOTICE_TIME)
            .to_string()
    }

    /// The details the email lists: when, the device, where it was and the
    /// IP address.
    fn details(&self) -> Vec<(&'static str, Cow<'_, str>)> {
        [
            ("When", Some(Cow::Owned(self.when_shown()))),
            ("Device", self.device.as_deref().map(Cow::Borrowed)),
            ("Location", self.place().map(Cow::Owned)),
            ("IP address", self.ip.as_deref().map(Cow::Borrowed)),
        ]
        .into_iter()
        .filter_map(|(label, value)| {
            value
                .filter(|value| !value.is_empty())
                .map(|value| (label, value))
        })
        .collect()
    }

    /// Keyring's own email for the notice, as the PHP package's
    /// `SecurityNotice::toMail()` builds it: the greeting when it has one,
    /// the intro, the details, the button when it has one, what to do if it
    /// wasn't the user, and who to contact. A plain-text body, and an HTML
    /// one with everything escaped.
    pub fn message(&self) -> Message {
        let (mut text, mut html) = crate::emails::opening(self.greeting.as_deref());
        text.push(self.intro());
        html.push(paragraph(&self.intro()));

        for (label, value) in self.details() {
            text.push(format!("{label}: {value}"));
            html.push(paragraph(&format!("{label}: {value}")));
        }

        if let (Some(url), Some(action)) = (&self.url, self.action()) {
            text.push(format!("{action}: {url}"));
            html.push(format!(
                "<p><a href=\"{}\">{}</a></p>",
                escape(url),
                escape(action)
            ));
        }

        text.push(self.if_not_you().to_owned());
        html.push(paragraph(self.if_not_you()));

        if let Some(contact) = &self.contact {
            let line = "If this wasn't you and you need help, contact us:";
            text.push(format!("{line} {contact}"));
            html.push(match contact_href(contact) {
                Some(href) => format!(
                    "<p>{} <a href=\"{}\">{}</a></p>",
                    escape(line),
                    escape(&href),
                    escape(contact)
                ),
                None => paragraph(&format!("{line} {contact}")),
            });
        }

        Message::new()
            .subject(self.subject())
            .text(text.join("\n\n"))
            .html(html.join("\n"))
    }
}

impl<U: ReceivesMail + Send + Sync + 'static> Notification<U> for SecurityNotice {
    type Channels = Mail;
}

impl<U: ReceivesMail> ToMail<U> for SecurityNotice {
    fn mail(&self, _user: &U) -> laravel::Result<impl Mailable> {
        Ok(config().notifications.message(self))
    }
}

/// The code for signing in with an emailed code, or for adding one as a
/// sign-in method (`enrolling`), as the PHP package's `VerificationCode`
/// notification has it. Sent at once rather than queued, so it arrives while
/// the user waits, and to their address whether or not it's verified, as the
/// PHP package sends it: a code for a sign in only goes to an account that
/// may sign in, and enrolling one takes a verified address already.
///
/// The code is in a line of its own text, as one run of digits beside the
/// word "code", in the HTML and the plain-text part alike. That's what mail
/// apps look for when they offer to copy a code or fill it in. Nothing
/// promises they will: it's their guess, not a standard. It isn't in the
/// subject, which mail providers and apps keep in their logs.
#[derive(Clone)]
#[non_exhaustive]
pub struct VerificationCode {
    /// The code, which nothing should log.
    pub code: String,
    /// How long it's good for, in whole minutes.
    pub minutes: u64,
    /// Whether it's for adding the address as a sign-in method.
    pub enrolling: bool,
    /// Whether it's for signing in by email alone
    /// ([`EmailCodes::as_sign_in`](crate::config::EmailCodes::as_sign_in)),
    /// where no password was typed, so the email says nothing of one.
    pub signing_in: bool,
    /// Whether the user has no password, as the PHP package's
    /// `$withoutPassword`: for any code but one that signs in (which says
    /// nothing of a password whatever this is), the email then says nothing
    /// of one either.
    pub without_password: bool,
    /// `support_contact`: a URL or an address.
    pub contact: Option<String>,
    /// The sign-in link, when the factor sends one
    /// ([`EmailCodes::with_link`](crate::config::EmailCodes::with_link)): a
    /// button that signs in from the browser that started, and anywhere
    /// else opens a page asking for the code to be typed in that browser.
    /// It carries the code, so nothing should log it either.
    pub url: Option<String>,
    /// The greeting for the user, such as "Hello Taylor,", from
    /// [`greet_using`](crate::config::Notifications::greet_using), or `None`
    /// for none. Plain text, so escape it in HTML.
    pub greeting: Option<String>,
}

// By hand, so the code never reaches a log through `{:?}`.
impl std::fmt::Debug for VerificationCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerificationCode")
            .field("code", &"[redacted]")
            .field("minutes", &self.minutes)
            .field("enrolling", &self.enrolling)
            .field("signing_in", &self.signing_in)
            .field("without_password", &self.without_password)
            .field("contact", &self.contact)
            .field("url", &self.url.as_ref().map(|_| "[redacted]"))
            .field("greeting", &self.greeting)
            .finish()
    }
}

impl VerificationCode {
    /// A verification code email holding `code`, good for `minutes` whole
    /// minutes, with every other field at its default.
    pub fn new(code: impl Into<String>, minutes: u64) -> Self {
        Self {
            code: code.into(),
            minutes,
            enrolling: false,
            signing_in: false,
            without_password: false,
            contact: None,
            url: None,
            greeting: None,
        }
    }

    /// The email's first line, with the code beside the word "code".
    pub fn intro(&self) -> String {
        format!("Your verification code is {}", self.code)
    }

    /// What to do if it wasn't the user who asked for it.
    pub fn if_not_you(&self) -> &'static str {
        if self.signing_in {
            "If you didn't try to sign in, you can ignore this email. Nobody can sign in without \
             this code."
        } else if self.without_password {
            "If you didn't ask for this code, someone may be signed in to your account. Please \
             sign out of your other sessions and check your sign-in methods."
        } else if self.enrolling {
            "If you didn't ask to add this email as a sign-in method, someone may be signed in to \
             your account. Please change your password."
        } else {
            "If you didn't try to sign in, someone may know your password. Please change it."
        }
    }

    /// Keyring's own email for the code, with the PHP package's wording: a
    /// plain-text body, and an HTML one, opening with the greeting when it
    /// has one. With a `url`, a "Sign in" button follows the code, and says
    /// where it works.
    pub fn message(&self) -> Message {
        let expires = format!("It expires in {} minutes.", self.minutes);
        let (mut text, mut html) = crate::emails::opening(self.greeting.as_deref());
        text.extend([self.intro(), expires.clone()]);
        html.extend([paragraph(&self.intro()), paragraph(&expires)]);

        if let Some(url) = &self.url {
            let only_there = "The button only works in the browser where you started signing \
                              in. Anywhere else, type the code in that browser instead.";
            text.push(format!("Sign in: {url}"));
            text.push(only_there.to_owned());
            html.push(format!("<p><a href=\"{}\">Sign in</a></p>", escape(url)));
            html.push(paragraph(only_there));
        }

        text.push(self.if_not_you().to_owned());
        html.push(paragraph(self.if_not_you()));

        if let Some(contact) = &self.contact {
            let line = "If this wasn't you and you need help, contact us:";
            text.push(format!("{line} {contact}"));
            html.push(match contact_href(contact) {
                Some(href) => format!(
                    "<p>{} <a href=\"{}\">{}</a></p>",
                    escape(line),
                    escape(&href),
                    escape(contact)
                ),
                None => paragraph(&format!("{line} {contact}")),
            });
        }

        Message::new()
            .subject("Your verification code")
            .text(text.join("\n\n"))
            .html(html.join("\n"))
    }
}

/// A two-letter country code's English name ("GB" is "United Kingdom"),
/// from the table `bin/country-names` writes from ICU. A code it doesn't
/// know, and anything that isn't a code, is as the locator gave it.
fn country_name(country: &str) -> String {
    let code = country.to_ascii_uppercase();
    let found = (country.len() == 2 && country.bytes().all(|letter| letter.is_ascii_alphabetic()))
        .then(|| {
            country_names::ENGLISH
                .binary_search_by_key(&code.as_str(), |&(code, _)| code)
                .ok()
        })
        .flatten();

    found.map_or_else(
        || country.to_owned(),
        |found| country_names::ENGLISH[found].1.to_owned(),
    )
}

fn paragraph(text: &str) -> String {
    format!("<p>{}</p>", escape(text))
}

/// Text as HTML that shows it as it is.
fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());

    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }

    escaped
}

/// Where the support contact links to, as the PHP package's
/// `MailText::contact()`: an address as `mailto:`, a web page as it is, and
/// anything else, like a phone number, not at all.
fn contact_href(contact: &str) -> Option<String> {
    let is_address = contact.split_once('@').is_some_and(|(name, domain)| {
        !name.is_empty()
            && domain.contains('.')
            && !contact
                .chars()
                .any(|character| character.is_whitespace() || "<>()".contains(character))
    });

    if is_address && !contact.contains("://") {
        return Some(format!("mailto:{contact}"));
    }

    ((contact.starts_with("https://") || contact.starts_with("http://"))
        && !contact
            .chars()
            .any(|character| character.is_whitespace() || "<>()".contains(character)))
    .then(|| contact.to_owned())
}

fn config() -> KeyringConfig {
    laravel::config().section::<KeyringConfig>().clone()
}

/// One capped line, whatever the application does with it: a key's name and
/// a user agent are whatever was sent. As the PHP package's `clean()`: at
/// most 500 characters (and "..."), with its whitespace squished.
fn clean(value: &str) -> String {
    let limited: String = if value.chars().count() > 500 {
        let cut: String = value.chars().take(500).collect();
        format!("{}...", cut.trim_end())
    } else {
        value.to_owned()
    };

    limited.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether the user may be told: a user type that derives Laravel for Rust's
/// `MustVerifyEmail` only once the address is verified, since until then it
/// may be anyone's.
pub(crate) fn address_proven<U: Any>(user: &U) -> bool {
    laravel::__inventory::iter::<laravel::auth::__VerifiedUser>
        .into_iter()
        .find(|registered| (registered.user)() == TypeId::of::<U>())
        .is_none_or(|registered| (registered.verified)(user))
}

/// What a notice has beyond when, the device and the IP address.
#[derive(Debug, Default)]
struct With {
    name: Option<String>,
    remaining: Option<usize>,
    reasons: Option<String>,
    url: Option<String>,
}

/// Send a notice to the user, as the PHP package's `send()`: unless it's
/// turned off, the user has no address, their address isn't proven, or
/// they've had `limits.notices` of this kind lately.
async fn send<U>(
    user: &U,
    kind: NoticeKind,
    with: With,
    address_proven_anyway: bool,
) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    let config = config();

    if !config.notifications.enabled(kind) || user.mail_address().is_none() {
        return Ok(());
    }

    if !address_proven_anyway && !address_proven(user) {
        return Ok(());
    }

    // A few of each kind, however often the event comes.
    if let Some(limit) = config.limits.notices {
        let recipient = format!(
            "{}:{}",
            config.authenticatable_type,
            user.auth_id().to_i64()?
        );
        let key = format!(
            "keyring-notice:{}",
            hex::encode(Sha1::digest(
                format!("{}|{recipient}", kind.key()).as_bytes()
            ))
        );

        if rate::too_many_attempts(&key, u64::from(limit)).await? {
            return Ok(());
        }

        rate::hit(&key, config.limits.notices_per).await?;
    }

    let mut notice = notice(kind, with, true, &config).await;
    notice.timezone = timezone_of(user);
    notice.greeting = config.notifications.greeting(Notifiable::User(user));

    // Laravel for Rust builds the email as it queues it, where the PHP package
    // builds it in the queue worker: an address the mailer won't take is
    // reported, and the request carries on, as it would in PHP.
    if let Err(error) = laravel::notification::to(user).queue(notice).await {
        laravel::report(error);
    }

    Ok(())
}

/// The notice, with when, and the device and IP address of the request it
/// happened in unless `describe_request` is off.
async fn notice(
    kind: NoticeKind,
    with: With,
    describe_request: bool,
    config: &KeyringConfig,
) -> SecurityNotice {
    let visitor = security_log::visitor().await;
    let at = laravel::now();
    let (device, ip, location) = if describe_request {
        let location = match &visitor.request {
            Some(request) => located(request, config).await,
            None => None,
        };

        (
            describe_device(visitor.user_agent.as_deref()).map(|device| clean(&device)),
            visitor.ip,
            location,
        )
    } else {
        (None, None, None)
    };

    SecurityNotice {
        kind,
        when: at.strftime(NOTICE_TIME).to_string(),
        at: at.timestamp(),
        timezone: TimeZone::UTC,
        device,
        ip,
        name: with.name.map(|name| clean(&name)),
        remaining: with.remaining,
        reasons: with.reasons.map(|reasons| clean(&reasons)),
        url: with.url,
        contact: config.support_contact.clone(),
        location,
        greeting: None,
    }
}

/// Where the locator placed the request, looked up once per request as for
/// its device, so a sign in asks no more than it did. A request that
/// wasn't located before, such as a password change, now is, for a notice
/// that's on. With no locator, or one that failed (and was reported), it's
/// unknown.
///
/// Only the town, region and country the email names, as text, each cut
/// to one line, and only those that aren't blank: coordinates, and
/// whatever else a locator returns, would otherwise sit on the queue. A
/// location with none of them is none.
async fn located(request: &laravel::http::Request, config: &KeyringConfig) -> Option<Location> {
    let location: Location = crate::location::of(request, config)
        .await?
        .into_iter()
        .filter(|(field, _)| matches!(field.as_str(), "city" | "region" | "country"))
        .filter_map(|(field, value)| {
            let part = place_part(&field, value.as_str()?)?;

            Some((field, serde_json::Value::String(part)))
        })
        .collect();

    (!location.is_empty()).then_some(location)
}

/// A part of a location as the email may show it, or `None` to leave it
/// out, as the PHP package's `placePart()`. A header locator's parts come
/// from the request, so they're held to what a place name looks like, the
/// same in every port: one line, without control or formatting characters
/// (bar the zero-width joiners some scripts need), and not blank. A
/// country is a two-letter code, so Cloudflare's "T1" for Tor, which names
/// no place a reader would know, is left out; the risk signals, which read
/// the locator themselves, still see it. A town or region is at most 64
/// characters, and nothing a mail app might show as a link or an address:
/// no `/`, `:` or `@`, and no dot between letters or digits, as in a
/// domain.
fn place_part(field: &str, value: &str) -> Option<String> {
    static HIDDEN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"[\p{Cc}&&[^\t\n\x0B\x0C\r]]|[\p{Cf}&&[^\x{200C}\x{200D}]]")
            .expect("a valid pattern")
    });
    static LINKISH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"[/:@]|[\p{L}\p{N}_]\.[\p{L}\p{N}_]").expect("a valid pattern")
    });

    let value = clean(&HIDDEN.replace_all(value, ""));
    let fits = if field == "country" {
        value.len() == 2 && value.bytes().all(|letter| letter.is_ascii_alphabetic())
    } else {
        !value.is_empty() && value.chars().count() <= 64 && !LINKISH.is_match(&value)
    };

    fits.then_some(value)
}

/// Carbon's `llll` in English, which is also the PHP package's
/// `toDayDateTimeString()`.
const NOTICE_TIME: &str = "%a, %b %-d, %Y %-I:%M %p";

/// The application's timezone for each of its users `U`, kept as a config
/// section the provider sets, as the policy closure is.
pub(crate) struct NoticeTimezone<U>(pub(crate) Arc<TimezoneOf<U>>);

pub(crate) type TimezoneOf<U> = dyn Fn(&U) -> Option<String> + Send + Sync;

/// The timezone the user's notices show their time in: what
/// [`timezone_using`](crate::KeyringServiceProvider::timezone_using) gives,
/// or UTC for none, a blank one, or one that doesn't exist, which is
/// reported, as the PHP package's `rescue()` reports it.
fn timezone_of<U: 'static>(user: &U) -> TimeZone {
    let given = laravel::config()
        .get::<NoticeTimezone<U>>()
        .and_then(|timezone| (timezone.0)(user));
    let Some(name) = given
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
    else {
        return TimeZone::UTC;
    };

    TimeZone::get(name).unwrap_or_else(|error| {
        laravel::report(UnknownTimezone {
            name: name.to_owned(),
            source: error,
        });
        TimeZone::UTC
    })
}

/// Reported when
/// [`timezone_using`](crate::KeyringServiceProvider::timezone_using) gives
/// a timezone that doesn't exist, and the email goes in UTC.
#[derive(Debug)]
pub struct UnknownTimezone {
    /// The timezone it gave.
    pub name: String,
    source: laravel::time::Error,
}

impl std::fmt::Display for UnknownTimezone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "keyring: timezone_using gave a timezone that doesn't exist: {:?}",
            self.name
        )
    }
}

impl std::error::Error for UnknownTimezone {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Send a notice to a bare address rather than a user, as the PHP package
/// sends one to `Notification::route('mail', ...)`: the old address an
/// email change replaced, say. Counted against the address, lowercased.
async fn send_to_address(
    address: &str,
    kind: NoticeKind,
    describe_request: bool,
) -> laravel::Result<()> {
    let config = config();

    if !config.notifications.enabled(kind) || address.is_empty() {
        return Ok(());
    }

    let recipient = format!("mail:{}", address.to_lowercase());

    if crate::emails::notifying(kind.key(), &recipient, &config)
        .await?
        .is_some()
    {
        return Ok(());
    }

    let notice = SecurityNotice {
        greeting: config.notifications.greeting(Notifiable::Address(address)),
        ..notice(kind, With::default(), describe_request, &config).await
    };
    let message = config.notifications.message(&notice);

    if let Err(error) = laravel::mail::to(laravel::mail::Address::new(address))
        .queue(message)
        .await
    {
        laravel::report(error);
    }

    Ok(())
}

/// The application's page for sign-in methods, `authenticators_url`, when
/// it has one, as a full URL: a path goes after the
/// [link root](crate::link_root), never the request's `Host` header, as the
/// PHP package's `Url::page()`.
fn authenticators_page(config: &KeyringConfig) -> Option<String> {
    let url = config
        .authenticators_url
        .as_deref()
        .filter(|url| !url.is_empty())?;

    Some(
        if url.starts_with("https://") || url.starts_with("http://") {
            url.to_owned()
        } else {
            crate::emails::link(&format!("/{}", url.trim_start_matches('/')))
        },
    )
}

/// The PHP package's `SendSecurityNotifications`: the notices for
/// Keyring's events, for the users `U`.
pub(crate) fn listen<U>(events: &mut Dispatcher)
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    events
        .listen(new_device::<U>)
        .listen(unrecorded_device::<U>)
        .listen(password_changed::<U>)
        .listen(password_removed::<U>)
        .listen(password_reset::<U>)
        .listen(password_outcome_unknown::<U>)
        .listen(authenticator_added::<U>)
        .listen(authenticator_removed::<U>)
        .listen(factor_failed::<U>)
        .listen(recovery_code_used::<U>)
        .listen(recovery_codes_generated::<U>)
        .listen(risk_assessed::<U>)
        .listen(clone_suspected::<U>)
        .listen(account_locked::<U>)
        .listen(email_changed::<U>)
        .listen(email_change_reverted::<U>);
}

/// The user now has the new address, and the old one gets its own copy.
async fn email_changed<U>(event: Event<events::EmailChanged<U>>) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    send(
        &event.user,
        NoticeKind::EmailChanged,
        With::default(),
        false,
    )
    .await?;

    match &event.change.previous_value {
        Some(previous) => send_to_address(previous, NoticeKind::EmailChanged, true).await,
        None => Ok(()),
    }
}

/// Only a change that applied ever gave the new address the account, so
/// there's nothing to tell it otherwise. That address may be whoever took
/// the account, so its copy leaves out the owner's device, IP address and
/// location.
async fn email_change_reverted<U>(
    event: Event<events::EmailChangeReverted<U>>,
) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    send(
        &event.user,
        NoticeKind::EmailChangeReverted,
        With::default(),
        false,
    )
    .await?;

    if event.change.applied_at.is_some() {
        send_to_address(&event.change.value, NoticeKind::EmailChangeReverted, false).await?;
    }

    Ok(())
}

/// With the "this wasn't me" button, the device's signed report link.
async fn new_device<U>(event: Event<events::NewDeviceSignedIn<U>>) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    let with = With {
        url: Some(event.revoke_url(None)?),
        ..With::default()
    };

    send(&event.user, NoticeKind::NewDevice, with, false).await
}

/// The same notice, with no "this wasn't me" link: there's no device for it
/// to sign out.
async fn unrecorded_device<U>(
    event: Event<events::UnrecordedDeviceSignedIn<U>>,
) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    send(&event.user, NoticeKind::NewDevice, With::default(), false).await
}

async fn password_changed<U>(event: Event<events::PasswordChanged<U>>) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    send(
        &event.user,
        NoticeKind::PasswordChanged,
        With::default(),
        false,
    )
    .await
}

async fn password_removed<U>(event: Event<events::PasswordRemoved<U>>) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    send(
        &event.user,
        NoticeKind::PasswordRemoved,
        With::default(),
        false,
    )
    .await
}

/// The reset link went to the account's address, so whoever finished the
/// reset reads that mailbox: it's told even if nobody verified it before.
/// Not when the account's address has changed since the link went out.
async fn password_reset<U>(event: Event<events::PasswordReset<U>>) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    send(
        &event.user,
        NoticeKind::PasswordChanged,
        With::default(),
        event.address_proven,
    )
    .await
}

/// One from a reset goes to an address that isn't verified too, as the
/// reset's own notice does: the link went there.
async fn password_outcome_unknown<U>(
    event: Event<events::PasswordOutcomeUnknown<U>>,
) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    send(
        &event.user,
        NoticeKind::PasswordOutcomeUnknown,
        With::default(),
        event.via == "reset",
    )
    .await
}

async fn authenticator_added<U>(event: Event<events::AuthenticatorAdded<U>>) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    let with = With {
        name: Some(event.authenticator.name.clone()),
        url: authenticators_page(&config()),
        ..With::default()
    };

    send(&event.user, NoticeKind::AuthenticatorAdded, with, false).await
}

async fn authenticator_removed<U>(
    event: Event<events::AuthenticatorRemoved<U>>,
) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    let with = With {
        name: Some(event.authenticator.name.clone()),
        ..With::default()
    };

    send(&event.user, NoticeKind::AuthenticatorRemoved, with, false).await
}

/// A later step of a sign in failed once the first had passed. After the
/// password, the notice says the password was used; after anything else
/// (a passkey, single sign-on), it names that first factor.
async fn factor_failed<U>(event: Event<events::FactorFailed<U>>) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    let (Some(user), Some(first)) = (&event.user, event.first_factor()) else {
        return Ok(());
    };

    let with = if event.after_password() {
        With::default()
    } else {
        With {
            name: Some(first.factor.clone()),
            ..With::default()
        }
    };

    send(user, NoticeKind::SecondFactorFailed, with, false).await
}

async fn recovery_code_used<U>(event: Event<events::RecoveryCodeUsed<U>>) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    let with = With {
        remaining: Some(event.remaining),
        ..With::default()
    };

    send(&event.user, NoticeKind::RecoveryCodeUsed, with, false).await
}

async fn recovery_codes_generated<U>(
    event: Event<events::RecoveryCodesGenerated<U>>,
) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    let with = With {
        url: authenticators_page(&config()),
        ..With::default()
    };

    send(&event.user, NoticeKind::RecoveryCodesGenerated, with, false).await
}

/// When the action says to tell the user, with the reasons, as the PHP
/// package's `riskAssessed()` joins them.
async fn risk_assessed<U>(event: Event<events::RiskAssessed<U>>) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    if !event.action.notify {
        return Ok(());
    }

    let with = With {
        reasons: Some(event.risk.reasons().join(" ")),
        ..With::default()
    };

    send(&event.user, NoticeKind::SuspiciousActivity, with, false).await
}

async fn clone_suspected<U>(event: Event<events::CloneSuspected<U>>) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    let with = With {
        name: Some(event.authenticator.name.clone()),
        ..With::default()
    };

    send(&event.user, NoticeKind::CloneSuspected, with, false).await
}

/// The account stays locked until its limits are cleared, so the notice
/// links to the reset form while password resets are on.
///
/// It's said in the middle of a refused sign in, which has to take as long
/// for an account as for a name nobody has. With the `sync` queue the email
/// would be sent before the answer, past the timebox, so it's sent in the
/// background instead, in this request's context: its address and browser
/// are still the attempt's. Its failure is reported.
async fn account_locked<U>(event: Event<events::AccountLocked<U>>) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    let user = event.user.clone();
    // The account stays locked until its password is reset, so the notice
    // carries the way to the reset form when the application has one.
    let with = With {
        url: {
            let config = config();

            (config.features.reset_passwords && config.registers(&crate::login::Factor::Password))
                .then(|| crate::emails::link(&crate::urls::path("/forgot-password")))
        },
        ..With::default()
    };

    laravel::task::background(
        async move { send(&user, NoticeKind::AccountLocked, with, false).await },
    )
}

#[cfg(test)]
mod tests {
    use laravel::Application;
    use laravel::hash::PasswordHash;
    use laravel::mail::Address;

    use super::*;

    /// A user type that derives `MustVerifyEmail`, which Laravel for Rust
    /// registers, and whose address may be missing.
    #[derive(Clone, laravel::auth::MustVerifyEmail)]
    struct Member {
        id: i64,
        email: String,
        email_verified_at: Option<Timestamp>,
    }

    impl Authenticatable for Member {
        type Id = i64;

        fn auth_id(&self) -> i64 {
            self.id
        }

        fn auth_password(&self) -> Option<&PasswordHash> {
            None
        }

        fn remember_token(&self) -> Option<&str> {
            None
        }
    }

    impl ReceivesMail for Member {
        fn mail_address(&self) -> Option<Address> {
            (!self.email.is_empty()).then(|| Address::new(&self.email))
        }
    }

    fn member(id: i64, email: &str, verified: bool) -> Member {
        Member {
            id,
            email: email.to_owned(),
            email_verified_at: verified.then(|| laravel::now().timestamp()),
        }
    }

    fn app() -> Application {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_config(|config, _| {
                config.set(KeyringConfig::default());
            })
            .create()
    }

    #[laravel::test(app = app)]
    async fn an_address_nobody_has_verified_hears_nothing_until_it_is(
        _app: Application,
    ) -> laravel::Result<()> {
        let notifications = laravel::notification::fake();
        let unverified = member(1, "new@example.test", false);
        let verified = member(2, "known@example.test", true);

        send(&unverified, NoticeKind::NewDevice, With::default(), false).await?;
        notifications.assert_nothing_sent();

        send(&verified, NoticeKind::NewDevice, With::default(), false).await?;
        notifications.assert_sent_to::<SecurityNotice>(&verified);
        notifications.assert_sent_times::<SecurityNotice>(1);

        Ok(())
    }

    #[laravel::test(app = app)]
    async fn a_user_without_an_address_hears_nothing(_app: Application) -> laravel::Result<()> {
        let notifications = laravel::notification::fake();

        send(
            &member(1, "", true),
            NoticeKind::NewDevice,
            With::default(),
            false,
        )
        .await?;

        notifications.assert_nothing_sent();

        Ok(())
    }

    #[laravel::test(app = app)]
    async fn a_password_reset_tells_an_address_nobody_verified(
        _app: Application,
    ) -> laravel::Result<()> {
        let notifications = laravel::notification::fake();
        let unverified = member(1, "new@example.test", false);

        // The reset link went to the address, so whoever finished it reads
        // that mailbox.
        password_reset(Event::__new(std::sync::Arc::new(
            events::PasswordReset::new(unverified.clone()),
        )))
        .await?;

        notifications.assert_sent_to_where::<SecurityNotice>(&unverified, |sent| {
            sent.notification().kind == NoticeKind::PasswordChanged
        });

        Ok(())
    }

    fn notice(kind: NoticeKind) -> SecurityNotice {
        SecurityNotice {
            kind,
            when: "Mon, Nov 30, 2026 3:04 PM".into(),
            at: "2026-11-30T15:04:00Z".parse().unwrap(),
            timezone: TimeZone::UTC,
            device: Some("Firefox on Windows".into()),
            ip: Some("203.0.113.9".into()),
            name: None,
            remaining: None,
            reasons: None,
            url: None,
            contact: None,
            location: None,
            greeting: None,
        }
    }

    /// The text and the HTML of Keyring's own email for the notice.
    fn rendered(notice: &SecurityNotice) -> String {
        let email = laravel::mail::render(notice.message()).expect("the email");

        format!(
            "{}\n---\n{}",
            email.text().unwrap_or_default(),
            email.html().unwrap_or_default()
        )
    }

    fn located(location: serde_json::Value) -> SecurityNotice {
        SecurityNotice {
            location: location.as_object().cloned(),
            ..notice(NoticeKind::NewDevice)
        }
    }

    #[test]
    fn the_place_is_near_the_town_in_the_named_country_or_the_country_alone() {
        let place = |location| located(location).place();

        assert_eq!(
            place(serde_json::json!({ "city": "Leeds", "region": "England", "country": "GB" }))
                .as_deref(),
            Some("near Leeds, United Kingdom")
        );
        assert_eq!(
            place(serde_json::json!({ "country": "GB" })).as_deref(),
            Some("United Kingdom")
        );
        assert_eq!(
            place(serde_json::json!({ "city": "Leeds" })).as_deref(),
            Some("near Leeds")
        );
        assert_eq!(place(serde_json::json!({})), None);
    }

    #[test]
    fn the_place_is_as_the_locator_gave_it_when_it_is_no_country_code() {
        let place = |location| located(location).place();

        assert_eq!(
            place(serde_json::json!({ "country": "England" })).as_deref(),
            Some("England")
        );
        assert_eq!(
            place(serde_json::json!({ "region": "Yorkshire", "country": " " })).as_deref(),
            Some("near Yorkshire")
        );
        assert_eq!(
            place(serde_json::json!({ "country": "T1" })).as_deref(),
            Some("T1")
        );
        assert_eq!(
            place(serde_json::json!({ "latitude": 53.8, "longitude": -1.55 })),
            None
        );
    }

    #[test]
    fn a_part_of_a_location_that_doesnt_look_like_a_place_is_left_out() {
        let long = "a".repeat(600);
        let exactly = "a".repeat(64);
        let cases = [
            ("city", long.as_str(), None),
            ("city", exactly.as_str(), Some(exactly.as_str())),
            ("city", "[Leeds](https://evil.example/l)", None),
            ("city", "evil.example", None),
            ("region", "me@evil", None),
            ("city", "call:me", None),
            ("city", "St. Albans", Some("St. Albans")),
            ("city", "  Leeds\n\tnext ", Some("Leeds next")),
            ("city", "Lee\u{202E}ds\u{0007}\u{200B}", Some("Leeds")),
            (
                "region",
                "Ab\u{200C}c\u{200D}d",
                Some("Ab\u{200C}c\u{200D}d"),
            ),
            ("city", " \u{200B} ", None),
            ("country", "GB", Some("GB")),
            ("country", "England", None),
            ("country", "GBR", None),
            ("country", "T1", None),
        ];

        for (field, value, kept) in cases {
            assert_eq!(
                place_part(field, value).as_deref(),
                kept,
                "{field}: {value:?}"
            );
        }
    }

    #[test]
    fn a_country_is_named_in_english_from_the_table_every_port_shares() {
        assert_eq!(country_name("GB"), "United Kingdom");
        assert_eq!(country_name("US"), "United States");
        assert_eq!(country_name("gb"), "United Kingdom");
        // Where older ICU says "Macedonia", "Swaziland" and "Turkey".
        assert_eq!(country_name("MK"), "North Macedonia");
        assert_eq!(country_name("SZ"), "Eswatini");
        assert_eq!(country_name("TR"), "Türkiye");
        assert_eq!(country_name("XK"), "Kosovo");
        assert_eq!(country_name("QQ"), "QQ");
        assert!(country_names::ENGLISH.is_sorted_by_key(|(code, _)| *code));
    }

    #[laravel::test(app = app)]
    async fn every_notice_says_where_after_the_device_and_nothing_without_a_location(
        _app: Application,
    ) -> laravel::Result<()> {
        let kinds = [
            NoticeKind::NewDevice,
            NoticeKind::PasswordChanged,
            NoticeKind::AuthenticatorAdded,
            NoticeKind::AuthenticatorRemoved,
            NoticeKind::SecondFactorFailed,
            NoticeKind::RecoveryCodeUsed,
            NoticeKind::RecoveryCodesGenerated,
            NoticeKind::SuspiciousActivity,
            NoticeKind::CloneSuspected,
            NoticeKind::AccountLocked,
            NoticeKind::EmailChanged,
            NoticeKind::EmailChangeReverted,
        ];

        for kind in kinds {
            let with = SecurityNotice {
                location: serde_json::json!({ "country": "GB" }).as_object().cloned(),
                ..notice(kind)
            };
            let without = notice(kind);

            assert!(
                rendered(&with).contains(
                    "Device: Firefox on Windows\n\nLocation: United Kingdom\n\nIP address: 203.0.113.9"
                ),
                "{kind:?}"
            );
            assert!(!rendered(&without).contains("Location"), "{kind:?}");
        }

        Ok(())
    }

    #[laravel::test(app = app)]
    async fn a_place_from_the_locator_is_plain_text_in_the_html(
        _app: Application,
    ) -> laravel::Result<()> {
        let notice = located(serde_json::json!({
            "city": "[Leeds](https://evil.example/l)",
            "country": "<https://evil.example/c>",
        }));
        let message = rendered(&notice);

        assert!(message.contains(
            "<p>Location: near [Leeds](https://evil.example/l), &lt;https://evil.example/c&gt;</p>"
        ));
        assert!(!message.contains("href=\"https://evil.example"));

        Ok(())
    }

    #[test]
    fn a_removed_password_says_how_the_user_signs_in_now_and_asks_for_no_password() {
        let removed = notice(NoticeKind::PasswordRemoved);

        assert_eq!(removed.subject(), "Your password was removed");
        assert_eq!(
            removed.intro(),
            "The password for your account was just removed. You now sign in another way, such \
            as with a passkey."
        );
        assert_eq!(
            removed.if_not_you(),
            "If this wasn't you, someone else may be signed in to your account. Sign out of your \
            account everywhere and remove any sign-in method you don't recognise straight away."
        );
    }

    #[test]
    fn a_failed_second_step_after_the_password_says_the_password_was_used() {
        let failed = notice(NoticeKind::SecondFactorFailed);

        assert_eq!(failed.subject(), "Someone entered your password");
        assert!(failed.intro().contains("your password is probably known"));
    }

    #[laravel::test(app = app)]
    async fn whatever_a_user_named_a_key_is_escaped_in_the_html(
        _app: Application,
    ) -> laravel::Result<()> {
        let cloned = SecurityNotice {
            name: Some("<a href=\"https://evil.test\">key</a>".into()),
            ..notice(NoticeKind::CloneSuspected)
        };
        let email = laravel::mail::render(cloned.message())?;
        let html = email.html().unwrap_or_default();

        assert!(
            html.contains(
                "<p>&quot;&lt;a href=&quot;https://evil.test&quot;&gt;key&lt;/a&gt;&quot; answered"
            ),
            "{html}"
        );
        assert!(!html.contains("<a href=\"https://evil.test\">"), "{html}");
        // The plain text shows it as it was named.
        assert!(
            email
                .text()
                .unwrap_or_default()
                .starts_with("\"<a href=\"https://evil.test\">key</a>\" answered")
        );

        Ok(())
    }

    #[test]
    fn the_support_contact_is_a_link_when_its_an_address_or_a_web_page() {
        assert_eq!(
            contact_href("help@example.com").as_deref(),
            Some("mailto:help@example.com")
        );
        assert_eq!(
            contact_href("https://example.com/help").as_deref(),
            Some("https://example.com/help")
        );
        assert_eq!(contact_href("+44 20 7946 0000"), None);
    }

    #[test]
    fn what_a_browser_sent_is_one_line_of_at_most_500_characters() {
        assert_eq!(clean("  Firefox \n on\tWindows "), "Firefox on Windows");
        assert_eq!(clean(&"a".repeat(600)).chars().count(), 503);
    }

    #[test]
    fn a_code_is_one_run_of_digits_beside_the_word_and_never_debugged() {
        let code = VerificationCode {
            code: "12345678".into(),
            minutes: 10,
            enrolling: false,
            signing_in: false,
            without_password: false,
            contact: None,
            url: Some("https://example.test/login/challenge/email-code/link?token=secret".into()),
            greeting: None,
        };

        assert_eq!(code.intro(), "Your verification code is 12345678");
        assert!(!format!("{code:?}").contains("1234"));
        assert!(!format!("{code:?}").contains("secret"));
    }

    #[test]
    fn a_codes_last_line_says_nothing_of_a_password_nobody_typed() {
        let code = |enrolling, signing_in, without_password| VerificationCode {
            code: "12345678".into(),
            minutes: 10,
            enrolling,
            signing_in,
            without_password,
            contact: None,
            url: None,
            greeting: None,
        };

        assert_eq!(
            code(false, true, true).if_not_you(),
            "If you didn't try to sign in, you can ignore this email. Nobody can sign in without \
             this code."
        );
        assert_eq!(
            code(true, false, true).if_not_you(),
            "If you didn't ask for this code, someone may be signed in to your account. Please \
             sign out of your other sessions and check your sign-in methods."
        );
        assert!(
            code(true, false, false)
                .if_not_you()
                .contains("add this email")
        );
        assert!(
            code(false, false, false)
                .if_not_you()
                .contains("someone may know your password")
        );
    }

    #[test]
    fn a_suspected_clone_starts_off_and_the_others_on() {
        let config = KeyringConfig::default();

        assert!(!config.notifications.enabled(NoticeKind::CloneSuspected));
        assert!(config.notifications.enabled(NoticeKind::NewDevice));
        assert!(config.notifications.enabled(NoticeKind::AccountLocked));
    }

    #[test]
    fn a_kinds_own_email_comes_before_mail_using_and_keyrings() {
        let mut config = KeyringConfig::default();
        config.notifications.mail_using = Some(|_| Message::new().subject("Every other"));
        config
            .notifications
            .mail(NoticeKind::NewDevice, |_| Message::new().subject("First"))
            .mail(NoticeKind::NewDevice, |_| Message::new().subject("Mine"));

        let says = |config: &KeyringConfig, kind, subject: &str| {
            format!("{:?}", config.notifications.message(&notice(kind)))
                .contains(&format!("{subject:?}"))
        };

        // The later one for a kind replaces the first.
        assert!(says(&config, NoticeKind::NewDevice, "Mine"));
        assert!(says(&config, NoticeKind::PasswordChanged, "Every other"));

        config.notifications.mail_using = None;
        assert!(says(
            &config,
            NoticeKind::PasswordChanged,
            "Your password was changed"
        ));
    }

    #[test]
    fn a_kind_can_be_turned_on_and_off() {
        let mut config = KeyringConfig::default();
        config
            .notifications
            .turn_on(NoticeKind::CloneSuspected)
            .turn_off(NoticeKind::NewDevice);

        assert!(config.notifications.enabled(NoticeKind::CloneSuspected));
        assert!(!config.notifications.enabled(NoticeKind::NewDevice));

        // An email of the application's own turns its kind on.
        config
            .notifications
            .mail(NoticeKind::NewDevice, |_| Message::new());
        assert!(config.notifications.enabled(NoticeKind::NewDevice));
    }
}
