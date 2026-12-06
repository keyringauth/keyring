//! The emails the account flows send, which aren't security notices: a
//! reset link, a verification link, the note to an address someone tried
//! to register again, and an email change's three. Each has the wording of
//! the one the PHP package sends (Laravel's `ResetPassword` and
//! `VerifyEmail`, and Keyring's `AlreadyRegistered`, `ConfirmEmailChange`,
//! `EmailAddressInUse` and `EmailChangeNotice`), as a plain-text body and
//! an HTML one. These are the defaults: an application replaces each with
//! its own on [`Notifications`](crate::config::Notifications), given the
//! values such as [`ResetLink`](crate::notifications::ResetLink).
//!
//! Their links are built from `APP_URL`, or the application's own
//! [`link_root_using`](crate::KeyringServiceProvider::link_root_using),
//! never from the request, as the PHP package's `Url` builds them: a forged
//! `Host` header can't send a reset link anywhere else.

use std::sync::Arc;

use laravel::mail::{Address, Message};

use crate::config::KeyringConfig;

/// A path on the site, as a full URL from the [link root](link_root).
pub(crate) fn link(path: &str) -> String {
    format!("{}{path}", link_root())
}

/// Where emailed links, and the other links Keyring builds for outside the
/// request, start, as the PHP package's `Keyring::linkRoot()`: `APP_URL`,
/// unless the application said otherwise with
/// [`link_root_using`](crate::KeyringServiceProvider::link_root_using). Never
/// the request's `Host` header. Without a trailing slash.
pub fn link_root() -> String {
    let own = laravel::config()
        .get::<LinkRoot>()
        .map(|root| Arc::clone(&root.0));

    match own {
        Some(root) => root().trim_end_matches('/').to_owned(),
        None => laravel::config().app.url.trim_end_matches('/').to_owned(),
    }
}

/// The application's own link root, kept as a config section the provider
/// sets.
pub(crate) struct LinkRoot(pub(crate) Arc<dyn Fn() -> String + Send + Sync>);

/// Laravel's `ResetPassword` notification, for a link good for `minutes`.
pub(crate) fn reset_link(url: &str, minutes: u64) -> Message {
    message(
        None,
        "Reset Password Notification",
        &[
            "You are receiving this email because we received a password reset request for your account.",
        ],
        Some(("Reset Password", url)),
        &[
            &format!("This password reset link will expire in {minutes} minutes."),
            "If you did not request a password reset, no further action is required.",
        ],
    )
}

/// Laravel's `VerifyEmail` notification.
pub(crate) fn verification_link(url: &str) -> Message {
    message(
        None,
        "Verify Email Address",
        &["Please click the button below to verify your email address."],
        Some(("Verify Email Address", url)),
        &["If you did not create an account, no further action is required."],
    )
}

/// Keyring's `AlreadyRegistered` notification, for an address that already
/// has an account.
pub(crate) fn already_registered(
    greeting: Option<&str>,
    login: &str,
    reset: Option<&str>,
) -> Message {
    let reset = reset.map(|url| format!("Forgotten your password? Reset it here: {url}"));
    let mut after: Vec<&str> = reset.iter().map(String::as_str).collect();
    after.push("If this wasn't you, you can ignore this email.");

    message(
        greeting,
        "You already have an account",
        &[
            "Someone tried to create an account with this email address. It already has one, so nothing was created or changed.",
        ],
        Some(("Sign in", login)),
        &after,
    )
}

/// Keyring's `ConfirmEmailChange`, to the new address: confirm it's yours.
/// `expires_in` is how long the link has left, in seconds.
pub(crate) fn confirm_email_change(greeting: Option<&str>, url: &str, expires_in: i64) -> Message {
    message(
        greeting,
        "Confirm your new email address",
        &["Please confirm this is the new email address for your account."],
        Some(("Confirm email address", url)),
        &[
            &format!("This link expires {}.", from_now(expires_in)),
            "If you didn't ask for this, you can ignore this email.",
        ],
    )
}

/// Keyring's `EmailAddressInUse`, to an address that already has an
/// account, in place of a link to confirm it: nothing tells whoever asked
/// that it's taken.
pub(crate) fn email_address_in_use(greeting: Option<&str>) -> Message {
    message(
        greeting,
        "Someone tried to use your email address",
        &[
            "Someone tried to change another account's email address to this one. This address already has an account, so nothing was changed.",
            "If this was you, sign in to your existing account instead. Otherwise, you can ignore this email.",
        ],
        None,
        &[],
    )
}

/// Keyring's `EmailChangeNotice`, to the current address: the address is
/// being changed (to `masked`, most of its name hidden), with the link that
/// undoes it, and the one to confirm from here too when it has to.
pub(crate) fn email_change_notice(
    greeting: Option<&str>,
    masked: &str,
    revert: &str,
    confirm: Option<&str>,
    contact: Option<&str>,
) -> Message {
    let asked = format!("Someone asked to change the email address on your account to {masked}.");
    let mut before = vec![asked.as_str()];
    if confirm.is_some() {
        before.push("To finish the change, confirm it from this address too.");
    }

    let contact = contact
        .map(|contact| format!("If this wasn't you and you need help, contact us: {contact}"));
    let mut after = vec![
        "Wasn't you? This link cancels the change and signs you out everywhere:",
        revert,
    ];
    after.extend(contact.as_deref());

    message(
        greeting,
        "Your email address is being changed",
        &before,
        confirm.map(|url| ("Confirm the change", url)),
        &after,
    )
}

/// How long until something, as Carbon's `diffForHumans()` says it of a
/// time to come: the largest whole unit, such as "23 hours from now".
fn from_now(seconds: i64) -> String {
    let seconds = seconds.max(1);
    let (count, unit) = [
        (365 * 24 * 60 * 60, "year"),
        (30 * 24 * 60 * 60, "month"),
        (7 * 24 * 60 * 60, "week"),
        (24 * 60 * 60, "day"),
        (60 * 60, "hour"),
        (60, "minute"),
        (1, "second"),
    ]
    .into_iter()
    .find(|(length, _)| seconds >= *length)
    .map_or((seconds, "second"), |(length, unit)| {
        (seconds / length, unit)
    });

    let plural = if count == 1 { "" } else { "s" };

    format!("{count} {unit}{plural} from now")
}

/// The start of an email's plain-text and HTML lines: the greeting, when
/// there's one, as the PHP package's `MailText::message()` opens with it.
/// It's the application's text, so it's escaped like any other line.
pub(crate) fn opening(greeting: Option<&str>) -> (Vec<String>, Vec<String>) {
    match greeting {
        Some(greeting) => (vec![greeting.to_owned()], vec![paragraph(greeting)]),
        None => (Vec::new(), Vec::new()),
    }
}

fn message(
    greeting: Option<&str>,
    subject: &str,
    before: &[&str],
    action: Option<(&str, &str)>,
    after: &[&str],
) -> Message {
    let (mut text, mut html) = opening(greeting);
    text.extend(before.iter().map(|line| (*line).to_owned()));
    html.extend(before.iter().map(|line| paragraph(line)));

    if let Some((label, url)) = action {
        text.push(format!("{label}: {url}"));
        html.push(format!(
            "<p><a href=\"{}\">{}</a></p>",
            escape(url),
            escape(label)
        ));
    }

    text.extend(after.iter().map(|line| (*line).to_owned()));
    html.extend(after.iter().map(|line| paragraph(line)));

    Message::new()
        .subject(subject)
        .text(text.join("\n\n"))
        .html(html.join("\n"))
}

/// Send `message` to `address`, through the queue, which keeps it
/// encrypted, as Laravel for Rust's own reset links go.
pub(crate) async fn send(address: &str, message: Message) -> laravel::Result<()> {
    laravel::mail::to(Address::new(address))
        .queue(message)
        .await
}

fn paragraph(text: &str) -> String {
    format!("<p>{}</p>", escape(text))
}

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

/// Count one email of `kind` to `recipient`, as the PHP package's
/// `Throttle::notifying()`: `limits.notices` every `limits.notices_per` at
/// most. Returns how many seconds are left when that's used up, and then
/// counts nothing.
pub(crate) async fn notifying(
    kind: &str,
    recipient: &str,
    config: &KeyringConfig,
) -> laravel::Result<Option<u64>> {
    use sha1::{Digest, Sha1};

    use crate::login::throttle::rate;

    let Some(limit) = config.limits.notices else {
        return Ok(None);
    };
    let key = format!(
        "keyring-notice:{}",
        hex::encode(Sha1::digest(format!("{kind}|{recipient}").as_bytes()))
    );

    if rate::too_many_attempts(&key, u64::from(limit)).await? {
        return Ok(Some(rate::available_in(&key).await?));
    }

    rate::hit(&key, config.limits.notices_per).await?;

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_with_just_under_a_day_left_says_23_hours_as_carbon_does() {
        assert_eq!(from_now(24 * 60 * 60 - 1), "23 hours from now");
        assert_eq!(from_now(24 * 60 * 60), "1 day from now");
        assert_eq!(from_now(90), "1 minute from now");
        assert_eq!(from_now(0), "1 second from now");
    }
}
