//! The emails the account flows send, which aren't security notices: a
//! reset link, a verification link, and the note to an address someone
//! tried to register again. Each has the wording of the one the PHP package
//! sends (Laravel's `ResetPassword` and `VerifyEmail`, and Keyring's
//! `AlreadyRegistered`), as a plain-text body and an HTML one.
//!
//! Their links are built from `APP_URL`, never from the request, as the
//! PHP package's `Url` builds them: a forged `Host` header can't send a
//! reset link anywhere else.

use laravel::mail::{Address, Message};

use crate::config::KeyringConfig;

/// A path on the site, as a full URL from `APP_URL`.
pub(crate) fn link(path: &str) -> String {
    format!("{}{path}", laravel::config().app.url.trim_end_matches('/'))
}

/// Laravel's `ResetPassword` notification.
pub(crate) fn reset_link(url: &str, config: &KeyringConfig) -> Message {
    let minutes = config.passwords.expire.as_secs() / 60;

    message(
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
        "Verify Email Address",
        &["Please click the button below to verify your email address."],
        Some(("Verify Email Address", url)),
        &["If you did not create an account, no further action is required."],
    )
}

/// Keyring's `AlreadyRegistered` notification, for an address that already
/// has an account.
pub(crate) fn already_registered(login: &str, reset: Option<&str>) -> Message {
    let reset = reset.map(|url| format!("Forgotten your password? Reset it here: {url}"));
    let mut after: Vec<&str> = reset.iter().map(String::as_str).collect();
    after.push("If this wasn't you, you can ignore this email.");

    message(
        "You already have an account",
        &[
            "Someone tried to create an account with this email address. It already has one, so nothing was created or changed.",
        ],
        Some(("Sign in", login)),
        &after,
    )
}

fn message(
    subject: &str,
    before: &[&str],
    action: Option<(&str, &str)>,
    after: &[&str],
) -> Message {
    let mut text: Vec<String> = before.iter().map(|line| (*line).to_owned()).collect();
    let mut html: Vec<String> = before.iter().map(|line| paragraph(line)).collect();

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
/// encrypted, as laravel-rust's own reset links go.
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
