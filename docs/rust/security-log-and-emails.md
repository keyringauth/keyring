# Security Log & Emails

- [Introduction](#introduction)
- [The Security Log](#the-security-log)
    - [Without the Table](#without-the-table)
    - [Request IDs](#request-ids)
    - [Times](#times)
    - [Refusals That Repeat](#refusals-that-repeat)
    - [Refused Links](#refused-links)
    - [Showing Recent Activity](#showing-recent-activity)
    - [Pruning](#pruning)
    - [What's Stored](#whats-stored)
    - [Severity](#severity)
    - [Entry Types](#entry-types)
- ["Was This You?" Alerts](#was-this-you-alerts)
- [Security Emails](#security-emails)
    - [Email Types](#email-types)
    - [Where a Sign In Came From](#where-a-sign-in-came-from)
    - [Times in Emails](#times-in-emails)
    - [A Support Contact](#a-support-contact)
    - [Greeting the Reader by Name](#greeting-the-reader-by-name)
    - [Emails a Flow Needs](#emails-a-flow-needs)
    - [Your Own Templates](#your-own-templates)
    - [Slack, SMS and Other Channels](#slack-sms-and-other-channels)
    - [Sending Something Else Entirely](#sending-something-else-entirely)
- [Laravel's Auth Events](#laravels-auth-events)

## Introduction

Keyring writes a security log of what happens to your users' accounts, and emails them when something important changes, as the PHP package does. The log is the PHP package's table, with the same columns, entry types, severities and `meta`, so a log either side wrote reads on the other. The emails have the PHP package's subjects and wording.

## The Security Log

Keyring writes each entry as a row in `keyring_events`, from its own events, as the PHP package's `RecordSecurityEvents` does. It's on by default, through `security_log.enabled`, the PHP package's `Features::securityLog()`:

| Setting | Default |
|---|---|
| `security_log.enabled` | `true` |
| `security_log.keep_for` | 180 days |
| `security_log.context_key` | `trace_id` |
| `security_log.refusals`, `refusals_per` | 20, one hour |
| `security_log.alerts` | The PHP package's: `second_factor_failed`, `device_reported`, `email_change_reverted`, `clone_suspected`, `remember_me_reused` and `session_contested` |
| `security_log.unlisted` | Empty |

What a row holds, and what it never holds, is the PHP package's, as its [docs](../security-log-and-emails.md#the-security-log) describe. Each entry is kept in a transaction of its own, a savepoint inside the caller's. The log never stops a sign in: if a write fails, Keyring reports the error, writes the entry to the application's log instead, and carries on. The one exception is `protection_bypassed`, which [`without_protection()`](protected-changes.md#bypassing-protection) won't go past.

To write entries of your own, `laravel_keyring::security_log::record()`, `record_or_fail()` and `record_refusal()` take an `Entry`:

```rust
use laravel_keyring::security_log::{self, Entry, Severity};

security_log::record(
    Entry::new("acme.api_token_issued")
        .user(&user)
        .meta("client", "billing-service")
        .severity(Severity::Notice),
)
.await;
```

### Without the Table

With `security_log.enabled` off, or for an entry the table won't take, each entry is a `tracing` event under the `keyring::security_log` target, with the PHP package's message (`Keyring: {type}`) and context, rather than a line on a log channel. There's no `security_log.channel`: route the target with your `tracing` subscriber. tracing has no `notice` or `critical`, so `notice` goes out at `INFO` and `critical` at `ERROR`, with the severity as a field.

### Request IDs

A request's entries share a `request_id`: your application's own, from Laravel for Rust's context under `security_log.context_key` (`trace_id`), or a UUID Keyring keeps hidden in the context. See the [PHP docs](../security-log-and-emails.md#request-ids).

### Times

Times are stored as the PHP package stores them with `app.timezone` at Laravel's default, UTC: `Y-m-d H:i:s`, whole seconds with no offset. IDs are lowercase ULIDs that go up within a millisecond, as Symfony's do, so the later of two entries has the greater ID.

### Refusals That Repeat

Refusals (`locked_out`, `rate_limited`, `access_refused`, and `factor_failed` for a name nobody has, or a password for an account without one) are written `security_log.refusals` times every `refusals_per` at most per account or address, the first one left out as `refusals_limited`, and a lock or full limiter once for its wait, as in the PHP package. A passkey alone that fails names its account, so its `factor_failed` is a refusal on the account too, where the PHP package writes every one.

### Refused Links

A reset link's token, a verification or "this wasn't me" link's signature, an email change's link, and an emailed code's sign-in link Keyring didn't make (`sign_in_link`, `token`) are logged as `link_refused` when they're refused, with `LinkRefused`, as in the PHP package. `http::ValidateSignature` logs a refused link of your own under the name you give it, as Laravel for Rust's routes have no names. An Inertia visit that's refused loads the page in full, which checks the link again: a verification or "this wasn't me" link's signature refused that way is on record twice, once for each request, as someone else's verification link is under `access_refused`. An email change's link that doesn't exist is on record once, for its form, since its page logs nothing (see [Links and Headers](security.md#links-and-headers)).

### Showing Recent Activity

`security_log::activity(&user, limit)` returns a user's most recent entries, newest first, as `Keyring::activity()`:

```rust
let activity: Vec<_> = laravel_keyring::security_log::activity(&user, 25)
    .await?
    .into_iter()
    .map(|event| {
        serde_json::json!({
            "type": event.event_type,
            "factor": event.factor,
            "ip": event.ip,
            "at": event.created_at.to_string(),
        })
    })
    .collect();
```

Each is a `SecurityEvent`, with the row's columns as fields (`event_type` for the `type` column). List types that are about a user without being something they did in `security_log.unlisted`, and `activity()` leaves them out; Keyring's own types are never left out. `impersonation.show_in_activity` off leaves the impersonation entries out. `security_log::unlisted_activity_types()` is the list `activity()` uses, for a query of your own, and `security_log::count()` counts a user's entries of a type.

### Pruning

`keyring:prune` deletes entries older than `security_log.keep_for`, 180 days by default. Keyring [schedules it daily](devices-and-sessions.md#pruning). `user_deleted()` deletes a user's entries.

### What's Stored

Entries keep the request's address and user agent. To store less, set `record_ips_using`, the PHP package's `Keyring::recordIpsUsing()`: a plain function of the request that returns what to keep, or `None`. It applies to the log, the emails, the sessions and the devices. Rate limits always use the real address:

```rust
config.section_mut::<laravel_keyring::KeyringConfig>().record_ips_using = Some(|request| {
    // Keep the /24 only.
    let ip = laravel_keyring::client_ip(request).to_string();
    Some(ip.rsplit_once('.').map_or(ip.clone(), |(network, _)| format!("{network}.0")))
});
```

The table's addresses and user agents are the request's, which [Trusted Proxies](security.md#trusted-proxies) decides, or `client_ip_using` when you set it. `laravel_keyring::client_ip()` gives that address, for a `record_ips_using` to shorten.

### Severity

`security_log::Severity` is the PHP package's: `Info`, `Notice`, `Warning` and `Critical`, as its [docs](../security-log-and-emails.md#severity) describe.

### Entry Types

The entry types are the PHP package's, with the same names and `meta`, as its [list](../security-log-and-emails.md#entry-types) describes, and `password_outcome_unknown` (notice, `meta.via`), for a reset or change stopped at its deadline, which the PHP package never writes. That includes `password_removed` (notice) when a password is removed, and `password_removal_refused` (warning), with the `reason` in `meta`, when removing it is refused.

## "Was This You?" Alerts

As in the PHP package: after a successful sign in, Keyring flashes `keyring.alerts` to the session, the unseen `security_log.alerts` entries, each `{ "type", "factor", "at", "ip" }`, for a browser the account had already used when they were logged, and marks them seen. A JSON sign in returns them as `alerts` on the `200` `authenticated` answer.

To read them yourself, `security_log::pull_alerts(&user, since)` returns the unseen alerts, newest first, and marks them seen. To show a banner, share them from your Inertia middleware:

```rust
let alerts = session.get::<serde_json::Value>("keyring.alerts").unwrap_or_else(|| serde_json::json!([]));

Ok(props! {
    keyringAlerts => alerts,
})
```

## Security Emails

Keyring's emails are a `notifications::SecurityNotice` queued to the user through Laravel for Rust's notifications, with the PHP package's subjects and wording. Your user implements Laravel for Rust's `ReceivesMail`, which says where they go. Run a queue worker, or use the `sync` queue connection.

Each kind can be turned off, or replaced with an email of your own, on `notifications`:

```rust
use laravel::mail::Message;
use laravel_keyring::KeyringConfig;
use laravel_keyring::notifications::NoticeKind;

let notifications = &mut config.section_mut::<KeyringConfig>().notifications;

// Not sent.
notifications.turn_off(NoticeKind::RecoveryCodeUsed);
// Sent, starting off as in the PHP package.
notifications.turn_on(NoticeKind::CloneSuspected);
// Yours instead of Keyring's, which also turns it on.
notifications.mail(NoticeKind::NewDevice, |notice| {
    notice.message().subject("New sign in to your Acme account")
});
```

`turn_off(kind)` and `turn_on(kind)` are `null` and listing a type in `Keyring::notifications()`, and `mail(kind, ...)` is a class of your own for it. `notifications.enabled(kind)` says whether a kind is sent. A replacement is always an email on the mail channel.

Laravel for Rust builds an email as it queues it, where Laravel builds it in the worker, so one that can't be built (an address the mailer won't take) is reported and the request carries on. An account gets each kind `limits.notices` times every `limits.notices_per` at most (5 an hour), and a user type that derives `MustVerifyEmail` gets none until the address is verified, but for `password_changed` after a reset, as in the PHP package.

### Email Types

The kinds are the PHP package's types, as `NoticeKind`: `NewDevice`, `PasswordChanged`, `PasswordRemoved` ("Your password was removed", sent with `password_removed` in the log, from `DELETE /user/password` and `force_remove_password()`), `AuthenticatorAdded`, `AuthenticatorRemoved`, `SecondFactorFailed`, `RecoveryCodeUsed`, `RecoveryCodesGenerated`, `AccountLocked`, `SuspiciousActivity`, `CloneSuspected` (which starts off), `EmailChanged` and `EmailChangeReverted`. When each is sent is in the [PHP table](../security-log-and-emails.md#email-types). There's one more of the crate's own, `PasswordOutcomeUnknown` ("Your password may have been changed"), sent when a reset's or change's action was stopped at its deadline, to an address that isn't verified too after a reset. `email_changed` also goes to the address it replaced, and `email_change_reverted` to the address it was changed to, without the device, location and IP address, as whoever has that address may have taken the account.

The `SecurityNotice` has `kind`, `at` (when it happened), `when` (the same moment as text, in UTC), `timezone` (the one the email shows it in, see [Times in Emails](#times-in-emails)), `device`, `ip`, `name`, `remaining`, `reasons`, `url`, `contact`, `greeting` and `location` (see [Where a Sign In Came From](#where-a-sign-in-came-from)), and `subject()`, `intro()`, `action()`, `if_not_you()`, `when_shown()`, `place()` and `message()`, Keyring's own email. The account-locked email has its reset button while password resets are on, and is sent in the background, off the refused sign in's answer.

### Where a Sign In Came From

With a [locator](devices-and-sessions.md#locations) in `devices.locator`, the emails also say roughly where the request came from, after the device, as in the PHP package:

```text
When: Fri, Dec 4, 2026 9:12 AM
Device: Firefox on Windows
Location: near Leeds, United Kingdom
IP address: 203.0.113.7
```

When the locator knows only the country, the line is `Location: United Kingdom`. Without a location, the line is left out: with no locator, with one that can't place the request, and with one that fails, which is reported while the email still goes.

The locator is asked once per request, whoever asks first, so a sign in asks no more than it did for its device. A request that sends a notice and wasn't located before, such as a password change, now is. A kind that's turned off asks nothing.

A notice's `location` is a `location::Location` with only the `city`, `region` and `country` the locator gave as text, and `None` when nothing's left: coordinates, and whatever else a locator returns, stay off the queue. Since a [header locator](devices-and-sessions.md#locations)'s parts come from the request, each is held to what a place looks like: one line, without control or formatting characters (other than the zero-width joiners some scripts need), and not blank. A `country` must be a two-letter code, which also leaves out Cloudflare's `T1` for Tor. A `city` or `region` must be at most 64 characters, with no `/`, `:` or `@` and no dot between letters or digits, so nothing in the line looks like a link or an address. A part that doesn't fit is left out, and the rest of the location kept. `place()` gives the line's wording, for an email of your own. A two-letter country code is named in English from the table the PHP package and the Go module share, which `bin/country-names` writes from ICU, so `MK` is `North Macedonia` in every port. A code it doesn't know is shown as it is.

### Times in Emails

Each notice's "When" line is `notice.when_shown()`, the PHP package's `whenFor()`: `at` written as Carbon's `llll` writes it in English, such as `Thu, Dec 3, 2026 7:41 PM`, in the notice's `timezone`. Laravel for Rust has no locale, so it's always English, the line a PHP app in `en` or `en_US` shows. The notices are made in UTC, as `laravel::now()` is, so that's the timezone unless you give one per user.

To show each user's own timezone, give the provider a closure that returns it, or `None` for UTC. A blank name, such as an empty column, counts as `None`:

```rust
KeyringServiceProvider::<Users>::new()
    .timezone_using(|user: &User| user.timezone.clone())
```

Laravel for Rust builds the email as it queues it, so the closure runs in the request, and the queued email already shows that timezone, whichever the worker has. The copies sent to an address the account no longer has aren't for a user, so they're in UTC. A name that isn't a timezone, such as `Mars/Olympus_Mons`, is reported as an `UnknownTimezone`, and the email goes in UTC. `when` keeps its text in UTC.

### A Support Contact

Set `support_contact`, a URL or an address, and every email Keyring builds ends with it, as in the PHP package:

```rust
config.section_mut::<laravel_keyring::KeyringConfig>().support_contact = Some("https://example.com/support".to_owned());
```

`authenticators_url` is your sign-in methods page, which `authenticator_added` and `recovery_codes_generated` link to. To send notices to more than one address, return them from your user's `ReceivesMail`.

### Greeting the Reader by Name

Keyring's emails open straight with what happened: they're its own plain-text and HTML emails, without the "Hello!" of Laravel's mail template. To open with "Hello Taylor," instead, tell Keyring what to call the reader, as the PHP package's `Keyring::greetUsing()`:

```rust
use laravel_keyring::KeyringConfig;
use laravel_keyring::notifications::Notifiable;

config.section_mut::<KeyringConfig>().notifications.greet_using(|notifiable: Notifiable<'_>| {
    notifiable
        .user::<User>()
        // Not a bare address, nor an address nobody has verified yet.
        .filter(|user| user.email_verified_at.is_some())
        .and_then(|user| user.name.split(' ').next())
        .map(str::to_owned)
});
```

The closure receives who the email is for, a `Notifiable`, and returns the name, or `None` for no greeting, which is what every email has until you give one. An empty name counts as `None`. `notifiable.user::<User>()` is your user, as your own type. It applies to every email Keyring builds: the security notices and the [emails a flow needs](#emails-a-flow-needs) alike. [First Names With hosmelq/name-of-person](../recipes.md#first-names-with-hosmelqname-of-person) has the PHP side's advice on names a first space doesn't split well.

Return no name until the address is verified, as the check on `email_verified_at` does above. Anyone can register with someone else's address and a name like "Urgent, verify your account at evil.example", and the emails that go to that address before it's verified, such as an emailed code or a reset link, would greet its owner with it.

The emails sent to a bare address, such as the email change emails and the note to an address registered again, give the closure `Notifiable::Address`, with `notifiable.address()`, not your user, so the closure above gives them no greeting. Don't look a name up from that address: the copy of `email_change_reverted` sent to the new address may be read by whoever took over the account.

Laravel for Rust builds an email as it queues it, so the closure runs in the request, for the security notices too, where the PHP package runs it on the queue worker. Read the name from the user all the same, so both sides greet alike.

The reset and verification links have Laravel's wording, which Keyring's own emails for them keep, without a greeting, as the PHP package's Laravel notifications keep "Hello!". To greet the reader of a reset link too, give it an email of your own that uses the `greeting` it's given. Leave the verification link without one: it only goes to an address that isn't verified yet, which the closure above gives no name.

```rust
config.section_mut::<KeyringConfig>().notifications.reset_link(|link| {
    let message = link.message();

    match &link.greeting {
        Some(greeting) => message.text(format!(
            "{greeting}\n\nReset your password within {} minutes: {}",
            link.minutes, link.url
        )),
        None => message,
    }
});
```

The greeting is "Hello :name,", in English, as Laravel for Rust has no translator. The name is your user's text: Keyring cuts it to one line of 100 characters (and "..."), which any real name fits, after squishing its whitespace, takes out control and format characters such as a bidi override (keeping the zero-width joiners names and emoji need), and keeps it plain text, escaped in the HTML part as everything else is. Mail apps may still turn text that looks like an address, such as `evil.example/login`, into a link, so the cap leaves little room for that. A closure that panics is reported, and the email goes out without a greeting. That needs panics to unwind, as they do by default: built with `panic = "abort"`, a panic in the closure ends the process instead.

Your own emails get the same line as `greeting` on the value they're given, such as `SecurityNotice::greeting` or `EmailChangeNotice::greeting`, `None` without a name, or from `notifications::greeting(notifiable)`. It's plain text: escape it in HTML, and in a Markdown template keep it from being read as Markdown.

### Emails a Flow Needs

The emails a flow needs, and the reset and verification links, are Keyring's own plain-text and HTML emails, with the PHP package's wording and Laravel's for the two links, until you give one of your own. Each has a method on `notifications`, given a closure that takes what the email says and returns the message, where the PHP package takes a class in `Keyring::notifications()`, or `toMailUsing()` on Laravel's `ResetPassword` and `VerifyEmail`:

| Method | Given | What's in It |
|---|---|---|
| `reset_link()` | `ResetLink` | `url`, `token`, `address`, `minutes` (`passwords.expire`), `greeting`, and `user::<User>()` |
| `verification_link()` | `VerificationLink` | `url` (the signed link), `address`, `minutes` (`verification_expire`), `greeting`, and `user::<User>()` |
| `already_registered()` | `AlreadyRegistered` | `login_url`, `reset_url` while password resets are on, and `greeting` |
| `confirm_email_change()` | `ConfirmEmailChange` | `url`, `expires_at`, `greeting` |
| `email_change_notice()` | `EmailChangeNotice` | `email` (the new address, mostly hidden), `revert_url`, `confirm_url` when this address must confirm too, `contact`, and `greeting` |
| `email_address_in_use()` | `EmailAddressInUse` | `greeting` |
| `verification_code()` | `VerificationCode` | `code`, `minutes`, `enrolling`, `signing_in` (an [email sign-in](factors.md#signing-in-with-an-emailed-code)'s code), `without_password` (any other code, for a user with no password), `contact`, `url`, the [sign-in link](factors.md#signing-in-from-the-email), when email codes send one, and `greeting` |

`greeting` is the line from [Greeting the Reader by Name](#greeting-the-reader-by-name), such as "Hello Taylor,", or `None`.

The types are in `laravel_keyring::notifications`, and each one's `message()` is Keyring's own email, to start from:

```rust
use laravel::mail::Message;
use laravel_keyring::KeyringConfig;

laravel::Application::configure().with_config(|config, _| {
    config
        .section_mut::<KeyringConfig>()
        .notifications
        // An email of your own.
        .reset_link(|link| {
            Message::new()
                .subject("Reset your Acme password")
                .text(format!("Reset it within {} minutes: {}", link.minutes, link.url))
        })
        // Keyring's, under a subject of your own.
        .already_registered(|email| email.message().subject("You already have an Acme account"));
});
```

Keyring adds the recipient's address, and a later call replaces an earlier one. The links, the counting, the throttles and what's stored stay as they are. The links are queued and the code goes out at once, as in the PHP package. There's no `createUrlUsing()`: to link to a page of your own, use the reset token, and Keyring still checks the link it stores. None of these can be turned off, as a PHP `null` only makes the flow refuse with `MissingNotification`: turn the flow off instead. `notifications.verification_code()` goes before `email_codes.mail_using`, which still works. Each link signs someone in, resets a password or moves an account, so keep it out of your logs: the types' `Debug` leaves the links and the token out.

### Your Own Templates

To write every security notice's email your own way, set `notifications.mail_using`, as `SecurityNotice::toMailUsing()`. It's a plain function of the notice, used for every kind you haven't given `mail()`:

```rust
use laravel::mail::Message;
use laravel_keyring::notifications::SecurityNotice;

config.section_mut::<laravel_keyring::KeyringConfig>().notifications.mail_using = Some(|notice: &SecurityNotice| {
    Message::new()
        .subject(notice.subject())
        .text(format!(
            "{}\n\nWhen: {}\nDevice: {}\n\n{}",
            notice.intro(),
            notice.when_shown(),
            notice.device.as_deref().unwrap_or("Unknown"),
            notice.if_not_you(),
        ))
});
```

Values such as `name`, `device` and `reasons` can contain what a user or browser sent, cut to one line of at most 500 characters. Escape them in HTML. `mail_using` doesn't reach the [emails a flow needs](#emails-a-flow-needs).

### Slack, SMS and Other Channels

Not available: a replacement is always an email, on the mail channel, since one kind's email is a closure that returns a `Message` rather than a notification class. To reach another channel, [listen for the event](#sending-something-else-entirely) behind the notice and send it yourself.

### Sending Something Else Entirely

Turn the kind off, and listen for the event behind it (see [Events](events.md)), as in the PHP package:

```rust
use laravel::event::Event;
use laravel_keyring::events::NewDeviceSignedIn;
use laravel_keyring::notifications::NoticeKind;

async fn tell_slack(event: Event<NewDeviceSignedIn<User>>) -> laravel::Result<()> {
    // event.user, event.device ...
    Ok(())
}

laravel::Application::configure()
    .with_config(|config, _| {
        config.section_mut::<laravel_keyring::KeyringConfig>().notifications.turn_off(NoticeKind::NewDevice);
    })
    .with_events(|events, _| {
        events.listen(tell_slack);
    });
```

## Laravel's Auth Events

Keyring dispatches Laravel for Rust's `LoginFailed`, `LoginThrottled`, `PasswordReset`, `PasswordResetLinkSent`, `Registered` and `EmailVerified` events (`laravel::auth::events`) alongside its own, so listeners built for them hear Keyring's flows. Listeners on `LoginFailed`, `LoginThrottled` and `PasswordReset` run after Keyring has written its security log entry and sent its notice. One that fails on any of the six is reported without failing the request. See [Laravel's Auth Events](events.md#laravels-auth-events).
