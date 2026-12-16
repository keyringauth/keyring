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

Keyring writes each entry as a row in `keyring_events`, from its own events, as the PHP package's `RecordSecurityEvents` does. It's on by default, through `Features.SecurityLog`, the PHP package's `Features::securityLog()`:

| Setting | Default |
|---|---|
| `Features.SecurityLog` | `true` |
| `SecurityLog.ContextKey` | `trace_id` |
| `SecurityLog.Refusals`, `RefusalsPer` | 20, one hour |
| `SecurityLog.Alerts` | The PHP package's: `second_factor_failed`, `device_reported`, `email_change_reverted`, `clone_suspected`, `remember_me_reused` and `session_contested` |
| `SecurityLog.Unlisted` | Empty |

Set these one field at a time. Assigning a whole struct, such as `cfg.Features = keyring.Features{Devices: true}`, leaves `SecurityLog` false and turns the table off, and `cfg.SecurityLog = keyring.SecurityLog{...}` leaves `Alerts` empty and turns the alerts off.

What a row holds, and what it never holds, is the PHP package's, as its [docs](../security-log-and-emails.md#the-security-log) describe. Each entry is written in a savepoint of its own inside the caller's transaction. The log never stops a sign in: if a write fails, Keyring reports the error, writes the entry to the application's log instead, and carries on. The one exception is `protection_bypassed`, which [`WithoutProtection`](protected-changes.md#bypassing-protection) won't go past.

To write entries of your own, `Keyring.Record`, `RecordOrFail` and `RecordRefusal` take an `Entry`:

```go
k := keyring.From[models.User](ctx)

k.Record(ctx, keyring.Entry[models.User]{
    Type:     "acme.api_token_issued",
    User:     user,
    Meta:     keyring.Meta{{Key: "client", Value: "billing-service"}},
    Severity: keyring.SeverityNotice,
})
```

`Record` returns the row the table kept, or `nil`. `RecordOrFail` returns the error of a write that failed, for an entry that mustn't go unlogged. `RecordRefusal(ctx, entry, once, wait)` counts the entry as a [refusal](#refusals-that-repeat). `Meta` keeps its fields in the order given, as a PHP array does, and is stored as the JSON PHP's `json_encode()` writes.

### Without the Table

With `Features.SecurityLog` off, or for an entry the table won't take, each entry goes to the application's log: `slog.Default()`, which Laravel for Go makes the application's logger, under a `keyring` group, with the PHP package's message (`Keyring: {type}`) and context. There's no `security_log.channel`, as Laravel for Go has no named log channels a package can write to. slog has no `notice` or `critical`, so `notice` goes out at `INFO` and `critical` at `ERROR`, with the severity as a field.

While someone is [impersonating](impersonation.md#security-log-and-events) a user, the requests are the impersonator's, so the user's own `impersonation_started` and `impersonation_ended` entries, and any other entry written on the user's account in those requests, have no IP address or user agent, as in the PHP package. The impersonator's own entries keep them.

### Request IDs

A request's entries share a `request_id`: your application's own, from the log context under `SecurityLog.ContextKey` (`trace_id`, set with Laravel for Go's `log.With` or `log.WithHidden`), or a UUID Keyring makes and keeps hidden in the request's context under `keyring_request_id`. Keyring notes every request in global middleware, so entries written from any route carry it. An empty `ContextKey` writes no request IDs, as the PHP package's `null`. See the [PHP docs](../security-log-and-emails.md#request-ids).

### Times

Times are stored as the PHP package stores them with `app.timezone` at Laravel's default, UTC: `Y-m-d H:i:s`, whole seconds with no offset. A PHP application sharing the database with another `app.timezone` would disagree on alert times. IDs are lowercase ULIDs that go up within a millisecond, as Symfony's do, so the later of two entries has the greater ID.

### Refusals That Repeat

Refusals (`locked_out`, `rate_limited`, `access_refused`, `impersonation_refused`, and `factor_failed` for a name nobody has, or a password for an account without one) are written `SecurityLog.Refusals` times every `RefusalsPer` at most per account or address, the first one left out as `refusals_limited`, and a lock or full limiter once for its wait, as in the PHP package. A passkey alone that fails names its account, so its `factor_failed` is a refusal on the account too, where the PHP package writes every one. See [Differences From PHP](differences.md#the-security-log).

### Refused Links

A reset link's token, a verification or "this wasn't me" link's signature, an email change's link, and an emailed code's [sign-in link](factors.md#signing-in-from-the-email) are logged as `link_refused` when they're refused, with `LinkRefused`, as in the PHP package. The event's `Link` is the signed link's route name, such as `keyring.devices.report`, or `password_reset`, `email_change_confirm`, `email_change_revert` or `sign_in_link`, and its `Reason` says why. A sign-in link is logged with `token` only when its token isn't one Keyring made: one that has ended (used, replaced, expired) isn't, since mail scanners open links after they're used.

### Showing Recent Activity

`Keyring.Activity(ctx, user, limit)` returns a user's most recent entries, newest first. A zero or negative limit defaults to 25:

```go
events, err := keyring.From[models.User](r).Activity(r, user, 25)
if err != nil {
    return web.Fail(err)
}
```

Each entry is a `keyring.SecurityEvent` with fields for the table's columns. `Type` is the `type` column, and `Factor`, `IP` and `Meta` are pointers for nullable columns. `Meta` holds the JSON string as stored.

List application entry types that shouldn't appear in a user's activity in `SecurityLog.Unlisted`. `Activity()` leaves them out, while still logging and counting them as usual. Keyring's own entry types are never left out, even if listed.

Turning [`Impersonation.ShowInActivity`](configuration.md#impersonation) off leaves `impersonation_started` and `impersonation_ended` out of `Activity()`. `Keyring.UnlistedActivityTypes()` returns the exact list `Activity()` excludes, for a query of your own. `Keyring.CountEntries(ctx, user, type, within, since)` counts a user's entries of a type, and `Keyring.AccountsFrom(r, type, within, except)` counts accounts with entries of a type from the request's recorded IP.

### Pruning

`keyring:prune` deletes entries older than `SecurityLog.KeepFor`, 180 days by default. Zero is 180 days too, so a `SecurityLog` set whole doesn't delete the log. Keyring [schedules it daily](devices-and-sessions.md#pruning).

### What's Stored

Entries keep the request's address and user agent, cut to one line of at most 500 characters. To shorten or omit stored addresses, call `RecordIPsUsing` on your `*Keyring`:

```go
keyring.New[models.User](configure).RecordIPsUsing(func(r *web.Request) string {
    // Keep only the /24 for IPv4 addresses.
    addr, err := netip.ParseAddr(r.IP())
    if err != nil {
        return ""
    }
    if addr.Is4() {
        return netip.PrefixFrom(addr, 24).Masked().Addr().String()
    }

    return netip.PrefixFrom(addr, 48).Masked().Addr().String()
})
```

Return `""` to store no IP address at all. `RecordIPsUsing` applies to the security log, security emails, sessions and devices. Rate limits and unnamed refusal limits always use the real client IP.

`Keyring.RecordedIP(r)` returns the address Keyring will store for the request. Addresses and user agents come from the request, which [Trusted Proxies](security.md#trusted-proxies) or [`ClientIP`](security.md#trusted-proxies) decides.

### Severity

`keyring.Severity` is the PHP package's: `SeverityInfo`, `SeverityNotice`, `SeverityWarning` and `SeverityCritical`, the PSR-3 levels the column keeps, as its [docs](../security-log-and-emails.md#severity) describe. `keyring.SeverityOf(type)` is the severity a type gets when an entry doesn't give one. A severity that isn't one of the four is the type's too.

### Entry Types

The entry types are the PHP package's, with the same names and `meta`, as its [list](../security-log-and-emails.md#entry-types) describes, and `password_outcome_unknown` (notice, `meta.via`), for a reset or change stopped at its deadline, which the PHP package never writes. `keyring.SecurityLogTypes` lists them, `password_removed` and `password_removal_refused` (under the `password` factor, with `reason` `last_factor` or `frozen` in `meta`, capped as a refusal) among them. Any other type is your application's own.

## "Was This You?" Alerts

As in the PHP package: after a successful sign in, Keyring flashes `keyring.alerts` to the session, the unseen `SecurityLog.Alerts` entries, each a `keyring.Alert` (`{ "type", "factor", "at", "ip" }`), for a browser the account had already used when they were logged, and marks them seen. A JSON sign in returns them as `alerts` on the `200` `authenticated` answer.

An entry is marked seen only if it still wasn't, so two sign ins at once never both show the same alert. The PHP package can show it to both. See [Differences From PHP](differences.md#the-security-log).

To read them yourself, `Keyring.PullAlerts(ctx, user, since)` returns the unseen alerts, newest first, and marks them seen. To show a banner, share them from your Inertia middleware:

```go
m.Web.Append(inertia.Middleware{
    Share: func(r *web.Request) (inertia.Props, error) {
        alerts := r.Session().Get("keyring.alerts")
        if alerts == nil {
            alerts = []keyring.Alert{}
        }

        return inertia.Props{"keyringAlerts": alerts}, nil
    },
})
```

## Security Emails

Keyring's emails are a `keyring.SecurityNotice`, a `mail.Mailable`, queued to the user with Laravel for Go's mailer once any open transaction commits, with the PHP package's subjects and wording. Your user type implements `mail.Recipient`, whose `MailAddress()` says where they go. Without it, Keyring sends to the user's `Email` field. Laravel for Go uses the `database` queue whenever `DATABASE_URL` is set, so run a queue worker, or set `QUEUE_CONNECTION=sync`, or nothing is sent.

Each type can be turned off with `Notifications.Off`, or turned on with `Notifications.On` for types that start off (`clone_suspected`). To replace every type with an email of your own, set `Notifications.Mail`:

```go
keyring.New[models.User](func(cfg *keyring.Config) {
    // Not sent.
    cfg.Notifications.Off = []string{"new_device"}
    // Sent, starting off by default.
    cfg.Notifications.On = []string{"clone_suspected"}
})
```

`Off` turns any type off, and `On` turns on `clone_suspected`. `Register` refuses any unknown type in `On` or `Off`. An email that can't be built or queued is reported, and the request carries on. An account gets each type `Limits.Notices` times every `Limits.NoticesPer` at most (5 an hour). With `Features.EmailVerification` on, a user gets none until their address is verified, except `password_changed` after a reset. The emails have Keyring's wording without Laravel's notification layout.

### Email Types

Keyring for Go sends `new_device`, `password_changed`, `password_removed`, `authenticator_added`, `authenticator_removed`, `second_factor_failed`, `recovery_code_used`, `recovery_codes_generated`, `account_locked`, `suspicious_activity`, `clone_suspected` (off by default), `email_changed` and `email_change_reverted`. When each is sent is in the [PHP table](../security-log-and-emails.md#email-types). It also sends `password_outcome_unknown` ("Your password may have been changed") when a reset or change action stops at its deadline. That notice goes to an unverified address too after a reset.

`email_changed` also goes to the address it replaced. `email_change_reverted` goes to the address it was changed to without the device, location or IP address, since someone else may control that address. `account_locked` includes a "Reset your password" button when the `password.request` route exists, and queues off the request's goroutine so a sync queue doesn't delay the refused sign-in response.

`SecurityNotice` carries `Type`, `At`, `When` (UTC text), `Timezone` (see [Times in Emails](#times-in-emails)), `Device`, `IP`, `URL`, `Contact`, `Name`, `Remaining`, `Reasons`, `Greeting` and `Location` (see [Where a Sign In Came From](#where-a-sign-in-came-from)). Its methods `Subject()`, `Intro()`, `Action()`, `IfNotYou()`, `WhenShown()`, `Place()` and `Build()` build Keyring's own email.

### Where a Sign In Came From

With a [locator](devices-and-sessions.md#locations) in `Devices.Locator`, the emails also say roughly where the request came from, after the device, as in the PHP package:

```text
When: Fri, Dec 4, 2026 9:12 AM
Device: Firefox on Windows
Location: near Leeds, United Kingdom
IP address: 203.0.113.7
```

When the locator knows only the country, the line is `Location: United Kingdom`. Without a location, the line is left out: with no locator, with one that can't place the request, and with one that fails or panics, which is reported while the email still goes.

The locator is asked once per request, whoever asks first, so a sign in asks no more than it did for its device. A request that sends a notice and wasn't located before, such as a password change, now is. A notice that is off asks nothing.

A notice's `Location` is a `keyring.Location` with only the `city`, `region` and `country` the locator gave as text, in its order, and nil when nothing's left: coordinates, and whatever else a locator returns, stay off the queue. Since a [header locator](devices-and-sessions.md#locations)'s parts come from the request, each is held to what a place looks like: one line, without control or formatting characters (other than the zero-width joiners some scripts need), and not blank. A `country` must be a two-letter code, which also leaves out Cloudflare's `T1` for Tor. A `city` or `region` must be at most 64 characters, with no `/`, `:` or `@` and no dot between letters or digits, so nothing in the line looks like a link or an address. A part that doesn't fit is left out, and the rest of the location kept. `Place()` gives the line's wording, for an email of your own. A two-letter country code is named in English from the table the PHP package and the Rust crate share, which `bin/country-names` writes from ICU, so `MK` is `North Macedonia` in every port. A code it doesn't know is shown as it is.

### Times in Emails

Each notice's "When" line is `notice.WhenShown()`, the PHP package's `whenFor()`: `At` written as Carbon's `llll` writes it in English, such as `Thu, Dec 3, 2026 7:41 PM`, in the notice's `Timezone`. Laravel for Go has no locale, so it's always English, the line a PHP app in `en` or `en_US` shows. The notices are made in UTC, so that's the timezone unless you give one per user. A notice with no `At`, one your own code made, shows `When`.

To show each user's own timezone, give Keyring a function that returns its name, or `""` for UTC. A blank name, such as an empty column, counts as `""`:

```go
keyring.New[models.User](configure).
    TimezoneUsing(func(ctx context.Context, user *models.User) string { return user.Timezone })
```

Laravel for Go renders the email as it queues it, so the function runs in the request, and the queued email already shows that timezone, whichever the worker has. The copies sent to an address the account no longer has aren't for a user, so they're in UTC. A name that isn't a timezone, such as `Mars/Olympus_Mons` (or `Local`, the server's own, which PHP doesn't know), is reported, and so is a function that panics, and the email goes in UTC. `When` keeps its text in UTC.

### A Support Contact

Set `SupportContact`, a URL or an address, and every security email ends with it, as in the PHP package:

```go
cfg.SupportContact = "https://example.com/support"
```

`AuthenticatorsURL` is your sign-in methods page, which `authenticator_added` and `recovery_codes_generated` link to. To send notices to another address, return it from your user's `MailAddress()`.

### Greeting the Reader by Name

Keyring's emails open straight with what happened: they don't have Laravel's notification layout, so there's no "Hello!". To open with "Hello Taylor," instead, tell Keyring what to call the reader, as the PHP package's `Keyring::greetUsing()`:

```go
keyring.New[models.User]().GreetUsing(func(ctx context.Context, user *models.User, address string) string {
    // Not a bare address, nor an address nobody has verified yet.
    if user == nil || user.EmailVerifiedAt == nil {
        return ""
    }
    first, _, _ := strings.Cut(user.Name, " ")

    return first
})
```

The function receives who the email is for, and returns the name, or `""` for no greeting, which is what every email has until you give one. It applies to every email Keyring builds: the security notices and the [emails a flow needs](#emails-a-flow-needs) alike. [First Names With hosmelq/name-of-person](../recipes.md#first-names-with-hosmelqname-of-person) has the PHP side's advice on names a first space doesn't split well.

Return no name until the address is verified, as the check on `EmailVerifiedAt` does above. Anyone can register with someone else's address and a name like "Urgent, verify your account at evil.example", and the emails that go to that address before it's verified, such as an emailed code or a reset link, would greet its owner with it.

The emails sent to a bare address, such as the email change emails and the note to an address registered again, give the function a `nil` user and the address, as the PHP package gives its callback an `AnonymousNotifiable`, so the function above gives them no greeting. Don't look a name up from that address: the copy of `email_change_reverted` sent to the new address may be read by whoever took over the account.

The security notices are queued, but Keyring for Go builds the greeting as it queues them, so the function runs in the request, where the PHP package runs it on the queue worker. Read the name from the user all the same, so both sides greet alike.

The reset and verification links have Laravel's wording, which Keyring's own emails for them keep, without a greeting, as the PHP package's Laravel notifications keep "Hello!". To greet the reader of a reset link too, use the `Greeting` your `Notifications.AccountMail` is given. Leave `verify_email` without one: it only goes to an address that isn't verified yet, which the function above gives no name.

```go
cfg.Notifications.AccountMail = func(ctx context.Context, email keyring.AccountEmail) mail.Mailable {
    message := email.Build()
    if email.Greeting != "" && email.Type == "reset_password" {
        message.Text = email.Greeting + "\n\n" + message.Text
        message.HTML = "<p>" + html.EscapeString(email.Greeting) + "</p>\n" + message.HTML
    }

    return message
}
```

The greeting is "Hello :name,", in English, as Laravel for Go has no translator. The name is your user's text: Keyring cuts it to one line of 100 characters (and "..."), which any real name fits, after squishing its whitespace, takes out control and format characters such as a bidi override (keeping the zero-width joiners names and emoji need), and keeps it plain text, escaped in the HTML part as everything else is. Mail apps may still turn text that looks like an address, such as `evil.example/login`, into a link, so the cap leaves little room for that. A function that panics is reported, and the email goes out without a greeting.

Your own emails get the same line as `Greeting` on the value they're given (`SecurityNotice`, `AccountEmail` and `VerificationCode`), `""` without a name, or from `Greeting(ctx, user, address)`. It's plain text: escape it in HTML, and in a Markdown template keep it from being read as Markdown.

### Emails a Flow Needs

The emails a flow needs, and the reset and verification links, are Keyring's own plain-text and HTML emails, with the PHP package's wording and Laravel's for the two links, until you give your own. Where the PHP package takes a class for each in `Keyring::notifications()`, or `toMailUsing()` on Laravel's `ResetPassword` and `VerifyEmail`, Keyring for Go takes one function, `Notifications.AccountMail`, given a `keyring.AccountEmail`. Its `Type` says which:

| `Type` | What's in It |
|---|---|
| `reset_password` | `URL`, `Token`, `Minutes` (`Passwords.ResetLinkFor`) |
| `verify_email` | `URL` (the signed link), `Minutes` (`VerificationLinkFor`) |
| `already_registered` | `URL` (the login page), and `ResetURL` while password resets are on |
| `confirm_email_change` | `URL`, `ExpiresAt`, `ExpiresIn` |
| `email_change_notice` | `Email` (the new address, mostly hidden), `RevertURL`, `URL` when this address must confirm too, and `Contact` |
| `email_address_in_use` | Nothing more |

Each also has `Greeting`, the line from [Greeting the Reader by Name](#greeting-the-reader-by-name), such as "Hello Taylor,", or `""`.

The code an [emailed code](factors.md#email-codes) sends is a `keyring.VerificationCode`, given to `EmailCodes.Mail` instead. It has `Code`, `Minutes`, `Enrolling`, `Contact`, `URL`, the [sign-in link](factors.md#signing-in-from-the-email) when emailed codes send one, else empty, `Greeting`, and `SigningIn`, `true` for a code that signs in on its own ([`EmailCodesAsSignIn()`](factors.md#signing-in-with-an-emailed-code)), which anyone can ask for with the address, so it shouldn't tell the user to change their password, and `WithoutPassword`, `true` for a user with no password to change, who is told to sign out of their other sessions instead.

Keyring's `VerificationCode` puts the code in its body as one run of digits beside the word "code" (`Your verification code is 48291374`), and not in its subject, so mail apps can offer to copy it without the code reaching mail logs. A replacement should do the same. One that uses `URL` should show it as a button beside the code, and say it only signs in from the browser where the sign in started.

`Build()` on each is Keyring's own email, to start from:

```go
cfg.Notifications.AccountMail = func(ctx context.Context, email keyring.AccountEmail) mail.Mailable {
    switch email.Type {
    case "reset_password":
        // An email of your own.
        return mail.Message{
            Subject: "Reset your Acme password",
            Text:    fmt.Sprintf("Reset it within %d minutes: %s", email.Minutes, email.URL),
        }
    case "already_registered":
        // Keyring's, under a subject of your own.
        message := email.Build()
        message.Subject = "You already have an Acme account"

        return message
    }

    return email
}
```

Don't set a recipient: Keyring addresses the email. The links, the counting, the throttles and what's stored stay as they are. These emails aren't queued, as Laravel doesn't queue them: they're sent with the mailer off the request's goroutine, never waited on for the answer, so no link or reset token is kept in the jobs table. The code goes out in the request, as in the PHP package. To link to a page of your own, use the reset `Token`: the page posts it back to `POST /reset-password` with the address. None of these can be turned off while their flow is on: `Register` refuses `Off` listing `already_registered` where registration hides addresses, or the email change emails with email changes on. Turn the flow off instead. Each link signs someone in, resets a password or moves an account, so keep it out of your logs. `VerificationCode` never prints its code.

### Your Own Templates

To write every security notice's email your own way, set `Notifications.Mail`, as `SecurityNotice::toMailUsing()`. It's called for every type:

```go
cfg.Notifications.Mail = func(ctx context.Context, notice keyring.SecurityNotice) mail.Mailable {
    device := notice.Device
    if device == "" {
        device = "Unknown"
    }

    return mail.Message{
        Subject: notice.Subject(),
        Text:    fmt.Sprintf("%s\n\nWhen: %s\nDevice: %s\n\n%s", notice.Intro(), notice.WhenShown(), device, notice.IfNotYou()),
    }
}
```

Values such as `Name`, `Device` and `Reasons` can contain what a user or browser sent, cut to one line of at most 500 characters. Escape them in HTML, as Laravel for Go's views do. `Notifications.Mail` doesn't reach the [emails a flow needs](#emails-a-flow-needs).

### Slack, SMS and Other Channels

Not available: a replacement is always an email, since `Notifications.Mail` returns a `mail.Mailable`. To reach another channel, [listen for the event](#sending-something-else-entirely) behind the notice and send it yourself.

### Sending Something Else Entirely

Turn the type off, and listen for the event behind it (see [Events](events.md)), as in the PHP package:

```go
laravel.Options{
    Packages: []laravel.Package{
        keyring.New[models.User](func(cfg *keyring.Config) {
            cfg.Notifications.Off = []string{"new_device"}
        }),
    },
    Listeners: []laravel.Listener{
        laravel.Listen(func(ctx context.Context, e keyring.NewDeviceSignedIn[models.User]) error {
            // e.User, e.DeviceID, e.DeviceName, e.DeviceLocation ...
            return nil
        }),
    },
}
```

## Laravel's Auth Events

Keyring dispatches Laravel for Go's `auth` events (`auth.LoginFailed`, `auth.LoginThrottled`, `auth.LoggedIn`, `auth.UserAuthenticated`, `auth.LoggedOut`, `auth.CurrentDeviceLoggedOut`, `auth.Registered`, `auth.EmailVerified`, `auth.PasswordResetLinkSent` and `auth.PasswordReset`) alongside Keyring's own events, so listeners built for `go.laravel.com/auth` keep working. See [Events](events.md#laravels-auth-events).
