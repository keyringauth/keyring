//! The greeting every email Keyring builds opens with, "Hello Taylor,", as
//! the PHP package's `Keyring::greetUsing()` and `Keyring::greeting()` give
//! it: the application names who an email is for, and Keyring keeps the
//! name to one plain line.

use std::any::Any;

/// Who an email is for, as the PHP package gives `Keyring::greetUsing()`'s
/// callback its `$notifiable`: a user, or a bare address for the emails
/// sent to one, its `AnonymousNotifiable`.
#[derive(Clone, Copy)]
pub enum Notifiable<'a> {
    /// The application's user, which [`user`](Self::user) gives back as its
    /// own type.
    User(&'a dyn Any),
    /// A bare address, such as an email change's: not a user. Don't look
    /// a name up from it, as the copy of `email_change_reverted` sent to
    /// the new address may be read by whoever took over the account.
    Address(&'a str),
}

impl<'a> Notifiable<'a> {
    /// The user it's for, as the application's own user type: `None` for a
    /// bare address, or another type.
    pub fn user<U: 'static>(&self) -> Option<&'a U> {
        match self {
            Self::User(user) => user.downcast_ref(),
            Self::Address(_) => None,
        }
    }

    /// The bare address it's for, or `None` for a user.
    pub fn address(&self) -> Option<&'a str> {
        match self {
            Self::User(_) => None,
            Self::Address(address) => Some(address),
        }
    }
}

impl std::fmt::Debug for Notifiable<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::User(_) => formatter.write_str("Notifiable::User(..)"),
            Self::Address(address) => formatter
                .debug_tuple("Notifiable::Address")
                .field(address)
                .finish(),
        }
    }
}

/// What [`Notifications::greet_using`](crate::config::Notifications::greet_using)
/// was given: the name to greet who an email is for by.
pub(crate) type Greeter = std::sync::Arc<dyn Fn(Notifiable<'_>) -> Option<String> + Send + Sync>;

impl crate::config::Notifications {
    /// Greet the reader of every email Keyring builds by name: "Hello
    /// Taylor," where the email had no greeting, as the PHP package's
    /// `Keyring::greetUsing()`. The closure gets who the email is for, a
    /// user or a bare address, and returns the name, or `None` for no
    /// greeting, which is also what every email has until it's given one.
    /// An empty name counts as `None`. A later one replaces it. Give no
    /// name until the user's address is verified: anyone can register with
    /// someone else's address, and a name of their own.
    ///
    /// It covers the security notices and the emails a flow needs alike.
    /// The reset and verification links have Laravel's wording, which
    /// Keyring's own emails for them keep, so they're greeted only by an
    /// email of the application's own, with
    /// [`ResetLink::greeting`](crate::notifications::ResetLink::greeting).
    pub fn greet_using(
        &mut self,
        greet: impl Fn(Notifiable<'_>) -> Option<String> + Send + Sync + 'static,
    ) -> &mut Self {
        self.greeter = Some(std::sync::Arc::new(greet));
        self
    }

    /// The greeting for who an email is for ("Hello Taylor,"), or `None`
    /// without a name, as the PHP package's `Keyring::greeting()`. The name
    /// is the application's text, often typed by the user, so it's cut to
    /// one line of 100 characters, which any real name fits: plain text,
    /// to escape wherever it's shown, without control or format characters.
    /// A closure that panics is reported and gives no greeting, so the email
    /// still goes, as long as panics unwind: under `panic = "abort"` it ends
    /// the process.
    pub fn greeting(&self, notifiable: Notifiable<'_>) -> Option<String> {
        let greet = self.greeter.as_ref()?;
        let name = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| greet(notifiable)))
            .unwrap_or_else(|_| {
                laravel::report(laravel::Error::msg(
                    "Keyring: the closure given to notifications.greet_using() panicked, so the \
                     email has no greeting.",
                ));
                None
            })?;
        let name = greeting_name(&name);

        (!name.is_empty()).then(|| format!("Hello {name},"))
    }
}

/// The greeting for who an email is for, as the application's
/// [`greet_using`](crate::config::Notifications::greet_using) names them,
/// for an email of its own, such as one for a reset link:
/// `notifications::greeting(Notifiable::User(link.user::<User>()?))`. See
/// [`Notifications::greeting`](crate::config::Notifications::greeting).
pub fn greeting(notifiable: Notifiable<'_>) -> Option<String> {
    super::config().notifications.greeting(notifiable)
}

/// A name as the PHP package's `greeting()` takes it:
/// `Str::limit(Str::squish($name), 100)`, so its spaces are squished
/// before it's counted, and a name cut short ends in "...".
fn greeting_name(name: &str) -> String {
    let squished = squish(&without_controls(name));
    let cut = crate::enrollment::limit(&squished, 100);

    if cut == squished {
        cut
    } else {
        format!("{cut}...")
    }
}

/// A name without control or format characters (Unicode's `Cc` and `Cf`),
/// such as a bidi override that would make the greeting read backwards, or
/// an invisible space: whitespace becomes a space first, and the
/// zero-width joiner and non-joiner stay, as Persian and Indic names and
/// emoji need them.
fn without_controls(name: &str) -> String {
    name.chars()
        .filter_map(|character| match character {
            _ if character.is_whitespace() => Some(' '),
            '\u{200C}' | '\u{200D}' => Some(character),
            _ if character.is_control() || is_format(character) => None,
            _ => Some(character),
        })
        .collect()
}

/// Whether a character is in Unicode's `Cf` (format) category, as of
/// Unicode 17.
fn is_format(character: char) -> bool {
    FORMAT
        .iter()
        .any(|(first, last)| (*first..=*last).contains(&character))
}

/// Unicode 17's `Cf` characters, as ranges.
const FORMAT: [(char, char); 21] = [
    ('\u{AD}', '\u{AD}'),
    ('\u{600}', '\u{605}'),
    ('\u{61C}', '\u{61C}'),
    ('\u{6DD}', '\u{6DD}'),
    ('\u{70F}', '\u{70F}'),
    ('\u{890}', '\u{891}'),
    ('\u{8E2}', '\u{8E2}'),
    ('\u{180E}', '\u{180E}'),
    ('\u{200B}', '\u{200F}'),
    ('\u{202A}', '\u{202E}'),
    ('\u{2060}', '\u{2064}'),
    ('\u{2066}', '\u{206F}'),
    ('\u{FEFF}', '\u{FEFF}'),
    ('\u{FFF9}', '\u{FFFB}'),
    ('\u{110BD}', '\u{110BD}'),
    ('\u{110CD}', '\u{110CD}'),
    ('\u{13430}', '\u{1343F}'),
    ('\u{1BCA0}', '\u{1BCA3}'),
    ('\u{1D173}', '\u{1D17A}'),
    ('\u{E0001}', '\u{E0001}'),
    ('\u{E0020}', '\u{E007F}'),
];

/// Laravel's `Str::squish()`: the whitespace and invisible characters
/// around the text trimmed, as `Str::trim()` does, and each run of
/// whitespace within it one space.
fn squish(text: &str) -> String {
    let space = |character: char| {
        character.is_whitespace() || character == '\u{3164}' || character == '\u{1160}'
    };

    text.trim_matches(|character: char| {
        space(character) || INVISIBLE.contains(&character) || character == '\0'
    })
    .split(space)
    .filter(|word| !word.is_empty())
    .collect::<Vec<_>>()
    .join(" ")
}

/// Laravel's `Str::INVISIBLE_CHARACTERS`, which `Str::trim()` takes off the
/// ends as well as whitespace.
const INVISIBLE: [char; 56] = [
    '\u{0009}',
    '\u{0020}',
    '\u{00A0}',
    '\u{00AD}',
    '\u{034F}',
    '\u{061C}',
    '\u{115F}',
    '\u{1160}',
    '\u{17B4}',
    '\u{17B5}',
    '\u{180E}',
    '\u{2000}',
    '\u{2001}',
    '\u{2002}',
    '\u{2003}',
    '\u{2004}',
    '\u{2005}',
    '\u{2006}',
    '\u{2007}',
    '\u{2008}',
    '\u{2009}',
    '\u{200A}',
    '\u{200B}',
    '\u{200C}',
    '\u{200D}',
    '\u{200E}',
    '\u{200F}',
    '\u{202F}',
    '\u{205F}',
    '\u{2060}',
    '\u{2061}',
    '\u{2062}',
    '\u{2063}',
    '\u{2064}',
    '\u{2065}',
    '\u{206A}',
    '\u{206B}',
    '\u{206C}',
    '\u{206D}',
    '\u{206E}',
    '\u{206F}',
    '\u{3000}',
    '\u{2800}',
    '\u{3164}',
    '\u{FEFF}',
    '\u{FFA0}',
    '\u{1D159}',
    '\u{1D173}',
    '\u{1D174}',
    '\u{1D175}',
    '\u{1D176}',
    '\u{1D177}',
    '\u{1D178}',
    '\u{1D179}',
    '\u{1D17A}',
    '\u{E0020}',
];

#[cfg(test)]
mod tests {
    use laravel::Application;
    use laravel::auth::Authenticatable;
    use laravel::hash::PasswordHash;
    use laravel::mail::{Address, Message};
    use laravel::notification::ReceivesMail;
    use laravel::time::Timestamp;

    use super::*;
    use crate::config::{KeyringConfig, Notifications};
    use crate::notifications::{
        AlreadyRegistered, ConfirmEmailChange, EmailAddressInUse, EmailChangeNotice, NoticeKind,
        ResetLink, SecurityNotice, VerificationCode, VerificationLink, With,
    };

    // "Greeting the Reader by Name" in docs/rust/security-log-and-emails.md,
    // as the PHP package's tests/Feature/EmailGreetingTest.php has it.
    // Keyring's emails here have no greeting of Laravel's ("Hello!"), so an
    // email without a name has none.

    /// The application's user, with a full name.
    #[derive(Clone)]
    struct Reader {
        id: i64,
        name: String,
        email: String,
    }

    impl Authenticatable for Reader {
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

    impl ReceivesMail for Reader {
        fn mail_address(&self) -> Option<Address> {
            Some(Address::new(&self.email))
        }
    }

    fn taylor() -> Reader {
        Reader {
            id: 1,
            name: "Taylor Smith".into(),
            email: "taylor@example.test".into(),
        }
    }

    /// The first name, as an application might take it from the full one,
    /// and a bare address greeted as "there" only when it's
    /// `named@example.test`.
    fn by_first_name(notifiable: Notifiable<'_>) -> Option<String> {
        match notifiable {
            Notifiable::User(_) => notifiable
                .user::<Reader>()
                .and_then(|reader| reader.name.split(' ').next())
                .map(str::to_owned),
            Notifiable::Address(address) => {
                (address == "named@example.test").then(|| "there".into())
            }
        }
    }

    fn greeting_of(name: impl Into<String>) -> Option<String> {
        let name = name.into();
        let mut notifications = KeyringConfig::default().notifications;
        notifications.greet_using(move |_| Some(name.clone()));

        notifications.greeting(Notifiable::User(&taylor()))
    }

    fn app() -> Application {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_config(|config, _| {
                config.set(KeyringConfig::default());
            })
            .create()
    }

    fn greeting_app() -> Application {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_config(|config, _| {
                let mut keyring = KeyringConfig::default();
                keyring.notifications.greet_using(by_first_name);
                config.set(keyring);
            })
            .create()
    }

    /// Keyring's own email of every type it sends, from what Keyring gives
    /// it, with the greeting.
    fn every_email(greeting: Option<&str>) -> Vec<(String, Message)> {
        let greeting = greeting.map(str::to_owned);
        let notices = [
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
        let mut emails: Vec<(String, Message)> = notices
            .into_iter()
            .map(|kind| {
                let notice = SecurityNotice {
                    kind,
                    when: "Monday".into(),
                    at: Timestamp::UNIX_EPOCH,
                    timezone: laravel::time::tz::TimeZone::UTC,
                    device: Some("Firefox on Windows".into()),
                    ip: Some("127.0.0.1".into()),
                    name: Some("YubiKey".into()),
                    remaining: Some(7),
                    reasons: Some("A new country.".into()),
                    url: Some("https://example.com/link".into()),
                    contact: None,
                    greeting: greeting.clone(),
                    location: None,
                };

                (kind.key().to_owned(), notice.message())
            })
            .collect();

        emails.extend([
            (
                "verification_code".to_owned(),
                VerificationCode {
                    code: "12345678".into(),
                    minutes: 10,
                    enrolling: false,
                    signing_in: false,
                    without_password: false,
                    contact: None,
                    url: None,
                    greeting: greeting.clone(),
                }
                .message(),
            ),
            (
                "confirm_email_change".to_owned(),
                ConfirmEmailChange {
                    url: "https://example.com/link".into(),
                    expires_at: Timestamp::MAX,
                    greeting: greeting.clone(),
                }
                .message(),
            ),
            (
                "email_change_notice".to_owned(),
                EmailChangeNotice {
                    email: "n•••@example.com".into(),
                    revert_url: "https://example.com/revert".into(),
                    confirm_url: None,
                    contact: None,
                    greeting: greeting.clone(),
                }
                .message(),
            ),
            (
                "email_address_in_use".to_owned(),
                EmailAddressInUse {
                    greeting: greeting.clone(),
                }
                .message(),
            ),
            (
                "already_registered".to_owned(),
                AlreadyRegistered {
                    login_url: "https://example.com/login".into(),
                    reset_url: None,
                    greeting,
                }
                .message(),
            ),
        ]);

        emails
    }

    /// Each email as the mailer renders it: its type, plain text and HTML.
    async fn rendered(
        emails: Vec<(String, Message)>,
    ) -> laravel::Result<Vec<(String, String, String)>> {
        let mail = laravel::mail::fake();
        let kinds: Vec<String> = emails.iter().map(|(kind, _)| kind.clone()).collect();

        for (_, message) in emails {
            laravel::mail::to(Address::new("taylor@example.test"))
                .send(message)
                .await?;
        }

        Ok(kinds
            .into_iter()
            .zip(mail.sent::<Message>())
            .map(|(kind, email)| {
                (
                    kind,
                    email.text().unwrap_or_default().to_owned(),
                    email.html().unwrap_or_default().to_owned(),
                )
            })
            .collect())
    }

    #[laravel::test(app = app)]
    async fn every_email_has_no_greeting_until_the_app_gives_a_name(
        _app: Application,
    ) -> laravel::Result<()> {
        assert_eq!(greeting(Notifiable::User(&taylor())), None);

        for (kind, text, html) in rendered(every_email(None)).await? {
            assert!(
                !text.contains("Hello") && !html.contains("Hello"),
                "{kind}: {text}"
            );
        }

        Ok(())
    }

    #[laravel::test(app = greeting_app)]
    async fn every_email_keyring_builds_greets_the_reader_by_the_name_the_app_gives(
        _app: Application,
    ) -> laravel::Result<()> {
        assert_eq!(
            greeting(Notifiable::User(&taylor())).as_deref(),
            Some("Hello Taylor,")
        );

        for (kind, text, html) in rendered(every_email(Some("Hello Taylor,"))).await? {
            assert!(text.starts_with("Hello Taylor,\n\n"), "{kind}: {text}");
            assert!(html.starts_with("<p>Hello Taylor,</p>\n"), "{kind}: {html}");
        }

        Ok(())
    }

    #[laravel::test(app = greeting_app)]
    async fn a_security_notice_greets_the_user_its_for(_app: Application) -> laravel::Result<()> {
        let notifications = laravel::notification::fake();
        let reader = taylor();

        super::super::send(&reader, NoticeKind::PasswordChanged, With::default(), true).await?;

        notifications.assert_sent_to_where::<SecurityNotice>(&reader, |sent| {
            sent.notification().greeting.as_deref() == Some("Hello Taylor,")
        });

        Ok(())
    }

    #[laravel::test(app = greeting_app)]
    async fn a_notice_to_a_bare_address_has_no_greeting_unless_the_app_has_a_name_for_it(
        _app: Application,
    ) -> laravel::Result<()> {
        let mail = laravel::mail::fake();

        super::super::send_to_address("taylor@example.test", NoticeKind::EmailChanged, true)
            .await?;
        super::super::send_to_address("named@example.test", NoticeKind::EmailChanged, true).await?;

        let queued = mail.queued::<Message>();
        let unnamed = queued
            .iter()
            .find(|email| email.has_to("taylor@example.test"))
            .expect("the unnamed address's notice");
        let named = queued
            .iter()
            .find(|email| email.has_to("named@example.test"))
            .expect("the named address's notice");
        let text = unnamed.text().unwrap_or_default();
        assert!(
            text.starts_with("The email address on your account"),
            "{text}"
        );
        let text = named.text().unwrap_or_default();
        assert!(text.starts_with("Hello there,\n\n"), "{text}");

        Ok(())
    }

    #[test]
    fn the_greeter_is_given_who_the_email_is_for() {
        let reader = taylor();

        assert_eq!(
            Notifiable::User(&reader)
                .user::<Reader>()
                .map(|reader| reader.id),
            Some(1)
        );
        assert!(Notifiable::User(&reader).user::<String>().is_none());
        assert_eq!(Notifiable::User(&reader).address(), None);
        assert!(
            Notifiable::Address("taylor@example.test")
                .user::<Reader>()
                .is_none()
        );
        assert_eq!(
            Notifiable::Address("taylor@example.test").address(),
            Some("taylor@example.test")
        );
    }

    #[test]
    fn no_name_means_no_greeting() {
        let mut notifications: Notifications = KeyringConfig::default().notifications;
        notifications.greet_using(|_| None);
        assert_eq!(notifications.greeting(Notifiable::User(&taylor())), None);

        for name in ["", " \n\t ", "\u{200b}"] {
            assert_eq!(greeting_of(name), None, "{name:?}");
        }
    }

    /// A name that would be a link, markup and an image if the greeting
    /// reached HTML, or a Markdown template, as it is.
    const MARKUP: &str = "Taylor\n  [Reset your password](https://evil.example) <b>now</b> ![x](https://evil.example/x.png)";

    #[laravel::test(app = app)]
    async fn the_name_is_one_plain_line_in_every_email_so_it_cant_add_a_link_or_markup(
        _app: Application,
    ) -> laravel::Result<()> {
        let line = "Taylor [Reset your password](https://evil.example) <b>now</b> ![x](https://evil.example/x.png)";
        let greeting = greeting_of(MARKUP);
        assert_eq!(greeting, Some(format!("Hello {line},")));

        for (kind, text, html) in rendered(every_email(greeting.as_deref())).await? {
            assert!(
                !html.contains("href=\"https://evil.example\""),
                "{kind}: {html}"
            );
            assert!(
                !html.contains("src=\"https://evil.example/x.png\""),
                "{kind}: {html}"
            );
            assert!(!html.contains("<b>now"), "{kind}: {html}");
            assert!(
                html.contains(
                    "<p>Hello Taylor [Reset your password](https://evil.example) &lt;b&gt;now&lt;/b&gt;"
                ),
                "{kind}: {html}"
            );
            assert!(
                text.starts_with(&format!("Hello {line},\n\n")),
                "{kind}: {text}"
            );
        }

        // Control and format characters go, such as a bidi override that
        // would make the line read backwards, but not the joiners names and
        // emoji need.
        assert_eq!(
            greeting_of("Tay\u{202E}lor\0 \u{200B}Smith \u{1F469}\u{200D}\u{1F4BB}").as_deref(),
            Some("Hello Taylor Smith \u{1F469}\u{200D}\u{1F4BB},")
        );

        Ok(())
    }

    #[test]
    fn a_name_is_cut_to_100_characters() {
        assert_eq!(
            greeting_of(format!("{}bcdef", "a".repeat(99))),
            Some(format!("Hello {}b...,", "a".repeat(99)))
        );
        assert_eq!(
            greeting_of("a".repeat(100)),
            Some(format!("Hello {},", "a".repeat(100)))
        );
        // Counted as mb_strwidth() counts it: a wide character takes two.
        assert_eq!(
            greeting_of("あ".repeat(51)),
            Some(format!("Hello {}...,", "あ".repeat(50)))
        );
    }

    #[test]
    fn a_names_length_is_counted_once_its_spaces_are_squished_so_padding_doesnt_cut_it() {
        assert_eq!(
            greeting_of(format!(
                "{}Taylor{}\n Otwell",
                " ".repeat(120),
                " ".repeat(120)
            ))
            .as_deref(),
            Some("Hello Taylor Otwell,")
        );
    }

    #[test]
    fn the_email_goes_without_a_greeting_when_the_apps_closure_panics() {
        let mut notifications = KeyringConfig::default().notifications;
        // A bare address has no user, so this closure panics for one.
        notifications.greet_using(|notifiable| {
            Some(notifiable.user::<Reader>().expect("a user").name.clone())
        });

        assert_eq!(
            notifications.greeting(Notifiable::Address("taylor@example.test")),
            None
        );
        assert_eq!(
            notifications
                .greeting(Notifiable::User(&taylor()))
                .as_deref(),
            Some("Hello Taylor Smith,")
        );
    }

    #[test]
    fn keyrings_own_reset_and_verification_links_keep_laravels_wording_without_it() {
        let reset = ResetLink {
            url: "https://example.com/reset".into(),
            token: "token".into(),
            address: "taylor@example.test".into(),
            minutes: 60,
            greeting: Some("Hello Taylor,".into()),
            user: std::sync::Arc::new(taylor()),
        };
        let verify = VerificationLink {
            url: "https://example.com/verify".into(),
            address: "taylor@example.test".into(),
            minutes: 60,
            greeting: Some("Hello Taylor,".into()),
            user: std::sync::Arc::new(taylor()),
        };

        assert!(!format!("{:?}", reset.message()).contains("Hello"));
        assert!(!format!("{:?}", verify.message()).contains("Hello"));
    }
}
