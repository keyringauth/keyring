//! Passwords as Keyring hashes and checks them, and the rules for a new
//! one, as the PHP package's `PasswordRules`: length over complexity, no
//! composition rules, breached and common passwords refused, and no silent
//! truncation. Unicode's NFC form, and bcrypt's limits.

use std::collections::HashSet;
use std::sync::LazyLock;
use std::time::Duration;

use laravel::auth::Authenticatable;
use laravel::http::client;
use laravel::notification::ReceivesMail;
use laravel::validation::InvalidInput;
use regex::Regex;
use serde_json::Value;
use sha1::{Digest, Sha1};
use unicode_normalization::UnicodeNormalization;

use crate::actions::Input;
use crate::config::KeyringConfig;
use crate::user::IntegerId;

/// The most common passwords long enough to pass the length rules, the PHP
/// package's own list: the top 10,000 of 8 characters or more and the top
/// 3,000 of 15 or more, trimmed and lowercased. The crate keeps a copy, so
/// it builds on its own; the PHP package's suite holds it to its file. The
/// README beside it has the licence (SecLists, MIT).
const COMMON: &str = include_str!("../../resources/passwords/common.txt");

static COMMON_PASSWORDS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    COMMON
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| !line.is_empty())
        .collect()
});

/// Characters people swap for the letters they look like, so k3yr1ng reads
/// as keyring. 1, i and l all read as one letter.
const LOOKALIKES: [(char, char); 9] = [
    ('0', 'o'),
    ('1', 'i'),
    ('l', 'i'),
    ('3', 'e'),
    ('4', 'a'),
    ('5', 's'),
    ('7', 't'),
    ('@', 'a'),
    ('$', 's'),
];

/// Where anyone can have an address, by the first label of the domain
/// (gmail.com, yahoo.co.uk). It says nothing about the user, unlike the
/// megacorp of megacorp.example.
const PUBLIC_MAIL: [&str; 16] = [
    "gmail",
    "googlemail",
    "outlook",
    "hotmail",
    "live",
    "yahoo",
    "ymail",
    "icloud",
    "proton",
    "protonmail",
    "fastmail",
    "tutanota",
    "yandex",
    "zoho",
    "mail",
    "email",
];

/// Have I Been Pwned's range search: every breached hash that starts with
/// five characters.
const BREACHES: &str = "https://api.pwnedpasswords.com/range/";

const COMMON_MESSAGE: &str = "That password is too common. Choose another.";
const CONTEXT_MESSAGE: &str = "Your password can't be made up of your name, your email address or \
    the name of this site. Add some words of your own.";
const UNCHECKED_MESSAGE: &str = "We couldn't check that password against known data breaches \
    just now. Please try again in a moment.";
const BREACHED_MESSAGE: &str =
    "The given password has appeared in a data leak. Please choose a different password.";

/// Which breach check a new password gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BreachCheck {
    Off,
    /// Laravel's: a password Have I Been Pwned couldn't be asked about
    /// passes.
    Lenient,
    /// Keyring's own, with `passwords.refuse_unchecked`: one it couldn't be
    /// asked about is refused.
    Strict,
}

/// The rules for a new password, as the PHP package's `PasswordRules::for()`
/// builds them, for the application's [`CreatesNewUsers`](crate::CreatesNewUsers),
/// [`ResetsUserPasswords`](crate::ResetsUserPasswords) and
/// [`UpdatesUserPasswords`](crate::UpdatesUserPasswords) to check the form
/// with, in the PHP package's order and with its messages, all on the
/// `password` field:
///
/// - Required, a string, and the same as `password_confirmation`.
/// - At least `passwords.min_with_mfa` characters for a user with a second
///   factor, else `passwords.min_without_mfa` (at registration too), and at
///   most `passwords.max`, counted in the NFC form Keyring gives the
///   actions' input.
/// - Not in a breach Have I Been Pwned knows of, when
///   `passwords.uncompromised` asks (in production by default). Only the
///   first five characters of the password's SHA-1 are sent. A password
///   that couldn't be checked passes, as Laravel's check lets it, unless
///   `passwords.refuse_unchecked` is on.
/// - Not one of the most common passwords, whatever its case and with or
///   without spaces around it.
/// - Not made up of the application's name (`app.name`), the words in
///   `passwords.context`, the user's name, their address or the
///   organisation it's at, with or without digits and punctuation around
///   them, and with look-alike characters read as letters. The password is
///   compared whole, as NIST SP 800-63B-4 asks (Sec. 3.1.1.2): "Taylor rides
///   a blue bicycle" passes, and "taylor.otwell.2026" doesn't.
/// - No longer than bcrypt's 72 bytes, and without a NUL.
///
/// Leave out rules about which characters it has: OWASP ASVS 5.0.0 (6.2.5)
/// and NIST SP 800-63B-4 (Sec. 3.1.1.2) want any composition accepted.
///
/// ```no_run
/// # use laravel_keyring::{Input, PasswordRules};
/// # use laravel::validation::InvalidInput;
/// # trait AppUser: laravel::auth::Authenticatable<Id = i64> + laravel::notification::ReceivesMail {}
/// # async fn example(user: &impl AppUser, input: &Input) -> laravel::Result<()> {
/// // Changing or resetting the password: the user's second factor, name
/// // and address count.
/// let password = PasswordRules::for_user(user).await?.check(input).await?;
///
/// // At registration, with no user yet: the name and address given.
/// let mut errors = InvalidInput::new();
/// let password = PasswordRules::new()
///     .context(["Taylor Otwell", "taylor@example.com"])
///     .validate(input, &mut errors)
///     .await;
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct PasswordRules {
    min: usize,
    max: usize,
    breach_check: BreachCheck,
    /// The application's names: `app.name` and `passwords.context`.
    site: Vec<String>,
    /// The user's: their name and address, and the words given at
    /// registration.
    personal: Vec<String>,
}

impl Default for PasswordRules {
    fn default() -> Self {
        Self::new()
    }
}

impl PasswordRules {
    /// The shortest password any setting may allow (OWASP ASVS 5.0.0 6.2.1,
    /// NIST SP 800-63B-4 Sec. 3.1.1.2).
    pub const SHORTEST: usize = 8;

    /// The rules for a new password with no user yet, at registration:
    /// `passwords.min_without_mfa` characters. Add the name and address
    /// given with [`context`](Self::context).
    pub fn new() -> Self {
        let config = laravel::config();

        Self::under(
            config.section::<KeyringConfig>(),
            &config.app.name,
            config.app.env.is_production(),
            false,
        )
    }

    /// The rules for a new password of this user, changing or resetting it:
    /// `passwords.min_with_mfa` characters once they have a second factor,
    /// and the name and address of their `mail_address()` counted as words
    /// of their own.
    ///
    /// # Errors
    ///
    /// When their sign-in methods can't be read.
    pub async fn for_user<U>(user: &U) -> laravel::Result<Self>
    where
        U: Authenticatable + ReceivesMail,
        U::Id: IntegerId,
    {
        let keyring = crate::http::config();
        let authenticators = crate::changes::load(user, &keyring).await?;
        let changed =
            crate::login::authenticators::changed_at(&keyring, user.auth_id().to_i64()?).await?;
        let counted = crate::login::keyring::counted(&authenticators, changed, &keyring);
        let with_mfa = crate::login::keyring::has_second_factor(&counted, &keyring);
        let config = laravel::config();

        let mut rules = Self::under(
            &keyring,
            &config.app.name,
            config.app.env.is_production(),
            with_mfa,
        );

        if let Some(address) = user.mail_address() {
            rules.personal.extend(address.name().map(str::to_owned));
            rules.personal.push(address.email().to_owned());
        }

        Ok(rules)
    }

    pub(crate) fn under(
        config: &KeyringConfig,
        app_name: &str,
        production: bool,
        with_mfa: bool,
    ) -> Self {
        let passwords = &config.passwords;
        let checks = passwords.uncompromised.unwrap_or(production);

        Self {
            min: if with_mfa {
                passwords.min_with_mfa
            } else {
                passwords.min_without_mfa
            },
            max: passwords.max,
            breach_check: match (checks, passwords.refuse_unchecked) {
                (false, _) => BreachCheck::Off,
                (true, false) => BreachCheck::Lenient,
                (true, true) => BreachCheck::Strict,
            },
            site: std::iter::once(app_name.to_owned())
                .chain(passwords.context.iter().cloned())
                .collect(),
            personal: Vec::new(),
        }
    }

    /// Words a password mustn't be made of while there's no user yet, as at
    /// registration: the name and address given.
    #[must_use]
    pub fn context<I, S>(mut self, words: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.personal.extend(words.into_iter().map(Into::into));
        self
    }

    /// Ask for at least this many characters, as adding `min:20` to the PHP
    /// package's `Password` rule does. It only ever raises the minimum: a
    /// number under the one the user's settings ask for leaves that, and
    /// nothing goes under [`SHORTEST`](Self::SHORTEST).
    #[must_use]
    pub fn min(mut self, min: usize) -> Self {
        self.min = self.min.max(min).max(Self::SHORTEST);
        self
    }

    /// Allow at most this many characters instead.
    #[must_use]
    pub fn max(mut self, max: usize) -> Self {
        self.max = max;
        self
    }

    /// The fewest characters these rules ask for.
    pub fn min_length(&self) -> usize {
        self.min
    }

    /// Check the form's `password` (and `password_confirmation`), adding
    /// each rule it breaks to `errors` on the `password` field, in the PHP
    /// package's order. Returns the password when it passed them all.
    pub async fn validate(&self, input: &Input, errors: &mut InvalidInput) -> Option<String> {
        let failures = self.failures(input).await;
        let passed = failures.is_empty();

        for failure in failures {
            errors.add("password", failure);
        }

        match input.get("password") {
            Some(Value::String(password)) if passed => Some(password.clone()),
            _ => None,
        }
    }

    /// The form's `password` once it passes, or Laravel for Rust's
    /// `InvalidInput` with every rule it breaks, for an action whose only
    /// field it is.
    ///
    /// # Errors
    ///
    /// The `InvalidInput`, a `422`, when it breaks any.
    pub async fn check(&self, input: &Input) -> laravel::Result<String> {
        let mut errors = InvalidInput::new();

        match self.validate(input, &mut errors).await {
            Some(password) => Ok(password),
            None => Err(errors.into()),
        }
    }

    /// The message of each rule the password breaks, in order.
    pub(crate) async fn failures(&self, input: &Input) -> Vec<String> {
        let value = input.get("password").unwrap_or(&Value::Null);

        // Laravel's `required`: nothing else is checked without it.
        if blank(value) {
            return vec!["The password field is required.".to_owned()];
        }

        let mut failures = Vec::new();
        let confirmed = input.get("password_confirmation") == Some(value);

        let Value::String(password) = value else {
            failures.push("The password field must be a string.".to_owned());

            if !confirmed {
                failures.push("The password field confirmation does not match.".to_owned());
            }

            return failures;
        };

        if !confirmed {
            failures.push("The password field confirmation does not match.".to_owned());
        }

        let length = password.chars().count();

        if length < self.min {
            failures.push(format!(
                "The password field must be at least {} characters.",
                self.min
            ));
        } else if length > self.max {
            failures.push(format!(
                "The password field must not be greater than {} characters.",
                self.max
            ));
        } else if self.breach_check == BreachCheck::Lenient
            && crate::risk::signals::pwned(password, breach_wait(Duration::from_secs(30))).await
        {
            failures.push(BREACHED_MESSAGE.to_owned());
        }

        if common(password) {
            failures.push(COMMON_MESSAGE.to_owned());
        }

        if made_of(password, &self.site, &self.personal) {
            failures.push(CONTEXT_MESSAGE.to_owned());
        }

        if let Some(message) = unhashable(password) {
            failures.push(message.to_owned());
        }

        if self.breach_check == BreachCheck::Strict
            && let Some(message) = not_breached(password, self.min).await
        {
            failures.push(message.to_owned());
        }

        failures
    }
}

/// The characters PHP's `trim()` takes off.
const PHP_TRIMMED: [char; 6] = [' ', '\t', '\n', '\r', '\0', '\x0B'];

/// Empty as Laravel's `required` has it: missing, null, a string of
/// nothing but spaces, or an empty list.
fn blank(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.trim_matches(PHP_TRIMMED).is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        _ => false,
    }
}

/// One of the most common passwords, whatever its case and with or without
/// spaces around it.
fn common(password: &str) -> bool {
    COMMON_PASSWORDS.contains(password.trim_matches(PHP_TRIMMED).to_lowercase().as_str())
}

/// Whether the password is made up of nothing but the application's names
/// and the user's words, as the PHP package's `withoutContext()`. Words
/// under four characters turn up by chance too often to count, except a
/// whole name of the application's, which counts from three ("IBM"). A
/// name of several words also counts run together ("My App" as myapp).
fn made_of(password: &str, site: &[String], personal: &[String]) -> bool {
    let names: Vec<Vec<String>> = site.iter().map(|name| words(name)).collect();

    let mut words: Vec<String> = Vec::new();
    let candidates = personal
        .iter()
        .flat_map(|value| personal_words(value))
        .chain(names.iter().flatten().cloned())
        .filter(|word| word.chars().count() >= 4)
        .chain(
            names
                .iter()
                .map(|name| name.concat())
                .filter(|name| name.chars().count() >= 3),
        )
        .map(|word| letters(&word))
        .filter(|word| !word.is_empty());

    for word in candidates {
        if !words.contains(&word) {
            words.push(word);
        }
    }

    // Read twice: with digits and punctuation as padding ("keyring2026" is
    // the word and a year), and with them as the letters they look like
    // ("k3yr1ng" is the word).
    [plain(&letters(password)), letters(&plain(password))]
        .iter()
        .filter(|reading| !reading.is_empty())
        .any(|reading| only_words(reading, &words))
}

/// Whether a run of letters is nothing but the given words, one after
/// another, in any order and any number of times.
fn only_words(letters: &str, words: &[String]) -> bool {
    let bytes = letters.as_bytes();
    let mut reached = vec![false; bytes.len() + 1];
    reached[0] = true;

    for at in 0..bytes.len() {
        if !reached[at] {
            continue;
        }

        for word in words {
            if bytes[at..].starts_with(word.as_bytes()) {
                reached[at + word.len()] = true;
            }
        }
    }

    reached[bytes.len()]
}

/// Only the letters of a value: digits, spaces and punctuation are what
/// people put around a word to make it look like more.
fn letters(value: &str) -> String {
    static NOT_LETTERS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\P{L}+").expect("a valid pattern"));

    NOT_LETTERS.replace_all(value, "").into_owned()
}

/// The words in something about the user. Of an address, that's what comes
/// before the @ and the first label of its domain, where the organisation's
/// name usually is, unless anyone can have an address there.
fn personal_words(value: &str) -> Vec<String> {
    let Some((local, domain)) = value.rsplit_once('@') else {
        return words(value);
    };

    let organisation = domain.split('.').next().unwrap_or_default();
    let mut found = words(local);

    if !PUBLIC_MAIL.contains(&organisation.to_lowercase().as_str()) {
        found.extend(words(organisation));
    }

    found
}

/// The runs of letters and digits in a value, as [`plain`] reads them.
fn words(value: &str) -> Vec<String> {
    static SEPARATORS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[^\p{L}\p{N}]+").expect("a valid pattern"));

    SEPARATORS
        .split(&plain(value))
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Lowercased, with look-alike characters read as their letters. Used on
/// both sides of a comparison, so it only ever makes more things match.
fn plain(value: &str) -> String {
    value
        .to_lowercase()
        .chars()
        .map(|character| {
            LOOKALIKES
                .iter()
                .find(|(lookalike, _)| *lookalike == character)
                .map_or(character, |(_, letter)| *letter)
        })
        .collect()
}

/// How much of a deadline a breach check leaves the action that asked for
/// it, to save the password it lets through.
const BREACH_LEEWAY: Duration = Duration::from_secs(1);

/// How long a breach check waits for Have I Been Pwned: `limit`, or less in
/// a password action run under the owner's lock, whose deadline comes
/// sooner ([`crate::sessions::before_lock_lapses`]), leaving
/// [`BREACH_LEEWAY`] of it so the action can still save a password the
/// check lets through. A check that runs out is one Have I Been Pwned
/// couldn't be asked about.
fn breach_wait(limit: Duration) -> Duration {
    let Some(deadline) = crate::sessions::acting_until() else {
        return limit;
    };
    let left = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .saturating_sub(BREACH_LEEWAY);

    limit.min(left.max(Duration::from_millis(1)))
}

/// Keyring's own breach check, with `passwords.refuse_unchecked`, as the
/// PHP package's `notBreached()`: Have I Been Pwned is asked the same way
/// (only the first five characters of the password's SHA-1 are sent), and
/// a password it got no answer about is refused. It only asks that one
/// host: no redirect is followed. One too short to be taken anyway isn't
/// sent.
async fn not_breached(password: &str, min: usize) -> Option<&'static str> {
    static LISTED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?mi)^[0-9A-F]{35}:\d").expect("a valid pattern"));

    if password.chars().count() < min {
        return None;
    }

    let hash = hex::encode_upper(Sha1::digest(password.as_bytes()));
    let (prefix, suffix) = hash.split_at(5);

    let sent = client::get(format!("{BREACHES}{prefix}"))
        .header("Add-Padding", "true")
        .timeout(breach_wait(Duration::from_secs(10)))
        .configure_transport(|transport| {
            transport.redirect(client::reqwest::redirect::Policy::none())
        })
        .await;

    let range = match sent {
        Ok(response) if response.successful() => response.text().into_owned(),
        Ok(response) => {
            laravel::report(laravel::Error::msg(format!(
                "Have I Been Pwned answered {}",
                response.status()
            )));

            return Some(UNCHECKED_MESSAGE);
        }
        Err(error) => {
            laravel::report(laravel::Error::from(error));

            return Some(UNCHECKED_MESSAGE);
        }
    };

    // A range that was read always lists hashes, so anything else is no
    // answer.
    if !LISTED.is_match(&range) {
        return Some(UNCHECKED_MESSAGE);
    }

    // The padding added so an answer's size gives nothing away counts zero.
    let breached = Regex::new(&format!("(?mi)^{suffix}:0*[1-9]"))
        .is_ok_and(|breached| breached.is_match(&range));

    breached.then_some(BREACHED_MESSAGE)
}

/// Refuse a setting under [`PasswordRules::SHORTEST`] when the application
/// boots, as the PHP package's `PasswordRules::min()` does: an application
/// that asked for four should find out it can't have them.
pub(crate) fn check_settings(config: &KeyringConfig) -> laravel::Result<()> {
    for (option, min) in [
        ("min_with_mfa", config.passwords.min_with_mfa),
        ("min_without_mfa", config.passwords.min_without_mfa),
    ] {
        if min < PasswordRules::SHORTEST {
            return Err(laravel::Error::msg(format!(
                "Keyring's passwords.{option} is {min}. A password needs at least {shortest} \
                 characters, so set it to {shortest} or more.",
                shortest = PasswordRules::SHORTEST,
            )));
        }
    }

    Ok(())
}

/// A password in Unicode's NFC form, as NIST SP 800-63B-4 recommends (Sec.
/// 3.1.1.2): the same "é" is one code point from one keyboard and two from
/// another, and without this the two wouldn't match. The PHP package's
/// `PasswordRules::normalize()`.
pub(crate) fn normalize(password: &str) -> String {
    password.nfc().collect()
}

/// Form input with its password fields normalised, for an action that
/// validates and saves one, as the PHP package's `normalizeInput()`: the
/// rules then measure what will be hashed.
pub(crate) fn normalize_input(input: &mut Input) {
    for key in ["password", "password_confirmation", "current_password"] {
        if let Some(serde_json::Value::String(value)) = input.get_mut(key) {
            *value = normalize(value);
        }
    }
}

/// What to check against a stored hash, as the PHP package's
/// `forVerifying()`: normalised, and for a bcrypt hash (which reads only 72
/// bytes and stops at a NUL) a password longer or with a NUL is swapped for
/// a random one, a wrong password in every way, so it never passes on its
/// start alone.
pub(crate) fn for_verifying(password: &str, hash: Option<&str>) -> String {
    let password = normalize(password);

    if hash.is_none_or(|hash| hash.starts_with("$2"))
        && (password.len() > laravel::hash::MAX_PASSWORD_BYTES || password.contains('\0'))
    {
        return laravel::str::random(32);
    }

    password
}

/// Why bcrypt can't take a new password, as the PHP package's
/// `PasswordRules::hashable()`: a longer one is refused rather than cut
/// short, and it can't hash a NUL.
pub(crate) fn unhashable(password: &str) -> Option<&'static str> {
    if password.contains('\0') {
        Some("The password can't contain a null character.")
    } else if password.len() > laravel::hash::MAX_PASSWORD_BYTES {
        Some(
            "The password is too long. It can take up 72 bytes: that's 72 plain letters, \
            digits and symbols, and fewer with accented letters, other alphabets or emoji.",
        )
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_breach_check_in_a_password_action_fits_its_wait_to_the_actions_deadline() {
        assert_eq!(
            breach_wait(Duration::from_secs(10)),
            Duration::from_secs(10)
        );

        let waits = crate::sessions::HOLD.scope(
            Duration::from_secs(4),
            crate::sessions::before_lock_lapses(tokio::time::Instant::now(), async {
                Ok((
                    breach_wait(Duration::from_secs(10)),
                    breach_wait(Duration::from_millis(500)),
                ))
            }),
        );
        let (fitted, shorter) = waits.await.expect("in time");

        // Two seconds to the deadline, one of them left to save the password.
        assert!(fitted <= Duration::from_secs(1) && fitted > Duration::from_millis(900));
        assert_eq!(shorter, Duration::from_millis(500));
    }

    #[test]
    fn passwords_are_compared_in_nfc() {
        assert_eq!(normalize("e\u{301}"), "\u{e9}");
    }

    #[test]
    fn a_password_bcrypt_would_cut_short_never_matches_on_its_start() {
        let long = "a".repeat(80);

        assert_ne!(for_verifying(&long, Some("$2y$12$x")), long);
        assert_ne!(for_verifying("a\0b", Some("$2y$12$x")), "a\0b");
        assert_eq!(for_verifying("e\u{301}", Some("$2y$12$x")), "\u{e9}");
        assert!(unhashable(&long).is_some());
        assert!(unhashable("fine").is_none());
    }

    /// The rules for an app named `app`, with `context` as the words of the
    /// app's own and `user` as the user's name and address.
    fn rules(app: &str, context: &[&str], user: &[&str]) -> PasswordRules {
        rules_for(app, context, user, false)
    }

    /// The same for a user with a second factor: eight characters.
    fn with_mfa(app: &str, context: &[&str], user: &[&str]) -> PasswordRules {
        rules_for(app, context, user, true)
    }

    fn rules_for(app: &str, context: &[&str], user: &[&str], mfa: bool) -> PasswordRules {
        let mut config = KeyringConfig::default();
        config.passwords.context = context.iter().map(|word| (*word).to_owned()).collect();

        PasswordRules::under(&config, app, false, mfa).context(user.iter().copied())
    }

    fn form(password: Value, confirmation: Value) -> Input {
        let mut input = Input::new();
        input.insert("password".into(), password);
        input.insert("password_confirmation".into(), confirmation);
        input
    }

    async fn passes(rules: &PasswordRules, password: &str) -> bool {
        rules
            .failures(&form(json(password), json(password)))
            .await
            .is_empty()
    }

    fn json(text: &str) -> Value {
        Value::String(text.to_owned())
    }

    #[tokio::test]
    async fn a_password_breaks_the_rules_in_the_php_packages_order_with_its_messages() {
        let rules = rules("Keyring Example", &[], &[]);

        assert_eq!(
            rules.failures(&Input::new()).await,
            ["The password field is required."]
        );
        assert_eq!(
            rules.failures(&form(json("   "), json("   "))).await,
            ["The password field is required."]
        );
        assert_eq!(
            rules.failures(&form(json("short"), json("other"))).await,
            [
                "The password field confirmation does not match.",
                "The password field must be at least 15 characters.",
            ]
        );
        assert_eq!(
            rules
                .failures(&form(json(&"a".repeat(129)), json(&"a".repeat(129))))
                .await,
            [
                "The password field must not be greater than 128 characters.",
                "The password is too long. It can take up 72 bytes: that's 72 plain letters, \
                digits and symbols, and fewer with accented letters, other alphabets or emoji.",
            ]
        );
        assert_eq!(
            rules
                .failures(&form(json("1qaz2wsx3edc4rfv"), json("1qaz2wsx3edc4rfv")))
                .await,
            ["That password is too common. Choose another."]
        );
        assert_eq!(
            rules
                .failures(&form(
                    json("keyring example 2026!!"),
                    json("keyring example 2026!!")
                ))
                .await,
            [CONTEXT_MESSAGE]
        );
        assert_eq!(
            rules
                .failures(&form(
                    json("a long passphrase\0with a nul"),
                    json("a long passphrase\0with a nul")
                ))
                .await,
            ["The password can't contain a null character."]
        );
    }

    #[tokio::test]
    async fn an_app_may_allow_fewer_characters_at_most() {
        let rules = rules("Keyring", &[], &[]).max(20);
        let long = "a long passphrase for me and more";

        assert_eq!(
            rules.failures(&form(json(long), json(long))).await,
            ["The password field must not be greater than 20 characters."]
        );
        assert!(passes(&rules, "a long passphrase!").await);
    }

    #[tokio::test]
    async fn the_minimum_is_only_ever_raised() {
        // Never lower than the settings ask, nor under eight.
        assert_eq!(rules("Keyring", &[], &[]).min(4).min_length(), 15);
        assert_eq!(with_mfa("Keyring", &[], &[]).min(4).min_length(), 8);

        let mut config = KeyringConfig::default();
        config.passwords.min_with_mfa = 4;
        assert_eq!(
            PasswordRules::under(&config, "Keyring", false, true)
                .min(0)
                .min_length(),
            8
        );

        let longer = rules("Keyring", &[], &[]).min(20);
        assert_eq!(longer.min_length(), 20);
        assert!(!passes(&longer, "a long passphrase").await);
    }

    #[test]
    fn the_common_passwords_are_the_php_packages_own() {
        assert_eq!(COMMON_PASSWORDS.len(), 13_052);
        assert_eq!(COMMON.lines().count(), 13_052);

        // The PHP package's suite checks the copy matches its file.
    }

    #[tokio::test]
    async fn a_password_that_isnt_text_isnt_read_for_the_users_words() {
        let rules = rules("Keyring", &[], &["taylor"]);
        let words = serde_json::json!(["taylor", "taylor"]);

        assert_eq!(
            rules.failures(&form(words.clone(), words)).await,
            ["The password field must be a string."]
        );
        assert_eq!(
            rules
                .failures(&form(serde_json::json!(12_345_678), Value::Null))
                .await,
            [
                "The password field must be a string.",
                "The password field confirmation does not match.",
            ]
        );
    }

    #[tokio::test]
    async fn the_most_common_passwords_are_refused_whatever_their_case_and_spaces() {
        let rules = with_mfa("Keyring", &[], &[]);

        assert!(passes(&rules, "qz7vbn3k").await);
        for password in [
            "sunshine",
            "SunShine",
            "password1",
            " password1 ",
            "\tPassword1\n",
            "      1qaz2wsx3edc4rfv      ",
        ] {
            assert!(!passes(&rules, password).await, "{password:?}");
        }
    }

    #[tokio::test]
    async fn a_password_made_up_of_the_users_or_the_sites_words_is_refused() {
        let rules = rules(
            "Keyring Example",
            &[],
            &["Taylor Otwell", "tayotw@example.com"],
        );

        for password in [
            "taylor otwell keyring",
            "TaylorOtwell-Taylor",
            "tayotw.keyring.example",
            "keyring example 2026!!",
            "keyringkeyringkeyring",
        ] {
            assert!(!passes(&rules, password).await, "{password:?}");
        }

        for password in [
            "a long passphrase for me",
            "otwell is my long passphrase",
            "taylor rides a blue bicycle",
            "keyring was here for ages",
            "a tailor made long passphrase",
        ] {
            assert!(passes(&rules, password).await, "{password:?}");
        }
    }

    #[tokio::test]
    async fn short_words_dont_count_but_a_whole_name_of_the_apps_does_from_three() {
        let short = rules("Keyring", &[], &["Jo", "jr@example.com"]);
        assert!(passes(&short, "jr jo jr jo jr jo jr jo").await);

        let named = rules("My App", &[], &[]);
        assert!(!passes(&named, "myapp myapp myapp").await);
        assert!(!passes(&named, "MyApp2026MyApp2026").await);
        assert!(!passes(&named, "my-app my.app my app").await);
        assert!(passes(&named, "my my my my app app app").await);
        assert!(passes(&named, "i work at My App now").await);

        let ibm = rules("IBM", &["HP", "Box Drive"], &["Amy Lee", "amy@abc.example"]);
        assert!(!passes(&ibm, "ibm ibm ibm ibm ibm").await);
        assert!(!passes(&ibm, "I.B.M. I.B.M. I.B.M.").await);
        assert!(!passes(&ibm, "boxdrive boxdrive").await);
        assert!(passes(&ibm, "hp hp hp hp hp hp hp hp").await);
        assert!(passes(&ibm, "box box box box box").await);
        assert!(passes(&ibm, "amy lee amy lee abc").await);
    }

    #[tokio::test]
    async fn the_organisation_in_an_address_counts_unless_anyone_can_have_one_there() {
        for (email, password, passing) in [
            ("taylor@megacorp.example", "megacorp megacorp", false),
            ("taylor@MegaCorp.example", "MEGACORP-TAYLOR-2026", false),
            ("taylor@mail.megacorp.example", "megacorp megacorp", true),
            ("taylor@mega-widgets.example", "widgets mega widgets", false),
            ("taylor@megacorp.example", "example example example", true),
            ("taylor@gmail.com", "gmail gmail gmail gmail", true),
            ("taylor@yahoo.co.uk", "yahoo yahoo yahoo yahoo", true),
            ("taylor@abc.example", "abc abc abc abc abc abc", true),
        ] {
            let rules = with_mfa("Keyring", &[], &["Taylor", email]);

            assert_eq!(
                passes(&rules, password).await,
                passing,
                "{email} {password}"
            );
        }
    }

    #[tokio::test]
    async fn look_alike_characters_read_as_their_letters() {
        let rules = rules(
            "Keyring Example",
            &["Cash Desk"],
            &["Taylor Otwell", "tayotw@megacorp.example"],
        );

        for password in [
            "k3yr1ng 3x4mpl3 k3yr1ng",
            "K3YRLNG-K3YRLNG-K3YRLNG",
            "0tw3ll 7@yl0r 0tw3ll",
            "7ay07w.m3g4c0rp.7ay07w",
            "ca$h d35k c4$hd35k",
            "keyring2026example1999",
        ] {
            assert!(!passes(&rules, password).await, "{password:?}");
        }

        assert!(passes(&rules, "k3yr1ng was here for ages").await);
        assert!(passes(&rules, "4 l0ng p455phr453 f0r m3").await);
        assert!(
            passes(
                &self::rules("Keyring", &[], &["Lili", "lili@example.com"]),
                "a million reasons to stay"
            )
            .await
        );
    }

    #[tokio::test]
    async fn any_composition_passes_and_an_app_can_ask_for_more_length() {
        let rules = rules("Keyring", &[], &[]);

        for password in [
            "  . , ; : ! ? - _  ",
            "!?.,;:-_()[]{}<>",
            "alllowercaselettersonly",
            "1357924680135792468",
            "пароль из многих слов",
            "🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑",
        ] {
            assert!(passes(&rules, password).await, "{password:?}");
        }

        let longer = rules.min(20);
        assert!(!passes(&longer, "a long passphrase").await);
        assert!(passes(&longer, "a long passphrase for me").await);
    }

    #[test]
    fn a_minimum_under_eight_stops_the_application_booting() {
        let mut config = KeyringConfig::default();
        assert!(check_settings(&config).is_ok());

        config.passwords.min_with_mfa = 7;
        assert!(check_settings(&config).is_err());

        let mut config = KeyringConfig::default();
        config.passwords.min_without_mfa = 4;
        assert!(check_settings(&config).is_err());
    }

    #[test]
    fn the_breach_check_runs_in_production_unless_told_otherwise() {
        let mut config = KeyringConfig::default();
        let check = |config: &KeyringConfig, production| {
            PasswordRules::under(config, "Keyring", production, false).breach_check
        };

        assert_eq!(check(&config, false), BreachCheck::Off);
        assert_eq!(check(&config, true), BreachCheck::Lenient);

        config.passwords.refuse_unchecked = true;
        assert_eq!(check(&config, true), BreachCheck::Strict);

        config.passwords.uncompromised = Some(false);
        assert_eq!(check(&config, true), BreachCheck::Off);

        config.passwords.uncompromised = Some(true);
        assert_eq!(check(&config, false), BreachCheck::Strict);
    }
}
